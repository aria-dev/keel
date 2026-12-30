//! Signing in through the server's OpenID Connect provider: the authorisation
//! code flow with PKCE, finishing on a loopback address (RFC 8252).

use std::io::{BufRead, BufReader, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use data_encoding::BASE64URL_NOPAD;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use zeroize::{Zeroize, Zeroizing};

use crate::client::{agent, check_url};
use crate::{Error, now};

const SCOPE: &str = "openid profile email offline_access";
/// Refresh a little early, so a token does not expire in flight.
const MARGIN: u64 = 30;
const REQUEST_LIMIT: u64 = 16 * 1024;

/// A signed-in account. Stored encrypted with the rest of the sync settings.
#[derive(Clone, Serialize, Deserialize)]
pub struct Session {
    /// The server this sign-in was made for.
    pub server: String,
    /// The account's permanent ID at the provider.
    pub subject: String,
    /// What to show the user.
    pub name: String,
    client_id: String,
    token_endpoint: String,
    #[serde(default)]
    revocation_endpoint: Option<String>,
    refresh_token: String,
    access_token: String,
    expires_at: u64,
}

impl Drop for Session {
    fn drop(&mut self) {
        self.refresh_token.zeroize();
        self.access_token.zeroize();
    }
}

impl Session {
    /// Tells the provider to forget this device's sign-in. Best effort: signing
    /// out must work offline, where the token then simply expires unused.
    pub(crate) fn revoke(&self) {
        let Some(endpoint) = &self.revocation_endpoint else {
            return;
        };
        let form = query(&[
            ("client_id", &self.client_id),
            ("token", &self.refresh_token),
            ("token_type_hint", "refresh_token"),
        ]);
        let _ = agent()
            .post(endpoint)
            .header("Content-Type", "application/x-www-form-urlencoded")
            .send(form.as_str());
    }

    pub(crate) fn access_token(&self) -> &str {
        &self.access_token
    }

    /// Gets a new access token if this one is about to expire. Returns whether
    /// it did, in which case the session must be saved again: providers may
    /// replace the refresh token each time.
    pub(crate) fn refresh(&mut self) -> Result<bool, Error> {
        if now() + MARGIN < self.expires_at {
            return Ok(false);
        }
        let mut tokens = request_tokens(
            &self.token_endpoint,
            &[
                ("grant_type", "refresh_token"),
                ("client_id", &self.client_id),
                ("refresh_token", &self.refresh_token),
            ],
        )?;
        self.access_token.zeroize();
        self.access_token = std::mem::take(&mut tokens.access_token);
        self.expires_at = now() + tokens.expires_in;
        if let Some(token) = tokens.refresh_token.take() {
            self.refresh_token.zeroize();
            self.refresh_token = token;
        }
        Ok(true)
    }
}

#[derive(Deserialize)]
struct Tokens {
    access_token: String,
    #[serde(default = "five_minutes")]
    expires_in: u64,
    refresh_token: Option<String>,
    id_token: Option<String>,
}

impl Drop for Tokens {
    fn drop(&mut self) {
        self.access_token.zeroize();
        self.refresh_token.zeroize();
        self.id_token.zeroize();
    }
}

fn five_minutes() -> u64 {
    300
}

/// A sign-in waiting for the browser.
pub struct Login {
    url: String,
    server: String,
    client_id: String,
    token_endpoint: String,
    revocation_endpoint: Option<String>,
    redirect: String,
    state: String,
    verifier: String,
    listener: TcpListener,
}

fn failed(message: impl Into<String>) -> Error {
    Error::Server(message.into())
}

fn random() -> Result<String, Error> {
    let mut raw = [0u8; 32];
    getrandom::fill(&mut raw).map_err(|_| failed("this device cannot make random numbers"))?;
    Ok(BASE64URL_NOPAD.encode(&raw))
}

fn get_json<T: serde::de::DeserializeOwned>(url: &str) -> Result<T, Error> {
    let mut response = agent()
        .get(url)
        .call()
        .map_err(|e| failed(format!("cannot reach {url}: {e}")))?;
    if !response.status().is_success() {
        return Err(failed(format!(
            "{url} answered with error {}",
            response.status().as_u16()
        )));
    }
    let text = response
        .body_mut()
        .read_to_string()
        .map_err(|e| failed(e.to_string()))?;
    serde_json::from_str(&text).map_err(|_| failed(format!("{url} sent an unexpected reply")))
}

/// Asks the server how to sign in and prepares the page to open.
pub fn begin_sign_in(server: &str) -> Result<Login, Error> {
    #[derive(Deserialize)]
    struct Methods {
        oidc: Option<Provider>,
    }
    #[derive(Deserialize)]
    struct Provider {
        issuer: String,
        client_id: String,
    }
    #[derive(Deserialize)]
    struct Discovery {
        authorization_endpoint: String,
        token_endpoint: String,
        revocation_endpoint: Option<String>,
    }

    let server = check_url(server)?;
    let methods: Methods = get_json(&format!("{server}/v1/auth"))?;
    let provider = methods
        .oidc
        .ok_or_else(|| failed("this server has no account sign-in; use a token"))?;
    let issuer = check_url(&provider.issuer)?;
    let discovery: Discovery = get_json(&format!("{issuer}/.well-known/openid-configuration"))?;
    // These come from the network: only ever open or call web addresses.
    check_url(&discovery.authorization_endpoint)?;
    check_url(&discovery.token_endpoint)?;
    if let Some(endpoint) = &discovery.revocation_endpoint {
        check_url(endpoint)?;
    }

    let listener =
        TcpListener::bind("127.0.0.1:0").map_err(|e| failed(format!("cannot listen for the browser: {e}")))?;
    let port = listener.local_addr().map_err(|e| failed(e.to_string()))?.port();
    let redirect = format!("http://127.0.0.1:{port}/callback");
    let (state, verifier) = (random()?, random()?);
    let challenge = BASE64URL_NOPAD.encode(&Sha256::digest(verifier.as_bytes()));
    let url = format!(
        "{}{}{}",
        discovery.authorization_endpoint,
        if discovery.authorization_endpoint.contains('?') {
            "&"
        } else {
            "?"
        },
        *query(&[
            ("response_type", "code"),
            ("client_id", &provider.client_id),
            ("redirect_uri", &redirect),
            ("scope", SCOPE),
            ("state", &state),
            ("code_challenge", &challenge),
            ("code_challenge_method", "S256"),
            // Always ask who is signing in, so that after signing out the
            // browser does not quietly sign the same person back in.
            ("prompt", "login"),
        ])
    );
    Ok(Login {
        url,
        server,
        client_id: provider.client_id,
        token_endpoint: discovery.token_endpoint,
        revocation_endpoint: discovery.revocation_endpoint,
        redirect,
        state,
        verifier,
        listener,
    })
}

impl Login {
    /// The page to open in the user's browser.
    pub fn url(&self) -> &str {
        &self.url
    }

    /// Waits for the browser to come back, then collects the tokens.
    pub fn finish(self, timeout: Duration, cancelled: &AtomicBool) -> Result<Session, Error> {
        let code = self.wait_for_code(timeout, cancelled)?;
        let mut tokens = request_tokens(
            &self.token_endpoint,
            &[
                ("grant_type", "authorization_code"),
                ("client_id", &self.client_id),
                ("code", &code),
                ("redirect_uri", &self.redirect),
                ("code_verifier", &self.verifier),
            ],
        )?;
        let refresh_token = tokens
            .refresh_token
            .take()
            .ok_or_else(|| failed("the provider gave no refresh token; allow the offline_access scope"))?;
        let identity = identity(tokens.id_token.as_deref().unwrap_or(&tokens.access_token))?;
        Ok(Session {
            server: self.server,
            name: identity.preferred_username.unwrap_or_else(|| identity.sub.clone()),
            subject: identity.sub,
            client_id: self.client_id,
            token_endpoint: self.token_endpoint,
            revocation_endpoint: self.revocation_endpoint,
            refresh_token,
            access_token: std::mem::take(&mut tokens.access_token),
            expires_at: now() + tokens.expires_in,
        })
    }

    fn wait_for_code(&self, timeout: Duration, cancelled: &AtomicBool) -> Result<String, Error> {
        self.listener.set_nonblocking(true).map_err(|e| failed(e.to_string()))?;
        let deadline = Instant::now() + timeout;
        loop {
            if cancelled.load(Ordering::Relaxed) {
                return Err(failed("sign-in cancelled"));
            }
            if Instant::now() > deadline {
                return Err(failed("sign-in timed out"));
            }
            match self.listener.accept() {
                Ok((stream, _)) => {
                    if let Some(result) = answer(stream, &self.state) {
                        return result;
                    }
                }
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => std::thread::sleep(Duration::from_millis(100)),
                Err(e) => return Err(failed(e.to_string())),
            }
        }
    }
}

/// Reads one browser request. `None` means it was not our redirect (a favicon,
/// or another program poking the port), so keep waiting.
fn answer(stream: TcpStream, state: &str) -> Option<Result<String, Error>> {
    stream.set_nonblocking(false).ok()?;
    stream.set_read_timeout(Some(Duration::from_secs(2))).ok()?;
    let mut line = String::new();
    BufReader::new((&stream).take(REQUEST_LIMIT))
        .read_line(&mut line)
        .ok()?;
    let target = line.split_whitespace().nth(1)?;
    let (path, query) = target.split_once('?')?;
    let values: Vec<(&str, String)> = query
        .split('&')
        .filter_map(|p| p.split_once('='))
        .map(|(k, v)| (k, decode(v)))
        .collect();
    let value = |name: &str| values.iter().find(|(k, _)| *k == name).map(|(_, v)| v.clone());
    if path != "/callback" || value("state").as_deref() != Some(state) {
        reply(&stream, "Not a Keel sign-in.");
        return None;
    }
    let result = match value("code") {
        Some(code) => Ok(code),
        None => Err(failed(format!(
            "sign-in was refused: {}",
            value("error_description")
                .or_else(|| value("error"))
                .unwrap_or_default()
        ))),
    };
    reply(
        &stream,
        if result.is_ok() {
            "Signed in. You can close this tab; Keel is ready."
        } else {
            "Sign-in failed. Return to Keel."
        },
    );
    Some(result)
}

/// Only fixed text goes in the page, never anything from the request.
fn reply(mut stream: &TcpStream, message: &str) {
    let body = format!("<!doctype html><meta charset=utf-8><title>Keel</title><p>{message}</p>");
    // Nothing to do if the browser has already gone.
    let _ = write!(
        stream,
        "HTTP/1.1 200 OK\r\nContent-Type: text/html; charset=utf-8\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    );
}

fn request_tokens(endpoint: &str, form: &[(&str, &str)]) -> Result<Tokens, Error> {
    let mut response = agent()
        .post(endpoint)
        .header("Content-Type", "application/x-www-form-urlencoded")
        .send(query(form).as_str())
        .map_err(|e| failed(format!("cannot reach the sign-in provider: {e}")))?;
    match response.status().as_u16() {
        200 => {}
        // invalid_grant: the refresh token was revoked, expired or already used.
        400 | 401 => return Err(Error::SignInAgain),
        status => return Err(failed(format!("the sign-in provider answered with error {status}"))),
    }
    let text = response
        .body_mut()
        .read_to_string()
        .map_err(|e| failed(e.to_string()))?;
    let text = Zeroizing::new(text);
    serde_json::from_str(&text).map_err(|_| failed("the sign-in provider sent an unexpected reply"))
}

#[derive(Deserialize)]
struct Identity {
    sub: String,
    preferred_username: Option<String>,
}

/// Who signed in. The signature is not checked here: the token came straight
/// from the provider over TLS, and the server checks it on every request.
fn identity(jwt: &str) -> Result<Identity, Error> {
    jwt.split('.')
        .nth(1)
        .and_then(|part| BASE64URL_NOPAD.decode(part.as_bytes()).ok())
        .and_then(|bytes| serde_json::from_slice(&bytes).ok())
        .ok_or_else(|| failed("the sign-in provider sent an unreadable token"))
}

fn query(pairs: &[(&str, &str)]) -> Zeroizing<String> {
    // Sized for the worst case, so that growing leaves no copies of a token behind.
    let size = pairs.iter().map(|(k, v)| k.len() + 3 * v.len() + 2).sum();
    let mut out = Zeroizing::new(String::with_capacity(size));
    for (at, (key, value)) in pairs.iter().enumerate() {
        if at > 0 {
            out.push('&');
        }
        out.push_str(key);
        out.push('=');
        for b in value.bytes() {
            match b {
                b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'.' | b'_' | b'~' => out.push(b as char),
                _ => {
                    let digits = b"0123456789ABCDEF";
                    out.push('%');
                    out.push(digits[usize::from(b >> 4)] as char);
                    out.push(digits[usize::from(b & 15)] as char);
                }
            }
        }
    }
    out
}

fn decode(text: &str) -> String {
    let bytes = text.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        let hex = (bytes[i] == b'%')
            .then(|| text.get(i + 1..i + 3))
            .flatten()
            .and_then(|h| u8::from_str_radix(h, 16).ok());
        match hex {
            Some(byte) => {
                out.push(byte);
                i += 3;
            }
            None => {
                out.push(if bytes[i] == b'+' { b' ' } else { bytes[i] });
                i += 1;
            }
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}
