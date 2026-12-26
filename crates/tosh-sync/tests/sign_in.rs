//! Signing in with an account, against a stand-in OpenID Connect provider.

use std::io::{Read, Write};
use std::net::TcpStream;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use axum::Router;
use axum::http::StatusCode;
use axum::routing::{get, post};
use data_encoding::BASE64URL_NOPAD;
use jsonwebtoken::jwk::Jwk;
use jsonwebtoken::{Algorithm, EncodingKey, Header, encode};
use rsa::pkcs1::EncodeRsaPrivateKey;
use sha2::{Digest, Sha256};
use tosh_core::{Vault, new_id};
use tosh_sync::{Credential, Error, Session, begin_sign_in};

struct Provider {
    issuer: String,
    key: EncodingKey,
    challenge: Mutex<String>,
    /// The only refresh token currently accepted; it changes on every use.
    refresh: Mutex<String>,
    issued: AtomicU64,
    audience: Mutex<String>,
}

impl Provider {
    fn tokens(&self) -> String {
        let n = self.issued.fetch_add(1, Ordering::SeqCst);
        let claims = serde_json::json!({
            "iss": self.issuer,
            "aud": *self.audience.lock().unwrap(),
            "sub": "user-1",
            "preferred_username": "asha",
            "groups": ["tosh-users"],
            "exp": std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_secs() + 600,
        });
        let mut header = Header::new(Algorithm::RS256);
        header.kid = Some("k1".into());
        let access = encode(&header, &claims, &self.key).unwrap();
        let refresh = format!("refresh-{n}");
        *self.refresh.lock().unwrap() = refresh.clone();
        // Expires at once, so every use has to refresh.
        serde_json::json!({ "access_token": access, "refresh_token": refresh, "expires_in": 0 }).to_string()
    }
}

fn field<'a>(form: &'a str, name: &str) -> &'a str {
    form.split(['&', '?'])
        .find_map(|p| p.strip_prefix(name).and_then(|v| v.strip_prefix('=')))
        .unwrap_or_default()
}

fn serve(runtime: &tokio::runtime::Runtime, listener: tokio::net::TcpListener, app: Router) {
    runtime.spawn(async move { axum::serve(listener, app).await.unwrap() });
}

fn bind(runtime: &tokio::runtime::Runtime) -> (tokio::net::TcpListener, String) {
    let listener = runtime.block_on(tokio::net::TcpListener::bind("127.0.0.1:0")).unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    (listener, url)
}

fn provider(runtime: &tokio::runtime::Runtime) -> Arc<Provider> {
    let private = rsa::PrivateKey::new(&mut rand::rng(), 2048).unwrap();
    let key = EncodingKey::from_rsa_der(private.to_pkcs1_der().unwrap().as_bytes());
    let mut jwk = Jwk::from_encoding_key(&key, Algorithm::RS256).unwrap();
    jwk.common.key_id = Some("k1".into());
    let keys = serde_json::json!({ "keys": [jwk] }).to_string();

    let (listener, issuer) = bind(runtime);
    let discovery = serde_json::json!({
        "authorization_endpoint": format!("{issuer}/authorize"),
        "token_endpoint": format!("{issuer}/token"),
        "jwks_uri": format!("{issuer}/keys"),
    })
    .to_string();
    let provider = Arc::new(Provider {
        issuer,
        key,
        challenge: Mutex::default(),
        refresh: Mutex::default(),
        issued: AtomicU64::new(0),
        audience: Mutex::new("tosh".into()),
    });
    let token = Arc::clone(&provider);
    let app = Router::new()
        .route("/.well-known/openid-configuration", get(move || async move { discovery }))
        .route("/keys", get(move || async move { keys }))
        .route(
            "/token",
            post(move |form: String| async move {
                let allowed = match field(&form, "grant_type") {
                    "authorization_code" => {
                        let verifier = field(&form, "code_verifier");
                        field(&form, "code") == "the-code"
                            && BASE64URL_NOPAD.encode(&Sha256::digest(verifier)) == *token.challenge.lock().unwrap()
                    }
                    "refresh_token" => field(&form, "refresh_token") == *token.refresh.lock().unwrap(),
                    _ => false,
                };
                if allowed { Ok(token.tokens()) } else { Err(StatusCode::BAD_REQUEST) }
            }),
        );
    serve(runtime, listener, app);
    provider
}

/// Plays the browser: the provider redirects back to the app with a code.
fn sign_in(provider: &Provider, server: &str) -> Session {
    let login = begin_sign_in(server).unwrap();
    let url = login.url().to_string();
    *provider.challenge.lock().unwrap() = field(&url, "code_challenge").into();
    let redirect = field(&url, "redirect_uri").replace("%3A", ":").replace("%2F", "/");
    let host = redirect.strip_prefix("http://").unwrap().split('/').next().unwrap().to_string();
    let state = field(&url, "state").to_string();
    let browser = std::thread::spawn(move || {
        let visit = |query: String| {
            let mut stream = TcpStream::connect(&host).unwrap();
            write!(stream, "GET /callback?{query} HTTP/1.1\r\n\r\n").unwrap();
            let mut reply = String::new();
            stream.read_to_string(&mut reply).unwrap();
            reply
        };
        // Someone else's request must not complete or end the sign-in.
        assert!(visit("code=forged&state=wrong".into()).contains("Not a Tosh sign-in"));
        assert!(visit(format!("code=the-code&state={state}")).contains("Signed in"));
    });
    let session = login.finish(Duration::from_secs(10), &AtomicBool::new(false)).unwrap();
    browser.join().unwrap();
    session
}

#[test]
fn an_account_signs_in_syncs_and_can_be_cut_off() {
    let dir = std::env::temp_dir().join(format!("tosh-signin-{}", new_id()));
    std::fs::create_dir_all(&dir).unwrap();
    let runtime = tokio::runtime::Runtime::new().unwrap();
    let provider = provider(&runtime);

    let start = |group: &str| {
        let oidc = tosh_server::Oidc::new(provider.issuer.clone(), "tosh".into(), Some(group.into())).unwrap();
        let store = tosh_server::Store::new(dir.join("server")).unwrap();
        let (listener, url) = bind(&runtime);
        serve(&runtime, listener, tosh_server::router(store, Some(oidc)));
        url
    };
    let server = start("tosh-users");

    let path = |name: &str| dir.join(name);
    let (vault, _) = Vault::create(&path("vault.json"), "a long password").unwrap();
    let slot = Mutex::new(Some(vault));
    let mut session = sign_in(&provider, &server);
    assert_eq!(session.name, "asha");

    // A sign-in is never sent to a different server.
    let other = start("admins");
    let elsewhere = tosh_sync::connect(&slot, &path("x.json"), &other, Credential::Account(&mut session), None, false);
    assert!(elsewhere.is_err());

    let sync = path("sync.json");
    assert!(!tosh_sync::has_vault(&server, Credential::Account(&mut session)).unwrap());
    tosh_sync::connect(&slot, &sync, &server, Credential::Account(&mut session), None, false).unwrap();
    // Each sync refreshes, so the replaced refresh token must have been saved.
    tosh_sync::sync(&slot, &sync).unwrap();
    tosh_sync::sync(&slot, &sync).unwrap();
    let status = tosh_sync::status(&slot, &sync).unwrap().unwrap();
    assert_eq!(status.account.as_deref(), Some("asha"));
    assert!(!std::fs::read_to_string(&sync).unwrap().contains("refresh-"));
    let accounts = tosh_server::Store::new(dir.join("server")).unwrap().accounts().unwrap();
    assert_eq!(accounts.len(), 1);
    assert_eq!(accounts[0].1, "asha");

    let refused = |server: &str| {
        let mut session = sign_in(&provider, server);
        tosh_sync::connect(&slot, &path("y.json"), server, Credential::Account(&mut session), None, false)
            .unwrap_err()
            .to_string()
    };
    assert!(refused(&other).contains("not allowed"), "outside the group");
    *provider.audience.lock().unwrap() = "another-app".into();
    assert!(refused(&server).contains("did not accept"), "token for another app");
    *provider.audience.lock().unwrap() = "tosh".into();

    // Revoked at the provider: the next sync stops and asks for a new sign-in,
    // which keeps the sync history.
    provider.refresh.lock().unwrap().clear();
    assert!(matches!(tosh_sync::sync(&slot, &sync), Err(Error::SignInAgain)));
    tosh_sync::sign_in_again(&slot, &sync, sign_in(&provider, &server)).unwrap();
    tosh_sync::sync(&slot, &sync).unwrap();

    // A new device is told there is a vault to unlock.
    assert!(tosh_sync::has_vault(&server, Credential::Account(&mut sign_in(&provider, &server))).unwrap());

    // Signing out leaves nothing behind on this device.
    tosh_sync::sign_out(&slot, &path("vault.json"), &sync).unwrap();
    assert!(slot.lock().unwrap().is_none());
    assert!(!path("vault.json").exists() && !sync.exists());

    std::fs::remove_dir_all(dir).unwrap();
}
