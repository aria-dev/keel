//! The HTTP side of syncing.

use std::net::{IpAddr, ToSocketAddrs};
use std::sync::Arc;
use std::time::Duration;

use serde::{Deserialize, Serialize};
use ureq::Agent;
use ureq::http::Uri;
use ureq::tls::{TlsConfig, TlsProvider};

use crate::Error;

const RESPONSE_LIMIT: u64 = 16 * 1024 * 1024;

#[derive(Deserialize)]
pub(crate) struct Stored {
    pub revision: u64,
    pub vault: Option<String>,
}

#[derive(Serialize)]
pub struct Activity {
    pub at: u64,
    pub host: String,
    pub address: String,
    pub username: String,
    pub device: String,
}

pub(crate) struct Client {
    base: String,
    authorization: String,
    agent: Agent,
}

/// Plain HTTP is only safe where something else encrypts the traffic: this
/// machine, or a Tailscale address.
fn private(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(ip) => ip.is_loopback() || (ip.octets()[0] == 100 && (64..128).contains(&ip.octets()[1])),
        IpAddr::V6(ip) => ip.is_loopback() || ip.segments()[..3] == [0xfd7a, 0x115c, 0xa1e0],
    }
}

/// Checks a server address and returns it without a trailing slash.
pub fn check_url(url: &str) -> Result<String, Error> {
    let url = url.trim().trim_end_matches('/');
    let invalid = || Error::Server("enter the server as http://name:port or https://name".into());
    let uri: Uri = url.parse().map_err(|_| invalid())?;
    let host = uri.host().ok_or_else(invalid)?;
    match uri.scheme_str() {
        Some("https") => Ok(url.into()),
        Some("http") => {
            let bare = host.trim_start_matches('[').trim_end_matches(']');
            let addresses: Vec<_> = (bare, uri.port_u16().unwrap_or(80))
                .to_socket_addrs()
                .map_err(|_| Error::Server(format!("cannot find {host}; is Tailscale running?")))?
                .collect();
            if !addresses.is_empty() && addresses.iter().all(|a| private(a.ip())) {
                Ok(url.into())
            } else {
                Err(Error::Server("use https unless the server is on Tailscale".into()))
            }
        }
        _ => Err(invalid()),
    }
}

pub(crate) fn agent() -> Agent {
        // aws-lc, the suggested replacement, needs CMake and NASM to build on Windows.
        #[allow(deprecated)]
        let provider = rustls::crypto::ring::default_provider();
        let tls = TlsConfig::builder()
            .provider(TlsProvider::Rustls)
            .unversioned_rustls_crypto_provider(Arc::new(provider))
            .build();
        let config = Agent::config_builder()
            .tls_config(tls)
            .timeout_global(Some(Duration::from_secs(20)))
            .http_status_as_error(false)
            // A redirect could carry the token somewhere else.
            .max_redirects(0)
            .proxy(None)
            .build();
        config.into()
}

impl Client {
    pub fn new(url: &str, token: &str) -> Result<Self, Error> {
        Ok(Self {
            base: check_url(url)?,
            authorization: format!("Bearer {}", token.trim()),
            agent: agent(),
        })
    }

    /// A JSON call. `None` means "conflict".
    pub(crate) fn call(&self, method: &str, path: &str, body: Option<serde_json::Value>) -> Result<Option<String>, Error> {
        let url = format!("{}{path}", self.base);
        let auth = self.authorization.as_str();
        let text = body.map(|b| b.to_string());
        let json = "application/json";
        let response = match (method, text) {
            ("GET", _) => self.agent.get(url).header("Authorization", auth).call(),
            ("DELETE", _) => self.agent.delete(url).header("Authorization", auth).call(),
            ("PUT", Some(b)) => self.agent.put(url).header("Authorization", auth).header("Content-Type", json).send(b),
            (_, b) => self.agent.post(url).header("Authorization", auth).header("Content-Type", json).send(b.unwrap_or_default()),
        };
        read(response)
    }

    pub fn download(&self) -> Result<Stored, Error> {
        let response = self
            .agent
            .get(format!("{}/v1/vault", self.base))
            .header("Authorization", &self.authorization)
            .call();
        let text = read(response)?.ok_or_else(unexpected)?;
        serde_json::from_str(&text).map_err(|_| unexpected())
    }

    /// Returns the new revision, or `None` if another device saved first.
    pub fn upload(&self, base: u64, vault: &str) -> Result<Option<u64>, Error> {
        #[derive(Deserialize)]
        struct Saved {
            revision: u64,
        }
        let body = serde_json::json!({ "base": base, "vault": vault }).to_string();
        let response = self
            .agent
            .put(format!("{}/v1/vault", self.base))
            .header("Authorization", &self.authorization)
            .header("Content-Type", "application/json")
            .send(body);
        match read(response)? {
            None => Ok(None),
            Some(text) => serde_json::from_str::<Saved>(&text)
                .map(|s| Some(s.revision))
                .map_err(|_| unexpected()),
        }
    }

    pub fn record(&self, activity: &Activity) -> Result<(), Error> {
        let body = serde_json::to_string(activity).map_err(|_| unexpected())?;
        let response = self
            .agent
            .post(format!("{}/v1/activity", self.base))
            .header("Authorization", &self.authorization)
            .header("Content-Type", "application/json")
            .send(body);
        read(response).map(|_| ())
    }
}

fn unexpected() -> Error {
    Error::Server("that is not a Tosh server, or it is a different version".into())
}

/// The response body, or `None` for "conflict".
pub(crate) fn read(response: Result<ureq::http::Response<ureq::Body>, ureq::Error>) -> Result<Option<String>, Error> {
    let mut response = response.map_err(|e| Error::Server(format!("cannot reach the server: {e}")))?;
    match response.status().as_u16() {
        200..300 => response
            .body_mut()
            .with_config()
            .limit(RESPONSE_LIMIT)
            .read_to_string()
            .map(Some)
            .map_err(|e| Error::Server(format!("the server's reply was cut short: {e}"))),
        401 => Err(Error::Server("the server did not accept this sign-in or token".into())),
        403 => Err(Error::Server("your account is not allowed to sync here".into())),
        503 => Err(Error::Server("the server cannot reach its sign-in provider; try again".into())),
        404 => Err(Error::NotFound),
        409 => Ok(None),
        422 => Err(Error::NoEmail),
        408 => Err(Error::Server("the server gave up waiting; check the connection and try again".into())),
        413 => Err(Error::Server("the vault is too large for the server".into())),
        507 => Err(Error::Server(
            "the server's limit is reached: too many shares or members, or too much shared data".into(),
        )),
        status => Err(Error::Server(format!("the server answered with error {status}"))),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn plain_http_is_limited_to_private_addresses() {
        for ok in [
            "http://127.0.0.1:8787/",
            "http://100.120.196.51:8787",
            "https://tosh.example.com",
        ] {
            assert!(check_url(ok).is_ok(), "{ok}");
        }
        for bad in [
            "http://8.8.8.8",
            "http://192.168.1.5:8787",
            "ftp://x",
            "free-server:8787",
        ] {
            assert!(check_url(bad).is_err(), "{bad}");
        }
    }
}
