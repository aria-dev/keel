//! The HTTP side of syncing.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, ToSocketAddrs, UdpSocket};
use std::sync::Arc;
use std::time::Duration;

use serde::{Deserialize, Serialize};
use ureq::Agent;
use ureq::http::Uri;
use ureq::tls::{TlsConfig, TlsProvider};
use zeroize::Zeroizing;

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
    authorization: Zeroizing<String>,
    agent: Agent,
}

/// Where Tailscale answers DNS. Only its own interface leads there.
const MAGIC_DNS: IpAddr = IpAddr::V4(Ipv4Addr::new(100, 100, 100, 100));
const MAGIC_DNS_V6: IpAddr = IpAddr::V6(Ipv6Addr::new(0xfd7a, 0x115c, 0xa1e0, 0, 0, 0, 0, 0x53));
/// Stands for "the rest of the internet" when asking which way traffic goes.
const PUBLIC: IpAddr = IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1));

/// 100.64.0.0/10: Tailscale's addresses, and also carrier-grade NAT's.
fn shared_range(ip: IpAddr) -> bool {
    matches!(ip, IpAddr::V4(ip) if ip.octets()[0] == 100 && (64..128).contains(&ip.octets()[1]))
}

fn tailscale_v6(ip: IpAddr) -> bool {
    matches!(ip, IpAddr::V6(ip) if ip.segments()[..3] == [0xfd7a, 0x115c, 0xa1e0])
}

/// The address this machine would send from to reach `ip`. Nothing is sent:
/// connecting a UDP socket only picks the route.
fn source(ip: IpAddr) -> Option<IpAddr> {
    let any: IpAddr = if ip.is_ipv4() {
        Ipv4Addr::UNSPECIFIED.into()
    } else {
        Ipv6Addr::UNSPECIFIED.into()
    };
    let socket = UdpSocket::bind((any, 0)).ok()?;
    socket.connect((ip, 53)).ok()?;
    socket.local_addr().ok().map(|a| a.ip())
}

/// Plain HTTP is only safe where something else encrypts the traffic: this
/// machine, or Tailscale. `route` is [`source`], replaced in tests.
fn private(ip: IpAddr, route: impl Fn(IpAddr) -> Option<IpAddr>) -> bool {
    if ip.is_loopback() {
        return true;
    }
    if tailscale_v6(ip) {
        // No route at all is fine too: then nothing can be sent.
        return route(ip).is_none_or(tailscale_v6);
    }
    // An address in the shared range proves nothing by itself, so it must be
    // reached from one as well, over an interface that is Tailscale's.
    let Some(from) = route(ip).filter(|from| shared_range(ip) && shared_range(*from)) else {
        return false;
    };
    let through_tailscale = route(MAGIC_DNS_V6).is_some_and(tailscale_v6) && route(MAGIC_DNS) == Some(from);
    // Without IPv6: a second interface, apart from the way to the internet.
    through_tailscale || route(PUBLIC).is_some_and(|other| other != from)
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
            if !addresses.is_empty() && addresses.iter().all(|a| private(a.ip(), source)) {
                Ok(url.into())
            } else {
                Err(Error::Server(
                    "use https unless the server is on Tailscale; is Tailscale connected?".into(),
                ))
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
            authorization: Zeroizing::new(format!("Bearer {}", token.trim())),
            agent: agent(),
        })
    }

    /// A JSON call. `None` means "conflict".
    pub(crate) fn call(
        &self,
        method: &str,
        path: &str,
        body: Option<serde_json::Value>,
    ) -> Result<Option<String>, Error> {
        let url = format!("{}{path}", self.base);
        let auth = self.authorization.as_str();
        let text = body.map(|b| b.to_string());
        let json = "application/json";
        let response = match (method, text) {
            ("GET", _) => self.agent.get(url).header("Authorization", auth).call(),
            ("DELETE", _) => self.agent.delete(url).header("Authorization", auth).call(),
            ("PUT", Some(b)) => self
                .agent
                .put(url)
                .header("Authorization", auth)
                .header("Content-Type", json)
                .send(b),
            (_, b) => self
                .agent
                .post(url)
                .header("Authorization", auth)
                .header("Content-Type", json)
                .send(b.unwrap_or_default()),
        };
        read(response)
    }

    pub fn download(&self) -> Result<Stored, Error> {
        let response = self
            .agent
            .get(format!("{}/v1/vault", self.base))
            .header("Authorization", self.authorization.as_str())
            .call();
        let text = read(response)?.ok_or_else(unexpected)?;
        serde_json::from_str(&text).map_err(|_| unexpected())
    }

    /// Deletes the account's vault.
    pub fn erase(&self) -> Result<(), Error> {
        let response = self
            .agent
            .delete(format!("{}/v1/vault", self.base))
            .header("Authorization", self.authorization.as_str())
            .header("Content-Type", "application/json")
            .force_send_body()
            .send(r#"{"confirm":"erase"}"#);
        if response
            .as_ref()
            .is_ok_and(|r| matches!(r.status().as_u16(), 404 | 405))
        {
            return Err(Error::Server(
                "the server needs an update before it can erase a vault".into(),
            ));
        }
        read(response)?.map(|_| ()).ok_or_else(unexpected)
    }

    /// Returns the new revision, or `None` if another device saved first.
    /// `fresh` is for a device that has never synced this account: the server
    /// takes no other upload onto an erased vault.
    pub fn upload(&self, base: u64, vault: &str, fresh: bool) -> Result<Option<u64>, Error> {
        #[derive(Deserialize)]
        struct Saved {
            revision: u64,
        }
        let mut body = serde_json::json!({ "base": base, "vault": vault });
        if fresh {
            body["fresh"] = true.into();
        }
        let body = body.to_string();
        let response = self
            .agent
            .put(format!("{}/v1/vault", self.base))
            .header("Authorization", self.authorization.as_str())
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
            .header("Authorization", self.authorization.as_str())
            .header("Content-Type", "application/json")
            .send(body);
        read(response).map(|_| ())
    }
}

fn unexpected() -> Error {
    Error::Server("that is not a Keel server, or it is a different version".into())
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
        503 => Err(Error::Server(
            "the server cannot reach its sign-in provider; try again".into(),
        )),
        404 => Err(Error::NotFound),
        409 => Ok(None),
        410 => Err(Error::Erased),
        422 => Err(Error::NoEmail),
        408 => Err(Error::Server(
            "the server gave up waiting; check the connection and try again".into(),
        )),
        413 => Err(Error::Server("the vault is too large for the server".into())),
        429 => Err(Error::Server(
            "the server is busy with other uploads; try again in a minute".into(),
        )),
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
            "http://[::1]:8787",
            "https://keel.example.com",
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

    fn ip(text: &str) -> IpAddr {
        text.parse().unwrap()
    }

    /// A machine that sends from `server` to the server, from `dns` to
    /// Tailscale's DNS, from `dns6` to its IPv6 one and from `public` elsewhere.
    fn allows(target: &str, server: &str, dns: &str, dns6: Option<&str>, public: &str) -> bool {
        private(ip(target), |to| {
            if to == MAGIC_DNS {
                Some(ip(dns))
            } else if to == MAGIC_DNS_V6 {
                dns6.map(ip)
            } else if to == PUBLIC {
                Some(ip(public))
            } else {
                Some(ip(server))
            }
        })
    }

    #[test]
    fn the_shared_range_needs_a_tailscale_interface() {
        let (server, own, own6) = ("100.120.196.51", "100.78.0.1", "fd7a:115c:a1e0::1");
        // Tailscale on, also as an exit node, and on a device without IPv6.
        assert!(allows(server, own, own, Some(own6), "192.168.1.4"));
        assert!(allows(server, own, own, Some(own6), own));
        assert!(allows(server, own, own, None, "192.168.1.4"));
        // Tailscale off, on a carrier or a network that uses the same range.
        let carrier = "100.70.1.2";
        assert!(!allows(server, carrier, carrier, None, carrier));
        assert!(!allows(server, carrier, carrier, Some("2001:db8::1"), carrier));
        // Tailscale off elsewhere: the request would leave by the ordinary route.
        assert!(!allows(server, "192.168.1.4", "192.168.1.4", None, "192.168.1.4"));
        // Tailscale on, but this address is reached through the carrier.
        assert!(!allows(server, carrier, own, Some(own6), carrier));
        // Outside the range, nothing about the routes helps.
        assert!(!allows("8.8.8.8", own, own, Some(own6), "192.168.1.4"));
    }

    #[test]
    fn server_limits_are_explained() {
        for (status, says) in [(408, "gave up waiting"), (429, "busy"), (507, "limit is reached")] {
            let body = ureq::Body::builder().data("");
            let reply = ureq::http::Response::builder().status(status).body(body).unwrap();
            let message = read(Ok(reply)).unwrap_err().to_string();
            assert!(message.contains(says), "{status}: {message}");
        }
    }

    #[test]
    fn tailscale_ipv6_must_not_leave_by_another_route() {
        let server = ip("fd7a:115c:a1e0::2");
        assert!(private(server, |_| Some(ip("fd7a:115c:a1e0::1"))));
        assert!(private(server, |_| None));
        assert!(!private(server, |_| Some(ip("2001:db8::1"))));
    }
}
