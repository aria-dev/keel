//! Checking access tokens from an OpenID Connect provider. The server holds no
//! secret: it only needs the provider's published signing keys.

use std::io;
use std::sync::{Arc, RwLock};
use std::time::{Duration, Instant};

use jsonwebtoken::jwk::JwkSet;
use jsonwebtoken::{Algorithm, DecodingKey, Validation, decode, decode_header};
use serde::Deserialize;
use tokio::sync::Mutex;
use ureq::Agent;
use ureq::tls::{TlsConfig, TlsProvider};

/// A token signed by an unknown key triggers a new download, but no more often
/// than this, so made-up tokens cannot flood the provider.
const REFETCH_AFTER: Duration = Duration::from_secs(60);
/// The wait after a download fails, before the provider is tried again.
const RETRY_AFTER: Duration = Duration::from_secs(10);
/// For each of the two requests a download makes.
const FETCH_TIMEOUT: Duration = Duration::from_secs(10);

pub struct Oidc {
    issuer: String,
    client_id: String,
    /// If set, only members of this group may sync.
    group: Option<String>,
    /// If set, sharing is only for accounts with `email_verified`.
    verified_email: bool,
    /// Only ever locked briefly, so known keys work while a download is stuck.
    keys: Arc<RwLock<Option<JwkSet>>>,
    /// Held during a download, so only one runs at a time.
    fetch: Arc<Mutex<Option<Attempt>>>,
    fetch_timeout: Duration,
    retry_after: Duration,
}

#[derive(Clone, Copy)]
struct Attempt {
    at: Instant,
    failed: bool,
}

#[derive(Deserialize)]
struct Claims {
    sub: String,
    preferred_username: Option<String>,
    name: Option<String>,
    email: Option<String>,
    /// Not typed: some providers send "true", and another type must not fail
    /// the whole sign-in.
    email_verified: Option<serde_json::Value>,
    #[serde(default)]
    groups: Vec<String>,
}

pub(crate) struct Account {
    pub subject: String,
    pub name: String,
    /// The person's full name if the token has one, else `name`.
    pub display_name: String,
    /// Taken as the provider states it.
    pub email: Option<String>,
    pub email_verified: bool,
}

pub(crate) enum Refused {
    /// Bad, expired or meant for someone else.
    Token,
    /// A valid sign-in that is not allowed to sync.
    Group,
    /// The provider could not be asked for its keys.
    Provider,
}

impl Oidc {
    pub fn new(issuer: String, client_id: String, group: Option<String>) -> Result<Self, String> {
        let local = issuer.starts_with("http://127.0.0.1") || issuer.starts_with("http://localhost");
        if !issuer.starts_with("https://") && !local {
            return Err("the OIDC issuer must be an https address".into());
        }
        Ok(Self {
            issuer,
            client_id,
            group,
            verified_email: false,
            keys: Arc::default(),
            fetch: Arc::default(),
            fetch_timeout: FETCH_TIMEOUT,
            retry_after: RETRY_AFTER,
        })
    }

    /// Keeps sharing to accounts whose email the provider says it has verified.
    pub fn require_verified_email(mut self, required: bool) -> Self {
        self.verified_email = required;
        self
    }

    pub(crate) fn requires_verified_email(&self) -> bool {
        self.verified_email
    }

    pub(crate) fn issuer(&self) -> &str {
        &self.issuer
    }

    pub(crate) fn client_id(&self) -> &str {
        &self.client_id
    }

    pub(crate) async fn verify(&self, token: &str) -> Result<Account, Refused> {
        let kid = decode_header(token)
            .map_err(|_| Refused::Token)?
            .kid
            .ok_or(Refused::Token)?;
        let key = self.key(&kid).await?;

        // Only RS256: never let the token choose how it is checked.
        let mut rules = Validation::new(Algorithm::RS256);
        rules.set_issuer(&[&self.issuer]);
        rules.set_audience(&[&self.client_id]);
        rules.set_required_spec_claims(&["exp", "iss", "aud", "sub"]);
        let claims = decode::<Claims>(token, &key, &rules)
            .map_err(|_| Refused::Token)?
            .claims;

        if self.group.as_ref().is_some_and(|g| !claims.groups.contains(g)) {
            return Err(Refused::Group);
        }
        let name = claims.preferred_username.unwrap_or_else(|| claims.sub.clone());
        Ok(Account {
            display_name: claims.name.filter(|n| !n.is_empty()).unwrap_or_else(|| name.clone()),
            email: claims.email.filter(|e| !e.is_empty()),
            email_verified: claims.email_verified.is_some_and(|v| v == true || v == "true"),
            name,
            subject: claims.sub,
        })
    }

    async fn key(&self, kid: &str) -> Result<DecodingKey, Refused> {
        if let Some(key) = self.known(kid) {
            return key;
        }
        let mut last = self.fetch.clone().lock_owned().await;
        // Another request may have downloaded it while this one waited.
        if let Some(key) = self.known(kid) {
            return key;
        }
        let due = last.is_none_or(|a| a.at.elapsed() >= if a.failed { self.retry_after } else { REFETCH_AFTER });
        let failed = if due {
            let (issuer, keys, timeout) = (self.issuer.clone(), self.keys.clone(), self.fetch_timeout);
            // The download keeps the lock and records how it went, so it counts
            // even if the request that started it is abandoned.
            let download = tokio::task::spawn_blocking(move || {
                let fetched = fetch_keys(&issuer, timeout);
                let failed = fetched.is_err();
                match fetched {
                    Ok(set) => *keys.write().unwrap_or_else(|p| p.into_inner()) = Some(set),
                    Err(error) => eprintln!("cannot get signing keys from the OIDC provider: {error}"),
                }
                // Timed from the end: a stuck provider must not be due again at once.
                *last = Some(Attempt {
                    at: Instant::now(),
                    failed,
                });
                failed
            });
            download.await.unwrap_or(true)
        } else {
            last.is_some_and(|a| a.failed)
        };
        let unknown = if failed { Refused::Provider } else { Refused::Token };
        self.known(kid).unwrap_or(Err(unknown))
    }

    /// The key `kid`, if it is among those already downloaded.
    fn known(&self, kid: &str) -> Option<Result<DecodingKey, Refused>> {
        let keys = self.keys.read().unwrap_or_else(|p| p.into_inner());
        let jwk = keys.as_ref()?.find(kid)?;
        Some(DecodingKey::from_jwk(jwk).map_err(|_| Refused::Token))
    }
}

fn fetch_keys(issuer: &str, timeout: Duration) -> io::Result<JwkSet> {
    #[derive(Deserialize)]
    struct Discovery {
        jwks_uri: String,
    }
    #[allow(deprecated)] // As in the client: aws-lc would need CMake to build.
    let provider = rustls::crypto::ring::default_provider();
    let tls = TlsConfig::builder()
        .provider(TlsProvider::Rustls)
        .unversioned_rustls_crypto_provider(Arc::new(provider))
        .build();
    let agent: Agent = Agent::config_builder()
        .tls_config(tls)
        .timeout_global(Some(timeout))
        .build()
        .into();
    let get = |url: &str| -> io::Result<String> {
        agent
            .get(url)
            .call()
            .and_then(|mut r| r.body_mut().read_to_string())
            .map_err(io::Error::other)
    };
    let url = format!("{}/.well-known/openid-configuration", issuer.trim_end_matches('/'));
    let discovery: Discovery = serde_json::from_str(&get(&url)?).map_err(io::Error::other)?;
    serde_json::from_str(&get(&discovery.jwks_uri)?).map_err(io::Error::other)
}

#[cfg(test)]
mod tests {
    use std::net::TcpListener;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::mpsc;

    use super::*;

    /// A provider that counts connections and answers none of them. They stay
    /// open until the returned sender is dropped.
    fn broken_provider() -> (Arc<Oidc>, Arc<AtomicUsize>, mpsc::Sender<()>) {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let issuer = format!("http://{}", listener.local_addr().unwrap());
        let calls = Arc::new(AtomicUsize::new(0));
        let (release, released) = mpsc::channel();
        let released = Arc::new(std::sync::Mutex::new(released));
        let counted = calls.clone();
        std::thread::spawn(move || {
            for connection in listener.incoming() {
                counted.fetch_add(1, Ordering::SeqCst);
                let released = released.clone();
                // Each on its own thread, so that the next is counted at once.
                std::thread::spawn(move || {
                    let _ = released.lock().unwrap().recv();
                    drop(connection);
                });
            }
        });
        let oidc = Oidc::new(issuer, "keel".into(), None).unwrap();
        (Arc::new(oidc), calls, release)
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn a_failing_provider_is_not_retried_at_once() {
        let (oidc, calls, release) = broken_provider();
        drop(release);
        for kid in ["a", "b", "c"] {
            assert!(matches!(oidc.key(kid).await, Err(Refused::Provider)));
        }
        assert_eq!(calls.load(Ordering::SeqCst), 1);
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn requests_queued_behind_a_hung_provider_do_not_refetch() {
        // Never released, so each download runs until it times out.
        let (oidc, calls, _release) = broken_provider();
        let mut oidc = Arc::into_inner(oidc).unwrap();
        // As in real use, a download takes at least as long as the wait to retry.
        oidc.fetch_timeout = Duration::from_millis(500);
        oidc.retry_after = Duration::from_millis(400);
        let oidc = Arc::new(oidc);
        let queued: Vec<_> = (0..6)
            .map(|n| {
                let oidc = oidc.clone();
                tokio::spawn(async move { oidc.key(&n.to_string()).await })
            })
            .collect();
        for request in queued {
            assert!(matches!(request.await.unwrap(), Err(Refused::Provider)));
        }
        assert_eq!(calls.load(Ordering::SeqCst), 1);
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn known_keys_work_while_a_download_is_stuck() {
        let (oidc, calls, release) = broken_provider();
        let set = r#"{"keys":[{"kty":"RSA","kid":"known","n":"AQAB","e":"AQAB"}]}"#;
        *oidc.keys.write().unwrap() = Some(serde_json::from_str(set).unwrap());
        let stuck = oidc.clone();
        let stuck = tokio::spawn(async move { stuck.key("new").await.is_err() });
        while calls.load(Ordering::SeqCst) == 0 {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        let known = tokio::time::timeout(Duration::from_secs(2), oidc.key("known")).await;
        assert!(matches!(known, Ok(Ok(_))));
        drop(release);
        assert!(stuck.await.unwrap());
    }
}
