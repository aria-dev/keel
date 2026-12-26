//! Checking access tokens from an OpenID Connect provider. The server holds no
//! secret: it only needs the provider's published signing keys.

use std::io;
use std::sync::Arc;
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

pub struct Oidc {
    issuer: String,
    client_id: String,
    /// If set, only members of this group may sync.
    group: Option<String>,
    keys: Mutex<Keys>,
}

#[derive(Default)]
struct Keys {
    set: Option<JwkSet>,
    fetched: Option<Instant>,
}

#[derive(Deserialize)]
struct Claims {
    sub: String,
    preferred_username: Option<String>,
    name: Option<String>,
    email: Option<String>,
    #[serde(default)]
    groups: Vec<String>,
}

pub(crate) struct Account {
    pub subject: String,
    pub name: String,
    /// The person's full name if the token has one, else `name`.
    pub display_name: String,
    /// Taken as the provider states it; `email_verified` is not checked.
    pub email: Option<String>,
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
            keys: Mutex::default(),
        })
    }

    pub(crate) fn issuer(&self) -> &str {
        &self.issuer
    }

    pub(crate) fn client_id(&self) -> &str {
        &self.client_id
    }

    pub(crate) async fn verify(&self, token: &str) -> Result<Account, Refused> {
        let kid = decode_header(token).map_err(|_| Refused::Token)?.kid.ok_or(Refused::Token)?;
        let key = self.key(&kid).await?;

        // Only RS256: never let the token choose how it is checked.
        let mut rules = Validation::new(Algorithm::RS256);
        rules.set_issuer(&[&self.issuer]);
        rules.set_audience(&[&self.client_id]);
        rules.set_required_spec_claims(&["exp", "iss", "aud", "sub"]);
        let claims = decode::<Claims>(token, &key, &rules).map_err(|_| Refused::Token)?.claims;

        if self.group.as_ref().is_some_and(|g| !claims.groups.contains(g)) {
            return Err(Refused::Group);
        }
        let name = claims.preferred_username.unwrap_or_else(|| claims.sub.clone());
        Ok(Account {
            display_name: claims.name.filter(|n| !n.is_empty()).unwrap_or_else(|| name.clone()),
            email: claims.email.filter(|e| !e.is_empty()),
            name,
            subject: claims.sub,
        })
    }

    async fn key(&self, kid: &str) -> Result<DecodingKey, Refused> {
        let mut keys = self.keys.lock().await;
        let known = keys.set.as_ref().is_some_and(|s| s.find(kid).is_some());
        if !known && keys.fetched.is_none_or(|at| at.elapsed() >= REFETCH_AFTER) {
            let issuer = self.issuer.clone();
            let fetched = tokio::task::spawn_blocking(move || fetch_keys(&issuer)).await;
            match fetched.map_err(io::Error::other).and_then(|r| r) {
                Ok(set) => {
                    keys.set = Some(set);
                    keys.fetched = Some(Instant::now());
                }
                Err(error) => {
                    eprintln!("cannot get signing keys from the OIDC provider: {error}");
                    return Err(Refused::Provider);
                }
            }
        }
        let jwk = keys.set.as_ref().and_then(|s| s.find(kid)).ok_or(Refused::Token)?;
        DecodingKey::from_jwk(jwk).map_err(|_| Refused::Token)
    }
}

fn fetch_keys(issuer: &str) -> io::Result<JwkSet> {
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
        .timeout_global(Some(Duration::from_secs(10)))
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
