//! Signing in with an account, against a stand-in OpenID Connect provider.

use std::collections::HashMap;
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
use tosh_core::{Auth, Data, Folder, Host, Project, Root, Vault, new_id};
use tosh_sync::{Credential, Error, Session, begin_sign_in};

struct Provider {
    issuer: String,
    key: EncodingKey,
    challenge: Mutex<String>,
    /// Refresh tokens currently accepted, and whose they are. Each works once.
    refresh: Mutex<HashMap<String, String>>,
    /// Who signs in next.
    person: Mutex<String>,
    issued: AtomicU64,
    audience: Mutex<String>,
}

impl Provider {
    fn tokens(&self, person: &str) -> String {
        let n = self.issued.fetch_add(1, Ordering::SeqCst);
        let claims = serde_json::json!({
            "iss": self.issuer,
            "aud": *self.audience.lock().unwrap(),
            "sub": format!("id-{person}"),
            "preferred_username": person,
            "email": format!("{person}@example.com"),
            "groups": ["tosh-users"],
            "exp": std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_secs() + 600,
        });
        let mut header = Header::new(Algorithm::RS256);
        header.kid = Some("k1".into());
        let access = encode(&header, &claims, &self.key).unwrap();
        let refresh = format!("refresh-{n}");
        self.refresh.lock().unwrap().insert(refresh.clone(), person.into());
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
        person: Mutex::new("asha".into()),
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
                let person = match field(&form, "grant_type") {
                    "authorization_code" => {
                        let verifier = field(&form, "code_verifier");
                        (field(&form, "code") == "the-code"
                            && BASE64URL_NOPAD.encode(&Sha256::digest(verifier)) == *token.challenge.lock().unwrap())
                        .then(|| token.person.lock().unwrap().clone())
                    }
                    "refresh_token" => token.refresh.lock().unwrap().remove(field(&form, "refresh_token")),
                    _ => None,
                };
                person.map(|p| token.tokens(&p)).ok_or(StatusCode::BAD_REQUEST)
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

/// One person's computer, signed in and syncing.
struct Device {
    slot: Mutex<Option<Vault>>,
    sync: std::path::PathBuf,
}

impl Device {
    fn new(dir: &std::path::Path, provider: &Provider, server: &str, person: &str) -> Self {
        *provider.person.lock().unwrap() = person.into();
        let (vault, _) = Vault::create(&dir.join(format!("{person}.json")), "a long password").unwrap();
        let slot = Mutex::new(Some(vault));
        let sync = dir.join(format!("{person}-sync.json"));
        let mut session = sign_in(provider, server);
        tosh_sync::connect(&slot, &sync, server, Credential::Account(&mut session), None, false).unwrap();
        let device = Self { slot, sync };
        // As the app does straight after unlocking; this publishes the person's key.
        device.sync();
        device
    }

    fn sync(&self) {
        tosh_sync::sync(&self.slot, &self.sync).unwrap();
    }

    fn data(&self) -> Data {
        self.slot.lock().unwrap().as_ref().unwrap().data().clone()
    }

    fn update(&self, change: impl FnOnce(&mut Data)) -> Result<(), tosh_core::Error> {
        self.slot.lock().unwrap().as_mut().unwrap().update(|d| {
            change(d);
            Ok(())
        })
    }

    fn labels(&self) -> Vec<String> {
        self.data().hosts.iter().map(|h| h.label.clone()).collect()
    }
}

fn host(id: &str, folder: &str) -> Host {
    Host {
        id: id.into(),
        project_id: "work".into(),
        folder_id: Some(folder.into()),
        label: id.into(),
        address: "secret.example.com".into(),
        port: None,
        username: String::new(),
        auth: Auth::Password {
            password: "hunter2-secret".into(),
        },
        mosh: None,
        tmux: None,
    }
}

#[test]
fn a_group_is_shared_edited_and_withdrawn() {
    let dir = std::env::temp_dir().join(format!("tosh-share-{}", new_id()));
    std::fs::create_dir_all(&dir).unwrap();
    let runtime = tokio::runtime::Runtime::new().unwrap();
    let provider = provider(&runtime);
    let oidc = tosh_server::Oidc::new(provider.issuer.clone(), "tosh".into(), None).unwrap();
    let store = tosh_server::Store::new(dir.join("server")).unwrap();
    let (listener, server) = bind(&runtime);
    serve(&runtime, listener, tosh_server::router(store, Some(oidc)));

    let asha = Device::new(&dir, &provider, &server, "asha");
    let ben = Device::new(&dir, &provider, &server, "ben");
    let group = |id: &str, parent: Option<&str>| Folder {
        id: id.into(),
        project_id: "work".into(),
        parent_id: parent.map(Into::into),
        name: id.into(),
        ..Default::default()
    };
    asha.update(|d| {
        d.upsert_project(Project {
            id: "work".into(),
            name: "Work".into(),
        });
        d.upsert_folder(group("servers", None));
        d.upsert_folder(group("databases", Some("servers")));
        d.upsert_host(host("web", "servers"));
        d.upsert_host(host("db", "databases"));
    })
    .unwrap();

    let person = tosh_sync::find_person(&asha.slot, &asha.sync, "Ben@example.com").unwrap();
    assert_eq!(person.name, "ben");
    tosh_sync::share(&asha.slot, &asha.sync, Root::Folder, "servers", &person, false).unwrap();
    ben.sync();
    assert_eq!(ben.labels(), ["web", "db"]);
    assert!(ben.data().projects.iter().any(|p| p.name == "Shared with me"));

    // View only: nothing shared can be changed, other things can.
    assert!(ben.update(|d| d.delete_host("web")).is_err());
    assert!(ben.update(|d| d.delete_folder("databases")).is_err());
    assert!(ben.update(|d| d.trust("secret.example.com", 22, "SHA256:x")).is_ok());

    asha.update(|d| d.upsert_host(host("cache", "databases"))).unwrap();
    asha.sync();
    ben.sync();
    assert_eq!(ben.labels(), ["web", "db", "cache"]);

    tosh_sync::share(&asha.slot, &asha.sync, Root::Folder, "servers", &person, true).unwrap();
    ben.sync();
    ben.update(|d| d.delete_host("web")).unwrap();
    ben.sync();
    asha.sync();
    assert_eq!(asha.labels(), ["db", "cache"]);

    let held = std::fs::read_dir(dir.join("server/shares")).unwrap();
    for share in held {
        let text = std::fs::read_to_string(share.unwrap().path().join("doc.json")).unwrap_or_default();
        assert!(!text.contains("hunter2") && !text.contains("secret.example.com"));
    }

    let id = asha.data().shares[0].id.clone();
    let members = tosh_sync::members(&asha.slot, &asha.sync, &id).unwrap();
    assert_eq!(members.len(), 1);
    tosh_sync::remove_member(&asha.slot, &asha.sync, &id, &members[0].account).unwrap();
    ben.sync();
    assert!(ben.labels().is_empty() && ben.data().shares.is_empty());
    assert!(!ben.data().projects.iter().any(|p| p.name == "Shared with me"));
    // The owner keeps everything.
    assert_eq!(asha.labels(), ["db", "cache"]);
    assert!(asha.data().shares.is_empty());

    std::fs::remove_dir_all(dir).unwrap();
}
