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
use keel_core::{Auth, Contact, Data, Folder, Host, Project, Root, SshKey, Vault, new_id};
use keel_sync::{Credential, Error, Session, begin_sign_in};
use rsa::pkcs1::EncodeRsaPrivateKey;
use sha2::{Digest, Sha256};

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
    /// Whether tokens stop carrying an email address.
    no_email: AtomicBool,
}

impl Provider {
    fn tokens(&self, person: &str) -> String {
        let n = self.issued.fetch_add(1, Ordering::SeqCst);
        let mut claims = serde_json::json!({
            "iss": self.issuer,
            "aud": *self.audience.lock().unwrap(),
            "sub": format!("id-{person}"),
            "preferred_username": person,
            "email": format!("{person}@example.com"),
            "groups": ["keel-users"],
            "exp": std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_secs() + 600,
        });
        if self.no_email.load(Ordering::SeqCst) {
            claims.as_object_mut().unwrap().remove("email");
        }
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
        audience: Mutex::new("keel".into()),
        no_email: AtomicBool::new(false),
    });
    let token = Arc::clone(&provider);
    let app = Router::new()
        .route(
            "/.well-known/openid-configuration",
            get(move || async move { discovery }),
        )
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
    let host = redirect
        .strip_prefix("http://")
        .unwrap()
        .split('/')
        .next()
        .unwrap()
        .to_string();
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
        assert!(visit("code=forged&state=wrong".into()).contains("Not a Keel sign-in"));
        assert!(visit(format!("code=the-code&state={state}")).contains("Signed in"));
    });
    let session = login.finish(Duration::from_secs(10), &AtomicBool::new(false)).unwrap();
    browser.join().unwrap();
    session
}

#[test]
fn an_account_signs_in_syncs_and_can_be_cut_off() {
    let dir = std::env::temp_dir().join(format!("keel-signin-{}", new_id()));
    std::fs::create_dir_all(&dir).unwrap();
    let runtime = tokio::runtime::Runtime::new().unwrap();
    let provider = provider(&runtime);

    let start = |group: &str| {
        let oidc = keel_server::Oidc::new(provider.issuer.clone(), "keel".into(), Some(group.into())).unwrap();
        let store = keel_server::Store::new(dir.join("server")).unwrap();
        let (listener, url) = bind(&runtime);
        serve(&runtime, listener, keel_server::router(store, Some(oidc)));
        url
    };
    let server = start("keel-users");

    let path = |name: &str| dir.join(name);
    let (vault, _) = Vault::create(&path("vault.json"), "a long password").unwrap();
    let slot = Mutex::new(Some(vault));
    let mut session = sign_in(&provider, &server);
    assert_eq!(session.name, "asha");

    // A sign-in is never sent to a different server.
    let other = start("admins");
    let elsewhere = keel_sync::connect(
        &slot,
        &path("x.json"),
        &other,
        Credential::Account(&mut session),
        None,
        false,
    );
    assert!(elsewhere.is_err());

    let sync = path("sync.json");
    assert!(!keel_sync::has_vault(&server, Credential::Account(&mut session)).unwrap());
    keel_sync::connect(&slot, &sync, &server, Credential::Account(&mut session), None, false).unwrap();
    // Each sync refreshes, so the replaced refresh token must have been saved.
    keel_sync::sync(&slot, &sync).unwrap();
    keel_sync::sync(&slot, &sync).unwrap();
    let status = keel_sync::status(&slot, &sync).unwrap().unwrap();
    assert_eq!(status.account.as_deref(), Some("asha"));
    assert!(!std::fs::read_to_string(&sync).unwrap().contains("refresh-"));
    let accounts = keel_server::Store::new(dir.join("server")).unwrap().accounts().unwrap();
    assert_eq!(accounts.len(), 1);
    assert_eq!(accounts[0].1, "asha");

    let refused = |server: &str| {
        let mut session = sign_in(&provider, server);
        keel_sync::connect(
            &slot,
            &path("y.json"),
            server,
            Credential::Account(&mut session),
            None,
            false,
        )
        .unwrap_err()
        .to_string()
    };
    assert!(refused(&other).contains("not allowed"), "outside the group");
    *provider.audience.lock().unwrap() = "another-app".into();
    assert!(refused(&server).contains("did not accept"), "token for another app");
    *provider.audience.lock().unwrap() = "keel".into();

    // Revoked at the provider: the next sync stops and asks for a new sign-in,
    // which keeps the sync history.
    provider.refresh.lock().unwrap().clear();
    assert!(matches!(keel_sync::sync(&slot, &sync), Err(Error::SignInAgain)));
    keel_sync::sign_in_again(&slot, &sync, sign_in(&provider, &server)).unwrap();
    keel_sync::sync(&slot, &sync).unwrap();

    // A new device is told there is a vault to unlock.
    assert!(keel_sync::has_vault(&server, Credential::Account(&mut sign_in(&provider, &server))).unwrap());

    // Signing out leaves nothing behind on this device.
    keel_sync::sign_out(&slot, &path("vault.json"), &sync).unwrap();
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
        keel_sync::connect(&slot, &sync, server, Credential::Account(&mut session), None, false).unwrap();
        let device = Self { slot, sync };
        // As the app does straight after unlocking; this publishes the person's key.
        device.sync();
        device
    }

    fn sync(&self) {
        keel_sync::sync(&self.slot, &self.sync).unwrap();
    }

    /// Accepts every share waiting, as the user would.
    fn accept(&self) {
        let pending = keel_sync::sync(&self.slot, &self.sync).unwrap().pending;
        for invite in pending {
            keel_sync::accept(&self.slot, &self.sync, &invite.id, invite.revision).unwrap();
        }
    }

    fn data(&self) -> Data {
        self.slot.lock().unwrap().as_ref().unwrap().data().clone()
    }

    fn update(&self, change: impl FnOnce(&mut Data)) -> Result<(), keel_core::Error> {
        self.slot.lock().unwrap().as_mut().unwrap().update(|d| {
            change(d);
            Ok(())
        })
    }

    fn labels(&self) -> Vec<String> {
        self.data().hosts.iter().map(|h| h.label.clone()).collect()
    }
}

/// Each keeps the other's keys, as an invite code would leave them.
fn introduce(owner: &Device, member: &Device) {
    let person = |device: &Device| {
        device.sync();
        let identity = device.data().identity.unwrap();
        (identity.public_key().unwrap(), identity.signing_public().unwrap())
    };
    let pin = |holder: &Device, about: &Device, email: &str| {
        let (encryption, signing) = person(about);
        let found = keel_sync::find_person(&holder.slot, &holder.sync, email).unwrap();
        holder
            .update(|d| {
                d.pin(Contact {
                    email: email.into(),
                    account: found.account.clone(),
                    encryption: encryption.clone(),
                    signing: signing.clone(),
                })
            })
            .unwrap();
        holder.sync();
    };
    pin(owner, member, "ben@example.com");
    pin(member, owner, "asha@example.com");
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
fn a_group_is_shared_followed_and_withdrawn() {
    let dir = std::env::temp_dir().join(format!("keel-share-{}", new_id()));
    std::fs::create_dir_all(&dir).unwrap();
    let runtime = tokio::runtime::Runtime::new().unwrap();
    let provider = provider(&runtime);
    let oidc = keel_server::Oidc::new(provider.issuer.clone(), "keel".into(), None).unwrap();
    let store = keel_server::Store::new(dir.join("server")).unwrap();
    let (listener, server) = bind(&runtime);
    serve(&runtime, listener, keel_server::router(store, Some(oidc)));

    let asha = Device::new(&dir, &provider, &server, "asha");
    let ben = Device::new(&dir, &provider, &server, "ben");
    introduce(&asha, &ben);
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

    let person = keel_sync::find_person(&asha.slot, &asha.sync, "Ben@example.com").unwrap();
    assert_eq!(person.name, "ben");
    keel_sync::share(&asha.slot, &asha.sync, Root::Folder, "servers", &person).unwrap();

    // Nothing arrives until it is accepted; what it holds can be seen first.
    let pending = keel_sync::sync(&ben.slot, &ben.sync).unwrap().pending;
    assert!(ben.labels().is_empty() && ben.data().shares.is_empty() && ben.data().projects.is_empty());
    let [invite] = pending.as_slice() else {
        panic!("one share is waiting")
    };
    assert_eq!(invite.owner, "asha@example.com");
    assert_eq!(invite.folders, ["servers", "databases"]);
    let hosts: Vec<_> = invite.hosts.iter().map(|h| h.label.as_str()).collect();
    assert_eq!(hosts, ["web", "db"]);

    // What changed since it was looked at is not accepted unseen.
    asha.update(|d| d.upsert_host(host("late", "servers"))).unwrap();
    asha.sync();
    assert!(keel_sync::accept(&ben.slot, &ben.sync, &invite.id, invite.revision).is_err());
    assert!(ben.labels().is_empty());
    asha.update(|d| d.delete_host("late")).unwrap();
    asha.sync();

    ben.accept();
    assert_eq!(ben.labels(), ["web", "db"]);
    assert!(ben.data().projects.iter().any(|p| p.name == "Shared with me"));

    assert!(
        ben.data().hosts.iter().all(|h| h.auth == Auth::Inherit),
        "no password came with it"
    );

    // Ben's changes are his alone; Asha's still reach what he has not changed.
    ben.update(|d| {
        d.hosts[0].label = "bens web".into();
        d.delete_host("db");
    })
    .unwrap();
    ben.sync();
    asha.sync();
    assert_eq!(asha.labels(), ["web", "db"]);
    asha.update(|d| {
        d.upsert_host(host("cache", "databases"));
        d.hosts[0].username = "deploy".into();
    })
    .unwrap();
    asha.sync();
    ben.sync();
    assert_eq!(ben.labels(), ["bens web", "cache"]);
    assert_eq!(ben.data().hosts[0].username, "deploy");

    // Ben's password is not sent to a new address until he allows it.
    ben.update(|d| {
        d.hosts[0].auth = Auth::Password {
            password: "bens-own".into(),
        }
    })
    .unwrap();
    asha.update(|d| d.hosts[0].address = "moved.example.com".into())
        .unwrap();
    asha.sync();
    ben.sync();
    let data = ben.data();
    assert_eq!(data.hosts[0].address, "moved.example.com");
    assert!(data.effective(&data.hosts[0]).auth == Auth::Auto);
    assert!(data.withheld(&data.hosts[0]).is_some());

    // The server takes no write from a member, whatever their app does.
    {
        let id = asha.data().shares[0].id.clone();
        let doc = dir.join("server/shares").join(&id).join("doc.json");
        let before = std::fs::read(&doc).unwrap();
        ben.sync();
        assert_eq!(std::fs::read(&doc).unwrap(), before);
    }

    let held = std::fs::read_dir(dir.join("server/shares")).unwrap();
    for share in held {
        let text = std::fs::read_to_string(share.unwrap().path().join("doc.json")).unwrap_or_default();
        assert!(!text.contains("hunter2") && !text.contains("example.com"));
    }

    let id = asha.data().shares[0].id.clone();
    let members = keel_sync::members(&asha.slot, &asha.sync, &id).unwrap();
    assert_eq!(members.len(), 1);
    keel_sync::remove_member(&asha.slot, &asha.sync, &id, &members[0].account).unwrap();
    ben.sync();
    assert!(ben.labels().is_empty() && ben.data().shares.is_empty());
    assert!(!ben.data().projects.iter().any(|p| p.name == "Shared with me"));
    // The owner keeps everything.
    assert_eq!(asha.labels(), ["web", "db", "cache"]);
    assert!(asha.data().shares.is_empty());

    std::fs::remove_dir_all(dir).unwrap();
}

#[test]
fn a_share_cannot_claim_our_items_and_a_bad_one_does_not_hold_back_the_rest() {
    let dir = std::env::temp_dir().join(format!("keel-claim-{}", new_id()));
    std::fs::create_dir_all(&dir).unwrap();
    let runtime = tokio::runtime::Runtime::new().unwrap();
    let provider = provider(&runtime);
    let oidc = keel_server::Oidc::new(provider.issuer.clone(), "keel".into(), None).unwrap();
    let store = keel_server::Store::new(dir.join("server")).unwrap();
    let (listener, server) = bind(&runtime);
    serve(&runtime, listener, keel_server::router(store, Some(oidc)));

    let asha = Device::new(&dir, &provider, &server, "asha");
    let ben = Device::new(&dir, &provider, &server, "ben");
    introduce(&asha, &ben);
    let project = || Project {
        id: "work".into(),
        name: "Work".into(),
    };
    let group = |id: &str| Folder {
        id: id.into(),
        project_id: "work".into(),
        name: id.into(),
        ..Default::default()
    };
    ben.update(|d| {
        d.upsert_project(project());
        d.upsert_folder(group("own"));
        let mut mine = host("bens", "own");
        mine.auth = Auth::Password {
            password: "bens-password".into(),
        };
        d.upsert_host(mine);
    })
    .unwrap();
    ben.sync();

    // Asha has learnt the ID of one of Ben's groups and shares under it.
    asha.update(|d| {
        d.upsert_project(project());
        d.upsert_folder(group("own"));
        d.upsert_folder(group("first"));
        d.upsert_folder(group("second"));
        d.upsert_host(host("web", "first"));
        d.upsert_host(host("db", "second"));
    })
    .unwrap();
    let person = keel_sync::find_person(&asha.slot, &asha.sync, "ben@example.com").unwrap();
    let share = |root: &str| keel_sync::share(&asha.slot, &asha.sync, Root::Folder, root, &person).unwrap();
    let outcome = |device: &Device| keel_sync::sync(&device.slot, &device.sync).unwrap();
    share("own");
    for _ in 0..2 {
        let refused = outcome(&ben);
        assert_eq!((refused.problems.len(), refused.unsynced.len()), (1, 0));
    }
    asha.sync();
    assert_eq!(ben.labels(), ["bens"]);
    assert!(ben.data().shares.is_empty());
    assert_eq!(asha.labels(), ["web", "db"], "nothing of Ben's reached Asha");

    // One refused share does not stop another arriving, nor does a damaged one.
    share("first");
    assert_eq!(outcome(&ben).problems.len(), 1);
    ben.accept();
    assert_eq!(ben.labels(), ["bens", "web"]);
    let first = ben.data().shares[0].id.clone();
    let doc = dir.join("server/shares").join(&first).join("doc.json");
    let good = std::fs::read(&doc).unwrap();
    std::fs::write(&doc, r#"{"revision":99,"doc":"damaged"}"#).unwrap();
    share("second");
    ben.accept();
    let failed = outcome(&ben);
    assert_eq!((failed.problems.len(), failed.unsynced.len()), (2, 1));
    assert_eq!(ben.labels(), ["bens", "web", "db"]);
    std::fs::write(&doc, good).unwrap();

    // Ben's second device, which gets the shares with his vault, accepts them.
    let slot = Mutex::new(None);
    let sync = dir.join("laptop-sync.json");
    *provider.person.lock().unwrap() = "ben".into();
    let mut session = sign_in(&provider, &server);
    let vault = keel_sync::restore(
        &dir.join("laptop.json"),
        &sync,
        &server,
        Credential::Account(&mut session),
        "a long password",
    )
    .unwrap();
    *slot.lock().unwrap() = Some(vault);
    let laptop = Device { slot, sync };
    let restored = outcome(&laptop);
    assert_eq!(restored.problems.len(), 1, "only the refused one");
    assert!(restored.pending.is_empty(), "accepted on his other device");
    assert_eq!(laptop.data().shares.len(), 2);

    // Ben deletes his copy of a shared group, keeping its host, and is added again.
    ben.update(|d| d.delete_folder("first")).unwrap();
    ben.sync();
    assert_eq!(ben.data().shares.len(), 1);
    share("first");
    assert_eq!(outcome(&ben).problems.len(), 1, "only the refused one");
    ben.accept();
    assert_eq!(ben.data().shares.len(), 2);
    assert_eq!(ben.labels().iter().filter(|l| *l == "web").count(), 2);

    std::fs::remove_dir_all(dir).unwrap();
}

#[test]
fn what_an_update_was_refused_is_never_taken_for_the_shares_own() {
    let dir = std::env::temp_dir().join(format!("keel-refused-{}", new_id()));
    std::fs::create_dir_all(&dir).unwrap();
    let runtime = tokio::runtime::Runtime::new().unwrap();
    let provider = provider(&runtime);
    let oidc = keel_server::Oidc::new(provider.issuer.clone(), "keel".into(), None).unwrap();
    let store = keel_server::Store::new(dir.join("server")).unwrap();
    let (listener, server) = bind(&runtime);
    serve(&runtime, listener, keel_server::router(store, Some(oidc)));

    let asha = Device::new(&dir, &provider, &server, "asha");
    let ben = Device::new(&dir, &provider, &server, "ben");
    introduce(&asha, &ben);
    let project = || Project {
        id: "work".into(),
        name: "Work".into(),
    };
    let group = |id: &str, parent: Option<&str>| Folder {
        id: id.into(),
        project_id: "work".into(),
        parent_id: parent.map(Into::into),
        name: id.into(),
        ..Default::default()
    };
    ben.update(|d| {
        d.upsert_project(project());
        d.upsert_folder(group("own", None));
    })
    .unwrap();
    ben.sync();
    asha.update(|d| {
        d.upsert_project(project());
        d.upsert_folder(group("x", None));
    })
    .unwrap();
    let person = keel_sync::find_person(&asha.slot, &asha.sync, "ben@example.com").unwrap();
    keel_sync::share(&asha.slot, &asha.sync, Root::Folder, "x", &person).unwrap();
    ben.accept();

    // A later update names Ben's group, then the share ends.
    asha.update(|d| d.upsert_folder(group("own", Some("x")))).unwrap();
    asha.sync();
    ben.sync();
    let id = asha.data().shares[0].id.clone();
    keel_sync::leave(&asha.slot, &asha.sync, &id).unwrap();
    ben.sync();
    let held: Vec<_> = ben.data().folders.iter().map(|f| f.id.clone()).collect();
    assert_eq!(held, ["own"], "Ben's group keeps its ID");

    // A host moved between two shares is not deleted by a member who sees the
    // arrival before the departure.
    asha.update(|d| {
        d.upsert_folder(group("y", None));
        d.upsert_folder(group("z", None));
        d.upsert_host(host("web", "y"));
    })
    .unwrap();
    for root in ["y", "z"] {
        keel_sync::share(&asha.slot, &asha.sync, Root::Folder, root, &person).unwrap();
    }
    ben.accept();
    for (from, to) in [("y", "z"), ("z", "y")] {
        asha.update(|d| d.move_host("web", Some(to.into()), None).unwrap())
            .unwrap();
        asha.sync();
        ben.sync();
        ben.sync();
        asha.sync();
        assert_eq!(asha.labels(), ["web"], "moved from {from}");
        assert_eq!(ben.labels(), ["web"], "moved from {from}");
    }

    std::fs::remove_dir_all(dir).unwrap();
}

#[test]
fn a_members_own_key_stays_theirs() {
    let dir = std::env::temp_dir().join(format!("keel-ownkey-{}", new_id()));
    std::fs::create_dir_all(&dir).unwrap();
    let runtime = tokio::runtime::Runtime::new().unwrap();
    let provider = provider(&runtime);
    let oidc = keel_server::Oidc::new(provider.issuer.clone(), "keel".into(), None).unwrap();
    let store = keel_server::Store::new(dir.join("server")).unwrap();
    let (listener, server) = bind(&runtime);
    serve(&runtime, listener, keel_server::router(store, Some(oidc)));

    let asha = Device::new(&dir, &provider, &server, "asha");
    let ben = Device::new(&dir, &provider, &server, "ben");
    introduce(&asha, &ben);
    asha.update(|d| {
        d.upsert_project(Project {
            id: "work".into(),
            name: "Work".into(),
        });
        d.upsert_folder(Folder {
            id: "servers".into(),
            project_id: "work".into(),
            name: "servers".into(),
            ..Default::default()
        });
        d.upsert_host(host("web", "servers"));
    })
    .unwrap();
    let person = keel_sync::find_person(&asha.slot, &asha.sync, "ben@example.com").unwrap();
    keel_sync::share(&asha.slot, &asha.sync, Root::Folder, "servers", &person).unwrap();
    ben.accept();

    let mine = Auth::Key {
        key_id: "bens-key".into(),
    };
    ben.update(|d| {
        d.keys.push(SshKey {
            id: "bens-key".into(),
            name: "Ben's".into(),
            private_key: "private".into(),
            passphrase: None,
            public_key: "public".into(),
            origin: Vec::new(),
        });
        d.hosts[0].auth = mine.clone();
    })
    .unwrap();
    ben.sync();
    asha.sync();
    assert!(asha.data().keys.is_empty(), "nothing of Ben's reached Asha");
    assert!(matches!(asha.data().hosts[0].auth, Auth::Password { .. }));

    asha.update(|d| d.hosts[0].label = "renamed".into()).unwrap();
    asha.sync();
    ben.sync();
    assert_eq!(ben.labels(), ["renamed"]);
    assert!(ben.data().hosts[0].auth == mine);

    let id = asha.data().shares[0].id.clone();
    keel_sync::leave(&asha.slot, &asha.sync, &id).unwrap();
    ben.sync();
    assert!(ben.labels().is_empty());
    assert!(ben.data().keys.iter().any(|k| k.id == "bens-key"));

    std::fs::remove_dir_all(dir).unwrap();
}

#[test]
fn a_declined_share_is_not_offered_again_on_any_device() {
    let dir = std::env::temp_dir().join(format!("keel-decline-{}", new_id()));
    std::fs::create_dir_all(&dir).unwrap();
    let runtime = tokio::runtime::Runtime::new().unwrap();
    let provider = provider(&runtime);
    let oidc = keel_server::Oidc::new(provider.issuer.clone(), "keel".into(), None).unwrap();
    let store = keel_server::Store::new(dir.join("server")).unwrap();
    let (listener, server) = bind(&runtime);
    serve(&runtime, listener, keel_server::router(store, Some(oidc)));

    let asha = Device::new(&dir, &provider, &server, "asha");
    let ben = Device::new(&dir, &provider, &server, "ben");
    introduce(&asha, &ben);
    asha.update(|d| {
        d.upsert_project(Project {
            id: "work".into(),
            name: "Work".into(),
        });
        d.upsert_folder(Folder {
            id: "servers".into(),
            project_id: "work".into(),
            name: "servers".into(),
            ..Default::default()
        });
        d.upsert_host(host("web", "servers"));
    })
    .unwrap();
    let person = keel_sync::find_person(&asha.slot, &asha.sync, "ben@example.com").unwrap();
    let share = || keel_sync::share(&asha.slot, &asha.sync, Root::Folder, "servers", &person).unwrap();
    share();

    // Ben's second device sees it waiting too.
    let sync = dir.join("laptop-sync.json");
    *provider.person.lock().unwrap() = "ben".into();
    let mut session = sign_in(&provider, &server);
    let vault = keel_sync::restore(
        &dir.join("laptop.json"),
        &sync,
        &server,
        Credential::Account(&mut session),
        "a long password",
    )
    .unwrap();
    let laptop = Device {
        slot: Mutex::new(Some(vault)),
        sync,
    };
    let pending = |device: &Device| keel_sync::sync(&device.slot, &device.sync).unwrap().pending;
    assert_eq!((pending(&ben).len(), pending(&laptop).len()), (1, 1));

    let id = pending(&ben)[0].id.clone();
    keel_sync::decline(&ben.slot, &ben.sync, &id).unwrap();
    // Declining again, say from a screen not yet refreshed, is harmless.
    keel_sync::decline(&laptop.slot, &laptop.sync, &id).unwrap();
    for device in [&ben, &laptop] {
        assert!(pending(device).is_empty());
        assert!(device.labels().is_empty() && device.data().shares.is_empty());
    }
    asha.sync();
    assert_eq!(asha.labels(), ["web"]);
    assert!(keel_sync::members(&asha.slot, &asha.sync, &id).unwrap().is_empty());

    // Sharing it again asks again.
    share();
    assert_eq!(pending(&laptop).len(), 1);

    std::fs::remove_dir_all(dir).unwrap();
}

#[test]
fn shares_that_cannot_be_sent_for_want_of_an_email_count_as_unsynced() {
    let dir = std::env::temp_dir().join(format!("keel-noemail-{}", new_id()));
    std::fs::create_dir_all(&dir).unwrap();
    let runtime = tokio::runtime::Runtime::new().unwrap();
    let provider = provider(&runtime);
    let oidc = keel_server::Oidc::new(provider.issuer.clone(), "keel".into(), None).unwrap();
    let store = keel_server::Store::new(dir.join("server")).unwrap();
    let (listener, server) = bind(&runtime);
    serve(&runtime, listener, keel_server::router(store, Some(oidc)));

    let asha = Device::new(&dir, &provider, &server, "asha");
    let ben = Device::new(&dir, &provider, &server, "ben");
    introduce(&asha, &ben);
    let outcome = |who: &Device| {
        *provider.person.lock().unwrap() = "asha".into();
        keel_sync::sync(&who.slot, &who.sync).unwrap()
    };

    // With nothing shared, there is nothing to lose.
    provider.no_email.store(true, Ordering::SeqCst);
    assert!(outcome(&asha).unsynced.is_empty());

    provider.no_email.store(false, Ordering::SeqCst);
    asha.update(|d| {
        d.upsert_project(Project {
            id: "work".into(),
            name: "Work".into(),
        });
        d.upsert_folder(Folder {
            id: "servers".into(),
            project_id: "work".into(),
            name: "servers".into(),
            ..Default::default()
        });
    })
    .unwrap();
    let person = keel_sync::find_person(&asha.slot, &asha.sync, "ben@example.com").unwrap();
    keel_sync::share(&asha.slot, &asha.sync, Root::Folder, "servers", &person).unwrap();

    provider.no_email.store(true, Ordering::SeqCst);
    let outcome = outcome(&asha);
    assert!(
        outcome.unsynced.iter().any(|p| p.contains("verified email")),
        "{:?}",
        outcome.unsynced
    );
    assert_eq!(outcome.problems, outcome.unsynced);

    std::fs::remove_dir_all(dir).unwrap();
}

#[test]
fn an_invite_code_gives_its_share_at_once() {
    let dir = std::env::temp_dir().join(format!("keel-code-{}", new_id()));
    std::fs::create_dir_all(&dir).unwrap();
    let runtime = tokio::runtime::Runtime::new().unwrap();
    let provider = provider(&runtime);
    let oidc = keel_server::Oidc::new(provider.issuer.clone(), "keel".into(), None).unwrap();
    let store = keel_server::Store::new(dir.join("server")).unwrap();
    let (listener, server) = bind(&runtime);
    serve(&runtime, listener, keel_server::router(store, Some(oidc)));
    let asha = Device::new(&dir, &provider, &server, "asha");
    asha.update(|d| {
        d.upsert_project(Project {
            id: "work".into(),
            name: "Work".into(),
        });
        d.upsert_folder(Folder {
            id: "servers".into(),
            project_id: "work".into(),
            name: "servers".into(),
            ..Default::default()
        });
        d.upsert_host(host("web", "servers"));
    })
    .unwrap();
    let outcome = |device: &Device| keel_sync::sync(&device.slot, &device.sync).unwrap();
    let invite = |email: &str| keel_sync::invite(&asha.slot, &asha.sync, Root::Folder, "servers", email);

    // A code no one uses, once withdrawn, leaves nothing shared.
    invite("nobody@example.com").unwrap();
    let id = asha.data().codes[0].id.clone();
    keel_sync::cancel_invite(&asha.slot, &asha.sync, &id).unwrap();
    assert!(asha.data().codes.is_empty() && asha.data().shares.is_empty());

    // Made before the other person has ever signed in.
    assert!(invite("asha@example.com").is_err());
    let code = invite("Ben@example.com").unwrap();
    let ben = Device::new(&dir, &provider, &server, "ben");
    let cara = Device::new(&dir, &provider, &server, "cara");
    assert!(
        keel_sync::redeem(&cara.slot, &cara.sync, &code).is_err(),
        "it is not for her"
    );

    // The owner does nothing further, and Ben is asked nothing.
    assert_eq!(
        keel_sync::redeem(&ben.slot, &ben.sync, &code).unwrap(),
        "asha@example.com"
    );
    assert_eq!(ben.labels(), ["web"]);
    let after = outcome(&ben);
    assert!(
        after.pending.is_empty() && after.problems.is_empty(),
        "{:?}",
        after.problems
    );
    assert!(
        keel_sync::redeem(&ben.slot, &ben.sync, &code).is_err(),
        "a code works once"
    );

    // The owner learns Ben's keys whenever she next syncs.
    assert!(outcome(&asha).problems.is_empty());
    assert!(asha.data().codes.is_empty());
    let signing = ben.data().identity.unwrap().signing_public().unwrap();
    assert_eq!(asha.data().contact("ben@example.com").unwrap().signing, signing);

    // Ben's key reaches Asha, signed by him.
    let share = asha.data().shares[0].id.clone();
    let members = keel_sync::members(&asha.slot, &asha.sync, &share).unwrap();
    let public = ben.data().identity.unwrap().ssh_public().unwrap().to_string();
    assert_eq!(members[0].public_key, Some(public.clone()));

    // Removed and invited again, his key is sent again. Another code keeps the
    // share going meanwhile.
    let invite = |email: &str| keel_sync::invite(&asha.slot, &asha.sync, Root::Folder, "servers", email).unwrap();
    invite("cara@example.com");
    keel_sync::remove_member(&asha.slot, &asha.sync, &share, &members[0].account).unwrap();
    keel_sync::redeem(&ben.slot, &ben.sync, &invite("ben@example.com")).unwrap();
    asha.sync();
    let members = keel_sync::members(&asha.slot, &asha.sync, &share).unwrap();
    assert_eq!(members[0].public_key, Some(public.clone()));

    asha.update(|d| d.upsert_host(host("late", "servers"))).unwrap();
    asha.sync();
    ben.sync();
    assert_eq!(ben.labels(), ["web", "late"]);

    // An owner signing with another key than the code gave is refused.
    let other = cara.data().identity.unwrap().signing_public().unwrap();
    ben.update(|d| {
        let mut owner = d.contact("asha@example.com").unwrap().clone();
        owner.signing = other.clone();
        d.pin(owner);
    })
    .unwrap();
    asha.update(|d| d.upsert_host(host("later", "servers"))).unwrap();
    asha.sync();
    let refused = outcome(&ben);
    assert!(refused.problems[0].contains("not signed"), "{:?}", refused.problems);
    assert_eq!(ben.labels(), ["web", "late"]);

    std::fs::remove_dir_all(dir).unwrap();
}

#[test]
fn a_code_claiming_to_be_someone_else_is_refused() {
    let dir = std::env::temp_dir().join(format!("keel-claim-{}", new_id()));
    std::fs::create_dir_all(&dir).unwrap();
    let runtime = tokio::runtime::Runtime::new().unwrap();
    let provider = provider(&runtime);
    let oidc = keel_server::Oidc::new(provider.issuer.clone(), "keel".into(), None).unwrap();
    let store = keel_server::Store::new(dir.join("server")).unwrap();
    let (listener, server) = bind(&runtime);
    serve(&runtime, listener, keel_server::router(store, Some(oidc)));
    let _asha = Device::new(&dir, &provider, &server, "asha");
    let ben = Device::new(&dir, &provider, &server, "ben");
    let mallory = Device::new(&dir, &provider, &server, "mallory");

    // Mallory's own share and code, with Asha's email written in the parcel.
    let identity = mallory.data().identity.unwrap();
    let link = keel_core::Link::new(new_id(), Root::Folder, "g".into(), String::new());
    let (code, text) = keel_core::Code::new("ben@example.com", (&link.id, "g"), 4_000_000_000).unwrap();
    let tokens: serde_json::Value = serde_json::from_str(&provider.tokens("mallory")).unwrap();
    let post = |path: &str, body: serde_json::Value| {
        ureq::post(format!("{server}{path}"))
            .header(
                "authorization",
                format!("Bearer {}", tokens["access_token"].as_str().unwrap()),
            )
            .header("content-type", "application/json")
            .send(body.to_string())
            .unwrap();
    };
    let sealed_key = link.key_for(&identity.public_key().unwrap()).unwrap();
    post(
        "/v1/shares",
        serde_json::json!({ "id": link.id, "sealed_key": sealed_key, "doc": "x" }),
    );
    let parcel = code.parcel(&identity, "asha@example.com", &link).unwrap();
    post(
        "/v1/invites",
        serde_json::json!({ "id": code.id, "share": link.id, "email": "ben@example.com", "parcel": parcel }),
    );

    let refused = keel_sync::redeem(&ben.slot, &ben.sync, &text).unwrap_err().to_string();
    assert!(refused.contains("does not come from"), "{refused}");
    assert!(ben.data().contacts.is_empty() && ben.data().shares.is_empty());

    std::fs::remove_dir_all(dir).unwrap();
}
