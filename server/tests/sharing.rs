//! Who may do what with a share, against a stand-in OpenID Connect provider.

use std::sync::atomic::{AtomicU32, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use axum::Router;
use axum::routing::get;
use jsonwebtoken::jwk::Jwk;
use jsonwebtoken::{Algorithm, EncodingKey, Header, encode};
use keel_server::{Oidc, Store, router};
use rsa::pkcs1::EncodeRsaPrivateKey;
use serde_json::{Value, json};

struct Fixture {
    _runtime: tokio::runtime::Runtime,
    server: String,
    issuer: String,
    key: EncodingKey,
    dir: std::path::PathBuf,
}

impl Fixture {
    fn new() -> Self {
        Self::with(|oidc| oidc)
    }

    fn with(configure: impl FnOnce(Oidc) -> Oidc) -> Self {
        let private = rsa::PrivateKey::new(&mut rand::rng(), 2048).unwrap();
        let key = EncodingKey::from_rsa_der(private.to_pkcs1_der().unwrap().as_bytes());
        let mut jwk = Jwk::from_encoding_key(&key, Algorithm::RS256).unwrap();
        jwk.common.key_id = Some("k1".into());
        let keys = json!({ "keys": [jwk] }).to_string();

        let runtime = tokio::runtime::Runtime::new().unwrap();
        let bind = || {
            let listener = runtime.block_on(tokio::net::TcpListener::bind("127.0.0.1:0")).unwrap();
            let url = format!("http://{}", listener.local_addr().unwrap());
            (listener, url)
        };
        let serve = |listener, app: Router| {
            runtime.spawn(async move { axum::serve(listener, app).await.unwrap() });
        };

        let (listener, issuer) = bind();
        let discovery = json!({ "jwks_uri": format!("{issuer}/keys") }).to_string();
        serve(
            listener,
            Router::new()
                .route(
                    "/.well-known/openid-configuration",
                    get(move || async move { discovery }),
                )
                .route("/keys", get(move || async move { keys })),
        );

        static STARTED: AtomicU32 = AtomicU32::new(0);
        let nanos = SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_nanos();
        let unique = format!("{nanos}-{}", STARTED.fetch_add(1, Ordering::Relaxed));
        let dir = std::env::temp_dir().join(format!("keel-sharing-{}-{unique}", std::process::id()));
        let (listener, server) = bind();
        let oidc = Oidc::new(issuer.clone(), "keel".into(), None).unwrap();
        serve(listener, router(Store::new(&dir).unwrap(), Some(configure(oidc))));
        Self {
            _runtime: runtime,
            server,
            issuer,
            key,
            dir,
        }
    }

    fn token(&self, subject: &str, email: Option<&str>) -> String {
        self.token_verified(subject, email, false.into())
    }

    fn token_verified(&self, subject: &str, email: Option<&str>, verified: Value) -> String {
        let mut claims = json!({
            "iss": self.issuer,
            "aud": "keel",
            "sub": subject,
            "preferred_username": subject,
            "email_verified": verified,
            "exp": SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_secs() + 600,
        });
        if let Some(email) = email {
            claims["email"] = email.into();
        }
        let mut header = Header::new(Algorithm::RS256);
        header.kid = Some("k1".into());
        encode(&header, &claims, &self.key).unwrap()
    }

    fn call(&self, token: &str, method: &str, path: &str, body: Option<Value>) -> (u16, Value) {
        let agent: ureq::Agent = ureq::Agent::config_builder()
            .http_status_as_error(false)
            .allow_non_standard_methods(true)
            .build()
            .into();
        let request = ureq::http::Request::builder()
            .method(method)
            .uri(format!("{}{path}", self.server))
            .header("authorization", format!("Bearer {token}"))
            .header("content-type", "application/json")
            .body(body.map(|b| b.to_string()).unwrap_or_default())
            .unwrap();
        let mut reply = agent.run(request).unwrap();
        let status = reply.status().as_u16();
        let text = reply.body_mut().read_to_string().unwrap();
        (status, serde_json::from_str(&text).unwrap_or(Value::Null))
    }

    /// Publishes a profile and returns the account id.
    fn publish(&self, token: &str, email: &str) -> String {
        let (status, _) = self.call(token, "PUT", "/v1/me", Some(json!({ "public_key": "a2V5" })));
        assert_eq!(status, 200);
        let (status, person) = self.call(token, "POST", "/v1/people", Some(json!({ "email": email })));
        assert_eq!(status, 200);
        person["account"].as_str().unwrap().into()
    }
}

#[test]
fn only_members_can_use_a_share_and_only_as_far_as_their_role() {
    let f = Fixture::new();
    let owner = f.token("owner", Some("Owner@example.com"));
    let viewer = f.token("viewer", Some("viewer@example.com"));
    let editor = f.token("editor", Some("editor@example.com"));
    let stranger = f.token("stranger", Some("stranger@example.com"));
    let owner_id = f.publish(&owner, "owner@EXAMPLE.com");
    let viewer_id = f.publish(&viewer, "viewer@example.com");
    let editor_id = f.publish(&editor, "editor@example.com");

    let id = "0123456789abcdef0123456789abcdef";
    let share = format!("/v1/shares/{id}");
    let member = |account: &str| format!("{share}/members/{account}");
    let new = json!({ "id": id, "sealed_key": "for-owner", "doc": "one" });
    assert_eq!(
        f.call(&owner, "POST", "/v1/shares", Some(new.clone())),
        (200, json!({ "revision": 1 }))
    );
    assert_eq!(f.call(&stranger, "POST", "/v1/shares", Some(new.clone())).0, 409);
    for (who, account, can_edit) in [("viewer", &viewer_id, false), ("editor", &editor_id, true)] {
        let access = json!({ "editor": can_edit, "sealed_key": format!("for-{who}") });
        assert_eq!(f.call(&owner, "PUT", &member(account), Some(access)).0, 204);
    }

    // A non-member gets the same answer as for a share that does not exist.
    let change = json!({ "base": 1, "doc": "two" });
    let access = json!({ "editor": true, "sealed_key": "x" });
    for path in [share.as_str(), "/v1/shares/ffffffffffffffffffffffffffffffff"] {
        assert_eq!(f.call(&stranger, "GET", path, None).0, 404);
        assert_eq!(f.call(&stranger, "PUT", path, Some(change.clone())).0, 404);
        assert_eq!(f.call(&stranger, "DELETE", path, None).0, 404);
        assert_eq!(f.call(&stranger, "GET", &format!("{path}/members"), None).0, 404);
        let own = format!("{path}/members/{viewer_id}");
        assert_eq!(f.call(&stranger, "PUT", &own, Some(access.clone())).0, 404);
        assert_eq!(f.call(&stranger, "DELETE", &own, None).0, 404);
    }
    assert_eq!(f.call(&stranger, "GET", "/v1/shares", None), (200, json!([])));

    // Viewers read but change nothing.
    assert_eq!(
        f.call(&viewer, "GET", &share, None),
        (200, json!({ "revision": 1, "doc": "one" }))
    );
    let listed = json!([{ "id": id, "owner": "Owner@example.com", "mine": false, "editor": false,
        "sealed_key": "for-viewer", "revision": 1 }]);
    assert_eq!(f.call(&viewer, "GET", "/v1/shares", None), (200, listed));
    assert_eq!(f.call(&viewer, "PUT", &share, Some(change.clone())).0, 403);
    assert_eq!(f.call(&viewer, "DELETE", &share, None).0, 403);
    assert_eq!(f.call(&viewer, "GET", &format!("{share}/members"), None).0, 403);
    assert_eq!(f.call(&viewer, "PUT", &member(&viewer_id), Some(access.clone())).0, 403);
    assert_eq!(f.call(&viewer, "DELETE", &member(&editor_id), None).0, 403);

    // An older app may still ask for an editor: they are a reader like any other.
    assert_eq!(f.call(&editor, "PUT", &share, Some(change.clone())).0, 403);
    assert_eq!(f.call(&editor, "GET", "/v1/shares", None).1[0]["editor"], json!(false));

    // Only the owner writes, against the latest revision.
    assert_eq!(
        f.call(&owner, "PUT", &share, Some(change.clone())),
        (200, json!({ "revision": 2 }))
    );
    assert_eq!(f.call(&owner, "PUT", &share, Some(change.clone())).0, 409);
    assert_eq!(f.call(&editor, "PUT", &member(&viewer_id), Some(access.clone())).0, 403);
    assert_eq!(f.call(&editor, "DELETE", &member(&owner_id), None).0, 403);
    assert_eq!(f.call(&editor, "DELETE", &share, None).0, 403);

    // The owner's entry is fixed.
    assert_eq!(f.call(&owner, "PUT", &member(&owner_id), Some(access.clone())).0, 403);
    assert_eq!(f.call(&owner, "DELETE", &member(&owner_id), None).0, 403);
    assert_eq!(
        f.call(&owner, "GET", &format!("{share}/members"), None)
            .1
            .as_array()
            .unwrap()
            .len(),
        3
    );

    // Removed by the owner, or leaving.
    assert_eq!(f.call(&owner, "DELETE", &member(&viewer_id), None).0, 204);
    assert_eq!(f.call(&viewer, "GET", &share, None).0, 404);
    assert_eq!(f.call(&viewer, "GET", "/v1/shares", None), (200, json!([])));
    assert_eq!(f.call(&editor, "DELETE", &member(&editor_id), None).0, 204);
    assert_eq!(f.call(&editor, "GET", &share, None).0, 404);

    // Nothing from a request reaches the file system unchecked.
    for bad in [
        "..",
        "%2e%2e",
        "%2e%2e%2f%2e%2e%2fusers",
        "0123456789ABCDEF0123456789ABCDEF",
    ] {
        assert_eq!(f.call(&owner, "GET", &format!("/v1/shares/{bad}"), None).0, 404);
        assert_eq!(f.call(&owner, "PUT", &member(bad), Some(access.clone())).0, 404);
        assert_eq!(
            f.call(&owner, "PUT", &member(&format!("oidc-{bad}")), Some(access.clone()))
                .0,
            404
        );
    }
    let escape = json!({ "id": "../../escape", "sealed_key": "k", "doc": "d" });
    assert_eq!(f.call(&owner, "POST", "/v1/shares", Some(escape)).0, 400);
    let long = json!({ "id": "f".repeat(32), "sealed_key": "k".repeat(257), "doc": "d" });
    assert_eq!(f.call(&owner, "POST", "/v1/shares", Some(long)).0, 413);

    // Only the last 20 versions are kept.
    for base in 2..25 {
        assert_eq!(
            f.call(&owner, "PUT", &share, Some(json!({ "base": base, "doc": "n" })))
                .0,
            200
        );
    }
    let history = f.dir.join("shares").join(id).join("history");
    assert_eq!(std::fs::read_dir(history).unwrap().count(), 20);

    // A deleted share is gone from the API and its id is not reused.
    assert_eq!(f.call(&owner, "DELETE", &share, None).0, 204);
    assert_eq!(f.call(&owner, "GET", &share, None).0, 404);
    assert_eq!(f.call(&owner, "GET", "/v1/shares", None), (200, json!([])));
    assert_eq!(f.call(&owner, "POST", "/v1/shares", Some(new)).0, 409);
    assert!(f.dir.join("deleted-shares").join(id).join("doc.json").exists());
    assert!(!f.dir.join("deleted-shares").join(id).join("history").exists());

    std::fs::remove_dir_all(&f.dir).unwrap();
}

#[test]
fn people_are_found_by_the_email_in_their_token() {
    let f = Fixture::new();
    let key = Some(json!({ "public_key": "a2V5" }));
    let asha = f.token("asha", Some("asha@example.com"));

    // Signed in but not published.
    assert_eq!(
        f.call(
            &asha,
            "POST",
            "/v1/people",
            Some(json!({ "email": "asha@example.com" }))
        )
        .0,
        404
    );
    assert_eq!(f.call(&f.token("x", None), "PUT", "/v1/me", key.clone()).0, 422);
    let long = Some(json!({ "public_key": "a".repeat(65) }));
    assert_eq!(f.call(&asha, "PUT", "/v1/me", long).0, 400);

    f.publish(&asha, "Asha@Example.com");
    let other = f.token("other", Some("ASHA@example.com"));
    assert_eq!(f.call(&other, "PUT", "/v1/me", key.clone()).0, 200);
    assert_eq!(
        f.call(
            &asha,
            "POST",
            "/v1/people",
            Some(json!({ "email": "asha@example.com" }))
        )
        .0,
        409
    );

    // Token accounts may sync but not share.
    let token = Store::new(&f.dir).unwrap().add_user("device").unwrap();
    assert_eq!(f.call(&token, "GET", "/v1/vault", None).0, 200);
    assert_eq!(f.call(&token, "PUT", "/v1/me", key).0, 403);
    assert_eq!(f.call(&token, "GET", "/v1/shares", None).0, 403);
    assert_eq!(f.call("wrong", "GET", "/v1/shares", None).0, 401);

    std::fs::remove_dir_all(&f.dir).unwrap();
}

#[test]
fn a_verified_email_can_be_required_for_sharing() {
    let f = Fixture::with(|oidc| oidc.require_verified_email(true));
    let key = Some(json!({ "public_key": "a2V5" }));
    let wanted = |email: &str| Some(json!({ "email": email }));
    let asha = f.token_verified("asha", Some("asha@example.com"), true.into());
    let asha_id = f.publish(&asha, "asha@example.com");

    // Claiming her address unverified neither shares nor gets in her way.
    let claimant = f.token("claimant", Some("asha@example.com"));
    for (method, path, body) in [
        ("PUT", "/v1/me", key.clone()),
        ("POST", "/v1/people", wanted("asha@example.com")),
        ("GET", "/v1/shares", None),
        ("GET", "/v1/shares/0123456789abcdef0123456789abcdef", None),
    ] {
        assert_eq!(f.call(&claimant, method, path, body).0, 422, "{method} {path}");
    }
    assert_eq!(f.call(&claimant, "GET", "/v1/vault", None).0, 200);
    assert_eq!(
        f.call(&asha, "POST", "/v1/people", wanted("asha@example.com")).1["account"],
        asha_id
    );

    // Some providers send the claim as text.
    let ravi = f.token_verified("ravi", Some("ravi@example.com"), "true".into());
    f.publish(&ravi, "ravi@example.com");

    // A profile saved before verification was recorded: not found, and not
    // added to a share, until that account publishes again.
    let profile = f.dir.join("users").join(&asha_id).join("profile.json");
    let old = json!({ "public_key": "a2V5", "email": "asha@example.com", "name": "asha" });
    std::fs::write(&profile, old.to_string()).unwrap();
    assert_eq!(f.call(&ravi, "POST", "/v1/people", wanted("asha@example.com")).0, 404);
    let id = "0123456789abcdef0123456789abcdef";
    let new = json!({ "id": id, "sealed_key": "k", "doc": "d" });
    assert_eq!(f.call(&ravi, "POST", "/v1/shares", Some(new)).0, 200);
    let member = format!("/v1/shares/{id}/members/{asha_id}");
    let access = Some(json!({ "editor": false, "sealed_key": "k" }));
    assert_eq!(f.call(&ravi, "PUT", &member, access.clone()).0, 404);
    assert_eq!(f.call(&asha, "PUT", "/v1/me", key).0, 200);
    assert_eq!(f.call(&ravi, "PUT", &member, access).0, 204);

    std::fs::remove_dir_all(&f.dir).unwrap();
}

const SHARE: &str = "0123456789abcdef0123456789abcdef";

fn new_share(f: &Fixture, owner: &str, id: &str) {
    let body = json!({ "id": id, "sealed_key": "for-owner", "doc": "one" });
    assert_eq!(f.call(owner, "POST", "/v1/shares", Some(body)).0, 200);
}

fn invite_id(n: usize) -> String {
    format!("{n:032x}")
}

fn invite(f: &Fixture, who: &str, id: &str, share: &str, email: &str, parcel: &str) -> u16 {
    let body = json!({ "id": id, "share": share, "email": email, "parcel": parcel });
    f.call(who, "POST", "/v1/invites", Some(body)).0
}

fn redeem(f: &Fixture, who: &str, id: &str, key: &str, proof: &str) -> u16 {
    let body = json!({ "sealed_key": key, "proof": proof });
    f.call(who, "POST", &format!("/v1/invites/{id}/redeem"), Some(body)).0
}

fn read(f: &Fixture, who: &str, id: &str) -> (u16, Value) {
    f.call(who, "GET", &format!("/v1/invites/{id}"), None)
}

fn member(f: &Fixture, owner: &str, account: &str) -> Value {
    let (_, listed) = f.call(owner, "GET", &format!("/v1/shares/{SHARE}/members"), None);
    let mine = listed.as_array().unwrap().iter().find(|m| m["account"] == account);
    mine.cloned().unwrap_or(Value::Null)
}

#[test]
fn an_invite_is_for_one_email_and_works_once() {
    let f = Fixture::new();
    let owner = f.token("owner", Some("owner@example.com"));
    let asha = f.token("asha", Some("Asha@Example.com"));
    let stranger = f.token("stranger", Some("stranger@example.com"));
    let owner_id = f.publish(&owner, "owner@example.com");
    new_share(&f, &owner, SHARE);
    let id = invite_id(1);

    // Only the owner invites, and the invited need not exist yet.
    assert_eq!(invite(&f, &stranger, &id, SHARE, "asha@example.com", "p"), 404);
    assert_eq!(invite(&f, &owner, &id, SHARE, "asha@EXAMPLE.com", "parcel"), 204);
    assert_eq!(invite(&f, &owner, &id, SHARE, "other@example.com", "p"), 409);

    let expected = json!({ "owner": owner_id, "share": SHARE, "parcel": "parcel" });
    assert_eq!(read(&f, &asha, &id), (200, expected));
    assert_eq!(read(&f, &stranger, &id).0, 404);
    assert_eq!(redeem(&f, &stranger, &id, "k", "p"), 404);
    assert_eq!(read(&f, &asha, &invite_id(9)).0, 404);
    assert_eq!(read(&f, &asha, "..%2Fusers").0, 404);
    assert_eq!(read(&f, &f.token("none", None), &id).0, 404);

    // A profile is needed first.
    assert_eq!(redeem(&f, &asha, &id, "for-asha", "proof"), 404);
    let asha_id = f.publish(&asha, "asha@example.com");
    assert_eq!(redeem(&f, &asha, &id, "for-asha", "proof"), 204);
    assert_eq!(redeem(&f, &asha, &id, "again", "proof"), 404);
    assert_eq!(read(&f, &asha, &id).0, 404);

    let entry = member(&f, &owner, &asha_id);
    assert_eq!(entry["proof"], "proof");
    assert_eq!(entry["editor"], false);
    assert_eq!(entry.get("ssh_key"), None);
    assert_eq!(f.call(&asha, "GET", "/v1/shares", None).1[0]["sealed_key"], "for-asha");
    assert_eq!(member(&f, &owner, &owner_id).get("proof"), None);

    // Their SSH key is theirs to set, and survives a new code or a new seal.
    let key_path = format!("/v1/shares/{SHARE}/ssh-key");
    let key = |k: &str| Some(json!({ "ssh_key": k }));
    assert_eq!(f.call(&stranger, "PUT", &key_path, key("x")).0, 404);
    assert_eq!(f.call(&asha, "PUT", &key_path, key("ssh-ed25519 AAA")).0, 204);
    assert_eq!(member(&f, &owner, &owner_id).get("ssh_key"), None);
    let again = invite_id(2);
    assert_eq!(invite(&f, &owner, &again, SHARE, "asha@example.com", "p"), 204);
    assert_eq!(redeem(&f, &asha, &again, "newer", "proof-2"), 204);
    let entry = member(&f, &owner, &asha_id);
    assert_eq!(
        (&entry["proof"], &entry["ssh_key"]),
        (&json!("proof-2"), &json!("ssh-ed25519 AAA"))
    );
    let seat = format!("/v1/shares/{SHARE}/members/{asha_id}");
    assert_eq!(
        f.call(&owner, "PUT", &seat, Some(json!({ "sealed_key": "resealed" })))
            .0,
        204
    );
    let entry = member(&f, &owner, &asha_id);
    assert_eq!(
        (&entry["proof"], &entry["ssh_key"]),
        (&json!("proof-2"), &json!("ssh-ed25519 AAA"))
    );

    // The owner cannot overwrite their own key with a code.
    let own = invite_id(3);
    assert_eq!(invite(&f, &owner, &own, SHARE, "owner@example.com", "p"), 204);
    assert_eq!(redeem(&f, &owner, &own, "broken", "p"), 403);
    assert_eq!(
        f.call(&owner, "GET", "/v1/shares", None).1[0]["sealed_key"],
        "for-owner"
    );

    std::fs::remove_dir_all(&f.dir).unwrap();
}

#[test]
fn invites_end_when_they_expire_or_are_withdrawn() {
    let f = Fixture::new();
    let owner = f.token("owner", Some("owner@example.com"));
    let asha = f.token("asha", Some("asha@example.com"));
    f.publish(&owner, "owner@example.com");
    let asha_id = f.publish(&asha, "asha@example.com");
    new_share(&f, &owner, SHARE);
    let make = |n: usize, email: &str| assert_eq!(invite(&f, &owner, &invite_id(n), SHARE, email, "p"), 204);
    let gone = |n: usize| assert_eq!(read(&f, &asha, &invite_id(n)).0, 404, "{n}");

    // Seven days, by the server's clock.
    make(1, "asha@example.com");
    let file = f.dir.join("invites").join(format!("{}.json", invite_id(1)));
    let age = |seconds: u64| {
        let mut saved: Value = serde_json::from_slice(&std::fs::read(&file).unwrap()).unwrap();
        let now = SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_secs();
        saved["created"] = (now - seconds).into();
        std::fs::write(&file, saved.to_string()).unwrap();
    };
    age(7 * 86400 - 60);
    assert_eq!(read(&f, &asha, &invite_id(1)).0, 200);
    age(7 * 86400);
    assert_eq!(redeem(&f, &asha, &invite_id(1), "k", "p"), 404);
    assert!(!file.exists());

    // Withdrawn by the owner only.
    make(2, "asha@example.com");
    let path = format!("/v1/invites/{}", invite_id(2));
    assert_eq!(f.call(&asha, "DELETE", &path, None).0, 404);
    assert_eq!(f.call(&owner, "DELETE", &path, None).0, 204);
    assert_eq!(f.call(&owner, "DELETE", &path, None).0, 404);
    gone(2);

    // Removing a member ends their invites, and no one else's.
    make(3, "asha@example.com");
    assert_eq!(redeem(&f, &asha, &invite_id(3), "k", "p"), 204);
    make(4, "ASHA@example.com");
    make(5, "ravi@example.com");
    let seat = format!("/v1/shares/{SHARE}/members/{asha_id}");
    assert_eq!(
        f.call(&asha, "DELETE", &format!("/v1/invites/{}", invite_id(4)), None)
            .0,
        403
    );
    assert_eq!(f.call(&owner, "DELETE", &seat, None).0, 204);
    gone(4);
    assert!(f.dir.join("invites").join(format!("{}.json", invite_id(5))).exists());

    // Deleting the share ends all of them.
    make(6, "asha@example.com");
    assert_eq!(f.call(&owner, "DELETE", &format!("/v1/shares/{SHARE}"), None).0, 204);
    gone(6);
    assert_eq!(std::fs::read_dir(f.dir.join("invites")).unwrap().count(), 0);

    std::fs::remove_dir_all(&f.dir).unwrap();
}

#[test]
fn invites_are_limited_in_size_and_number() {
    let f = Fixture::new();
    let owner = f.token("owner", Some("owner@example.com"));
    let asha = f.token("asha", Some("asha@example.com"));
    f.publish(&owner, "owner@example.com");
    f.publish(&asha, "asha@example.com");
    new_share(&f, &owner, SHARE);
    let id = invite_id(1);
    let to = "asha@example.com";

    assert_eq!(invite(&f, &owner, "../x", SHARE, to, "p"), 400);
    assert_eq!(invite(&f, &owner, &id, SHARE, to, ""), 400);
    assert_eq!(invite(&f, &owner, &id, SHARE, to, &"x".repeat(4097)), 413);
    assert_eq!(invite(&f, &owner, &id, SHARE, to, &"x".repeat(4096)), 204);
    assert_eq!(redeem(&f, &asha, &id, "k", &"x".repeat(1025)), 413);
    assert_eq!(redeem(&f, &asha, &id, "k", &"x".repeat(1024)), 204);
    let key_path = format!("/v1/shares/{SHARE}/ssh-key");
    let key = |n: usize| Some(json!({ "ssh_key": "x".repeat(n) }));
    assert_eq!(f.call(&asha, "PUT", &key_path, key(2049)).0, 413);
    assert_eq!(f.call(&asha, "PUT", &key_path, key(2048)).0, 204);

    for n in 100..150 {
        assert_eq!(invite(&f, &owner, &invite_id(n), SHARE, to, "p"), 204);
    }
    assert_eq!(invite(&f, &owner, &invite_id(150), SHARE, to, "p"), 507);
    assert_eq!(
        f.call(&owner, "DELETE", &format!("/v1/invites/{}", invite_id(100)), None)
            .0,
        204
    );
    assert_eq!(invite(&f, &owner, &invite_id(150), SHARE, to, "p"), 204);

    // A full share takes no one new through a code either.
    let share_file = f.dir.join("shares").join(SHARE).join("share.json");
    let mut saved: Value = serde_json::from_slice(&std::fs::read(&share_file).unwrap()).unwrap();
    for n in 0..48 {
        saved["members"][format!("oidc-{n:032x}")] =
            json!({ "name": "n", "email": "e", "editor": false, "sealed_key": "k" });
    }
    std::fs::write(&share_file, saved.to_string()).unwrap();
    let ravi = f.token("ravi", Some("ravi@example.com"));
    f.publish(&ravi, "ravi@example.com");
    let last = invite_id(200);
    assert_eq!(
        f.call(&owner, "DELETE", &format!("/v1/invites/{}", invite_id(101)), None)
            .0,
        204
    );
    assert_eq!(invite(&f, &owner, &last, SHARE, "ravi@example.com", "p"), 204);
    assert_eq!(redeem(&f, &ravi, &last, "k", "p"), 507);
    assert_eq!(redeem(&f, &asha, &invite_id(102), "k", "p"), 204);

    std::fs::remove_dir_all(&f.dir).unwrap();
}

#[test]
fn a_code_used_by_many_requests_at_once_works_once() {
    let f = Fixture::new();
    let owner = f.token("owner", Some("owner@example.com"));
    let asha = f.token("asha", Some("asha@example.com"));
    f.publish(&owner, "owner@example.com");
    f.publish(&asha, "asha@example.com");
    new_share(&f, &owner, SHARE);
    let id = invite_id(1);
    assert_eq!(invite(&f, &owner, &id, SHARE, "asha@example.com", "p"), 204);

    let mut answers: Vec<u16> = std::thread::scope(|scope| {
        let running: Vec<_> = (0..8)
            .map(|_| scope.spawn(|| redeem(&f, &asha, &id, "k", "p")))
            .collect();
        running.into_iter().map(|t| t.join().unwrap()).collect()
    });
    answers.sort();
    assert_eq!(answers, [204, 404, 404, 404, 404, 404, 404, 404]);

    std::fs::remove_dir_all(&f.dir).unwrap();
}

#[test]
fn a_reset_empties_one_account_and_leaves_the_others_alone() {
    let f = Fixture::new();
    let asha = f.token("asha", Some("asha@example.com"));
    let ravi = f.token("ravi", Some("ravi@example.com"));
    let asha_id = f.publish(&asha, "asha@example.com");
    let ravi_id = f.publish(&ravi, "ravi@example.com");
    let mine = "11111111111111111111111111111111";
    let theirs = "22222222222222222222222222222222";
    let other = "33333333333333333333333333333333";
    new_share(&f, &asha, mine);
    new_share(&f, &ravi, theirs);
    new_share(&f, &ravi, other);
    let seat = |share: &str, account: &str| format!("/v1/shares/{share}/members/{account}");
    let key = || Some(json!({ "sealed_key": "k" }));
    assert_eq!(f.call(&asha, "PUT", &seat(mine, &ravi_id), key()).0, 204);
    assert_eq!(f.call(&ravi, "PUT", &seat(theirs, &asha_id), key()).0, 204);
    let invite_of = |n: usize| f.dir.join("invites").join(format!("{}.json", invite_id(n)));
    let to = "Asha@example.com";
    assert_eq!(invite(&f, &asha, &invite_id(1), mine, "ravi@example.com", "p"), 204);
    assert_eq!(invite(&f, &ravi, &invite_id(2), theirs, to, "p"), 204);
    assert_eq!(invite(&f, &ravi, &invite_id(3), other, to, "p"), 204);
    assert_eq!(
        invite(&f, &ravi, &invite_id(4), theirs, "someone@example.com", "p"),
        204
    );

    let vault = |token: &str| f.call(token, "GET", "/v1/vault", None).1;
    let put = |token: &str, base: u64, text: &str| {
        let body = json!({ "base": base, "vault": text });
        f.call(token, "PUT", "/v1/vault", Some(body)).0
    };
    let reset = |token: &str, body: Value| f.call(token, "DELETE", "/v1/vault", Some(body)).0;
    let erase = || json!({ "confirm": "erase" });
    assert_eq!(put(&asha, 0, "asha-1"), 200);
    assert_eq!(put(&asha, 1, "asha-2"), 200);
    assert_eq!(put(&ravi, 0, "ravi-1"), 200);

    // Nothing happens without the right token and the right words.
    assert_eq!(reset("nobody", erase()), 401);
    assert_eq!(reset("not.a.token", erase()), 401);
    for body in [
        json!({}),
        json!({ "confirm": "yes" }),
        json!({ "confirm": "erase", "x": 1 }),
    ] {
        assert!([400, 422].contains(&reset(&asha, body)));
    }
    assert!([400, 415].contains(&f.call(&asha, "DELETE", "/v1/vault", None).0));
    assert_eq!(vault(&asha), json!({ "revision": 2, "vault": "asha-2" }));
    assert!(invite_of(1).exists());

    assert_eq!(reset(&asha, erase()), 204);
    let empty = json!({ "revision": 3, "vault": null });
    assert_eq!(vault(&asha), empty);
    // Again changes nothing.
    assert_eq!(reset(&asha, erase()), 204);
    assert_eq!(vault(&asha), empty);

    assert_eq!(f.call(&asha, "GET", "/v1/shares", None), (200, json!([])));
    assert_eq!(f.call(&ravi, "GET", &format!("/v1/shares/{mine}"), None).0, 404);
    assert!(f.dir.join("deleted-shares").join(mine).join("doc.json").exists());
    assert!(!invite_of(1).exists() && !invite_of(2).exists());
    // Others' invites to other shares, and to other people, stay.
    assert!(invite_of(3).exists() && invite_of(4).exists());
    let members = f.call(&ravi, "GET", &format!("/v1/shares/{theirs}/members"), None).1;
    assert_eq!(members.as_array().unwrap().len(), 1);
    let wanted = json!({ "email": "asha@example.com" });
    assert_eq!(f.call(&ravi, "POST", "/v1/people", Some(wanted)).0, 404);
    let wanted = json!({ "email": "ravi@example.com" });
    assert_eq!(f.call(&asha, "POST", "/v1/people", Some(wanted)).0, 200);
    assert_eq!(vault(&ravi), json!({ "revision": 1, "vault": "ravi-1" }));

    // Old devices are refused, even one which downloads first and so has the
    // right revision. The old vault stays however many uploads follow.
    assert_eq!(put(&asha, 2, "stale"), 410);
    let seen = vault(&asha)["revision"].as_u64().unwrap();
    assert_eq!(put(&asha, seen, "stale"), 410);
    assert_eq!(vault(&asha), empty);
    let fresh = |base: u64| {
        let body = json!({ "base": base, "vault": "new", "fresh": true });
        f.call(&asha, "PUT", "/v1/vault", Some(body)).0
    };
    assert_eq!(fresh(2), 409);
    assert_eq!(fresh(seen), 200);
    // With a vault there again, `fresh` changes nothing.
    assert_eq!(fresh(seen), 409);
    for base in 4..30 {
        assert_eq!(put(&asha, base, "new"), 200);
    }
    let kept = f.dir.join("users").join(&asha_id).join("reset-vaults/2.json");
    let kept: Value = serde_json::from_slice(&std::fs::read(kept).unwrap()).unwrap();
    assert_eq!(kept, json!({ "revision": 2, "vault": "asha-2" }));

    std::fs::remove_dir_all(&f.dir).unwrap();
}

#[test]
fn a_reset_of_an_account_with_no_vault_changes_no_revision() {
    let f = Fixture::new();
    let new = f.token("new", None);
    let erase = Some(json!({ "confirm": "erase" }));
    assert_eq!(f.call(&new, "DELETE", "/v1/vault", erase).0, 204);
    let vault = f.call(&new, "GET", "/v1/vault", None).1;
    assert_eq!(vault, json!({ "revision": 0, "vault": null }));
    // Never reset, so a first upload needs no `fresh`.
    let first = Some(json!({ "base": 0, "vault": "v" }));
    assert_eq!(f.call(&new, "PUT", "/v1/vault", first).0, 200);
    std::fs::remove_dir_all(&f.dir).unwrap();
}
