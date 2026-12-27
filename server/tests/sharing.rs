//! Who may do what with a share, against a stand-in OpenID Connect provider.

use std::sync::atomic::{AtomicU32, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use axum::Router;
use axum::routing::get;
use jsonwebtoken::jwk::Jwk;
use jsonwebtoken::{Algorithm, EncodingKey, Header, encode};
use rsa::pkcs1::EncodeRsaPrivateKey;
use serde_json::{Value, json};
use tosh_server::{Oidc, Store, router};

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
        let dir = std::env::temp_dir().join(format!("tosh-sharing-{}-{unique}", std::process::id()));
        let (listener, server) = bind();
        let oidc = Oidc::new(issuer.clone(), "tosh".into(), None).unwrap();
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
            "aud": "tosh",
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
    assert_eq!(
        f.call(&editor, "GET", &share, None).0,
        404
    );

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
    assert_eq!(f.call(&asha, "POST", "/v1/people", Some(json!({ "email": "asha@example.com" }))).0, 404);
    assert_eq!(f.call(&f.token("x", None), "PUT", "/v1/me", key.clone()).0, 422);
    let long = Some(json!({ "public_key": "a".repeat(65) }));
    assert_eq!(f.call(&asha, "PUT", "/v1/me", long).0, 400);

    f.publish(&asha, "Asha@Example.com");
    let other = f.token("other", Some("ASHA@example.com"));
    assert_eq!(f.call(&other, "PUT", "/v1/me", key.clone()).0, 200);
    assert_eq!(f.call(&asha, "POST", "/v1/people", Some(json!({ "email": "asha@example.com" }))).0, 409);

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
    assert_eq!(f.call(&asha, "POST", "/v1/people", wanted("asha@example.com")).1["account"], asha_id);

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

#[test]
fn an_answer_reaches_only_the_account_it_is_for() {
    let f = Fixture::new();
    let owner = f.token("owner", Some("owner@example.com"));
    let member = f.token("member", Some("member@example.com"));
    let owner_id = f.publish(&owner, "owner@example.com");
    let member_id = f.publish(&member, "member@example.com");

    let answer = |to: &str, text: &str| Some(json!({ "to": to, "reply": text }));
    assert_eq!(f.call(&member, "POST", "/v1/replies", answer(&owner_id, "one")).0, 204);
    // One per sender: a second replaces the first.
    assert_eq!(f.call(&member, "POST", "/v1/replies", answer(&owner_id, "two")).0, 204);
    let waiting = json!([{ "from": member_id, "reply": "two" }]);
    assert_eq!(f.call(&owner, "GET", "/v1/replies", None), (200, waiting.clone()));
    assert_eq!(f.call(&member, "GET", "/v1/replies", None), (200, json!([])));

    // Only the recipient can remove it.
    let path = format!("/v1/replies/{member_id}");
    assert_eq!(f.call(&member, "DELETE", &path, None).0, 204);
    assert_eq!(f.call(&owner, "GET", "/v1/replies", None), (200, waiting));
    assert_eq!(f.call(&owner, "DELETE", &path, None).0, 204);
    assert_eq!(f.call(&owner, "GET", "/v1/replies", None), (200, json!([])));

    assert_eq!(f.call(&member, "POST", "/v1/replies", answer("oidc-nobody", "x")).0, 404);
    assert_eq!(f.call(&member, "POST", "/v1/replies", answer("../../shares", "x")).0, 404);
    assert_eq!(f.call(&owner, "DELETE", "/v1/replies/..%2Fprofile.json", None).0, 404);
    let long = "x".repeat(2000);
    assert_eq!(f.call(&member, "POST", "/v1/replies", answer(&owner_id, &long)).0, 413);
}
