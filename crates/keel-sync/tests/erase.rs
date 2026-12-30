//! Erasing a device or the server's vault, against a stand-in server.

use std::sync::{Arc, Mutex};

use axum::http::StatusCode;
use axum::routing::get;
use axum::{Json, Router};
use keel_core::{Vault, new_id};
use keel_sync::{Credential, Error};
use serde_json::{Value, json};

#[derive(Default)]
struct Server {
    revision: u64,
    vault: Option<String>,
}

fn serve(runtime: &tokio::runtime::Runtime, app: Router) -> String {
    let listener = runtime.block_on(tokio::net::TcpListener::bind("127.0.0.1:0")).unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    runtime.spawn(async move { axum::serve(listener, app).await.unwrap() });
    url
}

fn router(server: Arc<Mutex<Server>>) -> Router {
    let (read, write, erase) = (server.clone(), server.clone(), server);
    Router::new().route(
        "/v1/vault",
        get(move || async move {
            let server = read.lock().unwrap();
            Json(json!({ "revision": server.revision, "vault": server.vault }))
        })
        .put(move |Json(body): Json<Value>| async move {
            let mut server = write.lock().unwrap();
            if body["base"] != server.revision {
                return Err(StatusCode::CONFLICT);
            }
            if server.vault.is_none() && server.revision > 0 && body["fresh"] != true {
                return Err(StatusCode::GONE);
            }
            server.revision += 1;
            server.vault = body["vault"].as_str().map(String::from);
            Ok(Json(json!({ "revision": server.revision })))
        })
        .delete(move |Json(body): Json<Value>| async move {
            if body != json!({ "confirm": "erase" }) {
                return StatusCode::BAD_REQUEST;
            }
            let mut server = erase.lock().unwrap();
            if server.vault.take().is_some() {
                server.revision += 1;
            }
            StatusCode::NO_CONTENT
        }),
    )
}

#[test]
fn an_erased_vault_is_not_put_back_and_a_device_can_be_wiped() {
    let dir = std::env::temp_dir().join(format!("keel-erase-{}", new_id()));
    std::fs::create_dir_all(&dir).unwrap();
    let runtime = tokio::runtime::Runtime::new().unwrap();
    let server = Arc::new(Mutex::new(Server::default()));
    let url = serve(&runtime, router(server.clone()));

    let (vault_path, sync_path) = (dir.join("vault.json"), dir.join("sync.json"));
    let (vault, _) = Vault::create(&vault_path, "first password").unwrap();
    let slot = Mutex::new(Some(vault));
    keel_sync::connect(&slot, &sync_path, &url, Credential::Token("t"), None, false).unwrap();

    // Readable without the vault, and holding nothing secret.
    let account = keel_sync::account(&sync_path).unwrap();
    assert_eq!((account.server.as_str(), account.account), (url.as_str(), None));
    let stored = std::fs::read_to_string(dir.join("sync.account.json")).unwrap();
    assert!(!stored.contains("\"t\""));

    keel_sync::erase_server_vault(&url, Credential::Token("t")).unwrap();
    // Again, with nothing there.
    keel_sync::erase_server_vault(&url, Credential::Token("t")).unwrap();
    assert!(matches!(keel_sync::sync(&slot, &sync_path), Err(Error::Erased)));
    assert!(server.lock().unwrap().vault.is_none());
    assert!(!keel_sync::has_vault(&url, Credential::Token("t")).unwrap());

    // Should the server only say so on upload, that stops the device too.
    let gone = Router::new().route(
        "/v1/vault",
        get(|| async { Json(json!({ "revision": 0, "vault": null })) }).put(|| async { StatusCode::GONE }),
    );
    let gone = serve(&runtime, gone);
    let late = Mutex::new(Some(
        Vault::create(&dir.join("late-vault.json"), "third password").unwrap().0,
    ));
    let refused = keel_sync::connect(
        &late,
        &dir.join("late-sync.json"),
        &gone,
        Credential::Token("t"),
        None,
        false,
    );
    assert!(matches!(refused, Err(Error::Erased)));

    // A new vault goes up on top of the erased one's revision.
    let new_vault = dir.join("new-vault.json");
    let new_sync = dir.join("new-sync.json");
    let (vault, _) = Vault::create(&new_vault, "second password").unwrap();
    let new_slot = Mutex::new(Some(vault));
    keel_sync::connect(&new_slot, &new_sync, &url, Credential::Token("t"), None, false).unwrap();
    assert_eq!(server.lock().unwrap().revision, 3);
    // The old device does not overwrite it either.
    assert!(keel_sync::sync(&slot, &sync_path).is_err());
    assert_eq!(server.lock().unwrap().revision, 3);

    // Wiping needs neither the password nor readable files, and spares the rest.
    std::fs::write(&sync_path, "not a settings file").unwrap();
    std::fs::write(dir.join("vault.tmp"), "half written").unwrap();
    std::fs::write(dir.join("other"), "kept").unwrap();
    keel_sync::erase(&vault_path, &sync_path).unwrap();
    for gone in ["vault.json", "vault.tmp", "sync.json", "sync.account.json"] {
        assert!(!dir.join(gone).exists(), "{gone}");
    }
    assert!(dir.join("other").exists() && new_vault.exists());
    assert!(server.lock().unwrap().vault.is_some());
    // And once more, with nothing to remove.
    keel_sync::erase(&vault_path, &sync_path).unwrap();

    std::fs::remove_dir_all(dir).unwrap();
}

#[test]
fn an_older_server_cannot_erase() {
    let runtime = tokio::runtime::Runtime::new().unwrap();
    for app in [Router::new(), Router::new().route("/v1/vault", get(|| async { "" }))] {
        let url = serve(&runtime, app);
        let error = keel_sync::erase_server_vault(&url, Credential::Token("t")).unwrap_err();
        assert!(error.to_string().contains("needs an update"), "{error}");
    }
}
