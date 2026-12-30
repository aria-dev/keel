//! Two devices and a real server on this machine.

use std::path::PathBuf;
use std::sync::Mutex;

use keel_core::{Data, Project, Snippet, Vault, new_id};
use keel_sync::{Activity, Credential, Error};

struct Device {
    vault: Mutex<Option<Vault>>,
    vault_path: PathBuf,
    sync_path: PathBuf,
}

impl Device {
    fn new(dir: &std::path::Path, name: &str) -> Self {
        Self {
            vault: Mutex::new(None),
            vault_path: dir.join(format!("{name}-vault.json")),
            sync_path: dir.join(format!("{name}-sync.json")),
        }
    }

    fn create(&self, password: &str) -> String {
        let (vault, recovery) = Vault::create(&self.vault_path, password).unwrap();
        *self.vault.lock().unwrap() = Some(vault);
        recovery
    }

    fn change(&self, change: impl FnOnce(&mut Data)) {
        let mut guard = self.vault.lock().unwrap();
        let vault = guard.as_mut().unwrap();
        vault
            .update(|d| {
                change(d);
                Ok(())
            })
            .unwrap();
    }

    fn snippets(&self) -> Vec<String> {
        let guard = self.vault.lock().unwrap();
        let data = guard.as_ref().unwrap().data();
        let mut names: Vec<_> = data.snippets.iter().map(|s| s.name.clone()).collect();
        names.sort();
        names
    }

    fn sync(&self) -> keel_sync::Outcome {
        keel_sync::sync(&self.vault, &self.sync_path).unwrap()
    }
}

fn snippet(name: &str) -> Snippet {
    Snippet {
        id: name.into(),
        name: name.into(),
        command: "secret-command".into(),
    }
}

fn project() -> Project {
    Project {
        id: new_id(),
        name: "Personal".into(),
    }
}

#[test]
fn devices_converge_and_the_server_cannot_read_them() {
    let dir = std::env::temp_dir().join(format!("keel-sync-{}", new_id()));
    std::fs::create_dir_all(&dir).unwrap();

    let data = dir.join("server");
    let token = keel_server::Store::new(&data).unwrap().add_user("me").unwrap();
    let runtime = tokio::runtime::Runtime::new().unwrap();
    let listener = runtime.block_on(tokio::net::TcpListener::bind("127.0.0.1:0")).unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    let app = keel_server::router(keel_server::Store::new(&data).unwrap(), None);
    runtime.spawn(async move { axum::serve(listener, app).await.unwrap() });

    let mac = Device::new(&dir, "mac");
    let recovery = mac.create("mac password 1");
    mac.change(|d| {
        d.upsert_project(project());
        d.upsert_snippet(snippet("from-mac"));
    });
    assert!(
        keel_sync::connect(
            &mac.vault,
            &mac.sync_path,
            &url,
            Credential::Token("wrong"),
            None,
            false
        )
        .is_err()
    );
    keel_sync::connect(&mac.vault, &mac.sync_path, &url, Credential::Token(&token), None, true).unwrap();

    // A new device starts from the server's copy.
    let laptop = Device::new(&dir, "laptop");
    let restored = keel_sync::restore(
        &laptop.vault_path,
        &laptop.sync_path,
        &url,
        Credential::Token(&token),
        "mac password 1",
    )
    .unwrap();
    *laptop.vault.lock().unwrap() = Some(restored);
    assert_eq!(laptop.snippets(), ["from-mac"]);

    // A restore that cannot finish leaves no vault behind to block the retry.
    let tablet = Device::new(&dir, "tablet");
    let unwritable = dir.join("missing").join("sync.json");
    let restored = keel_sync::restore(
        &tablet.vault_path,
        &unwritable,
        &url,
        Credential::Token(&token),
        "mac password 1",
    );
    assert!(restored.is_err());
    assert!(!tablet.vault_path.exists());

    // Both change things before either syncs.
    mac.change(|d| d.upsert_snippet(snippet("mac-later")));
    laptop.change(|d| d.upsert_snippet(snippet("laptop-later")));
    mac.sync();
    assert!(laptop.sync().changed);
    assert!(mac.sync().changed);
    let all = ["from-mac", "laptop-later", "mac-later"];
    assert_eq!(mac.snippets(), all);
    assert_eq!(laptop.snippets(), all);
    assert!(!mac.sync().changed);

    // Deletions travel too.
    laptop.change(|d| d.delete_snippet("from-mac"));
    laptop.sync();
    mac.sync();
    assert_eq!(mac.snippets(), ["laptop-later", "mac-later"]);

    // A device with its own vault joins by giving the server vault's password.
    let other = Device::new(&dir, "other");
    other.create("other password");
    other.change(|d| {
        d.upsert_project(project());
        d.upsert_snippet(snippet("other-own"));
    });
    let asked = keel_sync::connect(
        &other.vault,
        &other.sync_path,
        &url,
        Credential::Token(&token),
        None,
        false,
    );
    assert!(matches!(asked, Err(Error::NeedsPassword)));
    keel_sync::connect(
        &other.vault,
        &other.sync_path,
        &url,
        Credential::Token(&token),
        Some("mac password 1"),
        false,
    )
    .unwrap();
    assert_eq!(other.snippets(), ["laptop-later", "mac-later", "other-own"]);
    assert_eq!(other.vault.lock().unwrap().as_ref().unwrap().data().projects.len(), 1);
    assert!(Vault::open(&other.vault_path, "mac password 1").is_ok());
    mac.sync();
    assert_eq!(mac.snippets(), ["laptop-later", "mac-later", "other-own"]);

    // A password reset on one device is kept, not reverted by the server.
    let reset = Vault::recover(&mac.vault_path, &recovery, "new password 22").unwrap();
    *mac.vault.lock().unwrap() = Some(reset);
    mac.sync();
    laptop.sync();
    assert!(Vault::open(&laptop.vault_path, "new password 22").is_ok());

    let stored = std::fs::read_to_string(data.join("users/me/vault.json")).unwrap();
    assert!(!stored.contains("secret-command") && !stored.contains("laptop-later"));
    let settings = std::fs::read_to_string(&mac.sync_path).unwrap();
    assert!(!settings.contains(&token));

    let activity = || Activity {
        at: 0,
        host: "box".into(),
        address: "box".into(),
        username: "me".into(),
        device: "test".into(),
    };
    let record = |device: &Device| {
        if let Some(recorder) = keel_sync::recorder(&device.vault, &device.sync_path).unwrap() {
            recorder.record(activity()).unwrap();
        }
    };
    record(&laptop);
    assert!(!data.join("users/me/activity.jsonl").exists(), "off unless turned on");
    record(&mac);
    assert!(
        std::fs::read_to_string(data.join("users/me/activity.jsonl"))
            .unwrap()
            .contains("\"box\"")
    );

    std::fs::remove_dir_all(dir).unwrap();
}
