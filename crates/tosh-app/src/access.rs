//! Puts members' keys on our servers and takes them off again, signing in the
//! way we would to open a terminal there.

use std::collections::HashMap;
use std::sync::Arc;
use std::time::{Duration, Instant};

use serde::Serialize;
use tauri::State;
use tosh_core::{Change, Data, Error, Grant, Root};
use tosh_ssh::{Credential, Target, authorized_keys};

use crate::{AppState, vault::with_vault};

type Reply<T> = Result<T, String>;

fn text(error: impl std::fmt::Display) -> String {
    error.to_string()
}

/// Long enough that a server refusing us is not hammered into banning us.
const RETRY_AFTER: Duration = Duration::from_secs(15 * 60);

/// One run at a time, and when each change last failed.
pub(crate) type Failures = tokio::sync::Mutex<HashMap<String, Instant>>;

#[derive(Serialize)]
pub(crate) struct Applied {
    grants: Vec<Grant>,
    changed: bool,
}

#[derive(Serialize)]
pub(crate) struct Reached {
    label: String,
    username: String,
}

/// What sharing this would give access to.
#[tauri::command]
pub(crate) fn access_preview(state: State<'_, AppState>, kind: Root, root: String) -> Reply<Vec<Reached>> {
    with_vault(&state, |vault| {
        let data = vault.data();
        let reached = |host: &tosh_core::Host| Reached {
            label: host.label.clone(),
            username: data.effective(host).username,
        };
        Ok(data.shared_hosts(kind, &root).into_iter().map(reached).collect())
    })
}

/// Makes the servers match who things are shared with. `retry` tries again at
/// once what failed a short while ago.
#[tauri::command]
pub(crate) async fn access_apply(state: State<'_, AppState>, retry: bool) -> Reply<Applied> {
    let mut failures = state.access.lock().await;
    let keys = {
        let _turn = state.syncing.lock().await;
        let (vault, path) = (Arc::clone(&state.vault), state.sync_path.clone());
        tauri::async_runtime::spawn_blocking(move || tosh_sync::member_keys(&vault, &path))
            .await
            .map_err(text)?
            .map_err(text)?
    };
    let plan = with_vault(&state, |vault| Ok(vault.data().access_plan(&keys)))?;
    let mut changed = false;
    for (grant, change) in plan {
        let attempted = format!("{change:?}|{}", grant.id);
        if !retry && failures.get(&attempted).is_some_and(|at| at.elapsed() < RETRY_AFTER) {
            continue;
        }
        let (result, sent) = attempt(&state, &grant, change).await;
        match &result {
            Ok(()) => failures.remove(&attempted),
            Err(_) => failures.insert(attempted, Instant::now()),
        };
        changed |= with_vault(&state, |vault| {
            let mut after = vault.data().clone();
            after.access_done(&grant, change, result, sent);
            if after.grants == vault.data().grants {
                return Ok(false);
            }
            vault.update(|data| {
                data.grants = after.grants;
                Ok(true)
            })
        })?;
    }
    let grants = with_vault(&state, |vault| Ok(vault.data().grants.clone()))?;
    Ok(Applied { grants, changed })
}

/// The outcome, and whether the server may have run the command.
async fn attempt(state: &AppState, grant: &Grant, change: Change) -> (Result<(), String>, bool) {
    let prepared = async {
        if change == Change::Add && grant.username.is_empty() {
            return Err("set a username on this host, so that they can sign in".to_string());
        }
        let command = match change {
            Change::Add => authorized_keys::add(&grant.key, &grant.email),
            Change::Remove => authorized_keys::remove(&grant.key, &grant.email),
        }
        .ok_or("their email or key has characters Tosh will not put in a command")?;
        let (target, port_set) = with_vault(state, |vault| target(vault.data(), grant))?;
        let target = crate::sessions::resolve(target, port_set).await?;
        let login = tosh_ssh::login(target).await.map_err(|error| match error {
            tosh_ssh::Error::UnknownHost { .. } => "connect to this host once yourself, to confirm its identity".into(),
            error => text(error),
        })?;
        Ok((login, command))
    };
    let (login, command) = match prepared.await {
        Ok(ready) => ready,
        Err(error) => return (Err(error), false),
    };
    let result = match login.run(&command).await {
        Ok(0) => Ok(()),
        Ok(authorized_keys::ADDED_BY_HAND) if change == Change::Remove => {
            Err("their key is also on a line Tosh did not add; remove it there by hand".into())
        }
        Ok(_) => Err("the server could not change authorized_keys".into()),
        Err(error) => Err(text(error)),
    };
    (result, true)
}

/// How we reach the server a grant is on, and whether we chose its port.
fn target(data: &Data, grant: &Grant) -> Result<(Target, bool), Error> {
    let host = data.hosts.iter().find(|h| h.id == grant.host);
    let settings = host.map(|h| data.effective(h));
    let credential = match (host, &settings) {
        (Some(host), Some(settings)) => crate::sessions::credential(data, host, &settings.auth)?,
        // The host has since been deleted: what we signed in with last.
        _ => match grant.key_id.as_ref().and_then(|id| data.keys.iter().find(|k| &k.id == id)) {
            Some(key) => Credential::Key {
                private_key: key.private_key.clone().into(),
                passphrase: key.passphrase.clone().map(Into::into),
            },
            None => Credential::Auto {
                own_key: None,
                identity_files: Vec::new(),
                use_agent: true,
            },
        },
    };
    let target = Target {
        address: grant.address.clone(),
        port: grant.port,
        username: grant.username.clone(),
        credential,
        known_fingerprint: data.fingerprint_for(&grant.address, grant.port).map(String::from),
        tmux: false,
        mosh: false,
    };
    Ok((target, settings.is_none_or(|s| s.port.is_some())))
}
