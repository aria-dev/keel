//! Puts members' keys on our servers and takes them off again, signing in the
//! way we would to open a terminal there.

use std::collections::{HashMap, HashSet};
use std::sync::Arc;
use std::time::{Duration, Instant};

use keel_core::{Auth, Change, Data, Error, Grant, Root};
use keel_ssh::{Credential, Target, authorized_keys};
use serde::Serialize;
use tauri::State;

use crate::{AppState, vault::with_vault};

type Reply<T> = Result<T, String>;

fn text(error: impl std::fmt::Display) -> String {
    error.to_string()
}

/// Long enough that a server refusing us is not hammered into banning us.
const RETRY_AFTER: Duration = Duration::from_secs(15 * 60);

/// One run at a time, and when signing in to each server last failed.
pub(crate) type Failures = tokio::sync::Mutex<HashMap<String, Instant>>;

#[derive(Serialize)]
pub(crate) struct Applied {
    grants: Vec<Shown>,
    changed: bool,
}

/// A grant as the screen sees it: without what we sign in with.
#[derive(Serialize)]
pub(crate) struct Shown {
    id: String,
    label: String,
    account: String,
    email: String,
    present: bool,
    error: String,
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
        let reached = |host: &keel_core::Host| Reached {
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
        tauri::async_runtime::spawn_blocking(move || keel_sync::member_keys(&vault, &path))
            .await
            .map_err(text)?
            .map_err(text)?
    };
    let plan = with_vault(&state, |vault| Ok(vault.data().access_plan(&keys)))?;
    let mut changed = false;
    // One refusal speaks for every change on that server: trying each in turn
    // could get our address banned.
    let mut refused: HashMap<String, String> = HashMap::new();
    let mut waiting: HashSet<String> = HashSet::new();
    for (grant, change) in plan {
        let server = format!("{}@{}:{}", grant.username, grant.address, grant.port);
        if !retry
            && failures.get(&server).is_some_and(|at| at.elapsed() < RETRY_AFTER)
            && !refused.contains_key(&server)
        {
            waiting.insert(server.clone());
        }
        if waiting.contains(&server) {
            continue;
        }
        let before = with_vault(&state, |vault| Ok(vault.data().grants.clone()))?;
        let (result, sent) = match refused.get(&server) {
            Some(error) => (Err(error.clone()), false),
            None => {
                record(&state, |data| data.access_intent(&grant, change))?;
                let outcome = attempt(&state, &grant, change).await;
                if outcome.refused {
                    failures.insert(server.clone(), Instant::now());
                    if let Err(error) = &outcome.result {
                        refused.insert(server.clone(), error.clone());
                    }
                } else {
                    failures.remove(&server);
                }
                (outcome.result, outcome.sent)
            }
        };
        record(&state, |data| data.access_done(&grant, change, result, sent))?;
        changed |= with_vault(&state, |vault| Ok(vault.data().grants != before))?;
    }
    let grants = with_vault(&state, |vault| Ok(vault.data().grants.iter().map(shown).collect()))?;
    Ok(Applied { grants, changed })
}

fn shown(grant: &Grant) -> Shown {
    Shown {
        id: grant.id.clone(),
        label: grant.label.clone(),
        account: grant.account.clone(),
        email: grant.email.clone(),
        present: grant.present,
        error: grant.error.clone(),
    }
}

fn record(state: &AppState, change: impl FnOnce(&mut Data)) -> Reply<()> {
    with_vault(state, |vault| {
        vault.update(|data| {
            change(data);
            Ok(())
        })
    })
}

struct Outcome {
    result: Result<(), String>,
    /// The server may have run the command.
    sent: bool,
    /// Signing in failed.
    refused: bool,
}

async fn attempt(state: &AppState, grant: &Grant, change: Change) -> Outcome {
    let mut refused = false;
    let prepared = async {
        if change == Change::Add && grant.username.is_empty() {
            return Err("set a username on this host, so that they can sign in".to_string());
        }
        let command = match change {
            Change::Add => authorized_keys::add(&grant.key, &grant.email),
            Change::Remove => authorized_keys::remove(&grant.key, &grant.email),
        }
        .ok_or("their email or key has characters Keel will not put in a command")?;
        let (target, port_set) = with_vault(state, |vault| target(vault.data(), grant))?;
        let target = crate::sessions::resolve(target, port_set).await?;
        let login = keel_ssh::login(target).await.map_err(|error| match error {
            keel_ssh::Error::UnknownHost { .. } => "connect to this host once yourself, to confirm its identity".into(),
            error => {
                refused = true;
                text(error)
            }
        })?;
        Ok((login, command))
    };
    let (login, command) = match prepared.await {
        Ok(ready) => ready,
        Err(error) => {
            return Outcome {
                result: Err(error),
                sent: false,
                refused,
            };
        }
    };
    let result = match login.run(&command).await {
        Ok(0) => Ok(()),
        Ok(authorized_keys::ADDED_BY_HAND) if change == Change::Remove => {
            Err("their key is also on a line Keel did not add; remove it there by hand".into())
        }
        Ok(_) => Err("the server could not change authorized_keys".into()),
        Err(error) => Err(text(error)),
    };
    Outcome {
        result,
        sent: true,
        refused: false,
    }
}

/// How we reach the server a grant is on, and whether we chose its port.
fn target(data: &Data, grant: &Grant) -> Result<(Target, bool), Error> {
    // The host as it is now, if it still means the same server and user.
    let current = data
        .hosts
        .iter()
        .find(|h| h.id == grant.host)
        .map(|h| (h, data.effective(h)))
        .filter(|(h, s)| {
            h.address == grant.address && s.username == grant.username && s.port.unwrap_or(22) == grant.port
        });
    let credential = match (&current, &grant.auth, &grant.sign_key) {
        (Some((host, settings)), ..) => crate::sessions::credential(data, host, &settings.auth)?,
        // Deleted or changed since: what we signed in with then.
        (None, Auth::Password { password }, _) => Credential::Password(password.clone().into()),
        (None, _, Some(key)) => Credential::Key {
            private_key: key.private_key.clone().into(),
            passphrase: key.passphrase.clone().map(Into::into),
        },
        _ => Credential::Auto {
            own_key: None,
            identity_files: Vec::new(),
            use_agent: true,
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
    Ok((target, current.is_none_or(|(_, s)| s.port.is_some())))
}
