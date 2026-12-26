//! Terminal session commands.

use std::collections::HashMap;

use data_encoding::BASE64;
use serde::Serialize;
use tauri::State;
use tauri::ipc::Channel;
use tokio::sync::Mutex;
use tosh_core::{Auth, Error, new_id};
use tosh_ssh::{Credential, Event, Session, Target};

use crate::AppState;
use crate::vault::{text, with_vault};

#[derive(Default)]
pub(crate) struct Sessions(Mutex<HashMap<String, Session>>);

impl Sessions {
    async fn get(&self, id: &str) -> Option<Session> {
        self.0.lock().await.get(id).cloned()
    }

    pub async fn close_all(&self) {
        for (_, session) in self.0.lock().await.drain() {
            session.close().await;
        }
    }
}

#[derive(Clone, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub(crate) enum TermEvent {
    Output { data: String },
    Closed { exit_code: Option<u32> },
}

#[derive(Serialize)]
#[serde(tag = "status", rename_all = "snake_case")]
pub(crate) enum Connected {
    Ok { session_id: String },
    UnknownHost { fingerprint: String },
    HostChanged { expected: String, actual: String },
}

/// `trust` is a fingerprint the user has just approved for an unseen host.
#[tauri::command]
pub(crate) async fn ssh_connect(
    state: State<'_, AppState>,
    host_id: String,
    cols: u32,
    rows: u32,
    trust: Option<String>,
    on_event: Channel<TermEvent>,
) -> Result<Connected, String> {
    let (mut target, newly_trusted, port_set, label) = with_vault(&state, |vault| {
        let data = vault.data();
        let host = data
            .hosts
            .iter()
            .find(|h| h.id == host_id)
            .ok_or_else(|| Error::Invalid("no such host".into()))?;
        let settings = data.effective(host);
        let credential = match settings.auth {
            Auth::Inherit | Auth::Auto => Credential::Auto {
                identity_files: Vec::new(),
                use_agent: true,
            },
            Auth::Password { password } => Credential::Password(password.into()),
            Auth::Key { key_id } => {
                let key = data
                    .keys
                    .iter()
                    .find(|k| k.id == key_id)
                    .ok_or_else(|| Error::Invalid("key not found".into()))?;
                Credential::Key {
                    private_key: key.private_key.clone().into(),
                    passphrase: key.passphrase.clone().map(Into::into),
                }
            }
        };
        let port = settings.port.unwrap_or(22);
        let saved = data.fingerprint_for(&host.address, port).map(String::from);
        // An approval never overrides a fingerprint that is already saved.
        let newly_trusted = trust.filter(|_| saved.is_none());
        let target = Target {
            address: host.address.clone(),
            port,
            username: settings.username,
            credential,
            known_fingerprint: saved.or_else(|| newly_trusted.clone()),
            // Both are offered on the Mac only.
            mosh: cfg!(target_os = "macos") && settings.mosh,
            tmux: cfg!(target_os = "macos") && settings.tmux,
        };
        Ok((target, newly_trusted, settings.port.is_some(), host.label.clone()))
    })?;

    // The fingerprint is remembered under the name the user typed, not the resolved one.
    let (address, port) = (target.address.clone(), target.port);
    #[cfg(not(any(target_os = "android", target_os = "ios")))]
    {
        target = tauri::async_runtime::spawn_blocking(move || apply_ssh_config(target, port_set))
            .await
            .map_err(text)??;
    }
    #[cfg(any(target_os = "android", target_os = "ios"))]
    let _ = port_set;
    if target.username.is_empty() {
        return Err("enter a username for this host".into());
    }
    let username = target.username.clone();
    let result = tosh_ssh::connect(target, cols, rows).await;

    // The host key has been verified by the time login succeeds or is refused.
    if let Some(fingerprint) = newly_trusted
        && matches!(result, Ok(_) | Err(tosh_ssh::Error::AuthFailed))
    {
        with_vault(&state, |vault| {
            vault.update(|data| {
                data.trust(&address, port, &fingerprint);
                Ok(())
            })
        })?;
    }

    let (session, mut events) = match result {
        Ok(connected) => connected,
        Err(tosh_ssh::Error::UnknownHost { fingerprint }) => return Ok(Connected::UnknownHost { fingerprint }),
        Err(tosh_ssh::Error::HostKeyChanged { expected, actual }) => {
            return Ok(Connected::HostChanged { expected, actual });
        }
        Err(error) => return Err(text(error)),
    };

    crate::sync::record(&state, label, address, username);
    let session_id = new_id();
    state.sessions.0.lock().await.insert(session_id.clone(), session);
    tauri::async_runtime::spawn(async move {
        while let Some(event) = events.recv().await {
            let event = match event {
                Event::Output(bytes) => TermEvent::Output {
                    data: BASE64.encode(&bytes),
                },
                Event::Closed { exit_code } => TermEvent::Closed { exit_code },
            };
            if on_event.send(event).is_err() {
                break;
            }
        }
    });
    Ok(Connected::Ok { session_id })
}

/// Treats the address as `ssh` would: it may be an alias from `~/.ssh/config`.
/// Values set in Tosh, on the host or its groups, win over the config.
#[cfg(not(any(target_os = "android", target_os = "ios")))]
fn apply_ssh_config(mut target: Target, port_set: bool) -> Result<Target, String> {
    let user = Some(target.username.as_str()).filter(|u| !u.is_empty());
    let Some(config) = tosh_ssh::config::resolve(&target.address, user) else {
        return Ok(target);
    };
    if config.proxied {
        return Err("this host uses ProxyJump or ProxyCommand, which Tosh does not support yet".into());
    }
    if target.username.is_empty() {
        target.username = config.user;
    }
    if !port_set {
        target.port = config.port;
    }
    target.address = config.hostname;
    if let Credential::Auto {
        identity_files,
        use_agent,
    } = &mut target.credential
    {
        *identity_files = config.identity_files;
        *use_agent = !config.identities_only;
    }
    Ok(target)
}

#[tauri::command]
pub(crate) async fn ssh_write(state: State<'_, AppState>, session_id: String, data: String) -> Result<(), String> {
    if let Some(session) = state.sessions.get(&session_id).await {
        session.write(data.into_bytes()).await;
    }
    Ok(())
}

#[tauri::command]
pub(crate) async fn ssh_resize(
    state: State<'_, AppState>,
    session_id: String,
    cols: u32,
    rows: u32,
) -> Result<(), String> {
    if let Some(session) = state.sessions.get(&session_id).await {
        session.resize(cols, rows).await;
    }
    Ok(())
}

#[tauri::command]
pub(crate) async fn ssh_close(state: State<'_, AppState>, session_id: String) -> Result<(), String> {
    if let Some(session) = state.sessions.0.lock().await.remove(&session_id) {
        session.close().await;
    }
    Ok(())
}
