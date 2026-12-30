//! Vault commands. Passwords and private keys never travel back to the UI.

use std::sync::{Mutex, MutexGuard};

use keel_core::{Auth, Data, Endpoint, Error, Folder, Host, Project, Snippet, SshKey, Vault, new_id};
use keel_ssh::Zeroizing;
use serde::{Deserialize, Serialize};
use tauri::State;

use crate::AppState;

pub(crate) type VaultSlot = Mutex<Option<Vault>>;
type Reply<T> = Result<T, String>;

pub(crate) fn text(error: impl std::fmt::Display) -> String {
    error.to_string()
}

pub(crate) fn slot(state: &AppState) -> MutexGuard<'_, Option<Vault>> {
    state.vault.lock().unwrap_or_else(|poisoned| poisoned.into_inner())
}

pub(crate) fn with_vault<T>(state: &AppState, run: impl FnOnce(&mut Vault) -> keel_core::Result<T>) -> Reply<T> {
    let mut guard = slot(state);
    let vault = guard.as_mut().ok_or("the vault is locked")?;
    run(vault).map_err(text)
}

fn update(state: &AppState, change: impl FnOnce(&mut Data) -> keel_core::Result<()>) -> Reply<()> {
    with_vault(state, |vault| vault.update(change))
}

/// Password hashing is deliberately slow, so it runs off the async threads.
async fn blocking<T: Send + 'static>(run: impl FnOnce() -> keel_core::Result<T> + Send + 'static) -> Reply<T> {
    tauri::async_runtime::spawn_blocking(run)
        .await
        .map_err(text)?
        .map_err(text)
}

#[derive(Serialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum Status {
    Missing,
    Locked,
    Unlocked,
}

#[tauri::command]
pub(crate) fn vault_status(state: State<'_, AppState>) -> Status {
    if slot(&state).is_some() {
        Status::Unlocked
    } else if state.vault_path.exists() {
        Status::Locked
    } else {
        Status::Missing
    }
}

#[tauri::command]
pub(crate) async fn vault_create(state: State<'_, AppState>, password: String) -> Reply<String> {
    let password = Zeroizing::new(password);
    // Settings left by an earlier vault are unreadable with a new key.
    keel_sync::disconnect(&state.sync_path).map_err(text)?;
    let path = state.vault_path.clone();
    let (vault, recovery) = blocking(move || {
        let (mut vault, recovery) = Vault::create(&path, &password)?;
        vault.update(|data| {
            data.upsert_project(Project {
                id: new_id(),
                name: "Personal".into(),
            });
            Ok(())
        })?;
        Ok((vault, recovery))
    })
    .await?;
    *slot(&state) = Some(vault);
    Ok(recovery)
}

#[tauri::command]
pub(crate) async fn vault_unlock(state: State<'_, AppState>, password: String) -> Reply<()> {
    let password = Zeroizing::new(password);
    let path = state.vault_path.clone();
    let vault = blocking(move || Vault::open(&path, &password)).await?;
    *slot(&state) = Some(vault);
    Ok(())
}

#[tauri::command]
pub(crate) async fn vault_recover(state: State<'_, AppState>, recovery: String, password: String) -> Reply<()> {
    let (recovery, password) = (Zeroizing::new(recovery), Zeroizing::new(password));
    let path = state.vault_path.clone();
    let vault = blocking(move || Vault::recover(&path, &recovery, &password)).await?;
    *slot(&state) = Some(vault);
    Ok(())
}

#[tauri::command]
pub(crate) async fn vault_lock(state: State<'_, AppState>, keep_sessions: bool) -> Reply<()> {
    // An idle lock hides the screen and drops the vault, but leaves work running.
    if !keep_sessions {
        state.sessions.close_all().await;
    }
    *slot(&state) = None;
    Ok(())
}

#[derive(Serialize)]
pub(crate) struct Tree {
    projects: Vec<Project>,
    folders: Vec<FolderView>,
    hosts: Vec<HostView>,
    keys: Vec<KeyView>,
    snippets: Vec<Snippet>,
    shares: Vec<ShareView>,
    /// What others compare before sharing with this person.
    fingerprint: Option<String>,
    /// Our key for servers shared with us, if anything is.
    shared_access: Option<SharedAccess>,
}

#[derive(Serialize)]
struct SharedAccess {
    public_key: String,
    fingerprint: String,
    /// The hosts that are signed in to with it unless we choose otherwise, and
    /// the shared groups they arrived in.
    hosts: Vec<String>,
    groups: Vec<String>,
}

/// A share without its key.
#[derive(Serialize)]
struct ShareView {
    id: String,
    kind: keel_core::Root,
    root: String,
    owner: String,
    mine: bool,
    /// Shared items we have changed here, which only we see.
    changed: Vec<String>,
    /// Hosts whose address our password or key has not been allowed at.
    withheld: Vec<WithheldView>,
}

#[derive(Serialize)]
struct WithheldView {
    host: String,
    label: String,
    address: String,
    port: u16,
}

/// A group without its saved password.
#[derive(Serialize)]
struct FolderView {
    id: String,
    project_id: String,
    parent_id: Option<String>,
    name: String,
    username: String,
    port: Option<u16>,
    auth_kind: &'static str,
    key_id: Option<String>,
    mosh: Option<bool>,
    tmux: Option<bool>,
}

fn describe(auth: &Auth) -> (&'static str, Option<String>) {
    match auth {
        Auth::Inherit => ("inherit", None),
        Auth::Auto => ("auto", None),
        Auth::Password { .. } => ("password", None),
        Auth::Key { key_id } => ("key", Some(key_id.clone())),
    }
}

#[derive(Serialize)]
struct HostView {
    id: String,
    project_id: String,
    folder_id: Option<String>,
    label: String,
    address: String,
    port: Option<u16>,
    username: String,
    auth_kind: &'static str,
    key_id: Option<String>,
    mosh: Option<bool>,
    tmux: Option<bool>,
}

#[derive(Serialize)]
struct KeyView {
    id: String,
    name: String,
    public_key: String,
}

#[tauri::command]
pub(crate) fn get_tree(state: State<'_, AppState>) -> Reply<Tree> {
    with_vault(&state, |vault| {
        let data = vault.data();
        let hosts = data.hosts.iter().map(|h| {
            let (auth_kind, key_id) = describe(&h.auth);
            HostView {
                id: h.id.clone(),
                project_id: h.project_id.clone(),
                folder_id: h.folder_id.clone(),
                label: h.label.clone(),
                address: h.address.clone(),
                port: h.port,
                username: h.username.clone(),
                auth_kind,
                key_id,
                mosh: h.mosh,
                tmux: h.tmux,
            }
        });
        let keys = data.keys.iter().map(|k| KeyView {
            id: k.id.clone(),
            name: k.name.clone(),
            public_key: k.public_key.clone(),
        });
        Ok(Tree {
            projects: data.projects.clone(),
            folders: data
                .folders
                .iter()
                .map(|f| {
                    let (auth_kind, key_id) = f.auth.as_ref().map_or(("inherit", None), describe);
                    FolderView {
                        id: f.id.clone(),
                        project_id: f.project_id.clone(),
                        parent_id: f.parent_id.clone(),
                        name: f.name.clone(),
                        username: f.username.clone(),
                        port: f.port,
                        auth_kind,
                        key_id,
                        mosh: f.mosh,
                        tmux: f.tmux,
                    }
                })
                .collect(),
            hosts: hosts.collect(),
            keys: keys.collect(),
            snippets: data.snippets.clone(),
            shares: data
                .shares
                .iter()
                .map(|l| ShareView {
                    id: l.id.clone(),
                    kind: l.kind,
                    root: l.root.clone(),
                    owner: l.owner.clone(),
                    mine: l.mine,
                    changed: data.changed(l),
                    withheld: data
                        .hosts
                        .iter()
                        .filter(|h| l.base.as_ref().is_some_and(|b| b.hosts.iter().any(|s| s.id == h.id)))
                        .filter_map(|h| {
                            let to = data.withheld(h)?;
                            Some(WithheldView {
                                host: h.id.clone(),
                                label: h.label.clone(),
                                address: to.address,
                                port: to.port,
                            })
                        })
                        .collect(),
                })
                .collect(),
            shared_access: data
                .identity
                .as_ref()
                .and_then(|i| i.ssh_public())
                .and_then(|public| {
                    let hosts: Vec<String> = data
                        .hosts
                        .iter()
                        .filter(|h| data.is_received(&h.id))
                        .map(|h| h.id.clone())
                        .collect();
                    let groups = data
                        .folders
                        .iter()
                        .filter(|f| data.is_received(&f.id))
                        .map(|f| f.id.clone())
                        .collect();
                    Some(SharedAccess {
                        groups,
                        fingerprint: keel_ssh::fingerprint_of(public)?,
                        public_key: public.to_string(),
                        hosts,
                    })
                })
                .filter(|a| !a.hosts.is_empty()),
            fingerprint: data
                .identity
                .as_ref()
                .and_then(|i| i.public_key().ok())
                .and_then(|k| keel_core::fingerprint(&k).ok()),
        })
    })
}

/// Puts a shared item, or the whole share, back to what its owner sent.
#[tauri::command]
pub(crate) fn share_reset(state: State<'_, AppState>, share: String, item: Option<String>) -> Reply<()> {
    update(&state, |data| {
        data.reset(&share, item.as_deref());
        Ok(())
    })
}

/// Sends our password or key to a shared host, at the address the user was shown.
#[tauri::command]
pub(crate) fn share_allow(state: State<'_, AppState>, host: String, address: String, port: u16) -> Reply<()> {
    update(&state, |data| {
        data.allow(&host, &Endpoint { address, port });
        Ok(())
    })
}

#[tauri::command]
pub(crate) fn save_project(state: State<'_, AppState>, id: Option<String>, name: String) -> Reply<String> {
    let id = id.unwrap_or_else(new_id);
    if name.trim().eq_ignore_ascii_case("Shared with me") {
        return Err("that name is used for what others share with you".into());
    }
    let project = Project {
        id: id.clone(),
        name: name.trim().into(),
    };
    update(&state, |data| {
        data.upsert_project(project);
        Ok(())
    })?;
    Ok(id)
}

#[tauri::command]
pub(crate) fn delete_project(state: State<'_, AppState>, id: String) -> Reply<()> {
    update(&state, |data| {
        data.delete_project(&id);
        Ok(())
    })
}

#[derive(Deserialize)]
pub(crate) struct FolderInput {
    id: Option<String>,
    project_id: String,
    parent_id: Option<String>,
    name: String,
    #[serde(default)]
    username: String,
    port: Option<u16>,
    auth: Option<AuthInput>,
    mosh: Option<bool>,
    tmux: Option<bool>,
}

#[tauri::command]
pub(crate) fn save_folder(state: State<'_, AppState>, folder: FolderInput) -> Reply<()> {
    update(&state, |data| {
        let previous = data.folders.iter().find(|f| Some(&f.id) == folder.id.as_ref());
        let previous = previous.and_then(|f| f.auth.clone());
        let auth = match folder.auth {
            None | Some(AuthInput::Inherit) => None,
            Some(input) => Some(input.into_auth(previous)?),
        };
        let before = data.clone();
        data.upsert_folder(Folder {
            id: folder.id.unwrap_or_else(new_id),
            project_id: folder.project_id,
            parent_id: folder.parent_id,
            name: folder.name.trim().into(),
            username: folder.username.trim().into(),
            port: folder.port,
            auth,
            mosh: folder.mosh,
            tmux: folder.tmux,
        });
        data.trust_edits(&before);
        Ok(())
    })
}

#[tauri::command]
pub(crate) fn delete_folder(state: State<'_, AppState>, id: String) -> Reply<()> {
    update(&state, |data| {
        data.delete_folder(&id);
        Ok(())
    })
}

#[tauri::command]
pub(crate) fn move_host(
    state: State<'_, AppState>,
    id: String,
    folder_id: Option<String>,
    before: Option<String>,
) -> Reply<()> {
    update(&state, |data| data.move_host(&id, folder_id, before.as_deref()))
}

#[tauri::command]
pub(crate) fn move_folder(
    state: State<'_, AppState>,
    id: String,
    parent_id: Option<String>,
    before: Option<String>,
) -> Reply<()> {
    update(&state, |data| data.move_folder(&id, parent_id, before.as_deref()))
}

#[tauri::command]
pub(crate) fn save_snippet(state: State<'_, AppState>, id: Option<String>, name: String, command: String) -> Reply<()> {
    let snippet = Snippet {
        id: id.unwrap_or_else(new_id),
        name: name.trim().into(),
        command: command.replace("\r\n", "\n").trim_end().into(),
    };
    update(&state, |data| {
        data.upsert_snippet(snippet);
        Ok(())
    })
}

#[tauri::command]
pub(crate) fn delete_snippet(state: State<'_, AppState>, id: String) -> Reply<()> {
    update(&state, |data| {
        data.delete_snippet(&id);
        Ok(())
    })
}

#[derive(Deserialize)]
pub(crate) struct HostInput {
    id: Option<String>,
    project_id: String,
    folder_id: Option<String>,
    label: String,
    address: String,
    port: Option<u16>,
    username: String,
    auth: AuthInput,
    mosh: Option<bool>,
    tmux: Option<bool>,
}

#[derive(Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
enum AuthInput {
    Inherit,
    /// An empty password keeps the one already saved.
    Password {
        password: Option<String>,
    },
    Key {
        key_id: String,
    },
    Auto,
}

impl AuthInput {
    /// `previous` supplies the password when the form leaves it blank.
    fn into_auth(self, previous: Option<Auth>) -> keel_core::Result<Auth> {
        Ok(match self {
            AuthInput::Inherit => Auth::Inherit,
            AuthInput::Auto => Auth::Auto,
            AuthInput::Key { key_id } => Auth::Key { key_id },
            AuthInput::Password { password } => {
                let password = match (password.filter(|p| !p.is_empty()), &previous) {
                    (Some(password), _) => password,
                    (None, Some(Auth::Password { password })) => password.clone(),
                    _ => return Err(Error::Invalid("enter a password".into())),
                };
                Auth::Password { password }
            }
        })
    }
}

#[tauri::command]
pub(crate) fn save_host(state: State<'_, AppState>, host: HostInput) -> Reply<()> {
    update(&state, |data| {
        let previous = data.hosts.iter().find(|h| Some(&h.id) == host.id.as_ref());
        let auth = host.auth.into_auth(previous.map(|h| h.auth.clone()))?;
        let before = data.clone();
        data.upsert_host(Host {
            id: host.id.unwrap_or_else(new_id),
            project_id: host.project_id,
            folder_id: host.folder_id,
            label: host.label.trim().into(),
            address: host.address.trim().into(),
            port: host.port,
            username: host.username.trim().into(),
            auth,
            mosh: host.mosh,
            tmux: host.tmux,
        });
        data.trust_edits(&before);
        Ok(())
    })
}

#[tauri::command]
pub(crate) fn delete_host(state: State<'_, AppState>, id: String) -> Reply<()> {
    update(&state, |data| {
        data.delete_host(&id);
        Ok(())
    })
}

/// Adds the hosts named in `~/.ssh/config` that are not in the project yet.
/// Only the name is saved, so later changes to the config still apply.
#[tauri::command]
pub(crate) fn import_ssh_config(state: State<'_, AppState>, project_id: String) -> Reply<usize> {
    #[cfg(any(target_os = "android", target_os = "ios"))]
    let aliases: Vec<String> = Vec::new();
    #[cfg(not(any(target_os = "android", target_os = "ios")))]
    let aliases = keel_ssh::config::aliases();

    with_vault(&state, |vault| {
        vault.update(|data| {
            let mut added = 0;
            for alias in aliases {
                if data
                    .hosts
                    .iter()
                    .any(|h| h.project_id == project_id && h.address == alias)
                {
                    continue;
                }
                data.upsert_host(Host {
                    id: new_id(),
                    project_id: project_id.clone(),
                    folder_id: None,
                    label: alias.clone(),
                    address: alias,
                    port: None,
                    username: String::new(),
                    auth: Auth::Inherit,
                    mosh: None,
                    tmux: None,
                });
                added += 1;
            }
            Ok(added)
        })
    })
}

fn add_key(
    state: &AppState,
    name: &str,
    private_key: String,
    passphrase: Option<String>,
    public_key: String,
) -> Reply<()> {
    // Built first, so that the secrets are wiped however this ends.
    let key = SshKey {
        id: new_id(),
        name: name.trim().to_string(),
        private_key,
        passphrase,
        public_key,
        origin: Vec::new(),
    };
    if key.name.is_empty() {
        return Err("key name is required".into());
    }
    update(state, |data| {
        // Compare the key itself; the trailing comment may differ.
        let body = |key: &str| key.split_whitespace().nth(1).map(String::from);
        if let Some(saved) = data.keys.iter().find(|k| body(&k.public_key) == body(&key.public_key)) {
            return Err(Error::Invalid(format!("already saved as \"{}\"", saved.name)));
        }
        data.keys.push(key);
        Ok(())
    })
}

#[tauri::command]
pub(crate) fn generate_key(state: State<'_, AppState>, name: String) -> Reply<()> {
    let pair = keel_ssh::generate_key(name.trim()).map_err(text)?;
    add_key(&state, &name, pair.private_key, None, pair.public_key)
}

#[tauri::command]
pub(crate) async fn import_key(
    state: State<'_, AppState>,
    name: String,
    private_key: String,
    passphrase: Option<String>,
) -> Reply<()> {
    let private_key = Zeroizing::new(private_key);
    let passphrase = passphrase.filter(|p| !p.is_empty()).map(Zeroizing::new);
    let (private_key, passphrase, public_key) = tauri::async_runtime::spawn_blocking(move || {
        let unix = Zeroizing::new(private_key.trim().replace("\r\n", "\n"));
        let private_key = Zeroizing::new(format!("{}\n", unix.as_str()));
        let secret = passphrase.as_ref().map(|p| p.as_str());
        keel_ssh::public_key_of(&private_key, secret).map(|public| (private_key, passphrase, public))
    })
    .await
    .map_err(text)?
    .map_err(text)?;
    // The vault takes over, and wipes these itself.
    let passphrase = passphrase.map(|mut p| std::mem::take(&mut *p));
    let mut private_key = private_key;
    add_key(&state, &name, std::mem::take(&mut *private_key), passphrase, public_key)
}

#[tauri::command]
pub(crate) fn delete_key(state: State<'_, AppState>, id: String) -> Reply<()> {
    update(&state, |data| data.delete_key(&id))
}

#[tauri::command]
pub(crate) fn forget_host_key(state: State<'_, AppState>, host_id: String) -> Reply<()> {
    update(&state, |data| {
        let host = data
            .hosts
            .iter()
            .find(|h| h.id == host_id)
            .ok_or_else(|| Error::Invalid("no such host".into()))?;
        let (address, port) = (host.address.clone(), data.effective(host).port.unwrap_or(22));
        data.forget(&address, port);
        Ok(())
    })
}
