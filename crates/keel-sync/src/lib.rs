//! Keeps the local vault and a server's copy the same.
//!
//! Each device remembers what it last agreed with the server, merges the
//! changes made on both sides since then, and uploads the result.

mod client;
mod oidc;
mod share;

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::{Mutex, MutexGuard};
use std::time::{SystemTime, UNIX_EPOCH};

use keel_core::{Data, Header, Vault, align_projects, merge, write_private};
use serde::{Deserialize, Serialize};
use zeroize::{Zeroize, Zeroizing};

use client::Client;
pub use client::{Activity, check_url};
pub use oidc::{Login, Session, begin_sign_in};
pub use share::{
    Invite, InvitedHost, Member, Person, accept, cancel_invite, decline, find_person, invite, leave, member_keys,
    members, redeem, remove_member, share,
};

#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error("the vault is locked")]
    Locked,
    #[error("sync is not set up")]
    NotConnected,
    /// The server's vault was made on another device.
    #[error("enter the master password of the vault on the server")]
    NeedsPassword,
    #[error("the server does not have that; it may need updating")]
    NotFound,
    #[error("your sign-in provider did not give a verified email address, so sharing is unavailable")]
    NoEmail,
    /// The account's vault was erased, by someone who lost its password.
    #[error(
        "this account's vault was erased from another device, so syncing has stopped. Nothing was uploaded and this device keeps its copy. Disconnect to use it only here; connecting again would upload it as the account's new vault"
    )]
    Erased,
    #[error("your sign-in has expired; sign in again")]
    SignInAgain,
    #[error("{0}")]
    Server(String),
    #[error(transparent)]
    Vault(#[from] keel_core::Error),
}

/// Stored beside the vault, encrypted with its key, since it holds the token.
#[derive(Clone, Serialize, Deserialize)]
struct Settings {
    server: String,
    /// Empty when signed in with an account.
    token: String,
    #[serde(default)]
    session: Option<Session>,
    record_activity: bool,
    revision: u64,
    last_sync: u64,
    /// Contents and header as last agreed with the server.
    base: Data,
    header: Header,
    /// Each share's contents as this device last agreed them.
    #[serde(default)]
    shares: BTreeMap<String, Data>,
}

/// The sign-in and the vault contents wipe themselves.
impl Drop for Settings {
    fn drop(&mut self) {
        self.token.zeroize();
    }
}

#[derive(Serialize)]
pub struct Status {
    pub server: String,
    /// The signed-in account, or `None` when using a token.
    pub account: Option<String>,
    pub record_activity: bool,
    pub last_sync: u64,
}

#[derive(Debug, Default, Serialize)]
pub struct Outcome {
    /// Whether the local vault changed.
    pub changed: bool,
    pub conflicts: usize,
    /// Shares waiting for the user to accept or decline them.
    pub pending: Vec<Invite>,
    /// Shares that could not be brought up to date, and why.
    pub problems: Vec<String>,
    /// Those of them on shares in the vault, where changes may not have been sent.
    #[serde(skip)]
    pub unsynced: Vec<String>,
}

type Slot = Mutex<Option<Vault>>;

fn lock(slot: &Slot) -> MutexGuard<'_, Option<Vault>> {
    slot.lock().unwrap_or_else(|poisoned| poisoned.into_inner())
}

fn now() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |d| d.as_secs())
}

fn load(vault: &Vault, path: &Path) -> Result<Settings, Error> {
    let text = std::fs::read_to_string(path).map_err(|e| match e.kind() {
        std::io::ErrorKind::NotFound => Error::NotConnected,
        _ => Error::Vault(e.into()),
    })?;
    let plain = vault.open_local(&text)?;
    serde_json::from_slice(&plain).map_err(|_| Error::Vault(keel_core::Error::Corrupt))
}

/// Who this device syncs as. Stored unencrypted beside the settings, so that
/// the lock screen can say: someone locked out may not remember.
#[derive(Debug, Serialize, Deserialize)]
pub struct Account {
    pub server: String,
    /// The signed-in account, or `None` when using a token.
    pub account: Option<String>,
}

fn account_path(path: &Path) -> PathBuf {
    path.with_extension("account.json")
}

/// Readable while the vault is locked. `None` if not known.
pub fn account(path: &Path) -> Option<Account> {
    serde_json::from_slice(&std::fs::read(account_path(path)).ok()?).ok()
}

fn save(vault: &Vault, path: &Path, settings: &Settings) -> Result<(), Error> {
    let plain = serde_json::to_vec(settings).map_err(|_| Error::Vault(keel_core::Error::Corrupt))?;
    let plain = Zeroizing::new(plain);
    write_private(path, vault.seal_local(&plain)?.as_bytes())?;
    let account = Account {
        server: settings.server.clone(),
        account: settings.session.as_ref().map(|s| s.name.clone()),
    };
    let account = serde_json::to_vec(&account).map_err(|_| Error::Vault(keel_core::Error::Corrupt))?;
    write_private(&account_path(path), &account)?;
    Ok(())
}

fn settings(slot: &Slot, path: &Path) -> Result<Settings, Error> {
    load(lock(slot).as_ref().ok_or(Error::Locked)?, path)
}

pub fn status(slot: &Slot, path: &Path) -> Result<Option<Status>, Error> {
    match settings(slot, path) {
        Ok(s) => Ok(Some(Status {
            server: s.server.clone(),
            account: s.session.as_ref().map(|s| s.name.clone()),
            record_activity: s.record_activity,
            last_sync: s.last_sync,
        })),
        Err(Error::NotConnected) => Ok(None),
        Err(error) => Err(error),
    }
}

pub fn disconnect(path: &Path) -> Result<(), Error> {
    remove(&account_path(path))?;
    remove(path)
}

fn remove(path: &Path) -> Result<(), Error> {
    match std::fs::remove_file(path) {
        Err(e) if e.kind() != std::io::ErrorKind::NotFound => Err(Error::Vault(e.into())),
        _ => Ok(()),
    }
}

/// Removes everything Keel keeps in these files, without needing the password.
/// The server's copy is not touched. Each file is tried, whatever fails.
pub fn erase(vault_path: &Path, path: &Path) -> Result<(), Error> {
    let account = account_path(path);
    let mut result = Ok(());
    for file in [vault_path, path, account.as_path()] {
        // And what an interrupted write may have left beside it.
        for file in [file.to_path_buf(), file.with_extension("tmp")] {
            result = result.and(remove(&file));
        }
    }
    result
}

/// Deletes the account's vault on the server, for someone who has lost its
/// password. Other devices that synced it stop, and keep their copies.
pub fn erase_server_vault(server: &str, mut credential: Credential) -> Result<(), Error> {
    credential.client(server)?.erase()
}

/// Removes the account and its data from this device. The server keeps its
/// copy; sync first, or changes made since the last sync are lost.
pub fn sign_out(slot: &Slot, vault_path: &Path, path: &Path) -> Result<(), Error> {
    let mut guard = lock(slot);
    let settings = load(guard.as_ref().ok_or(Error::Locked)?, path)?;
    if let Some(session) = &settings.session {
        session.revoke();
    }
    std::fs::remove_file(vault_path).map_err(|e| Error::Vault(e.into()))?;
    *guard = None;
    disconnect(path)
}

/// How a device proves which account it is.
pub enum Credential<'a> {
    Token(&'a str),
    /// Borrowed, so a refreshed sign-in is not lost if a later step fails.
    Account(&'a mut Session),
}

impl Credential<'_> {
    fn client(&mut self, server: &str) -> Result<Client, Error> {
        match self {
            Self::Token(token) => Client::new(server, token),
            Self::Account(session) => {
                // A token must only ever go to the server it was made for.
                if session.server != check_url(server)? {
                    return Err(Error::Server("sign in again for this server".into()));
                }
                session.refresh()?;
                Client::new(server, session.access_token())
            }
        }
    }

    fn stored(&self) -> (String, Option<Session>) {
        match self {
            Self::Token(token) => (token.trim().into(), None),
            Self::Account(session) => (String::new(), Some((**session).clone())),
        }
    }
}

/// A client for the saved settings, refreshing an expired sign-in first.
fn authorised(slot: &Slot, path: &Path, settings: &mut Settings) -> Result<Client, Error> {
    let Some(session) = &mut settings.session else {
        return Client::new(&settings.server, &settings.token);
    };
    let refreshed = session.refresh()?;
    let client = Client::new(&settings.server, session.access_token())?;
    if refreshed {
        // At once: the old refresh token may no longer work.
        save(lock(slot).as_ref().ok_or(Error::Locked)?, path, settings)?;
    }
    Ok(client)
}

/// Replaces an expired sign-in, keeping what was last agreed with the server.
pub fn sign_in_again(slot: &Slot, path: &Path, session: Session) -> Result<(), Error> {
    let mut settings = settings(slot, path)?;
    let same = settings
        .session
        .as_ref()
        .is_some_and(|old| old.server == session.server && old.subject == session.subject);
    if !same {
        return Err(Error::Server("that is a different account; disconnect first".into()));
    }
    settings.session = Some(session);
    save(lock(slot).as_ref().ok_or(Error::Locked)?, path, &settings)
}

/// Sets up syncing from a device that already has a vault. If the server holds
/// a vault from elsewhere, the two are joined and this device takes on its key
/// and master password.
pub fn connect(
    slot: &Slot,
    path: &Path,
    server: &str,
    mut credential: Credential,
    password: Option<&str>,
    record_activity: bool,
) -> Result<Outcome, Error> {
    let client = credential.client(server)?;
    let remote = client.download()?;
    let mut outcome = Outcome::default();
    // A vault from elsewhere is opened with its password. That is deliberately
    // slow, so it happens while ours is not held locked.
    let other = match &remote.vault {
        Some(text) => {
            let ours = lock(slot).as_ref().ok_or(Error::Locked)?.read_copy(text);
            match ours {
                Ok(_) => None,
                Err(keel_core::Error::WrongSecret) => {
                    let password = password.ok_or(Error::NeedsPassword)?;
                    Some(Vault::read_copy_with_password(text, password)?)
                }
                Err(error) => return Err(error.into()),
            }
        }
        None => None,
    };
    let settings = {
        let mut guard = lock(slot);
        let vault = guard.as_mut().ok_or(Error::Locked)?;
        let mut base = Data::default();
        if let Some(copy) = other {
            let mut ours = vault.data().clone();
            align_projects(&mut ours, &copy.data);
            let merged = merge(&base, &ours, &copy.data);
            vault.adopt(&copy, merged.data)?;
            outcome.changed = true;
            // The server's contents are now part of ours.
            base = copy.data;
        }
        let (token, session) = credential.stored();
        let settings = Settings {
            server: check_url(server)?,
            token,
            session,
            record_activity,
            // So that a vault erased before the first upload is noticed.
            revision: if remote.vault.is_some() { remote.revision } else { 0 },
            last_sync: 0,
            base,
            header: vault.header().clone(),
            shares: BTreeMap::new(),
        };
        save(vault, path, &settings)?;
        settings
    };
    let synced = exchange(slot, path, &client, settings)?;
    Ok(Outcome {
        changed: outcome.changed || synced.changed,
        ..synced
    })
}

/// Whether the account already has a vault, which decides what first launch asks for.
pub fn has_vault(server: &str, mut credential: Credential) -> Result<bool, Error> {
    Ok(credential.client(server)?.download()?.vault.is_some())
}

/// Sets up a new device from the vault on the server.
pub fn restore(
    vault_path: &Path,
    path: &Path,
    server: &str,
    mut credential: Credential,
    password: &str,
) -> Result<Vault, Error> {
    let remote = credential.client(server)?.download()?;
    let text = remote
        .vault
        .ok_or_else(|| Error::Server("this account has no vault yet; connect your other device first".into()))?;
    let vault = Vault::restore(vault_path, &text, password)?;
    let (token, session) = credential.stored();
    let settings = Settings {
        server: check_url(server)?,
        token,
        session,
        record_activity: false,
        revision: remote.revision,
        last_sync: now(),
        base: vault.data().clone(),
        header: vault.header().clone(),
        shares: BTreeMap::new(),
    };
    if let Err(error) = save(&vault, path, &settings) {
        // Left behind, it would stop the next attempt with "already exists".
        let _ = std::fs::remove_file(vault_path);
        return Err(error);
    }
    Ok(vault)
}

pub fn sync(slot: &Slot, path: &Path) -> Result<Outcome, Error> {
    let mut settings = settings(slot, path)?;
    let client = authorised(slot, path, &mut settings)?;
    let account = settings.session.is_some();
    let mut outcome = exchange(slot, path, &client, settings.clone())?;
    if account {
        let mut current = self::settings(slot, path)?;
        match share::exchange(slot, path, &client, &mut current) {
            // What arrived, and our key, belong in the personal vault too.
            Ok(shared) => {
                outcome.pending = shared.pending;
                outcome.problems = shared.problems;
                outcome.unsynced = shared.unsynced;
                if shared.changed {
                    let again = exchange(slot, path, &client, current)?;
                    outcome.conflicts += again.conflicts;
                    outcome.changed = true;
                }
            }
            // A server from before sharing.
            Err(Error::NotFound) => {}
            // Harmless with nothing shared. Otherwise changes may be unsent,
            // and signing out must not take them for saved.
            Err(error @ Error::NoEmail) => {
                if lock(slot).as_ref().is_some_and(|v| !v.data().shares.is_empty()) {
                    let problem = format!("Shares were not synced: {error}.");
                    outcome.problems.push(problem.clone());
                    outcome.unsynced.push(problem);
                }
            }
            Err(error) => return Err(error),
        }
    }
    Ok(outcome)
}

/// Where to report connections to, ready signed in.
pub struct Recorder(Client);

impl Recorder {
    /// Reports a connection. The server can read it.
    pub fn record(&self, mut activity: Activity) -> Result<(), Error> {
        activity.at = now();
        self.0.record(&activity)
    }
}

/// `None` unless the user turned activity recording on. This may refresh the
/// sign-in, so it needs the same turn as a sync; sending the report does not.
pub fn recorder(slot: &Slot, path: &Path) -> Result<Option<Recorder>, Error> {
    let mut settings = settings(slot, path)?;
    if !settings.record_activity {
        return Ok(None);
    }
    authorised(slot, path, &mut settings).map(|client| Some(Recorder(client)))
}

/// The vault is not held locked while talking to the server, so the app stays
/// usable on a slow network.
fn exchange(slot: &Slot, path: &Path, client: &Client, mut settings: Settings) -> Result<Outcome, Error> {
    let mut outcome = Outcome::default();
    for _ in 0..3 {
        let remote = client.download()?;
        // Once synced, no vault means it was erased: ours must not go back up.
        if remote.vault.is_none() && settings.revision > 0 {
            return Err(Error::Erased);
        }
        if remote.vault.is_some() && remote.revision < settings.revision {
            return Err(Error::Server(
                "the server has an older copy than this device last saw; disconnect and connect again".into(),
            ));
        }

        let (data, header, upload) = {
            let mut guard = lock(slot);
            let vault = guard.as_mut().ok_or(Error::Locked)?;
            let ours = vault.data().clone();
            let (data, header, theirs) = match &remote.vault {
                Some(text) => {
                    let copy = vault.read_copy(text).map_err(|e| match e {
                        keel_core::Error::WrongSecret => {
                            Error::Server("the server now holds a different vault; disconnect and connect again".into())
                        }
                        other => other.into(),
                    })?;
                    let merged = merge(&settings.base, &ours, &copy.data);
                    outcome.conflicts += merged.conflicts;
                    // A password reset here has to reach the server, not be undone by it.
                    let header = if *vault.header() == settings.header {
                        copy.header.clone()
                    } else {
                        vault.header().clone()
                    };
                    (merged.data, header, Some((copy.header, copy.data)))
                }
                None => (ours.clone(), vault.header().clone(), None),
            };
            if data != ours || header != *vault.header() {
                outcome.changed |= data != ours;
                vault.replace(header.clone(), data)?;
            }
            // As saved, which may differ from what was merged.
            let data = vault.data().clone();
            let current = theirs.is_some_and(|(h, d)| h == header && d == data);
            let upload = if current { None } else { Some(vault.export()?) };
            (data, header, upload)
        };

        let revision = match upload {
            None => remote.revision,
            Some(text) => match client.upload(remote.revision, &text, settings.revision == 0)? {
                Some(revision) => revision,
                None => continue,
            },
        };
        settings.revision = revision;
        settings.base = data;
        settings.header = header;
        settings.last_sync = now();
        save(lock(slot).as_ref().ok_or(Error::Locked)?, path, &settings)?;
        return Ok(outcome);
    }
    Err(Error::Server("other devices keep saving; try again".into()))
}
