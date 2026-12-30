//! Accounts and their data as plain files: one encrypted vault per account,
//! its earlier versions, an activity log, and shared documents. Nothing here can
//! decrypt a vault or a share.

use std::collections::BTreeMap;
use std::fs::{self, OpenOptions};
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};
use std::time::SystemTime;

use data_encoding::{BASE32_NOPAD, HEXLOWER};
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

const HISTORY: u64 = 20;
/// Disk for one vault's versions. Fewer than `HISTORY` are kept of a large one.
const VAULT_HISTORY_BYTES: u64 = 64 * 1024 * 1024;
/// How many vaults set aside by a reset are kept for one account.
const RESET_COPIES: usize = 5;
const LOG_LIMIT: u64 = 10 * 1024 * 1024;
const ACCOUNT: &str = "oidc-";

pub struct Store(PathBuf);

/// How long an invite code can be used.
const INVITE_LIFETIME: u64 = 7 * 24 * 60 * 60;

#[derive(Default, Serialize, Deserialize)]
pub struct Stored {
    pub revision: u64,
    pub vault: Option<String>,
}

/// What a signed-in account publishes so that others can share with it.
#[derive(Serialize, Deserialize)]
pub(crate) struct Profile {
    pub public_key: String,
    pub email: String,
    pub name: String,
    /// Whether the provider had verified `email` when this was published.
    /// Profiles from before this was recorded count as not.
    #[serde(default)]
    pub email_verified: bool,
}

/// Who may see a share.
#[derive(Serialize, Deserialize)]
pub(crate) struct Share {
    pub owner: String,
    /// By account, the owner included.
    pub members: BTreeMap<String, Member>,
}

/// Name and email are as they were when the key was sealed for this member.
#[derive(Clone, Serialize, Deserialize)]
pub(crate) struct Member {
    pub name: String,
    pub email: String,
    pub editor: bool,
    pub sealed_key: String,
    /// Sent by a member who joined with an invite code, for the owner to check.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub proof: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ssh_key: Option<String>,
}

/// An invitation to a share. The parcel is encrypted with a key taken from the
/// code, which the server never sees.
#[derive(Serialize, Deserialize)]
pub(crate) struct Invite {
    /// The account that made it.
    pub owner: String,
    pub share: String,
    pub email: String,
    pub parcel: String,
    /// Seconds since 1970, by the server's clock.
    pub created: u64,
}

#[derive(Serialize, Deserialize)]
pub(crate) struct Document {
    pub revision: u64,
    pub doc: String,
}

/// What may be removed to make room, first to last.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum Spare {
    /// Old versions of the share being written, so that whoever writes one share
    /// uses up its own history before anything else.
    Written,
    Deleted,
    /// Old versions of the owner's other shares.
    Other,
    /// The newest version of a live share which differs from its document.
    LastBefore,
}

#[derive(Serialize, Deserialize)]
pub struct Activity {
    pub at: u64,
    pub host: String,
    pub address: String,
    pub username: String,
    pub device: String,
}

impl Store {
    pub fn new(dir: impl Into<PathBuf>) -> io::Result<Self> {
        let dir = dir.into();
        private_dir(&dir)?;
        Ok(Self(dir))
    }

    /// Creates an account and returns its token. Only a hash is kept.
    pub fn add_user(&self, name: &str) -> io::Result<String> {
        let valid = |c: char| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-' || c == '_';
        if name.is_empty() || name.len() > 32 || !name.chars().all(valid) {
            return Err(invalid("use 1-32 characters: a-z, 0-9, - and _"));
        }
        if name.starts_with(ACCOUNT) {
            return Err(invalid("names starting with oidc- are used for sign-in accounts"));
        }
        let mut users = self.users()?;
        if users.contains_key(name) {
            return Err(invalid("that user already exists"));
        }
        let mut raw = [0u8; 32];
        getrandom::fill(&mut raw).map_err(|e| invalid(&e.to_string()))?;
        let token = BASE32_NOPAD.encode(&raw).to_ascii_lowercase();
        users.insert(name.into(), hash(&token));
        self.save_users(&users)?;
        Ok(token)
    }

    /// Ends the account's access. Its data is kept.
    pub fn remove_user(&self, name: &str) -> io::Result<()> {
        let mut users = self.users()?;
        users.remove(name).ok_or_else(|| invalid("no such user"))?;
        self.save_users(&users)
    }

    /// The data folder name for a signed-in account, created on first use. It
    /// comes from the provider's subject, which never changes, not from a name.
    pub fn account(&self, issuer: &str, subject: &str, name: &str) -> io::Result<String> {
        let digest = hash(&format!("{issuer}\n{subject}"));
        let id = format!("{ACCOUNT}{}", &digest[..32]);
        let dir = self.dir(&id);
        let label = dir.join("name");
        if fs::read_to_string(&label).ok().as_deref() != Some(name) {
            private_dir(&dir)?;
            private()
                .write(true)
                .truncate(true)
                .open(label)?
                .write_all(name.as_bytes())?;
        }
        Ok(id)
    }

    /// Signed-in accounts as (folder, username), for whoever runs the server.
    pub fn accounts(&self) -> io::Result<Vec<(String, String)>> {
        let entries = match fs::read_dir(self.0.join("users")) {
            Ok(entries) => entries,
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(Vec::new()),
            Err(e) => return Err(e),
        };
        let mut found = Vec::new();
        for entry in entries {
            let id = entry?.file_name().to_string_lossy().into_owned();
            if id.starts_with(ACCOUNT) {
                let name = fs::read_to_string(self.dir(&id).join("name")).unwrap_or_default();
                found.push((id, name));
            }
        }
        found.sort();
        Ok(found)
    }

    pub fn user_for(&self, token: &str) -> io::Result<Option<String>> {
        let wanted = hash(token);
        Ok(self.users()?.into_iter().find(|(_, h)| *h == wanted).map(|(n, _)| n))
    }

    pub fn load(&self, user: &str) -> io::Result<Stored> {
        match fs::read(self.dir(user).join("vault.json")) {
            Ok(bytes) => serde_json::from_slice(&bytes).map_err(io::Error::other),
            Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(Stored::default()),
            Err(e) => Err(e),
        }
    }

    /// Saves if `base` is still current, returning the new revision. Callers
    /// must not run two saves at once.
    pub fn save(&self, user: &str, base: u64, vault: String) -> io::Result<Option<u64>> {
        if revision_of(&self.dir(user).join("vault.json"))?.unwrap_or(0) != base {
            return Ok(None);
        }
        let next = Stored {
            revision: base + 1,
            vault: Some(vault),
        };
        let bytes = serde_json::to_vec(&next).map_err(io::Error::other)?;
        save_version(&self.dir(user), "vault.json", next.revision, &bytes)?;
        // The vault is saved by now, so failing to tidy must not report otherwise.
        if let Err(e) = trim_history(&self.dir(user).join("history"), next.revision, VAULT_HISTORY_BYTES) {
            eprintln!("could not trim vault history: {e}");
        }
        Ok(Some(next.revision))
    }

    /// Leaves the account without a vault, one revision on. The revision alone
    /// stops no device, which could download it and upload its old vault on
    /// top, so uploads must also check `was_reset`. The vault is set aside in
    /// `reset-vaults/`, which uploads and history trimming never touch. Says
    /// whether there was a vault. Callers must not run this and a save at once.
    pub(crate) fn reset_vault(&self, user: &str) -> io::Result<bool> {
        let current = self.load(user)?;
        if current.vault.is_none() {
            return Ok(false);
        }
        let dir = self.dir(user);
        let aside = dir.join("reset-vaults");
        keep_copy(&dir.join("vault.json"), &aside, current.revision)?;
        let mut copies = versions(&aside)?;
        copies.sort();
        let extra = copies.len().saturating_sub(RESET_COPIES);
        for (_, path) in copies.into_iter().take(extra) {
            fs::remove_file(path)?;
        }
        let next = Stored {
            revision: current.revision + 1,
            vault: None,
        };
        let bytes = serde_json::to_vec(&next).map_err(io::Error::other)?;
        save_version(&dir, "vault.json", next.revision, &bytes)?;
        Ok(true)
    }

    /// Whether the account was reset and has had no vault since.
    pub(crate) fn was_reset(&self, user: &str) -> io::Result<bool> {
        let path = self.dir(user).join("vault.json");
        // Only an empty vault is this small, so a full one is not read.
        if !size_of(&path)?.is_some_and(|(size, _)| size <= 64) {
            return Ok(false);
        }
        let stored: Option<Stored> = read_json(&path)?;
        Ok(stored.is_some_and(|s| s.revision > 0 && s.vault.is_none()))
    }

    /// Says whether there was one.
    pub(crate) fn delete_profile(&self, account: &str) -> io::Result<bool> {
        let path = self.dir(account).join("profile.json");
        let had = path.try_exists()?;
        remove_if_there(&path)?;
        Ok(had)
    }

    pub(crate) fn profile(&self, account: &str) -> io::Result<Option<Profile>> {
        read_json(&self.dir(account).join("profile.json"))
    }

    pub(crate) fn save_profile(&self, account: &str, profile: &Profile) -> io::Result<()> {
        let bytes = serde_json::to_vec(profile).map_err(io::Error::other)?;
        replace(&self.dir(account).join("profile.json"), &bytes)
    }

    /// Invite `id`, which callers must have checked is safe as a file name. One
    /// past its time is removed and not returned.
    pub(crate) fn invite(&self, id: &str) -> io::Result<Option<Invite>> {
        let path = self.invite_path(id);
        let found: Option<Invite> = read_json(&path)?;
        match found {
            Some(invite) if now().saturating_sub(invite.created) >= INVITE_LIFETIME => {
                remove_if_there(&path)?;
                Ok(None)
            }
            other => Ok(other),
        }
    }

    /// Every open invite as (id, invite).
    pub(crate) fn invites(&self) -> io::Result<Vec<(String, Invite)>> {
        let entries = match fs::read_dir(self.0.join("invites")) {
            Ok(entries) => entries,
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(Vec::new()),
            Err(e) => return Err(e),
        };
        let mut found = Vec::new();
        for entry in entries {
            let name = entry?.file_name().to_string_lossy().into_owned();
            // A half-written one has another extension.
            let Some(id) = name.strip_suffix(".json") else {
                continue;
            };
            if let Some(invite) = self.invite(id)? {
                found.push((id.into(), invite));
            }
        }
        Ok(found)
    }

    pub(crate) fn save_invite(&self, id: &str, invite: &Invite) -> io::Result<()> {
        private_dir(&self.0.join("invites"))?;
        let bytes = serde_json::to_vec(invite).map_err(io::Error::other)?;
        replace(&self.invite_path(id), &bytes)
    }

    pub(crate) fn delete_invite(&self, id: &str) -> io::Result<()> {
        remove_if_there(&self.invite_path(id))
    }

    fn invite_path(&self, id: &str) -> PathBuf {
        self.0.join("invites").join(format!("{id}.json"))
    }

    /// Every published profile as (account, profile).
    pub(crate) fn profiles(&self) -> io::Result<Vec<(String, Profile)>> {
        let mut found = Vec::new();
        for (id, _) in self.accounts()? {
            if let Some(profile) = self.profile(&id)? {
                found.push((id, profile));
            }
        }
        Ok(found)
    }

    /// Share `id`, which callers must have checked is safe as a file name.
    pub(crate) fn share(&self, id: &str) -> io::Result<Option<Share>> {
        read_json(&self.share_dir(id).join("share.json"))
    }

    pub(crate) fn shares(&self) -> io::Result<Vec<(String, Share)>> {
        self.shares_in("shares")
    }

    fn shares_in(&self, folder: &str) -> io::Result<Vec<(String, Share)>> {
        let entries = match fs::read_dir(self.0.join(folder)) {
            Ok(entries) => entries,
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(Vec::new()),
            Err(e) => return Err(e),
        };
        let mut found = Vec::new();
        for entry in entries {
            let id = entry?.file_name().to_string_lossy().into_owned();
            if let Some(share) = read_json(&self.0.join(folder).join(&id).join("share.json"))? {
                found.push((id, share));
            }
        }
        found.sort_by(|a, b| a.0.cmp(&b.0));
        Ok(found)
    }

    /// Whether `id` was ever used: a deleted share keeps its id.
    pub(crate) fn share_taken(&self, id: &str) -> io::Result<bool> {
        Ok(self.share(id)?.is_some() || self.0.join("deleted-shares").join(id).try_exists()?)
    }

    pub(crate) fn create_share(&self, id: &str, share: &Share, doc: &Document) -> io::Result<()> {
        private_dir(&self.share_dir(id))?;
        self.save_document(id, doc)?;
        // Last: a share exists once this file does.
        self.save_share(id, share)
    }

    pub(crate) fn save_share(&self, id: &str, share: &Share) -> io::Result<()> {
        let bytes = serde_json::to_vec(share).map_err(io::Error::other)?;
        replace(&self.share_dir(id).join("share.json"), &bytes)
    }

    pub(crate) fn document(&self, id: &str) -> io::Result<Option<Document>> {
        read_json(&self.share_dir(id).join("doc.json"))
    }

    pub(crate) fn document_revision(&self, id: &str) -> io::Result<Option<u64>> {
        revision_of(&self.share_dir(id).join("doc.json"))
    }

    pub(crate) fn save_document(&self, id: &str, doc: &Document) -> io::Result<()> {
        let bytes = serde_json::to_vec(doc).map_err(io::Error::other)?;
        save_version(&self.share_dir(id), "doc.json", doc.revision, &bytes)
    }

    /// Moves the share aside rather than deleting it, without its old versions.
    pub(crate) fn delete_share(&self, id: &str) -> io::Result<()> {
        let deleted = self.0.join("deleted-shares");
        private_dir(&deleted)?;
        fs::rename(self.share_dir(id), deleted.join(id))?;
        match fs::remove_dir_all(deleted.join(id).join("history")) {
            Err(e) if e.kind() != io::ErrorKind::NotFound => Err(e),
            _ => Ok(()),
        }
    }

    /// Makes room for `need` more bytes of documents belonging to `owner`, who
    /// may use `cap`. In the order of `Spare`, oldest first within each, files
    /// are removed until the rest fits. `false` if the current documents alone
    /// leave no room; nothing is removed then. `replacing` is the share whose
    /// document is about to be overwritten. A replacement no larger than that
    /// document (`need` is twice its size) is always let in, so that an owner
    /// already over `cap` can still shrink.
    ///
    /// The version of each live share to go back to is kept even over `cap`,
    /// up to `cap` bytes of such versions.
    pub(crate) fn make_room(&self, owner: &str, replacing: Option<&str>, need: u64, cap: u64) -> io::Result<bool> {
        // Its history copy may have gone while another share was written.
        if let Some(id) = replacing {
            self.keep_version(id)?;
        }
        let mut kept = need;
        let mut grows = true;
        // (when to go, when written, size, file)
        let mut spare = Vec::new();
        for (folder, live) in [("deleted-shares", false), ("shares", true)] {
            for (id, share) in self.shares_in(folder)? {
                if share.owner != owner {
                    continue;
                }
                let dir = self.0.join(folder).join(&id);
                let written = replacing == Some(id.as_str());
                let mut add = |class: Spare, path: PathBuf| -> io::Result<()> {
                    if let Some((size, at)) = size_of(&path)? {
                        spare.push((class, at, size, path));
                    }
                    Ok(())
                };
                if !live {
                    add(Spare::Deleted, dir.join("doc.json"))?;
                    continue;
                }
                let size = size_of(&dir.join("doc.json"))?.map_or(0, |(size, _)| size);
                if written {
                    grows = need / 2 > size;
                } else {
                    kept += size;
                }
                let current = revision_of(&dir.join("doc.json"))?.unwrap_or(0);
                let versions = versions(&dir.join("history"))?;
                // What the share held before its latest change. For the one
                // being written that change is this one, so it is the current
                // document.
                let back = versions
                    .iter()
                    .map(|(revision, _)| *revision)
                    .filter(|r| *r < current || (written && *r == current))
                    .max();
                for (revision, path) in versions {
                    let class = match () {
                        () if back == Some(revision) => Spare::LastBefore,
                        () if written => Spare::Written,
                        () => Spare::Other,
                    };
                    add(class, path)?;
                }
            }
        }
        if kept > cap && grows {
            return Ok(false);
        }
        let mut total = kept + spare.iter().map(|(_, _, size, _)| size).sum::<u64>();
        let mut last: u64 = spare
            .iter()
            .filter(|(class, ..)| *class == Spare::LastBefore)
            .map(|(_, _, size, _)| size)
            .sum();
        spare.sort();
        for (class, _, size, path) in spare {
            if total <= cap {
                break;
            }
            if class == Spare::LastBefore {
                if last <= cap {
                    break;
                }
                last -= size;
            }
            fs::remove_file(&path)?;
            total -= size;
            // With its document gone, a deleted share needs no record of who
            // owned it. The folder stays, so that the id is never used again.
            if class == Spare::Deleted {
                fs::remove_file(path.with_file_name("share.json"))?;
            }
        }
        Ok(true)
    }

    /// Puts the document of share `id` among its versions if it is not there,
    /// so that replacing the document does not lose it.
    fn keep_version(&self, id: &str) -> io::Result<()> {
        let Some(revision) = self.document_revision(id)? else {
            return Ok(());
        };
        let dir = self.share_dir(id);
        keep_copy(&dir.join("doc.json"), &dir.join("history"), revision)
    }

    fn share_dir(&self, id: &str) -> PathBuf {
        self.0.join("shares").join(id)
    }

    pub fn record(&self, user: &str, activity: &Activity) -> io::Result<()> {
        let dir = self.dir(user);
        private_dir(&dir)?;
        let path = dir.join("activity.jsonl");
        if fs::metadata(&path).is_ok_and(|m| m.len() > LOG_LIMIT) {
            fs::rename(&path, dir.join("activity.old.jsonl"))?;
        }
        let mut line = serde_json::to_vec(activity).map_err(io::Error::other)?;
        line.push(b'\n');
        private().append(true).open(path)?.write_all(&line)
    }

    pub fn activity(&self, user: &str) -> io::Result<String> {
        match fs::read_to_string(self.dir(user).join("activity.jsonl")) {
            Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(String::new()),
            other => other,
        }
    }

    fn dir(&self, user: &str) -> PathBuf {
        self.0.join("users").join(user)
    }

    fn users(&self) -> io::Result<BTreeMap<String, String>> {
        match fs::read(self.0.join("users.json")) {
            Ok(bytes) => serde_json::from_slice(&bytes).map_err(io::Error::other),
            Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(BTreeMap::new()),
            Err(e) => Err(e),
        }
    }

    fn save_users(&self, users: &BTreeMap<String, String>) -> io::Result<()> {
        let bytes = serde_json::to_vec_pretty(users).map_err(io::Error::other)?;
        replace(&self.0.join("users.json"), &bytes)
    }
}

pub(crate) fn now() -> u64 {
    SystemTime::now()
        .duration_since(SystemTime::UNIX_EPOCH)
        .map_or(0, |since| since.as_secs())
}

fn remove_if_there(path: &Path) -> io::Result<()> {
    match fs::remove_file(path) {
        Err(e) if e.kind() != io::ErrorKind::NotFound => Err(e),
        _ => Ok(()),
    }
}

fn invalid(message: &str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidInput, message)
}

fn hash(token: &str) -> String {
    HEXLOWER.encode(&Sha256::digest(token.as_bytes()))
}

fn read_json<T: DeserializeOwned>(path: &Path) -> io::Result<Option<T>> {
    match fs::read(path) {
        Ok(bytes) => serde_json::from_slice(&bytes).map(Some).map_err(io::Error::other),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(e),
    }
}

fn size_of(path: &Path) -> io::Result<Option<(u64, SystemTime)>> {
    match fs::metadata(path) {
        Ok(found) => Ok(Some((found.len(), found.modified()?))),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(e),
    }
}

/// The revision of a saved vault or document, without reading all of it: we
/// write that field first.
fn revision_of(path: &Path) -> io::Result<Option<u64>> {
    #[derive(Deserialize)]
    struct Only {
        revision: u64,
    }
    let mut start = Vec::new();
    match fs::File::open(path) {
        Ok(file) => file.take(64).read_to_end(&mut start)?,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(e),
    };
    let quick = start.strip_prefix(br#"{"revision":"#).and_then(|rest| {
        let end = rest.iter().position(|b| *b == b',')?;
        std::str::from_utf8(&rest[..end]).ok()?.parse().ok()
    });
    match quick {
        Some(revision) => Ok(Some(revision)),
        // Laid out some other way, say edited by hand.
        None => Ok(read_json::<Only>(path)?.map(|o| o.revision)),
    }
}

/// The files in `history`, by the revision they hold.
fn versions(history: &Path) -> io::Result<Vec<(u64, PathBuf)>> {
    let entries = match fs::read_dir(history) {
        Ok(entries) => entries,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(e) => return Err(e),
    };
    let mut found = Vec::new();
    for entry in entries {
        let path = entry?.path();
        // Anything else is left over from an interrupted write.
        let stem = path.file_stem().and_then(|s| s.to_str()).and_then(|s| s.parse().ok());
        if let Some(revision) = stem.filter(|_| path.extension().is_some_and(|e| e == "json")) {
            found.push((revision, path));
        }
    }
    Ok(found)
}

/// Puts `file` in `folder` as `revision`, if that is not there already.
fn keep_copy(file: &Path, folder: &Path, revision: u64) -> io::Result<()> {
    private_dir(folder)?;
    let copy = folder.join(format!("{revision}.json"));
    // A link takes no space, and these files are replaced, never changed.
    match fs::hard_link(file, &copy) {
        Ok(()) => Ok(()),
        Err(e) if e.kind() == io::ErrorKind::AlreadyExists => Ok(()),
        // Not every file system has links.
        Err(_) => replace(&copy, &fs::read(file)?),
    }
}

/// Writes `file` in `dir` and keeps a copy among the last versions in `history/`.
fn save_version(dir: &Path, file: &str, revision: u64, bytes: &[u8]) -> io::Result<()> {
    let history = dir.join("history");
    private_dir(&history)?;
    replace(&history.join(format!("{revision}.json")), bytes)?;
    replace(&dir.join(file), bytes)?;
    if let Some(old) = revision.checked_sub(HISTORY) {
        // Already gone is fine.
        let _ = fs::remove_file(history.join(format!("{old}.json")));
    }
    Ok(())
}

/// Removes versions before `current`, keeping the newest that fit in `cap` bytes
/// along with it. The current one is kept whatever its size.
fn trim_history(history: &Path, current: u64, cap: u64) -> io::Result<()> {
    let version = |revision: u64| history.join(format!("{revision}.json"));
    let mut total = size_of(&version(current))?.map_or(0, |(size, _)| size);
    for revision in (current.saturating_sub(HISTORY - 1)..current).rev() {
        let Some((size, _)) = size_of(&version(revision))? else {
            continue;
        };
        total = total.saturating_add(size);
        if total > cap {
            fs::remove_file(version(revision))?;
        }
    }
    Ok(())
}

fn private() -> OpenOptions {
    let mut options = OpenOptions::new();
    options.create(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    options
}

fn private_dir(path: &Path) -> io::Result<()> {
    let mut builder = fs::DirBuilder::new();
    builder.recursive(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        builder.mode(0o700);
    }
    builder.create(path)
}

/// Writes beside the target and renames, so a crash cannot truncate it.
fn replace(path: &Path, bytes: &[u8]) -> io::Result<()> {
    let tmp = path.with_extension("tmp");
    let mut file = private().write(true).truncate(true).open(&tmp)?;
    file.write_all(bytes)?;
    file.sync_all()?;
    fs::rename(tmp, path)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn scratch(name: &str) -> (PathBuf, Store) {
        let dir = std::env::temp_dir().join(format!("keel-store-{name}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        (dir.clone(), Store::new(dir).unwrap())
    }

    fn add(store: &Store, id: &str, owner: &str, length: usize) {
        let share = Share {
            owner: owner.into(),
            members: BTreeMap::new(),
        };
        let doc = Document {
            revision: 1,
            doc: "x".repeat(length),
        };
        store.create_share(id, &share, &doc).unwrap();
    }

    #[test]
    fn an_owner_over_the_cap_loses_deleted_copies_then_history_then_is_refused() {
        let (dir, store) = scratch("cap");
        add(&store, "old", "me", 1000);
        add(&store, "live", "me", 1000);
        add(&store, "theirs", "you", 1000);
        store.delete_share("old").unwrap();
        assert!(!dir.join("deleted-shares/old/history").exists());
        let deleted = dir.join("deleted-shares/old/doc.json");
        let history = dir.join("shares/live/history/1.json");

        // Room for all of it: nothing goes.
        assert!(store.make_room("me", None, 100, 10_000).unwrap());
        assert!(deleted.exists() && history.exists());
        // Too big however much is removed: refused, and nothing goes.
        assert!(!store.make_room("me", None, 3000, 3000).unwrap());
        assert!(deleted.exists() && history.exists());
        assert!(store.make_room("me", None, 100, 2500).unwrap());
        assert!(!deleted.exists() && history.exists());
        // Its record goes with it, but the id stays taken.
        assert!(!deleted.with_file_name("share.json").exists());
        assert!(store.share_taken("old").unwrap());
        assert!(store.make_room("me", None, 100, 1500).unwrap());
        assert!(!history.exists() && dir.join("shares/live/doc.json").exists());
        // The document being replaced does not count.
        assert!(store.make_room("me", Some("live"), 1400, 1500).unwrap());
        assert!(dir.join("shares/theirs/history/1.json").exists());
        assert!(store.share_taken("old").unwrap());
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn an_owner_already_over_the_cap_may_shrink_but_not_grow() {
        let (dir, store) = scratch("over");
        add(&store, "one", "me", 1000);
        add(&store, "two", "me", 1000);
        let size = fs::metadata(dir.join("shares/one/doc.json")).unwrap().len();
        let fits = |replacing, new| store.make_room("me", replacing, 2 * new, 500).unwrap();

        assert!(!fits(None, 10));
        assert!(!fits(Some("one"), size + 1));
        assert!(fits(Some("one"), size));
        assert!(fits(Some("one"), 10));
        fs::remove_dir_all(dir).unwrap();
    }

    /// Saves revisions 2 to `last` of share `id`.
    fn change(store: &Store, id: &str, last: u64, length: usize) {
        for revision in 2..=last {
            let doc = Document {
                revision,
                doc: "x".repeat(length),
            };
            store.save_document(id, &doc).unwrap();
        }
    }

    fn history(dir: &Path, id: &str) -> Vec<u64> {
        let found = versions(&dir.join("shares").join(id).join("history")).unwrap();
        let mut found: Vec<u64> = found.into_iter().map(|(revision, _)| revision).collect();
        found.sort();
        found
    }

    #[test]
    fn writing_one_share_uses_up_its_own_history_first() {
        let (dir, store) = scratch("own");
        add(&store, "quiet", "me", 1000);
        change(&store, "quiet", 4, 1000);
        add(&store, "busy", "me", 1000);
        change(&store, "busy", 8, 1000);
        add(&store, "gone", "me", 1000);
        store.delete_share("gone").unwrap();

        // Short by about three versions.
        assert!(store.make_room("me", Some("busy"), 2000, 12_000).unwrap());
        assert_eq!(history(&dir, "quiet"), [1, 2, 3, 4]);
        assert!(history(&dir, "busy").len() < 8);
        assert!(history(&dir, "busy").contains(&8));
        assert!(dir.join("deleted-shares/gone/doc.json").exists());
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn going_back_a_version_stays_possible_over_the_cap() {
        let (dir, store) = scratch("back");
        for id in ["one", "two"] {
            add(&store, id, "me", 1000);
            change(&store, id, 3, 1000);
        }
        // Both current documents fit, with no room for any history.
        assert!(store.make_room("me", Some("one"), 2000, 3500).unwrap());
        assert_eq!(history(&dir, "one"), [3]);
        assert_eq!(history(&dir, "two"), [2]);

        // Over the cap already: shrinking removes no more.
        assert!(store.make_room("me", Some("one"), 20, 2500).unwrap());
        assert_eq!((history(&dir, "one"), history(&dir, "two")), (vec![3], vec![2]));
        assert!(store.make_room("me", Some("one"), 20, 1500).unwrap());
        // But they may not take more than the cap between them: the older goes.
        assert_eq!(history(&dir, "one"), [0u64; 0]);
        assert_eq!(history(&dir, "two"), [2]);
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn a_document_whose_version_was_removed_is_kept_when_replaced() {
        let (dir, store) = scratch("unchanged");
        add(&store, "still", "me", 1000);
        add(&store, "busy", "me", 1000);
        change(&store, "busy", 3, 1000);

        // Writing the other share takes the only version of this one.
        assert!(store.make_room("me", Some("busy"), 2000, 3500).unwrap());
        assert_eq!(history(&dir, "still"), [0u64; 0]);
        assert!(store.make_room("me", Some("still"), 2000, 3500).unwrap());
        change(&store, "still", 2, 10);
        let old = dir.join("shares/still/history/1.json");
        let old: Document = read_json(&old).unwrap().expect("the old content is gone");
        assert_eq!(old.doc, "x".repeat(1000));
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn old_vault_versions_are_dropped_by_size_but_never_the_current_one() {
        let (dir, store) = scratch("history");
        for base in 0..5 {
            store.save("me", base, "x".repeat(1000)).unwrap().unwrap();
        }
        let history = dir.join("users/me/history");
        let kept = || {
            (1..=5)
                .filter(|r| history.join(format!("{r}.json")).exists())
                .collect::<Vec<u64>>()
        };
        assert_eq!(kept(), [1, 2, 3, 4, 5]);
        trim_history(&history, 5, 3500).unwrap();
        assert_eq!(kept(), [3, 4, 5]);
        trim_history(&history, 5, 10).unwrap();
        assert_eq!(kept(), [5]);
        assert_eq!(store.load("me").unwrap().revision, 5);
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn only_the_newest_vaults_set_aside_are_kept() {
        let (dir, store) = scratch("reset");
        for round in 0..7 {
            store.save("me", 2 * round, "x".into()).unwrap().unwrap();
            store.reset_vault("me").unwrap();
        }
        let mut kept: Vec<u64> = versions(&dir.join("users/me/reset-vaults"))
            .unwrap()
            .into_iter()
            .map(|(revision, _)| revision)
            .collect();
        kept.sort();
        assert_eq!(kept, [5, 7, 9, 11, 13]);
        assert_eq!(store.load("me").unwrap().revision, 14);
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn a_revision_is_read_from_the_start_of_the_file() {
        let (dir, _) = scratch("revision");
        let path = dir.join("doc.json");
        assert_eq!(revision_of(&path).unwrap(), None);
        // The rest is never looked at, so need not even be complete.
        fs::write(&path, br#"{"revision":42,"doc":"cut off"#).unwrap();
        assert_eq!(revision_of(&path).unwrap(), Some(42));
        fs::write(&path, br#"{ "doc": "d", "revision": 7 }"#).unwrap();
        assert_eq!(revision_of(&path).unwrap(), Some(7));
        fs::remove_dir_all(dir).unwrap();
    }
}
