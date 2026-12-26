//! Accounts and their data as plain files: one encrypted vault per account,
//! its earlier versions, an activity log, and shared documents. Nothing here can
//! decrypt a vault or a share.

use std::collections::BTreeMap;
use std::fs::{self, OpenOptions};
use std::io::{self, Write};
use std::path::{Path, PathBuf};

use data_encoding::{BASE32_NOPAD, HEXLOWER};
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

const HISTORY: u64 = 20;
const LOG_LIMIT: u64 = 10 * 1024 * 1024;
const ACCOUNT: &str = "oidc-";

pub struct Store(PathBuf);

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
}

#[derive(Serialize, Deserialize)]
pub(crate) struct Document {
    pub revision: u64,
    pub doc: String,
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
            private().write(true).truncate(true).open(label)?.write_all(name.as_bytes())?;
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
        let current = self.load(user)?;
        if current.revision != base {
            return Ok(None);
        }
        let next = Stored {
            revision: base + 1,
            vault: Some(vault),
        };
        let bytes = serde_json::to_vec(&next).map_err(io::Error::other)?;
        save_version(&self.dir(user), "vault.json", next.revision, &bytes)?;
        Ok(Some(next.revision))
    }

    pub(crate) fn profile(&self, account: &str) -> io::Result<Option<Profile>> {
        read_json(&self.dir(account).join("profile.json"))
    }

    pub(crate) fn save_profile(&self, account: &str, profile: &Profile) -> io::Result<()> {
        let bytes = serde_json::to_vec(profile).map_err(io::Error::other)?;
        replace(&self.dir(account).join("profile.json"), &bytes)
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
        let entries = match fs::read_dir(self.0.join("shares")) {
            Ok(entries) => entries,
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(Vec::new()),
            Err(e) => return Err(e),
        };
        let mut found = Vec::new();
        for entry in entries {
            let id = entry?.file_name().to_string_lossy().into_owned();
            if let Some(share) = self.share(&id)? {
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

    pub(crate) fn save_document(&self, id: &str, doc: &Document) -> io::Result<()> {
        let bytes = serde_json::to_vec(doc).map_err(io::Error::other)?;
        save_version(&self.share_dir(id), "doc.json", doc.revision, &bytes)
    }

    /// Moves the share aside rather than deleting it.
    pub(crate) fn delete_share(&self, id: &str) -> io::Result<()> {
        let deleted = self.0.join("deleted-shares");
        private_dir(&deleted)?;
        fs::rename(self.share_dir(id), deleted.join(id))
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
