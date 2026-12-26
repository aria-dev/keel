//! Accounts and their data as plain files: one encrypted vault per account,
//! its earlier versions, and an activity log. Nothing here can decrypt a vault.

use std::collections::BTreeMap;
use std::fs::{self, OpenOptions};
use std::io::{self, Write};
use std::path::{Path, PathBuf};

use data_encoding::{BASE32_NOPAD, HEXLOWER};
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
        let dir = self.dir(user);
        let history = dir.join("history");
        private_dir(&history)?;
        let next = Stored {
            revision: base + 1,
            vault: Some(vault),
        };
        let bytes = serde_json::to_vec(&next).map_err(io::Error::other)?;
        replace(&history.join(format!("{}.json", next.revision)), &bytes)?;
        replace(&dir.join("vault.json"), &bytes)?;
        if let Some(old) = next.revision.checked_sub(HISTORY) {
            // Already gone is fine.
            let _ = fs::remove_file(history.join(format!("{old}.json")));
        }
        Ok(Some(next.revision))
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
