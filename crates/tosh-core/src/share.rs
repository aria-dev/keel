//! Sharing a group or a host with another person.
//!
//! What is shared keeps living in each member's vault like anything else. A
//! copy of just that part, encrypted with a key of its own, is what travels
//! between members; the key reaches each of them sealed to their public key,
//! so the server can read neither.

use crypto_box::aead::OsRng;
use crypto_box::{PublicKey, SecretKey};
use data_encoding::{BASE64, HEXUPPER};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

use crate::crypto::{self, Key, Sealed};
use crate::{Auth, Data, Error, Folder, Host, Result};

/// A person's key pair, kept inside their vault so all their devices have it.
#[derive(Clone, PartialEq, Serialize, Deserialize)]
pub struct Identity {
    secret: String,
}

#[derive(Clone, Copy, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Root {
    Folder,
    Host,
}

/// One share this vault takes part in.
#[derive(Clone, PartialEq, Serialize, Deserialize)]
pub struct Link {
    pub id: String,
    pub kind: Root,
    /// The shared group or host.
    pub root: String,
    pub owner: String,
    pub mine: bool,
    pub editor: bool,
    key: String,
}

fn bytes32(text: &str) -> Result<[u8; 32]> {
    crypto::decode(text)?.try_into().map_err(|_| Error::Corrupt)
}

impl Identity {
    pub fn generate() -> Self {
        Self {
            secret: BASE64.encode(&crypto::random::<32>()),
        }
    }

    fn secret_key(&self) -> Result<SecretKey> {
        Ok(SecretKey::from(bytes32(&self.secret)?))
    }

    pub fn public_key(&self) -> Result<String> {
        Ok(BASE64.encode(self.secret_key()?.public_key().as_bytes()))
    }
}

/// Short enough to read out, to check that a public key is really theirs.
pub fn fingerprint(public_key: &str) -> Result<String> {
    let digest = Sha256::digest(bytes32(public_key)?);
    let groups: Vec<String> = digest[..10].chunks(2).map(|c| HEXUPPER.encode(c)).collect();
    Ok(groups.join(" "))
}

impl Link {
    /// A new share made by this vault, with a fresh key.
    pub fn new(id: String, kind: Root, root: String, owner: String) -> Self {
        Self {
            id,
            kind,
            root,
            owner,
            mine: true,
            editor: true,
            key: BASE64.encode(&crypto::random::<32>()),
        }
    }

    /// A share received from someone else.
    pub fn received(
        identity: &Identity,
        id: String,
        sealed_key: &str,
        kind: Root,
        root: String,
        owner: String,
        editor: bool,
    ) -> Result<Self> {
        let key = identity
            .secret_key()?
            .unseal(&crypto::decode(sealed_key)?)
            .map_err(|_| Error::WrongSecret)?;
        Ok(Self {
            id,
            kind,
            root,
            owner,
            mine: false,
            editor,
            key: BASE64.encode(&key),
        })
    }

    /// This share's key, locked so that only the holder of `public_key` can read it.
    pub fn key_for(&self, public_key: &str) -> Result<String> {
        let sealed = PublicKey::from(bytes32(public_key)?)
            .seal(&mut OsRng, &bytes32(&self.key)?)
            .map_err(|_| Error::Corrupt)?;
        Ok(BASE64.encode(&sealed))
    }

    fn data_key(&self) -> Result<Key> {
        Ok(Zeroizing::new(bytes32(&self.key)?))
    }

    pub fn seal(&self, contents: &Data) -> Result<String> {
        let plain = Zeroizing::new(serde_json::to_vec(contents).map_err(|_| Error::Corrupt)?);
        serde_json::to_string(&crypto::seal(&self.data_key()?, &plain)?).map_err(|_| Error::Corrupt)
    }

    pub fn open(&self, text: &str) -> Result<Data> {
        let sealed: Sealed = serde_json::from_str(text).map_err(|_| Error::Corrupt)?;
        let plain = crypto::open(&self.data_key()?, &sealed)?;
        let contents: Data = serde_json::from_slice(&plain).map_err(|_| Error::Corrupt)?;
        if contents.schema > crate::SCHEMA {
            return Err(Error::Corrupt);
        }
        Ok(contents)
    }
}

impl Data {
    /// The group and everything under it, or nothing if it is gone.
    fn subtree(&self, root: &str) -> Vec<String> {
        if !self.folders.iter().any(|f| f.id == root) {
            return Vec::new();
        }
        let mut ids = vec![root.to_string()];
        let mut at = 0;
        while at < ids.len() {
            for folder in &self.folders {
                if folder.parent_id.as_ref() == Some(&ids[at]) && !ids.contains(&folder.id) {
                    ids.push(folder.id.clone());
                }
            }
            at += 1;
        }
        ids
    }

    /// Fills in what `item` takes from the groups starting at `next`, which the
    /// other members will not have.
    fn settle(&self, mut next: Option<&str>, item: &mut Folder) {
        for _ in 0..self.folders.len() {
            let Some(parent) = next.and_then(|id| self.folders.iter().find(|f| f.id == id)) else {
                break;
            };
            if item.username.is_empty() {
                item.username.clone_from(&parent.username);
            }
            item.port = item.port.or(parent.port);
            item.mosh = item.mosh.or(parent.mosh);
            item.tmux = item.tmux.or(parent.tmux);
            if item.auth.is_none() {
                item.auth = parent.auth.clone();
            }
            next = parent.parent_id.as_deref();
        }
    }

    /// The part of the vault a share covers, independent of where this member
    /// keeps it. Empty once the shared group or host is gone.
    pub fn extract(&self, link: &Link) -> Data {
        let mut part = Data {
            schema: crate::SCHEMA,
            ..Default::default()
        };
        match link.kind {
            Root::Folder => {
                let ids = self.subtree(&link.root);
                for folder in self.folders.iter().filter(|f| ids.contains(&f.id)) {
                    let mut folder = folder.clone();
                    if folder.id == link.root {
                        let above = folder.parent_id.take();
                        self.settle(above.as_deref(), &mut folder);
                    }
                    folder.project_id.clear();
                    part.folders.push(folder);
                }
                let inside = |h: &&Host| h.folder_id.as_ref().is_some_and(|f| ids.contains(f));
                for host in self.hosts.iter().filter(inside) {
                    let mut host = host.clone();
                    host.project_id.clear();
                    part.hosts.push(host);
                }
            }
            Root::Host => {
                if let Some(found) = self.hosts.iter().find(|h| h.id == link.root) {
                    let mut host = found.clone();
                    let mut taken = Folder {
                        username: host.username.clone(),
                        port: host.port,
                        auth: Some(host.auth.clone()).filter(|a| !matches!(a, Auth::Inherit)),
                        mosh: host.mosh,
                        tmux: host.tmux,
                        ..Default::default()
                    };
                    self.settle(host.folder_id.as_deref(), &mut taken);
                    host.username = taken.username;
                    host.port = taken.port;
                    host.auth = taken.auth.unwrap_or_default();
                    host.mosh = taken.mosh;
                    host.tmux = taken.tmux;
                    host.folder_id = None;
                    host.project_id.clear();
                    part.hosts.push(host);
                }
            }
        }
        let used = |id: &str| {
            let auths = part.hosts.iter().map(|h| &h.auth);
            auths
                .chain(part.folders.iter().filter_map(|f| f.auth.as_ref()))
                .any(|a| matches!(a, Auth::Key { key_id } if key_id == id))
        };
        part.keys = self.keys.iter().filter(|k| used(&k.id)).cloned().collect();
        part
    }

    pub fn has_root(&self, link: &Link) -> bool {
        match link.kind {
            Root::Folder => self.folders.iter().any(|f| f.id == link.root),
            Root::Host => self.hosts.iter().any(|h| h.id == link.root),
        }
    }

    /// Whether sharing this would cover something already shared, or be part of
    /// it. Overlapping shares could not be kept consistent.
    pub fn overlaps_share(&self, kind: Root, id: &str) -> bool {
        let candidate = Link::new(String::new(), kind, id.into(), String::new());
        let ours = self.extract(&candidate);
        self.shares.iter().any(|link| {
            let theirs = self.extract(link);
            ours.folders.iter().any(|f| theirs.folders.iter().any(|g| g.id == f.id))
                || ours.hosts.iter().any(|h| theirs.hosts.iter().any(|g| g.id == h.id))
        })
    }

    /// Brings this vault's copy of a share from `before` (as extracted) to
    /// `after`. Only what differs is written, so settings the owner inherits
    /// stay inherited. New arrivals go to `project`.
    pub fn apply_share(&mut self, link: &Link, before: &Data, after: &Data, project: &str) {
        let place = match link.kind {
            Root::Folder => self
                .folders
                .iter()
                .find(|f| f.id == link.root)
                .map(|f| (f.project_id.clone(), f.parent_id.clone())),
            Root::Host => self
                .hosts
                .iter()
                .find(|h| h.id == link.root)
                .map(|h| (h.project_id.clone(), h.folder_id.clone())),
        };
        let (project, above) = place.unwrap_or_else(|| (project.into(), None));

        for folder in &after.folders {
            if before.folders.contains(folder) {
                continue;
            }
            let mut folder = folder.clone();
            folder.project_id.clone_from(&project);
            if folder.id == link.root {
                folder.parent_id.clone_from(&above);
            }
            self.upsert_folder(folder);
        }
        for host in &after.hosts {
            if before.hosts.contains(host) {
                continue;
            }
            let mut host = host.clone();
            host.project_id.clone_from(&project);
            if host.id == link.root {
                host.folder_id.clone_from(&above);
            }
            self.upsert_host(host);
        }
        for key in &after.keys {
            match self.keys.iter_mut().find(|k| k.id == key.id) {
                Some(existing) => *existing = key.clone(),
                None => self.keys.push(key.clone()),
            }
        }

        for host in &before.hosts {
            if !after.hosts.iter().any(|h| h.id == host.id) {
                self.delete_host(&host.id);
            }
        }
        // Anything of one's own left inside a removed group moves up, not away.
        for folder in &before.folders {
            if !after.folders.iter().any(|f| f.id == folder.id) {
                self.delete_folder(&folder.id);
            }
        }
        for key in &before.keys {
            if !after.keys.iter().any(|k| k.id == key.id) {
                // Fails, rightly, if something else still uses the key.
                let _ = self.delete_key(&key.id);
            }
        }
    }

    /// Refuses a change to anything this vault may only view.
    pub(crate) fn check_read_only(&self, changed: &Data) -> Result<()> {
        for link in self.shares.iter().filter(|l| !l.editor) {
            if self.extract(link) != changed.extract(link) {
                return Err(Error::Invalid(format!(
                    "{} shared this with you to use, not to change",
                    link.owner
                )));
            }
        }
        Ok(())
    }
}
