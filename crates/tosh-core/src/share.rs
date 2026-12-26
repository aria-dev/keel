//! Sharing a group or a host with another person.
//!
//! What is shared keeps living in each member's vault like anything else. A
//! copy of just that part, encrypted with a key of its own, is what travels
//! between members; the key reaches each of them sealed to their public key,
//! so the server can read neither.

use std::collections::HashMap;

use crypto_box::aead::OsRng;
use crypto_box::{PublicKey, SecretKey};
use data_encoding::{BASE64, HEXUPPER};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

use crate::crypto::{self, Key, Sealed};
use crate::{Auth, Data, Error, Folder, Host, Result, SshKey, new_id};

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

    /// A share received from someone else, with its contents. `None` if there
    /// is nothing in it to show.
    pub fn received(
        identity: &Identity,
        id: String,
        sealed_key: &str,
        owner: String,
        editor: bool,
        doc: &str,
    ) -> Result<Option<(Self, Data)>> {
        let key = identity
            .secret_key()?
            .unseal(&crypto::decode(sealed_key)?)
            .map_err(|_| Error::WrongSecret)?;
        let mut link = Self {
            id,
            kind: Root::Host,
            root: String::new(),
            owner,
            mine: false,
            editor,
            key: BASE64.encode(&key),
        };
        let contents = link.open(doc)?;
        // A shared group is the one without a parent; a shared host has no group.
        if let Some(folder) = contents.folders.iter().find(|f| f.parent_id.is_none()) {
            link.kind = Root::Folder;
            link.root.clone_from(&folder.id);
        } else if let Some(host) = contents.hosts.first() {
            link.root.clone_from(&host.id);
        } else {
            return Ok(None);
        }
        Ok(Some((link, contents)))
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
    fn settle<'a>(&'a self, mut next: Option<&'a str>, item: &mut Folder) {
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

    /// Whether leaving the shared item without a credential would make `extract`
    /// add one of the owner's groups' that the share did not already carry.
    fn would_add_secret(&self, above: Option<&str>, shared: Option<&Auth>) -> bool {
        let mut taken = Folder::default();
        self.settle(above, &mut taken);
        matches!(taken.auth, Some(Auth::Password { .. } | Auth::Key { .. })) && taken.auth.as_ref() != shared
    }

    /// The part of the vault a share covers, independent of where this member
    /// keeps it. Empty once the shared group or host is gone. Only the owner's
    /// groups add to it: a member's own defaults and secrets stay theirs.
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
                        if link.mine {
                            self.settle(above.as_deref(), &mut folder);
                        }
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
                    let above = host.folder_id.take();
                    if link.mine {
                        self.settle(above.as_deref(), &mut taken);
                    }
                    host.username = taken.username;
                    host.port = taken.port;
                    host.auth = taken.auth.unwrap_or_default();
                    host.mosh = taken.mosh;
                    host.tmux = taken.tmux;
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

    /// Whether a share that is new to this vault names anything already in it.
    /// Accepting it would send our own items to its members on the next sync.
    pub fn claims_ours(&self, contents: &Data) -> bool {
        let folder = |f: &Folder| self.folders.iter().any(|own| own.id == f.id);
        let host = |h: &Host| self.hosts.iter().any(|own| own.id == h.id);
        contents.folders.iter().any(folder)
            || contents.hosts.iter().any(host)
            || contents.keys.iter().any(|k| self.claims_key(k))
    }

    /// Whether `key` takes the ID of a key of ours without holding its secret.
    /// The same key arriving again, say in a second share, is not a claim.
    fn claims_key(&self, key: &SshKey) -> bool {
        self.keys
            .iter()
            .any(|own| own.id == key.id && (own.private_key != key.private_key || own.passphrase != key.passphrase))
    }

    /// Gives new IDs to what is left here of a share that has ended, such as
    /// hosts that moved up when a member deleted the shared group. They are our
    /// own now, and the old IDs would get the same share refused next time.
    pub fn disown(&mut self, agreed: &Data) {
        let others: Vec<Data> = self.shares.iter().filter(|l| !l.mine).map(|l| self.extract(l)).collect();
        let folders = agreed.folders.iter().map(|f| &f.id).filter(|id| {
            self.folders.iter().any(|f| &f.id == *id) && !others.iter().any(|o| o.folders.iter().any(|f| &f.id == *id))
        });
        let hosts = agreed.hosts.iter().map(|h| &h.id).filter(|id| {
            self.hosts.iter().any(|h| &h.id == *id) && !others.iter().any(|o| o.hosts.iter().any(|h| &h.id == *id))
        });
        let renamed: HashMap<String, String> = folders.chain(hosts).map(|id| (id.clone(), new_id())).collect();
        let rename = |id: &mut String| {
            if let Some(new) = renamed.get(id) {
                id.clone_from(new);
            }
        };
        for folder in &mut self.folders {
            rename(&mut folder.id);
            folder.parent_id.iter_mut().for_each(rename);
        }
        for host in &mut self.hosts {
            rename(&mut host.id);
            host.folder_id.iter_mut().for_each(rename);
        }
        // We may since have shared one of them ourselves.
        self.shares.iter_mut().for_each(|l| rename(&mut l.root));
    }

    /// Someone else wrote `after`, so only what stays inside the share is
    /// taken from it: nothing may replace, move into or use what is outside.
    fn confined(&self, link: &Link, before: &Data, after: &Data) -> Data {
        let mut part = after.clone();
        let folder_outside = |id: &str| self.folders.iter().any(|f| f.id == id) && !before.folders.iter().any(|f| f.id == id);
        let host_outside = |id: &str| self.hosts.iter().any(|h| h.id == id) && !before.hosts.iter().any(|h| h.id == id);
        part.folders.retain(|f| !folder_outside(&f.id));
        part.hosts.retain(|h| !host_outside(&h.id));
        part.keys
            .retain(|k| before.keys.iter().any(|b| b.id == k.id) || !self.claims_key(k));
        let folders: Vec<String> = part.folders.iter().map(|f| f.id.clone()).collect();
        let keys: Vec<String> = part.keys.iter().map(|k| k.id.clone()).collect();
        let inside = |id: &Option<String>| id.as_ref().is_some_and(|id| folders.contains(id));
        part.folders.retain(|f| f.id == link.root || inside(&f.parent_id));
        part.hosts.retain(|h| h.id == link.root || inside(&h.folder_id));
        let allowed = |auth: &Auth| !matches!(auth, Auth::Key { key_id } if !keys.contains(key_id));
        part.hosts.retain(|h| allowed(&h.auth));
        part.folders.retain(|f| f.auth.as_ref().is_none_or(allowed));
        part
    }

    /// Brings this vault's copy of a share from `before` (as extracted) to
    /// `after`. Only what differs is written, so settings the owner inherits
    /// stay inherited. New arrivals go to `project`. A member who unsets the
    /// shared item's credential does not get the owner's group's instead: it
    /// becomes `Auto`. Returns what of `after`
    /// was accepted: only that may be remembered as agreed.
    pub fn apply_share(&mut self, link: &Link, before: &Data, after: &Data, project: &str) -> Data {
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
        let accepted = self.confined(link, before, after);
        let after = &accepted;

        for folder in &after.folders {
            if before.folders.contains(folder) {
                continue;
            }
            let mut folder = folder.clone();
            folder.project_id.clone_from(&project);
            if folder.id == link.root {
                folder.parent_id.clone_from(&above);
                let shared = before.folders.iter().find(|f| f.id == folder.id).and_then(|f| f.auth.as_ref());
                if link.mine
                    && matches!(folder.auth, None | Some(Auth::Inherit))
                    && self.would_add_secret(above.as_deref(), shared)
                {
                    folder.auth = Some(Auth::Auto);
                }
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
                let shared = before.hosts.iter().find(|h| h.id == host.id).map(|h| &h.auth);
                if link.mine && matches!(host.auth, Auth::Inherit) && self.would_add_secret(above.as_deref(), shared) {
                    host.auth = Auth::Auto;
                }
            }
            self.upsert_host(host);
        }
        // Keys are never edited, so one already here is never replaced.
        for key in &after.keys {
            if !self.keys.iter().any(|k| k.id == key.id) {
                self.keys.push(key.clone());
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
        // The owner's keys are their own: a member cannot get one deleted.
        if !link.mine {
            for key in &before.keys {
                if !after.keys.iter().any(|k| k.id == key.id) {
                    // Fails, rightly, if something else still uses the key.
                    let _ = self.delete_key(&key.id);
                }
            }
        }
        // Members see one order, so their copies compare equal.
        reorder(&mut self.folders, &after.folders, |f| &f.id);
        reorder(&mut self.hosts, &after.hosts, |h| &h.id);
        reorder(&mut self.keys, &after.keys, |k| &k.id);
        accepted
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

/// Puts the items named in `order` into that order, within the places they
/// already occupy.
fn reorder<T>(items: &mut [T], order: &[T], id: impl Fn(&T) -> &String) {
    let rank = |item: &T| order.iter().position(|o| id(o) == id(item));
    let places: Vec<usize> = (0..items.len()).filter(|&i| rank(&items[i]).is_some()).collect();
    // Selection by swapping: shares are small.
    for (at, &place) in places.iter().enumerate() {
        if let Some(&next) = places[at..].iter().min_by_key(|&&i| rank(&items[i])) {
            items.swap(place, next);
        }
    }
}
