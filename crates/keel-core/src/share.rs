//! Sharing a group or a host with another person.
//!
//! What is shared keeps living in each member's vault like anything else. A
//! copy of just that part, encrypted with a key of its own, is what travels
//! between members; the key reaches each of them sealed to their public key,
//! so the server can read neither.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};

use crypto_box::aead::OsRng;
use crypto_box::{PublicKey, SecretKey};
use data_encoding::{BASE64, HEXUPPER};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use crate::crypto::{self, Key, Sealed};
use crate::vault::decode_data;
use crate::{Auth, Data, Error, Folder, Host, Result, SshKey, new_id, trust};

/// A person's key pair, kept inside their vault so all their devices have it.
#[derive(Clone, PartialEq, Serialize, Deserialize)]
pub struct Identity {
    secret: String,
    /// Added later, so an older identity has none until it is next used.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    signing: Option<String>,
    /// What this person signs in to servers shared with them with. Kept here so
    /// that all their devices use the one the owner was given.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    ssh: Option<SshPair>,
}

#[derive(Clone, PartialEq, Serialize, Deserialize)]
struct SshPair {
    /// OpenSSH format.
    private_key: String,
    /// `ssh-ed25519 <base64>`, without a comment.
    public_key: String,
}

impl Zeroize for SshPair {
    fn zeroize(&mut self) {
        self.private_key.zeroize();
    }
}

impl Zeroize for Identity {
    fn zeroize(&mut self) {
        self.secret.zeroize();
        self.signing.zeroize();
        self.ssh.zeroize();
    }
}

impl Drop for Identity {
    fn drop(&mut self) {
        self.zeroize();
    }
}

impl ZeroizeOnDrop for Identity {}

#[derive(Clone, Copy, Debug, PartialEq, Serialize, Deserialize)]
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
    key: String,
    /// What the owner last sent, for a share received from someone else. What
    /// differs from it here is our own change, and is never sent anywhere.
    /// `None` for our own shares, and for one saved before this was recorded.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub base: Option<Box<Data>>,
    /// Where we have agreed our own password or key may be sent, by host. The
    /// owner chooses the address, so a change to it has to be allowed.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub trusted: BTreeMap<String, Endpoint>,
    /// The newest version of the owner's document seen or sent. An older one
    /// is refused, so the server cannot put back what was replaced.
    #[serde(default)]
    pub version: u64,
    /// The public key of ours last sent to this share's owner.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub sent_key: String,
    /// For our own share, the accounts we let in. A key is taken only from
    /// these, whoever the server says is a member.
    #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
    pub members: BTreeSet<String>,
}

#[derive(Clone, PartialEq, Serialize, Deserialize)]
pub struct Endpoint {
    pub address: String,
    pub port: u16,
}

impl Zeroize for Link {
    fn zeroize(&mut self) {
        self.key.zeroize();
    }
}

impl Drop for Link {
    fn drop(&mut self) {
        self.zeroize();
    }
}

impl ZeroizeOnDrop for Link {}

pub(crate) fn bytes32(text: &str) -> Result<[u8; 32]> {
    // Often a secret key, so the working copy is wiped.
    let bytes = Zeroizing::new(crypto::decode(text)?);
    bytes.as_slice().try_into().map_err(|_| Error::Corrupt)
}

impl Identity {
    pub fn generate() -> Self {
        let random = || BASE64.encode(Zeroizing::new(crypto::random::<32>()).as_ref());
        Self {
            secret: random(),
            signing: Some(random()),
            ssh: None,
        }
    }

    pub(crate) fn signing_seed(&self) -> Option<&str> {
        self.signing.as_deref()
    }

    /// The keys `other` has for this same identity and we lack.
    pub(crate) fn take_missing(&mut self, other: &Self) {
        if self.secret != other.secret {
            return;
        }
        if self.signing.is_none() {
            self.signing.clone_from(&other.signing);
        }
        if self.ssh.is_none() {
            self.ssh.clone_from(&other.ssh);
        }
    }

    pub fn ssh_private(&self) -> Option<&str> {
        self.ssh.as_ref().map(|s| s.private_key.as_str())
    }

    pub fn ssh_public(&self) -> Option<&str> {
        self.ssh.as_ref().map(|s| s.public_key.as_str())
    }

    /// Gives this identity its SSH key, if it has none. Any comment on the
    /// public half is dropped.
    pub fn set_ssh(&mut self, private_key: String, public_key: &str) {
        if self.ssh.is_none() {
            let public_key = public_key.split_whitespace().take(2).collect::<Vec<_>>().join(" ");
            self.ssh = Some(SshPair {
                private_key,
                public_key,
            });
        }
    }

    #[cfg(test)]
    pub(crate) fn forget_signing(&mut self) {
        self.signing = None;
    }

    /// Gives an older identity its signing key. `true` if it did.
    pub fn ensure_signing(&mut self) -> bool {
        let missing = self.signing.is_none();
        if missing {
            self.signing = Self::generate().signing.clone();
        }
        missing
    }

    fn secret_key(&self) -> Result<SecretKey> {
        Ok(SecretKey::from(bytes32(&self.secret)?))
    }

    pub fn public_key(&self) -> Result<String> {
        Ok(BASE64.encode(self.secret_key()?.public_key().as_bytes()))
    }
}

/// A share's key, locked so that only the holder of `public_key` can read it.
pub(crate) fn seal_key(key: &str, public_key: &str) -> Result<String> {
    let sealed = PublicKey::from(bytes32(public_key)?)
        .seal(&mut OsRng, Zeroizing::new(bytes32(key)?).as_ref())
        .map_err(|_| Error::Corrupt)?;
    Ok(BASE64.encode(&sealed))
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
            key: BASE64.encode(Zeroizing::new(crypto::random::<32>()).as_ref()),
            base: None,
            trusted: BTreeMap::new(),
            version: 0,
            sent_key: String::new(),
            members: BTreeSet::new(),
        }
    }

    /// A share received from someone else, with its contents. `None` if there
    /// is nothing in it to show.
    pub fn received(
        identity: &Identity,
        id: String,
        sealed_key: &str,
        owner: String,
        signer: &str,
        doc: &str,
    ) -> Result<Option<(Self, Data)>> {
        let key = Zeroizing::new(
            identity
                .secret_key()?
                .unseal(&crypto::decode(sealed_key)?)
                .map_err(|_| Error::WrongSecret)?,
        );
        let mut link = Self {
            id,
            kind: Root::Host,
            root: String::new(),
            owner,
            mine: false,
            key: BASE64.encode(&key),
            base: None,
            trusted: BTreeMap::new(),
            version: 0,
            sent_key: String::new(),
            members: BTreeSet::new(),
        };
        let (version, mut contents) = link.open(signer, doc)?;
        link.version = version;
        // Whatever the sender put in it, no secret of theirs is taken.
        contents.without_secrets();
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
        seal_key(&self.key, public_key)
    }

    pub(crate) fn secret_text(&self) -> &str {
        &self.key
    }

    fn data_key(&self) -> Result<Key> {
        Ok(Zeroizing::new(bytes32(&self.key)?))
    }

    /// The document to upload: `contents` as `version`, signed by `identity`.
    pub fn seal(&self, identity: &Identity, version: u64, contents: &Data) -> Result<String> {
        let data = serde_json::to_string(contents).map_err(|_| Error::Corrupt)?;
        let body = Zeroizing::new(
            serde_json::to_string(&Body {
                share: self.id.clone(),
                version,
                data,
            })
            .map_err(|_| Error::Corrupt)?,
        );
        let signed = Signed {
            schema: crate::SCHEMA,
            signature: identity.sign(&message(&body))?,
            body: body.to_string(),
        };
        let plain = Zeroizing::new(serde_json::to_vec(&signed).map_err(|_| Error::Corrupt)?);
        serde_json::to_string(&crypto::seal(&self.data_key()?, &plain)?).map_err(|_| Error::Corrupt)
    }

    /// The version and contents of a document, if `signer` signed it for this
    /// share. Anyone holding the share's key could have encrypted it.
    pub fn open(&self, signer: &str, text: &str) -> Result<(u64, Data)> {
        let sealed: Sealed = serde_json::from_str(text).map_err(|_| Error::Corrupt)?;
        let plain = crypto::open(&self.data_key()?, &sealed)?;
        let signed: Signed = serde_json::from_slice(&plain).map_err(|_| Error::Unsigned)?;
        if !trust::verified(signer, &message(&signed.body), &signed.signature) {
            return Err(Error::Unsigned);
        }
        let body: Body = serde_json::from_str(&signed.body).map_err(|_| Error::Corrupt)?;
        if body.share != self.id {
            return Err(Error::Unsigned);
        }
        Ok((body.version, decode_data(body.data.as_bytes())?))
    }
}

#[derive(Serialize, Deserialize)]
struct Signed {
    /// Read by apps from before signing, which would otherwise take this for
    /// an empty share and delete what they have. They report it as newer.
    #[serde(default)]
    schema: u32,
    body: String,
    signature: String,
}

#[derive(Serialize, Deserialize)]
struct Body {
    share: String,
    version: u64,
    data: String,
}

/// What is signed, set apart from anything else the key might ever sign.
fn message(body: &str) -> Zeroizing<Vec<u8>> {
    Zeroizing::new([b"keel-share-v1\0".as_slice(), body.as_bytes()].concat())
}

impl Data {
    /// The group and everything under it, or nothing if it is gone.
    pub(crate) fn subtree(&self, root: &str) -> Vec<String> {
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

    /// The part of the vault a share covers, independent of where this member
    /// keeps it. Empty once the shared group or host is gone. Only the owner's
    /// groups add to it: a member's own defaults and secrets stay theirs.
    pub fn extract(&self, link: &Link) -> Data {
        let mut part = Data {
            schema: crate::model::SHARED_SCHEMA,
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
        part.keys = keys_used(&part, &[self]);
        part
    }

    /// What the owner of a share sends to its members: `extract` without any
    /// password or key. Each person signs in with their own.
    pub fn published(&self, link: &Link) -> Data {
        let mut part = self.extract(link);
        part.without_secrets();
        part.folders.retain(|f| !self.is_received(&f.id));
        part.hosts.retain(|h| !self.is_received(&h.id));
        part
    }

    /// Leaves sign-ins unset where a password or key was, so that a member's own
    /// choice applies there.
    pub fn without_secrets(&mut self) {
        let secret = |auth: &Auth| matches!(auth, Auth::Password { .. } | Auth::Key { .. });
        for host in &mut self.hosts {
            if secret(&host.auth) {
                host.auth = Auth::Inherit;
            }
        }
        for folder in &mut self.folders {
            if folder.auth.as_ref().is_some_and(secret) {
                folder.auth = None;
            }
        }
        self.keys.clear();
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
        contents.folders.iter().any(folder) || contents.hosts.iter().any(host)
    }

    /// Whether the item is one that someone else shares with us, wherever we
    /// have since moved it.
    pub fn is_received(&self, id: &str) -> bool {
        self.shares
            .iter()
            .filter_map(|l| l.base.as_deref())
            .any(|b| b.folders.iter().any(|f| f.id == id) || b.hosts.iter().any(|h| h.id == id))
    }

    /// Gives new IDs to what is left here of a share that has ended, such as
    /// hosts that moved up when a member deleted the shared group. They are our
    /// own now, and the old IDs would get the same share refused next time.
    pub fn disown(&mut self, agreed: &Data) {
        let others: Vec<Data> = self
            .shares
            .iter()
            .filter(|l| !l.mine)
            .map(|l| self.extract(l))
            .collect();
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
    /// taken from it: nothing may replace or move into what is outside.
    fn confined(&self, link: &Link, before: &Data, after: &Data) -> Data {
        let mut part = after.clone();
        part.without_secrets();
        let folder_outside =
            |id: &str| self.folders.iter().any(|f| f.id == id) && !before.folders.iter().any(|f| f.id == id);
        let host_outside = |id: &str| self.hosts.iter().any(|h| h.id == id) && !before.hosts.iter().any(|h| h.id == id);
        part.folders.retain(|f| !folder_outside(&f.id));
        part.hosts.retain(|h| !host_outside(&h.id));
        let folders: Vec<String> = part.folders.iter().map(|f| f.id.clone()).collect();
        let inside = |id: &Option<String>| id.as_ref().is_some_and(|id| folders.contains(id));
        part.folders.retain(|f| f.id == link.root || inside(&f.parent_id));
        part.hosts.retain(|h| h.id == link.root || inside(&h.folder_id));
        part
    }

    /// Brings our copy of a received share up to `theirs`, field by field: what
    /// we changed ourselves stays, everything else follows the owner. `link`
    /// records what arrived; the caller keeps it. New shares go to `project`.
    pub fn receive(&mut self, link: &mut Link, theirs: &Data, project: &str) {
        // With no record of what arrived before, nothing here can be told apart
        // from our own changes, so none of it is replaced or removed.
        let unrecorded = link.base.is_none();
        let before = link.base.as_deref().cloned().unwrap_or_else(|| self.extract(link));
        let first = before.folders.is_empty() && before.hosts.is_empty();
        let after = self.confined(link, &before, theirs);
        let project = self.project_of(link).unwrap_or_else(|| project.into());
        // Saved by a version that did not ask: where we connect now is allowed.
        if link.trusted.is_empty() {
            self.trust_hosts(link, &before);
        }

        for new in &after.folders {
            let old = before.folders.iter().find(|f| f.id == new.id);
            let mine = self.folders.iter().find(|f| f.id == new.id);
            let next = match (old, mine) {
                (Some(_), Some(_)) if unrecorded => continue,
                (Some(old), Some(mine)) => merge_folder(mine, old, new, new.id == link.root),
                // We deleted it.
                (Some(_), None) => continue,
                (None, _) => Folder {
                    project_id: project.clone(),
                    ..new.clone()
                },
            };
            self.upsert_folder(next);
        }
        for new in &after.hosts {
            let old = before.hosts.iter().find(|h| h.id == new.id);
            let mine = self.hosts.iter().find(|h| h.id == new.id);
            let next = match (old, mine) {
                (Some(_), Some(_)) if unrecorded => continue,
                (Some(old), Some(mine)) => merge_host(mine, old, new, new.id == link.root),
                (Some(_), None) => continue,
                (None, _) => Host {
                    project_id: project.clone(),
                    ..new.clone()
                },
            };
            self.upsert_host(next);
        }

        if !unrecorded {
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
        }
        // Members see the owner's order, but keep their own while it is unchanged.
        let order = |d: &Data| {
            let folders = d.folders.iter().map(|f| f.id.clone());
            folders.chain(d.hosts.iter().map(|h| h.id.clone())).collect::<Vec<_>>()
        };
        if order(&before) != order(&after) {
            reorder(&mut self.folders, &after.folders, |f| &f.id);
            reorder(&mut self.hosts, &after.hosts, |h| &h.id);
        }
        link.base = Some(Box::new(after.clone()));
        self.tidy(link);
        // Accepted as shown, addresses included.
        if first {
            self.trust_hosts(link, &after);
        }
        self.drop_keys_of(&link.id);
    }

    fn endpoint(&self, host: &Host) -> Endpoint {
        Endpoint {
            address: host.address.clone(),
            port: self.inherited(host).port.unwrap_or(22),
        }
    }

    /// Records where each host of `shared` that we hold connects now.
    fn trust_hosts(&self, link: &mut Link, shared: &Data) {
        for host in &self.hosts {
            if shared.hosts.iter().any(|h| h.id == host.id) {
                link.trusted.insert(host.id.clone(), self.endpoint(host));
            }
        }
    }

    /// The received share a host belongs to, wherever we have since moved it.
    fn received_link(&self, host: &str) -> Option<&Link> {
        let holds = |l: &&Link| l.base.as_ref().is_some_and(|b| b.hosts.iter().any(|h| h.id == host));
        self.shares.iter().filter(|l| !l.mine).find(holds)
    }

    /// Where a shared host now connects, if our password or key for it has not
    /// been allowed there. Until it is, neither is sent.
    pub fn withheld(&self, host: &Host) -> Option<Endpoint> {
        let link = self.received_link(&host.id)?;
        if !matches!(self.inherited(host).auth, Auth::Password { .. } | Auth::Key { .. }) {
            return None;
        }
        let now = self.endpoint(host);
        (link.trusted.get(&host.id) != Some(&now)).then_some(now)
    }

    /// Allows our sign-in for a host at `to`, if that is still where it connects.
    pub fn allow(&mut self, host: &str, to: &Endpoint) {
        if !self.hosts.iter().any(|h| h.id == host && &self.endpoint(h) == to) {
            return;
        }
        let Some(share) = self.received_link(host).map(|l| l.id.clone()) else {
            return;
        };
        if let Some(link) = self.shares.iter_mut().find(|l| l.id == share) {
            link.trusted.insert(host.into(), to.clone());
        }
    }

    /// Call after the user edits a host or group, with the vault as it was:
    /// where they typed an address or port, or chose a password or key, they
    /// have allowed it.
    pub fn trust_edits(&mut self, before: &Data) {
        let edited: Vec<(String, Endpoint)> = self
            .hosts
            .iter()
            .filter(|h| {
                let Some(was) = before.hosts.iter().find(|b| b.id == h.id) else {
                    return false;
                };
                let secret = |auth: &Auth| matches!(auth, Auth::Password { .. } | Auth::Key { .. });
                let auth = self.inherited(h).auth;
                before.endpoint(was) != self.endpoint(h) || (secret(&auth) && auth != before.inherited(was).auth)
            })
            .map(|h| (h.id.clone(), self.endpoint(h)))
            .collect();
        for (host, to) in edited {
            self.allow(&host, &to);
        }
    }

    /// Before what is left of a share becomes our own: a sign-in not yet allowed
    /// must not start being sent because of that.
    pub fn keep_withheld(&mut self) {
        let held: Vec<String> = self
            .hosts
            .iter()
            .filter(|h| self.withheld(h).is_some())
            .map(|h| h.id.clone())
            .collect();
        for host in self.hosts.iter_mut().filter(|h| held.contains(&h.id)) {
            host.auth = Auth::Auto;
        }
    }

    /// The project we keep a share in.
    fn project_of(&self, link: &Link) -> Option<String> {
        match link.kind {
            Root::Folder => self
                .folders
                .iter()
                .find(|f| f.id == link.root)
                .map(|f| f.project_id.clone()),
            Root::Host => self
                .hosts
                .iter()
                .find(|h| h.id == link.root)
                .map(|h| h.project_id.clone()),
        }
    }

    /// Our moves and the owner's can together leave a shared item in a group
    /// that is gone, or groups inside one another. Those go back under the root.
    fn tidy(&mut self, link: &Link) {
        let Some(base) = link.base.as_deref() else { return };
        let Some(project) = self.project_of(link) else { return };
        let root = (link.kind == Root::Folder).then(|| link.root.clone());
        let mut above = self
            .folders
            .iter()
            .find(|f| f.id == link.root)
            .and_then(|f| f.parent_id.clone());
        for _ in 0..self.folders.len() {
            let Some(id) = above else { break };
            if base.folders.iter().any(|f| f.id == id) {
                if let Some(top) = self.folders.iter_mut().find(|f| f.id == link.root) {
                    top.parent_id = None;
                }
                break;
            }
            above = self
                .folders
                .iter()
                .find(|f| f.id == id)
                .and_then(|f| f.parent_id.clone());
        }
        for shared in &base.folders {
            let Some(at) = self.folders.iter().position(|f| f.id == shared.id) else {
                continue;
            };
            if shared.id == link.root {
                continue;
            }
            let mut next = self.folders[at].parent_id.clone();
            let mut sound = true;
            for step in 0..=self.folders.len() {
                let Some(id) = &next else { break };
                match self.folders.iter().find(|f| &f.id == id) {
                    Some(parent) if parent.id != shared.id && step < self.folders.len() => {
                        next.clone_from(&parent.parent_id);
                    }
                    _ => {
                        sound = false;
                        break;
                    }
                }
            }
            if !sound {
                self.folders[at].parent_id.clone_from(&root);
                self.folders[at].project_id.clone_from(&project);
            }
        }
        // Everything is in the project of the group it sits in.
        for _ in 0..self.folders.len() {
            let projects: HashMap<String, String> = self
                .folders
                .iter()
                .map(|f| (f.id.clone(), f.project_id.clone()))
                .collect();
            for folder in &mut self.folders {
                if let Some(project) = folder.parent_id.as_ref().and_then(|p| projects.get(p)) {
                    folder.project_id.clone_from(project);
                }
            }
        }
        let projects: HashMap<String, String> = self
            .folders
            .iter()
            .map(|f| (f.id.clone(), f.project_id.clone()))
            .collect();
        for host in &mut self.hosts {
            let Some(folder) = &host.folder_id else { continue };
            match projects.get(folder) {
                Some(found) => host.project_id.clone_from(found),
                None if base.hosts.iter().any(|h| h.id == host.id) => {
                    host.folder_id.clone_from(&root);
                    host.project_id.clone_from(&project);
                }
                None => {}
            }
        }
    }

    /// Removes what arrived through a share that has ended or lost its keys.
    /// A key still in use stays.
    pub fn drop_keys_of(&mut self, share: &str) {
        let mut arrived = Vec::new();
        for key in &mut self.keys {
            if key.origin == [share] {
                arrived.push(key.id.clone());
            } else {
                key.origin.retain(|s| s != share);
            }
        }
        for key in arrived {
            let _ = self.delete_key(&key);
        }
    }

    /// Takes a received share out of this vault. What we added to it ourselves
    /// stays, moving up out of any group that goes.
    pub fn withdraw(&mut self, link: &Link) {
        let held = link.base.as_deref().cloned().unwrap_or_else(|| self.extract(link));
        for host in &held.hosts {
            self.delete_host(&host.id);
        }
        for folder in &held.folders {
            self.delete_folder(&folder.id);
        }
        self.drop_keys_of(&link.id);
    }

    /// The shared items that differ here from what the owner sent, including
    /// ones we deleted.
    pub fn changed(&self, link: &Link) -> Vec<String> {
        let Some(base) = link.base.as_deref() else {
            return Vec::new();
        };
        let folders = base.folders.iter().filter(|shared| {
            let mine = self.folders.iter().find(|f| f.id == shared.id);
            mine.is_none_or(|mine| mine != &reset_folder(mine, shared, shared.id == link.root))
        });
        let hosts = base.hosts.iter().filter(|shared| {
            let mine = self.hosts.iter().find(|h| h.id == shared.id);
            mine.is_none_or(|mine| mine != &reset_host(mine, shared, shared.id == link.root))
        });
        folders
            .map(|f| f.id.clone())
            .chain(hosts.map(|h| h.id.clone()))
            .collect()
    }

    /// Puts `item`, or with `None` the whole share, back to what the owner sent.
    /// Only the whole share brings back what we deleted.
    pub fn reset(&mut self, share: &str, item: Option<&str>) {
        let Some(link) = self.shares.iter().find(|l| l.id == share && !l.mine).cloned() else {
            return;
        };
        let (Some(base), Some(project)) = (link.base.as_deref(), self.project_of(&link)) else {
            return;
        };
        for shared in base.folders.iter().filter(|f| item.is_none_or(|id| id == f.id)) {
            let next = match self.folders.iter().find(|f| f.id == shared.id) {
                Some(mine) => reset_folder(mine, shared, shared.id == link.root),
                None if item.is_none() => Folder {
                    project_id: project.clone(),
                    ..shared.clone()
                },
                None => continue,
            };
            self.upsert_folder(next);
        }
        for shared in base.hosts.iter().filter(|h| item.is_none_or(|id| id == h.id)) {
            let next = match self.hosts.iter().find(|h| h.id == shared.id) {
                Some(mine) => reset_host(mine, shared, shared.id == link.root),
                None if item.is_none() => Host {
                    project_id: project.clone(),
                    ..shared.clone()
                },
                None => continue,
            };
            self.upsert_host(next);
        }
        self.tidy(&link);
    }
}

/// Ours where we changed it, theirs otherwise.
fn pick<T: Clone + PartialEq>(mine: &T, before: &T, theirs: &T) -> T {
    if mine == before { theirs.clone() } else { mine.clone() }
}

/// Where we keep the shared group itself is ours alone.
fn merge_folder(mine: &Folder, before: &Folder, theirs: &Folder, root: bool) -> Folder {
    Folder {
        id: mine.id.clone(),
        project_id: mine.project_id.clone(),
        parent_id: if root {
            mine.parent_id.clone()
        } else {
            pick(&mine.parent_id, &before.parent_id, &theirs.parent_id)
        },
        name: pick(&mine.name, &before.name, &theirs.name),
        username: pick(&mine.username, &before.username, &theirs.username),
        port: pick(&mine.port, &before.port, &theirs.port),
        auth: pick(&mine.auth, &before.auth, &theirs.auth),
        mosh: pick(&mine.mosh, &before.mosh, &theirs.mosh),
        tmux: pick(&mine.tmux, &before.tmux, &theirs.tmux),
    }
}

fn merge_host(mine: &Host, before: &Host, theirs: &Host, root: bool) -> Host {
    Host {
        id: mine.id.clone(),
        project_id: mine.project_id.clone(),
        folder_id: if root {
            mine.folder_id.clone()
        } else {
            pick(&mine.folder_id, &before.folder_id, &theirs.folder_id)
        },
        label: pick(&mine.label, &before.label, &theirs.label),
        address: pick(&mine.address, &before.address, &theirs.address),
        port: pick(&mine.port, &before.port, &theirs.port),
        username: pick(&mine.username, &before.username, &theirs.username),
        auth: pick(&mine.auth, &before.auth, &theirs.auth),
        mosh: pick(&mine.mosh, &before.mosh, &theirs.mosh),
        tmux: pick(&mine.tmux, &before.tmux, &theirs.tmux),
    }
}

fn reset_folder(mine: &Folder, shared: &Folder, root: bool) -> Folder {
    // Merging with what we hold as the ancestor takes everything of theirs.
    merge_folder(mine, mine, shared, root)
}

fn reset_host(mine: &Host, shared: &Host, root: bool) -> Host {
    merge_host(mine, mine, shared, root)
}

/// The keys that `part`'s hosts and groups sign in with, taken from the first
/// of `sources` to have each. Where they came from is not passed on.
fn keys_used(part: &Data, sources: &[&Data]) -> Vec<SshKey> {
    let auths = part.hosts.iter().map(|h| &h.auth);
    let used: HashSet<&str> = auths
        .chain(part.folders.iter().filter_map(|f| f.auth.as_ref()))
        .filter_map(|a| match a {
            Auth::Key { key_id } => Some(key_id.as_str()),
            _ => None,
        })
        .collect();
    let mut keys: Vec<SshKey> = Vec::new();
    for key in sources.iter().flat_map(|d| &d.keys) {
        if used.contains(key.id.as_str()) && !keys.iter().any(|k| k.id == key.id) {
            let mut key = key.clone();
            key.origin.clear();
            keys.push(key);
        }
    }
    keys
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn secrets_can_be_wiped_and_are_stored_as_before() {
        fn check<T: Serialize + Zeroize + ZeroizeOnDrop>(mut item: T, stored: &str, wiped: &str) {
            assert_eq!(serde_json::to_string(&item).unwrap(), stored);
            item.zeroize();
            assert_eq!(serde_json::to_string(&item).unwrap(), wiped);
        }
        check(
            Auth::Password { password: "p".into() },
            r#"{"kind":"password","password":"p"}"#,
            r#"{"kind":"password","password":""}"#,
        );
        check(
            SshKey {
                id: "i".into(),
                name: "n".into(),
                private_key: "s".into(),
                passphrase: Some("p".into()),
                public_key: "q".into(),
                origin: Vec::new(),
            },
            r#"{"id":"i","name":"n","private_key":"s","passphrase":"p","public_key":"q"}"#,
            r#"{"id":"i","name":"n","private_key":"","passphrase":null,"public_key":"q"}"#,
        );
        check(
            Identity {
                secret: "s".into(),
                signing: Some("g".into()),
                ssh: Some(SshPair {
                    private_key: "h".into(),
                    public_key: "p".into(),
                }),
            },
            r#"{"secret":"s","signing":"g","ssh":{"private_key":"h","public_key":"p"}}"#,
            r#"{"secret":""}"#,
        );
        let mut link = Link::new("i".into(), Root::Host, "r".into(), "o".into());
        link.zeroize();
        assert!(link.key.is_empty());
    }

    #[test]
    fn an_app_from_before_signing_refuses_a_signed_document() {
        let identity = Identity::generate();
        let link = Link::new("i".into(), Root::Host, "r".into(), "o".into());
        let doc = link.seal(&identity, 1, &Data::default()).unwrap();
        let sealed: Sealed = serde_json::from_str(&doc).unwrap();
        let plain = crypto::open(&link.data_key().unwrap(), &sealed).unwrap();
        let signed: Signed = serde_json::from_slice(&plain).unwrap();
        // Schema 3 was the last without signing.
        assert!(signed.schema > 3);
    }
}
