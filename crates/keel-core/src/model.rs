use data_encoding::HEXLOWER;
use serde::{Deserialize, Serialize};
use zeroize::{Zeroize, ZeroizeOnDrop};

use crate::{Code, Contact, Error, Identity, Link, Result, crypto};

/// Version of the vault contents written by this build.
pub const SCHEMA: u32 = 6;
/// What a share's contents are written as. Unchanged since 4, so that members
/// need not update when only the owner's vault has.
pub(crate) const SHARED_SCHEMA: u32 = 4;

pub fn new_id() -> String {
    HEXLOWER.encode(&crypto::random::<16>())
}

#[derive(Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct Data {
    /// Version of the contents, used to upgrade older vaults.
    pub schema: u32,
    pub projects: Vec<Project>,
    pub folders: Vec<Folder>,
    pub hosts: Vec<Host>,
    pub keys: Vec<SshKey>,
    pub known_hosts: Vec<KnownHost>,
    pub snippets: Vec<Snippet>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub identity: Option<Identity>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub shares: Vec<Link>,
    /// People whose keys an invite code confirmed.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub contacts: Vec<Contact>,
    /// Codes we made which are still unanswered.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub codes: Vec<Code>,
    /// Members' keys we have put on servers.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub grants: Vec<crate::Grant>,
}

#[derive(Clone, PartialEq, Serialize, Deserialize)]
pub struct Project {
    pub id: String,
    pub name: String,
}

/// A group of hosts inside a project. Folders nest.
#[derive(Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct Folder {
    pub id: String,
    pub project_id: String,
    pub parent_id: Option<String>,
    pub name: String,
    /// Defaults for the hosts inside. Unset values come from the parent group.
    #[serde(default)]
    pub username: String,
    #[serde(default)]
    pub port: Option<u16>,
    #[serde(default)]
    pub auth: Option<Auth>,
    #[serde(default)]
    pub mosh: Option<bool>,
    #[serde(default)]
    pub tmux: Option<bool>,
}

#[derive(Clone, PartialEq, Serialize, Deserialize)]
pub struct Host {
    pub id: String,
    pub project_id: String,
    pub folder_id: Option<String>,
    pub label: String,
    pub address: String,
    /// `None` and an empty username are inherited from the group.
    pub port: Option<u16>,
    pub username: String,
    pub auth: Auth,
    #[serde(default)]
    pub mosh: Option<bool>,
    #[serde(default)]
    pub tmux: Option<bool>,
}

#[derive(Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum Auth {
    /// Use the group's choice; with none, the same as `Auto`.
    #[default]
    Inherit,
    Password {
        password: String,
    },
    Key {
        key_id: String,
    },
    /// Whatever `ssh` would use: keyless login, SSH config keys or the agent.
    Auto,
}

impl Zeroize for Auth {
    fn zeroize(&mut self) {
        if let Auth::Password { password } = self {
            password.zeroize();
        }
    }
}

impl Drop for Auth {
    fn drop(&mut self) {
        self.zeroize();
    }
}

impl ZeroizeOnDrop for Auth {}

/// A host's settings once group defaults are applied.
pub struct Effective {
    /// Empty if neither the host nor its groups set one.
    pub username: String,
    pub port: Option<u16>,
    /// Never `Inherit`.
    pub auth: Auth,
    pub mosh: bool,
    pub tmux: bool,
}

#[derive(Clone, PartialEq, Serialize, Deserialize)]
pub struct SshKey {
    pub id: String,
    pub name: String,
    pub private_key: String,
    pub passphrase: Option<String>,
    pub public_key: String,
    /// The shares from other people this key arrived through. Empty for a key
    /// of our own, or one saved before this was recorded.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub origin: Vec<String>,
}

impl Zeroize for SshKey {
    fn zeroize(&mut self) {
        self.private_key.zeroize();
        self.passphrase.zeroize();
    }
}

impl Drop for SshKey {
    fn drop(&mut self) {
        self.zeroize();
    }
}

impl ZeroizeOnDrop for SshKey {}

/// A saved command, usable in any session.
#[derive(Clone, PartialEq, Serialize, Deserialize)]
pub struct Snippet {
    pub id: String,
    pub name: String,
    pub command: String,
}

#[derive(Clone, PartialEq, Serialize, Deserialize)]
pub struct KnownHost {
    pub address: String,
    pub port: u16,
    pub fingerprint: String,
}

impl Data {
    /// Whether `id` is the group or host of a share someone else gave us.
    fn received_root(&self, id: &str) -> bool {
        self.shares.iter().any(|l| !l.mine && l.root == id)
    }

    /// The root of the share from someone else that the item `id`, filed in
    /// `parent`, is part of.
    fn received_share<'a>(&'a self, id: &'a str, parent: Option<&'a str>) -> Option<&'a str> {
        let (mut id, mut next) = (id, parent);
        for _ in 0..=self.folders.len() {
            if self.received_root(id) {
                return Some(id);
            }
            let folder = self.folders.iter().find(|f| Some(f.id.as_str()) == next)?;
            (id, next) = (&folder.id, folder.parent_id.as_deref());
        }
        None
    }

    /// Whose share the item `id`, filed in `parent`, was received through.
    fn received_from(&self, id: &str, parent: Option<&str>) -> Option<&str> {
        let root = self.received_share(id, parent)?;
        self.shares
            .iter()
            .find(|l| !l.mine && l.root == root)
            .map(|l| l.owner.as_str())
    }

    /// Whatever this change took away from the person who shared it with us
    /// stops inheriting: its address is still theirs, so our groups' credentials
    /// must not be sent to it, now or after later moves. It is given the sign-in
    /// that left with it, or else the automatic one. Moving between shares of
    /// the same person changes nothing.
    pub(crate) fn seal_departures(&mut self, before: &Data) {
        let unset = |auth: Option<&Auth>| matches!(auth, None | Some(Auth::Inherit));
        let folder_left = |f: &Folder| {
            let was = before.folders.iter().find(|b| b.id == f.id);
            let was = was.and_then(|b| before.received_from(&b.id, b.parent_id.as_deref()));
            was.is_some() && was != self.received_from(&f.id, f.parent_id.as_deref())
        };
        let host_left = |h: &Host| {
            let was = before.hosts.iter().find(|b| b.id == h.id);
            let was = was.and_then(|b| before.received_from(&b.id, b.folder_id.as_deref()));
            was.is_some() && was != self.received_from(&h.id, h.folder_id.as_deref())
        };
        // Copied out, as they are read while the vault is rewritten below.
        let gone: Vec<Folder> = self.folders.iter().filter(|f| folder_left(f)).cloned().collect();
        let carried = |start: &Option<String>| {
            let mut next = start.clone();
            for _ in 0..gone.len() {
                let Some(folder) = gone.iter().find(|f| Some(&f.id) == next.as_ref()) else {
                    break;
                };
                if let Some(auth) = folder.auth.as_ref().filter(|a| !unset(Some(a))) {
                    return auth.clone();
                }
                next.clone_from(&folder.parent_id);
            }
            Auth::Auto
        };
        let folders: Vec<(&String, Auth)> = gone
            .iter()
            .filter(|f| unset(f.auth.as_ref()))
            .map(|f| (&f.id, carried(&f.parent_id)))
            .collect();
        let hosts: Vec<(String, Auth)> = self
            .hosts
            .iter()
            .filter(|h| unset(Some(&h.auth)) && host_left(h))
            .map(|h| (h.id.clone(), carried(&h.folder_id)))
            .collect();
        for folder in &mut self.folders {
            if let Some((_, auth)) = folders.iter().find(|(id, _)| **id == folder.id) {
                folder.auth = Some(auth.clone());
            }
        }
        for host in &mut self.hosts {
            if let Some((_, auth)) = hosts.iter().find(|(id, _)| *id == host.id) {
                host.auth = auth.clone();
            }
        }
    }

    /// What to connect with. A password or key not yet allowed at a shared
    /// host's address is left out.
    pub fn effective(&self, host: &Host) -> Effective {
        let mut effective = self.inherited(host);
        if self.withheld(host).is_some() {
            effective.auth = Auth::Auto;
        }
        effective
    }

    /// The host's own values win, then its group's, then each parent group's.
    /// Sign-in details do not cross into something shared with us: its owner
    /// chose the address, so our groups' credentials must not be sent to it.
    pub(crate) fn inherited(&self, host: &Host) -> Effective {
        let mut username = host.username.clone();
        let mut port = host.port;
        let mut auth = host.auth.clone();
        let (mut mosh, mut tmux) = (host.mosh, host.tmux);
        let mut sealed = self.received_root(&host.id);
        let mut next = host.folder_id.as_deref();
        // Bounded in case of a damaged file with a loop.
        for _ in 0..self.folders.len() {
            let Some(folder) = next.and_then(|id| self.folders.iter().find(|f| f.id == id)) else {
                break;
            };
            if username.is_empty() {
                username.clone_from(&folder.username);
            }
            port = port.or(folder.port);
            mosh = mosh.or(folder.mosh);
            tmux = tmux.or(folder.tmux);
            if !sealed && matches!(auth, Auth::Inherit) {
                auth = folder.auth.clone().unwrap_or_default();
            }
            sealed |= self.received_root(&folder.id);
            next = folder.parent_id.as_deref();
        }
        if matches!(auth, Auth::Inherit) {
            auth = Auth::Auto;
        }
        Effective {
            username,
            port,
            auth,
            mosh: mosh.unwrap_or(false),
            tmux: tmux.unwrap_or(false),
        }
    }

    /// Before groups had defaults, port 22 and automatic sign-in meant "not set".
    pub(crate) fn migrate(&mut self) {
        if self.schema < 1 {
            for host in &mut self.hosts {
                host.port = host.port.filter(|port| *port != 22);
                if matches!(host.auth, Auth::Auto) {
                    host.auth = Auth::Inherit;
                }
            }
        }
        self.schema = self.schema.max(SCHEMA);
    }

    pub fn upsert_project(&mut self, project: Project) {
        upsert(&mut self.projects, project, |p| &p.id);
    }

    pub fn upsert_folder(&mut self, folder: Folder) {
        upsert(&mut self.folders, folder, |f| &f.id);
    }

    pub fn upsert_host(&mut self, host: Host) {
        upsert(&mut self.hosts, host, |h| &h.id);
    }

    /// Removes a project and everything in it.
    pub fn delete_project(&mut self, id: &str) {
        self.projects.retain(|p| p.id != id);
        self.folders.retain(|f| f.project_id != id);
        self.hosts.retain(|h| h.project_id != id);
    }

    /// Removes a folder. Its contents move up one level, so no host is lost.
    pub fn delete_folder(&mut self, id: &str) {
        let Some(parent) = self.folders.iter().find(|f| f.id == id).map(|f| f.parent_id.clone()) else {
            return;
        };
        self.folders.retain(|f| f.id != id);
        for folder in &mut self.folders {
            if folder.parent_id.as_deref() == Some(id) {
                folder.parent_id = parent.clone();
            }
        }
        for host in &mut self.hosts {
            if host.folder_id.as_deref() == Some(id) {
                host.folder_id = parent.clone();
            }
        }
    }

    /// Puts a host in a group (or the top level), ahead of `before` or at the
    /// end. The order of the list is the order shown.
    pub fn move_host(&mut self, id: &str, folder_id: Option<String>, before: Option<&str>) -> Result<()> {
        let host = take(&mut self.hosts, |h| h.id == id)?;
        let moved = Host { folder_id, ..host };
        place(&mut self.hosts, moved, |h| Some(h.id.as_str()) == before);
        Ok(())
    }

    /// Like [`Data::move_host`]. Loops are caught when the change is validated.
    pub fn move_folder(&mut self, id: &str, parent_id: Option<String>, before: Option<&str>) -> Result<()> {
        let folder = take(&mut self.folders, |f| f.id == id)?;
        let moved = Folder { parent_id, ..folder };
        place(&mut self.folders, moved, |f| Some(f.id.as_str()) == before);
        Ok(())
    }

    pub fn upsert_snippet(&mut self, snippet: Snippet) {
        upsert(&mut self.snippets, snippet, |s| &s.id);
    }

    pub fn delete_snippet(&mut self, id: &str) {
        self.snippets.retain(|s| s.id != id);
    }

    pub fn delete_host(&mut self, id: &str) {
        self.hosts.retain(|h| h.id != id);
    }

    pub fn delete_key(&mut self, id: &str) -> Result<()> {
        let uses = |auth: &Auth| matches!(auth, Auth::Key { key_id } if key_id == id);
        let hosts = self.hosts.iter().filter(|h| uses(&h.auth)).count();
        let groups = self
            .folders
            .iter()
            .filter(|f| f.auth.as_ref().is_some_and(uses))
            .count();
        if hosts + groups > 0 {
            return Err(Error::Invalid(format!(
                "this key is used by {hosts} host(s) and {groups} group(s)"
            )));
        }
        self.keys.retain(|k| k.id != id);
        Ok(())
    }

    pub fn fingerprint_for(&self, address: &str, port: u16) -> Option<&str> {
        self.known_hosts
            .iter()
            .find(|k| k.address == address && k.port == port)
            .map(|k| k.fingerprint.as_str())
    }

    pub fn trust(&mut self, address: &str, port: u16, fingerprint: &str) {
        self.forget(address, port);
        self.known_hosts.push(KnownHost {
            address: address.into(),
            port,
            fingerprint: fingerprint.into(),
        });
    }

    pub fn forget(&mut self, address: &str, port: u16) {
        self.known_hosts.retain(|k| !(k.address == address && k.port == port));
    }

    pub(crate) fn validate(&self) -> Result<()> {
        let invalid = |message: &str| Err(Error::Invalid(message.into()));
        let has_project = |id: &str| self.projects.iter().any(|p| p.id == id);
        let folder_in = |id: &str, project: &str| self.folders.iter().any(|f| f.id == id && f.project_id == project);

        if self.projects.iter().any(|p| p.name.trim().is_empty()) {
            return invalid("project name is required");
        }
        if self
            .snippets
            .iter()
            .any(|s| s.name.trim().is_empty() || s.command.trim().is_empty())
        {
            return invalid("a snippet needs a name and a command");
        }
        for folder in &self.folders {
            if folder.name.trim().is_empty() {
                return invalid("folder name is required");
            }
            if folder.port == Some(0) {
                return invalid("port must be between 1 and 65535");
            }
            if !has_project(&folder.project_id) {
                return invalid("folder belongs to a missing project");
            }
            let mut parent = folder.parent_id.as_deref();
            for _ in 0..=self.folders.len() {
                let Some(id) = parent else { break };
                if id == folder.id || !folder_in(id, &folder.project_id) {
                    return invalid("folder has an invalid parent");
                }
                parent = self
                    .folders
                    .iter()
                    .find(|f| f.id == id)
                    .and_then(|f| f.parent_id.as_deref());
            }
            if parent.is_some() {
                return invalid("folders form a loop");
            }
        }
        for host in &self.hosts {
            // An empty username is filled from the SSH config when connecting.
            if host.label.trim().is_empty() || host.address.trim().is_empty() {
                return invalid("label and address are required");
            }
            if host.port == Some(0) {
                return invalid("port must be between 1 and 65535");
            }
            if !has_project(&host.project_id) {
                return invalid("host belongs to a missing project");
            }
            if host
                .folder_id
                .as_deref()
                .is_some_and(|f| !folder_in(f, &host.project_id))
            {
                return invalid("host is in a missing folder");
            }
        }
        let auths = self.hosts.iter().map(|h| &h.auth);
        for auth in auths.chain(self.folders.iter().filter_map(|f| f.auth.as_ref())) {
            if let Auth::Key { key_id } = auth
                && !self.keys.iter().any(|k| &k.id == key_id)
            {
                return invalid("select an SSH key");
            }
        }
        Ok(())
    }
}

fn take<T>(items: &mut Vec<T>, matches: impl Fn(&T) -> bool) -> Result<T> {
    let index = items.iter().position(matches);
    let index = index.ok_or_else(|| Error::Invalid("that item no longer exists".into()))?;
    Ok(items.remove(index))
}

fn place<T>(items: &mut Vec<T>, item: T, before: impl Fn(&T) -> bool) {
    let index = items.iter().position(before).unwrap_or(items.len());
    items.insert(index, item);
}

fn upsert<T>(items: &mut Vec<T>, item: T, id: impl Fn(&T) -> &String) {
    match items.iter_mut().find(|existing| id(existing) == id(&item)) {
        Some(existing) => *existing = item,
        None => items.push(item),
    }
}
