//! Whose SSH key belongs on which of our servers, so that sharing gives access
//! and removing someone takes it away. Planning only: the app does the SSH.

use std::collections::{BTreeMap, HashMap};

use serde::{Deserialize, Serialize};

use crate::{Auth, Data, Root, SshKey};

/// A member's key on one server: put there, or about to be.
#[derive(Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct Grant {
    /// Server, user and key: the same access through two shares is one grant.
    pub id: String,
    pub host: String,
    pub label: String,
    pub address: String,
    pub port: u16,
    pub username: String,
    /// What we signed in with to put it there, to take it off again after the
    /// host has been deleted or changed.
    #[serde(default)]
    pub auth: Auth,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sign_key: Option<SshKey>,
    pub account: String,
    pub email: String,
    /// `ssh-ed25519 <base64>`.
    pub key: String,
    /// Whether the line may be on the server.
    #[serde(default)]
    pub present: bool,
    /// Why the last attempt failed. Empty if it did not.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub error: String,
    /// Its removal has been tried. The key is then never taken from here again,
    /// so that a removed one does not come back.
    #[serde(default)]
    pub revoked: bool,
}

/// The reason recorded while a change is under way, or after it was undone by
/// another.
const UNCONFIRMED: &str = "not confirmed yet";

#[derive(Clone, Copy, Debug, PartialEq)]
pub enum Change {
    Add,
    Remove,
}

#[derive(Clone, Debug, PartialEq)]
pub struct MemberKey {
    pub account: String,
    pub email: String,
    pub key: String,
}

impl Data {
    /// The hosts that sharing this gives access to.
    pub fn shared_hosts(&self, kind: Root, root: &str) -> Vec<&crate::Host> {
        match kind {
            Root::Host => self
                .hosts
                .iter()
                .filter(|h| h.id == root && !self.is_received(&h.id))
                .collect(),
            Root::Folder => {
                let inside = self.subtree(root);
                let within = |f: &Option<String>| f.as_ref().is_some_and(|f| inside.contains(f));
                // Not what others shared with us and we filed here.
                let ours = |h: &&crate::Host| within(&h.folder_id) && !self.is_received(&h.id);
                self.hosts.iter().filter(ours).collect()
            }
        }
    }

    /// Everything that should be on a server, given the members' keys. A key we
    /// were not told this time is the one we put there before.
    fn wanted(&self, keys: &[MemberKey]) -> BTreeMap<String, Grant> {
        let mut known: HashMap<&str, (&str, &str)> = HashMap::new();
        for grant in self.grants.iter().filter(|g| !g.revoked) {
            known.insert(&grant.account, (&grant.email, &grant.key));
        }
        for member in keys {
            known.insert(&member.account, (&member.email, &member.key));
        }
        let mut wanted = BTreeMap::new();
        for link in self.shares.iter().filter(|l| l.mine) {
            for host in self.shared_hosts(link.kind, &link.root) {
                let settings = self.effective(host);
                let port = settings.port.unwrap_or(22);
                let sign_key = match &settings.auth {
                    Auth::Key { key_id } => self.keys.iter().find(|k| &k.id == key_id).cloned(),
                    _ => None,
                };
                for account in &link.members {
                    let Some(&(email, key)) = known.get(account.as_str()) else {
                        continue;
                    };
                    let id = [&host.address, &port.to_string(), &settings.username, key].join("|");
                    wanted.entry(id.clone()).or_insert_with(|| Grant {
                        id,
                        host: host.id.clone(),
                        label: host.label.clone(),
                        address: host.address.clone(),
                        port,
                        username: settings.username.clone(),
                        auth: settings.auth.clone(),
                        sign_key: sign_key.clone(),
                        account: account.clone(),
                        email: email.into(),
                        key: key.into(),
                        ..Default::default()
                    });
                }
            }
        }
        wanted
    }

    /// What has to be done on servers. Removals come first, so that a replaced
    /// key is gone before its successor arrives.
    pub fn access_plan(&self, keys: &[MemberKey]) -> Vec<(Grant, Change)> {
        let mut wanted = self.wanted(keys);
        let mut plan = Vec::new();
        for grant in &self.grants {
            match wanted.remove(&grant.id) {
                None => plan.push((grant.clone(), Change::Remove)),
                Some(_) if grant.present && grant.error.is_empty() => {}
                Some(new) => plan.push((
                    Grant {
                        present: grant.present,
                        error: grant.error.clone(),
                        ..new
                    },
                    Change::Add,
                )),
            }
        }
        plan.extend(wanted.into_values().map(|grant| (grant, Change::Add)));
        plan.sort_by_key(|(_, change)| *change != Change::Remove);
        plan
    }

    /// Recorded before a server is touched, so that nothing put there is ever
    /// unaccounted for, even if we are stopped half way.
    pub fn access_intent(&mut self, grant: &Grant, change: Change) {
        self.put_grant(Grant {
            present: grant.present || change == Change::Add,
            revoked: change == Change::Remove,
            error: UNCONFIRMED.into(),
            ..grant.clone()
        });
    }

    /// Records how a change went. `grant` is as planned, and `sent` is whether
    /// the server may have run it.
    pub fn access_done(&mut self, grant: &Grant, change: Change, result: Result<(), String>, sent: bool) {
        let next = match (change, result) {
            (Change::Remove, Ok(())) => None,
            // Never got there, so there is nothing to take away.
            (Change::Remove, Err(_)) if !grant.present => None,
            (Change::Remove, Err(error)) => Some((true, error)),
            (Change::Add, Ok(())) => Some((true, String::new())),
            (Change::Add, Err(error)) => Some((grant.present || sent, error)),
        };
        match next {
            Some((present, error)) => self.put_grant(Grant {
                present,
                error,
                revoked: change == Change::Remove,
                ..grant.clone()
            }),
            None => {
                self.grants.retain(|g| g.id != grant.id);
                if change == Change::Remove && grant.present {
                    // The same line may have served another name of this server.
                    let shared = |g: &&mut Grant| g.username == grant.username && g.key == grant.key && !g.revoked;
                    for other in self.grants.iter_mut().filter(shared) {
                        other.error = UNCONFIRMED.into();
                    }
                }
            }
        }
    }

    fn put_grant(&mut self, grant: Grant) {
        match self.grants.iter_mut().find(|g| g.id == grant.id) {
            Some(found) => *found = grant,
            None => self.grants.push(grant),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{Folder, Host, Link};

    fn host() -> Host {
        serde_json::from_str(
            r#"{"id":"","project_id":"","label":"","address":"","username":"","auth":{"kind":"inherit"}}"#,
        )
        .unwrap()
    }

    fn data() -> Data {
        let mut link = Link::new("s".into(), Root::Folder, "g".into(), String::new());
        link.mine = true;
        link.members.insert("ben".into());
        Data {
            folders: vec![Folder {
                id: "g".into(),
                username: "ubuntu".into(),
                ..Default::default()
            }],
            hosts: vec![Host {
                id: "web".into(),
                folder_id: Some("g".into()),
                address: "10.0.0.1".into(),
                ..host()
            }],
            shares: vec![link],
            ..Default::default()
        }
    }

    fn ben() -> Vec<MemberKey> {
        vec![MemberKey {
            account: "ben".into(),
            email: "ben@example.com".into(),
            key: "ssh-ed25519 AAAA".into(),
        }]
    }

    fn apply(data: &mut Data, keys: &[MemberKey], result: Result<(), String>) -> Vec<Change> {
        let plan = data.access_plan(keys);
        for (grant, change) in &plan {
            data.access_done(grant, *change, result.clone(), false);
        }
        plan.into_iter().map(|(_, change)| change).collect()
    }

    #[test]
    fn access_follows_what_is_shared() {
        let mut data = data();
        assert_eq!(apply(&mut data, &ben(), Ok(())), [Change::Add]);
        assert_eq!((data.grants[0].username.as_str(), data.grants[0].port), ("ubuntu", 22));
        // Nothing to redo, even when the server does not tell us the key.
        assert!(data.access_plan(&[]).is_empty());

        // A moved server: off the old address, on to the new one.
        data.hosts[0].address = "10.0.0.2".into();
        assert_eq!(apply(&mut data, &[], Ok(())), [Change::Remove, Change::Add]);
        assert_eq!(data.grants.len(), 1);

        data.shares[0].members.clear();
        assert_eq!(apply(&mut data, &ben(), Ok(())), [Change::Remove]);
        assert!(data.grants.is_empty());
    }

    #[test]
    fn a_failed_removal_is_kept_until_it_works() {
        let mut data = data();
        apply(&mut data, &ben(), Ok(()));
        data.shares.clear();
        data.hosts.clear();
        assert_eq!(apply(&mut data, &[], Err("unreachable".into())), [Change::Remove]);
        assert_eq!(data.grants[0].error, "unreachable");
        assert_eq!(apply(&mut data, &[], Ok(())), [Change::Remove]);
        assert!(data.grants.is_empty());
    }

    #[test]
    fn a_key_being_added_is_already_on_record() {
        let mut data = data();
        let (grant, change) = data.access_plan(&ben()).remove(0);
        data.access_intent(&grant, change);
        // Stopped here: it is added again, or removed if no longer wanted.
        assert_eq!(data.access_plan(&[])[0].1, Change::Add);
        data.shares.clear();
        assert_eq!(data.access_plan(&[])[0].1, Change::Remove);
    }

    #[test]
    fn a_removed_key_does_not_come_back() {
        let mut data = data();
        apply(&mut data, &ben(), Ok(()));
        data.shares[0].members.clear();
        apply(&mut data, &[], Err("unreachable".into()));
        // Let in again, before their new key has arrived.
        data.shares[0].members.insert("ben".into());
        assert_eq!(data.access_plan(&[])[0].1, Change::Remove);
    }

    #[test]
    fn another_name_for_the_same_server_is_put_back() {
        let mut data = data();
        let mut alias = data.hosts[0].clone();
        (alias.id, alias.address) = ("alias".into(), "web.internal".into());
        data.hosts.push(alias);
        apply(&mut data, &ben(), Ok(()));
        data.hosts.pop();
        assert_eq!(apply(&mut data, &[], Ok(())), [Change::Remove]);
        assert_eq!(apply(&mut data, &[], Ok(())), [Change::Add]);
    }

    #[test]
    fn a_server_shared_with_us_is_not_given_to_others() {
        let mut data = data();
        let mut theirs = Link::new("t".into(), Root::Host, "web".into(), "mallory".into());
        theirs.mine = false;
        // What arrived is what marks a host as theirs.
        theirs.base = Some(Box::new(Data {
            hosts: data.hosts.clone(),
            ..Default::default()
        }));
        data.shares.push(theirs);
        assert!(data.access_plan(&ben()).is_empty());
    }

    #[test]
    fn a_grant_that_never_arrived_is_simply_forgotten() {
        let mut data = data();
        apply(&mut data, &ben(), Err("unreachable".into()));
        assert!(!data.grants[0].present);
        assert_eq!(data.access_plan(&[])[0].1, Change::Add);
        data.shares.clear();
        apply(&mut data, &[], Err("unreachable".into()));
        assert!(data.grants.is_empty());
    }
}
