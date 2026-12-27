//! Whose SSH key belongs on which of our servers, so that sharing gives access
//! and removing someone takes it away. Planning only: the app does the SSH.

use std::collections::{BTreeMap, HashMap};

use serde::{Deserialize, Serialize};

use crate::{Auth, Data, Root};

/// A member's key on one server: put there, or about to be.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct Grant {
    /// Server, user and key: the same access through two shares is one grant.
    pub id: String,
    pub host: String,
    pub label: String,
    pub address: String,
    pub port: u16,
    pub username: String,
    /// The vault key we signed in with, to take it off a host since deleted.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub key_id: Option<String>,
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
}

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
            Root::Host => self.hosts.iter().filter(|h| h.id == root).collect(),
            Root::Folder => {
                let inside = self.subtree(root);
                let within = |f: &Option<String>| f.as_ref().is_some_and(|f| inside.contains(f));
                self.hosts.iter().filter(|h| within(&h.folder_id)).collect()
            }
        }
    }

    /// Everything that should be on a server, given the members' keys. A key we
    /// were not told this time is the one we put there before.
    fn wanted(&self, keys: &[MemberKey]) -> BTreeMap<String, Grant> {
        let mut known: HashMap<&str, (&str, &str)> = HashMap::new();
        for grant in &self.grants {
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
                let key_id = match &settings.auth {
                    Auth::Key { key_id } => Some(key_id.clone()),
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
                        key_id: key_id.clone(),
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

    /// Records how a change went. `sent` is whether the server may have run it.
    pub fn access_done(&mut self, grant: &Grant, change: Change, result: Result<(), String>, sent: bool) {
        let before = self.grants.iter().position(|g| g.id == grant.id);
        let was_present = before.is_some_and(|i| self.grants[i].present);
        let next = match (change, result) {
            (Change::Remove, Ok(())) => None,
            // Never got there, so there is nothing to take away.
            (Change::Remove, Err(_)) if !was_present => None,
            (Change::Remove, Err(error)) => Some((true, error)),
            (Change::Add, Ok(())) => Some((true, String::new())),
            (Change::Add, Err(error)) => Some((was_present || sent, error)),
        };
        match (before, next) {
            (Some(i), None) => {
                self.grants.remove(i);
            }
            (found, Some((present, error))) => {
                let grant = Grant {
                    present,
                    error,
                    ..grant.clone()
                };
                match found {
                    Some(i) => self.grants[i] = grant,
                    None => self.grants.push(grant),
                }
            }
            (None, None) => {}
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{Folder, Host, Link};

    fn host() -> Host {
        serde_json::from_str(r#"{"id":"","project_id":"","label":"","address":"","username":"","auth":{"kind":"inherit"}}"#).unwrap()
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
