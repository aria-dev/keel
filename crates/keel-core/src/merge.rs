//! Three-way merge of two copies of the vault that started from a common one.
//!
//! An item changed on one side takes that side. Changed on both, ours wins,
//! except that an edit always beats a deletion, so nothing edited is lost.

use std::collections::{HashMap, HashSet};

use crate::{Auth, Data, Identity, SshKey};

pub struct Merged {
    pub data: Data,
    /// Items changed differently on both sides.
    pub conflicts: usize,
}

pub fn merge(base: &Data, ours: &Data, theirs: &Data) -> Merged {
    let mut conflicts = 0;
    let n = &mut conflicts;
    let mut data = Data {
        schema: ours.schema.max(theirs.schema),
        projects: list(&base.projects, &ours.projects, &theirs.projects, |p| p.id.clone(), n),
        folders: list(&base.folders, &ours.folders, &theirs.folders, |f| f.id.clone(), n),
        hosts: list(&base.hosts, &ours.hosts, &theirs.hosts, |h| h.id.clone(), n),
        keys: list(&base.keys, &ours.keys, &theirs.keys, |k| k.id.clone(), n),
        known_hosts: list(
            &base.known_hosts,
            &ours.known_hosts,
            &theirs.known_hosts,
            |k| format!("{}:{}", k.address, k.port),
            n,
        ),
        snippets: list(&base.snippets, &ours.snippets, &theirs.snippets, |s| s.id.clone(), n),
        // Theirs is the server's: keep the one already published.
        identity: identity(ours, theirs),
        shares: list(&base.shares, &ours.shares, &theirs.shares, |l| l.id.clone(), n),
        contacts: list(&base.contacts, &ours.contacts, &theirs.contacts, |c| c.email.clone(), n),
        codes: list(&base.codes, &ours.codes, &theirs.codes, |c| c.id.clone(), n),
        grants: list(&base.grants, &ours.grants, &theirs.grants, |g| g.id.clone(), n),
    };
    // Whichever device saw the newer version, an older one is refused from now.
    for link in &mut data.shares {
        let seen = ours.shares.iter().chain(&theirs.shares).filter(|l| l.id == link.id);
        link.version = seen.map(|l| l.version).fold(link.version, u64::max);
        // Added on either side counts; removed on either side stays removed.
        let members = |data: &Data| {
            data.shares
                .iter()
                .find(|l| l.id == link.id)
                .map(|l| l.members.clone())
                .unwrap_or_default()
        };
        let (before, a, b) = (members(base), members(ours), members(theirs));
        link.members = a
            .union(&b)
            .filter(|m| !before.contains(*m) || (a.contains(*m) && b.contains(*m)))
            .cloned()
            .collect();
    }
    // A key either side may have put on a server stays on record as there.
    for grant in &mut data.grants {
        grant.present |= ours
            .grants
            .iter()
            .chain(&theirs.grants)
            .any(|g| g.id == grant.id && g.present);
    }
    keep_origins(&mut data, base, ours, theirs);
    repair(&mut data, &[ours, theirs, base]);
    Merged { data, conflicts }
}

/// Theirs is the server's: keep the one already published. A signing key added
/// to it on this device is not yet there, so is carried over.
fn identity(ours: &Data, theirs: &Data) -> Option<Identity> {
    let Some(mut chosen) = theirs.identity.clone() else {
        return ours.identity.clone();
    };
    if let Some(ours) = &ours.identity {
        chosen.take_missing(ours);
    }
    Some(chosen)
}

/// For two vaults that were never synced: treats projects with the same name as
/// one, so joining them does not leave two "Personal" projects.
pub fn align_projects(ours: &mut Data, theirs: &Data) {
    for index in 0..ours.projects.len() {
        let (id, name) = (ours.projects[index].id.clone(), ours.projects[index].name.clone());
        let Some(same) = theirs.projects.iter().find(|p| p.name == name && p.id != id) else {
            continue;
        };
        ours.projects[index].id = same.id.clone();
        for folder in ours.folders.iter_mut().filter(|f| f.project_id == id) {
            folder.project_id = same.id.clone();
        }
        for host in ours.hosts.iter_mut().filter(|h| h.project_id == id) {
            host.project_id = same.id.clone();
        }
    }
}

fn list<T: Clone + PartialEq>(
    base: &[T],
    ours: &[T],
    theirs: &[T],
    key: impl Fn(&T) -> String,
    conflicts: &mut usize,
) -> Vec<T> {
    let index = |items: &[T]| -> HashMap<String, T> { items.iter().map(|i| (key(i), i.clone())).collect() };
    let (b, o, t) = (index(base), index(ours), index(theirs));

    let mut resolve = |id: &str| -> Option<T> {
        let (b, o, t) = (b.get(id), o.get(id), t.get(id));
        let chosen = if o == t || t == b {
            o
        } else if o == b {
            t
        } else {
            *conflicts += 1;
            o.or(t)
        };
        chosen.cloned()
    };

    // Keep our order only if we reordered; otherwise theirs may have.
    let shared = |items: &[T]| -> Vec<String> {
        let keep = |id: &String| b.contains_key(id) && o.contains_key(id) && t.contains_key(id);
        items.iter().map(&key).filter(keep).collect()
    };
    let (first, second) = if shared(ours) == shared(base) {
        (theirs, ours)
    } else {
        (ours, theirs)
    };

    let mut order: Vec<String> = first.iter().map(&key).collect();
    let mut seen: HashSet<String> = order.iter().cloned().collect();
    let mut previous: Option<String> = None;
    for id in second.iter().map(&key) {
        if seen.insert(id.clone()) {
            // Slot it in after the item it followed on its own side.
            let at = match &previous {
                Some(p) => order.iter().position(|x| x == p).map_or(order.len(), |i| i + 1),
                None => 0,
            };
            order.insert(at, id.clone());
        }
        previous = Some(id);
    }
    order.iter().filter_map(|id| resolve(id)).collect()
}

/// Where a key came from only ever gains entries. A device from before it was
/// recorded drops it on saving, which must not erase it elsewhere.
fn keep_origins(data: &mut Data, base: &Data, ours: &Data, theirs: &Data) {
    for key in &mut data.keys {
        let [base, ours, theirs] = [base, ours, theirs].map(|d| d.keys.iter().find(|k| k.id == key.id));
        // Without a recorded ancestor, a side with no record may hold it as its own.
        let unrecorded = |side: Option<&SshKey>| side.is_some_and(|k| k.origin.is_empty());
        if base.is_none_or(|k| k.origin.is_empty()) && (unrecorded(ours) || unrecorded(theirs)) {
            key.origin.clear();
            continue;
        }
        for side in [base, ours, theirs].into_iter().flatten() {
            for share in &side.origin {
                if !key.origin.contains(share) {
                    key.origin.push(share.clone());
                }
            }
        }
    }
}

/// Two valid changes can combine into an invalid one, such as a host added to a
/// group that the other device deleted.
fn repair(data: &mut Data, sources: &[&Data]) {
    let used: HashSet<String> = data
        .folders
        .iter()
        .map(|f| f.project_id.clone())
        .chain(data.hosts.iter().map(|h| h.project_id.clone()))
        .collect();
    for id in used {
        if !data.projects.iter().any(|p| p.id == id)
            && let Some(project) = sources.iter().flat_map(|s| &s.projects).find(|p| p.id == id)
        {
            data.projects.push(project.clone());
        }
    }

    let places: HashMap<String, String> = data
        .folders
        .iter()
        .map(|f| (f.id.clone(), f.project_id.clone()))
        .collect();
    let inside = |folder: &Option<String>, project: &str| {
        folder
            .as_ref()
            .is_none_or(|id| places.get(id).is_some_and(|p| p == project))
    };
    for folder in &mut data.folders {
        if !inside(&folder.parent_id, &folder.project_id) {
            folder.parent_id = None;
        }
    }
    for host in &mut data.hosts {
        if !inside(&host.folder_id, &host.project_id) {
            host.folder_id = None;
        }
    }
    // Each device may move one group into the other.
    for start in 0..data.folders.len() {
        let id = data.folders[start].id.clone();
        let mut parent = data.folders[start].parent_id.clone();
        for _ in 0..data.folders.len() {
            let Some(next) = parent else { break };
            if next == id {
                data.folders[start].parent_id = None;
                break;
            }
            parent = data
                .folders
                .iter()
                .find(|f| f.id == next)
                .and_then(|f| f.parent_id.clone());
        }
    }

    let auths = data.hosts.iter().map(|h| &h.auth);
    let needed: HashSet<String> = auths
        .chain(data.folders.iter().filter_map(|f| f.auth.as_ref()))
        .filter_map(|a| match a {
            Auth::Key { key_id } => Some(key_id.clone()),
            _ => None,
        })
        .collect();
    for id in needed {
        if data.keys.iter().any(|k| k.id == id) {
            continue;
        }
        if let Some(key) = sources.iter().flat_map(|s| &s.keys).find(|k| k.id == id) {
            data.keys.push(key.clone());
            continue;
        }
        let gone = |a: &Auth| matches!(a, Auth::Key { key_id } if *key_id == id);
        for host in data.hosts.iter_mut().filter(|h| gone(&h.auth)) {
            host.auth = Auth::Inherit;
        }
        for folder in data.folders.iter_mut().filter(|f| f.auth.as_ref().is_some_and(gone)) {
            folder.auth = None;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{Folder, Host, Project, Snippet};

    fn snippet(id: &str, command: &str) -> Snippet {
        Snippet {
            id: id.into(),
            name: id.into(),
            command: command.into(),
        }
    }

    fn with(snippets: &[(&str, &str)]) -> Data {
        Data {
            snippets: snippets.iter().map(|(i, c)| snippet(i, c)).collect(),
            ..Default::default()
        }
    }

    fn commands(data: &Data) -> Vec<String> {
        data.snippets
            .iter()
            .map(|s| format!("{}={}", s.id, s.command))
            .collect()
    }

    #[test]
    fn a_new_signing_key_survives_the_server_copy_without_one() {
        let new = Identity::generate();
        let mut old = new.clone();
        old.forget_signing();
        let data = |identity: &Identity| Data {
            identity: Some(identity.clone()),
            ..Default::default()
        };
        let merged = merge(&data(&old), &data(&new), &data(&old)).data.identity.unwrap();
        assert!(merged == new);

        // Once the server has one, every device takes that.
        let mut other = old.clone();
        assert!(other.ensure_signing());
        let merged = merge(&data(&old), &data(&new), &data(&other)).data.identity.unwrap();
        assert!(merged == other);
    }

    #[test]
    fn who_was_let_in_merges_from_both_devices() {
        let data = |members: &[&str]| {
            let mut link = crate::Link::new("s".into(), crate::Root::Folder, "g".into(), String::new());
            link.members = members.iter().map(|m| m.to_string()).collect();
            Data {
                shares: vec![link],
                ..Default::default()
            }
        };
        let base = data(&["kept", "removed"]);
        let mut ours = data(&["kept", "added-here"]);
        let theirs = data(&["kept", "removed", "added-there"]);
        // The same link on every side, so that only the members differ.
        for side in [&base, &theirs] {
            let key = side.shares[0].clone();
            let members = std::mem::take(&mut ours.shares[0].members);
            ours.shares[0] = key;
            ours.shares[0].members = members;
        }
        let merged = merge(&base, &ours, &theirs).data.shares[0].members.clone();
        let merged: Vec<_> = merged.iter().map(String::as_str).collect();
        assert_eq!(merged, ["added-here", "added-there", "kept"]);
    }

    #[test]
    fn changes_from_both_sides_survive() {
        let base = with(&[("a", "1"), ("b", "1"), ("c", "1")]);
        let ours = with(&[("a", "2"), ("b", "1"), ("c", "1"), ("d", "1")]);
        let theirs = with(&[("a", "1"), ("c", "1"), ("e", "1")]);
        let merged = merge(&base, &ours, &theirs);
        assert_eq!(commands(&merged.data), ["a=2", "c=1", "d=1", "e=1"]);
        assert_eq!(merged.conflicts, 0);
    }

    #[test]
    fn ours_wins_a_clash_and_an_edit_beats_a_delete() {
        let base = with(&[("a", "1"), ("b", "1"), ("c", "1")]);
        let ours = with(&[("a", "ours"), ("c", "kept")]);
        let theirs = with(&[("a", "theirs"), ("b", "edited")]);
        let merged = merge(&base, &ours, &theirs);
        assert_eq!(commands(&merged.data), ["a=ours", "c=kept", "b=edited"]);
        assert_eq!(merged.conflicts, 3);
    }

    #[test]
    fn a_reorder_on_either_side_is_kept() {
        let base = with(&[("a", "1"), ("b", "1")]);
        let moved = with(&[("b", "1"), ("a", "1")]);
        let added = with(&[("a", "1"), ("b", "1"), ("c", "1")]);
        for merged in [merge(&base, &moved, &added), merge(&base, &added, &moved)] {
            assert_eq!(commands(&merged.data), ["b=1", "c=1", "a=1"]);
        }
    }

    #[test]
    fn a_host_added_to_a_deleted_group_moves_up() {
        let base = Data {
            projects: vec![Project {
                id: "p".into(),
                name: "P".into(),
            }],
            folders: vec![Folder {
                id: "f".into(),
                project_id: "p".into(),
                name: "F".into(),
                ..Default::default()
            }],
            ..Default::default()
        };
        let mut ours = base.clone();
        ours.hosts.push(Host {
            id: "h".into(),
            project_id: "p".into(),
            folder_id: Some("f".into()),
            label: "h".into(),
            address: "h".into(),
            port: None,
            username: String::new(),
            auth: Auth::Inherit,
            mosh: None,
            tmux: None,
        });
        let mut theirs = base.clone();
        theirs.delete_project("p");
        let merged = merge(&base, &ours, &theirs).data;
        assert!(merged.folders.is_empty() && merged.hosts[0].folder_id.is_none());
        assert!(merged.validate().is_ok());
    }
}
