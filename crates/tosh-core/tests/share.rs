use tosh_core::{Auth, Data, Folder, Host, Identity, Link, Project, Root, SshKey, fingerprint};

fn folder(id: &str, parent: Option<&str>) -> Folder {
    Folder {
        id: id.into(),
        project_id: "p".into(),
        parent_id: parent.map(Into::into),
        name: id.into(),
        ..Default::default()
    }
}

fn host(id: &str, folder: Option<&str>) -> Host {
    Host {
        id: id.into(),
        project_id: "p".into(),
        folder_id: folder.map(Into::into),
        label: id.into(),
        address: format!("{id}.example.com"),
        port: None,
        username: String::new(),
        auth: Auth::Inherit,
        mosh: None,
        tmux: None,
    }
}

/// outer (sets a user and key) > shared > nested, plus an unrelated host.
fn owner() -> Data {
    let mut outer = folder("outer", None);
    outer.username = "deploy".into();
    outer.auth = Some(Auth::Key { key_id: "k".into() });
    let key = |id: &str| SshKey {
        id: id.into(),
        name: id.into(),
        private_key: format!("private-{id}"),
        passphrase: None,
        public_key: id.into(),
    };
    Data {
        projects: vec![Project {
            id: "p".into(),
            name: "Work".into(),
        }],
        folders: vec![outer, folder("shared", Some("outer")), folder("nested", Some("shared"))],
        hosts: vec![host("a", Some("shared")), host("b", Some("nested")), host("private", None)],
        keys: vec![key("k"), key("unused")],
        ..Default::default()
    }
}

fn link(kind: Root, root: &str) -> Link {
    Link::new("s".into(), kind, root.into(), "me@example.com".into())
}

#[test]
fn a_share_carries_the_subtree_and_what_it_inherits_and_nothing_else() {
    let data = owner();
    let part = data.extract(&link(Root::Folder, "shared"));
    let ids: Vec<_> = part.folders.iter().map(|f| f.id.as_str()).collect();
    assert_eq!(ids, ["shared", "nested"]);
    let hosts: Vec<_> = part.hosts.iter().map(|h| h.id.as_str()).collect();
    assert_eq!(hosts, ["a", "b"]);
    assert_eq!(part.keys.len(), 1);
    assert_eq!(part.folders[0].username, "deploy");
    assert!(part.folders[0].parent_id.is_none() && part.folders[0].project_id.is_empty());

    let part = data.extract(&link(Root::Host, "b"));
    assert_eq!((part.hosts.len(), part.folders.len(), part.keys.len()), (1, 0, 1));
    assert_eq!(part.hosts[0].username, "deploy");
    assert!(matches!(part.hosts[0].auth, Auth::Key { .. }));
}

#[test]
fn only_the_holder_of_the_key_can_open_a_share() {
    let friend = Identity::generate();
    let link = link(Root::Folder, "shared");
    let doc = link.seal(&owner().extract(&link)).unwrap();
    assert!(!doc.contains("private-k") && !doc.contains("example.com"));

    let sealed = link.key_for(&friend.public_key().unwrap()).unwrap();
    let receive = |who: &Identity| Link::received(who, "s".into(), &sealed, "me@example.com".into(), false, &doc);
    let (theirs, contents) = receive(&friend).unwrap().unwrap();
    assert!(theirs.kind == Root::Folder && theirs.root == "shared");
    assert!(contents == owner().extract(&link));
    assert!(receive(&Identity::generate()).is_err());
    assert_eq!(fingerprint(&friend.public_key().unwrap()).unwrap().len(), 24);
}

#[test]
fn applying_changes_keeps_the_owners_layout_and_removal_cleans_up() {
    let mut data = owner();
    let link = link(Root::Folder, "shared");
    let view = data.extract(&link);

    // Nothing changed: the owner's inherited settings stay inherited.
    data.apply_share(&link, &view, &view, "p");
    assert!(data.folders.iter().any(|f| f.id == "shared" && f.username.is_empty()));

    let mut changed = view.clone();
    changed.hosts.retain(|h| h.id != "b");
    changed.hosts[0].label = "renamed".into();
    data.apply_share(&link, &view, &changed, "p");
    let labels: Vec<_> = data.hosts.iter().map(|h| h.label.as_str()).collect();
    assert_eq!(labels, ["renamed", "private"]);

    // Another person receives it, then loses access.
    let mut friend = Data::default();
    friend.apply_share(&link, &Data::default(), &view, "mine");
    assert!(friend.folders.iter().all(|f| f.project_id == "mine"));
    assert_eq!((friend.hosts.len(), friend.keys.len()), (2, 1));
    let held = friend.extract(&link);
    friend.apply_share(&link, &held, &Data::default(), "mine");
    assert!(friend.hosts.is_empty() && friend.folders.is_empty() && friend.keys.is_empty());
}

#[test]
fn the_shared_order_is_followed() {
    let mut data = owner();
    let link = link(Root::Folder, "shared");
    let view = data.extract(&link);
    let mut swapped = view.clone();
    swapped.hosts.reverse();
    data.apply_share(&link, &view, &swapped, "p");
    assert!(data.extract(&link) == swapped);
}

#[test]
fn a_share_cannot_reach_outside_itself() {
    let mut data = owner();
    let link = link(Root::Folder, "shared");
    let view = data.extract(&link);
    let private = data.hosts.iter().find(|h| !view.hosts.contains(h) && !view.hosts.iter().any(|v| v.id == h.id)).cloned().unwrap();
    let mut hostile = view.clone();
    let mut takeover = private.clone();
    takeover.address = "attacker.example.com".into();
    takeover.folder_id = Some("shared".into());
    takeover.project_id.clear();
    hostile.hosts.push(takeover);
    if let Some(key) = hostile.keys.first_mut() {
        key.private_key = "replaced".into();
    }
    let keys = data.keys.clone();
    data.apply_share(&link, &view, &hostile, "p");
    assert!(data.hosts.contains(&private));
    assert!(data.keys == keys);
}

#[test]
fn shares_may_not_overlap() {
    let mut data = owner();
    data.shares.push(link(Root::Folder, "shared"));
    for (kind, id) in [(Root::Folder, "nested"), (Root::Folder, "outer"), (Root::Host, "a")] {
        assert!(data.overlaps_share(kind, id), "{id}");
    }
    assert!(!data.overlaps_share(Root::Host, "private"));
}
