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
    let link = received(Root::Folder, "shared");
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

/// The same share as someone else's vault records it.
fn received(kind: Root, root: &str) -> Link {
    let mut link = link(kind, root);
    link.mine = false;
    link
}

#[test]
fn a_new_share_may_not_name_what_we_already_have() {
    let own = owner();
    let incoming = |data: Data| own.claims_ours(&data);
    let one = |folders, hosts, keys| Data {
        folders,
        hosts,
        keys,
        ..Default::default()
    };
    assert!(incoming(one(vec![folder("shared", None)], vec![], vec![])));
    assert!(incoming(one(vec![], vec![host("private", None)], vec![])));
    let mut forged = own.keys[0].clone();
    forged.private_key = "anything".into();
    assert!(incoming(one(vec![], vec![], vec![forged])));
    // A second share may carry a key that an earlier one already brought.
    assert!(!incoming(one(vec![folder("new", None)], vec![], vec![own.keys[0].clone()])));
}

#[test]
fn an_update_cannot_borrow_one_of_our_keys() {
    let mut data = owner();
    let link = link(Root::Host, "a");
    data.hosts[0].auth = Auth::Password { password: "x".into() };
    let view = data.extract(&received(Root::Host, "a"));
    // The other side names our unused key and sends a stand-in for it.
    let mut hostile = view.clone();
    let mut stand_in = data.keys[1].clone();
    stand_in.private_key = "anything".into();
    hostile.keys.push(stand_in);
    hostile.hosts[0].auth = Auth::Key { key_id: "unused".into() };
    data.apply_share(&link, &view, &hostile, "p");
    assert!(data.extract(&link).keys.iter().all(|k| k.id != "unused"));
    // Nor is anything left naming it.
    assert!(data.hosts.iter().all(|h| h.auth != Auth::Key { key_id: "unused".into() }));
}

#[test]
fn a_member_who_moves_a_share_does_not_add_their_own_secrets_to_it() {
    for (kind, root) in [(Root::Folder, "shared"), (Root::Host, "a")] {
        let owned = owner().extract(&link(kind, root));
        let theirs = received(kind, root);
        let mut group = folder("private-group", None);
        group.username = "me".into();
        group.port = Some(2222);
        group.auth = Some(Auth::Password { password: "my-own-secret".into() });
        let mut member = Data::default();
        member.apply_share(&theirs, &Data::default(), &owned, "p");
        member.upsert_folder(group);
        match kind {
            // Ahead of its subgroup, so the order within the share stays.
            Root::Folder => member
                .move_folder(root, Some("private-group".into()), Some("nested"))
                .unwrap(),
            Root::Host => member.move_host(root, Some("private-group".into()), None).unwrap(),
        }
        // Unchanged, so what the owner settled into it is still there.
        assert!(member.extract(&theirs) == owned);
    }
}

#[test]
fn what_is_left_of_an_ended_share_becomes_our_own() {
    let link = received(Root::Folder, "shared");
    let agreed = owner().extract(&link);
    let mut member = Data::default();
    member.apply_share(&link, &Data::default(), &agreed, "p");
    // Deleting the shared group moves what was in it up.
    member.delete_folder("shared");
    member.disown(&agreed);
    assert_eq!((member.folders.len(), member.hosts.len()), (1, 2));
    assert!(!member.claims_ours(&agreed));
    let nested = &member.folders[0];
    assert!(member.hosts.iter().any(|h| h.folder_id.as_ref() == Some(&nested.id)));
}

#[test]
fn unsetting_a_credential_does_not_pull_in_the_owners_group_secret() {
    let password = |p: &str| Auth::Password { password: p.into() };
    for (kind, root) in [(Root::Host, "a"), (Root::Folder, "shared")] {
        let link = link(kind, root);
        let mut data = owner();
        data.folders[0].auth = Some(password("group-secret"));
        data.folders[1].auth = Some(password("shared-only"));
        data.hosts[0].auth = password("shared-only");
        let view = data.extract(&link);
        let mut unset = view.clone();
        match kind {
            Root::Folder => unset.folders[0].auth = None,
            Root::Host => unset.hosts[0].auth = Auth::Inherit,
        }
        data.apply_share(&link, &view, &unset, "p");
        let next = serde_json::to_string(&data.extract(&link)).unwrap();
        assert!(!next.contains("group-secret"), "{root}");
    }

    // A group's credential the share already carried stays inherited.
    let link = link(Root::Host, "a");
    let mut data = owner();
    let view = data.extract(&link);
    let mut unset = view.clone();
    unset.hosts[0].auth = Auth::Inherit;
    unset.keys.clear();
    data.apply_share(&link, &view, &unset, "p");
    assert!(data.hosts[0].auth == Auth::Inherit);
}

#[test]
fn a_member_cannot_get_the_owners_key_deleted() {
    let link = link(Root::Host, "a");
    let mut data = owner();
    data.hosts[0].auth = Auth::Key { key_id: "unused".into() };
    let view = data.extract(&link);
    let mut changed = view.clone();
    changed.hosts[0].auth = Auth::Auto;
    changed.keys.clear();
    data.apply_share(&link, &view, &changed, "p");
    assert!(data.keys.iter().any(|k| k.id == "unused"));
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
