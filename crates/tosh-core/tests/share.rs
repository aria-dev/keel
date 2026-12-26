use tosh_core::{Auth, Data, Folder, Host, Identity, Link, Project, Root, SshKey, Vault, fingerprint, new_id};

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
        origin: Vec::new(),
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

/// A vault holding what was shared with us, beside a group of our own with a password.
fn member(kind: Root, root: &str) -> (Vault, std::path::PathBuf) {
    let mut plain = owner().extract(&link(kind, root));
    plain.hosts.iter_mut().for_each(|h| h.auth = Auth::Inherit);
    plain.folders.iter_mut().for_each(|f| f.auth = None);
    plain.keys.clear();

    let mut group = folder("mine", None);
    group.auth = Some(ours());
    let mut data = Data {
        projects: owner().projects,
        folders: vec![group],
        ..Default::default()
    };
    let theirs = received(kind, root);
    data.apply_share(&theirs, &Data::default(), &plain, "p");
    data.shares.push(theirs);

    let path = std::env::temp_dir().join(format!("tosh-share-{}.json", new_id()));
    let (mut vault, _) = Vault::create(&path, "correct horse").unwrap();
    vault.replace(vault.header().clone(), data).unwrap();
    (vault, path)
}

fn ours() -> Auth {
    Auth::Password { password: "ours".into() }
}

fn signs_in(vault: &Vault, id: &str) -> Auth {
    let data = vault.data();
    data.effective(data.hosts.iter().find(|h| h.id == id).unwrap()).auth
}

#[test]
fn our_group_credentials_are_not_sent_to_a_host_shared_with_us() {
    for (kind, root, target) in [(Root::Folder, "shared", "b"), (Root::Host, "a", "a")] {
        let (mut vault, path) = member(kind, root);
        // The member files what they received under their own group.
        vault
            .update(|d| match kind {
                Root::Folder => d.move_folder(root, Some("mine".into()), None),
                Root::Host => d.move_host(root, Some("mine".into()), None),
            })
            .unwrap();
        assert!(signs_in(&vault, target) == Auth::Auto);
        // A host of their own in the same group still inherits.
        vault
            .update(|d| {
                d.upsert_host(host("own", Some("mine")));
                Ok(())
            })
            .unwrap();
        assert!(signs_in(&vault, "own") == ours());
        std::fs::remove_file(path).unwrap();
    }
}

#[test]
fn what_is_taken_out_of_a_received_group_does_not_pick_up_our_credentials() {
    type Change = fn(&mut Data);
    let changes: [Change; 3] = [
        |d| {
            d.move_host("a", Some("mine".into()), None).unwrap();
            d.move_folder("nested", Some("mine".into()), None).unwrap();
        },
        |d| {
            for id in ["a", "b"] {
                let mut edited = d.hosts.iter().find(|h| h.id == id).unwrap().clone();
                edited.folder_id = Some("mine".into());
                d.upsert_host(edited);
            }
        },
        |d| {
            d.move_folder("shared", Some("mine".into()), None).unwrap();
            d.delete_folder("shared");
        },
    ];
    for change in changes {
        let (vault, path) = member(Root::Folder, "shared");
        let mut changed = vault.data().clone();
        change(&mut changed);
        // Made here, and arriving from a device that did not guard against it.
        for by_sync in [false, true] {
            let (mut vault, other) = member(Root::Folder, "shared");
            if by_sync {
                vault.replace(vault.header().clone(), changed.clone()).unwrap();
            } else {
                vault
                    .update(|d| {
                        change(d);
                        Ok(())
                    })
                    .unwrap();
            }
            assert!(signs_in(&vault, "a") == Auth::Auto);
            assert!(signs_in(&vault, "b") == Auth::Auto);
            std::fs::remove_file(other).unwrap();
        }
        std::fs::remove_file(path).unwrap();
    }
}

#[test]
fn moves_that_stay_inside_a_share_and_our_own_items_are_left_as_they_are() {
    let (mut vault, path) = member(Root::Folder, "shared");
    vault
        .update(|d| {
            d.upsert_host(host("own", Some("mine")));
            d.move_host("own", None, None)?;
            d.move_host("b", Some("shared".into()), None)
        })
        .unwrap();
    assert!(vault.data().hosts.iter().all(|h| h.auth == Auth::Inherit));
    std::fs::remove_file(path).unwrap();
}

#[test]
fn what_left_a_received_group_stays_sealed_through_later_changes() {
    type Change = fn(&mut Data) -> tosh_core::Result<()>;
    let later: [Change; 2] = [
        |d| d.move_host("b", Some("mine".into()), None),
        |d| {
            d.delete_folder("nested");
            Ok(())
        },
    ];
    for change in later {
        let (mut vault, path) = member(Root::Folder, "shared");
        // The sharer gave the subgroup a sign-in of its own, which leaves with it.
        vault
            .update(|d| {
                d.folders.iter_mut().find(|f| f.id == "nested").unwrap().auth = Some(Auth::Auto);
                Ok(())
            })
            .unwrap();
        vault.update(|d| d.move_folder("nested", Some("mine".into()), None)).unwrap();
        vault.update(change).unwrap();
        assert!(signs_in(&vault, "b") == Auth::Auto);
        std::fs::remove_file(path).unwrap();
    }
}

#[test]
fn moving_between_received_groups_is_only_sealed_when_the_sharer_differs() {
    for same_sharer in [true, false] {
        let (mut vault, path) = member(Root::Folder, "shared");
        let mut data = vault.data().clone();
        let mut second = received(Root::Folder, "second");
        second.id = "s2".into();
        if !same_sharer {
            second.owner = "someone-else@example.com".into();
        }
        data.shares.push(second);
        data.upsert_folder(folder("second", None));
        vault.replace(vault.header().clone(), data.clone()).unwrap();

        // As it arrives from the device, or the person, that moved it.
        data.move_host("a", Some("second".into()), None).unwrap();
        vault.replace(vault.header().clone(), data).unwrap();
        let moved = vault.data().hosts.iter().find(|h| h.id == "a").unwrap();
        assert!(moved.auth == if same_sharer { Auth::Inherit } else { Auth::Auto });
        std::fs::remove_file(path).unwrap();
    }
}

fn own_key(id: &str) -> SshKey {
    SshKey {
        id: id.into(),
        name: id.into(),
        private_key: format!("private-{id}"),
        passphrase: None,
        public_key: id.into(),
        origin: Vec::new(),
    }
}

fn key_auth(id: &str) -> Auth {
    Auth::Key { key_id: id.into() }
}

fn holds(data: &Data, id: &str) -> bool {
    data.keys.iter().any(|k| k.id == id)
}

/// A member who received the group "shared", whose hosts sign in with "k".
fn holder() -> (Data, Link, Data) {
    let link = received(Root::Folder, "shared");
    let shared = owner().extract(&link_mine());
    let mut member = Data::default();
    member.apply_share(&link, &Data::default(), &shared, "p");
    member.shares.push(link.clone());
    (member, link, shared)
}

fn link_mine() -> Link {
    link(Root::Folder, "shared")
}

/// What `sync` does with an update, returning what would be uploaded.
fn update_from(member: &mut Data, link: &Link, base: &Data, theirs: &Data) -> Data {
    let ours = member.publishable(link, Some(base), theirs);
    let merged = tosh_core::merge(base, &ours, theirs).data;
    member.apply_share(link, &ours, &merged, "");
    merged
}

#[test]
fn a_members_own_key_is_never_uploaded_or_deleted() {
    let (mut member, link, shared) = holder();
    member.keys.push(own_key("mine"));
    member.hosts[0].auth = key_auth("mine");
    let mut added = host("new", Some("shared"));
    added.auth = key_auth("mine");
    member.upsert_host(added);

    let sent = update_from(&mut member, &link, &shared, &shared);
    assert!(!holds(&sent, "mine"));
    assert!(!serde_json::to_string(&sent).unwrap().contains("mine"));
    // The host keeps the share's sign-in there; a new one has the automatic one.
    let auth = |data: &Data, id: &str| data.hosts.iter().find(|h| h.id == id).unwrap().auth.clone();
    assert!(auth(&sent, "a") == Auth::Inherit && auth(&sent, "new") == Auth::Auto);
    assert!(auth(&member, "a") == key_auth("mine") && auth(&member, "new") == key_auth("mine"));

    // The sharer edits the host without touching its sign-in.
    let mut renamed = sent.clone();
    renamed.hosts.iter_mut().find(|h| h.id == "a").unwrap().label = "renamed".into();
    update_from(&mut member, &link, &sent, &renamed);
    assert!(auth(&member, "a") == key_auth("mine"));
    assert!(member.hosts.iter().any(|h| h.label == "renamed"));

    // The sharer changes the sign-in, which applies, but our key stays.
    let mut changed = renamed.clone();
    changed.hosts.iter_mut().find(|h| h.id == "a").unwrap().auth = Auth::Auto;
    update_from(&mut member, &link, &renamed, &changed);
    assert!(auth(&member, "a") == Auth::Auto && holds(&member, "mine"));

    // And the share ends.
    let held = member.extract(&link);
    member.apply_share(&link, &held, &Data::default(), "");
    assert!(holds(&member, "mine"));
}

#[test]
fn a_key_that_came_with_a_share_is_still_the_shares() {
    let (mut member, link, shared) = holder();
    assert!(member.keys[0].origin == ["s"]);
    // Where it came from is not passed on.
    assert!(member.extract(&link).keys[0].origin.is_empty());

    // Out of use for a while, so no longer in the share, then chosen again.
    let mut without = shared.clone();
    without.keys.clear();
    without.folders[0].auth = Some(Auth::Auto);
    without.folders[0].username = "changed".into();
    member.folders[0].auth = Some(key_auth("k"));
    assert!(holds(&member.publishable(&link, None, &without), "k"));

    // Dropped by the sharer: deleted, as before.
    member.folders[0].auth = shared.folders[0].auth.clone();
    let held = member.extract(&link);
    member.apply_share(&link, &held, &without, "");
    assert!(!holds(&member, "k"));
}

#[test]
fn a_key_with_no_recorded_origin_is_kept_and_still_carried() {
    let (mut member, link, shared) = holder();
    // As a vault from before this was recorded.
    member.keys[0].origin.clear();
    assert!(holds(&member.publishable(&link, Some(&shared), &shared), "k"));
    // Receiving it again does not claim it.
    member.apply_share(&link, &shared, &shared, "");
    assert!(member.keys[0].origin.is_empty());
    let held = member.extract(&link);
    member.apply_share(&link, &held, &Data::default(), "");
    assert!(holds(&member, "k"));
}

#[test]
fn a_sender_cannot_say_where_a_key_came_from() {
    let link = link_mine();
    let mut data = owner();
    let view = data.extract(&link);
    let mut hostile = view.clone();
    let mut key = own_key("added");
    key.origin = vec!["another-share".into()];
    hostile.keys.push(key);
    hostile.hosts[0].auth = key_auth("added");
    data.apply_share(&link, &view, &hostile, "p");
    assert!(data.keys.iter().all(|k| k.origin.is_empty()));
}

#[test]
fn where_a_key_came_from_survives_a_merge_with_an_older_device() {
    let (member, ..) = holder();
    // An older build saves the vault without the record.
    let mut older = member.clone();
    older.keys[0].origin.clear();
    for (ours, theirs) in [(&member, &older), (&older, &member)] {
        assert!(tosh_core::merge(&member, ours, theirs).data.keys[0].origin == ["s"]);
    }
    // With no common copy, a side that has no record may own the key.
    let merged = tosh_core::merge(&Data::default(), &older, &member).data;
    assert!(merged.keys[0].origin.is_empty());
    let merged = tosh_core::merge(&Data::default(), &Data::default(), &member).data;
    assert!(merged.keys[0].origin == ["s"]);
}

fn password_auth(password: &str) -> Auth {
    Auth::Password {
        password: password.into(),
    }
}

#[test]
fn a_members_own_password_is_never_uploaded() {
    let (mut member, link, shared) = holder();
    member.hosts[0].auth = password_auth("member-secret");
    member.folders[1].auth = Some(password_auth("member-secret"));
    let mut added = host("new", Some("shared"));
    added.auth = password_auth("member-secret");
    member.upsert_host(added);

    let sent = update_from(&mut member, &link, &shared, &shared);
    assert!(!serde_json::to_string(&sent).unwrap().contains("member-secret"));
    let auth = |data: &Data, id: &str| data.hosts.iter().find(|h| h.id == id).unwrap().auth.clone();
    assert!(auth(&sent, "a") == Auth::Inherit && auth(&sent, "new") == Auth::Auto);
    assert!(sent.folders[1].auth.is_none());
    assert!(auth(&member, "a") == password_auth("member-secret"));
    assert!(auth(&member, "new") == password_auth("member-secret"));
    assert!(member.folders[1].auth == Some(password_auth("member-secret")));

    // Still so at the next sync, and on a device with no common copy.
    assert!(update_from(&mut member, &link, &sent, &sent) == sent);
    let ours = member.publishable(&link, None, &sent);
    assert!(!serde_json::to_string(&ours).unwrap().contains("member-secret"));

    // The sharer changes the sign-in, which applies.
    let mut changed = sent.clone();
    changed.hosts.iter_mut().find(|h| h.id == "a").unwrap().auth = password_auth("rotated");
    update_from(&mut member, &link, &sent, &changed);
    assert!(auth(&member, "a") == password_auth("rotated"));
}

#[test]
fn passwords_the_share_carries_are_sent_back() {
    let (mut member, link, mut shared) = holder();
    shared.hosts[0].auth = password_auth("owners");
    shared.folders[0].auth = Some(password_auth("owners-group"));
    member.apply_share(&link, &member.extract(&link), &shared, "");
    let sent = member.publishable(&link, Some(&shared), &shared);
    assert!(sent.hosts[0].auth == password_auth("owners"));
    assert!(sent.folders[0].auth == Some(password_auth("owners-group")));

    // An editor's replacement goes out as the share's password, not theirs.
    member.hosts[0].auth = password_auth("member-secret");
    let sent = member.publishable(&link, Some(&shared), &shared);
    assert!(sent.hosts[0].auth == password_auth("owners"));

    // The owner sends their own as before, changed or not.
    let mut owner_data = owner();
    owner_data.hosts[0].auth = password_auth("new-owner-secret");
    let mine = link_mine();
    let sent = owner_data.publishable(&mine, Some(&shared), &shared);
    assert!(sent.hosts[0].auth == password_auth("new-owner-secret"));
}
