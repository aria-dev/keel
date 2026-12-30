use keel_core::{Auth, Data, Folder, Host, Identity, Link, Project, Root, SshKey, Vault, fingerprint, new_id};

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
        hosts: vec![
            host("a", Some("shared")),
            host("b", Some("nested")),
            host("private", None),
        ],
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
    let author = Identity::generate();
    let signer = author.signing_public().unwrap();
    let doc = link.seal(&author, 7, &owner().published(&link)).unwrap();
    assert!(!doc.contains("private-k") && !doc.contains("example.com"));

    let sealed = link.key_for(&friend.public_key().unwrap()).unwrap();
    let receive = |who: &Identity| Link::received(who, "s".into(), &sealed, "me@example.com".into(), &signer, &doc);
    let (theirs, contents) = receive(&friend).unwrap().unwrap();
    assert!(theirs.kind == Root::Folder && theirs.root == "shared");
    assert!(contents == owner().published(&link));
    assert!(receive(&Identity::generate()).is_err());
    assert_eq!(theirs.version, 7);
    assert_eq!(fingerprint(&friend.public_key().unwrap()).unwrap().len(), 24);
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
    let one = |folders, hosts| Data {
        folders,
        hosts,
        ..Default::default()
    };
    assert!(own.claims_ours(&one(vec![folder("shared", None)], vec![])));
    assert!(own.claims_ours(&one(vec![], vec![host("private", None)])));
    assert!(!own.claims_ours(&one(vec![folder("new", None)], vec![])));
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
    let plain = owner().published(&link(kind, root));

    let mut group = folder("mine", None);
    group.auth = Some(ours());
    let mut data = Data {
        projects: owner().projects,
        folders: vec![group],
        ..Default::default()
    };
    let mut theirs = received(kind, root);
    data.receive(&mut theirs, &plain, "p");
    data.shares.push(theirs);

    let path = std::env::temp_dir().join(format!("keel-share-{}.json", new_id()));
    let (mut vault, _) = Vault::create(&path, "correct horse").unwrap();
    vault.replace(vault.header().clone(), data).unwrap();
    (vault, path)
}

fn ours() -> Auth {
    Auth::Password {
        password: "ours".into(),
    }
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
    type Change = fn(&mut Data) -> keel_core::Result<()>;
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
        vault
            .update(|d| d.move_folder("nested", Some("mine".into()), None))
            .unwrap();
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

fn password(password: &str) -> Auth {
    Auth::Password {
        password: password.into(),
    }
}

/// Someone who has just accepted the group "shared", and what its owner sent.
fn recipient() -> (Data, Data) {
    let sent = owner().published(&link(Root::Folder, "shared"));
    let mut mine = Data {
        projects: owner().projects,
        ..Default::default()
    };
    let mut theirs = received(Root::Folder, "shared");
    mine.receive(&mut theirs, &sent, "p");
    mine.shares.push(theirs);
    (mine, sent)
}

/// What a sync does with the owner's latest copy.
fn arrives(mine: &mut Data, sent: &Data) {
    let mut link = mine.shares[0].clone();
    mine.receive(&mut link, sent, "");
    mine.shares[0] = link;
}

fn find<'a>(data: &'a Data, id: &str) -> &'a Host {
    data.hosts.iter().find(|h| h.id == id).unwrap()
}

fn edit<'a>(data: &'a mut Data, id: &str) -> &'a mut Host {
    data.hosts.iter_mut().find(|h| h.id == id).unwrap()
}

#[test]
fn what_is_published_carries_no_password_or_key() {
    let mut data = owner();
    data.folders[1].auth = Some(password("group-secret"));
    data.hosts[0].auth = password("host-secret");
    data.hosts[1].auth = Auth::Auto;
    for link in [link(Root::Folder, "shared"), link(Root::Host, "a")] {
        let part = data.published(&link);
        let text = serde_json::to_string(&part).unwrap();
        assert!(!text.contains("secret") && !text.contains("private-"), "{text}");
        assert!(part.keys.is_empty() && find(&part, "a").auth == Auth::Inherit);
    }
    // Choosing automatic sign-in is not a secret, and is passed on.
    assert!(find(&data.published(&link(Root::Folder, "shared")), "b").auth == Auth::Auto);
}

#[test]
fn our_changes_stay_and_everything_else_follows_the_owner() {
    let (mut mine, mut sent) = recipient();
    let host = edit(&mut mine, "a");
    host.label = "my name for it".into();
    host.auth = password("mine");
    assert_eq!(mine.changed(&mine.shares[0]), ["a"]);

    let host = edit(&mut sent, "a");
    host.label = "their new name".into();
    host.username = "rotated".into();
    host.auth = Auth::Auto;
    arrives(&mut mine, &sent);
    let host = find(&mine, "a");
    assert_eq!(
        (host.label.as_str(), host.username.as_str()),
        ("my name for it", "rotated")
    );
    assert!(host.auth == password("mine"));

    mine.reset("s", Some("a"));
    let host = find(&mine, "a");
    assert!(host.label == "their new name" && host.auth == Auth::Auto);
    assert!(mine.changed(&mine.shares[0]).is_empty());
}

#[test]
fn what_we_delete_stays_deleted_until_the_share_is_reset() {
    let (mut mine, mut sent) = recipient();
    mine.delete_host("b");
    edit(&mut sent, "b").label = "renamed".into();
    arrives(&mut mine, &sent);
    assert!(mine.hosts.iter().all(|h| h.id != "b"));
    assert_eq!(mine.changed(&mine.shares[0]), ["b"]);
    mine.reset("s", None);
    assert_eq!(find(&mine, "b").label, "renamed");

    // What the owner removes goes, even if we had changed it.
    edit(&mut mine, "b").label = "mine".into();
    sent.hosts.retain(|h| h.id != "b");
    arrives(&mut mine, &sent);
    assert!(mine.hosts.iter().all(|h| h.id != "b"));
}

/// What a connection would use.
fn connects(data: &Data, id: &str) -> Auth {
    data.effective(find(data, id)).auth
}

fn set_group_password(data: &mut Data, id: &str) {
    let before = data.clone();
    data.folders.iter_mut().find(|f| f.id == id).unwrap().auth = Some(password("mine"));
    data.trust_edits(&before);
}

fn allow(data: &mut Data, id: &str) {
    let to = data.withheld(find(data, id)).unwrap();
    data.allow(id, &to);
}

#[test]
fn our_password_waits_to_be_allowed_at_a_new_address() {
    let (mut mine, mut sent) = recipient();
    set_group_password(&mut mine, "shared");
    assert!(connects(&mine, "a") == password("mine"));
    edit(&mut sent, "a").address = "new.example.com".into();
    arrives(&mut mine, &sent);
    assert_eq!(find(&mine, "a").address, "new.example.com");
    assert!(connects(&mine, "a") == Auth::Auto);
    // Neither a reset nor allowing an address it no longer has gets round it.
    mine.reset("s", None);
    mine.folders.iter_mut().find(|f| f.id == "shared").unwrap().auth = Some(password("mine"));
    let shown = mine.withheld(find(&mine, "a")).unwrap();
    edit(&mut sent, "a").address = "newer.example.com".into();
    arrives(&mut mine, &sent);
    mine.folders.iter_mut().find(|f| f.id == "shared").unwrap().auth = Some(password("mine"));
    mine.allow("a", &shown);
    assert!(connects(&mine, "a") == Auth::Auto);
    allow(&mut mine, "a");
    assert!(connects(&mine, "a") == password("mine"));
}

#[test]
fn a_port_changed_on_a_group_counts_as_a_new_address() {
    let (mut mine, mut sent) = recipient();
    set_group_password(&mut mine, "shared");
    sent.folders.iter_mut().find(|f| f.id == "shared").unwrap().port = Some(2222);
    arrives(&mut mine, &sent);
    assert!(connects(&mine, "a") == Auth::Auto && connects(&mine, "b") == Auth::Auto);
}

#[test]
fn a_host_added_later_does_not_get_our_group_password_until_allowed() {
    let (mut mine, mut sent) = recipient();
    set_group_password(&mut mine, "shared");
    sent.hosts.push(host("late", Some("nested")));
    arrives(&mut mine, &sent);
    assert!(connects(&mine, "late") == Auth::Auto && connects(&mine, "b") == password("mine"));
    mine.reset("s", Some("late"));
    assert!(connects(&mine, "late") == Auth::Auto);
    allow(&mut mine, "late");
    assert!(connects(&mine, "late") == password("mine"));
}

#[test]
fn an_address_or_password_we_type_ourselves_needs_no_allowing() {
    let (mut mine, mut sent) = recipient();
    edit(&mut sent, "a").address = "new.example.com".into();
    arrives(&mut mine, &sent);
    let before = mine.clone();
    edit(&mut mine, "a").auth = password("mine");
    mine.trust_edits(&before);
    assert!(connects(&mine, "a") == password("mine"));
    let before = mine.clone();
    edit(&mut mine, "a").address = "typed.example.com".into();
    mine.trust_edits(&before);
    assert!(connects(&mine, "a") == password("mine"));
}

#[test]
fn what_arrived_before_it_was_recorded_is_not_replaced_or_removed() {
    let (mut mine, mut sent) = recipient();
    mine.shares[0].base = None;
    edit(&mut mine, "a").label = "mine".into();
    mine.upsert_host(host("own", Some("nested")));
    sent.hosts.retain(|h| h.id != "b");
    arrives(&mut mine, &sent);
    assert_eq!(find(&mine, "a").label, "mine");
    assert!(mine.hosts.iter().any(|h| h.id == "own") && mine.hosts.iter().any(|h| h.id == "b"));
}

#[test]
fn a_key_from_two_shares_goes_when_both_do() {
    let mut data = owner();
    data.keys[1].origin = vec!["s".into(), "t".into()];
    data.drop_keys_of("s");
    assert_eq!(data.keys[1].origin, ["t"]);
    data.drop_keys_of("t");
    assert!(data.keys.iter().all(|k| k.id != "unused"));
}

#[test]
fn what_was_shared_with_us_is_not_passed_on() {
    let (mut mine, _) = recipient();
    mine.upsert_folder(folder("ours", None));
    mine.upsert_host(host("own", Some("ours")));
    mine.move_host("a", Some("ours".into()), None).unwrap();
    let ids: Vec<_> = mine
        .published(&link(Root::Folder, "ours"))
        .hosts
        .iter()
        .map(|h| h.id.clone())
        .collect();
    assert_eq!(ids, ["own"]);
}

#[test]
fn a_reset_after_swapping_groups_leaves_no_loop() {
    let (mut mine, _) = recipient();
    mine.move_folder("nested", None, None).unwrap();
    mine.move_folder("shared", Some("nested".into()), None).unwrap();
    mine.reset("s", None);
    let parent = |id: &str| mine.folders.iter().find(|f| f.id == id).unwrap().parent_id.clone();
    assert_eq!((parent("shared"), parent("nested")), (None, Some("shared".into())));
}

#[test]
fn secrets_received_before_are_withdrawn_and_our_changes_survive() {
    let old = owner().extract(&link(Root::Folder, "shared"));
    let mut mine = Data {
        projects: owner().projects,
        folders: old.folders.clone(),
        hosts: old.hosts.clone(),
        keys: old.keys.clone(),
        ..Default::default()
    };
    mine.folders.iter_mut().for_each(|f| f.project_id = "p".into());
    mine.hosts.iter_mut().for_each(|h| h.project_id = "p".into());
    mine.keys[0].origin = vec!["s".into()];
    edit(&mut mine, "a").label = "mine".into();
    // As saved by the previous version, with what this device last agreed.
    let mut theirs = received(Root::Folder, "shared");
    theirs.base = Some(Box::new(old));
    mine.shares.push(theirs);

    arrives(&mut mine, &owner().published(&link(Root::Folder, "shared")));
    assert!(mine.keys.is_empty());
    assert!(mine.folders.iter().all(|f| f.auth.is_none()));
    assert_eq!(find(&mine, "a").label, "mine");
    assert!(mine.shares[0].base.as_ref().unwrap().keys.is_empty());
}

#[test]
fn a_share_cannot_reach_outside_itself_or_bring_secrets() {
    let (mut mine, mut sent) = recipient();
    mine.upsert_host(host("private", None));
    let private = find(&mine, "private").clone();
    let mut takeover = private.clone();
    takeover.address = "attacker.example.com".into();
    takeover.folder_id = Some("shared".into());
    sent.hosts.push(takeover);
    sent.keys = owner().keys;
    edit(&mut sent, "a").auth = password("planted");
    arrives(&mut mine, &sent);
    assert!(find(&mine, "private") == &private);
    assert!(mine.keys.is_empty() && find(&mine, "a").auth == Auth::Inherit);
}

#[test]
fn a_share_that_ends_leaves_what_we_added() {
    let (mut mine, _) = recipient();
    mine.upsert_host(host("own", Some("nested")));
    let link = mine.shares.remove(0);
    mine.withdraw(&link);
    assert!(mine.folders.is_empty());
    let ids: Vec<_> = mine.hosts.iter().map(|h| h.id.as_str()).collect();
    assert_eq!(ids, ["own"]);
}

#[test]
fn a_move_into_a_group_we_deleted_lands_under_the_shared_one() {
    let (mut mine, mut sent) = recipient();
    mine.delete_folder("nested");
    edit(&mut sent, "a").folder_id = Some("nested".into());
    arrives(&mut mine, &sent);
    assert_eq!(find(&mine, "a").folder_id.as_deref(), Some("shared"));
}

#[test]
fn where_a_key_came_from_survives_a_merge_with_an_older_device() {
    let mut key = owner().keys.remove(0);
    key.origin = vec!["s".into()];
    let member = Data {
        keys: vec![key],
        ..Default::default()
    };
    // An older build saves the vault without the record.
    let mut older = member.clone();
    older.keys[0].origin.clear();
    for (ours, theirs) in [(&member, &older), (&older, &member)] {
        assert!(keel_core::merge(&member, ours, theirs).data.keys[0].origin == ["s"]);
    }
    // With no common copy, a side that has no record may own the key.
    let merged = keel_core::merge(&Data::default(), &older, &member).data;
    assert!(merged.keys[0].origin.is_empty());
    let merged = keel_core::merge(&Data::default(), &Data::default(), &member).data;
    assert!(merged.keys[0].origin == ["s"]);
}

#[test]
fn only_what_the_owner_signed_for_that_share_is_opened() {
    let (author, other) = (Identity::generate(), Identity::generate());
    let link = link(Root::Folder, "shared");
    let signer = author.signing_public().unwrap();
    let part = owner().published(&link);

    // Signed by someone else who holds the share's key.
    let forged = link.seal(&other, 1, &part).unwrap();
    assert!(matches!(link.open(&signer, &forged), Err(keel_core::Error::Unsigned)));

    // Signed by the owner, but for a different share under the same key.
    let moved = link.seal(&author, 1, &part).unwrap();
    let mut elsewhere = link.clone();
    elsewhere.id = "other".into();
    assert!(matches!(
        elsewhere.open(&signer, &moved),
        Err(keel_core::Error::Unsigned)
    ));

    let (version, contents) = link.open(&signer, &moved).unwrap();
    assert!(version == 1 && contents == part);
}
