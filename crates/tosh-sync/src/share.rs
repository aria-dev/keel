//! Keeping shares in step, and managing who is in them. Only for signed-in
//! accounts: members are found by the email their provider vouches for.

use std::path::Path;

use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use serde_json::json;
use tosh_core::{Auth, Data, Identity, Link, Project, Root, fingerprint, merge, new_id};

use crate::client::Client;
use crate::{Error, Outcome, Settings, Slot, authorised, lock, save, settings};

const RECEIVED: &str = "Shared with me";

#[derive(Deserialize)]
struct Summary {
    id: String,
    owner: String,
    mine: bool,
    editor: bool,
    sealed_key: String,
}

#[derive(Deserialize)]
struct Document {
    revision: u64,
    doc: String,
}

/// Someone who can be shared with.
#[derive(Serialize, Deserialize)]
pub struct Person {
    pub account: String,
    pub name: String,
    pub email: String,
    pub public_key: String,
    #[serde(default)]
    pub fingerprint: String,
}

#[derive(Serialize, Deserialize)]
pub struct Member {
    pub account: String,
    pub name: String,
    pub email: String,
    pub editor: bool,
}

/// A share offered to us and not yet accepted. Nothing of it is in the vault.
#[derive(Debug, Serialize)]
pub struct Invite {
    pub id: String,
    /// As the server reports it: the contents are not signed by the sender.
    pub owner: String,
    pub editor: bool,
    /// Of the contents described here; only these can be accepted.
    pub revision: u64,
    pub kind: Root,
    /// Groups, then what accepting would add to them.
    pub folders: Vec<String>,
    pub hosts: Vec<InvitedHost>,
    pub keys: Vec<String>,
}

#[derive(Debug, Serialize)]
pub struct InvitedHost {
    pub label: String,
    pub address: String,
    pub port: Option<u16>,
    pub username: String,
    pub sign_in: &'static str,
}

impl Invite {
    fn new(entry: &Summary, revision: u64, kind: Root, contents: &Data) -> Self {
        let host = |h: &tosh_core::Host| {
            let effective = contents.effective(h);
            InvitedHost {
                label: h.label.clone(),
                address: h.address.clone(),
                port: effective.port,
                username: effective.username,
                sign_in: match effective.auth {
                    Auth::Password { .. } => "saved password",
                    Auth::Key { .. } => "private key",
                    Auth::Auto | Auth::Inherit => "your own SSH setup",
                },
            }
        };
        Self {
            id: entry.id.clone(),
            owner: entry.owner.clone(),
            editor: entry.editor,
            revision,
            kind,
            folders: contents.folders.iter().map(|f| f.name.clone()).collect(),
            hosts: contents.hosts.iter().map(host).collect(),
            keys: contents.keys.iter().map(|k| k.name.clone()).collect(),
        }
    }
}

fn parse<T: DeserializeOwned>(reply: Option<String>) -> Result<T, Error> {
    let text = reply.ok_or_else(|| Error::Server("someone else changed this; try again".into()))?;
    serde_json::from_str(&text).map_err(|_| Error::Server("unexpected reply from the server".into()))
}

/// Changes the vault and saves it, outside the view-only check: this is the
/// server's side of the story arriving.
fn edit<T>(slot: &Slot, change: impl FnOnce(&mut Data) -> T) -> Result<T, Error> {
    let mut guard = lock(slot);
    let vault = guard.as_mut().ok_or(Error::Locked)?;
    let mut data = vault.data().clone();
    let out = change(&mut data);
    if data != *vault.data() {
        vault.replace(vault.header().clone(), data)?;
    }
    Ok(out)
}

fn data(slot: &Slot) -> Result<Data, Error> {
    Ok(lock(slot).as_ref().ok_or(Error::Locked)?.data().clone())
}

/// This vault's key pair, made on first use, with the public half published.
/// Returns the account's ID on the server.
fn publish(slot: &Slot, client: &Client) -> Result<(Identity, String), Error> {
    let identity = edit(slot, |d| d.identity.get_or_insert_with(Identity::generate).clone())?;
    #[derive(Deserialize)]
    struct Me {
        account: String,
    }
    let body = json!({ "public_key": identity.public_key()? });
    let me: Me = parse(client.call("PUT", "/v1/me", Some(body))?)?;
    Ok((identity, me.account))
}

fn received_project(data: &mut Data) -> String {
    if let Some(project) = data.projects.iter().find(|p| p.name == RECEIVED) {
        return project.id.clone();
    }
    let id = new_id();
    data.upsert_project(Project {
        id: id.clone(),
        name: RECEIVED.into(),
    });
    id
}

/// Forgets a share. What others gave us goes with it; our own stays, including
/// anything from the share (as last `agreed`) that we took out of it.
fn drop_link(data: &mut Data, id: &str, agreed: Option<&Data>) {
    let Some(at) = data.shares.iter().position(|l| l.id == id) else {
        return;
    };
    let link = data.shares.remove(at);
    if !link.mine {
        let held = data.extract(&link);
        data.apply_share(&link, &held, &Data::default(), "");
        // Also those no longer in use in it, say after we chose a key of our own.
        let arrived: Vec<String> = data
            .keys
            .iter()
            .filter(|k| k.origin == [link.id.as_str()])
            .map(|k| k.id.clone())
            .collect();
        for key in arrived {
            // Fails, rightly, if something else still uses the key.
            let _ = data.delete_key(&key);
        }
        let emptied = |p: &Project| {
            p.name == RECEIVED
                && !data.folders.iter().any(|f| f.project_id == p.id)
                && !data.hosts.iter().any(|h| h.project_id == p.id)
        };
        if let Some(project) = data.projects.iter().find(|p| emptied(p)).map(|p| p.id.clone()) {
            data.delete_project(&project);
        }
        if let Some(agreed) = agreed {
            data.disown(agreed);
        }
    }
}

/// Brings every share up to date in both directions. One that fails is reported
/// and does not hold back the others.
pub(crate) fn exchange(slot: &Slot, path: &Path, client: &Client, settings: &mut Settings) -> Result<Outcome, Error> {
    let before = data(slot)?;
    let (identity, me) = publish(slot, client)?;
    let mut listed: Vec<Summary> = parse(client.call("GET", "/v1/shares", None)?)?;

    // Gone from the server: ended by its owner, or we were removed.
    let gone: Vec<String> = data(slot)?
        .shares
        .iter()
        .filter(|l| !listed.iter().any(|s| s.id == l.id))
        .map(|l| l.id.clone())
        .collect();
    edit(slot, |d| {
        gone.iter()
            .for_each(|id| drop_link(d, id, settings.shares.get(id)))
    })?;
    for id in &gone {
        settings.shares.remove(id);
    }

    // Known shares first: an item may have moved from one of them to a new one.
    let known = data(slot)?.shares;
    listed.sort_by_key(|s| !known.iter().any(|l| l.id == s.id));
    let mut outcome = Outcome::default();
    for entry in &listed {
        let updated = update(slot, client, settings, &identity, &me, entry);
        if let Err(error) = updated.map(|invite| outcome.pending.extend(invite)) {
            let whose = if entry.mine { "you" } else { &entry.owner };
            let problem = format!("Share from {whose}: {error}.");
            // A refused share never reached the vault, so has nothing to lose.
            if known.iter().any(|l| l.id == entry.id) {
                outcome.unsynced.push(problem.clone());
            }
            outcome.problems.push(problem);
        }
    }
    save(lock(slot).as_ref().ok_or(Error::Locked)?, path, settings)?;
    outcome.changed = data(slot)? != before;
    Ok(outcome)
}

/// Opens a share this vault has not accepted, with the revision read.
fn arrival(client: &Client, identity: &Identity, entry: &Summary) -> Result<Option<(Link, Data, u64)>, Error> {
    let remote: Document = parse(client.call("GET", &format!("/v1/shares/{}", entry.id), None)?)?;
    let arrived = Link::received(
        identity,
        entry.id.clone(),
        &entry.sealed_key,
        entry.owner.clone(),
        entry.editor,
        &remote.doc,
    )?;
    Ok(arrived.map(|(link, contents)| (link, contents, remote.revision)))
}

/// Puts a new share into the vault, returning what was taken from it.
fn add(data: &mut Data, link: Link, contents: &Data) -> Result<Data, Error> {
    if data.claims_ours(contents) {
        return Err(Error::Server(
            "not accepted, as it includes items already in your vault".into(),
        ));
    }
    let project = received_project(data);
    let accepted = data.apply_share(&link, &Data::default(), contents, &project);
    data.shares.push(link);
    Ok(accepted)
}

/// Brings one share up to date. A new one is only described, for the user to
/// accept or decline.
fn update(
    slot: &Slot,
    client: &Client,
    settings: &mut Settings,
    identity: &Identity,
    me: &str,
    entry: &Summary,
) -> Result<Option<Invite>, Error> {
    let known = data(slot)?.shares.iter().find(|l| l.id == entry.id).cloned();
    let url = format!("/v1/shares/{}", entry.id);
    let Some(mut link) = known else {
        // Our own share that this vault no longer mentions is left alone.
        if entry.mine {
            return Ok(None);
        }
        let Some((link, contents, revision)) = arrival(client, identity, entry)? else {
            return Ok(None);
        };
        let kind = link.kind;
        // Tried on a copy, to describe exactly what accepting would add.
        let accepted = add(&mut data(slot)?, link, &contents)?;
        return Ok(Some(Invite::new(entry, revision, kind, &accepted)));
    };

    link.editor = entry.editor;
    if !data(slot)?.has_root(&link) {
        // The owner deleted what was shared, or a member deleted their copy.
        let target = if link.mine { url.clone() } else { format!("{url}/members/{me}") };
        client.call("DELETE", &target, None)?;
        edit(slot, |d| drop_link(d, &link.id, settings.shares.get(&link.id)))?;
        settings.shares.remove(&link.id);
        return Ok(None);
    }

    let remote: Document = parse(client.call("GET", &url, None)?)?;
    let theirs = link.open(&remote.doc)?;
    let base = settings.shares.get(&link.id).filter(|_| link.editor);
    let (merged, agreed) = edit(slot, |d| {
        let ours = d.publishable(&link, settings.shares.get(&link.id), &theirs);
        // Without a common ancestor on this device, the share is the truth.
        let merged = base.map_or_else(|| theirs.clone(), |base| merge(base, &ours, &theirs).data);
        // The group or host exists, so it keeps its place.
        let agreed = d.apply_share(&link, &ours, &merged, "");
        if let Some(saved) = d.shares.iter_mut().find(|l| l.id == link.id) {
            saved.editor = link.editor;
        }
        (merged, agreed)
    })?;
    if link.editor && merged != theirs {
        let body = json!({ "base": remote.revision, "doc": link.seal(&merged)? });
        // Someone saved first: keep the old ancestor and merge next time.
        if client.call("PUT", &url, Some(body))?.is_none() {
            return Ok(None);
        }
    }
    // Not `merged`: what was turned away must not count as ever having been ours.
    settings.shares.insert(link.id.clone(), agreed);
    Ok(None)
}

/// Adds a pending share to the vault, if it is still what was described.
pub fn accept(slot: &Slot, path: &Path, share: &str, revision: u64) -> Result<(), Error> {
    // Another device may have accepted it already.
    crate::sync(slot, path)?;
    let (mut settings, client) = account(slot, path)?;
    let (identity, _) = publish(slot, &client)?;
    if data(slot)?.shares.iter().any(|l| l.id == share) {
        return Ok(());
    }
    let listed: Vec<Summary> = parse(client.call("GET", "/v1/shares", None)?)?;
    let gone = || Error::Server("that share is no longer offered to you".into());
    let entry = listed.iter().find(|s| s.id == share && !s.mine).ok_or_else(gone)?;
    let (link, contents, current) = arrival(&client, &identity, entry)?.ok_or_else(gone)?;
    if current != revision {
        return Err(Error::Server("it changed since you looked; check it again".into()));
    }
    let accepted = edit(slot, |d| add(d, link, &contents))??;
    settings.shares.insert(share.into(), accepted);
    save(lock(slot).as_ref().ok_or(Error::Locked)?, path, &settings)?;
    crate::sync(slot, path)?;
    Ok(())
}

/// Turns down a pending share by giving up our place in it, so that none of our
/// devices is offered it again. Its owner can share it anew.
pub fn decline(slot: &Slot, path: &Path, share: &str) -> Result<(), Error> {
    crate::sync(slot, path)?;
    let (_, client) = account(slot, path)?;
    let (_, me) = publish(slot, &client)?;
    if data(slot)?.shares.iter().any(|l| l.id == share) {
        return Err(Error::Server("it was already accepted; leave it from the shared item".into()));
    }
    match client.call("DELETE", &format!("/v1/shares/{share}/members/{me}"), None) {
        // Already declined, or withdrawn by its owner.
        Ok(_) | Err(Error::NotFound) => Ok(()),
        Err(error) => Err(error),
    }
}

/// Settings and a client for an account that can share.
fn account(slot: &Slot, path: &Path) -> Result<(Settings, Client), Error> {
    let mut settings = settings(slot, path)?;
    if settings.session.is_none() {
        return Err(Error::Server("sign in with an account to share".into()));
    }
    let client = authorised(slot, path, &mut settings)?;
    Ok((settings, client))
}

/// Looks someone up by email. They must have signed in to Tosh once.
pub fn find_person(slot: &Slot, path: &Path, email: &str) -> Result<Person, Error> {
    let (_, client) = account(slot, path)?;
    let body = json!({ "email": email.trim() });
    let reply = client.call("POST", "/v1/people", Some(body)).map_err(|e| match e {
        Error::NotFound => Error::Server("no one with that email has signed in to Tosh yet".into()),
        other => other,
    })?;
    let mut person: Person = parse(reply)
        .map_err(|_| Error::Server("more than one account uses that email".into()))?;
    person.fingerprint = fingerprint(&person.public_key)?;
    Ok(person)
}

/// Gives someone access to a group or host, sharing it first if need be.
pub fn share(
    slot: &Slot,
    path: &Path,
    kind: Root,
    root: &str,
    person: &Person,
    editor: bool,
) -> Result<(), Error> {
    // Publishes our key and brings the vault up to date first.
    crate::sync(slot, path)?;
    let (mut settings, client) = account(slot, path)?;
    let (identity, me) = publish(slot, &client)?;
    if person.account == me {
        return Err(Error::Server("that is your own account".into()));
    }
    let vault = data(slot)?;
    let link = match vault.shares.iter().find(|l| l.root == root) {
        Some(link) if link.mine => link.clone(),
        Some(link) => return Err(Error::Server(format!("only {} can share this", link.owner))),
        None => {
            if vault.overlaps_share(kind, root) {
                return Err(Error::Server("part of this is already shared".into()));
            }
            let link = Link::new(new_id(), kind, root.into(), String::new());
            let contents = vault.extract(&link);
            let body = json!({
                "id": link.id,
                "sealed_key": link.key_for(&identity.public_key()?)?,
                "doc": link.seal(&contents)?,
            });
            parse::<serde_json::Value>(client.call("POST", "/v1/shares", Some(body))?)?;
            settings.shares.insert(link.id.clone(), contents);
            edit(slot, |d| d.shares.push(link.clone()))?;
            save(lock(slot).as_ref().ok_or(Error::Locked)?, path, &settings)?;
            link
        }
    };
    let body = json!({ "editor": editor, "sealed_key": link.key_for(&person.public_key)? });
    client.call("PUT", &format!("/v1/shares/{}/members/{}", link.id, person.account), Some(body))?;
    crate::sync(slot, path)?;
    Ok(())
}

/// The other people in one of our shares.
pub fn members(slot: &Slot, path: &Path, share: &str) -> Result<Vec<Member>, Error> {
    let (_, client) = account(slot, path)?;
    let (_, me) = publish(slot, &client)?;
    let mut members: Vec<Member> = parse(client.call("GET", &format!("/v1/shares/{share}/members"), None)?)?;
    members.retain(|m| m.account != me);
    Ok(members)
}

/// Removes someone. With no one left, the item stops being shared.
pub fn remove_member(slot: &Slot, path: &Path, share: &str, member: &str) -> Result<(), Error> {
    let (_, client) = account(slot, path)?;
    client.call("DELETE", &format!("/v1/shares/{share}/members/{member}"), None)?;
    if members(slot, path, share)?.is_empty() {
        leave(slot, path, share)?;
    }
    Ok(())
}

/// Ends our own share for everyone, or gives up one we received.
pub fn leave(slot: &Slot, path: &Path, share: &str) -> Result<(), Error> {
    let (mut settings, client) = account(slot, path)?;
    let (_, me) = publish(slot, &client)?;
    let mine = data(slot)?.shares.iter().any(|l| l.id == share && l.mine);
    let url = if mine {
        format!("/v1/shares/{share}")
    } else {
        format!("/v1/shares/{share}/members/{me}")
    };
    client.call("DELETE", &url, None)?;
    edit(slot, |d| drop_link(d, share, settings.shares.get(share)))?;
    settings.shares.remove(share);
    save(lock(slot).as_ref().ok_or(Error::Locked)?, path, &settings)?;
    crate::sync(slot, path)?;
    Ok(())
}
