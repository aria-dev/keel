//! Keeping shares in step, and managing who is in them. Only for signed-in
//! accounts: members are found by the email their provider vouches for.

use std::path::Path;
use std::time::{SystemTime, UNIX_EPOCH};

use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use serde_json::json;
use tosh_core::{Answer, Code, Contact, Data, Identity, Link, Offer, Project, Root, fingerprint, new_id};

use crate::client::Client;
use crate::{Error, Outcome, Settings, Slot, authorised, lock, save, settings};

const RECEIVED: &str = "Shared with me";

#[derive(Deserialize)]
struct Summary {
    id: String,
    owner: String,
    mine: bool,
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
    /// Their keys were confirmed with a code, and have not changed since.
    #[serde(default)]
    pub verified: bool,
    /// Confirmed once, but the server now gives a different key.
    #[serde(default)]
    pub changed: bool,
}

#[derive(Serialize, Deserialize)]
pub struct Member {
    pub account: String,
    pub name: String,
    pub email: String,
}

/// A share offered to us and not yet accepted. Nothing of it is in the vault.
#[derive(Debug, Serialize)]
pub struct Invite {
    pub id: String,
    /// As the server reports it: the contents are not signed by the sender.
    pub owner: String,
    /// Of the contents described here; only these can be accepted.
    pub revision: u64,
    pub kind: Root,
    /// Groups, then what accepting would add to them.
    pub folders: Vec<String>,
    pub hosts: Vec<InvitedHost>,
}

#[derive(Debug, Serialize)]
pub struct InvitedHost {
    pub label: String,
    pub address: String,
    pub port: Option<u16>,
    pub username: String,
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
            }
        };
        Self {
            id: entry.id.clone(),
            owner: entry.owner.clone(),
            revision,
            kind,
            folders: contents.folders.iter().map(|f| f.name.clone()).collect(),
            hosts: contents.hosts.iter().map(host).collect(),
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

/// Who we are on the server.
#[derive(Deserialize)]
struct Me {
    account: String,
    /// Not sent by a server from before invite codes.
    #[serde(default)]
    email: String,
}

/// This vault's keys, made on first use, with the public half of the one shares
/// are sealed to published.
fn publish(slot: &Slot, client: &Client) -> Result<(Identity, Me), Error> {
    let identity = edit(slot, |d| {
        let identity = d.identity.get_or_insert_with(Identity::generate);
        identity.ensure_signing();
        identity.clone()
    })?;
    let body = json!({ "public_key": identity.public_key()? });
    let me: Me = parse(client.call("PUT", "/v1/me", Some(body))?)?;
    Ok((identity, me))
}

fn now() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |d| d.as_secs())
}

fn refusal(message: impl Into<String>) -> Error {
    Error::Server(message.into())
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
    if link.mine {
        data.codes.retain(|c| c.root != link.root);
    }
    if !link.mine {
        // If we deleted the shared item ourselves, what is left is kept.
        if data.has_root(&link) {
            data.withdraw(&link);
        } else {
            data.drop_keys_of(&link.id);
            data.shares.push(link.clone());
            data.keep_withheld();
            data.shares.pop();
        }
        let emptied = |p: &Project| {
            p.name == RECEIVED
                && !data.folders.iter().any(|f| f.project_id == p.id)
                && !data.hosts.iter().any(|h| h.project_id == p.id)
        };
        if let Some(project) = data.projects.iter().find(|p| emptied(p)).map(|p| p.id.clone()) {
            data.delete_project(&project);
        }
        if let Some(agreed) = link.base.as_deref().or(agreed) {
            data.disown(agreed);
        }
    }
}

/// Brings every share up to date in both directions. One that fails is reported
/// and does not hold back the others.
pub(crate) fn exchange(slot: &Slot, path: &Path, client: &Client, settings: &mut Settings) -> Result<Outcome, Error> {
    let before = data(slot)?;
    let (identity, me) = publish(slot, client)?;
        // First, so that what they lead to sharing is listed below.
    let mut outcome = Outcome {
        problems: answers(slot, path, client, settings, &identity, &me)?,
        ..Default::default()
    };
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
    for entry in &listed {
        let updated = update(slot, client, settings, &identity, &me.account, entry);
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

/// The owner's keys, which a code must have confirmed.
fn trusted(slot: &Slot, owner: &str) -> Result<Contact, Error> {
    let contact = data(slot)?.contact(owner).cloned();
    contact.ok_or_else(|| refusal(format!("ask {owner} for an invite code, and enter it with the key button at the top right")))
}

/// Opens a share this vault has not accepted, with the revision read.
fn arrival(slot: &Slot, client: &Client, identity: &Identity, entry: &Summary) -> Result<Option<(Link, Data, u64)>, Error> {
    let signer = trusted(slot, &entry.owner)?.signing;
    let remote: Document = parse(client.call("GET", &format!("/v1/shares/{}", entry.id), None)?)?;
    let arrived = Link::received(
        identity,
        entry.id.clone(),
        &entry.sealed_key,
        entry.owner.clone(),
        &signer,
        &remote.doc,
    )?;
    Ok(arrived.map(|(link, contents)| (link, contents, remote.revision)))
}

/// Puts a new share into the vault, returning what was taken from it.
fn add(data: &mut Data, mut link: Link, contents: &Data) -> Result<Data, Error> {
    if data.claims_ours(contents) {
        return Err(Error::Server(
            "not accepted, as it includes items already in your vault".into(),
        ));
    }
    let project = received_project(data);
    link.base = Some(Box::default());
    data.receive(&mut link, contents, &project);
    let accepted = link.base.as_deref().cloned().unwrap_or_default();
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
        let Some((link, contents, revision)) = arrival(slot, client, identity, entry)? else {
            return Ok(None);
        };
        let kind = link.kind;
        // Tried on a copy, to describe exactly what accepting would add.
        let accepted = add(&mut data(slot)?, link, &contents)?;
        return Ok(Some(Invite::new(entry, revision, kind, &accepted)));
    };

    if !data(slot)?.has_root(&link) {
        // The owner deleted what was shared, or a member deleted their copy.
        let target = if link.mine { url.clone() } else { format!("{url}/members/{me}") };
        client.call("DELETE", &target, None)?;
        edit(slot, |d| drop_link(d, &link.id, settings.shares.get(&link.id)))?;
        settings.shares.remove(&link.id);
        return Ok(None);
    }

    let remote: Document = parse(client.call("GET", &url, None)?)?;
    if link.mine {
        // Only the owner writes, so there is nothing of anyone else's to take.
        // One from before signing, or signed by a key we no longer have, is
        // replaced. A damaged or newer one is reported instead.
        let theirs = match link.open(&identity.signing_public()?, &remote.doc) {
            Ok(found) => Some(found),
            Err(tosh_core::Error::Unsigned) => None,
            Err(error) => return Err(error.into()),
        };
        let ours = data(slot)?.published(&link);
        let seen = theirs.as_ref().map_or(link.version, |(version, _)| link.version.max(*version));
        let current = theirs.is_some_and(|(version, theirs)| version >= link.version && theirs == ours);
        let version = if current {
            Some(seen)
        } else {
            let body = json!({ "base": remote.revision, "doc": link.seal(identity, seen + 1, &ours)? });
            // Someone saved first, such as another of our devices: next time.
            client.call("PUT", &url, Some(body))?.map(|_| seen + 1)
        };
        if let Some(version) = version {
            edit(slot, |d| {
                if let Some(saved) = d.shares.iter_mut().find(|l| l.id == link.id) {
                    saved.version = version;
                }
            })?;
        }
    } else {
        let signer = trusted(slot, &link.owner)?.signing;
        let (version, theirs) = link.open(&signer, &remote.doc)?;
        if version < link.version {
            return Err(refusal("the server sent an older copy than one already seen"));
        }
        link.version = version;
        // A share saved before the vault recorded what arrived: this device
        // may still have it.
        if link.base.is_none() {
            link.base = settings.shares.get(&link.id).cloned().map(Box::new);
        }
        edit(slot, |d| {
            // The group or host exists, so it keeps its place.
            d.receive(&mut link, &theirs, "");
            if let Some(saved) = d.shares.iter_mut().find(|l| l.id == link.id) {
                *saved = link.clone();
            }
        })?;
    }
    settings.shares.remove(&link.id);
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
    let (link, contents, current) = arrival(slot, &client, &identity, entry)?.ok_or_else(gone)?;
    if current != revision {
        return Err(Error::Server("it changed since you looked; check it again".into()));
    }
    edit(slot, |d| add(d, link, &contents))??;
    settings.shares.remove(share);
    save(lock(slot).as_ref().ok_or(Error::Locked)?, path, &settings)?;
    crate::sync(slot, path)?;
    Ok(())
}

/// Turns down a pending share by giving up our place in it, so that none of our
/// devices is offered it again. Its owner can share it anew.
pub fn decline(slot: &Slot, path: &Path, share: &str) -> Result<(), Error> {
    crate::sync(slot, path)?;
    let (_, client) = account(slot, path)?;
    let me = publish(slot, &client)?.1.account;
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
    let known = data(slot)?.contact(&person.email).cloned();
    let known = known.filter(|c| c.account == person.account);
    person.verified = known.as_ref().is_some_and(|c| c.encryption == person.public_key);
    person.changed = known.is_some() && !person.verified;
    Ok(person)
}

/// Our existing share of `root`, or `None` if it may be newly shared.
fn shareable(vault: &Data, kind: Root, root: &str) -> Result<Option<Link>, Error> {
    match vault.shares.iter().find(|l| l.root == root) {
        Some(link) if link.mine => Ok(Some(link.clone())),
        Some(link) => Err(refusal(format!("only {} can share this", link.owner))),
        None => {
            let candidate = Link::new(String::new(), kind, root.into(), String::new());
            let contents = vault.extract(&candidate);
            let mut items = contents.folders.iter().map(|f| &f.id).chain(contents.hosts.iter().map(|h| &h.id));
            if items.any(|id| vault.is_received(id)) {
                return Err(refusal("this includes something shared with you, which only its owner can share"));
            }
            if vault.overlaps_share(kind, root) {
                return Err(refusal("part of this is already shared"));
            }
            Ok(None)
        }
    }
}

/// Seals the share of `root` to a confirmed contact, making the share if need be.
fn add_member(
    slot: &Slot,
    path: &Path,
    client: &Client,
    settings: &Settings,
    identity: &Identity,
    (kind, root, new_id): (Root, &str, String),
    contact: &Contact,
) -> Result<(), Error> {
    let vault = data(slot)?;
    let link = match shareable(&vault, kind, root)? {
        Some(link) => link,
        None => {
            let mut link = Link::new(new_id, kind, root.into(), String::new());
            link.version = 1;
            let body = json!({
                "id": link.id,
                "sealed_key": link.key_for(&identity.public_key()?)?,
                "doc": link.seal(identity, link.version, &vault.published(&link))?,
            });
            parse::<serde_json::Value>(client.call("POST", "/v1/shares", Some(body))?)?;
            edit(slot, |d| d.shares.push(link.clone()))?;
            save(lock(slot).as_ref().ok_or(Error::Locked)?, path, settings)?;
            link
        }
    };
    // `editor` is for a server not yet updated, which asks for it.
    let body = json!({ "editor": false, "sealed_key": link.key_for(&contact.encryption)? });
    client.call("PUT", &format!("/v1/shares/{}/members/{}", link.id, contact.account), Some(body))?;
    Ok(())
}

/// Gives a confirmed contact access to a group or host.
pub fn share(
    slot: &Slot,
    path: &Path,
    kind: Root,
    root: &str,
    person: &Person,
) -> Result<(), Error> {
    // Publishes our key and brings the vault up to date first.
    crate::sync(slot, path)?;
    let (settings, client) = account(slot, path)?;
    let (identity, me) = publish(slot, &client)?;
    if person.account == me.account {
        return Err(refusal("that is your own account"));
    }
    let contact = data(slot)?.contact(&person.email).filter(|c| c.account == person.account).cloned();
    let contact = contact.ok_or_else(|| refusal("send them an invite code first"))?;
    if contact.encryption != person.public_key {
        return Err(refusal("their key has changed; send them a new invite code"));
    }
    add_member(slot, path, &client, &settings, &identity, (kind, root, new_id()), &contact)?;
    crate::sync(slot, path)?;
    Ok(())
}

const OLD_SERVER: &str = "the sync server needs an update before invite codes work";

#[derive(Deserialize)]
struct Reply {
    from: String,
    reply: String,
}

/// Answers waiting for us. `None` from a server from before invite codes.
fn replies(client: &Client) -> Result<Option<Vec<Reply>>, Error> {
    match client.call("GET", "/v1/replies", None) {
        Ok(reply) => parse(reply).map(Some),
        Err(Error::NotFound) => Ok(None),
        Err(error) => Err(error),
    }
}

/// Makes a one-time code for someone, to be sent to them outside Tosh. The
/// group or host is shared with them once they enter it.
pub fn invite(slot: &Slot, path: &Path, kind: Root, root: &str, person: &Person) -> Result<String, Error> {
    crate::sync(slot, path)?;
    let (_, client) = account(slot, path)?;
    let (identity, me) = publish(slot, &client)?;
    if person.account == me.account {
        return Err(refusal("that is your own account"));
    }
    if me.email.is_empty() || replies(&client)?.is_none() {
        return Err(refusal(OLD_SERVER));
    }
    shareable(&data(slot)?, kind, root)?;
    let to = (person.email.as_str(), person.account.as_str());
    let (code, text) = Code::new(&identity, &me.email, to, (kind, root), now())?;
    edit(slot, |d| {
        // A new code for the same thing replaces the old one.
        d.codes.retain(|c| !(c.account == code.account && c.root == code.root));
        d.codes.push(code.clone());
    })?;
    // Our other devices must know the code to recognise the answer.
    crate::sync(slot, path)?;
    Ok(text.to_string())
}

/// Withdraws a code not yet answered.
pub fn cancel_invite(slot: &Slot, path: &Path, id: &str) -> Result<(), Error> {
    edit(slot, |d| d.codes.retain(|c| c.id != id))?;
    crate::sync(slot, path)?;
    Ok(())
}

/// Confirms the sender of a code and answers it. Returns their email.
pub fn redeem(slot: &Slot, path: &Path, code: &str) -> Result<String, Error> {
    let offer = Offer::read(code)?;
    if offer.expires <= now() {
        return Err(refusal("that code has expired; ask them for a new one"));
    }
    // Publishes our key, which they need to share with us.
    crate::sync(slot, path)?;
    let (_, client) = account(slot, path)?;
    let (identity, me) = publish(slot, &client)?;
    let person = find_person(slot, path, &offer.email)?;
    if person.account == me.account {
        return Err(refusal("that is your own code; send it to the other person"));
    }
    if person.public_key != offer.encryption {
        return Err(refusal(format!(
            "the server's key for {} is not the one in the code; ask them for a new code",
            offer.email
        )));
    }
    let answer = serde_json::to_string(&offer.answer(&identity, &me.account)?)
        .map_err(|_| refusal("could not write the answer"))?;
    let body = json!({ "to": person.account, "reply": answer });
    client.call("POST", "/v1/replies", Some(body)).map_err(|e| match e {
        Error::NotFound => refusal(OLD_SERVER),
        other => other,
    })?;
    edit(slot, |d| {
        d.pin(Contact {
            email: offer.email.clone(),
            account: person.account.clone(),
            encryption: offer.encryption.clone(),
            signing: offer.signing.clone(),
        });
    })?;
    crate::sync(slot, path)?;
    Ok(offer.email)
}

/// Takes in answers to our codes: keeps the keys they prove, and shares what
/// each code was for. Returns what went wrong.
fn answers(
    slot: &Slot,
    path: &Path,
    client: &Client,
    settings: &Settings,
    identity: &Identity,
    me: &Me,
) -> Result<Vec<String>, Error> {
    let mut problems = Vec::new();
    let now = now();
    edit(slot, |d| {
        d.codes.retain(|c| {
            let live = c.expires > now;
            if !live {
                problems.push(format!("The invite code for {} expired unanswered.", c.email));
            }
            live
        });
    })?;
    if data(slot)?.codes.is_empty() {
        return Ok(problems);
    }
    for reply in replies(client)?.unwrap_or_default() {
        let Ok(answer) = serde_json::from_str::<Answer>(&reply.reply) else {
            continue;
        };
        // One for a code we do not know may be for one still on its way from
        // another of our devices, so it is left.
        let Some(code) = data(slot)?.codes.iter().find(|c| c.id == answer.id).cloned() else {
            continue;
        };
        match code.accept(identity, &me.email, &reply.from, &answer).unwrap_or(None) {
            Some(contact) => {
                edit(slot, |d| {
                    d.pin(contact.clone());
                    d.codes.retain(|c| c.id != code.id);
                })?;
                let vault = data(slot)?;
                let there = vault.folders.iter().any(|f| f.id == code.root) || vault.hosts.iter().any(|h| h.id == code.root);
                // Named after the code, so that two of our devices answering at
                // once cannot make two shares of one item.
                let added = there.then(|| {
                    add_member(slot, path, client, settings, identity, (code.kind, &code.root, code.id.clone()), &contact)
                });
                if let Some(Err(error)) = added {
                    problems.push(format!("{} is confirmed, but sharing with them failed: {error}.", code.email));
                }
            }
            None => problems.push(format!("An answer for {} did not match the invite code.", code.email)),
        }
        client.call("DELETE", &format!("/v1/replies/{}", reply.from), None)?;
    }
    Ok(problems)
}

/// The other people in one of our shares.
pub fn members(slot: &Slot, path: &Path, share: &str) -> Result<Vec<Member>, Error> {
    let (_, client) = account(slot, path)?;
    let me = publish(slot, &client)?.1.account;
    let mut members: Vec<Member> = parse(client.call("GET", &format!("/v1/shares/{share}/members"), None)?)?;
    members.retain(|m| m.account != me);
    Ok(members)
}

/// Removes someone. With no one left, the item stops being shared.
pub fn remove_member(slot: &Slot, path: &Path, share: &str, member: &str) -> Result<(), Error> {
    let (_, client) = account(slot, path)?;
    // A code still out for them would let them back in.
    edit(slot, |d| {
        let root = d.shares.iter().find(|l| l.id == share).map(|l| l.root.clone());
        d.codes.retain(|c| !(c.account == member && Some(&c.root) == root.as_ref()));
    })?;
    client.call("DELETE", &format!("/v1/shares/{share}/members/{member}"), None)?;
    if members(slot, path, share)?.is_empty() {
        leave(slot, path, share)?;
    }
    Ok(())
}

/// Ends our own share for everyone, or gives up one we received.
pub fn leave(slot: &Slot, path: &Path, share: &str) -> Result<(), Error> {
    let (mut settings, client) = account(slot, path)?;
    let me = publish(slot, &client)?.1.account;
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
