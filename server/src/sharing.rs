//! Sharing between signed-in accounts. A share is one encrypted document, with
//! its key sealed separately for each member; the server can open neither.
//! To anyone who is not a member, a share does not exist.

use std::sync::Arc;

use axum::extract::{Path, State};
use axum::http::StatusCode;
use axum::routing::{delete, get, post, put};
use axum::{Json, Router};
use serde::{Deserialize, Serialize};

use crate::store::{Document, Invite, Member, Profile, Share, now};
use crate::{App, FIELD_LIMIT, Saved, SignedIn, internal};

const PUBLIC_KEY_LIMIT: usize = 64;
const SHARES_PER_OWNER: usize = 200;
const INVITES_PER_OWNER: usize = 50;
const PARCEL_LIMIT: usize = 4 * 1024;
const PROOF_LIMIT: usize = 1024;
const SSH_KEY_LIMIT: usize = 2 * 1024;
const MEMBERS_PER_SHARE: usize = 50;
/// Disk for one owner's documents, their old versions and deleted copies.
const BYTES_PER_OWNER: u64 = 256 * 1024 * 1024;

type Reply<T> = Result<T, StatusCode>;

/// The routes that carry whole documents, or read many.
pub(crate) fn document_routes() -> Router<Arc<App>> {
    Router::new()
        .route("/v1/shares", get(list).post(create))
        .route("/v1/shares/{id}", get(download).put(upload).delete(remove))
}

pub(crate) fn routes() -> Router<Arc<App>> {
    Router::new()
        .route("/v1/me", put(publish))
        .route("/v1/invites", post(invite))
        .route("/v1/invites/{id}", get(invitation).delete(withdraw))
        .route("/v1/invites/{id}/redeem", post(redeem))
        .route("/v1/shares/{id}/ssh-key", put(set_ssh_key))
        // A body, not a query string: addresses stay out of proxy logs.
        .route("/v1/people", post(find))
        .route("/v1/shares/{id}/members", get(members))
        .route(
            "/v1/shares/{id}/members/{account}",
            delete(remove_member).put(set_member),
        )
}

#[derive(Deserialize)]
struct PublicKey {
    public_key: String,
}

#[derive(Serialize)]
struct Me {
    account: String,
    email: String,
}

async fn publish(State(app): State<Arc<App>>, me: SignedIn, Json(body): Json<PublicKey>) -> Reply<Json<Me>> {
    let key = &body.public_key;
    let base64 = |b: u8| b.is_ascii_alphanumeric() || b"+/-_=".contains(&b);
    if key.is_empty() || key.len() > PUBLIC_KEY_LIMIT || !key.bytes().all(base64) {
        return Err(StatusCode::BAD_REQUEST);
    }
    let email = me.email.filter(|e| e.len() <= FIELD_LIMIT);
    let profile = Profile {
        public_key: body.public_key,
        email: email.clone().ok_or(StatusCode::UNPROCESSABLE_ENTITY)?,
        name: me.name,
        email_verified: me.email_verified,
    };
    let _writing = app.writes.lock().await;
    app.store.save_profile(&me.id, &profile).map_err(internal)?;
    Ok(Json(Me {
        account: me.id,
        email: profile.email,
    }))
}

#[derive(Deserialize)]
struct NewInvite {
    id: String,
    share: String,
    email: String,
    parcel: String,
}

async fn invite(State(app): State<Arc<App>>, me: SignedIn, Json(body): Json<NewInvite>) -> Reply<StatusCode> {
    if !is_hex_id(&body.id) || body.email.is_empty() {
        return Err(StatusCode::BAD_REQUEST);
    }
    if body.email.len() > FIELD_LIMIT {
        return Err(StatusCode::PAYLOAD_TOO_LARGE);
    }
    check_length(&body.parcel, PARCEL_LIMIT)?;
    let _writing = app.writes.lock().await;
    owned_by(&app, &body.share, &me)?;
    if app.store.invite(&body.id).map_err(internal)?.is_some() {
        return Err(StatusCode::CONFLICT);
    }
    let open = app.store.invites().map_err(internal)?;
    if open.iter().filter(|(_, i)| i.owner == me.id).count() >= INVITES_PER_OWNER {
        return Err(StatusCode::INSUFFICIENT_STORAGE);
    }
    let invite = Invite {
        owner: me.id,
        share: body.share,
        email: body.email,
        parcel: body.parcel,
        created: now(),
    };
    app.store.save_invite(&body.id, &invite).map_err(internal)?;
    Ok(StatusCode::NO_CONTENT)
}

/// The invite and its share, if the caller is who it is for. Every other case
/// gets the same answer.
fn invited(app: &App, id: &str, me: &SignedIn) -> Reply<(Invite, Share)> {
    if !is_hex_id(id) {
        return Err(StatusCode::NOT_FOUND);
    }
    let mine = me.email.as_deref().map(str::to_lowercase);
    let invite = app
        .store
        .invite(id)
        .map_err(internal)?
        .filter(|i| mine == Some(i.email.to_lowercase()))
        .ok_or(StatusCode::NOT_FOUND)?;
    let share = app.store.share(&invite.share).map_err(internal)?;
    share.map(|share| (invite, share)).ok_or(StatusCode::NOT_FOUND)
}

#[derive(Serialize)]
struct Invitation {
    owner: String,
    share: String,
    parcel: String,
}

async fn invitation(State(app): State<Arc<App>>, me: SignedIn, Path(id): Path<String>) -> Reply<Json<Invitation>> {
    // Reading may remove an expired one.
    let _writing = app.writes.lock().await;
    let (invite, _) = invited(&app, &id, &me)?;
    Ok(Json(Invitation {
        owner: invite.owner,
        share: invite.share,
        parcel: invite.parcel,
    }))
}

#[derive(Deserialize)]
struct Redemption {
    sealed_key: String,
    proof: String,
}

async fn redeem(
    State(app): State<Arc<App>>,
    me: SignedIn,
    Path(id): Path<String>,
    Json(body): Json<Redemption>,
) -> Reply<StatusCode> {
    check_sealed_key(&body.sealed_key)?;
    check_length(&body.proof, PROOF_LIMIT)?;
    // Held throughout, so that a code works once.
    let _writing = app.writes.lock().await;
    let (invite, mut share) = invited(&app, &id, &me)?;
    // It would replace the key the owner reads their own share with.
    if me.id == share.owner {
        return Err(StatusCode::FORBIDDEN);
    }
    if app.store.profile(&me.id).map_err(internal)?.is_none() {
        return Err(StatusCode::NOT_FOUND);
    }
    if !share.members.contains_key(&me.id) && share.members.len() >= MEMBERS_PER_SHARE {
        return Err(StatusCode::INSUFFICIENT_STORAGE);
    }
    let member = Member {
        ssh_key: share.members.get(&me.id).and_then(|m| m.ssh_key.clone()),
        name: me.name,
        email: me.email.unwrap_or_default(),
        editor: false,
        sealed_key: body.sealed_key,
        proof: Some(body.proof),
    };
    share.members.insert(me.id, member);
    app.store.save_share(&invite.share, &share).map_err(internal)?;
    app.store.delete_invite(&id).map_err(internal)?;
    Ok(StatusCode::NO_CONTENT)
}

async fn withdraw(State(app): State<Arc<App>>, me: SignedIn, Path(id): Path<String>) -> Reply<StatusCode> {
    if !is_hex_id(&id) {
        return Err(StatusCode::NOT_FOUND);
    }
    let _writing = app.writes.lock().await;
    let invite = app.store.invite(&id).map_err(internal)?.ok_or(StatusCode::NOT_FOUND)?;
    owned_by(&app, &invite.share, &me)?;
    app.store.delete_invite(&id).map_err(internal)?;
    Ok(StatusCode::NO_CONTENT)
}

#[derive(Deserialize)]
struct SshKey {
    ssh_key: String,
}

async fn set_ssh_key(
    State(app): State<Arc<App>>,
    me: SignedIn,
    Path(id): Path<String>,
    Json(body): Json<SshKey>,
) -> Reply<StatusCode> {
    check_length(&body.ssh_key, SSH_KEY_LIMIT)?;
    let _writing = app.writes.lock().await;
    let mut share = member_of(&app, &id, &me)?;
    let mine = share.members.get_mut(&me.id).ok_or(StatusCode::NOT_FOUND)?;
    mine.ssh_key = Some(body.ssh_key);
    app.store.save_share(&id, &share).map_err(internal)?;
    Ok(StatusCode::NO_CONTENT)
}

/// Removes the open invites to share `id` which `which` picks.
fn drop_invites(app: &App, id: &str, which: impl Fn(&Invite) -> bool) -> Reply<()> {
    for (invite_id, invite) in app.store.invites().map_err(internal)? {
        if invite.share == id && which(&invite) {
            app.store.delete_invite(&invite_id).map_err(internal)?;
        }
    }
    Ok(())
}

#[derive(Deserialize)]
struct Wanted {
    email: String,
}

#[derive(Serialize)]
struct Person {
    account: String,
    name: String,
    email: String,
    public_key: String,
}

async fn find(State(app): State<Arc<App>>, _: SignedIn, Json(wanted): Json<Wanted>) -> Reply<Json<Person>> {
    let wanted = wanted.email.to_lowercase();
    let required = app.requires_verified_email();
    let mut matches = app
        .store
        .profiles()
        .map_err(internal)?
        .into_iter()
        .filter(|(_, p)| p.email.to_lowercase() == wanted && (p.email_verified || !required));
    let (account, profile) = matches.next().ok_or(StatusCode::NOT_FOUND)?;
    // Guessing which of two people was meant could share with the wrong one.
    if matches.next().is_some() {
        return Err(StatusCode::CONFLICT);
    }
    Ok(Json(Person {
        account,
        name: profile.name,
        email: profile.email,
        public_key: profile.public_key,
    }))
}

#[derive(Deserialize)]
struct NewShare {
    id: String,
    sealed_key: String,
    doc: String,
}

async fn create(State(app): State<Arc<App>>, me: SignedIn, Json(body): Json<NewShare>) -> Reply<Json<Saved>> {
    if !is_hex_id(&body.id) {
        return Err(StatusCode::BAD_REQUEST);
    }
    check_sealed_key(&body.sealed_key)?;
    let _writing = app.writes.lock().await;
    if app.store.share_taken(&body.id).map_err(internal)? {
        return Err(StatusCode::CONFLICT);
    }
    let shares = app.store.shares().map_err(internal)?;
    if shares.iter().filter(|(_, s)| s.owner == me.id).count() >= SHARES_PER_OWNER {
        return Err(StatusCode::INSUFFICIENT_STORAGE);
    }
    let doc = Document {
        revision: 1,
        doc: body.doc,
    };
    make_room(&app, &me.id, None, &doc)?;
    let owner = Member {
        name: me.name,
        email: me.email.unwrap_or_default(),
        editor: true,
        sealed_key: body.sealed_key,
        proof: None,
        ssh_key: None,
    };
    let share = Share {
        members: [(me.id.clone(), owner)].into(),
        owner: me.id,
    };
    app.store.create_share(&body.id, &share, &doc).map_err(internal)?;
    Ok(Json(Saved { revision: doc.revision }))
}

#[derive(Serialize)]
struct Summary {
    id: String,
    owner: String,
    mine: bool,
    editor: bool,
    sealed_key: String,
    revision: u64,
}

async fn list(State(app): State<Arc<App>>, me: SignedIn) -> Reply<Json<Vec<Summary>>> {
    let mut found = Vec::new();
    for (id, share) in app.store.shares().map_err(internal)? {
        let Some(mine) = share.members.get(&me.id) else {
            continue;
        };
        // Missing only if the share was deleted just now.
        let Some(revision) = app.store.document_revision(&id).map_err(internal)? else {
            continue;
        };
        found.push(Summary {
            owner: share
                .members
                .get(&share.owner)
                .map(|o| o.email.clone())
                .unwrap_or_default(),
            mine: share.owner == me.id,
            editor: share.owner == me.id,
            sealed_key: mine.sealed_key.clone(),
            revision,
            id,
        });
    }
    Ok(Json(found))
}

async fn download(State(app): State<Arc<App>>, me: SignedIn, Path(id): Path<String>) -> Reply<Json<Document>> {
    member_of(&app, &id, &me)?;
    let doc = app.store.document(&id).map_err(internal)?;
    doc.map(Json).ok_or(StatusCode::NOT_FOUND)
}

#[derive(Deserialize)]
struct Change {
    base: u64,
    doc: String,
}

async fn upload(
    State(app): State<Arc<App>>,
    me: SignedIn,
    Path(id): Path<String>,
    Json(body): Json<Change>,
) -> Reply<Json<Saved>> {
    let _writing = app.writes.lock().await;
    let share = member_of(&app, &id, &me)?;
    // Members read; only the owner writes, whatever an old client asks.
    if share.owner != me.id {
        return Err(StatusCode::FORBIDDEN);
    }
    let current = app
        .store
        .document_revision(&id)
        .map_err(internal)?
        .ok_or(StatusCode::NOT_FOUND)?;
    if current != body.base {
        return Err(StatusCode::CONFLICT);
    }
    let next = Document {
        revision: current + 1,
        doc: body.doc,
    };
    make_room(&app, &share.owner, Some(&id), &next)?;
    app.store.save_document(&id, &next).map_err(internal)?;
    Ok(Json(Saved {
        revision: next.revision,
    }))
}

async fn remove(State(app): State<Arc<App>>, me: SignedIn, Path(id): Path<String>) -> Reply<StatusCode> {
    let _writing = app.writes.lock().await;
    owned_by(&app, &id, &me)?;
    delete_share(&app, &id)?;
    Ok(StatusCode::NO_CONTENT)
}

#[derive(Serialize)]
struct Listed {
    account: String,
    name: String,
    email: String,
    editor: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    proof: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    ssh_key: Option<String>,
}

async fn members(State(app): State<Arc<App>>, me: SignedIn, Path(id): Path<String>) -> Reply<Json<Vec<Listed>>> {
    let share = owned_by(&app, &id, &me)?;
    let owner = share.owner;
    let listed = share.members.into_iter().map(|(account, m)| Listed {
        editor: account == owner,
        account,
        name: m.name,
        email: m.email,
        proof: m.proof,
        ssh_key: m.ssh_key,
    });
    Ok(Json(listed.collect()))
}

#[derive(Deserialize)]
struct Access {
    sealed_key: String,
}

async fn set_member(
    State(app): State<Arc<App>>,
    me: SignedIn,
    Path((id, account)): Path<(String, String)>,
    Json(body): Json<Access>,
) -> Reply<StatusCode> {
    let _writing = app.writes.lock().await;
    let mut share = owned_by(&app, &id, &me)?;
    check_sealed_key(&body.sealed_key)?;
    if !is_account(&account) {
        return Err(StatusCode::NOT_FOUND);
    }
    if account == share.owner {
        return Err(StatusCode::FORBIDDEN);
    }
    // Only an account that exists can have a profile.
    let profile = app
        .store
        .profile(&account)
        .map_err(internal)?
        .filter(|p| p.email_verified || !app.requires_verified_email())
        .ok_or(StatusCode::NOT_FOUND)?;
    if !share.members.contains_key(&account) && share.members.len() >= MEMBERS_PER_SHARE {
        return Err(StatusCode::INSUFFICIENT_STORAGE);
    }
    let before = share.members.get(&account);
    let member = Member {
        proof: before.and_then(|m| m.proof.clone()),
        ssh_key: before.and_then(|m| m.ssh_key.clone()),
        name: profile.name,
        email: profile.email,
        editor: false,
        sealed_key: body.sealed_key,
    };
    share.members.insert(account, member);
    app.store.save_share(&id, &share).map_err(internal)?;
    Ok(StatusCode::NO_CONTENT)
}

async fn remove_member(
    State(app): State<Arc<App>>,
    me: SignedIn,
    Path((id, account)): Path<(String, String)>,
) -> Reply<StatusCode> {
    let _writing = app.writes.lock().await;
    let mut share = member_of(&app, &id, &me)?;
    // The owner removes anyone else; others only themselves.
    if account == share.owner || (me.id != share.owner && me.id != account) {
        return Err(StatusCode::FORBIDDEN);
    }
    let gone = share.members.remove(&account).ok_or(StatusCode::NOT_FOUND)?;
    // First: an invite left behind would let them straight back in.
    let email = gone.email.to_lowercase();
    drop_invites(&app, &id, |i| i.email.to_lowercase() == email)?;
    app.store.save_share(&id, &share).map_err(internal)?;
    Ok(StatusCode::NO_CONTENT)
}

/// Deletes the shares `account` owns and takes it out of everyone else's, along
/// with invites that would let it back in. `email` is where it can be invited
/// now. Says whether there was any share to leave. Callers must hold the write
/// lock. Safe to run again after a failure.
pub(crate) fn leave_all(app: &App, account: &str, email: Option<&str>) -> Reply<bool> {
    let mut left = false;
    let email = email.map(str::to_lowercase);
    for (id, mut share) in app.store.shares().map_err(internal)? {
        if share.owner == account {
            delete_share(app, &id)?;
            left = true;
        } else if let Some(gone) = share.members.remove(account) {
            let was = gone.email.to_lowercase();
            // First, as in `remove_member`.
            drop_invites(app, &id, |i| {
                let to = i.email.to_lowercase();
                to == was || email.as_ref() == Some(&to)
            })?;
            app.store.save_share(&id, &share).map_err(internal)?;
            left = true;
        }
    }
    Ok(left)
}

fn delete_share(app: &App, id: &str) -> Reply<()> {
    // First: a share with no invites is better than invites with no share.
    drop_invites(app, id, |_| true)?;
    app.store.delete_share(id).map_err(internal)
}

/// Refuses a document its owner has no space left for.
fn make_room(app: &App, owner: &str, replacing: Option<&str>, doc: &Document) -> Reply<()> {
    // Twice over: the current copy and the one in its history. Measured as saved.
    let saved = serde_json::to_vec(doc).map_err(|e| internal(e.into()))?;
    let need = 2 * saved.len() as u64;
    drop(saved);
    let fits = app.store.make_room(owner, replacing, need, BYTES_PER_OWNER);
    fits.map_err(internal)?
        .then_some(())
        .ok_or(StatusCode::INSUFFICIENT_STORAGE)
}

/// The share, if `id` is well formed and the caller belongs to it.
fn member_of(app: &App, id: &str, me: &SignedIn) -> Reply<Share> {
    if !is_hex_id(id) {
        return Err(StatusCode::NOT_FOUND);
    }
    let share = app.store.share(id).map_err(internal)?;
    share
        .filter(|s| s.members.contains_key(&me.id))
        .ok_or(StatusCode::NOT_FOUND)
}

fn owned_by(app: &App, id: &str, me: &SignedIn) -> Reply<Share> {
    let share = member_of(app, id, me)?;
    if share.owner != me.id {
        return Err(StatusCode::FORBIDDEN);
    }
    Ok(share)
}

fn is_hex_id(id: &str) -> bool {
    id.len() == 32 && id.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

fn is_account(account: &str) -> bool {
    account.strip_prefix("oidc-").is_some_and(is_hex_id)
}

fn check_sealed_key(key: &str) -> Reply<()> {
    check_length(key, FIELD_LIMIT)
}

fn check_length(value: &str, limit: usize) -> Reply<()> {
    match value.len() {
        0 => Err(StatusCode::BAD_REQUEST),
        n if n > limit => Err(StatusCode::PAYLOAD_TOO_LARGE),
        _ => Ok(()),
    }
}
