//! Sharing between signed-in accounts. A share is one encrypted document, with
//! its key sealed separately for each member; the server can open neither.
//! To anyone who is not a member, a share does not exist.

use std::sync::Arc;

use axum::extract::{Path, State};
use axum::http::StatusCode;
use axum::routing::{delete, get, post, put};
use axum::{Json, Router};
use serde::{Deserialize, Serialize};

use crate::store::{Document, Member, Profile, Share};
use crate::{App, FIELD_LIMIT, Saved, SignedIn, internal};

const PUBLIC_KEY_LIMIT: usize = 64;
const SHARES_PER_OWNER: usize = 200;
/// Unread answers to invite codes one account may hold, one per sender.
const REPLIES_PER_ACCOUNT: usize = 50;
/// An answer is three keys and an ID.
const REPLY_LIMIT: usize = 1024;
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
        .route("/v1/replies", get(replies).post(reply))
        .route("/v1/replies/{from}", delete(remove_reply))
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
struct NewReply {
    to: String,
    reply: String,
}

/// Leaves an answer to an invite code for its maker. The devices check it; the
/// server only carries it.
async fn reply(State(app): State<Arc<App>>, me: SignedIn, Json(body): Json<NewReply>) -> Reply<StatusCode> {
    if body.reply.len() > REPLY_LIMIT {
        return Err(StatusCode::PAYLOAD_TOO_LARGE);
    }
    let _writing = app.writes.lock().await;
    if !is_account(&body.to) || app.store.profile(&body.to).map_err(internal)?.is_none() {
        return Err(StatusCode::NOT_FOUND);
    }
    let waiting = app.store.replies(&body.to).map_err(internal)?;
    if waiting.len() >= REPLIES_PER_ACCOUNT && !waiting.iter().any(|(from, _)| *from == me.id) {
        return Err(StatusCode::INSUFFICIENT_STORAGE);
    }
    app.store.save_reply(&body.to, &me.id, &body.reply).map_err(internal)?;
    Ok(StatusCode::NO_CONTENT)
}

#[derive(Serialize)]
struct Waiting {
    from: String,
    reply: String,
}

async fn replies(State(app): State<Arc<App>>, me: SignedIn) -> Reply<Json<Vec<Waiting>>> {
    let found = app.store.replies(&me.id).map_err(internal)?;
    Ok(Json(found.into_iter().map(|(from, reply)| Waiting { from, reply }).collect()))
}

async fn remove_reply(State(app): State<Arc<App>>, me: SignedIn, Path(from): Path<String>) -> Reply<StatusCode> {
    if !is_account(&from) {
        return Err(StatusCode::NOT_FOUND);
    }
    let _writing = app.writes.lock().await;
    app.store.delete_reply(&me.id, &from).map_err(internal)?;
    Ok(StatusCode::NO_CONTENT)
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
    app.store.delete_share(&id).map_err(internal)?;
    Ok(StatusCode::NO_CONTENT)
}

#[derive(Serialize)]
struct Listed {
    account: String,
    name: String,
    email: String,
    editor: bool,
}

async fn members(State(app): State<Arc<App>>, me: SignedIn, Path(id): Path<String>) -> Reply<Json<Vec<Listed>>> {
    let share = owned_by(&app, &id, &me)?;
    let owner = share.owner;
    let listed = share.members.into_iter().map(|(account, m)| Listed {
        editor: account == owner,
        account,
        name: m.name,
        email: m.email,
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
    let member = Member {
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
    share.members.remove(&account).ok_or(StatusCode::NOT_FOUND)?;
    app.store.save_share(&id, &share).map_err(internal)?;
    Ok(StatusCode::NO_CONTENT)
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
    match key.len() {
        0 => Err(StatusCode::BAD_REQUEST),
        n if n > FIELD_LIMIT => Err(StatusCode::PAYLOAD_TOO_LARGE),
        _ => Ok(()),
    }
}
