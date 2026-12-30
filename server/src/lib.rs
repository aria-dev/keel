//! The Keel sync server. It holds vaults it cannot read and checks that an
//! upload is based on the latest copy; devices do the merging.

mod limits;
mod oidc;
mod serve;
mod sharing;
mod store;

use std::sync::Arc;
use std::time::Duration;

use axum::extract::{DefaultBodyLimit, FromRequestParts, Request, State};
use axum::http::{StatusCode, header, request::Parts};
use axum::middleware::{Next, from_fn, from_fn_with_state};
use axum::response::Response;
use axum::routing::{get, post};
use axum::{Json, Router};
use serde::{Deserialize, Serialize};
use tokio::sync::Mutex;

use oidc::Refused;

pub use oidc::Oidc;
pub use serve::serve;
pub use store::{Activity, Store, Stored};

const BODY_LIMIT: usize = 8 * 1024 * 1024;
/// For requests that carry no vault or document.
const SMALL_BODY_LIMIT: usize = 16 * 1024;
/// How many requests may handle a vault or document at once. Each can hold
/// about three times `BODY_LIMIT`, and the service has 192 MB, some of which
/// uploads not yet given a turn also use (see `limits`).
const LARGE_AT_ONCE: usize = 4;
/// Of those, how many may be one account's. Two lets two devices sync at once.
const LARGE_PER_ACCOUNT: usize = 2;
/// Covers reading the body and waiting for a turn. Devices give up after 20 s.
const REQUEST_TIMEOUT: Duration = Duration::from_secs(60);
const FIELD_LIMIT: usize = 256;

struct App {
    store: Store,
    oidc: Option<Oidc>,
    /// Keeps "check the revision, then write" from interleaving.
    writes: Mutex<()>,
}

/// Who the request's bearer token belongs to.
#[derive(Clone)]
enum Caller {
    /// An account made with `add-user`.
    Token(String),
    SignedIn(SignedIn),
}

/// Reads the answer left by `authenticate`, or else finds out now.
async fn caller(parts: &Parts, app: &App) -> Result<Caller, StatusCode> {
    if let Some(known) = parts.extensions.get::<Caller>() {
        return Ok(known.clone());
    }
    let token = bearer(parts)?;
    // Our own tokens are base32, so only a sign-in token has dots.
    match &app.oidc {
        Some(oidc) if token.contains('.') => signed_in(app, oidc, token).await.map(Caller::SignedIn),
        _ => {
            let user = app.store.user_for(token).map_err(internal)?;
            user.map(Caller::Token).ok_or(StatusCode::UNAUTHORIZED)
        }
    }
}

/// Settles who is asking before the request goes further, so that one which
/// will be refused never takes a turn meant for a vault or document.
async fn authenticate(State(app): State<Arc<App>>, request: Request, next: Next) -> Result<Response, StatusCode> {
    let (mut parts, body) = request.into_parts();
    let known = caller(&parts, &app).await?;
    let account = match &known {
        Caller::Token(id) => id.clone(),
        Caller::SignedIn(account) => account.id.clone(),
    };
    parts.extensions.insert(limits::Account(account));
    parts.extensions.insert(known);
    Ok(next.run(Request::from_parts(parts, body)).await)
}

/// The account named by the request's bearer token: either one made with
/// `add-user`, or a sign-in token from the OIDC provider.
struct User(String);

impl FromRequestParts<Arc<App>> for User {
    type Rejection = StatusCode;

    async fn from_request_parts(parts: &mut Parts, app: &Arc<App>) -> Result<Self, StatusCode> {
        Ok(User(match caller(parts, app).await? {
            Caller::Token(id) => id,
            Caller::SignedIn(account) => account.id,
        }))
    }
}

/// An account that signed in through OIDC. Sharing is only for these, as the
/// provider is what says who someone is.
#[derive(Clone)]
struct SignedIn {
    id: String,
    name: String,
    email: Option<String>,
    email_verified: bool,
}

impl FromRequestParts<Arc<App>> for Caller {
    type Rejection = StatusCode;

    async fn from_request_parts(parts: &mut Parts, app: &Arc<App>) -> Result<Self, StatusCode> {
        caller(parts, app).await
    }
}

impl App {
    fn requires_verified_email(&self) -> bool {
        self.oidc.as_ref().is_some_and(Oidc::requires_verified_email)
    }
}

impl FromRequestParts<Arc<App>> for SignedIn {
    type Rejection = StatusCode;

    async fn from_request_parts(parts: &mut Parts, app: &Arc<App>) -> Result<Self, StatusCode> {
        match caller(parts, app).await? {
            // The answer for a missing email, which devices leave unreported
            // when syncing.
            Caller::SignedIn(account) if app.requires_verified_email() && !account.email_verified => {
                Err(StatusCode::UNPROCESSABLE_ENTITY)
            }
            Caller::SignedIn(account) => Ok(account),
            Caller::Token(_) => Err(StatusCode::FORBIDDEN),
        }
    }
}

fn bearer(parts: &Parts) -> Result<&str, StatusCode> {
    parts
        .headers
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.strip_prefix("Bearer "))
        .ok_or(StatusCode::UNAUTHORIZED)
}

async fn signed_in(app: &App, oidc: &Oidc, token: &str) -> Result<SignedIn, StatusCode> {
    let account = oidc.verify(token).await.map_err(|refused| match refused {
        Refused::Token => StatusCode::UNAUTHORIZED,
        Refused::Group => StatusCode::FORBIDDEN,
        Refused::Provider => StatusCode::SERVICE_UNAVAILABLE,
    })?;
    let id = app
        .store
        .account(oidc.issuer(), &account.subject, &account.name)
        .map_err(internal)?;
    Ok(SignedIn {
        id,
        name: account.display_name,
        email: account.email,
        email_verified: account.email_verified,
    })
}

#[derive(Deserialize)]
struct Upload {
    base: u64,
    vault: String,
    /// Says a new vault is meant, which is the only kind a reset account takes.
    #[serde(default)]
    fresh: bool,
}

#[derive(Serialize)]
struct Saved {
    revision: u64,
}

fn internal(error: std::io::Error) -> StatusCode {
    eprintln!("storage error: {error}");
    StatusCode::INTERNAL_SERVER_ERROR
}

async fn download(State(app): State<Arc<App>>, User(user): User) -> Result<Json<Stored>, StatusCode> {
    app.store.load(&user).map(Json).map_err(internal)
}

async fn upload(
    State(app): State<Arc<App>>,
    User(user): User,
    Json(body): Json<Upload>,
) -> Result<Json<Saved>, StatusCode> {
    let _writing = app.writes.lock().await;
    // A device signed in from before the reset would put the old vault back.
    if !body.fresh && app.store.was_reset(&user).map_err(internal)? {
        return Err(StatusCode::GONE);
    }
    let saved = app.store.save(&user, body.base, body.vault).map_err(internal)?;
    saved
        .map(|revision| Json(Saved { revision }))
        .ok_or(StatusCode::CONFLICT)
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Reset {
    confirm: String,
}

/// Starts the account again, for someone who can no longer open their vault.
async fn reset(State(app): State<Arc<App>>, who: Caller, Json(body): Json<Reset>) -> Result<StatusCode, StatusCode> {
    if body.confirm != "erase" {
        return Err(StatusCode::BAD_REQUEST);
    }
    let (user, email) = match who {
        Caller::Token(id) => (id, None),
        Caller::SignedIn(account) => {
            // An address that could not redeem an invite takes none with it.
            let usable = account.email_verified || !app.requires_verified_email();
            (account.id, account.email.filter(|_| usable))
        }
    };
    let _writing = app.writes.lock().await;
    let left = sharing::leave_all(&app, &user, email.as_deref())?;
    let unpublished = app.store.delete_profile(&user).map_err(internal)?;
    // Last: an account without a vault has been reset in full.
    let emptied = app.store.reset_vault(&user).map_err(internal)?;
    if left || unpublished || emptied {
        eprintln!("account reset: {user}");
    }
    Ok(StatusCode::NO_CONTENT)
}

async fn record(
    State(app): State<Arc<App>>,
    User(user): User,
    Json(activity): Json<Activity>,
) -> Result<StatusCode, StatusCode> {
    let fields = [&activity.host, &activity.address, &activity.username, &activity.device];
    if fields.iter().any(|f| f.len() > FIELD_LIMIT) {
        return Err(StatusCode::PAYLOAD_TOO_LARGE);
    }
    let _writing = app.writes.lock().await;
    app.store.record(&user, &activity).map_err(internal)?;
    Ok(StatusCode::NO_CONTENT)
}

#[derive(Serialize)]
struct SignIn {
    issuer: String,
    client_id: String,
}

#[derive(Serialize)]
struct Methods {
    oidc: Option<SignIn>,
}

/// Tells a device how to sign in. Public by design: nothing here is secret.
async fn methods(State(app): State<Arc<App>>) -> Json<Methods> {
    Json(Methods {
        oidc: app.oidc.as_ref().map(|o| SignIn {
            issuer: o.issuer().into(),
            client_id: o.client_id().into(),
        }),
    })
}

pub fn router(store: Store, oidc: Option<Oidc>) -> Router {
    let app = Arc::new(App {
        store,
        oidc,
        writes: Mutex::new(()),
    });
    let large = Router::new()
        .route("/v1/vault", get(download).put(upload).delete(reset))
        .merge(sharing::document_routes())
        .layer(DefaultBodyLimit::max(BODY_LIMIT))
        .route_layer(from_fn_with_state(
            limits::Turns::new(LARGE_AT_ONCE, LARGE_PER_ACCOUNT),
            limits::one_of_few,
        ))
        // Added last, so it runs first.
        .route_layer(from_fn_with_state(app.clone(), authenticate));
    Router::new()
        .route("/v1/health", get(|| async { "keel-server" }))
        .route("/v1/auth", get(methods))
        .route("/v1/activity", post(record))
        .merge(sharing::routes())
        .layer(DefaultBodyLimit::max(SMALL_BODY_LIMIT))
        .merge(large)
        .layer(from_fn_with_state(REQUEST_TIMEOUT, limits::time_limit))
        .layer(from_fn(limits::private_answers))
        .with_state(app)
}
