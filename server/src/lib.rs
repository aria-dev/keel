//! The Tosh sync server. It holds vaults it cannot read and checks that an
//! upload is based on the latest copy; devices do the merging.

mod oidc;
mod sharing;
mod store;

use std::sync::Arc;

use axum::extract::{DefaultBodyLimit, FromRequestParts, State};
use axum::http::{StatusCode, header, request::Parts};
use axum::routing::{get, post};
use axum::{Json, Router};
use serde::{Deserialize, Serialize};
use tokio::sync::Mutex;

use oidc::Refused;

pub use oidc::Oidc;
pub use store::{Activity, Store, Stored};

const BODY_LIMIT: usize = 8 * 1024 * 1024;
const FIELD_LIMIT: usize = 256;

struct App {
    store: Store,
    oidc: Option<Oidc>,
    /// Keeps "check the revision, then write" from interleaving.
    writes: Mutex<()>,
}

/// The account named by the request's bearer token: either one made with
/// `add-user`, or a sign-in token from the OIDC provider.
struct User(String);

impl FromRequestParts<Arc<App>> for User {
    type Rejection = StatusCode;

    async fn from_request_parts(parts: &mut Parts, app: &Arc<App>) -> Result<Self, StatusCode> {
        let token = bearer(parts)?;
        // Our own tokens are base32, so only a sign-in token has dots.
        match &app.oidc {
            Some(oidc) if token.contains('.') => signed_in(app, oidc, token).await.map(|s| User(s.id)),
            _ => {
                let user = app.store.user_for(token).map_err(internal)?;
                user.map(User).ok_or(StatusCode::UNAUTHORIZED)
            }
        }
    }
}

/// An account that signed in through OIDC. Sharing is only for these, as the
/// provider is what says who someone is.
struct SignedIn {
    id: String,
    name: String,
    email: Option<String>,
}

impl FromRequestParts<Arc<App>> for SignedIn {
    type Rejection = StatusCode;

    async fn from_request_parts(parts: &mut Parts, app: &Arc<App>) -> Result<Self, StatusCode> {
        let token = bearer(parts)?;
        match &app.oidc {
            Some(oidc) if token.contains('.') => signed_in(app, oidc, token).await,
            _ => Err(match app.store.user_for(token).map_err(internal)? {
                Some(_) => StatusCode::FORBIDDEN,
                None => StatusCode::UNAUTHORIZED,
            }),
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
    })
}

#[derive(Deserialize)]
struct Upload {
    base: u64,
    vault: String,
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
    let saved = app.store.save(&user, body.base, body.vault).map_err(internal)?;
    saved
        .map(|revision| Json(Saved { revision }))
        .ok_or(StatusCode::CONFLICT)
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
    Router::new()
        .route("/v1/health", get(|| async { "tosh-server" }))
        .route("/v1/auth", get(methods))
        .route("/v1/vault", get(download).put(upload))
        .route("/v1/activity", post(record))
        .merge(sharing::routes())
        .layer(DefaultBodyLimit::max(BODY_LIMIT))
        .with_state(app)
}
