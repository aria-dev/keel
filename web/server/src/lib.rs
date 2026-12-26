//! The download website: static pages, plus the macOS build behind links that
//! expire.
//!
//! Anyone who can open the page can ask for a link, so expiry stops a copied
//! link from working for ever; it does not limit who can download.

use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use axum::extract::{Path as UrlPath, Query, Request, State};
use axum::http::{HeaderName, HeaderValue, StatusCode, header};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use data_encoding::{BASE64URL_NOPAD, HEXLOWER};
use ring::{digest, hmac, rand::SystemRandom};
use serde::{Deserialize, Serialize};
use tower::ServiceExt;
use tower_http::services::{ServeDir, ServeFile};
use tower_http::set_header::SetResponseHeaderLayer;
use tower_http::timeout::TimeoutLayer;

const LINK_SECONDS: u64 = 10 * 60;
/// Until the answer starts: a download itself may take as long as it takes.
const REQUEST_TIMEOUT: Duration = Duration::from_secs(30);

struct App {
    /// Holds `release.json` and the file it names.
    releases: PathBuf,
    key: hmac::Key,
    /// Hashing a large file on every page view would be wasteful.
    checksum: Mutex<Option<Checksum>>,
}

struct Checksum {
    file: String,
    modified: SystemTime,
    size: u64,
    sha256: String,
}

#[derive(Deserialize)]
struct Manifest {
    version: String,
    file: String,
}

struct Release {
    version: String,
    file: String,
    size: u64,
    sha256: String,
}

#[derive(Serialize)]
struct Info {
    available: bool,
    version: String,
    size: u64,
    sha256: String,
}

#[derive(Serialize)]
struct Link {
    url: String,
    expires_in: u64,
}

#[derive(Deserialize)]
struct Signed {
    expires: u64,
    sig: String,
}

/// A plain file name that is safe to put in a URL and a header.
fn plain(name: &str) -> bool {
    !name.starts_with('.')
        && !name.is_empty()
        && name.chars().all(|c| c.is_ascii_alphanumeric() || "._-".contains(c))
}

/// The published build, or `None` if there is none.
fn release(app: &App) -> Option<Release> {
    let manifest = std::fs::read(app.releases.join("release.json")).ok()?;
    let manifest: Manifest = serde_json::from_slice(&manifest)
        .map_err(|e| eprintln!("release.json is not valid: {e}"))
        .ok()?;
    if !plain(&manifest.file) {
        eprintln!("release.json: \"file\" must be a plain file name");
        return None;
    }
    let path = app.releases.join(&manifest.file);
    let found = std::fs::metadata(&path).ok().filter(|m| m.is_file())?;
    let (size, modified) = (found.len(), found.modified().ok()?);

    let mut cache = app.checksum.lock().unwrap_or_else(|p| p.into_inner());
    let fresh = cache
        .as_ref()
        .is_some_and(|c| c.file == manifest.file && c.modified == modified && c.size == size);
    if !fresh {
        *cache = Some(Checksum {
            file: manifest.file.clone(),
            modified,
            size,
            sha256: sha256(&path)?,
        });
    }
    Some(Release {
        version: manifest.version,
        file: manifest.file,
        size,
        sha256: cache.as_ref()?.sha256.clone(),
    })
}

fn sha256(path: &Path) -> Option<String> {
    use std::io::Read;
    let mut file = std::fs::File::open(path).ok()?;
    let mut context = digest::Context::new(&digest::SHA256);
    let mut buffer = vec![0u8; 64 * 1024];
    loop {
        match file.read(&mut buffer).ok()? {
            0 => return Some(HEXLOWER.encode(context.finish().as_ref())),
            n => context.update(&buffer[..n]),
        }
    }
}

fn now() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |d| d.as_secs())
}

fn message(file: &str, expires: u64) -> Vec<u8> {
    format!("{file}\n{expires}").into_bytes()
}

async fn current(app: &Arc<App>) -> Option<Release> {
    let app = Arc::clone(app);
    tokio::task::spawn_blocking(move || release(&app)).await.ok().flatten()
}

async fn info(State(app): State<Arc<App>>) -> Json<Info> {
    Json(match current(&app).await {
        Some(r) => Info {
            available: true,
            version: r.version,
            size: r.size,
            sha256: r.sha256,
        },
        None => Info {
            available: false,
            version: String::new(),
            size: 0,
            sha256: String::new(),
        },
    })
}

async fn link(State(app): State<Arc<App>>) -> Result<Json<Link>, StatusCode> {
    let release = current(&app).await.ok_or(StatusCode::NOT_FOUND)?;
    let expires = now() + LINK_SECONDS;
    let tag = hmac::sign(&app.key, &message(&release.file, expires));
    Ok(Json(Link {
        url: format!(
            "/download/{}?expires={expires}&sig={}",
            release.file,
            BASE64URL_NOPAD.encode(tag.as_ref())
        ),
        expires_in: LINK_SECONDS,
    }))
}

async fn download(
    State(app): State<Arc<App>>,
    UrlPath(file): UrlPath<String>,
    Query(signed): Query<Signed>,
    request: Request,
) -> Response {
    let genuine = BASE64URL_NOPAD.decode(signed.sig.as_bytes()).is_ok_and(|tag| {
        // Compares in constant time.
        hmac::verify(&app.key, &message(&file, signed.expires), &tag).is_ok()
    });
    if !genuine || !plain(&file) {
        return (StatusCode::FORBIDDEN, "That download link is not valid.").into_response();
    }
    if now() > signed.expires {
        return (StatusCode::GONE, "That download link has expired. Get a new one from the page.").into_response();
    }
    // ServeFile streams and handles range requests, so downloads can resume.
    let Ok(mut response) = ServeFile::new(app.releases.join(&file)).oneshot(request).await;
    if response.status().is_success() {
        if let Ok(value) = HeaderValue::from_str(&format!("attachment; filename=\"{file}\"")) {
            response.headers_mut().insert(header::CONTENT_DISPOSITION, value);
        }
        response
            .headers_mut()
            .insert(header::CACHE_CONTROL, HeaderValue::from_static("private, no-store"));
    }
    response.into_response()
}

/// The key that signs links is made afresh at each start, so there is no secret
/// to manage; links only last minutes anyway.
pub fn router(site: &Path, releases: &Path) -> Router {
    let key = hmac::Key::generate(hmac::HMAC_SHA256, &SystemRandom::new())
        .expect("the system cannot make random numbers");
    let app = Arc::new(App {
        releases: releases.into(),
        key,
        checksum: Mutex::default(),
    });
    let fixed = |name: &'static str, value: &'static str| {
        SetResponseHeaderLayer::if_not_present(HeaderName::from_static(name), HeaderValue::from_static(value))
    };
    Router::new()
        .route("/api/release", get(info))
        .route("/api/download-link", post(link))
        .route("/download/{file}", get(download))
        .fallback_service(ServeDir::new(site))
        .with_state(app)
        .layer(TimeoutLayer::with_status_code(StatusCode::REQUEST_TIMEOUT, REQUEST_TIMEOUT))
        .layer(fixed("content-security-policy", "default-src 'self'; frame-ancestors 'none'; base-uri 'none'"))
        .layer(fixed("x-content-type-options", "nosniff"))
        .layer(fixed("referrer-policy", "no-referrer"))
}
