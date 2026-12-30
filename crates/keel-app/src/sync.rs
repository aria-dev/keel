//! Sync commands. Tokens are stored encrypted and never sent to the UI.

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::Duration;

use keel_core::Root;
use keel_ssh::Zeroizing;
use keel_sync::{Activity, Credential, Error, Member, Outcome, Session, Status};
use serde::Serialize;
use tauri::{State, WebviewWindow};

use crate::AppState;
use crate::vault::text;

type Reply<T> = Result<T, String>;

/// How long to wait for the user to finish in the browser.
const SIGN_IN_TIMEOUT: Duration = Duration::from_secs(300);

type Pending = Mutex<Option<Session>>;

fn pending(slot: &Pending) -> MutexGuard<'_, Option<Session>> {
    slot.lock().unwrap_or_else(|poisoned| poisoned.into_inner())
}

/// A typed token wins; otherwise the account signed in through the browser.
fn credential<'a>(token: &'a str, session: &'a mut Option<Session>) -> Result<Credential<'a>, Error> {
    if !token.trim().is_empty() {
        return Ok(Credential::Token(token));
    }
    session
        .as_mut()
        .map(Credential::Account)
        .ok_or_else(|| Error::Server("sign in or enter a token first".into()))
}

/// The system's sign-in window on macOS, which closes itself when dropped.
#[cfg(target_os = "macos")]
fn show(
    window: &WebviewWindow,
    url: &str,
    cancelled: &Arc<AtomicBool>,
) -> Result<Option<crate::sign_in_window::Shown>, Error> {
    let shown = crate::sign_in_window::open(window, url, Arc::clone(cancelled));
    if shown.is_none() {
        browse(url)?;
    }
    Ok(shown)
}

#[cfg(not(target_os = "macos"))]
fn show(_: &WebviewWindow, url: &str, _: &Arc<AtomicBool>) -> Result<(), Error> {
    browse(url)
}

fn browse(url: &str) -> Result<(), Error> {
    webbrowser::open(url).map_err(|e| Error::Server(format!("cannot open the browser: {e}")))
}

/// Opens the provider's sign-in page and waits. If this device already syncs
/// with an account, it renews that sign-in. Returns the account's name.
#[tauri::command]
pub(crate) async fn sync_sign_in(window: WebviewWindow, state: State<'_, AppState>, server: String) -> Reply<String> {
    let cancelled = Arc::clone(&state.sign_in_cancelled);
    cancelled.store(false, Ordering::Relaxed);
    let app_window = window.clone();
    let session = tauri::async_runtime::spawn_blocking(move || {
        let login = keel_sync::begin_sign_in(&server)?;
        // Held until sign-in ends: on macOS, dropping it closes the window.
        #[cfg_attr(not(target_os = "macos"), allow(clippy::let_unit_value))]
        let _page = show(&app_window, login.url(), &cancelled)?;
        login.finish(SIGN_IN_TIMEOUT, &cancelled)
    })
    .await
    .map_err(text)?
    .map_err(text)?;
    let name = session.name.clone();
    // After a sign-in in the browser, bring the person back. Best effort: the
    // system may only flash the window.
    let _ = window.unminimize();
    let _ = window.set_focus();

    let status = {
        let _turn = state.syncing.lock().await;
        keel_sync::status(&state.vault, &state.sync_path)
    };
    match status {
        Ok(Some(status)) if status.account.is_some() => {
            let (vault, path) = (Arc::clone(&state.vault), state.sync_path.clone());
            exclusive(&state, move || keel_sync::sign_in_again(&vault, &path, session))
                .await?
                .map_err(text)?;
        }
        _ => *pending(&state.signed_in) = Some(session),
    }
    Ok(name)
}

#[tauri::command]
pub(crate) async fn sync_sign_in_cancel(state: State<'_, AppState>) -> Reply<()> {
    state.sign_in_cancelled.store(true, Ordering::Relaxed);
    Ok(())
}

#[derive(Serialize)]
#[serde(tag = "status", rename_all = "snake_case")]
pub(crate) enum Joined {
    Ok { outcome: Outcome },
    NeedsPassword,
}

/// Network and password hashing run off the async threads, one sync at a time.
async fn exclusive<T: Send + 'static>(
    state: &AppState,
    run: impl FnOnce() -> Result<T, Error> + Send + 'static,
) -> Reply<Result<T, Error>> {
    let _turn = state.syncing.lock().await;
    tauri::async_runtime::spawn_blocking(run).await.map_err(text)
}

#[tauri::command]
pub(crate) async fn sync_status(state: State<'_, AppState>) -> Reply<Option<Status>> {
    let (vault, path) = (Arc::clone(&state.vault), state.sync_path.clone());
    keel_sync::status(&vault, &path).map_err(text)
}

#[tauri::command]
pub(crate) async fn sync_connect(
    state: State<'_, AppState>,
    server: String,
    token: String,
    password: Option<String>,
    record_activity: bool,
) -> Reply<Joined> {
    let (token, password) = (Zeroizing::new(token), password.map(Zeroizing::new));
    let (vault, path) = (Arc::clone(&state.vault), state.sync_path.clone());
    let signed_in = Arc::clone(&state.signed_in);
    let result = exclusive(&state, move || {
        let mut session = pending(&signed_in);
        let credential = credential(&token, &mut session)?;
        let outcome = keel_sync::connect(
            &vault,
            &path,
            &server,
            credential,
            password.as_ref().map(|p| p.as_str()),
            record_activity,
        )?;
        *session = None;
        Ok(outcome)
    })
    .await?;
    match result {
        Ok(outcome) => Ok(Joined::Ok { outcome }),
        Err(Error::NeedsPassword) => Ok(Joined::NeedsPassword),
        Err(error) => Err(text(error)),
    }
}

#[tauri::command]
pub(crate) async fn sync_now(state: State<'_, AppState>) -> Reply<Outcome> {
    let (vault, path) = (Arc::clone(&state.vault), state.sync_path.clone());
    exclusive(&state, move || keel_sync::sync(&vault, &path))
        .await?
        .map_err(text)
}

#[tauri::command]
pub(crate) async fn sync_disconnect(state: State<'_, AppState>) -> Reply<()> {
    let _turn = state.syncing.lock().await;
    keel_sync::disconnect(&state.sync_path).map_err(text)
}

/// Asked on first launch, after signing in and before there is a vault here.
#[tauri::command]
pub(crate) async fn sync_has_vault(state: State<'_, AppState>, server: String, token: String) -> Reply<bool> {
    let token = Zeroizing::new(token);
    let signed_in = Arc::clone(&state.signed_in);
    exclusive(&state, move || {
        let mut session = pending(&signed_in);
        keel_sync::has_vault(&server, credential(&token, &mut session)?)
    })
    .await?
    .map_err(text)
}

#[derive(Serialize)]
#[serde(tag = "status", rename_all = "snake_case")]
pub(crate) enum SignedOut {
    Ok,
    /// Nothing was removed: the latest changes could not be uploaded.
    Unsynced {
        reason: String,
    },
}

/// Uploads what is pending, ends the sessions and removes the vault from this
/// device. `discard` goes ahead even if the upload fails.
#[tauri::command]
pub(crate) async fn sync_sign_out(state: State<'_, AppState>, discard: bool) -> Reply<SignedOut> {
    let (vault, vault_path, path) = (
        Arc::clone(&state.vault),
        state.vault_path.clone(),
        state.sync_path.clone(),
    );
    let signed_in = Arc::clone(&state.signed_in);
    let result = exclusive(&state, move || {
        if !discard {
            // A share left behind would lose our edits to it, like a failed sync.
            let unsynced = match keel_sync::sync(&vault, &path) {
                Ok(outcome) => (!outcome.unsynced.is_empty()).then(|| outcome.unsynced.join(" ")),
                Err(error) => Some(error.to_string()),
            };
            if let Some(reason) = unsynced {
                return Ok(SignedOut::Unsynced { reason });
            }
        }
        keel_sync::sign_out(&vault, &vault_path, &path)?;
        *pending(&signed_in) = None;
        Ok(SignedOut::Ok)
    })
    .await?
    .map_err(text)?;
    if matches!(result, SignedOut::Ok) {
        state.sessions.close_all().await;
    }
    Ok(result)
}

/// Who this device syncs as, which the lock screen shows.
#[tauri::command]
pub(crate) fn sync_account(state: State<'_, AppState>) -> Option<keel_sync::Account> {
    keel_sync::account(&state.sync_path)
}

/// The way out of a lock nobody can open: ends the sessions and removes all
/// that Keel keeps on this device. Needs no password; `~/.ssh` and the server
/// are left alone.
#[tauri::command]
pub(crate) async fn erase_device(state: State<'_, AppState>) -> Reply<()> {
    state.sign_in_cancelled.store(true, Ordering::Relaxed);
    state.sessions.close_all().await;
    // A sync in progress finishes first, so that it cannot write files back.
    let _turn = state.syncing.lock().await;
    *crate::vault::slot(&state) = None;
    *pending(&state.signed_in) = None;
    keel_sync::erase(&state.vault_path, &state.sync_path).map_err(text)
}

/// Deletes the server's vault, whose password has been lost.
#[tauri::command]
pub(crate) async fn sync_erase_server(state: State<'_, AppState>, server: String, token: String) -> Reply<()> {
    let token = Zeroizing::new(token);
    let signed_in = Arc::clone(&state.signed_in);
    exclusive(&state, move || {
        let mut session = pending(&signed_in);
        keel_sync::erase_server_vault(&server, credential(&token, &mut session)?)
    })
    .await?
    .map_err(text)
}

/// Creates this device's vault from the one on the server.
#[tauri::command]
pub(crate) async fn sync_restore(
    state: State<'_, AppState>,
    server: String,
    token: String,
    password: String,
) -> Reply<()> {
    let (token, password) = (Zeroizing::new(token), Zeroizing::new(password));
    let (vault_path, path) = (state.vault_path.clone(), state.sync_path.clone());
    let signed_in = Arc::clone(&state.signed_in);
    let vault = exclusive(&state, move || {
        let mut session = pending(&signed_in);
        let credential = credential(&token, &mut session)?;
        let vault = keel_sync::restore(&vault_path, &path, &server, credential, &password)?;
        *session = None;
        Ok(vault)
    })
    .await?
    .map_err(text)?;
    *crate::vault::slot(&state) = Some(vault);
    Ok(())
}

/// Makes a one-time code to send someone outside Keel.
#[tauri::command]
pub(crate) async fn share_invite(state: State<'_, AppState>, kind: Root, root: String, email: String) -> Reply<String> {
    let (vault, path) = (Arc::clone(&state.vault), state.sync_path.clone());
    exclusive(&state, move || keel_sync::invite(&vault, &path, kind, &root, &email))
        .await?
        .map_err(text)
}

/// Enters someone's code. Returns their email.
#[tauri::command]
pub(crate) async fn share_redeem(state: State<'_, AppState>, code: String) -> Reply<String> {
    let (vault, path) = (Arc::clone(&state.vault), state.sync_path.clone());
    exclusive(&state, move || keel_sync::redeem(&vault, &path, &code))
        .await?
        .map_err(text)
}

/// A code still unanswered. The secret in it stays in the vault.
#[derive(Serialize)]
pub(crate) struct Waiting {
    id: String,
    email: String,
    root: String,
    expires: u64,
}

#[tauri::command]
pub(crate) fn share_codes(state: State<'_, AppState>) -> Reply<Vec<Waiting>> {
    let guard = state.vault.lock().unwrap_or_else(|poisoned| poisoned.into_inner());
    let vault = guard.as_ref().ok_or("the vault is locked")?;
    let waiting = vault.data().codes.iter().map(|c| Waiting {
        id: c.id.clone(),
        email: c.email.clone(),
        root: c.root.clone(),
        expires: c.expires,
    });
    Ok(waiting.collect())
}

#[tauri::command]
pub(crate) async fn share_code_cancel(state: State<'_, AppState>, id: String) -> Reply<()> {
    let (vault, path) = (Arc::clone(&state.vault), state.sync_path.clone());
    exclusive(&state, move || keel_sync::cancel_invite(&vault, &path, &id))
        .await?
        .map_err(text)
}

#[tauri::command]
pub(crate) async fn share_members(state: State<'_, AppState>, share: String) -> Reply<Vec<Member>> {
    let (vault, path) = (Arc::clone(&state.vault), state.sync_path.clone());
    exclusive(&state, move || keel_sync::members(&vault, &path, &share))
        .await?
        .map_err(text)
}

#[tauri::command]
pub(crate) async fn share_remove(state: State<'_, AppState>, share: String, member: String) -> Reply<()> {
    let (vault, path) = (Arc::clone(&state.vault), state.sync_path.clone());
    exclusive(&state, move || keel_sync::remove_member(&vault, &path, &share, &member))
        .await?
        .map_err(text)
}

#[tauri::command]
pub(crate) async fn share_accept(state: State<'_, AppState>, share: String, revision: u64) -> Reply<()> {
    let (vault, path) = (Arc::clone(&state.vault), state.sync_path.clone());
    exclusive(&state, move || keel_sync::accept(&vault, &path, &share, revision))
        .await?
        .map_err(text)
}

#[tauri::command]
pub(crate) async fn share_decline(state: State<'_, AppState>, share: String) -> Reply<()> {
    let (vault, path) = (Arc::clone(&state.vault), state.sync_path.clone());
    exclusive(&state, move || keel_sync::decline(&vault, &path, &share))
        .await?
        .map_err(text)
}

/// Stops sharing our own item, or gives up one shared with us.
#[tauri::command]
pub(crate) async fn share_leave(state: State<'_, AppState>, share: String) -> Reply<()> {
    let (vault, path) = (Arc::clone(&state.vault), state.sync_path.clone());
    exclusive(&state, move || keel_sync::leave(&vault, &path, &share))
        .await?
        .map_err(text)
}

/// Best effort, in the background: a slow or absent server never delays a session.
pub(crate) fn record(state: &AppState, host: String, address: String, username: String) {
    let (vault, path) = (Arc::clone(&state.vault), state.sync_path.clone());
    let syncing = Arc::clone(&state.syncing);
    tauri::async_runtime::spawn_blocking(move || {
        // Only signing in needs the turn: a slow upload must not hold up sync.
        let recorder = {
            let _turn = syncing.blocking_lock();
            keel_sync::recorder(&vault, &path)
        };
        let activity = Activity {
            at: 0,
            host,
            address,
            username,
            device: std::env::consts::OS.into(),
        };
        // Deliberately ignored: losing a log entry must not disturb the user.
        if let Ok(Some(recorder)) = recorder {
            let _ = recorder.record(activity);
        }
    });
}
