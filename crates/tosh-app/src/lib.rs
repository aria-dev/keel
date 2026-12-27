//! The application shared by every platform. The shells under `apps/` only
//! supply configuration and call [`run`].

#[cfg(target_os = "macos")]
mod menu;
mod access;
mod sessions;
#[cfg(target_os = "macos")]
mod sign_in_window;
mod sync;
mod vault;

use std::path::PathBuf;
use std::sync::Arc;

use tauri::Manager;
use tauri::webview::PageLoadEvent;

pub(crate) struct AppState {
    pub vault: Arc<vault::VaultSlot>,
    pub sessions: sessions::Sessions,
    pub vault_path: PathBuf,
    pub sync_path: PathBuf,
    /// Held during anything that may replace the sign-in token.
    pub syncing: Arc<tokio::sync::Mutex<()>>,
    /// A browser sign-in not yet used to set up sync.
    pub signed_in: Arc<std::sync::Mutex<Option<tosh_sync::Session>>>,
    pub sign_in_cancelled: Arc<std::sync::atomic::AtomicBool>,
    pub access: access::Failures,
}

pub fn run(context: tauri::Context) {
    let builder = tauri::Builder::default();
    #[cfg(target_os = "macos")]
    let builder = builder.menu(menu::build).on_menu_event(menu::on_event);
    builder
        .on_page_load(|webview, payload| {
            // A reloaded page has lost its terminals, so their sessions are ended.
            // The state is not there yet when the first page starts to load.
            if payload.event() == PageLoadEvent::Started
                && let Some(state) = webview.try_state::<AppState>()
            {
                let sessions = state.sessions.clone();
                tauri::async_runtime::spawn(async move { sessions.close_all().await });
            }
        })
        .setup(|app| {
            let dir = data_dir(app.handle())?;
            std::fs::create_dir_all(&dir)?;
            app.manage(AppState {
                vault: Default::default(),
                sessions: Default::default(),
                vault_path: dir.join("vault.json"),
                sync_path: dir.join("sync.json"),
                syncing: Default::default(),
                signed_in: Default::default(),
                sign_in_cancelled: Default::default(),
                access: Default::default(),
            });
            Ok(())
        })
        .invoke_handler(tauri::generate_handler![
            vault::vault_status,
            vault::vault_create,
            vault::vault_unlock,
            vault::vault_recover,
            vault::vault_lock,
            vault::get_tree,
            vault::save_project,
            vault::delete_project,
            vault::save_folder,
            vault::delete_folder,
            vault::save_host,
            vault::delete_host,
            vault::move_host,
            vault::move_folder,
            vault::import_ssh_config,
            vault::generate_key,
            vault::import_key,
            vault::delete_key,
            vault::save_snippet,
            vault::delete_snippet,
            vault::forget_host_key,
            sessions::ssh_connect,
            sessions::ssh_write,
            sessions::ssh_ack,
            sessions::ssh_resize,
            sessions::ssh_close,
            sync::sync_status,
            sync::sync_connect,
            sync::sync_now,
            sync::sync_disconnect,
            sync::sync_restore,
            sync::sync_has_vault,
            sync::sync_sign_out,
            sync::sync_account,
            sync::sync_erase_server,
            sync::erase_device,
            sync::sync_sign_in,
            sync::sync_sign_in_cancel,
            access::access_apply,
            access::access_preview,
            sync::share_invite,
            sync::share_redeem,
            sync::share_codes,
            sync::share_code_cancel,
            sync::share_members,
            sync::share_remove,
            sync::share_accept,
            sync::share_decline,
            sync::share_leave,
            vault::share_reset,
            vault::share_allow,
        ])
        .run(context)
        .expect("failed to start Tosh");
}

fn data_dir(app: &tauri::AppHandle) -> tauri::Result<PathBuf> {
    // Debug builds can use a throwaway directory so testing never touches real data.
    #[cfg(debug_assertions)]
    if let Some(dir) = std::env::var_os("TOSH_DATA_DIR") {
        return Ok(dir.into());
    }
    app.path().app_data_dir()
}
