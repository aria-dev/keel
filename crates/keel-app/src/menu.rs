//! The macOS menu bar. Tauri's default binds ⌘W to "Close Window", which would
//! take every session with it, so ⌘W is given to "Close Tab" instead.
//!
//! Items of our own are passed to the UI by id as a `menu` event.

use tauri::menu::{
    HELP_SUBMENU_ID, Menu, MenuBuilder, MenuEvent, MenuItem, MenuItemBuilder, SubmenuBuilder, WINDOW_SUBMENU_ID,
};
use tauri::{AppHandle, Emitter, Runtime};

fn item<R: Runtime>(app: &AppHandle<R>, id: &str, text: &str, accelerator: Option<&str>) -> tauri::Result<MenuItem<R>> {
    let builder = MenuItemBuilder::with_id(id, text);
    match accelerator {
        Some(keys) => builder.accelerator(keys),
        None => builder,
    }
    .build(app)
}

pub fn build<R: Runtime>(app: &AppHandle<R>) -> tauri::Result<Menu<R>> {
    let keel = SubmenuBuilder::new(app, "Keel")
        .about(None)
        .separator()
        .item(&item(app, "lock", "Lock", Some("Cmd+L"))?)
        .separator()
        .services()
        .separator()
        .hide()
        .hide_others()
        .show_all()
        .separator()
        .quit()
        .build()?;
    let file = SubmenuBuilder::new(app, "File")
        .item(&item(app, "new-host", "New Host…", Some("Cmd+N"))?)
        .item(&item(app, "new-group", "New Group…", Some("Cmd+Shift+N"))?)
        .item(&item(app, "new-project", "New Project…", None)?)
        .item(&item(app, "new-snippet", "New Snippet…", None)?)
        .item(&item(app, "generate-key", "Generate Key…", None)?)
        .separator()
        .item(&item(app, "import-ssh-config", "Import SSH Config", None)?)
        .separator()
        .item(&item(app, "close-tab", "Close Tab", Some("Cmd+W"))?)
        .build()?;
    // Without these items the clipboard shortcuts do not reach the webview.
    let edit = SubmenuBuilder::new(app, "Edit")
        .undo()
        .redo()
        .separator()
        .cut()
        .copy()
        .paste()
        .select_all()
        .build()?;
    let view = SubmenuBuilder::new(app, "View")
        .item(&item(app, "toggle-sidebar", "Toggle Sidebar", Some("Cmd+B"))?)
        .item(&item(
            app,
            "toggle-snippets",
            "Toggle Snippet Panel",
            Some("Cmd+Shift+S"),
        )?)
        .separator()
        .fullscreen()
        .build()?;
    let go = SubmenuBuilder::new(app, "Go")
        .item(&item(app, "go-hosts", "Hosts", Some("Cmd+1"))?)
        .item(&item(app, "go-keys", "Keys", Some("Cmd+2"))?)
        .item(&item(app, "go-snippets", "Snippets", Some("Cmd+3"))?)
        .item(&item(app, "go-sync", "Sync", Some("Cmd+4"))?)
        .separator()
        .item(&item(app, "previous-tab", "Previous Tab", Some("Cmd+Shift+["))?)
        .item(&item(app, "next-tab", "Next Tab", Some("Cmd+Shift+]"))?)
        .build()?;
    // With these ids macOS adds its window list and the menu search field.
    let window = SubmenuBuilder::with_id(app, WINDOW_SUBMENU_ID, "Window")
        .minimize()
        .maximize()
        .build()?;
    let help = SubmenuBuilder::with_id(app, HELP_SUBMENU_ID, "Help").build()?;
    MenuBuilder::new(app)
        .items(&[&keel, &file, &edit, &view, &go, &window, &help])
        .build()
}

pub fn on_event<R: Runtime>(app: &AppHandle<R>, event: MenuEvent) {
    // Nothing useful to do if the window is already gone.
    let _ = app.emit("menu", event.id().as_ref());
}
