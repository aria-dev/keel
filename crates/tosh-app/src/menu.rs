//! The macOS menu bar. Tauri's default binds ⌘W to "Close Window", which would
//! take every session with it, so ⌘W is given to "Close Tab" instead.

use tauri::menu::{Menu, MenuBuilder, MenuEvent, MenuItemBuilder, SubmenuBuilder};
use tauri::{AppHandle, Emitter, Runtime};

const CLOSE_TAB: &str = "close-tab";

pub fn build<R: Runtime>(app: &AppHandle<R>) -> tauri::Result<Menu<R>> {
    let tosh = SubmenuBuilder::new(app, "Tosh")
        .about(None)
        .separator()
        .services()
        .separator()
        .hide()
        .hide_others()
        .show_all()
        .separator()
        .quit()
        .build()?;
    let close_tab = MenuItemBuilder::with_id(CLOSE_TAB, "Close Tab")
        .accelerator("Cmd+W")
        .build(app)?;
    let file = SubmenuBuilder::new(app, "File").item(&close_tab).build()?;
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
    let window = SubmenuBuilder::new(app, "Window")
        .minimize()
        .maximize()
        .fullscreen()
        .build()?;
    MenuBuilder::new(app).items(&[&tosh, &file, &edit, &window]).build()
}

pub fn on_event<R: Runtime>(app: &AppHandle<R>, event: MenuEvent) {
    if event.id() == CLOSE_TAB {
        // Nothing useful to do if the window is already gone.
        let _ = app.emit(CLOSE_TAB, ());
    }
}
