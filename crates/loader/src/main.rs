//! WattToolkit-Lite entry point (native Win32 UI).
//!
//! The binary is built as a GUI application (see `windows_subsystem` below) so
//! launching it never opens a console window. Diagnostics go to
//! `%LOCALAPPDATA%\WattToolkit-Lite\logs\app.log` via env_logger.
//!
//! Logging and the recoloured icon are shared with the browser UI's entry point
//! (`crates/loader-web`); the native Win32 window lives in `wtlite-ui-native`.

// Hide the console window in release builds; debug builds keep it for output.
#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

fn main() {
    wtlite_ui_common::boot::init_logging();
    let Some(icon) = wtlite_ui_common::boot::load_icon() else {
        log::error!("application icon could not be loaded");
        return;
    };
    if let Err(e) = wtlite_ui_native::run(icon) {
        log::error!("UI exited with error: {e}");
    }
}
