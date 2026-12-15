//! WattToolkit-Lite entry point (browser UI).
//!
//! The binary is built as a GUI application (see `windows_subsystem` below) so
//! launching it never opens a console window. Diagnostics go to
//! `%LOCALAPPDATA%\WattToolkit-Lite\logs\app.log` via env_logger.
//!
//! Logging and the recoloured icon are shared with the native UI's entry point
//! (`crates/loader`); the tray shell and the loopback server that serves the
//! page live in `wtlite-ui-web`.

// Hide the console window in release builds; debug builds keep it for output.
#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

fn main() {
    wtlite_ui_common::boot::init_logging();
    let Some(icon) = wtlite_ui_common::boot::load_icon() else {
        log::error!("application icon could not be loaded");
        return;
    };
    if let Err(e) = wtlite_ui_web::run(icon) {
        log::error!("UI exited with error: {e}");
    }
}
