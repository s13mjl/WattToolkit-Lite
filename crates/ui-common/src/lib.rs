//! Code both UIs share: the command line and single-instance pipe, the tray
//! icon, the acceleration-tree and traffic helpers, the Win32 calls every
//! window needs, and the startup work (logging and the recoloured icon).
//!
//! Nothing here draws anything: the native Win32 window lives in
//! `wtlite-ui-native`, the browser UI in `wtlite-ui-web`.

#![cfg(windows)]

pub mod boot;
pub mod cli;
pub mod single_instance;
pub mod state;
pub mod tray;
pub mod win32;

/// A command arrived over the single-instance pipe (`show` / `shutdown` /
/// `proxy …`); `wparam` carries the `single_instance::CMD_*` id. Both UIs
/// dispatch it on the thread that owns their window.
pub const WM_APP_PIPE_COMMAND: u32 = windows_sys::Win32::UI::WindowsAndMessaging::WM_APP + 5;

/// The application icon, as RGBA pixels, handed to whichever UI `run` starts.
pub struct IconData {
    pub rgba: Vec<u8>,
    pub width: u32,
    pub height: u32,
}
