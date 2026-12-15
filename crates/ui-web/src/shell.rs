//! Work handed to other programs: the UI in the browser, a folder in Explorer,
//! the hosts file in a text editor.

use crate::win32;

/// Open the web UI in the default browser.
pub fn open_url(url: &str) -> bool {
    unsafe { win32::shell_open(url) }
}

/// Open a folder (or a file with its default app).
pub fn open_path(path: &str) -> bool {
    unsafe { win32::shell_open(path) }
}

/// Mirrors the original `OpenFileByTextReader`: VS Code from Program Files
/// (x64, then x86), falling back to Notepad. Opening an extensionless file with
/// ShellExecute would otherwise make Windows show the "choose an app" dialog.
pub fn open_hosts_editor() {
    let path = wtlite_core::hosts::hosts_file_path();
    let mut editors = Vec::new();
    for env in ["ProgramFiles", "ProgramFiles(x86)"] {
        if let Some(dir) = std::env::var_os(env) {
            editors.push(
                std::path::PathBuf::from(dir)
                    .join("Microsoft VS Code")
                    .join("Code.exe"),
            );
        }
    }
    editors.push(std::path::PathBuf::from("notepad.exe"));
    for editor in editors {
        if !editor.is_absolute() || editor.exists() {
            if std::process::Command::new(&editor)
                .arg(&path)
                .spawn()
                .is_ok()
            {
                return;
            }
        }
    }
    if !open_path(&path.to_string_lossy()) {
        log::warn!("failed to open hosts file {path:?}");
    }
}

/// Mirrors the original `OpenFileDir` (`OpenFolder(hosts path)`), which selects
/// the hosts file in Explorer.
pub fn reveal_hosts() {
    let path = wtlite_core::hosts::hosts_file_path();
    if std::process::Command::new("explorer.exe")
        .arg(format!("/select,{}", path.display()))
        .spawn()
        .is_err()
    {
        if let Some(dir) = path.parent() {
            let _ = open_path(&dir.to_string_lossy());
        }
    }
}
