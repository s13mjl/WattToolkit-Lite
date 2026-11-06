//! One process per executable, mirroring the original's single-instance pipe
//! (`Startup.SingleInstancePipeline`): a second launch forwards a command to the
//! first instance and exits. The "show" command is reproduced here - the first
//! instance is discovered by a named mutex over the executable path and asked to
//! restore its window through a private message. `-clt proxy ...` / `-clt
//! shutdown` have no command channel yet (the original sends them over the pipe).

use std::hash::{Hash, Hasher};

use windows_sys::Win32::Foundation::{
    CloseHandle, GetLastError, SetLastError, ERROR_ALREADY_EXISTS, HANDLE,
};
use windows_sys::Win32::System::Threading::CreateMutexW;
use windows_sys::Win32::UI::WindowsAndMessaging::{
    FindWindowW, IsIconic, PostMessageW, SetForegroundWindow, ShowWindow, SW_RESTORE, SW_SHOW,
};

/// Held for the whole process lifetime; the OS releases it at exit even when the
/// guard is leaked by `std::process::exit`.
pub struct Guard(HANDLE);

impl Drop for Guard {
    fn drop(&mut self) {
        unsafe { CloseHandle(self.0) };
    }
}

/// `Local\` scopes the name to the session, and the path hash keeps two installs
/// of the program independent - the original includes a CRC32 of the process
/// path in its pipe name for the same reason.
fn mutex_name() -> String {
    let mut hasher = std::collections::hash_map::DefaultHasher::new();
    std::env::current_exe()
        .unwrap_or_default()
        .to_string_lossy()
        .hash(&mut hasher);
    format!("Local\\WattToolkit-Lite_{:08X}", hasher.finish() as u32)
}

/// `Some` for the first instance; `None` when another one already owns the name
/// (it has been asked to show its window by [`show_existing`]).
pub fn acquire() -> Option<Guard> {
    let name = crate::win32::wide(&mutex_name());
    // The "already exists" signal is the last-error value of this call alone.
    unsafe { SetLastError(0) };
    let handle = unsafe { CreateMutexW(std::ptr::null(), 0, name.as_ptr()) };
    if handle.is_null() {
        // Without a mutex the program still works; behave like the first instance.
        return Some(Guard(handle));
    }
    if unsafe { GetLastError() } == ERROR_ALREADY_EXISTS {
        unsafe { CloseHandle(handle) };
        return None;
    }
    Some(Guard(handle))
}

/// Send the original's `key_show` to the running instance. Right after the first
/// launch its window may not exist yet, so poll briefly.
pub fn show_existing() {
    let class = crate::win32::wide("WtliteMain");
    // 7.7 s is the original's pipe connect timeout; the first instance may still
    // be fetching its manifest when this runs.
    for _ in 0..154 {
        let hwnd = unsafe { FindWindowW(class.as_ptr(), std::ptr::null()) };
        if !hwnd.is_null() {
            unsafe {
                if IsIconic(hwnd) != 0 {
                    ShowWindow(hwnd, SW_RESTORE);
                }
                ShowWindow(hwnd, SW_SHOW);
                SetForegroundWindow(hwnd);
                PostMessageW(hwnd, super::WM_APP_SHOW_INSTANCE, 0, 0);
            }
            return;
        }
        std::thread::sleep(std::time::Duration::from_millis(50));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A second acquisition in the same process sees the name taken, which is
    /// exactly what a second launch runs into.
    #[test]
    fn a_second_guard_is_refused() {
        let first = acquire();
        assert!(first.is_some(), "the first acquisition owns the name");
        assert!(acquire().is_none(), "the second must not become an owner");
        drop(first);
        assert!(acquire().is_some(), "after release the name is free again");
    }
}
