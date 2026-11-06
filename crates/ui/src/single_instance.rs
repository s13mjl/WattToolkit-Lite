//! One process per executable plus its command channel, mirroring the original's
//! `Startup.SingleInstancePipeline`: a second launch forwards a command to the
//! first instance over a named pipe and exits. The pipe carries the same lines
//! the original sends - `show`, `shutdown`, `proxy on|off|toggle` - and the
//! first instance dispatches them on its UI thread through a private message.

use std::hash::{Hash, Hasher};

use windows_sys::Win32::Foundation::{
    CloseHandle, GetLastError, SetLastError, ERROR_ALREADY_EXISTS, ERROR_PIPE_CONNECTED,
    GENERIC_WRITE, HANDLE, HWND, INVALID_HANDLE_VALUE,
};
use windows_sys::Win32::Storage::FileSystem::{
    CreateFileW, ReadFile, WriteFile, FILE_ATTRIBUTE_NORMAL, OPEN_EXISTING,
};
use windows_sys::Win32::System::Pipes::{
    ConnectNamedPipe, CreateNamedPipeW, DisconnectNamedPipe, WaitNamedPipeW, PIPE_READMODE_BYTE,
    PIPE_REJECT_REMOTE_CLIENTS, PIPE_TYPE_BYTE, PIPE_WAIT,
};
use windows_sys::Win32::System::Threading::CreateMutexW;
use windows_sys::Win32::UI::WindowsAndMessaging::PostMessageW;

/// Commands carried by `WM_APP_PIPE_COMMAND`'s `wparam`.
pub const CMD_SHOW: usize = 1;
pub const CMD_SHUTDOWN: usize = 2;
pub const CMD_PROXY_ON: usize = 3;
pub const CMD_PROXY_OFF: usize = 4;
pub const CMD_PROXY_TOGGLE: usize = 5;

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
fn instance_key() -> u32 {
    let mut hasher = std::collections::hash_map::DefaultHasher::new();
    std::env::current_exe()
        .unwrap_or_default()
        .to_string_lossy()
        .hash(&mut hasher);
    hasher.finish() as u32
}

fn mutex_name() -> String {
    format!("Local\\WattToolkit-Lite_{:08X}", instance_key())
}

fn pipe_name() -> String {
    // The suffix lets tests give each server a private name; production never
    // sets it (`WTLITE_INSTANCE_SUFFIX`).
    let suffix = std::env::var("WTLITE_INSTANCE_SUFFIX").unwrap_or_default();
    format!(
        "\\\\.\\pipe\\WattToolkit-Lite_{:08X}{}",
        instance_key(),
        suffix
    )
}

/// `Some` for the first instance; `None` when another one already owns the name
/// (its pipe server answers the forwarded command).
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

fn command_id(line: &str) -> Option<usize> {
    match line {
        "show" => Some(CMD_SHOW),
        "shutdown" => Some(CMD_SHUTDOWN),
        "proxy on" => Some(CMD_PROXY_ON),
        "proxy off" => Some(CMD_PROXY_OFF),
        "proxy toggle" => Some(CMD_PROXY_TOGGLE),
        _ => None,
    }
}

/// The pipe server of the first instance (`RunSingleInstancePipeServer`): one
/// line per connection, posted to the UI thread as `WM_APP_PIPE_COMMAND`.
pub fn start_server(hwnd: HWND) {
    // A raw window handle is only used as an integer destination for the posted
    // message; the UI thread owns the window for the whole process lifetime.
    let hwnd = hwnd as isize;
    std::thread::spawn(move || {
        let name = crate::win32::wide(&pipe_name());
        loop {
            // `PIPE_ACCESS_INBOUND` is 0x1; the constant is not exported by this
            // binding. Five instances match the original's server.
            let pipe = unsafe {
                CreateNamedPipeW(
                    name.as_ptr(),
                    0x0000_0001,
                    PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT | PIPE_REJECT_REMOTE_CLIENTS,
                    5,
                    0,
                    0,
                    0,
                    std::ptr::null(),
                )
            };
            if pipe == INVALID_HANDLE_VALUE {
                log::error!("single-instance pipe could not be created");
                return;
            }
            let connected = unsafe { ConnectNamedPipe(pipe, std::ptr::null_mut()) } != 0
                || unsafe { GetLastError() } == ERROR_PIPE_CONNECTED;
            if connected {
                let mut buf = [0u8; 64];
                let mut read = 0u32;
                let ok = unsafe {
                    ReadFile(
                        pipe,
                        buf.as_mut_ptr(),
                        buf.len() as u32,
                        &mut read,
                        std::ptr::null_mut(),
                    )
                } != 0;
                if ok && read > 0 {
                    let text = String::from_utf8_lossy(&buf[..read as usize]);
                    if let Some(cmd) = command_id(text.trim()) {
                        unsafe { PostMessageW(hwnd as HWND, super::WM_APP_PIPE_COMMAND, cmd, 0) };
                    }
                }
                unsafe { DisconnectNamedPipe(pipe) };
            }
            unsafe { CloseHandle(pipe) };
        }
    });
}

/// Send one command line to the running instance
/// (`SingleInstancePipeline.SendMessage`). The server may still be starting, so
/// wait up to the original's 7.7 s connect budget.
pub fn send_command(command: &str) -> bool {
    let name = crate::win32::wide(&pipe_name());
    let deadline = std::time::Instant::now() + std::time::Duration::from_millis(7700);
    let handle = loop {
        let handle = unsafe {
            CreateFileW(
                name.as_ptr(),
                GENERIC_WRITE,
                0,
                std::ptr::null(),
                OPEN_EXISTING,
                FILE_ATTRIBUTE_NORMAL,
                std::ptr::null_mut(),
            )
        };
        if handle != INVALID_HANDLE_VALUE {
            break handle;
        }
        if std::time::Instant::now() >= deadline {
            return false;
        }
        // `WaitNamedPipeW` only waits for an instance of a server that already
        // created its pipe; a server still starting up returns immediately, so
        // the short sleep also paces that case.
        unsafe { WaitNamedPipeW(name.as_ptr(), 250) };
        std::thread::sleep(std::time::Duration::from_millis(10));
    };
    let mut line = command.to_string();
    line.push('\n');
    let mut written = 0u32;
    let ok = unsafe {
        WriteFile(
            handle,
            line.as_ptr(),
            line.len() as u32,
            &mut written,
            std::ptr::null_mut(),
        )
    } != 0;
    unsafe { CloseHandle(handle) };
    ok && written as usize == line.len()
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

    /// Both pipe tests serve a window and a server; the harness runs them in
    /// parallel, so they share one lock and each takes a private pipe name
    /// (`WTLITE_INSTANCE_SUFFIX`), or one test's client could reach the other
    /// test's server.
    fn private_pipe(name: &str) -> std::sync::MutexGuard<'static, ()> {
        static LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());
        let guard = LOCK.lock().unwrap_or_else(|poisoned| poisoned.into_inner());
        std::env::set_var("WTLITE_INSTANCE_SUFFIX", format!("_{name}"));
        guard
    }

    /// The pipe itself works: a line written by the client reaches the server
    /// thread and comes back as `WM_APP_PIPE_COMMAND` on the window.
    #[test]
    fn a_sent_command_reaches_the_server() {
        let _lock = private_pipe("in_process");
        use windows_sys::Win32::UI::WindowsAndMessaging::{
            CreateWindowExW, DefWindowProcW, PeekMessageW, HWND_MESSAGE, MSG, PM_REMOVE,
        };

        unsafe extern "system" fn proc_(
            hwnd: HWND,
            msg: u32,
            wparam: usize,
            lparam: isize,
        ) -> isize {
            if msg == super::super::WM_APP_PIPE_COMMAND {
                return 0;
            }
            DefWindowProcW(hwnd, msg, wparam, lparam)
        }

        unsafe {
            let class = crate::win32::wide("WtlitePipeTest");
            assert!(crate::win32::register_class(
                class.as_ptr(),
                Some(proc_),
                std::ptr::null_mut(),
                std::ptr::null_mut()
            ));
            let hwnd = CreateWindowExW(
                0,
                class.as_ptr(),
                std::ptr::null(),
                0,
                0,
                0,
                0,
                0,
                HWND_MESSAGE,
                std::ptr::null_mut(),
                crate::win32::hinstance(),
                std::ptr::null(),
            );
            assert!(!hwnd.is_null(), "message-only window");
            start_server(hwnd);
            assert!(
                send_command("proxy toggle"),
                "the client must reach the server"
            );
            let mut msg: MSG = std::mem::zeroed();
            let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
            let mut got = 0usize;
            while std::time::Instant::now() < deadline && got == 0 {
                while PeekMessageW(&mut msg, std::ptr::null_mut(), 0, 0, PM_REMOVE) != 0 {
                    if msg.message == super::super::WM_APP_PIPE_COMMAND {
                        got = msg.wParam;
                    }
                }
                if got == 0 {
                    std::thread::sleep(std::time::Duration::from_millis(10));
                }
            }
            assert_eq!(got, CMD_PROXY_TOGGLE);
        }
    }

    /// The channel across two real processes: this process serves the pipe, a
    /// second copy of this test binary writes the line, and the command arrives
    /// on the message-only window.
    #[test]
    fn a_second_process_can_deliver_a_command() {
        let _lock = private_pipe("cross_process");
        use windows_sys::Win32::UI::WindowsAndMessaging::{
            CreateWindowExW, DefWindowProcW, PeekMessageW, HWND_MESSAGE, MSG, PM_REMOVE,
        };

        unsafe extern "system" fn proc_(
            hwnd: HWND,
            msg: u32,
            wparam: usize,
            lparam: isize,
        ) -> isize {
            if msg == super::super::WM_APP_PIPE_COMMAND {
                return 0;
            }
            DefWindowProcW(hwnd, msg, wparam, lparam)
        }

        unsafe {
            let class = crate::win32::wide("WtlitePipeProcTest");
            assert!(crate::win32::register_class(
                class.as_ptr(),
                Some(proc_),
                std::ptr::null_mut(),
                std::ptr::null_mut()
            ));
            let hwnd = CreateWindowExW(
                0,
                class.as_ptr(),
                std::ptr::null(),
                0,
                0,
                0,
                0,
                0,
                HWND_MESSAGE,
                std::ptr::null_mut(),
                crate::win32::hinstance(),
                std::ptr::null(),
            );
            assert!(!hwnd.is_null(), "message-only window");
            start_server(hwnd);

            let status = std::process::Command::new(std::env::current_exe().unwrap())
                .args([
                    "--exact",
                    "single_instance::tests::pipe_client_helper",
                    "--ignored",
                    "--nocapture",
                    "--test-threads=1",
                ])
                .env("WTLITE_PIPE_COMMAND", "proxy on")
                .status()
                .expect("spawn the helper process");
            assert!(status.success(), "the helper process must deliver the line");

            let mut msg: MSG = std::mem::zeroed();
            let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
            let mut got = 0usize;
            while std::time::Instant::now() < deadline && got == 0 {
                while PeekMessageW(&mut msg, std::ptr::null_mut(), 0, 0, PM_REMOVE) != 0 {
                    if msg.message == super::super::WM_APP_PIPE_COMMAND {
                        got = msg.wParam;
                    }
                }
                if got == 0 {
                    std::thread::sleep(std::time::Duration::from_millis(10));
                }
            }
            assert_eq!(got, CMD_PROXY_ON);
        }
    }

    /// The child side of `a_second_process_can_deliver_a_command`. Without the
    /// environment variable a direct `--ignored` run does nothing.
    #[test]
    #[ignore]
    fn pipe_client_helper() {
        let Ok(command) = std::env::var("WTLITE_PIPE_COMMAND") else {
            return;
        };
        assert!(send_command(&command), "sending `{command}` must succeed");
    }

    /// The pipe carries the same lines the original's command parser produces.
    #[test]
    fn the_pipe_lines_are_the_originals_commands() {
        assert_eq!(command_id("show"), Some(CMD_SHOW));
        assert_eq!(command_id("shutdown"), Some(CMD_SHUTDOWN));
        assert_eq!(command_id("proxy on"), Some(CMD_PROXY_ON));
        assert_eq!(command_id("proxy off"), Some(CMD_PROXY_OFF));
        assert_eq!(command_id("proxy toggle"), Some(CMD_PROXY_TOGGLE));
        assert_eq!(command_id("proxy"), None);
        assert_eq!(command_id(""), None);
    }
}
