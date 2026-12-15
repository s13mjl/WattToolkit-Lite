//! The shell around the browser UI.
//!
//! The program starts without a window: a hidden window owns the tray icon and
//! receives the tray and single-instance messages, a loopback server (`web`)
//! serves the page and answers its calls, and a 300 ms ticker keeps the app
//! state moving. Everything the user sees is the page in the browser, so
//! closing it leaves the process - and the acceleration - running.

#![cfg(windows)]

mod app;
mod shell;
mod web;
mod win32;

// Shared with the native UI (`wtlite-ui-native`); re-exported at the crate root
// so the modules here keep addressing them as `crate::state`, `crate::tray`, …
pub use wtlite_ui_common::{cli, single_instance, state, tray, IconData};

use std::cell::RefCell;
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::{Duration, Instant};

use windows_sys::Win32::Foundation::{HWND, LPARAM, LRESULT, WPARAM};
use windows_sys::Win32::UI::WindowsAndMessaging as wm;

use app::App;

/// The page's title, which is also what identifies the browser window that
/// already shows it.
const UI_TITLE: &str = "WattToolkit-Lite";
const SHELL_CLASS: windows_sys::core::PCWSTR = windows_sys::core::w!("WtliteShell");

use wtlite_ui_common::WM_APP_PIPE_COMMAND;
/// The settings page asked for a tray icon change. Only the thread that owns
/// the tray can carry it out, so the ticker hands the request over.
const WM_APP_TRAY_PREF: u32 = wm::WM_APP + 6;

/// The old UI's 300 ms timer, now a thread.
const TICK: Duration = Duration::from_millis(300);
/// A double-click on the tray delivers `WM_LBUTTONUP`, `WM_LBUTTONDBLCLK` and
/// another `WM_LBUTTONUP`; only the first of them may open a tab.
const DOUBLE_CLICK: Duration = Duration::from_millis(700);

struct Shell {
    app: Arc<Mutex<App>>,
    /// The address of this run's page, token included.
    url: String,
    last_open: Option<Instant>,
}

thread_local! {
    /// Window messages are dispatched on the thread that created the window,
    /// so the shell's state lives there and nowhere else.
    static SHELL: RefCell<Option<Shell>> = const { RefCell::new(None) };
}

fn lock(app: &Mutex<App>) -> MutexGuard<'_, App> {
    app.lock().unwrap_or_else(|poisoned| poisoned.into_inner())
}

fn with_app<R>(f: impl FnOnce(&mut App) -> R) -> Option<R> {
    SHELL.with(|cell| {
        let guard = cell.try_borrow_mut().ok()?;
        let shell = guard.as_ref()?;
        let mut app = lock(&shell.app);
        Some(f(&mut app))
    })
}

/// Show the UI: bring forward the browser window that already has the page,
/// and open a new one when there is none.
fn open_ui() {
    let Some(url) = SHELL.with(|cell| {
        let mut guard = cell.try_borrow_mut().ok()?;
        let shell = guard.as_mut()?;
        if shell
            .last_open
            .is_some_and(|at| at.elapsed() < DOUBLE_CLICK)
        {
            return None;
        }
        shell.last_open = Some(Instant::now());
        Some(shell.url.clone())
    }) else {
        return;
    };
    // Nothing above holds the shell borrowed: `ShellExecuteW` may pump messages,
    // and a tray click arriving meanwhile must not find it taken.
    if !unsafe { win32::focus_window_with_title(UI_TITLE) } && !shell::open_url(&url) {
        log::error!("the browser did not accept the UI address");
    }
}

fn request_exit(hwnd: HWND) {
    with_app(|app| app.proxy.stop());
    unsafe {
        tray::cleanup();
        wm::DestroyWindow(hwnd);
    }
    log::info!("exiting");
}

fn spawn_ticker(hwnd: HWND, app: Arc<Mutex<App>>) {
    let hwnd = hwnd as isize;
    std::thread::spawn(move || loop {
        std::thread::sleep(TICK);
        let mut app = lock(&app);
        app.tick();
        if app.tray_pref_request.is_some() {
            unsafe { wm::PostMessageW(hwnd as HWND, WM_APP_TRAY_PREF, 0, 0) };
        }
    });
}

unsafe extern "system" fn shell_proc(
    hwnd: HWND,
    msg: u32,
    wparam: WPARAM,
    lparam: LPARAM,
) -> LRESULT {
    match msg {
        win32::WM_APP_TRAY => {
            let event = (lparam as u32) & 0xffff;
            if event == wm::WM_LBUTTONUP || event == wm::WM_LBUTTONDBLCLK {
                open_ui();
            } else if event == wm::WM_RBUTTONUP {
                match tray::show_menu() {
                    tray::TRAY_SHOW => open_ui(),
                    tray::TRAY_EXIT => request_exit(hwnd),
                    _ => {}
                }
            }
            0
        }
        WM_APP_PIPE_COMMAND => {
            match wparam as usize {
                single_instance::CMD_SHOW => open_ui(),
                single_instance::CMD_SHUTDOWN => request_exit(hwnd),
                single_instance::CMD_PROXY_ON => {
                    with_app(|app| app.start_accel());
                }
                single_instance::CMD_PROXY_OFF => {
                    with_app(|app| app.stop_accel());
                }
                single_instance::CMD_PROXY_TOGGLE => {
                    with_app(|app| app.toggle_accel());
                }
                _ => {}
            }
            0
        }
        WM_APP_TRAY_PREF => {
            with_app(|app| {
                if let Some(want) = app.take_tray_pref_request() {
                    let actual = tray::set_enabled(want);
                    app.apply_tray_result(want, actual);
                }
            });
            0
        }
        wm::WM_ENDSESSION => {
            // A logoff or shutdown never sends WM_CLOSE, so without this the
            // process is killed with the acceleration still applied: a hosts
            // block left pointing at a listener that is gone, a stale system
            // proxy or PAC entry. Stop the proxy (it restores those per mode)
            // before the session ends. `wparam` is 0 when a shutdown was
            // cancelled, and then nothing must be torn down.
            if wparam != 0 {
                with_app(|app| app.proxy.stop());
                tray::cleanup();
            }
            0
        }
        // The window is never shown, so nothing but a stray sender can ask to
        // close it; the tray's 退出 is the way out, and the acceleration has to
        // survive anything else.
        wm::WM_CLOSE => 0,
        wm::WM_DESTROY => {
            tray::cleanup();
            wm::PostQuitMessage(0);
            0
        }
        _ => {
            let taskbar_created = tray::taskbar_created_message();
            if taskbar_created != 0 && msg == taskbar_created {
                // Explorer restarted, or the shell was not ready for the first
                // add: whichever it was, the page has to be told whether the
                // icon is really on screen now.
                let enabled = tray::readd_if_enabled();
                with_app(|app| app.tray_enabled = enabled);
                0
            } else {
                wm::DefWindowProcW(hwnd, msg, wparam, lparam)
            }
        }
    }
}

pub fn run(icon: IconData) -> Result<(), String> {
    // `-clt` subcommands mirror `Startup.Commands`: `c` (plain client start),
    // `proxy on|off|toggle` and `shutdown`. A second launch forwards its command
    // to the first instance over the pipe (`show` when it has none) and exits,
    // which is also how the UI is reopened while the tray icon is switched off.
    let args: Vec<String> = std::env::args().skip(1).collect();
    let cli = cli::Cli::parse(&args);
    let Some(_instance) = single_instance::acquire() else {
        let line = cli.pipe_line();
        if !single_instance::send_command(line) {
            log::warn!("single-instance command `{line}` was not delivered");
        }
        return Ok(());
    };
    if cli.shutdown {
        // `-clt shutdown` only addresses an existing instance; nothing to end.
        return Ok(());
    }

    unsafe {
        // The window is never shown, so the tray icon is the only one that has
        // to exist; the class borrows it for its own.
        let tray_icon = win32::make_hicon(&icon.rgba, icon.width, icon.height, 32)
            .ok_or("CreateIconIndirect(tray) failed")?;
        if !win32::register_class(SHELL_CLASS, Some(shell_proc), tray_icon, tray_icon) {
            win32::destroy_icon(tray_icon);
            return Err("RegisterClassExW(WtliteShell) failed".into());
        }
        let title = win32::wide(UI_TITLE);
        // Hidden, and not a message-only window: `TaskbarCreated` is a
        // broadcast, and a message-only window never receives one.
        let hwnd = wm::CreateWindowExW(
            0,
            SHELL_CLASS,
            title.as_ptr(),
            wm::WS_OVERLAPPED,
            0,
            0,
            0,
            0,
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            win32::hinstance(),
            std::ptr::null(),
        );
        if hwnd.is_null() {
            win32::destroy_icon(tray_icon);
            return Err("CreateWindowExW(WtliteShell) failed".into());
        }

        let app = Arc::new(Mutex::new(App::new()));
        let web = match web::start(app.clone()) {
            Ok(web) => web,
            Err(e) => {
                win32::destroy_icon(tray_icon);
                wm::DestroyWindow(hwnd);
                return Err(e);
            }
        };
        SHELL.with(|cell| {
            *cell.borrow_mut() = Some(Shell {
                app: app.clone(),
                url: web.url(),
                last_open: None,
            })
        });

        let want_tray = with_app(|a| a.settings.general.tray_icon).unwrap_or(true);
        let tray_enabled = tray::init(hwnd, tray_icon, want_tray, "打开界面");
        with_app(|a| a.tray_enabled = tray_enabled);

        // The pipe server answers later launches; it must exist before the tray
        // can be clicked so a `-clt proxy` that raced the startup also lands.
        single_instance::start_server(hwnd);
        // `-clt proxy …` (or `ProgramStartupRunProxy` without a command):
        // `ProxyService.Initialize` starts the proxy right after the manifest.
        match cli.proxy {
            Some("proxy on") => {
                with_app(|a| a.start_accel());
            }
            Some("proxy off") => {
                with_app(|a| a.stop_accel());
            }
            Some("proxy toggle") => {
                with_app(|a| a.toggle_accel());
            }
            _ => {
                if with_app(|a| a.settings.proxy.program_startup_run_proxy).unwrap_or(false) {
                    with_app(|a| a.start_accel());
                }
            }
        }
        spawn_ticker(hwnd, app);

        let mut msg: wm::MSG = std::mem::zeroed();
        loop {
            let r = wm::GetMessageW(&mut msg, std::ptr::null_mut(), 0, 0);
            if r == 0 {
                break;
            }
            if r == -1 {
                log::error!("GetMessageW failed");
                break;
            }
            wm::TranslateMessage(&msg);
            wm::DispatchMessageW(&msg);
        }

        tray::cleanup();
        SHELL.with(|cell| cell.borrow_mut().take());
        win32::destroy_icon(tray_icon);
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The server thread and the ticker thread share the app behind a mutex,
    /// which only compiles while `App` can cross a thread boundary.
    #[test]
    fn the_app_can_be_shared_with_the_threads() {
        fn assert_send<T: Send>() {}
        assert_send::<App>();
    }
}
