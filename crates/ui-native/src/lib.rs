//! WattToolkit-Lite native Win32 frontend.
//!
//! A single UI thread owns every window, control and GDI object. Background
//! work is limited to the proxy engine (which owns its own runtime) and the
//! transient network-test runtime. No UI framework, GPU context, webview or
//! font file is loaded, which is what keeps the footprint small.

#![cfg(windows)]

mod actions;
mod app;
mod dialogs;
mod ids;
mod pages;
mod toast;
mod types;
mod ui;
mod win32;

// Shared with the browser UI (`wtlite-ui-web`); re-exported at the crate root
// so the modules here keep addressing them as `crate::state`, `crate::tray`, …
pub use wtlite_ui_common::{cli, single_instance, state, tray, IconData};

use std::cell::{Cell, RefCell};
use std::time::{Duration, Instant};

use windows_sys::Win32::Foundation::{HWND, LPARAM, LRESULT, WPARAM};
use windows_sys::Win32::Graphics::Gdi;
use windows_sys::Win32::UI::Controls;
use windows_sys::Win32::UI::WindowsAndMessaging as wm;

use app::App;

const WM_APP_INIT_SYNC: u32 = wm::WM_APP + 3;
use wtlite_ui_common::WM_APP_PIPE_COMMAND;

thread_local! {
    static APP: RefCell<Option<Box<App>>> = const { RefCell::new(None) };
    pub(crate) static DARK_BRUSH: Cell<Gdi::HBRUSH> = const { Cell::new(std::ptr::null_mut()) };
    static LAST_TREE_INPUT: Cell<(usize, Instant, u32)> =
        Cell::new((0, Instant::now(), 0));
}

/// Record that the user operated `hwnd` (a tree): a mouse button went down on it,
/// or space was pressed to toggle the focused box.
///
/// Tree check notifications caused by `TVM_SETITEM` are indistinguishable from
/// user input except for this provenance, so only a notification following real
/// input may move the model. The control also reports check-state changes it
/// makes on its own - initialising its state images on first paint, and opening
/// or closing a collapsed row - and those are not a tick.
///
/// Each press is counted: a quick pair of clicks is two toggles, and a single
/// pending flag made the second one look like a programmatic write, which the
/// handler then reverted - the click that "did not work".
pub(crate) fn note_tree_input(hwnd: HWND) {
    LAST_TREE_INPUT.with(|c| {
        let (last, at, pending) = c.get();
        let pending = if last == hwnd as usize && at.elapsed() < Duration::from_secs(2) {
            pending.saturating_add(1)
        } else {
            1
        };
        c.set((hwnd as usize, Instant::now(), pending));
    });
}

/// Consume one press of the provenance: true once per input, for the check change
/// that input caused.
pub(crate) fn take_tree_input(hwnd: HWND) -> bool {
    LAST_TREE_INPUT.with(|c| {
        let (last, at, pending) = c.get();
        if last == hwnd as usize && at.elapsed() < Duration::from_secs(2) && pending > 0 {
            c.set((last, at, pending - 1));
            true
        } else {
            false
        }
    })
}

pub(crate) fn with_app<R>(f: impl FnOnce(&mut App) -> R) -> Option<R> {
    APP.with(|cell| {
        let mut guard = cell.try_borrow_mut().ok()?;
        let app = guard.as_mut()?;
        Some(f(app))
    })
}

pub(crate) fn drain_actions() {
    for _ in 0..64 {
        let batch = with_app(|a| {
            if a.actions.is_empty() {
                None
            } else {
                Some(std::mem::take(&mut a.actions))
            }
        });
        let Some(Some(batch)) = batch else {
            break;
        };
        for action in batch {
            actions::execute(action);
        }
    }
}

pub(crate) fn hide_to_tray() {
    let Some((main, toast)) = with_app(|a| {
        a.hidden_to_tray = true;
        (a.hwnd, a.ui.toast)
    }) else {
        return;
    };
    unsafe {
        toast::hide(toast);
        dialogs::hide_all();
        wm::ShowWindow(main, wm::SW_HIDE);
    }
    log::info!("window hidden to tray");
}

pub(crate) fn restore_window() {
    let Some((main, toast)) = with_app(|a| {
        a.hidden_to_tray = false;
        (a.hwnd, a.ui.toast)
    }) else {
        return;
    };
    unsafe {
        wm::ShowWindow(main, wm::SW_RESTORE);
        wm::ShowWindow(main, wm::SW_SHOW);
        wm::SetForegroundWindow(main);
        toast::hide(toast);
    }
    unsafe {
        dialogs::show_all();
    }
    with_app(|a| unsafe { a.layout() });
    unsafe { wm::PostMessageW(main, WM_APP_INIT_SYNC, 0, 0) };
    log::info!("window restored from tray");
}

pub(crate) fn request_exit() {
    let proxy = with_app(|a| a.proxy.clone());
    if let Some(proxy) = proxy {
        proxy.stop();
    }
    unsafe {
        tray::cleanup();
    }
    let main = with_app(|a| a.hwnd).unwrap_or(std::ptr::null_mut());
    if !main.is_null() {
        unsafe {
            wm::KillTimer(main, win32::TIMER_UI);
            wm::DestroyWindow(main);
        }
    }
    log::info!("exiting");
}

unsafe fn force_repaint_all(hwnd: HWND) {
    Gdi::RedrawWindow(
        hwnd,
        std::ptr::null(),
        std::ptr::null_mut(),
        Gdi::RDW_INVALIDATE | Gdi::RDW_UPDATENOW | Gdi::RDW_ALLCHILDREN,
    );
}

pub(crate) unsafe fn ctl_color_static(wparam: WPARAM, lparam: LPARAM) -> LRESULT {
    let hdc = wparam as Gdi::HDC;
    let child = lparam as HWND;
    let id = wm::GetDlgCtrlID(child);
    if id == ids::LOGS_EDIT || id == ids::LOGS_BG {
        Gdi::SetTextColor(hdc, win32::rgb(222, 226, 232));
        Gdi::SetBkColor(hdc, win32::rgb(33, 36, 43));
        return DARK_BRUSH.with(|b| b.get()) as LRESULT;
    }
    if id == ids::PLUGINS_DETAIL {
        Gdi::SetTextColor(hdc, 0);
        Gdi::SetBkColor(hdc, 0x00FF_FFFF);
        return Gdi::GetSysColorBrush(Gdi::COLOR_WINDOW) as LRESULT;
    }
    if id == ids::STATUS {
        Gdi::SetTextColor(
            hdc,
            if app::status_running() {
                win32::COLOR_RUNNING
            } else {
                win32::COLOR_STOPPED
            },
        );
    } else if id == ids::ABOUT_UPSTREAM || id == ids::ABOUT_SECONDARY {
        Gdi::SetTextColor(hdc, win32::COLOR_LINK);
    } else {
        Gdi::SetTextColor(hdc, 0);
    }
    // The themed tab control paints its body with the dialog face colour (measured
    // #F0F0F0 on the reported machine), so every label uses that same colour for
    // both its text background and its brush - a hardcoded colour put a visible
    // rectangle behind each label.
    Gdi::SetBkColor(hdc, Gdi::GetSysColor(Gdi::COLOR_BTNFACE));
    Gdi::GetSysColorBrush(Gdi::COLOR_BTNFACE) as LRESULT
}

unsafe fn ctl_color_edit(wparam: WPARAM) -> LRESULT {
    let hdc = wparam as Gdi::HDC;
    Gdi::SetTextColor(hdc, 0);
    Gdi::SetBkColor(hdc, 0x00FF_FFFF);
    Gdi::GetSysColorBrush(Gdi::COLOR_WINDOW) as LRESULT
}

unsafe extern "system" fn main_proc(
    hwnd: HWND,
    msg: u32,
    wparam: WPARAM,
    lparam: LPARAM,
) -> LRESULT {
    match msg {
        wm::WM_CREATE => {
            with_app(|app| {
                app.hwnd = hwnd;
                app.build_ui();
            });
            0
        }
        wm::WM_SIZE => {
            with_app(|app| app.layout());
            0
        }
        wm::WM_TIMER if wparam == win32::TIMER_UI => {
            with_app(|app| app.tick());
            0
        }
        wm::WM_COMMAND => {
            if win32::controls::is_suppressed() {
                return 0;
            }
            with_app(|app| app.on_command(wparam, lparam));
            0
        }
        wm::WM_NOTIFY => {
            if win32::controls::is_suppressed() {
                return 0;
            }
            with_app(|app| app.on_notify(lparam)).unwrap_or(0)
        }
        wm::WM_DRAWITEM => with_app(|app| unsafe { app.on_draw_item(lparam) }).unwrap_or(0),
        win32::controls::WM_APP_TREE_BOX => {
            with_app(|app| unsafe { app.on_tree_box(wparam as HWND, lparam as isize) });
            0
        }
        wm::WM_CTLCOLORSTATIC => ctl_color_static(wparam, lparam),
        wm::WM_CTLCOLOREDIT => ctl_color_edit(wparam),
        wm::WM_CLOSE => {
            with_app(|app| app.on_close());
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
                let proxy = with_app(|app| app.proxy.clone());
                if let Some(proxy) = proxy {
                    proxy.stop();
                }
                tray::cleanup();
            }
            0
        }
        wm::WM_GETMINMAXINFO => {
            let info = &mut *(lparam as *mut wm::MINMAXINFO);
            let (w, h) = win32::min_track_size(win32::dpi());
            info.ptMinTrackSize.x = w;
            info.ptMinTrackSize.y = h;
            0
        }
        WM_APP_PIPE_COMMAND => {
            match wparam as usize {
                single_instance::CMD_SHOW => {
                    with_app(|app| app.queue(actions::Action::RestoreWindow));
                }
                single_instance::CMD_SHUTDOWN => request_exit(),
                single_instance::CMD_PROXY_ON => {
                    with_app(|app| app.queue(actions::Action::ProxyOn));
                }
                single_instance::CMD_PROXY_OFF => {
                    with_app(|app| app.queue(actions::Action::ProxyOff));
                }
                single_instance::CMD_PROXY_TOGGLE => {
                    with_app(|app| app.queue(actions::Action::ProxyToggle));
                }
                _ => {}
            }
            0
        }
        WM_APP_INIT_SYNC => {
            // First paint initialises the tree state image list and discards
            // check images set while the window was hidden; paint once, apply
            // the model, then paint again.
            force_repaint_all(hwnd);
            with_app(|a| unsafe {
                a.trees_ready = true;
                pages::accelerator::sync_checks(a);
                win32::invalidate(a.ui.platform_tree);
                win32::invalidate(a.ui.services_tree);
                log::info!(
                    "trees synced: platform_rows={} services_rows={}",
                    a.platform_leaves.len(),
                    a.services_leaves.len()
                );
            });
            force_repaint_all(hwnd);
            0
        }
        win32::WM_APP_TRAY => {
            let event = (lparam as u32) & 0xffff;
            if event == wm::WM_LBUTTONUP || event == wm::WM_LBUTTONDBLCLK {
                with_app(|app| app.queue(actions::Action::RestoreWindow));
            } else if event == wm::WM_RBUTTONUP {
                with_app(|app| app.queue(actions::Action::TrayMenu));
            }
            0
        }
        wm::WM_DESTROY => {
            tray::cleanup();
            wm::KillTimer(hwnd, win32::TIMER_UI);
            wm::PostQuitMessage(0);
            0
        }
        _ => {
            if msg == tray::taskbar_created_message() && msg != 0 {
                // Explorer restarted, or the shell was not ready for the first
                // add: whichever it was, the close-to-tray behaviour has to
                // follow whether the icon is really on screen now.
                let enabled = tray::readd_if_enabled();
                with_app(|a| a.tray_enabled = enabled);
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
    // to the first instance over the pipe (`show` when it has none) and exits.
    let args: Vec<String> = std::env::args().skip(1).collect();
    let cli = cli::Cli::parse(&args);
    let startup_proxy = cli.proxy;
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
        let icc = Controls::ICC_WIN95_CLASSES
            | Controls::ICC_TAB_CLASSES
            | Controls::ICC_LISTVIEW_CLASSES
            | Controls::ICC_TREEVIEW_CLASSES
            | Controls::ICC_STANDARD_CLASSES;
        let init = Controls::INITCOMMONCONTROLSEX {
            dwSize: std::mem::size_of::<Controls::INITCOMMONCONTROLSEX>() as u32,
            dwICC: icc,
        };
        Controls::InitCommonControlsEx(&init);

        let app = Box::new(App::new(icon)?);
        let icon_big = app.icons.window;
        let icon_small = app.icons.small;
        let icon_tray = app.icons.tray;
        let main_class = windows_sys::core::w!("WtliteMain");
        if !win32::register_class(main_class, Some(main_proc), icon_big, icon_small) {
            return Err("RegisterClassExW(WtliteMain) failed".into());
        }
        if !toast::register() {
            return Err("RegisterClassExW(WtliteToast) failed".into());
        }
        if !dialogs::register() {
            return Err("RegisterClassExW(dialog) failed".into());
        }

        let dpi = app.dpi;
        APP.with(|cell| *cell.borrow_mut() = Some(app));
        DARK_BRUSH.with(|b| b.set(Gdi::CreateSolidBrush(win32::rgb(33, 36, 43))));

        let (ow, oh) = win32::adjusted_window_size(960, 680, dpi);
        // Centre in the work area and never make the window bigger than it: the
        // design size is a 960x680 client, which at a scaled DPI is taller than a
        // 768p screen - the caption would land above the top edge and the bottom
        // row under the taskbar, unreachable.
        let work = win32::work_area();
        let (ow, oh) = (ow.min(work.w), oh.min(work.h));
        let title = win32::wide("WattToolkit-Lite");
        let hwnd = wm::CreateWindowExW(
            wm::WS_EX_CONTROLPARENT,
            main_class,
            title.as_ptr(),
            wm::WS_OVERLAPPEDWINDOW | wm::WS_CLIPCHILDREN,
            work.x + (work.w - ow) / 2,
            work.y + (work.h - oh) / 2,
            ow,
            oh,
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            win32::hinstance(),
            std::ptr::null(),
        );
        if hwnd.is_null() {
            let _ = APP.with(|cell| cell.borrow_mut().take());
            return Err("CreateWindowExW(WtliteMain) failed".into());
        }
        win32::set_window_icons(hwnd, icon_big, icon_small);

        let toast_hwnd = toast::create(hwnd);
        with_app(|a| a.ui.toast = toast_hwnd);

        let want_tray = with_app(|a| a.settings.general.tray_icon).unwrap_or(true);
        let tray_enabled = tray::init(hwnd, icon_tray, want_tray, "打开主窗口");
        with_app(|a| a.tray_enabled = tray_enabled);

        with_app(|a| a.layout());
        wm::SetTimer(hwnd, win32::TIMER_UI, 300, None);

        // `MinimizeOnStartup` and `-silence` both set the original's
        // `Startup.IsMinimize`, which starts with no visible window regardless
        // of the tray ("desktop.MainWindow = null" in App.axaml.cs); a later
        // launch's `show` or a tray click brings it back either way.
        let minimize = with_app(|a| a.settings.general.minimize_on_startup).unwrap_or(false);
        // The original's boot task starts the program with `-clt c -silence`
        // (`IPlatformService.SystemBootRunArguments`), and `-silence` forces the
        // minimized-to-tray start (`Startup.Commands`: `IsMinimize = silence`).
        let silence = cli.silence || startup_proxy.is_some();
        let minimize = minimize || silence;
        // Starting hidden with no tray icon leaves nothing to click: the window
        // could not be brought back (and the process could not even be found).
        let minimize = minimize && tray_enabled;
        if minimize {
            with_app(|a| a.hidden_to_tray = true);
        } else {
            wm::ShowWindow(hwnd, wm::SW_SHOW);
            wm::SetForegroundWindow(hwnd);
            // The tree's first paint can reset check-state images set while the
            // window was hidden; reapply them as soon as the window is visible.
            wm::PostMessageW(hwnd, WM_APP_INIT_SYNC, 0, 0);
        }
        // The pipe server answers later launches; it must exist before the window
        // is shown so a `-clt proxy` that raced the startup also lands.
        single_instance::start_server(hwnd);
        // `-clt proxy …` (or `ProgramStartupRunProxy` without a command):
        // `ProxyService.Initialize` starts the proxy right after the manifest.
        if startup_proxy == Some("proxy on") {
            with_app(|a| a.start_accel());
        } else if startup_proxy == Some("proxy off") {
            with_app(|a| a.stop_accel());
        } else if startup_proxy == Some("proxy toggle") {
            let running = with_app(|a| a.proxy.is_running()).unwrap_or(false);
            if running {
                with_app(|a| a.stop_accel());
            } else {
                with_app(|a| a.start_accel());
            }
        } else {
            let run_on_start =
                with_app(|a| a.settings.proxy.program_startup_run_proxy).unwrap_or(false);
            if run_on_start && !with_app(|a| a.proxy.is_running()).unwrap_or(true) {
                with_app(|a| a.start_accel());
            }
        }
        drain_actions();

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
            // A double-click's second press arrives as WM_LBUTTONDBLCLK, not
            // WM_LBUTTONDOWN; both toggle a tree check, so both are provenance.
            // Space toggles the focused box too, and the keyboard never sends a
            // mouse message at all.
            if msg.message == wm::WM_LBUTTONDOWN || msg.message == wm::WM_LBUTTONDBLCLK {
                note_tree_input(msg.hwnd);
            } else if msg.message == wm::WM_KEYDOWN
                && msg.wParam == windows_sys::Win32::UI::Input::KeyboardAndMouse::VK_SPACE as usize
            {
                note_tree_input(msg.hwnd);
            }
            let mut handled = 0;
            for d in dialogs::all() {
                if !d.is_null()
                    && wm::IsWindow(d) != 0
                    && (msg.hwnd == d || wm::IsChild(d, msg.hwnd) != 0)
                {
                    handled = wm::IsDialogMessageW(d, &msg);
                    break;
                }
            }
            if handled == 0 {
                handled = wm::IsDialogMessageW(hwnd, &msg);
            }
            if handled == 0 {
                wm::TranslateMessage(&msg);
                wm::DispatchMessageW(&msg);
            }
            drain_actions();
        }

        tray::cleanup();
        let app = APP.with(|cell| cell.borrow_mut().take());
        drop(app);
        toast::cleanup();
        DARK_BRUSH.with(|b| {
            let brush = b.replace(std::ptr::null_mut());
            if !brush.is_null() {
                Gdi::DeleteObject(brush as Gdi::HGDIOBJ);
            }
        });
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use windows_sys::Win32::UI::Controls;

    unsafe extern "system" fn plain_proc(
        hwnd: HWND,
        msg: u32,
        wparam: WPARAM,
        lparam: LPARAM,
    ) -> LRESULT {
        wm::DefWindowProcW(hwnd, msg, wparam, lparam)
    }

    /// The window has to fit the desktop it starts on. A 960x680 client at a
    /// scaled DPI is taller than a 768p screen, and the scaled minimum is taller
    /// than a 1080p work area at 200 % - either one would leave the caption or the
    /// bottom row outside the screen.
    #[test]
    fn the_window_fits_the_work_area() {
        let work = win32::work_area();
        assert!(work.w > 0 && work.h > 0, "work area {work:?}");
        for dpi in [96u32, 120, 144, 192] {
            let (ow, oh) = win32::adjusted_window_size(960, 680, dpi);
            assert!(ow.min(work.w) <= work.w && oh.min(work.h) <= work.h);
            // The minimum is capped by the work area, so it can always be shown.
            let (mw, mh) = win32::min_track_size(dpi);
            assert!(
                mw <= work.w && mh <= work.h,
                "dpi {dpi}: minimum {mw}x{mh} does not fit {work:?}"
            );
        }
    }

    /// A page label has to be painted with the colour the themed tab control
    /// fills its body with (the window face colour) - a hardcoded colour puts a
    /// visible rectangle behind every label. The log panel keeps its dark
    /// palette.
    #[test]
    fn labels_use_the_window_face_colour_and_the_log_panel_stays_dark() {
        unsafe {
            let class = win32::wide("WtliteColorTest");
            assert!(
                win32::register_class(
                    class.as_ptr(),
                    Some(plain_proc),
                    std::ptr::null_mut(),
                    std::ptr::null_mut()
                ),
                "RegisterClassExW failed"
            );
            let hwnd = wm::CreateWindowExW(
                0,
                class.as_ptr(),
                std::ptr::null(),
                wm::WS_POPUP,
                0,
                0,
                200,
                200,
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                win32::hinstance(),
                std::ptr::null(),
            );
            assert!(!hwnd.is_null(), "CreateWindowExW failed");
            let label = win32::create_control(
                hwnd,
                Controls::WC_STATICW,
                "label",
                0,
                0,
                ids::TRAFFIC_UP,
                win32::Rect::default(),
                std::ptr::null_mut(),
            );
            let memo = win32::create_control(
                hwnd,
                Controls::WC_EDITW,
                "",
                wm::ES_READONLY as u32,
                0,
                ids::LOGS_EDIT,
                win32::Rect::default(),
                std::ptr::null_mut(),
            );
            DARK_BRUSH.with(|b| b.set(Gdi::CreateSolidBrush(win32::rgb(33, 36, 43))));
            let dc = Gdi::CreateCompatibleDC(std::ptr::null_mut());
            let face = Gdi::GetSysColor(Gdi::COLOR_BTNFACE) & 0x00FF_FFFF;

            let brush = ctl_color_static(dc as usize, label as isize);
            assert_eq!(
                Gdi::GetBkColor(dc) & 0x00FF_FFFF,
                face,
                "label background is the face colour"
            );
            assert_eq!(
                brush,
                Gdi::GetSysColorBrush(Gdi::COLOR_BTNFACE) as isize,
                "label brush is the face brush"
            );

            let brush = ctl_color_static(dc as usize, memo as isize);
            assert_eq!(
                Gdi::GetBkColor(dc) & 0x00FF_FFFF,
                win32::rgb(33, 36, 43),
                "log panel background is dark"
            );
            assert_eq!(
                brush,
                DARK_BRUSH.with(|b| b.get()) as isize,
                "log panel keeps its own brush"
            );

            Gdi::DeleteDC(dc);
            DARK_BRUSH.with(|b| {
                let brush = b.replace(std::ptr::null_mut());
                if !brush.is_null() {
                    Gdi::DeleteObject(brush as Gdi::HGDIOBJ);
                }
            });
            wm::DestroyWindow(hwnd);
        }
    }
}
