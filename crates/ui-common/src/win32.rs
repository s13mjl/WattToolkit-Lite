//! Win32 calls both UIs need: the window-class registration a hidden or visible
//! window is created from, the UTF-16 helper, and `ShellExecuteW`.

#![allow(non_snake_case)]

use std::ffi::c_void;

use windows_sys::Win32::Graphics::Gdi;
use windows_sys::Win32::System::LibraryLoader::GetModuleHandleW;
use windows_sys::Win32::UI::Shell;
use windows_sys::Win32::UI::WindowsAndMessaging as wm;

/// The tray icon's callback message; `lparam` carries the mouse event.
pub const WM_APP_TRAY: u32 = wm::WM_APP + 2;

pub fn wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(std::iter::once(0)).collect()
}

pub unsafe fn hinstance() -> *mut c_void {
    GetModuleHandleW(std::ptr::null())
}

pub unsafe fn register_class(
    name: windows_sys::core::PCWSTR,
    proc_: wm::WNDPROC,
    icon: wm::HICON,
    icon_small: wm::HICON,
) -> bool {
    let mut wc: wm::WNDCLASSEXW = std::mem::zeroed();
    wc.cbSize = std::mem::size_of::<wm::WNDCLASSEXW>() as u32;
    wc.style = wm::CS_HREDRAW | wm::CS_VREDRAW;
    wc.lpfnWndProc = proc_;
    wc.hInstance = hinstance();
    wc.hIcon = icon;
    wc.hIconSm = icon_small;
    wc.hCursor = wm::LoadCursorW(std::ptr::null_mut(), wm::IDC_ARROW);
    wc.hbrBackground = (Gdi::COLOR_BTNFACE + 1) as usize as Gdi::HBRUSH;
    wc.lpszClassName = name;
    wm::RegisterClassExW(&wc) != 0
}

/// `ShellExecuteW("open")`: a URL goes to the default browser, a folder to
/// Explorer. Returns whether the shell accepted the target.
pub unsafe fn shell_open(target: &str) -> bool {
    let op = wide("open");
    let file = wide(target);
    let r = Shell::ShellExecuteW(
        std::ptr::null_mut(),
        op.as_ptr(),
        file.as_ptr(),
        std::ptr::null(),
        std::ptr::null(),
        wm::SW_SHOWNORMAL,
    );
    r as isize > 32
}
