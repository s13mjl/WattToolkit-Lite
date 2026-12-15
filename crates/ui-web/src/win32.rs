//! The Win32 surface the shell still needs: one hidden window that receives the
//! tray and single-instance messages, the tray icon, and the calls that hand
//! work to other programs (the browser, Explorer).
//!
//! Everything else about the UI lives in the browser; see `web`.

#![allow(non_snake_case)]

use std::ffi::c_void;

use windows_sys::Win32::Foundation::{HWND, LPARAM, RECT};
use windows_sys::Win32::Graphics::Gdi;
use windows_sys::Win32::UI::WindowsAndMessaging as wm;

// `wide`, `hinstance`, `register_class`, `shell_open` and `WM_APP_TRAY` are
// shared with the native UI and live in `wtlite_ui_common::win32`; re-exported
// here so this crate's modules keep calling `win32::wide`, `win32::register_class`, …
pub use wtlite_ui_common::win32::{hinstance, register_class, shell_open, wide, WM_APP_TRAY};

struct TitleSearch {
    needle: String,
    found: HWND,
}

unsafe extern "system" fn find_title(hwnd: HWND, lparam: LPARAM) -> i32 {
    let search = &mut *(lparam as *mut TitleSearch);
    if wm::IsWindowVisible(hwnd) == 0 {
        return 1;
    }
    // A folder window can carry the program's name in its title (the install
    // directory, the log folder); only a browser is worth bringing forward.
    let mut class = [0u16; 64];
    let n = wm::GetClassNameW(hwnd, class.as_mut_ptr(), class.len() as i32);
    if n > 0 {
        let name = String::from_utf16_lossy(&class[..n as usize]);
        if name == "CabinetWClass" || name == "ExploreWClass" {
            return 1;
        }
    }
    let len = wm::GetWindowTextLengthW(hwnd);
    if len <= 0 {
        return 1;
    }
    let mut buf = vec![0u16; len as usize + 1];
    let n = wm::GetWindowTextW(hwnd, buf.as_mut_ptr(), buf.len() as i32);
    if n <= 0 {
        return 1;
    }
    let title = String::from_utf16_lossy(&buf[..n as usize]).to_lowercase();
    if !title.contains(&search.needle) {
        return 1;
    }
    search.found = hwnd;
    0
}

/// Bring the first visible window whose title contains `needle` to the front,
/// so opening the UI again lands on the tab that is already showing it instead
/// of stacking another one. The shell's own window is never visible, so it can
/// not match here.
pub unsafe fn focus_window_with_title(needle: &str) -> bool {
    let mut search = TitleSearch {
        needle: needle.to_lowercase(),
        found: std::ptr::null_mut(),
    };
    wm::EnumWindows(Some(find_title), &mut search as *mut _ as LPARAM);
    if search.found.is_null() {
        return false;
    }
    if wm::IsIconic(search.found) != 0 {
        wm::ShowWindow(search.found, wm::SW_RESTORE);
    }
    wm::SetForegroundWindow(search.found);
    true
}

pub unsafe fn destroy_icon(icon: wm::HICON) {
    if !icon.is_null() {
        wm::DestroyIcon(icon);
    }
}

/// A `size`×`size` icon from RGBA pixels, box-filtered down from `sw`×`sh`.
pub unsafe fn make_hicon(rgba: &[u8], sw: u32, sh: u32, size: u32) -> Option<wm::HICON> {
    if rgba.len() < (sw as usize) * (sh as usize) * 4 {
        return None;
    }
    let size = size.max(1);
    let mut pixels = vec![0u8; (size * size * 4) as usize];
    for y in 0..size {
        let sy0 = y * sh / size;
        let sy1 = ((y + 1) * sh / size).max(sy0 + 1);
        for x in 0..size {
            let sx0 = x * sw / size;
            let sx1 = ((x + 1) * sw / size).max(sx0 + 1);
            let mut acc = [0u64; 4];
            let mut n = 0u64;
            for sy in sy0..sy1 {
                for sx in sx0..sx1 {
                    let idx = ((sy * sw + sx) * 4) as usize;
                    for c in 0..4 {
                        acc[c] += rgba[idx + c] as u64;
                    }
                    n += 1;
                }
            }
            let n = n.max(1);
            let di = ((y * size + x) * 4) as usize;
            // DIB 32bpp is BGRA.
            pixels[di] = (acc[2] / n) as u8;
            pixels[di + 1] = (acc[1] / n) as u8;
            pixels[di + 2] = (acc[0] / n) as u8;
            pixels[di + 3] = (acc[3] / n) as u8;
        }
    }

    let mut bmi: Gdi::BITMAPINFO = std::mem::zeroed();
    bmi.bmiHeader.biSize = std::mem::size_of::<Gdi::BITMAPINFOHEADER>() as u32;
    bmi.bmiHeader.biWidth = size as i32;
    bmi.bmiHeader.biHeight = -(size as i32);
    bmi.bmiHeader.biPlanes = 1;
    bmi.bmiHeader.biBitCount = 32;
    bmi.bmiHeader.biCompression = 0; // BI_RGB
    let mut bits: *mut c_void = std::ptr::null_mut();
    let color = Gdi::CreateDIBSection(
        std::ptr::null_mut(),
        &bmi,
        0,
        &mut bits,
        std::ptr::null_mut(),
        0,
    );
    if color.is_null() || bits.is_null() {
        return None;
    }
    std::ptr::copy_nonoverlapping(pixels.as_ptr(), bits as *mut u8, pixels.len());

    let mask = Gdi::CreateBitmap(size as i32, size as i32, 1, 1, std::ptr::null());
    if mask.is_null() {
        Gdi::DeleteObject(color as Gdi::HGDIOBJ);
        return None;
    }
    // All-zero mask: 32bpp alpha decides transparency.
    let mem = Gdi::CreateCompatibleDC(std::ptr::null_mut());
    if !mem.is_null() {
        let old = Gdi::SelectObject(mem, mask as Gdi::HGDIOBJ);
        let black = Gdi::CreateSolidBrush(0);
        let rc = RECT {
            left: 0,
            top: 0,
            right: size as i32,
            bottom: size as i32,
        };
        Gdi::FillRect(mem, &rc, black);
        Gdi::DeleteObject(black as Gdi::HGDIOBJ);
        Gdi::SelectObject(mem, old);
        Gdi::DeleteDC(mem);
    }

    let info = wm::ICONINFO {
        fIcon: 1,
        xHotspot: 0,
        yHotspot: 0,
        hbmMask: mask,
        hbmColor: color,
    };
    let icon = wm::CreateIconIndirect(&info);
    Gdi::DeleteObject(mask as Gdi::HGDIOBJ);
    Gdi::DeleteObject(color as Gdi::HGDIOBJ);
    if icon.is_null() {
        None
    } else {
        Some(icon)
    }
}
