//! Page build helpers and the two top-level pages.

pub mod accelerator;
pub mod plugins;
pub mod settings;

use windows_sys::Win32::Foundation::HWND;
use windows_sys::Win32::Graphics::Gdi::HFONT;
use windows_sys::Win32::System::SystemServices::{
    SS_CENTER, SS_CENTERIMAGE, SS_ENDELLIPSIS, SS_LEFT, SS_NOTIFY, SS_OWNERDRAW,
};
use windows_sys::Win32::UI::Controls;
use windows_sys::Win32::UI::WindowsAndMessaging as wm;

use crate::win32::{create_control, Rect};

pub unsafe fn label(parent: HWND, text: &str, style: u32, id: i32, font: HFONT) -> HWND {
    create_control(
        parent,
        Controls::WC_STATICW,
        text,
        style,
        0,
        id,
        Rect::default(),
        font,
    )
}

/// Left-aligned single-line text. `SS_ENDELLIPSIS` ends a line that does not fit
/// with an ellipsis instead of cutting the last glyph in half, which is what the
/// narrowest window would otherwise show for the log label and the flow lines.
pub unsafe fn left_label(parent: HWND, text: &str, id: i32, font: HFONT) -> HWND {
    label(
        parent,
        text,
        SS_LEFT | SS_CENTERIMAGE | SS_ENDELLIPSIS,
        id,
        font,
    )
}

pub unsafe fn center_label(parent: HWND, text: &str, id: i32, font: HFONT) -> HWND {
    label(parent, text, SS_CENTER | SS_CENTERIMAGE, id, font)
}

pub unsafe fn wrap_label(parent: HWND, text: &str, id: i32, font: HFONT) -> HWND {
    label(parent, text, SS_LEFT, id, font)
}

/// A static control that paints itself: the parent receives `WM_DRAWITEM`.
pub unsafe fn owner_draw(parent: HWND, id: i32, font: HFONT) -> HWND {
    create_control(
        parent,
        Controls::WC_STATICW,
        "",
        SS_OWNERDRAW,
        0,
        id,
        Rect::default(),
        font,
    )
}

pub unsafe fn link_label(parent: HWND, text: &str, id: i32, font: HFONT) -> HWND {
    label(
        parent,
        text,
        SS_LEFT | SS_NOTIFY | SS_CENTERIMAGE | SS_ENDELLIPSIS,
        id,
        font,
    )
}

pub unsafe fn button(parent: HWND, text: &str, id: i32, font: HFONT) -> HWND {
    create_control(
        parent,
        Controls::WC_BUTTONW,
        text,
        wm::BS_PUSHBUTTON as u32 | wm::WS_TABSTOP,
        0,
        id,
        Rect::default(),
        font,
    )
}

pub unsafe fn checkbox(parent: HWND, text: &str, id: i32, font: HFONT) -> HWND {
    create_control(
        parent,
        Controls::WC_BUTTONW,
        text,
        wm::BS_AUTOCHECKBOX as u32 | wm::WS_TABSTOP,
        0,
        id,
        Rect::default(),
        font,
    )
}

pub unsafe fn combo(parent: HWND, id: i32, font: HFONT, editable: bool) -> HWND {
    let style = (if editable {
        wm::CBS_DROPDOWN | wm::CBS_AUTOHSCROLL
    } else {
        wm::CBS_DROPDOWNLIST
    } as u32)
        | wm::WS_VSCROLL
        | wm::WS_TABSTOP;
    create_control(
        parent,
        Controls::WC_COMBOBOXW,
        "",
        style,
        0,
        id,
        Rect::default(),
        font,
    )
}

pub unsafe fn edit(
    parent: HWND,
    text: &str,
    id: i32,
    font: HFONT,
    multiline: bool,
    read_only: bool,
) -> HWND {
    let mut style = wm::WS_TABSTOP;
    if multiline {
        // Word wrap instead of horizontal scrolling, but the tab stop stays: a
        // multiline edit that cannot be reached from the keyboard cannot be
        // scrolled either (the certificate text is read-only and long).
        style |= wm::ES_MULTILINE as u32 | wm::ES_AUTOVSCROLL as u32 | wm::WS_VSCROLL;
    } else {
        style |= wm::ES_AUTOHSCROLL as u32;
    }
    if read_only {
        style |= wm::ES_READONLY as u32;
    }
    create_control(
        parent,
        Controls::WC_EDITW,
        text,
        style,
        wm::WS_EX_CLIENTEDGE,
        id,
        Rect::default(),
        font,
    )
}
