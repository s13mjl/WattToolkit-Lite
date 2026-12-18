//! Common-control helpers: TreeView (checkboxes), ListView (report) and Tab.

use std::cell::Cell;

use windows_sys::Win32::Foundation::{HWND, LPARAM, LRESULT, WPARAM};
use windows_sys::Win32::Graphics::Gdi::HFONT;
use windows_sys::Win32::UI::Controls;
use windows_sys::Win32::UI::WindowsAndMessaging as wm;

use super::{create_control, set_font, wide, Rect};

thread_local! {
    static SUPPRESS: Cell<u32> = const { Cell::new(0) };
    /// The window procedure each tree had before `make_tree` chained to it,
    /// keyed by handle.
    static TREE_PROCS: std::cell::RefCell<Vec<(usize, wm::WNDPROC)>> =
        const { std::cell::RefCell::new(Vec::new()) };
}

pub struct SuppressGuard;

impl Drop for SuppressGuard {
    fn drop(&mut self) {
        SUPPRESS.with(|s| s.set(s.get().saturating_sub(1)));
    }
}

pub fn suppress() -> SuppressGuard {
    SUPPRESS.with(|s| s.set(s.get() + 1));
    SuppressGuard
}

pub fn is_suppressed() -> bool {
    SUPPRESS.with(|s| s.get() > 0)
}

#[inline]
fn state_image(index: u32) -> u32 {
    index << 12
}

pub unsafe fn make_tree(parent: HWND, id: i32, r: Rect, font: HFONT, flat: bool) -> HWND {
    // No `TVS_SHOWSELALWAYS`: every row here is a check box, and a selection the
    // control adds on each click leaves one row painted as if it had been picked.
    let mut style = Controls::TVS_CHECKBOXES | wm::WS_TABSTOP;
    if !flat {
        style |= Controls::TVS_HASBUTTONS | Controls::TVS_HASLINES | Controls::TVS_LINESATROOT;
    }
    let tree = create_control(
        parent,
        Controls::WC_TREEVIEWW,
        "",
        style,
        wm::WS_EX_CLIENTEDGE,
        id,
        r,
        font,
    );
    // The control selects the row a mouse button lands on, and paints that
    // selection across the label - the row reads as "picked" although the only
    // thing it has is a check box. Dropping it from a notification depends on
    // which notification the control happens to send, and on it arriving before
    // the paint; chaining to the control itself does not: every mouse message is
    // followed by the selection being cleared, before the control is painted.
    let prev = wm::SetWindowLongPtrW(tree, wm::GWLP_WNDPROC, check_row_proc as usize as isize);
    if prev != 0 {
        TREE_PROCS.with(|list| {
            list.borrow_mut()
                .push((tree as usize, std::mem::transmute(prev)))
        });
    }
    tree
}

/// To the parent: a row's check box was clicked. `wparam` is the tree, `lparam`
/// the row; the app moves the model and the control follows.
pub const WM_APP_TREE_BOX: u32 = wm::WM_APP + 22;

/// Act on a click the way the tree would, without letting it select anything.
///
/// The control selects the row a mouse button lands on, and paints that selection
/// across the label. That is the whole complaint: every row here is a check box,
/// so a selected row says nothing - and clearing the selection afterwards does not
/// remove the paint on every version. The click is therefore handled here: the box
/// toggles, the expand glyph opens the row, the label does nothing.
unsafe fn handle_click(hwnd: HWND, lparam: LPARAM) {
    let x = (lparam & 0xffff) as i32;
    let y = ((lparam >> 16) & 0xffff) as i32;
    let mut hit: Controls::TVHITTESTINFO = std::mem::zeroed();
    hit.pt = windows_sys::Win32::Foundation::POINT { x, y };
    wm::SendMessageW(hwnd, Controls::TVM_HITTEST, 0, &mut hit as *mut _ as LPARAM);
    if hit.hItem == 0 {
        return;
    }
    if hit.flags & Controls::TVHT_ONITEMSTATEICON != 0 {
        // The box: the model is the app's, so this goes to the parent. The click
        // is real input, which is what lets the app tell it from its own writes.
        crate::note_tree_input(hwnd);
        wm::PostMessageW(
            wm::GetParent(hwnd),
            WM_APP_TREE_BOX,
            hwnd as usize,
            hit.hItem as LPARAM,
        );
        return;
    }
    if hit.flags & Controls::TVHT_ONITEMBUTTON != 0 {
        let action = if tree_expanded(hwnd, hit.hItem) {
            Controls::TVE_COLLAPSE
        } else {
            Controls::TVE_EXPAND
        };
        let _g = suppress();
        wm::SendMessageW(hwnd, Controls::TVM_EXPAND, action as usize, hit.hItem);
    }
}

/// Window procedure in front of the tree's own: run the control's handler, then
/// clear the selection a mouse message made.
unsafe extern "system" fn check_row_proc(
    hwnd: HWND,
    msg: u32,
    wparam: WPARAM,
    lparam: LPARAM,
) -> LRESULT {
    let prev = TREE_PROCS.with(|list| {
        list.borrow()
            .iter()
            .find(|(h, _)| *h == hwnd as usize)
            .map(|(_, p)| *p)
    });
    let Some(prev) = prev else {
        return wm::DefWindowProcW(hwnd, msg, wparam, lparam);
    };
    match msg {
        // The mouse never reaches the control: a click here is a check box, an
        // expand glyph or nothing, and none of those is a selection. A quick
        // second click arrives as `WM_LBUTTONDBLCLK`, not as another down, so it
        // has to be handled the same way - otherwise every second click of a fast
        // pair would be dropped.
        wm::WM_LBUTTONDOWN | wm::WM_LBUTTONDBLCLK => {
            handle_click(hwnd, lparam);
            tree_clear_selection(hwnd);
            return 0;
        }
        wm::WM_LBUTTONUP => {
            tree_clear_selection(hwnd);
            return 0;
        }
        wm::WM_NCDESTROY => {
            TREE_PROCS.with(|list| list.borrow_mut().retain(|(h, _)| *h != hwnd as usize));
        }
        _ => {}
    }
    wm::CallWindowProcW(prev, hwnd, msg, wparam, lparam)
}

/// Drop the row highlight the control paints on every click. The check box is the
/// only thing a row means, so nothing should stay looking selected.
///
/// `TVM_SELECTITEM` is documented to clear the selection with a null item, but
/// the bit that gets painted is `TVIS_SELECTED` on the row, so that bit is
/// cleared as well - the highlight must not survive a control version that keeps
/// the flag around. The result is logged, because "the row still looks picked"
/// and "the selection is still there" are told apart only by data.
pub unsafe fn tree_clear_selection(tree: HWND) {
    if tree.is_null() {
        return;
    }
    let caret = wm::SendMessageW(
        tree,
        Controls::TVM_GETNEXTITEM,
        Controls::TVGN_CARET as usize,
        0,
    ) as Controls::HTREEITEM;
    let mut tvi: Controls::TVITEMW = std::mem::zeroed();
    if caret != 0 {
        tvi.mask = Controls::TVIF_STATE;
        tvi.hItem = caret;
        tvi.stateMask = Controls::TVIS_SELECTED;
        wm::SendMessageW(tree, Controls::TVM_GETITEMW, 0, &mut tvi as *mut _ as LPARAM);
    }
    let was_selected = caret != 0 && tvi.state & Controls::TVIS_SELECTED != 0;
    wm::SendMessageW(
        tree,
        Controls::TVM_SELECTITEM,
        Controls::TVGN_CARET as usize,
        0,
    );
    if caret == 0 {
        return;
    }
    tvi.mask = Controls::TVIF_STATE;
    tvi.hItem = caret;
    tvi.stateMask = Controls::TVIS_SELECTED;
    tvi.state = 0;
    wm::SendMessageW(tree, Controls::TVM_SETITEMW, 0, &tvi as *const _ as LPARAM);
    // Clearing the state does not always repaint the row: without this the
    // highlight stays on screen until something else invalidates the tree, which
    // reads exactly like "the text is still selected".
    super::invalidate(tree);
    let left = wm::SendMessageW(
        tree,
        Controls::TVM_GETNEXTITEM,
        Controls::TVGN_CARET as usize,
        0,
    ) as Controls::HTREEITEM;
    if was_selected || left != 0 {
        log::info!("tree selection dropped: item {caret:#x} selected={was_selected} caret_now={left:#x}");
    }
}

/// Whether any row is currently the caret. Used as the guard around clearing, so
/// the selection change that a clear itself reports cannot ask for another one.
pub unsafe fn tree_has_selection(tree: HWND) -> bool {
    if tree.is_null() {
        return false;
    }
    wm::SendMessageW(tree, Controls::TVM_GETNEXTITEM, Controls::TVGN_CARET as usize, 0) != 0
}

/// Insert a node with its check state. Every row of the tree gets a check box -
/// `TVS_CHECKBOXES` gives each item a state image whether the caller asks for one
/// or not - so the state is always stated instead of left to the control.
///
/// Expansion is a separate step (`tree_expand`) taken after the item's children
/// exist: an item that still has no children cannot be expanded, so asking for
/// the expanded state here would be dropped by the control.
pub unsafe fn tree_insert(
    hwnd: HWND,
    parent_item: Controls::HTREEITEM,
    text: &str,
    checked: bool,
) -> Controls::HTREEITEM {
    let _g = suppress();
    let text_w = wide(text);
    let mut item: Controls::TVITEMW = std::mem::zeroed();
    item.mask = Controls::TVIF_TEXT | Controls::TVIF_STATE;
    item.pszText = text_w.as_ptr() as windows_sys::core::PWSTR;
    item.cchTextMax = text_w.len() as i32;
    item.state = state_image(if checked { 2 } else { 1 });
    item.stateMask = Controls::TVIS_STATEIMAGEMASK;

    let mut ins: Controls::TVINSERTSTRUCTW = std::mem::zeroed();
    ins.hParent = parent_item;
    ins.hInsertAfter = Controls::TVI_LAST;
    ins.Anonymous.item = item;

    wm::SendMessageW(
        hwnd,
        Controls::TVM_INSERTITEMW,
        0,
        &ins as *const _ as LPARAM,
    ) as Controls::HTREEITEM
}

pub unsafe fn tree_expand(hwnd: HWND, item: Controls::HTREEITEM) {
    if item == 0 {
        return;
    }
    let _g = suppress();
    wm::SendMessageW(hwnd, Controls::TVM_EXPAND, Controls::TVE_EXPAND as usize, item);
}

/// The first row currently visible in the tree (the top of the view).
pub unsafe fn tree_first_visible(hwnd: HWND) -> Controls::HTREEITEM {
    wm::SendMessageW(
        hwnd,
        Controls::TVM_GETNEXTITEM,
        Controls::TVGN_FIRSTVISIBLE as usize,
        0,
    ) as Controls::HTREEITEM
}

pub unsafe fn tree_root(hwnd: HWND) -> Controls::HTREEITEM {
    wm::SendMessageW(hwnd, Controls::TVM_GETNEXTITEM, Controls::TVGN_ROOT as usize, 0)
        as Controls::HTREEITEM
}

pub unsafe fn tree_clear(hwnd: HWND) {
    let _g = suppress();
    wm::SendMessageW(hwnd, Controls::TVM_DELETEITEM, 0, Controls::TVI_ROOT);
}

/// Put the first top-level row back at the top of the view.
///
/// Expanding items scrolls the view to the last one expanded, so a freshly
/// rebuilt tree came up showing its bottom: the first entries looked missing on
/// the default window height. `WM_VSCROLL`/`SB_TOP` is the one command that
/// always lands on the very first row - `TVM_ENSUREVISIBLE` leaves a row that is
/// half scrolled out of the top where it is, because it counts as visible.
pub unsafe fn tree_scroll_top(hwnd: HWND) {
    if hwnd.is_null() {
        return;
    }
    let _g = suppress();
    wm::SendMessageW(hwnd, wm::WM_VSCROLL, wm::SB_TOP as usize, 0);
}

/// Scroll the view so `item` becomes its first visible row, without selecting it.
/// A rebuild that has to keep the row the user was reading needs this: the new
/// row is on screen already, so `TVM_ENSUREVISIBLE` would not move anything and
/// the tree would stay wherever the control happened to put it.
pub unsafe fn tree_scroll_view_top(hwnd: HWND, item: Controls::HTREEITEM) {
    if hwnd.is_null() || item == 0 {
        return;
    }
    let _g = suppress();
    wm::SendMessageW(
        hwnd,
        Controls::TVM_SELECTITEM,
        Controls::TVGN_FIRSTVISIBLE as usize,
        item,
    );
}

/// Whether a row is open. A rebuild reads this before it replaces the rows, so
/// the groups the user closed stay closed.
pub unsafe fn tree_expanded(hwnd: HWND, item: Controls::HTREEITEM) -> bool {
    if item == 0 {
        return false;
    }
    let mut tvi: Controls::TVITEMW = std::mem::zeroed();
    tvi.mask = Controls::TVIF_STATE;
    tvi.hItem = item;
    tvi.stateMask = Controls::TVIS_EXPANDED;
    if wm::SendMessageW(hwnd, Controls::TVM_GETITEMW, 0, &mut tvi as *mut _ as LPARAM) == 0 {
        return false;
    }
    tvi.state & Controls::TVIS_EXPANDED != 0
}

/// Stop a control from painting while it is filled, so a rebuild neither flickers
/// nor scrolls halfway through. Pair with `resume_redraw`.
pub unsafe fn suspend_redraw(hwnd: HWND) {
    if !hwnd.is_null() {
        wm::SendMessageW(hwnd, wm::WM_SETREDRAW, 0, 0);
    }
}

pub unsafe fn resume_redraw(hwnd: HWND) {
    if !hwnd.is_null() {
        wm::SendMessageW(hwnd, wm::WM_SETREDRAW, 1, 0);
        super::invalidate(hwnd);
    }
}

pub unsafe fn tree_set_check(hwnd: HWND, item: Controls::HTREEITEM, on: bool) {
    if item == 0 {
        return;
    }
    let _g = suppress();
    let mut tvi: Controls::TVITEMW = std::mem::zeroed();
    tvi.mask = Controls::TVIF_STATE;
    tvi.hItem = item;
    tvi.state = state_image(if on { 2 } else { 1 });
    tvi.stateMask = Controls::TVIS_STATEIMAGEMASK;
    wm::SendMessageW(hwnd, Controls::TVM_SETITEMW, 0, &tvi as *const _ as LPARAM);
}

pub unsafe fn tree_check(hwnd: HWND, item: Controls::HTREEITEM) -> Option<bool> {
    if item == 0 {
        return None;
    }
    let mut tvi: Controls::TVITEMW = std::mem::zeroed();
    tvi.mask = Controls::TVIF_STATE;
    tvi.hItem = item;
    tvi.stateMask = Controls::TVIS_STATEIMAGEMASK;
    if wm::SendMessageW(
        hwnd,
        Controls::TVM_GETITEMW,
        0,
        &mut tvi as *mut _ as LPARAM,
    ) == 0
    {
        return None;
    }
    check_state(tvi.state)
}

/// The check a state word shows. Used for `TVN_ITEMCHANGED`'s `uStateNew`, which
/// is the only authoritative value during the notification - `TVM_GETITEM` still
/// answers with the previous image until the control has finished.
pub fn check_state(u_state: u32) -> Option<bool> {
    match (u_state & Controls::TVIS_STATEIMAGEMASK) >> 12 {
        2 => Some(true),
        1 => Some(false),
        _ => None,
    }
}

pub unsafe fn make_list(parent: HWND, id: i32, r: Rect, font: HFONT) -> HWND {
    let h = create_control(
        parent,
        Controls::WC_LISTVIEWW,
        "",
        Controls::LVS_REPORT
            | Controls::LVS_SINGLESEL
            | Controls::LVS_SHOWSELALWAYS
            | wm::WS_TABSTOP,
        wm::WS_EX_CLIENTEDGE,
        id,
        r,
        font,
    );
    if !h.is_null() {
        let ex = Controls::LVS_EX_FULLROWSELECT | Controls::LVS_EX_DOUBLEBUFFER;
        wm::SendMessageW(
            h,
            Controls::LVM_SETEXTENDEDLISTVIEWSTYLE,
            ex as usize,
            ex as isize,
        );
        let header = wm::SendMessageW(h, Controls::LVM_GETHEADER, 0, 0) as HWND;
        if !header.is_null() {
            set_font(header, font);
        }
    }
    h
}

pub unsafe fn list_columns(hwnd: HWND, cols: &[(&str, i32)]) {
    let _g = suppress();
    for (i, (name, width)) in cols.iter().enumerate() {
        let name_w = wide(name);
        let mut col: Controls::LVCOLUMNW = std::mem::zeroed();
        col.mask = Controls::LVCF_TEXT | Controls::LVCF_WIDTH | Controls::LVCF_SUBITEM;
        col.pszText = name_w.as_ptr() as windows_sys::core::PWSTR;
        col.cx = *width;
        col.iSubItem = i as i32;
        wm::SendMessageW(
            hwnd,
            Controls::LVM_INSERTCOLUMNW,
            i,
            &col as *const _ as LPARAM,
        );
    }
}

pub unsafe fn list_clear(hwnd: HWND) {
    let _g = suppress();
    wm::SendMessageW(hwnd, Controls::LVM_DELETEALLITEMS, 0, 0);
}

pub unsafe fn list_count(hwnd: HWND) -> i32 {
    wm::SendMessageW(hwnd, Controls::LVM_GETITEMCOUNT, 0, 0) as i32
}

pub unsafe fn list_set_column_width(hwnd: HWND, index: i32, width: i32) {
    let _g = suppress();
    wm::SendMessageW(
        hwnd,
        Controls::LVM_SETCOLUMNWIDTH,
        index as usize,
        width.max(0) as isize,
    );
}

pub unsafe fn list_add(hwnd: HWND, row: &[String], lparam: isize) {
    let _g = suppress();
    let index = list_count(hwnd);
    let first_w = row.first().map(|s| wide(s)).unwrap_or_else(|| wide(""));
    let mut item: Controls::LVITEMW = std::mem::zeroed();
    item.mask = Controls::LVIF_TEXT | Controls::LVIF_PARAM;
    item.iItem = index;
    item.pszText = first_w.as_ptr() as windows_sys::core::PWSTR;
    item.lParam = lparam;
    wm::SendMessageW(
        hwnd,
        Controls::LVM_INSERTITEMW,
        0,
        &item as *const _ as LPARAM,
    );
    for (sub, text) in row.iter().enumerate().skip(1) {
        let sub_w = wide(text);
        let mut item: Controls::LVITEMW = std::mem::zeroed();
        item.mask = Controls::LVIF_TEXT;
        item.iItem = index;
        item.iSubItem = sub as i32;
        item.pszText = sub_w.as_ptr() as windows_sys::core::PWSTR;
        wm::SendMessageW(hwnd, Controls::LVM_SETITEMW, 0, &item as *const _ as LPARAM);
    }
}

/// Replace one cell's text in place. Unlike a clear-and-refill this keeps the
/// selection and the scroll offset, which matters for a table that is rewritten
/// on a timer.
pub unsafe fn list_set_cell(hwnd: HWND, row: i32, sub: i32, text: &str) {
    let _g = suppress();
    let text_w = wide(text);
    let mut item: Controls::LVITEMW = std::mem::zeroed();
    item.mask = Controls::LVIF_TEXT;
    item.iItem = row;
    item.iSubItem = sub;
    item.pszText = text_w.as_ptr() as windows_sys::core::PWSTR;
    wm::SendMessageW(hwnd, Controls::LVM_SETITEMW, 0, &item as *const _ as LPARAM);
}

/// Select one row of a single-selection list view. The notification this sends
/// is suppressed, so the caller states what the selection means itself.
pub unsafe fn list_select(hwnd: HWND, index: i32) {
    if hwnd.is_null() || index < 0 {
        return;
    }
    let _g = suppress();
    let mut item: Controls::LVITEMW = std::mem::zeroed();
    item.state = Controls::LVIS_SELECTED | Controls::LVIS_FOCUSED;
    item.stateMask = Controls::LVIS_SELECTED | Controls::LVIS_FOCUSED;
    wm::SendMessageW(
        hwnd,
        Controls::LVM_SETITEMSTATE,
        index as usize,
        &item as *const _ as LPARAM,
    );
}

/// One cell's text (used by the tests to check what the list really shows).
#[cfg(test)]
pub unsafe fn list_cell(hwnd: HWND, row: i32, sub: i32) -> String {
    let mut buf = [0u16; 256];
    let mut item: Controls::LVITEMW = std::mem::zeroed();
    item.iSubItem = sub;
    item.pszText = buf.as_mut_ptr();
    item.cchTextMax = buf.len() as i32;
    let n = wm::SendMessageW(hwnd, Controls::LVM_GETITEMTEXTW, row as usize, &mut item as *mut _ as LPARAM);
    String::from_utf16_lossy(&buf[..n.max(0) as usize])
}

pub unsafe fn make_tabs(parent: HWND, id: i32, r: Rect, font: HFONT) -> HWND {
    create_control(
        parent,
        Controls::WC_TABCONTROLW,
        "",
        Controls::TCS_FOCUSNEVER | wm::WS_TABSTOP,
        wm::WS_EX_CONTROLPARENT,
        id,
        r,
        font,
    )
}

pub unsafe fn tabs_add(hwnd: HWND, labels: &[&str]) {
    let _g = suppress();
    for (i, label) in labels.iter().enumerate() {
        let label_w = wide(label);
        let mut item: Controls::TCITEMW = std::mem::zeroed();
        item.mask = Controls::TCIF_TEXT;
        item.pszText = label_w.as_ptr() as windows_sys::core::PWSTR;
        wm::SendMessageW(
            hwnd,
            Controls::TCM_INSERTITEMW,
            i,
            &item as *const _ as LPARAM,
        );
    }
}

pub unsafe fn tabs_sel(hwnd: HWND) -> i32 {
    wm::SendMessageW(hwnd, Controls::TCM_GETCURSEL, 0, 0) as i32
}

pub unsafe fn tabs_set_sel(hwnd: HWND, index: i32) {
    let _g = suppress();
    wm::SendMessageW(hwnd, Controls::TCM_SETCURSEL, index as usize, 0);
}

pub fn notify_code(lparam: LPARAM) -> u32 {
    unsafe { (*(lparam as *const Controls::NMHDR)).code }
}

pub fn notify_id(lparam: LPARAM) -> i32 {
    unsafe { (*(lparam as *const Controls::NMHDR)).idFrom as i32 }
}

pub unsafe fn tv_item_change(lparam: LPARAM) -> (Controls::HTREEITEM, u32, u32) {
    let n = &*(lparam as *const Controls::NMTVITEMCHANGE);
    (n.hItem, n.uStateNew, n.uStateOld)
}

/// True when a `TVN_ITEMCHANGED` notification reports a check-box change.
///
/// Selection and expansion changes arrive through the same notification, and a
/// click on an item that is not selected yet sends both in one go. Only the
/// state-image change is the user ticking the box, so only that one may be
/// treated as a check (otherwise the selection notification consumes the
/// click's provenance and the real toggle is dropped).
pub fn check_state_changed(u_state_new: u32, u_state_old: u32) -> bool {
    (u_state_new ^ u_state_old) & Controls::TVIS_STATEIMAGEMASK != 0
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_a_state_image_change_counts_as_a_check() {
        let image = Controls::TVIS_STATEIMAGEMASK;
        let selected = Controls::TVIS_SELECTED;
        let expanded = Controls::TVIS_EXPANDED;
        // The box was ticked, and the same click also selected the item.
        assert!(check_state_changed(image | selected, selected));
        assert!(check_state_changed(selected, image | selected));
        // Selection-only and expansion-only changes are not checks.
        assert!(!check_state_changed(selected, 0));
        assert!(!check_state_changed(0, selected));
        assert!(!check_state_changed(expanded | selected, selected));
    }
}
