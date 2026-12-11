//! Acceleration page: right control panel + six sub-tabs.

use std::collections::{HashMap, HashSet};

use windows_sys::Win32::Foundation::HWND;
use windows_sys::Win32::UI::Controls::{HTREEITEM, TVI_ROOT};
use windows_sys::Win32::UI::WindowsAndMessaging as wm;

use wtlite_core::model::{AccelerateProject, ProxyMode};

use crate::win32::{self, controls, Rect};
use crate::{ids, state, App};

#[derive(Clone, Debug)]
pub enum NodeRef {
    Group(String),
    /// A container project (a row with leaves under it). Its box is the "all of
    /// these" switch, because the tree gives every row a check box whether the
    /// model asked for one or not.
    Container(String),
    Leaf(String),
}

pub unsafe fn build(app: &mut App) {
    let h = app.hwnd;
    let ui = app.fonts.ui;
    let bold = app.fonts.bold;

    app.ui.accel_heading = crate::pages::left_label(h, "加速控制", ids::ACCEL_HEADING, bold);
    app.ui.start = win32::create_control(
        h,
        windows_sys::Win32::UI::Controls::WC_BUTTONW,
        "启动加速",
        wm::BS_PUSHBUTTON as u32 | wm::WS_TABSTOP,
        0,
        ids::START,
        Rect::default(),
        app.fonts.button,
    );
    app.ui.mode_label = crate::pages::left_label(h, "加速模式:", ids::MODE_LABEL, ui);
    app.ui.mode_combo = crate::pages::combo(h, ids::MODE_COMBO, ui, false);
    let modes: Vec<&str> = ProxyMode::available()
        .iter()
        .map(|m| m.display_name())
        .collect();
    win32::combo_fill(app.ui.mode_combo, &modes);
    win32::set_combo_sel(
        app.ui.mode_combo,
        state::mode_index(app.settings.proxy.proxy_mode),
    );
    app.ui.proxy_settings = crate::pages::button(h, "代理设置", ids::PROXY_SETTINGS, ui);

    app.ui.cert_heading = crate::pages::left_label(h, "证书", ids::CERT_HEADING, bold);
    app.ui.cert_install = crate::pages::button(h, "安装证书", ids::CERT_INSTALL, ui);
    app.ui.cert_remove = crate::pages::button(h, "删除证书", ids::CERT_REMOVE, ui);
    app.ui.cert_view = crate::pages::button(h, "查看", ids::CERT_VIEW, ui);
    app.ui.cert_open_dir = crate::pages::button(h, "打开目录", ids::CERT_OPEN_DIR, ui);

    app.ui.hosts_heading = crate::pages::left_label(h, "Hosts", ids::HOSTS_HEADING, bold);
    app.ui.hosts_edit = crate::pages::button(h, "编辑", ids::HOSTS_EDIT, ui);
    app.ui.hosts_reset = crate::pages::button(h, "重置", ids::HOSTS_RESET, ui);
    app.ui.hosts_open = crate::pages::button(h, "打开", ids::HOSTS_OPEN, ui);
    app.ui.open_log_dir = crate::pages::button(h, "打开日志目录", ids::OPEN_LOG_DIR, ui);

    app.ui.acc_tabs = controls::make_tabs(h, ids::ACC_TABS, Rect::default(), ui);
    controls::tabs_add(
        app.ui.acc_tabs,
        &[
            "平台加速",
            "服务",
            "加速脚本",
            "代理日志",
            "流量统计",
            "网络检测",
        ],
    );
    controls::tabs_set_sel(app.ui.acc_tabs, 0);

    app.ui.platform_tree = controls::make_tree(h, ids::PLATFORM_TREE, Rect::default(), ui, false);
    app.ui.services_tree = controls::make_tree(h, ids::SERVICES_TREE, Rect::default(), ui, true);

    app.ui.script_enable = crate::pages::checkbox(h, "启用加速脚本", ids::SCRIPT_ENABLE, ui);
    win32::set_check(app.ui.script_enable, app.settings.proxy.is_enable_script);
    app.ui.script_desc = crate::pages::wrap_label(
        h,
        "加速脚本用于自定义域名匹配与转发规则。当前版本提供基础开关。",
        ids::SCRIPT_DESC,
        ui,
    );

    app.ui.logs_clear = crate::pages::button(h, "清空", ids::LOGS_CLEAR, ui);
    app.ui.logs_label =
        crate::pages::left_label(h, "代理日志（最新 1000 条）", ids::LOGS_LABEL, ui);
    app.ui.logs_bg =
        crate::pages::left_label(h, "", ids::LOGS_BG, app.fonts.ui);
    app.ui.logs_edit = win32::create_control(
        h,
        windows_sys::Win32::UI::Controls::WC_EDITW,
        "",
        wm::ES_MULTILINE as u32
            | wm::ES_READONLY as u32
            | wm::ES_AUTOVSCROLL as u32
            | wm::WS_VSCROLL
            | wm::WS_TABSTOP,
        0,
        ids::LOGS_EDIT,
        Rect::default(),
        app.fonts.log,
    );
    // The backdrop and the text share one rectangle, so the stacking has to be
    // stated instead of inherited from creation order: with the static on top the
    // panel is a solid black block and none of the log text is visible.
    win32::place_under(app.ui.logs_bg, app.ui.logs_edit);

    app.ui.traffic_up = crate::pages::left_label(
        h,
        &state::flow_line("上行流量", 0, 0.0),
        ids::TRAFFIC_UP,
        ui,
    );
    app.ui.traffic_down = crate::pages::left_label(
        h,
        &state::flow_line("下行流量", 0, 0.0),
        ids::TRAFFIC_DOWN,
        ui,
    );
    app.ui.traffic_total = crate::pages::left_label(
        h,
        // The same units the refresh writes, so the label does not switch from
        // "0 字节" to "0.00 B" the first time the page is opened.
        &format!("总流量: {}", state::display_file_size(0.0)),
        ids::TRAFFIC_TOTAL,
        ui,
    );
    app.ui.traffic_chart = crate::pages::owner_draw(h, ids::TRAFFIC_CHART, ui);
    app.ui.traffic_list = controls::make_list(h, ids::TRAFFIC_LIST, Rect::default(), ui);
    controls::list_columns(app.ui.traffic_list, &[("域名", 300), ("流量", 100)]);

    app.ui.nettest_start = crate::pages::button(h, "开始检测", ids::NETTEST_START, ui);
    app.ui.nettest_hint =
        crate::pages::left_label(h, "点击“开始检测”运行网络诊断。", ids::NETTEST_HINT, ui);
    app.ui.nettest_list = controls::make_list(h, ids::NETTEST_LIST, Rect::default(), ui);
    controls::list_columns(app.ui.nettest_list, &[("项目", 200), ("结果", 300)]);

    rebuild_platform(app);
    rebuild_services(app);
    sync_checks(app);
    refresh_nettest(app);
}

pub unsafe fn rebuild_platform(app: &mut App) {
    let tree = app.ui.platform_tree;
    if tree.is_null() {
        return;
    }
    // A rebuild replaces the rows of a tree the user may already be looking at:
    // the fetched manifest arrives a moment after startup, and a rebuild used to
    // reopen every group and jump the view back to the first row under the
    // user's hands. Keep the rows that were closed - new rows start open like
    // every other - and the row that was at the top of the view.
    let mut closed: HashSet<String> = HashSet::new();
    for (item, node) in &app.platform_nodes {
        if !controls::tree_expanded(tree, *item) {
            closed.insert(row_key(node));
        }
    }
    let top = app
        .platform_nodes
        .get(&controls::tree_first_visible(tree))
        .map(row_key);

    controls::suspend_redraw(tree);
    controls::tree_clear(tree);
    app.platform_nodes.clear();
    app.platform_groups.clear();
    app.platform_leaves.clear();

    for g in &app.groups {
        let label = format!("{} ({} 项)", g.name, state::count_group_leaves(g));
        let group_item =
            controls::tree_insert(tree, TVI_ROOT, &label, state::group_enabled(g));
        if group_item == 0 {
            continue;
        }
        app.platform_nodes
            .insert(group_item, NodeRef::Group(g.name.clone()));
        app.platform_groups.insert(g.name.clone(), group_item);
        for p in &g.items {
            insert_project(
                tree,
                group_item,
                p,
                &mut app.platform_nodes,
                &mut app.platform_leaves,
                &closed,
            );
        }
        // The previous UI had every group open by default (`collapsed` empty meant
        // "all expanded"). Expanding only now, once the children exist, is also
        // the only way the state sticks: an item without children cannot expand.
        if !closed.contains(&row_key(&NodeRef::Group(g.name.clone()))) {
            controls::tree_expand(tree, group_item);
        }
    }
    controls::resume_redraw(tree);
    match top.and_then(|key| find_row(app, &key)) {
        Some(item) => controls::tree_scroll_view_top(tree, item),
        None => controls::tree_scroll_top(tree),
    }
}

/// The identity of a row, so a rebuild can find the same row in the new tree.
/// Rows are keyed by what they stand for, not by the control handle, which the
/// rebuild replaces.
fn row_key(node: &NodeRef) -> String {
    match node {
        NodeRef::Group(name) => format!("g:{name}"),
        NodeRef::Container(id) => format!("c:{id}"),
        NodeRef::Leaf(id) => format!("l:{id}"),
    }
}

fn find_row(app: &App, key: &str) -> Option<HTREEITEM> {
    app.platform_nodes
        .iter()
        .find(|(_, node)| row_key(node) == key)
        .map(|(item, _)| *item)
}

unsafe fn insert_project(
    tree: HWND,
    parent: HTREEITEM,
    p: &AccelerateProject,
    nodes: &mut HashMap<isize, NodeRef>,
    leaves: &mut HashMap<String, HTREEITEM>,
    closed: &HashSet<String>,
) {
    if p.items.is_empty() {
        let label = format!(
            "{} ({} 个域名)",
            p.name,
            state::count_domains(&p.listen_domain_names)
        );
        let item = controls::tree_insert(
            tree,
            parent,
            &label,
            p.three_state_enable == Some(true),
        );
        if item != 0 {
            nodes.insert(item, NodeRef::Leaf(p.id.clone()));
            leaves.insert(p.id.clone(), item);
        }
    } else {
        let label = format!("{} ({} 项)", p.name, state::count_project_leaves(p));
        let item = controls::tree_insert(
            tree,
            parent,
            &label,
            state::container_enabled(p),
        );
        if item != 0 {
            nodes.insert(item, NodeRef::Container(p.id.clone()));
        }
        for c in &p.items {
            insert_project(tree, item, c, nodes, leaves, closed);
        }
        // Containers were `default_open(true)` in the previous UI.
        if !closed.contains(&row_key(&NodeRef::Container(p.id.clone()))) {
            controls::tree_expand(tree, item);
        }
    }
}

pub unsafe fn rebuild_services(app: &mut App) {
    let tree = app.ui.services_tree;
    if tree.is_null() {
        return;
    }
    controls::suspend_redraw(tree);
    controls::tree_clear(tree);
    app.services_leaves.clear();
    app.service_groups.clear();
    // Same as the platform tree: a rebuild must not reopen a group the user
    // closed, nor move the view away from the row they were reading.
    let mut closed: HashSet<String> = HashSet::new();
    for (name, item) in &app.service_groups {
        if !controls::tree_expanded(tree, *item) {
            closed.insert(name.clone());
        }
    }
    let top = app
        .services_leaves
        .values()
        .chain(app.service_groups.values())
        .find(|item| **item == controls::tree_first_visible(tree))
        .copied();
    for g in &app.groups {
        // A group row carries a box like every other row, so it is the "all of
        // this group" switch (`state::group_enabled`), not decoration.
        let group_item = controls::tree_insert(
            tree,
            TVI_ROOT,
            &g.name,
            state::group_enabled(g),
        );
        if group_item == 0 {
            continue;
        }
        app.service_groups.insert(g.name.clone(), group_item);
        for p in &g.items {
            insert_service_leaves(tree, group_item, p, &mut app.services_leaves);
        }
        // Every group is a plain header here, so it has to be open or the whole
        // service list is just group names.
        if !closed.contains(&g.name) {
            controls::tree_expand(tree, group_item);
        }
    }
    controls::resume_redraw(tree);
    match top.and_then(|old| {
        app.services_leaves
            .iter()
            .find(|(_, item)| **item == old)
            .map(|(id, _)| id.clone())
    }) {
        Some(id) => match app.services_leaves.get(&id) {
            Some(item) => controls::tree_scroll_view_top(tree, *item),
            None => controls::tree_scroll_top(tree),
        },
        None => controls::tree_scroll_top(tree),
    }
}

unsafe fn insert_service_leaves(
    tree: HWND,
    parent: HTREEITEM,
    p: &AccelerateProject,
    leaves: &mut HashMap<String, HTREEITEM>,
) {
    if p.items.is_empty() {
        let item = controls::tree_insert(
            tree,
            parent,
            &p.name,
            p.three_state_enable == Some(true),
        );
        if item != 0 {
            leaves.insert(p.id.clone(), item);
        }
    } else {
        for c in &p.items {
            insert_service_leaves(tree, parent, c, leaves);
        }
    }
}

/// Write one row's box, but only when it does not already show that state. A
/// toggle used to rewrite every row of both trees, and every `TVM_SETITEM`
/// invalidates its row, so the control repainted the whole list on each click -
/// the visible flicker and the pause after ticking a box.
unsafe fn set_if_changed(tree: HWND, item: HTREEITEM, on: bool) {
    if controls::tree_check(tree, item) != Some(on) {
        controls::tree_set_check(tree, item, on);
    }
}

pub unsafe fn sync_checks(app: &mut App) {
    let states = state::leaf_states(&app.groups);
    for (id, item) in &app.platform_leaves {
        if let Some(on) = states.get(id) {
            set_if_changed(app.ui.platform_tree, *item, *on);
        }
    }
    for g in &app.groups {
        if let Some(item) = app.platform_groups.get(&g.name) {
            set_if_changed(app.ui.platform_tree, *item, state::group_enabled(g));
        }
    }
    // Container rows: every row of a check-box tree shows a box, so the box has
    // to say something. "All leaves below are on" is the only state it can show.
    for (item, node) in &app.platform_nodes {
        if let NodeRef::Container(id) = node {
            if let Some(p) = state::project(&app.groups, id) {
                set_if_changed(app.ui.platform_tree, *item, state::container_enabled(p));
            }
        }
    }
    for (id, item) in &app.services_leaves {
        if let Some(on) = states.get(id) {
            set_if_changed(app.ui.services_tree, *item, *on);
        }
    }
    for g in &app.groups {
        if let Some(item) = app.service_groups.get(&g.name) {
            set_if_changed(app.ui.services_tree, *item, state::group_enabled(g));
        }
    }
}

/// Apply the check state a `TVN_ITEMCHANGED` reports to the platform tree.
///
/// `ctrl` is taken from the notification's `uStateNew`, not read back with
/// `TVM_GETITEM`: during the notification the control still answers with the
/// old image, so a re-read made every real click look like a repeat of the model
/// and the click was dropped.
pub unsafe fn on_platform_check(app: &mut App, item: HTREEITEM, ctrl: bool) {
    // Only a state-image change reaches this handler, so the click recorded for
    // this tree is the one that ticked the box.
    let clicked = crate::take_tree_input(app.ui.platform_tree);
    let Some(node) = app.platform_nodes.get(&item).cloned() else {
        return;
    };
    // Programmatic TVM_SETITEM notifications can arrive after the suppression
    // guard has been dropped. If the control already agrees with the model this
    // is not a user action, so it must not be applied again.
    match node {
        NodeRef::Group(name) => {
            let model = app
                .groups
                .iter()
                .find(|g| g.name == name)
                .map(state::group_enabled);
            if model == Some(ctrl) {
                return;
            }
            if !clicked {
                // No click produced this change, so it is the control initialising
                // or resetting its own state image - first paint, expanding a row
                // that was collapsed then, or a programmatic write arriving after
                // its guard was dropped. Only a click may move the model; put the
                // control back on the model instead.
                if let Some(on) = model {
                    controls::tree_set_check(app.ui.platform_tree, item, on);
                }
                return;
            }
            if state::set_group(&mut app.groups, &name, ctrl) {
                commit(app);
            }
        }
        NodeRef::Container(id) => {
            let model = state::project(&app.groups, &id).map(state::container_enabled);
            if model == Some(ctrl) {
                return;
            }
            if !clicked {
                if let Some(on) = model {
                    controls::tree_set_check(app.ui.platform_tree, item, on);
                }
                return;
            }
            if state::set_container(&mut app.groups, &id, ctrl) {
                commit(app);
            }
        }
        NodeRef::Leaf(id) => {
            let model = state::leaf_states(&app.groups).get(&id).copied();
            if model == Some(ctrl) {
                return;
            }
            if !clicked {
                if let Some(on) = model {
                    controls::tree_set_check(app.ui.platform_tree, item, on);
                }
                return;
            }
            if state::set_leaf(&mut app.groups, &id, ctrl) {
                commit(app);
            }
        }
    }
}

/// Same as `on_platform_check`, for the services tree.
pub unsafe fn on_service_check(app: &mut App, item: HTREEITEM, ctrl: bool) {
    let clicked = crate::take_tree_input(app.ui.services_tree);
    // Group rows carry a box too; it switches the whole group, exactly like the
    // platform tree's group row.
    if let Some((name, _)) = app
        .service_groups
        .iter()
        .find(|(_, h)| **h == item)
        .map(|(name, h)| (name.clone(), *h))
    {
        let model = app
            .groups
            .iter()
            .find(|g| g.name == name)
            .map(state::group_enabled);
        if model == Some(ctrl) {
            return;
        }
        if !clicked {
            if let Some(on) = model {
                controls::tree_set_check(app.ui.services_tree, item, on);
            }
            return;
        }
        if state::set_group(&mut app.groups, &name, ctrl) {
            commit(app);
        }
        return;
    }
    let Some(id) = app
        .services_leaves
        .iter()
        .find_map(|(id, h)| (*h == item).then(|| id.clone()))
    else {
        return;
    };
    let model = state::leaf_states(&app.groups).get(&id).copied();
    if model == Some(ctrl) {
        return;
    }
    if !clicked {
        if let Some(on) = model {
            controls::tree_set_check(app.ui.services_tree, item, on);
        }
        return;
    }
    if state::set_leaf(&mut app.groups, &id, ctrl) {
        commit(app);
    }
}

fn commit(app: &mut App) {
    let ids = state::enabled_ids(&app.groups);
    app.accel.apply_enabled(&ids);
    // The original writes `SupportProxyServicesStatus` on every toggle
    // (`ProxyService` L76-L77), not only when acceleration starts, so a selection
    // made and then abandoned still survives the next start.
    app.settings.proxy.support_proxy_services_status = ids;
    let _ = app.save_settings();
    unsafe { sync_checks(app) };
}

pub unsafe fn refresh_logs(app: &mut App) {
    let text = state::logs_text(&app.logs);
    win32::set_text(app.ui.logs_edit, &text);
    app.logs_dirty = false;
}

/// Rewriting the log text replaces the whole edit content, which drops the
/// selection, the caret and the scroll offset. Both signals below mean the user
/// is reading that panel right now - text is selected, or the panel is scrolled
/// away from the newest line at the top - and the pending refresh waits until
/// they are done instead of yanking the content out from under them.
///
/// Focus alone is deliberately not a signal: a single click to read the panel
/// would then freeze it until the user clicked somewhere else, which looks like a
/// log that stopped working.
pub unsafe fn logs_paused(app: &App) -> bool {
    let (start, end) = win32::edit_selection(app.ui.logs_edit);
    start != end || win32::edit_first_visible_line(app.ui.logs_edit) > 0
}

pub unsafe fn refresh_traffic(app: &mut App) {
    let stats = app.proxy.stats();
    let (up_line, down_line, total, rows, read_rate, write_rate) = {
        let mut s = stats.lock().unwrap();
        // `ProxyChartView.FlushFlowChartAsync` asks for the statistics once a second
        // and shows `TotalRead` / `TotalWrite` - the read side is what the browser
        // sent (上行), the write side what came back (下行). The rate is the sliding
        // five-second window, which the original only draws into the chart.
        let flow = s.statistics(std::time::Instant::now());
        let (total, rows) = state::traffic_snapshot(s.total_bytes, &s.by_domain);
        (
            state::flow_line("上行流量", flow.total_read, flow.read_rate),
            state::flow_line("下行流量", flow.total_write, flow.write_rate),
            total,
            rows,
            flow.read_rate,
            flow.write_rate,
        )
    };
    // The chart samples once per refresh, whether or not the text changed: an
    // idle window has to show a flat line, not a frozen one.
    app.chart.push(read_rate, write_rate);
    win32::invalidate(app.ui.traffic_chart);
    if up_line == app.traffic_up_line
        && down_line == app.traffic_down_line
        && total == app.traffic_total
        && rows == app.traffic_rows
    {
        return;
    }
    // The same domains in the same order only moved their byte counts: update
    // those cells in place so this once-a-second refresh keeps the table's
    // selection and scroll offset. A rank change rebuilds the rows below.
    let same_domains = app.traffic_rows.len() == rows.len()
        && app
            .traffic_rows
            .iter()
            .zip(rows.iter())
            .all(|(before, current)| before.0 == current.0);
    app.traffic_up_line = up_line;
    app.traffic_down_line = down_line;
    app.traffic_total = total;
    win32::set_text(app.ui.traffic_up, &app.traffic_up_line);
    win32::set_text(app.ui.traffic_down, &app.traffic_down_line);
    // Same unit formatting as the two lines above: "6144 字节" next to "6.00 KB"
    // is the same number written two ways.
    win32::set_text(
        app.ui.traffic_total,
        &format!("总流量: {}", state::display_file_size(total as f64)),
    );
    if same_domains {
        for (row, (_, bytes)) in rows.iter().enumerate() {
            // Formatted like the two flow lines above, not as a raw byte count.
            let text = state::display_file_size(*bytes as f64);
            controls::list_set_cell(app.ui.traffic_list, row as i32, 1, &text);
        }
    } else {
        controls::list_clear(app.ui.traffic_list);
        for (domain, bytes) in &rows {
            controls::list_add(
                app.ui.traffic_list,
                &[
                    domain.clone(),
                    state::display_file_size(*bytes as f64),
                ],
                0,
            );
        }
    }
    app.traffic_rows = rows;
}

pub unsafe fn refresh_nettest(app: &mut App) {
    controls::list_clear(app.ui.nettest_list);
    for r in &app.net_results {
        let color = match r.color {
            wtlite_core::nettest::TestColor::Green => 0,
            wtlite_core::nettest::TestColor::Orange => 1,
            wtlite_core::nettest::TestColor::Red => 2,
        };
        controls::list_add(
            app.ui.nettest_list,
            &[r.name.clone(), r.detail.clone()],
            color,
        );
    }
    sync_nettest_hint(app);
    refresh_nettest_button(app);
}

/// The hint belongs to the empty state: with results in the list the words
/// "click 开始检测" are just noise above them. `apply_visibility` only knows the
/// active tab, so this runs right after it on every layout pass - otherwise
/// restoring the window from the tray with results already present brings the
/// hint back.
pub unsafe fn sync_nettest_hint(app: &App) {
    let shown = app.main_tab == crate::types::MainTab::Accelerator
        && app.acc_tab == crate::types::AccTab::NetTest
        && app.net_results.is_empty();
    win32::set_visible(app.ui.nettest_hint, shown);
}

pub unsafe fn refresh_nettest_button(app: &mut App) {
    win32::set_text(
        app.ui.nettest_start,
        if app.testing {
            "检测中…"
        } else {
            "开始检测"
        },
    );
    win32::set_enabled(app.ui.nettest_start, !app.testing);
}

pub fn start_nettest(app: &mut App) {
    if app.testing {
        return;
    }
    app.testing = true;
    unsafe { refresh_nettest_button(app) };

    let (tx, rx) = std::sync::mpsc::channel();
    app.test_rx = Some(rx);
    std::thread::spawn(move || {
        use wtlite_core::nettest;
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build();
        let results = match rt {
            Ok(rt) => rt.block_on(async move {
                let mut results = Vec::new();
                results.push(nettest::check_nat().await);
                results.push(
                    nettest::check_doh("阿里 DoH", wtlite_core::dns::dns_const::DNS_ALI_DOH)
                        .await,
                );
                results.push(
                    nettest::check_doh("DNSPod DoH", wtlite_core::dns::dns_const::DNSPOD_DOH).await,
                );
                results.push(
                    nettest::check_doh("Google DoH", wtlite_core::dns::dns_const::GOOGLE_DOH).await,
                );
                results.push(nettest::check_ipv6().await);
                results
                    .push(nettest::check_domain("域名连接", nettest::default_test_domain()).await);
                results
            }),
            Err(e) => vec![nettest::TestResult {
                name: "网络检测".to_string(),
                detail: format!("初始化失败: {e}"),
                color: nettest::TestColor::Red,
                latency_ms: None,
            }],
        };
        let _ = tx.send(results);
    });
}

pub unsafe fn update_mode_combo(app: &mut App) {
    let idx = state::mode_index(app.settings.proxy.proxy_mode);
    win32::set_combo_sel(app.ui.mode_combo, idx);
}

pub fn test_result_color(lparam: isize) -> u32 {
    match lparam {
        0 => win32::rgb(0, 140, 0),
        1 => win32::rgb(190, 110, 0),
        _ => win32::rgb(200, 50, 50),
    }
}

/// Paint the flow chart: the page background, the two rate polylines in the
/// colours the original gives its labels (DodgerBlue = 上行, IndianRed = 下行),
/// and the window's ceiling at the top-left in the same size format the labels
/// use. The original's axes come from LiveCharts; the shape here is the same
/// two series over one scaled window.
pub unsafe fn draw_flow_chart(
    hdc: windows_sys::Win32::Graphics::Gdi::HDC,
    rect: &windows_sys::Win32::Foundation::RECT,
    chart: &state::FlowChart,
    font: windows_sys::Win32::Graphics::Gdi::HFONT,
) {
    use windows_sys::Win32::Graphics::Gdi as G;
    let w = (rect.right - rect.left).max(1);
    // The DC handed to an owner-drawn control is shared: everything selected
    // into it (the font, the pen colours, the text colour and background mode)
    // has to be put back before returning, or it leaks into whatever the system
    // draws with that DC next.
    let saved = G::SaveDC(hdc);
    // The same colour the page labels use (the system face colour), and a stock
    // brush - it must not be deleted.
    let bg = G::GetSysColorBrush(G::COLOR_BTNFACE);
    G::FillRect(hdc, rect, bg);
    G::SetBkMode(hdc, G::TRANSPARENT as i32);
    G::SelectObject(hdc, font as _);
    G::SetTextColor(hdc, win32::rgb(128, 128, 128));
    let caption = format!("{}/s", state::display_file_size(chart.ceiling()));
    let caption: Vec<u16> = caption.encode_utf16().collect();
    G::TextOutW(
        hdc,
        rect.left + 4,
        rect.top + 2,
        caption.as_ptr(),
        caption.len() as i32,
    );
    // The caption's line stays out of the plot. Measuring the text instead of
    // assuming a height keeps that true at every DPI: the highest sample is drawn
    // at the top of the plot area, and a fixed 16 px offset put it through the
    // bottom of the caption at 125 % and above.
    let mut text_size = windows_sys::Win32::Foundation::SIZE { cx: 0, cy: 0 };
    G::GetTextExtentPoint32W(
        hdc,
        caption.as_ptr(),
        caption.len() as i32,
        &mut text_size,
    );
    let plot_top = rect.top + 2 + text_size.cy.max(1) + 3;
    let plot_h = (rect.bottom - plot_top).max(1);
    for (write, colour) in [
        (false, win32::rgb(30, 144, 255)),
        (true, win32::rgb(205, 92, 92)),
    ] {
        let points = chart.points(write, w - 1, plot_h - 1);
        if points.len() < 2 {
            continue;
        }
        let pen = G::CreatePen(G::PS_SOLID, 2, colour);
        let old = G::SelectObject(hdc, pen as _);
        let pts: Vec<windows_sys::Win32::Foundation::POINT> = points
            .iter()
            .map(|(x, y)| windows_sys::Win32::Foundation::POINT {
                x: rect.left + *x,
                y: plot_top + *y,
            })
            .collect();
        G::Polyline(hdc, pts.as_ptr(), pts.len() as i32);
        G::SelectObject(hdc, old);
        G::DeleteObject(pen as _);
    }
    G::RestoreDC(hdc, saved);
}
