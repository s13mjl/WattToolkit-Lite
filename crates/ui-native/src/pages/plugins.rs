//! Plugins page: installed plugins on the left, the selected plugin's metadata
//! and declared entries on the right. Read-only; enabling entries stays in the
//! acceleration tree and 「重新加载」 re-scans the plugins directory.

use windows_sys::Win32::UI::Controls;
use windows_sys::Win32::UI::WindowsAndMessaging as wm;

use wtlite_core::model::{AccelerateProject, ProxyType};
use wtlite_core::plugin::LoadedPlugin;

use crate::win32::{self, controls, Rect};
use crate::{ids, state, App};

pub unsafe fn build(app: &mut App) {
    let h = app.hwnd;
    let ui = app.fonts.ui;
    let bold = app.fonts.bold;

    app.ui.plugins_heading = crate::pages::left_label(h, "插件", ids::PLUGINS_HEADING, bold);
    app.ui.plugins_count = crate::pages::left_label(h, "", ids::PLUGINS_COUNT, ui);
    app.ui.plugins_reload = crate::pages::button(h, "重新加载", ids::PLUGINS_RELOAD, ui);
    app.ui.plugins_list = controls::make_list(h, ids::PLUGINS_LIST, Rect::default(), ui);
    controls::list_columns(app.ui.plugins_list, &[("名称", 150), ("版本", 80)]);
    app.ui.plugins_detail = win32::create_control(
        h,
        Controls::WC_EDITW,
        "",
        wm::ES_MULTILINE as u32
            | wm::ES_READONLY as u32
            | wm::ES_AUTOVSCROLL as u32
            | wm::WS_VSCROLL
            | wm::WS_TABSTOP,
        wm::WS_EX_CLIENTEDGE,
        ids::PLUGINS_DETAIL,
        Rect::default(),
        ui,
    );
    rebuild(app);
}

/// Refill the plugin list from `app.plugins`, keep the selected row when it
/// still exists (the first row otherwise) and show its details.
pub unsafe fn rebuild(app: &mut App) {
    let list = app.ui.plugins_list;
    if list.is_null() {
        return;
    }
    controls::suspend_redraw(list);
    controls::list_clear(list);
    for plugin in &app.plugins {
        let version = if plugin.version.is_empty() {
            "-".to_string()
        } else {
            plugin.version.clone()
        };
        controls::list_add(list, &[plugin.name.clone(), version], 0);
    }
    controls::resume_redraw(list);
    if app.plugins.is_empty() || app.plugin_selected >= app.plugins.len() {
        app.plugin_selected = 0;
    }
    if !app.plugins.is_empty() {
        controls::list_select(list, app.plugin_selected as i32);
    }
    win32::set_text(
        app.ui.plugins_count,
        &format!("共 {} 个插件", app.plugins.len()),
    );
    refresh_detail(app);
}

/// The list view reported that row `index` is selected.
pub fn on_select(app: &mut App, index: usize) {
    if index >= app.plugins.len() {
        return;
    }
    app.plugin_selected = index;
    unsafe { refresh_detail(app) };
}

pub unsafe fn refresh_detail(app: &mut App) {
    if app.ui.plugins_detail.is_null() {
        return;
    }
    let text = match app.plugins.get(app.plugin_selected) {
        Some(plugin) => detail_text(plugin),
        None => empty_text(),
    };
    win32::set_text(app.ui.plugins_detail, &for_edit(&text));
}

/// A multiline edit control only starts a new line on CRLF; plain `\n` is
/// swallowed and the whole detail ends up as one running paragraph.
fn for_edit(text: &str) -> String {
    text.replace("\r\n", "\n").replace('\n', "\r\n")
}

fn empty_text() -> String {
    let dir = wtlite_core::paths::plugins_dir();
    format!(
        "未安装插件\n\n将插件文件（plugin.json 或包含 plugin.json 的目录）放入以下目录，然后点击右上角「重新加载」：\n\n{}\n\n插件格式与示例见 docs/plugin-development.md。",
        dir.display()
    )
}

fn domains_list(value: &str) -> String {
    state::split_domains(value).join(", ")
}

pub fn detail_text(plugin: &LoadedPlugin) -> String {
    let mut out = String::new();
    out.push_str(plugin.name.trim());
    if !plugin.version.is_empty() {
        out.push_str(&format!("  版本 {}", plugin.version));
    }
    out.push('\n');
    out.push_str(&format!("插件 ID：{}\n", plugin.id));
    if !plugin.author.is_empty() {
        out.push_str(&format!("作者：{}\n", plugin.author));
    }
    if !plugin.homepage.is_empty() {
        out.push_str(&format!("主页：{}\n", plugin.homepage));
    }
    if !plugin.description.is_empty() {
        out.push_str(&format!("描述：{}\n", plugin.description));
    }
    out.push_str(&format!("文件：{}\n", plugin.source.display()));
    let (rules, domains) = state::plugin_counts(&plugin.groups);
    out.push_str(&format!(
        "统计：{} 个分组，{} 条规则，{} 个域名\n",
        plugin.groups.len(),
        rules,
        domains
    ));
    for group in &plugin.groups {
        out.push_str(&format!("\n== 分组：{} ==\n", group.name));
        for project in &group.items {
            write_project(project, 0, &mut out);
        }
    }
    out
}

fn write_project(p: &AccelerateProject, depth: usize, out: &mut String) {
    let indent = "  ".repeat(depth);
    let has_domains = !p.match_domain_names.trim().is_empty();
    out.push_str(&format!("{indent}- {}", p.name));
    if p.items.is_empty() {
        if has_domains {
            let label = if p.three_state_enable == Some(true) {
                "默认启用"
            } else {
                "默认停用"
            };
            out.push_str(&format!("  [{label}]"));
        }
    } else {
        out.push_str(&format!("  （{} 项）", state::count_project_leaves(p)));
    }
    out.push('\n');
    if has_domains {
        let pad = format!("{indent}    ");
        out.push_str(&format!(
            "{pad}匹配域名：{}\n",
            domains_list(&p.match_domain_names)
        ));
        if !p.listen_domain_names.trim().is_empty() {
            out.push_str(&format!(
                "{pad}监听域名：{}\n",
                domains_list(&p.listen_domain_names)
            ));
        }
        if let Some(forward) = p
            .forward_domain_names
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            out.push_str(&format!("{pad}转发目标：{forward}\n"));
        }
        if !p.ip_address.is_empty() {
            let ips: Vec<String> = p.ip_address.iter().map(ToString::to_string).collect();
            out.push_str(&format!("{pad}额外 IP：{}\n", ips.join(", ")));
        }
        let kind = match p.proxy_type {
            ProxyType::Redirect => "重定向（Redirect）",
            _ => "本地（Normal）",
        };
        out.push_str(&format!("{pad}代理类型：{kind}\n"));
        if p.proxy_type == ProxyType::Redirect || p.port != 443 {
            out.push_str(&format!("{pad}端口：{}\n", p.port));
        }
        if let Some(sni) = p
            .fake_server_name
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            out.push_str(&format!("{pad}SNI：{sni}\n"));
        }
        if let Some(ua) = p
            .fake_user_agent
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            out.push_str(&format!("{pad}User-Agent：{ua}\n"));
        }
        if p.ignore_ssl_cert_verification {
            out.push_str(&format!("{pad}忽略证书校验：是\n"));
        }
    }
    for child in &p.items {
        write_project(child, depth + 1, out);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_edit_control_gets_crlf_line_breaks() {
        let converted = for_edit("a\nb\r\nc\n\n");
        assert_eq!(converted, "a\r\nb\r\nc\r\n\r\n");
        assert!(
            !converted.replace("\r\n", "").contains('\n'),
            "no bare LF may reach the edit control"
        );
    }

    #[test]
    fn the_detail_text_lists_metadata_and_declared_entries() {
        use wtlite_core::model::AccelerateProjectGroup;
        let plugin = LoadedPlugin {
            id: "com.example.view".into(),
            name: "示例站点".into(),
            version: "1.0.0".into(),
            description: "只读详情测试".into(),
            author: "Tester".into(),
            homepage: "https://example.com".into(),
            source: std::path::PathBuf::from(r"C:\plugins\demo\plugin.json"),
            groups: vec![AccelerateProjectGroup {
                name: "示例分组".into(),
                items: vec![
                    AccelerateProject {
                        id: "plugin:com.example.view:site".into(),
                        name: "Example".into(),
                        order: 0,
                        proxy_type: ProxyType::Normal,
                        match_domain_names: "example.com;*.example.com".into(),
                        forward_domain_names: Some("203.0.113.10".into()),
                        ip_address: vec!["203.0.113.11".parse().unwrap()],
                        ignore_ssl_cert_verification: true,
                        port: 443,
                        fake_server_name: Some("@domain".into()),
                        fake_user_agent: Some("Chrome/150".into()),
                        listen_domain_names: "example.com".into(),
                        checked: true,
                        three_state_enable: Some(true),
                        items: Vec::new(),
                    },
                    AccelerateProject {
                        id: "plugin:com.example.view:cat".into(),
                        name: "Category".into(),
                        match_domain_names: String::new(),
                        three_state_enable: Some(false),
                        items: vec![AccelerateProject {
                            id: "plugin:com.example.view:inner".into(),
                            name: "Inner".into(),
                            match_domain_names: "inner.example".into(),
                            checked: false,
                            three_state_enable: Some(false),
                            ..Default::default()
                        }],
                        ..Default::default()
                    },
                ],
                ..Default::default()
            }],
        };
        let text = detail_text(&plugin);
        assert!(text.contains("示例站点  版本 1.0.0"), "{text}");
        assert!(text.contains("插件 ID：com.example.view"), "{text}");
        assert!(text.contains("作者：Tester"), "{text}");
        assert!(text.contains("主页：https://example.com"), "{text}");
        assert!(text.contains("描述：只读详情测试"), "{text}");
        assert!(
            text.contains("文件：C:\\plugins\\demo\\plugin.json"),
            "{text}"
        );
        assert!(
            text.contains("统计：1 个分组，2 条规则，3 个域名"),
            "{text}"
        );
        assert!(text.contains("== 分组：示例分组 =="), "{text}");
        assert!(text.contains("- Example  [默认启用]"), "{text}");
        assert!(
            text.contains("匹配域名：example.com, *.example.com"),
            "{text}"
        );
        assert!(text.contains("监听域名：example.com"), "{text}");
        assert!(text.contains("转发目标：203.0.113.10"), "{text}");
        assert!(text.contains("额外 IP：203.0.113.11"), "{text}");
        assert!(text.contains("代理类型：本地（Normal）"), "{text}");
        assert!(text.contains("SNI：@domain"), "{text}");
        assert!(text.contains("User-Agent：Chrome/150"), "{text}");
        assert!(text.contains("忽略证书校验：是"), "{text}");
        assert!(text.contains("- Category  （1 项）"), "{text}");
        assert!(text.contains("- Inner  [默认停用]"), "{text}");
    }
}
