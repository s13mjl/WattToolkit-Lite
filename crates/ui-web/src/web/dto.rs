//! The JSON documents the page reads; their shapes are mirrored in
//! `web/src/types.ts`.

use serde::Serialize;
use wtlite_core::model::{AccelerateProject, AccelerateProjectGroup, ProxyMode, ProxyType};
use wtlite_core::nettest::TestColor;
use wtlite_core::plugin::LoadedPlugin;

use crate::app::App;
use crate::state;

pub const UPSTREAM_REPO_URL: &str = "https://github.com/BeyondDimension/SteamTools";
pub const SECONDARY_REPO_URL: &str = "https://github.com/s13mjl/WattToolkit-Lite";
const ABOUT_DESC: &str =
    "WattToolkit-Lite 是一个仅复现 WattToolkit 网络加速与设置功能的二次开发项目（Windows）。";
const SCRIPT_DESC: &str = "加速脚本用于自定义域名匹配与转发规则。当前版本提供基础开关。";
const DNS_HINT: &str = "提示: DNS 拦截模式需要 WinDivert 驱动，若驱动缺失将提示不可用。";
const TLS_HINT: &str = "提示: 关闭后本程序不再解密被代理的 HTTPS，只做端到端转发；Hosts 文件模式不受此开关影响。该开关在重启本程序后生效。";

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ToastDto {
    pub id: u64,
    pub text: String,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct StatusDto {
    pub running: bool,
    pub starting: bool,
    pub testing: bool,
    pub status_text: String,
    pub elapsed_secs: Option<u64>,
    /// Index into `modes`.
    pub mode: i32,
    pub modes: Vec<&'static str>,
    pub start_label: &'static str,
    pub start_enabled: bool,
    pub toast: Option<ToastDto>,
    pub log_seq: u64,
    pub tree_rev: u64,
    pub tray_enabled: bool,
    pub manifest_source: String,
    pub enabled: usize,
    pub version: &'static str,
}

pub fn status(app: &App) -> StatusDto {
    StatusDto {
        running: app.proxy.is_running(),
        starting: app.starting,
        testing: app.testing,
        status_text: app.status_text(),
        elapsed_secs: app.elapsed_secs(),
        mode: state::mode_index(app.settings.proxy.proxy_mode),
        modes: mode_names(),
        start_label: app.start_label(),
        start_enabled: app.start_enabled(),
        toast: app.toast.as_ref().map(|toast| ToastDto {
            id: toast.id,
            text: toast.text.clone(),
        }),
        log_seq: app.log_seq,
        tree_rev: app.tree_rev,
        tray_enabled: app.tray_enabled,
        manifest_source: app.accel.source(),
        enabled: state::enabled_ids(&app.groups).len(),
        version: wtlite_core::APP_VERSION,
    }
}

fn mode_names() -> Vec<&'static str> {
    ProxyMode::available()
        .iter()
        .map(ProxyMode::display_name)
        .collect()
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct TreeNodeDto {
    pub key: String,
    pub kind: &'static str,
    pub id: String,
    pub label: String,
    pub checked: bool,
    pub partial: bool,
    pub children: Vec<TreeNodeDto>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ServiceLeafDto {
    pub id: String,
    pub label: String,
    pub checked: bool,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ServiceGroupDto {
    pub id: String,
    pub label: String,
    pub checked: bool,
    pub partial: bool,
    pub leaves: Vec<ServiceLeafDto>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct TreeDto {
    pub rev: u64,
    pub platform: Vec<TreeNodeDto>,
    pub services: Vec<ServiceGroupDto>,
    pub enabled: usize,
}

pub fn tree(app: &App) -> TreeDto {
    TreeDto {
        rev: app.tree_rev,
        platform: app.groups.iter().map(group_node).collect(),
        services: app.groups.iter().map(service_group).collect(),
        enabled: state::enabled_ids(&app.groups).len(),
    }
}

/// A group row: the same label the old tree control showed, and a box that
/// means "every leaf below is on" - so a partly enabled group reports both
/// `partial` and `checked == false`.
fn group_node(g: &AccelerateProjectGroup) -> TreeNodeDto {
    let (on, total) = state::group_counts(g);
    TreeNodeDto {
        key: format!("g:{}", g.name),
        kind: "group",
        id: g.name.clone(),
        label: format!("{} ({} 项)", g.name, state::count_group_leaves(g)),
        checked: state::group_enabled(g),
        partial: on > 0 && on < total,
        children: g.items.iter().map(project_node).collect(),
    }
}

fn project_node(p: &AccelerateProject) -> TreeNodeDto {
    let (on, total) = state::project_counts(p);
    let (kind, key, label) = if p.items.is_empty() {
        (
            "leaf",
            format!("l:{}", p.id),
            format!(
                "{} ({} 个域名)",
                p.name,
                state::count_domains(&p.listen_domain_names)
            ),
        )
    } else {
        (
            "container",
            format!("c:{}", p.id),
            format!("{} ({} 项)", p.name, state::count_project_leaves(p)),
        )
    };
    TreeNodeDto {
        key,
        kind,
        id: p.id.clone(),
        label,
        checked: state::container_enabled(p),
        partial: on > 0 && on < total,
        children: p.items.iter().map(project_node).collect(),
    }
}

/// The 服务 tree shows every leaf of a group directly under the group row.
fn service_group(g: &AccelerateProjectGroup) -> ServiceGroupDto {
    let (on, total) = state::group_counts(g);
    let mut leaves = Vec::new();
    for p in &g.items {
        service_leaves(p, &mut leaves);
    }
    ServiceGroupDto {
        id: g.name.clone(),
        label: g.name.clone(),
        checked: state::group_enabled(g),
        partial: on > 0 && on < total,
        leaves,
    }
}

fn service_leaves(p: &AccelerateProject, out: &mut Vec<ServiceLeafDto>) {
    if p.items.is_empty() {
        out.push(ServiceLeafDto {
            id: p.id.clone(),
            label: p.name.clone(),
            checked: p.three_state_enable == Some(true),
        });
    } else {
        for child in &p.items {
            service_leaves(child, out);
        }
    }
}

#[derive(Serialize)]
pub struct LogLineDto {
    pub seq: u64,
    pub text: String,
}

#[derive(Serialize)]
pub struct LogsDto {
    pub seq: u64,
    pub reset: bool,
    pub lines: Vec<LogLineDto>,
}

/// The lines written after `since`, oldest first.
pub fn logs(app: &App, since: u64) -> LogsDto {
    let (reset, lines) = app.logs_since(since);
    LogsDto {
        seq: app.log_seq,
        reset,
        lines: lines
            .into_iter()
            .map(|line| LogLineDto {
                seq: line.seq,
                text: line.text,
            })
            .collect(),
    }
}

/// The answer to 清空: the buffer is empty, and the page has to drop what it
/// still shows - the numbering carries on, so its next `?since=` stays valid.
pub fn logs_cleared(app: &App) -> LogsDto {
    LogsDto {
        seq: app.log_seq,
        reset: true,
        lines: Vec::new(),
    }
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct FlowDto {
    pub label: &'static str,
    pub total: u64,
    pub total_text: String,
    /// The rate with its unit and `/s`, the way the old label printed it.
    pub rate_text: String,
}

#[derive(Serialize)]
pub struct TrafficRowDto {
    pub domain: String,
    pub bytes: u64,
    pub text: String,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ChartDto {
    pub ceiling: f64,
    pub ceiling_text: String,
    pub read: Vec<f64>,
    pub write: Vec<f64>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct TrafficDto {
    pub up: FlowDto,
    pub down: FlowDto,
    pub total: u64,
    pub total_text: String,
    pub rows: Vec<TrafficRowDto>,
    pub chart: ChartDto,
}

pub fn traffic(app: &mut App) -> TrafficDto {
    let snapshot = app.refresh_traffic();
    let rate = |bytes_per_second: f64| format!("{}/s", state::display_file_size(bytes_per_second));
    TrafficDto {
        up: FlowDto {
            label: "上行流量",
            total: snapshot.up_total,
            total_text: state::display_file_size(snapshot.up_total as f64),
            rate_text: rate(snapshot.up_rate),
        },
        down: FlowDto {
            label: "下行流量",
            total: snapshot.down_total,
            total_text: state::display_file_size(snapshot.down_total as f64),
            rate_text: rate(snapshot.down_rate),
        },
        total: snapshot.total,
        total_text: state::display_file_size(snapshot.total as f64),
        rows: snapshot
            .rows
            .into_iter()
            .map(|(domain, bytes)| TrafficRowDto {
                domain,
                bytes,
                text: state::display_file_size(bytes as f64),
            })
            .collect(),
        chart: ChartDto {
            ceiling: app.chart.ceiling(),
            ceiling_text: rate(app.chart.ceiling()),
            read: snapshot.samples.iter().map(|(read, _)| *read).collect(),
            write: snapshot.samples.iter().map(|(_, write)| *write).collect(),
        },
    }
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct NetTestResultDto {
    pub name: String,
    pub detail: String,
    pub color: &'static str,
    pub latency_ms: Option<u64>,
}

#[derive(Serialize)]
pub struct NetTestDto {
    pub testing: bool,
    pub results: Vec<NetTestResultDto>,
}

pub fn nettest(app: &App) -> NetTestDto {
    NetTestDto {
        testing: app.testing,
        results: app
            .net_results
            .iter()
            .map(|result| NetTestResultDto {
                name: result.name.clone(),
                detail: result.detail.clone(),
                color: match result.color {
                    TestColor::Green => "green",
                    TestColor::Orange => "orange",
                    TestColor::Red => "red",
                },
                latency_ms: result.latency_ms.map(|ms| ms as u64),
            })
            .collect(),
    }
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct GeneralDto {
    pub auto_run_on_startup: bool,
    pub minimize_on_startup: bool,
    pub tray_icon: bool,
    pub gpu: bool,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct AccelDto {
    pub mode: i32,
    pub program_startup_run_proxy: bool,
    pub enable_http_proxy_to_https: bool,
    pub is_enable_script: bool,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct SettingsDto {
    pub general: GeneralDto,
    pub accel: AccelDto,
    pub modes: Vec<&'static str>,
    pub script_desc: &'static str,
}

pub fn settings(app: &App) -> SettingsDto {
    let g = &app.settings.general;
    let p = &app.settings.proxy;
    SettingsDto {
        general: GeneralDto {
            auto_run_on_startup: g.auto_run_on_startup,
            minimize_on_startup: g.minimize_on_startup,
            tray_icon: g.tray_icon,
            gpu: g.gpu,
        },
        accel: AccelDto {
            mode: state::mode_index(p.proxy_mode),
            program_startup_run_proxy: p.program_startup_run_proxy,
            enable_http_proxy_to_https: p.enable_http_proxy_to_https,
            is_enable_script: p.is_enable_script,
        },
        modes: mode_names(),
        script_desc: SCRIPT_DESC,
    }
}

/// The fields of the proxy dialog, with the two ports as the text the user
/// typed (the dialog keeps the previous value when the text is unusable).
#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ProxyDialogDto {
    pub mode: i32,
    pub port: String,
    pub dns: String,
    pub use_doh: bool,
    pub doh_address: String,
    pub before_dns_check: bool,
    pub enable_http_to_https: bool,
    pub enable_tls_decryption: bool,
    pub two_level_enable: bool,
    pub two_level_type: i32,
    pub two_level_ip: String,
    pub two_level_port: String,
    pub two_level_user: String,
    pub two_level_password: String,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ProxySettingsDto {
    pub data: ProxyDialogDto,
    pub modes: Vec<&'static str>,
    pub dns_servers: Vec<&'static str>,
    pub doh_addresses: Vec<&'static str>,
    pub external_types: Vec<&'static str>,
    pub dns_hint: &'static str,
    pub tls_hint: &'static str,
}

pub fn proxy_settings(app: &App) -> ProxySettingsDto {
    let d = state::ProxyDialogData::from_settings(&app.settings.proxy);
    ProxySettingsDto {
        data: ProxyDialogDto {
            mode: state::mode_index(d.mode),
            port: d.port.to_string(),
            dns: d.dns,
            use_doh: d.use_doh,
            doh_address: d.doh_address,
            before_dns_check: d.before_dns_check,
            enable_http_to_https: d.enable_http_to_https,
            enable_tls_decryption: d.enable_tls_decryption,
            two_level_enable: d.two_level_enable,
            two_level_type: state::external_proxy_index(d.two_level_type),
            two_level_ip: d.two_level_ip,
            two_level_port: d.two_level_port.to_string(),
            two_level_user: d.two_level_user,
            two_level_password: d.two_level_password,
        },
        modes: mode_names(),
        dns_servers: wtlite_core::dns::dns_servers(),
        doh_addresses: wtlite_core::dns::doh_addresses(),
        external_types: vec!["HTTP", "SOCKS4", "SOCKS5"],
        dns_hint: DNS_HINT,
        tls_hint: TLS_HINT,
    }
}

#[derive(Serialize)]
pub struct CertInfoDto {
    pub info: String,
    pub installed: bool,
}

pub fn cert_info(app: &App) -> CertInfoDto {
    let cert = app.cert();
    CertInfoDto {
        info: cert.info(),
        installed: cert.is_installed(),
    }
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct PluginNodeDto {
    pub id: String,
    pub name: String,
    pub kind: &'static str,
    pub checked: bool,
    pub domains: Vec<String>,
    pub listen_domains: Vec<String>,
    pub forward: Option<String>,
    pub ip_address: Vec<String>,
    pub proxy_type: &'static str,
    pub port: u16,
    pub sni: Option<String>,
    pub user_agent: Option<String>,
    pub ignore_cert: bool,
    pub items: Vec<PluginNodeDto>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct PluginGroupDto {
    pub name: String,
    pub items: Vec<PluginNodeDto>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct PluginDto {
    pub id: String,
    pub name: String,
    pub version: String,
    pub description: String,
    pub author: String,
    pub homepage: String,
    pub source: String,
    pub group_count: usize,
    pub rule_count: usize,
    pub domain_count: usize,
    pub groups: Vec<PluginGroupDto>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct PluginsDto {
    pub dir: String,
    pub plugins: Vec<PluginDto>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct PluginsReloadedDto {
    pub dir: String,
    pub plugins: Vec<PluginDto>,
    pub status: StatusDto,
}

fn non_empty(value: &Option<String>) -> Option<String> {
    value
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
}

fn plugin_node(p: &AccelerateProject) -> PluginNodeDto {
    let checked = if p.items.is_empty() {
        p.three_state_enable == Some(true)
    } else {
        state::container_enabled(p)
    };
    PluginNodeDto {
        id: p.id.clone(),
        name: p.name.clone(),
        kind: if p.items.is_empty() {
            "leaf"
        } else {
            "container"
        },
        checked,
        domains: state::split_domains(&p.match_domain_names),
        listen_domains: state::split_domains(&p.listen_domain_names),
        forward: non_empty(&p.forward_domain_names),
        ip_address: p.ip_address.iter().map(ToString::to_string).collect(),
        proxy_type: match p.proxy_type {
            ProxyType::Redirect => "redirect",
            _ => "normal",
        },
        port: p.port,
        sni: non_empty(&p.fake_server_name),
        user_agent: non_empty(&p.fake_user_agent),
        ignore_cert: p.ignore_ssl_cert_verification,
        items: p.items.iter().map(plugin_node).collect(),
    }
}

fn plugin_dto(plugin: &LoadedPlugin) -> PluginDto {
    let (rule_count, domain_count) = state::plugin_counts(&plugin.groups);
    PluginDto {
        id: plugin.id.clone(),
        name: plugin.name.clone(),
        version: plugin.version.clone(),
        description: plugin.description.clone(),
        author: plugin.author.clone(),
        homepage: plugin.homepage.clone(),
        source: plugin.source.display().to_string(),
        group_count: plugin.groups.len(),
        rule_count,
        domain_count,
        groups: plugin
            .groups
            .iter()
            .map(|group| PluginGroupDto {
                name: group.name.clone(),
                items: group.items.iter().map(plugin_node).collect(),
            })
            .collect(),
    }
}

fn plugins_from(plugins: &[LoadedPlugin]) -> PluginsDto {
    PluginsDto {
        dir: wtlite_core::paths::plugins_dir().display().to_string(),
        plugins: plugins.iter().map(plugin_dto).collect(),
    }
}

pub fn plugins() -> PluginsDto {
    let plugins = wtlite_core::plugin::load_installed();
    plugins_from(&plugins)
}

pub fn plugins_reloaded(app: &App, plugins: &[LoadedPlugin]) -> PluginsReloadedDto {
    let data = plugins_from(plugins);
    PluginsReloadedDto {
        dir: data.dir,
        plugins: data.plugins,
        status: status(app),
    }
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct AboutDto {
    pub name: &'static str,
    pub version: &'static str,
    pub license: &'static str,
    pub upstream_url: &'static str,
    pub secondary_url: &'static str,
    pub description: &'static str,
}

pub fn about() -> AboutDto {
    AboutDto {
        name: "WattToolkit-Lite",
        version: wtlite_core::APP_VERSION,
        license: "GPL-3.0-or-later",
        upstream_url: UPSTREAM_REPO_URL,
        secondary_url: SECONDARY_REPO_URL,
        description: ABOUT_DESC,
    }
}
