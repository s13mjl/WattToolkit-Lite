//! Installed acceleration plugins: declarative JSON files that add
//! acceleration groups (custom domains and nested entries) on top of the
//! official Steam/GitHub manifest.
//!
//! Plugins are data, never code: loading one only parses JSON and builds the
//! same `AccelerateProjectGroup` tree the official manifest uses, so both UIs,
//! the proxy and the saved selection handle them with no special cases.
//!
//! Where plugins live (`%LOCALAPPDATA%\WattToolkit-Lite\plugins`):
//! - a directory holding `plugin.json` (preferred), or
//! - a single `*.json` file.
//!
//! A broken plugin is logged and skipped; it never affects the official
//! manifest or the other plugins. The format is documented in
//! `docs/plugin-development.md`.

use crate::model::{AccelerateProject, AccelerateProjectGroup, ProxyType};
use crate::paths;
use serde::Deserialize;
use std::collections::HashSet;
use std::net::IpAddr;
use std::path::{Path, PathBuf};

/// Highest plugin `schemaVersion` this build understands.
pub const SCHEMA_VERSION: u32 = 1;
/// Largest plugin file accepted (one MiB); anything bigger is skipped.
const MAX_PLUGIN_BYTES: u64 = 1024 * 1024;
/// Maximum nesting depth of `items`.
const MAX_DEPTH: usize = 8;
/// Plugin entries sort after the official manifest entries (whose `order`
/// values are in the double digits) unless the author sets a negative `order`.
const PLUGIN_ORDER_BASE: i32 = 10_000;

fn default_schema_version() -> u32 {
    SCHEMA_VERSION
}

/// One installed plugin: metadata plus the groups it contributes.
#[derive(Debug, Clone)]
pub struct LoadedPlugin {
    pub id: String,
    pub name: String,
    pub version: String,
    pub description: String,
    pub author: String,
    pub homepage: String,
    /// The file the plugin was read from.
    pub source: PathBuf,
    pub groups: Vec<AccelerateProjectGroup>,
}

/// The root of a plugin file. See `docs/plugin-development.md`.
#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct PluginManifest {
    /// Optional JSON Schema reference (`"$schema"`), ignored by the loader.
    #[serde(rename = "$schema", default)]
    pub schema: Option<String>,
    #[serde(default = "default_schema_version")]
    pub schema_version: u32,
    pub id: String,
    pub name: String,
    #[serde(default)]
    pub version: String,
    #[serde(default)]
    pub description: String,
    #[serde(default)]
    pub author: String,
    #[serde(default)]
    pub homepage: String,
    /// Plugin ordering among installed plugins (smaller first, default 0).
    #[serde(default)]
    pub order: i32,
    pub groups: Vec<PluginGroup>,
}

/// A top-level row in the acceleration tree.
#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct PluginGroup {
    pub name: String,
    #[serde(default)]
    pub order: i32,
    #[serde(default)]
    pub icon_url: Option<String>,
    pub items: Vec<PluginItem>,
}

/// One tree entry. An entry with `domains` is an acceleration rule; an entry
/// with only `items` is a category container.
#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct PluginItem {
    /// Stable id inside this plugin; generated from the content when omitted.
    #[serde(default)]
    pub id: Option<String>,
    pub name: String,
    /// Domain or URL patterns (see the documentation for the accepted forms).
    #[serde(default)]
    pub domains: Vec<String>,
    /// Hosts written to the hosts file / intercepted in Hosts and DNS-intercept
    /// modes. Derived from the non-wildcard `domains` when omitted.
    #[serde(default)]
    pub listen_domains: Vec<String>,
    /// Upstream target: an IP address or an alias hostname.
    #[serde(default)]
    pub forward: Option<String>,
    /// Extra pinned upstream addresses (Normal entries only).
    #[serde(default)]
    pub ip_address: Vec<String>,
    /// Destination port (default 443; used by Redirect entries).
    #[serde(default)]
    pub port: Option<u16>,
    #[serde(default)]
    pub proxy_type: PluginProxyType,
    /// Substitute TLS SNI template (`@domain`, `@random`, `@ipaddress`).
    #[serde(default)]
    pub sni: Option<String>,
    /// Substitute User-Agent template (`${origin}` is the client's own UA).
    #[serde(default)]
    pub user_agent: Option<String>,
    /// Tolerate an upstream certificate name mismatch.
    #[serde(default)]
    pub ignore_cert: bool,
    /// Checked state of a leaf (default true).
    #[serde(default)]
    pub checked: Option<bool>,
    /// Order among entries (smaller first; declaration order when omitted).
    #[serde(default)]
    pub order: Option<i32>,
    /// Nested entries: a category container's children, or a matched entry's
    /// URL-path rules.
    #[serde(default)]
    pub items: Vec<PluginItem>,
}

/// Only the two proxy types a plugin can use make sense for a custom domain.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Default)]
#[serde(rename_all = "lowercase")]
pub enum PluginProxyType {
    #[default]
    #[serde(alias = "local", alias = "Local", alias = "Normal")]
    Normal,
    #[serde(alias = "Redirect")]
    Redirect,
}

/// Load every installed plugin from the standard plugins directory.
pub fn load_installed() -> Vec<LoadedPlugin> {
    load_installed_from(&paths::plugins_dir())
}

/// Load every installed plugin from `dir` (missing directory means none).
pub fn load_installed_from(dir: &Path) -> Vec<LoadedPlugin> {
    let entries = match std::fs::read_dir(dir) {
        Ok(entries) => entries,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Vec::new(),
        Err(e) => {
            log::warn!(
                target: "wtlite_core::plugin",
                "插件目录 {} 无法读取：{e}",
                dir.display()
            );
            return Vec::new();
        }
    };
    let mut candidates: Vec<PathBuf> = Vec::new();
    for entry in entries.flatten() {
        let name = entry.file_name().to_string_lossy().to_string();
        if name.starts_with('.') {
            continue;
        }
        let path = entry.path();
        if path.is_dir() {
            let manifest = path.join("plugin.json");
            if manifest.is_file() {
                candidates.push(manifest);
            } else {
                log::warn!(
                    target: "wtlite_core::plugin",
                    "插件目录 {} 缺少 plugin.json，已跳过",
                    path.display()
                );
            }
        } else if path.is_file()
            && path
                .extension()
                .is_some_and(|ext| ext.eq_ignore_ascii_case("json"))
        {
            candidates.push(path);
        }
    }
    candidates.sort();

    let mut seen: HashSet<String> = HashSet::new();
    let mut loaded: Vec<(i32, LoadedPlugin)> = Vec::new();
    for path in candidates {
        let manifest = match read_manifest(&path) {
            Ok(manifest) => manifest,
            Err(e) => {
                log::warn!(
                    target: "wtlite_core::plugin",
                    "插件 {} 加载失败：{e}",
                    path.display()
                );
                continue;
            }
        };
        let groups = match manifest_to_groups(&manifest) {
            Ok(groups) => groups,
            Err(e) => {
                log::warn!(
                    target: "wtlite_core::plugin",
                    "插件 {} 无效：{e}",
                    path.display()
                );
                continue;
            }
        };
        let id = manifest.id.trim().to_string();
        if !seen.insert(id.clone()) {
            log::warn!(
                target: "wtlite_core::plugin",
                "插件 id「{id}」重复（{}），已跳过",
                path.display()
            );
            continue;
        }
        log::info!(
            target: "wtlite_core::plugin",
            "加速插件 {}（{}）已加载：{} 个分组，来源 {}",
            manifest.name.trim(),
            id,
            groups.len(),
            path.display()
        );
        loaded.push((
            manifest.order,
            LoadedPlugin {
                id,
                name: manifest.name.trim().to_string(),
                version: manifest.version.trim().to_string(),
                description: manifest.description.trim().to_string(),
                author: manifest.author.trim().to_string(),
                homepage: manifest.homepage.trim().to_string(),
                source: path,
                groups,
            },
        ));
    }
    loaded.sort_by(|a, b| a.0.cmp(&b.0).then_with(|| a.1.id.cmp(&b.1.id)));
    loaded.into_iter().map(|(_, plugin)| plugin).collect()
}

/// Append the groups of every installed plugin to `groups`, keeping every
/// group name unique (a collision is renamed to `原名称 (插件名)` and logged).
/// Returns the number of groups added.
pub fn attach_from(groups: &mut Vec<AccelerateProjectGroup>, dir: &Path) -> usize {
    let plugins = load_installed_from(dir);
    if plugins.is_empty() {
        return 0;
    }
    let mut names: HashSet<String> = groups.iter().map(|g| g.name.clone()).collect();
    let mut added = 0usize;
    for plugin in plugins {
        for mut group in plugin.groups {
            let original = group.name.clone();
            let mut candidate = original.clone();
            if names.contains(&candidate) {
                candidate = format!("{} ({})", original, plugin.name);
            }
            let base = candidate.clone();
            let mut n = 2;
            while names.contains(&candidate) {
                candidate = format!("{base} {n}");
                n += 1;
            }
            if candidate != original {
                log::warn!(
                    target: "wtlite_core::plugin",
                    "插件 {} 的分组名「{}」与已有分组重名，显示为「{}」",
                    plugin.id,
                    original,
                    candidate
                );
            }
            group.name = candidate.clone();
            names.insert(candidate);
            groups.push(group);
            added += 1;
        }
    }
    log::info!(
        target: "wtlite_core::plugin",
        "已附加 {} 个加速插件分组",
        added
    );
    added
}

/// Append the groups of every installed plugin to `groups` (standard plugins
/// directory). See [`attach_from`].
pub fn attach(groups: &mut Vec<AccelerateProjectGroup>) -> usize {
    attach_from(groups, &paths::plugins_dir())
}

/// Parse and validate one plugin file into the official manifest model.
pub fn manifest_to_groups(
    manifest: &PluginManifest,
) -> Result<Vec<AccelerateProjectGroup>, String> {
    if manifest.schema_version != SCHEMA_VERSION {
        return Err(format!(
            "不支持的 schemaVersion {}（当前支持 {}）",
            manifest.schema_version, SCHEMA_VERSION
        ));
    }
    let plugin_id = validate_plugin_id(&manifest.id)?;
    if manifest.name.trim().is_empty() {
        return Err("插件 name 不能为空".to_string());
    }
    if manifest.groups.is_empty() {
        return Err("插件没有任何 groups".to_string());
    }
    let mut seen_ids: HashSet<String> = HashSet::new();
    let mut next_order = 0i32;
    let mut out = Vec::with_capacity(manifest.groups.len());
    for (group_index, group) in manifest.groups.iter().enumerate() {
        let group_name = group.name.trim();
        if group_name.is_empty() {
            return Err("分组 name 不能为空".to_string());
        }
        if group.items.is_empty() {
            return Err(format!("分组「{group_name}」没有任何条目"));
        }
        let mut items = Vec::with_capacity(group.items.len());
        for (item_index, item) in group.items.iter().enumerate() {
            let trail = format!("{group_index}.{item_index}");
            items.push(
                convert_item(&plugin_id, &trail, item, 0, &mut seen_ids, &mut next_order)
                    .map_err(|e| format!("分组「{group_name}」: {e}"))?,
            );
        }
        let mut group = AccelerateProjectGroup {
            name: group_name.to_string(),
            icon_url: group
                .icon_url
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_string),
            order: group.order,
            three_state_enable: None,
            items,
        };
        group.recompute_enable();
        sync_checked(&mut group);
        out.push(group);
    }
    Ok(out)
}

fn read_manifest(path: &Path) -> Result<PluginManifest, String> {
    let meta = std::fs::metadata(path).map_err(|e| format!("读取失败：{e}"))?;
    if meta.len() > MAX_PLUGIN_BYTES {
        return Err(format!(
            "文件过大（{} 字节，上限 {} 字节）",
            meta.len(),
            MAX_PLUGIN_BYTES
        ));
    }
    let raw = std::fs::read(path).map_err(|e| format!("读取失败：{e}"))?;
    let raw = raw.strip_prefix(&[0xEF, 0xBB, 0xBF]).unwrap_or(&raw);
    serde_json::from_slice::<PluginManifest>(raw).map_err(|e| format!("JSON 解析失败：{e}"))
}

fn validate_plugin_id(raw: &str) -> Result<String, String> {
    let id = raw.trim();
    if id.is_empty()
        || id.len() > 128
        || !id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
    {
        return Err(format!(
            "插件 id 非法：{raw:?}（仅允许字母、数字、点、下划线、连字符，最多 128 字符）"
        ));
    }
    Ok(id.to_string())
}

fn validate_item_id(raw: &str) -> Result<(), String> {
    let id = raw.trim();
    if id.is_empty()
        || id.len() > 128
        || !id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
    {
        return Err(format!(
            "条目 id 非法：{raw:?}（仅允许字母、数字、点、下划线、连字符，最多 128 字符）"
        ));
    }
    Ok(())
}

fn valid_host(host: &str) -> bool {
    if host.is_empty() || host.len() > 253 {
        return false;
    }
    host.split('.').all(|label| {
        !label.is_empty()
            && label.len() <= 63
            && label
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
            && !label.starts_with('-')
            && !label.ends_with('-')
    })
}

/// Accept a bare host, `*.host` or a `http(s)://host[/path]` URL pattern.
fn validate_pattern(raw: &str) -> Result<String, String> {
    let pattern = raw.trim().to_ascii_lowercase();
    if pattern.is_empty() {
        return Err("域名不能为空".to_string());
    }
    if pattern
        .chars()
        .any(|c| c.is_control() || c.is_whitespace() || c == ';')
    {
        return Err(format!("域名格式非法：{raw:?}"));
    }
    if let Some((scheme, rest)) = pattern.split_once("://") {
        if scheme != "http" && scheme != "https" {
            return Err(format!("仅支持 http/https URL 规则：{raw:?}"));
        }
        let (authority, path) = match rest.find('/') {
            Some(i) => (&rest[..i], &rest[i..]),
            None => (rest, ""),
        };
        let host = match authority.rsplit_once(':') {
            Some((host, port)) if !port.is_empty() => {
                if !port.bytes().all(|b| b.is_ascii_digit())
                    || port.parse::<u16>().map_or(true, |p| p == 0)
                {
                    return Err(format!("域名端口非法：{raw:?}"));
                }
                host
            }
            _ => authority,
        };
        if !valid_host(host) || host.contains('*') {
            return Err(format!("域名主机名非法：{raw:?}"));
        }
        return Ok(format!("{scheme}://{host}{path}"));
    }
    let host = pattern.strip_prefix("*.").unwrap_or(&pattern);
    if !valid_host(host) {
        return Err(format!(
            "域名格式非法：{raw:?}（允许 host、*.host 或 http(s)://host/path）"
        ));
    }
    Ok(pattern)
}

fn validate_listen_host(raw: &str) -> Result<String, String> {
    let host = raw.trim().to_ascii_lowercase();
    if host.is_empty() || host.contains('*') || host.contains("://") || host.contains('/') {
        return Err(format!("listenDomains 只能是不含通配符的主机名：{raw:?}"));
    }
    if !valid_host(&host) {
        return Err(format!("listenDomains 主机名非法：{raw:?}"));
    }
    Ok(host)
}

fn validate_forward(raw: &str) -> Result<String, String> {
    let value = raw.trim().to_ascii_lowercase();
    if value.parse::<IpAddr>().is_ok() || valid_host(&value) {
        return Ok(value);
    }
    Err(format!(
        "forward 必须是 IP 地址或主机名（不含协议与路径）：{raw:?}"
    ))
}

/// Hosts-file hosts derived from the non-wildcard `domains` when the plugin
/// does not list `listenDomains` explicitly.
fn derive_listen(domains: &[String]) -> String {
    let mut out: Vec<String> = Vec::new();
    for domain in domains {
        let rest = domain
            .split_once("://")
            .map(|(_, rest)| rest)
            .unwrap_or(domain);
        let authority = rest.split('/').next().unwrap_or("");
        let host = authority.split(':').next().unwrap_or("");
        if host.is_empty() || host.contains('*') {
            continue;
        }
        if !out.iter().any(|seen| seen == host) {
            out.push(host.to_string());
        }
    }
    out.join(";")
}

/// Deterministic id for an item without an explicit `id`: the path of
/// declaration indices keeps siblings apart and stays stable across loads.
fn fallback_item_id(plugin_id: &str, trail: &str, item: &PluginItem) -> String {
    let mut hash: u64 = 0xcbf2_9ce4_8422_2325;
    let domains = item.domains.join(";");
    let forward = item.forward.clone().unwrap_or_default();
    let parts = [plugin_id, trail, item.name.trim(), &domains, &forward];
    for part in parts {
        for byte in part.as_bytes() {
            hash ^= u64::from(*byte);
            hash = hash.wrapping_mul(0x0000_0100_0000_01B3);
        }
        hash ^= 0xff;
        hash = hash.wrapping_mul(0x0000_0100_0000_01B3);
    }
    format!("{hash:016x}")
}

#[allow(clippy::too_many_arguments)]
fn convert_item(
    plugin_id: &str,
    trail: &str,
    item: &PluginItem,
    depth: usize,
    seen_ids: &mut HashSet<String>,
    next_order: &mut i32,
) -> Result<AccelerateProject, String> {
    if depth > MAX_DEPTH {
        return Err(format!("条目嵌套层级超过 {MAX_DEPTH} 层"));
    }
    let name = item.name.trim();
    if name.is_empty() {
        return Err("条目 name 不能为空".to_string());
    }
    let is_container = item.domains.is_empty();
    if is_container {
        if item.items.is_empty() {
            return Err(format!("条目「{name}」既没有 domains 也没有 items"));
        }
        let has_rule_fields = item
            .forward
            .as_deref()
            .is_some_and(|s| !s.trim().is_empty())
            || !item.listen_domains.is_empty()
            || item.port.is_some()
            || item.proxy_type != PluginProxyType::Normal
            || item.sni.as_deref().is_some_and(|s| !s.trim().is_empty())
            || item
                .user_agent
                .as_deref()
                .is_some_and(|s| !s.trim().is_empty())
            || item.ignore_cert
            || !item.ip_address.is_empty();
        if has_rule_fields {
            return Err(format!(
                "容器条目「{name}」没有 domains，不能设置 forward/ipAddress/port/proxyType/sni/userAgent/ignoreCert/listenDomains"
            ));
        }
    }

    let mut domains: Vec<String> = Vec::new();
    for raw in &item.domains {
        let domain = validate_pattern(raw).map_err(|e| format!("条目「{name}」: {e}"))?;
        if !domains.iter().any(|seen| *seen == domain) {
            domains.push(domain);
        }
    }

    let listen = if !item.listen_domains.is_empty() {
        let mut hosts: Vec<String> = Vec::new();
        for raw in &item.listen_domains {
            let host = validate_listen_host(raw).map_err(|e| format!("条目「{name}」: {e}"))?;
            if !hosts.iter().any(|seen| *seen == host) {
                hosts.push(host);
            }
        }
        hosts.join(";")
    } else {
        derive_listen(&domains)
    };

    let forward = match item
        .forward
        .as_deref()
        .map(str::trim)
        .filter(|value| !value.is_empty())
    {
        Some(raw) => Some(validate_forward(raw).map_err(|e| format!("条目「{name}」: {e}"))?),
        None => None,
    };
    if item.proxy_type == PluginProxyType::Redirect && forward.is_none() {
        return Err(format!("Redirect 条目「{name}」必须提供 forward 目标主机"));
    }

    let mut ip_address: Vec<IpAddr> = Vec::new();
    for raw in &item.ip_address {
        let ip = raw
            .trim()
            .parse::<IpAddr>()
            .map_err(|_| format!("条目「{name}」: ipAddress 不是合法 IP：{raw:?}"))?;
        if !ip_address.contains(&ip) {
            ip_address.push(ip);
        }
    }

    let port = item.port.unwrap_or(443);
    if port == 0 {
        return Err(format!("条目「{name}」: port 不能为 0"));
    }
    let proxy_type = match item.proxy_type {
        PluginProxyType::Normal => ProxyType::Normal,
        PluginProxyType::Redirect => ProxyType::Redirect,
    };

    let item_id = match item
        .id
        .as_deref()
        .map(str::trim)
        .filter(|id| !id.is_empty())
    {
        Some(id) => {
            validate_item_id(id).map_err(|e| format!("条目「{name}」: {e}"))?;
            id.to_string()
        }
        None => fallback_item_id(plugin_id, trail, item),
    };
    if !seen_ids.insert(item_id.clone()) {
        return Err(format!("条目 id 重复：{item_id}"));
    }
    let order = if depth == 0 {
        let value = item.order.unwrap_or(*next_order);
        *next_order += 1;
        PLUGIN_ORDER_BASE.saturating_add(value)
    } else {
        PLUGIN_ORDER_BASE.saturating_add(item.order.unwrap_or(0))
    };
    let checked = item.checked.unwrap_or(true);

    let mut items = Vec::with_capacity(item.items.len());
    for (index, child) in item.items.iter().enumerate() {
        let child_trail = format!("{trail}.{index}");
        items.push(
            convert_item(
                plugin_id,
                &child_trail,
                child,
                depth + 1,
                seen_ids,
                next_order,
            )
            .map_err(|e| format!("条目「{name}」的子项: {e}"))?,
        );
    }

    Ok(AccelerateProject {
        id: format!("plugin:{plugin_id}:{item_id}"),
        name: name.to_string(),
        order,
        proxy_type,
        match_domain_names: domains.join(";"),
        forward_domain_names: forward,
        ip_address,
        ignore_ssl_cert_verification: item.ignore_cert,
        port,
        fake_server_name: item
            .sni
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string),
        fake_user_agent: item
            .user_agent
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string),
        listen_domain_names: listen,
        checked,
        three_state_enable: Some(checked),
        items,
    })
}

/// Keep the legacy `checked` field in step with the derived three-state flag.
fn sync_checked(group: &mut AccelerateProjectGroup) {
    fn walk(project: &mut AccelerateProject) {
        project.checked = project.three_state_enable == Some(true);
        for child in &mut project.items {
            walk(child);
        }
    }
    for project in &mut group.items {
        walk(project);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::manifest;

    struct TempPlugins {
        dir: PathBuf,
    }

    impl TempPlugins {
        fn new(tag: &str) -> Self {
            use std::sync::atomic::{AtomicU64, Ordering};
            static NEXT: AtomicU64 = AtomicU64::new(0);
            let dir = std::env::temp_dir().join(format!(
                "wtlite-plugin-{tag}-{}-{}",
                std::process::id(),
                NEXT.fetch_add(1, Ordering::Relaxed)
            ));
            let _ = std::fs::remove_dir_all(&dir);
            std::fs::create_dir_all(&dir).unwrap();
            Self { dir }
        }

        fn write(&self, relative: &str, content: &str) {
            let path = self.dir.join(relative);
            if let Some(parent) = path.parent() {
                std::fs::create_dir_all(parent).unwrap();
            }
            std::fs::write(path, content).unwrap();
        }
    }

    impl Drop for TempPlugins {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.dir);
        }
    }

    fn manifest(json: &str) -> PluginManifest {
        serde_json::from_str(json).unwrap()
    }

    #[test]
    fn a_minimal_plugin_adds_a_domain_entry() {
        let plugin = manifest(
            r#"{
                "schemaVersion": 1,
                "id": "com.example.demo",
                "name": "示例插件",
                "groups": [{
                    "name": "示例分组",
                    "items": [{
                        "id": "site",
                        "name": "Example",
                        "domains": ["Example.com", "*.example.com"]
                    }]
                }]
            }"#,
        );
        let groups = manifest_to_groups(&plugin).unwrap();
        assert_eq!(groups.len(), 1);
        let group = &groups[0];
        assert_eq!(group.name, "示例分组");
        assert_eq!(group.three_state_enable, Some(true));
        let entry = &group.items[0];
        assert_eq!(entry.id, "plugin:com.example.demo:site");
        assert_eq!(entry.name, "Example");
        assert_eq!(entry.match_domain_names, "example.com;*.example.com");
        assert_eq!(entry.listen_domain_names, "example.com");
        assert_eq!(entry.proxy_type, ProxyType::Normal);
        assert_eq!(entry.port, 443);
        assert_eq!(entry.three_state_enable, Some(true));
        assert!(entry.order >= PLUGIN_ORDER_BASE);
    }

    #[test]
    fn a_plugin_entry_maps_into_the_manifest_tree() {
        let plugin = manifest(
            r#"{
                "schemaVersion": 1,
                "id": "org.example.full",
                "name": "Full",
                "order": 3,
                "version": "1.2.3",
                "groups": [{
                    "name": "Example",
                    "items": [
                        {
                            "id": "aa",
                            "name": "Artificial Analysis",
                            "domains": ["artificialanalysis.ai", "*.artificialanalysis.ai"],
                            "forward": "203.0.113.10",
                            "ipAddress": ["203.0.113.11"],
                            "sni": "@domain",
                            "userAgent": "Chrome/150; ${origin}",
                            "ignoreCert": true
                        },
                        {
                            "name": "Category",
                            "items": [{
                                "name": "Inner",
                                "domains": ["inner.example"],
                                "forward": "inner-mirror.example.net"
                            }]
                        },
                        {
                            "id": "parent",
                            "name": "Path parent",
                            "domains": ["example.org"],
                            "forward": "example.org",
                            "items": [{
                                "id": "private",
                                "name": "Private path",
                                "domains": ["https://example.org/private"],
                                "forward": "mirror.example.net",
                                "sni": "cdn.example.net",
                                "ignoreCert": true
                            }]
                        },
                        {
                            "id": "redirect",
                            "name": "Redirected",
                            "domains": ["redirect.example"],
                            "forward": "target.example",
                            "port": 8443,
                            "proxyType": "redirect",
                            "listenDomains": ["redirect.example", "www.redirect.example"]
                        },
                        {
                            "id": "off",
                            "name": "Disabled",
                            "domains": ["disabled.example"],
                            "checked": false
                        }
                    ]
                }]
            }"#,
        );
        let groups = manifest_to_groups(&plugin).unwrap();
        let group = &groups[0];
        assert_eq!(group.items.len(), 5);

        let aa = &group.items[0];
        assert_eq!(aa.id, "plugin:org.example.full:aa");
        assert_eq!(aa.three_state_enable, Some(true));
        assert_eq!(aa.listen_domain_names, "artificialanalysis.ai");
        assert_eq!(
            aa.ip_address,
            vec!["203.0.113.11".parse::<IpAddr>().unwrap()]
        );
        assert_eq!(aa.fake_server_name.as_deref(), Some("@domain"));
        assert_eq!(aa.fake_user_agent.as_deref(), Some("Chrome/150; ${origin}"));
        assert!(aa.ignore_ssl_cert_verification);

        // A category row with no domains keeps its children visible in the UI
        // tree, and `manifest::build` flattens them into top-level entries.
        let category = &group.items[1];
        assert!(category.match_domain_names.is_empty());
        assert_eq!(category.items.len(), 1);
        let inner = &category.items[0];
        assert!(inner.id.starts_with("plugin:org.example.full:"));
        assert_eq!(
            inner.id.len(),
            "plugin:org.example.full:".len() + 16,
            "generated id is the 16-char content hash"
        );
        assert_eq!(inner.three_state_enable, Some(true));
        assert_eq!(category.three_state_enable, Some(true));

        let redirect = &group.items[3];
        assert_eq!(redirect.proxy_type, ProxyType::Redirect);
        assert_eq!(redirect.port, 8443);
        assert_eq!(
            redirect.listen_domain_names,
            "redirect.example;www.redirect.example"
        );

        // The proxy tree built from these groups answers each entry.
        let tree = manifest::build(&groups, "127.0.0.1");
        let aa_node = manifest::select(&tree, "artificialanalysis.ai", Some("https")).unwrap();
        let selection = aa_node.config();
        assert_eq!(
            selection.ips,
            vec![
                "203.0.113.11".parse::<IpAddr>().unwrap(),
                "203.0.113.10".parse::<IpAddr>().unwrap()
            ]
        );
        assert_eq!(selection.fake_server_name.as_deref(), Some("@domain"));
        assert_eq!(
            selection.user_agent.as_deref(),
            Some("Chrome/150; ${origin}")
        );
        assert!(selection.ignore_cert);
        assert!(aa_node
            .listen()
            .contains(&("artificialanalysis.ai".to_string(), "127.0.0.1".to_string())));

        let inner_node = manifest::select(&tree, "inner.example", Some("https")).unwrap();
        assert_eq!(
            inner_node.config().alias.as_deref(),
            Some("inner-mirror.example.net")
        );

        // A matched parent's child replaces it for the matching URL path only.
        let parent_node = manifest::select(&tree, "example.org/other", Some("https")).unwrap();
        assert_eq!(parent_node.config().alias.as_deref(), Some("example.org"));
        let child_node = manifest::select(&tree, "example.org/private", Some("https")).unwrap();
        assert_eq!(
            child_node.config().alias.as_deref(),
            Some("mirror.example.net")
        );
        assert_eq!(
            child_node.config().fake_server_name.as_deref(),
            Some("cdn.example.net")
        );
        assert!(child_node.config().ignore_cert);

        let redirect_node = manifest::select(&tree, "redirect.example", Some("https")).unwrap();
        assert_eq!(
            redirect_node.config().destination,
            Some(("target.example".to_string(), 8443, false))
        );

        // An unchecked leaf keeps its tree checkbox off and is not proxied.
        let off = &group.items[4];
        assert_eq!(off.three_state_enable, Some(false));
        assert!(!off.checked);
        assert!(manifest::select(&tree, "disabled.example", Some("https")).is_none());
    }

    #[test]
    fn invalid_plugins_are_rejected_with_a_reason() {
        let cases: Vec<(&str, &str)> = vec![
            (
                r#"{"id":"p","name":"P","groups":[{"name":"G","items":[{"name":"A","domains":["bad domain"]}]}]}"#,
                "域名格式非法",
            ),
            (
                r#"{"id":"p","name":"P","groups":[{"name":"G","items":[{"name":"A","domains":["a.*.com"]}]}]}"#,
                "域名格式非法",
            ),
            (
                r#"{"id":"p","name":"P","groups":[{"name":"G","items":[{"name":"A"}]}]}"#,
                "既没有 domains 也没有 items",
            ),
            (
                r#"{"id":"p","name":"P","groups":[{"name":"G","items":[{"name":"A","items":[{"name":"B","domains":["b.example"]}],"forward":"1.2.3.4"}]}]}"#,
                "容器条目",
            ),
            (
                r#"{"id":"p","name":"P","groups":[{"name":"G","items":[{"id":"x","name":"A","domains":["a.example"]},{"id":"x","name":"B","domains":["b.example"]}]}]}"#,
                "条目 id 重复",
            ),
            (
                r#"{"id":"p","name":"P","groups":[{"name":"G","items":[{"name":"A","domains":["a.example"],"forward":"https://mirror.example"}]}]}"#,
                "forward 必须是 IP 地址或主机名",
            ),
            (
                r#"{"id":"p","name":"P","groups":[{"name":"G","items":[{"name":"A","domains":["a.example"],"proxyType":"redirect"}]}]}"#,
                "必须提供 forward",
            ),
            (
                r#"{"id":"p","name":"P","groups":[{"name":"G","items":[{"name":"A","domains":["a.example"],"port":0}]}]}"#,
                "port 不能为 0",
            ),
            (
                r#"{"id":"bad id","name":"P","groups":[{"name":"G","items":[{"name":"A","domains":["a.example"]}]}]}"#,
                "插件 id 非法",
            ),
            (r#"{"id":"p","name":"P","groups":[]}"#, "没有任何 groups"),
            (
                r#"{"id":"p","name":"P","groups":[{"name":"G","items":[{"name":"A","domains":["a.example"],"forwad":"1.2.3.4"}]}]}"#,
                "forwad",
            ),
        ];
        for (json, expected) in cases {
            let error = match serde_json::from_str::<PluginManifest>(json) {
                Ok(parsed) => manifest_to_groups(&parsed).expect_err("should be rejected"),
                Err(e) => e.to_string(),
            };
            assert!(
                error.contains(expected),
                "expected {expected:?} in {error:?} for {json}"
            );
        }
        let future = manifest(
            r#"{"schemaVersion": 99, "id":"p","name":"P","groups":[{"name":"G","items":[{"name":"A","domains":["a.example"]}]}]}"#,
        );
        assert!(manifest_to_groups(&future)
            .unwrap_err()
            .contains("schemaVersion"));
    }

    #[test]
    fn generated_ids_are_stable_and_namespaced() {
        let json = r#"{
            "id": "com.example.ids",
            "name": "Ids",
            "groups": [{"name": "G", "items": [{"name": "No id", "domains": ["a.example"]}]}]
        }"#;
        let first = manifest_to_groups(&manifest(json)).unwrap();
        let second = manifest_to_groups(&manifest(json)).unwrap();
        let id_a = &first[0].items[0].id;
        assert_eq!(id_a, &second[0].items[0].id);
        assert!(id_a.starts_with("plugin:com.example.ids:"));
        assert_eq!(id_a.len(), "plugin:com.example.ids:".len() + 16);
    }

    #[test]
    fn the_loader_skips_broken_files_and_attaches_the_rest() {
        let temp = TempPlugins::new("load");
        temp.write(
            "dir-plugin/plugin.json",
            r#"{"id":"com.test.dir","name":"目录插件","version":"1.2.3","description":"目录插件描述","author":"Tester","homepage":"https://example.com/dir","groups":[{"name":"Steam 服务","items":[{"id":"d","name":"Dir","domains":["dir.example"]}]}]}"#,
        );
        temp.write(
            "file-plugin.json",
            r#"{"id":"com.test.file","name":"文件插件","groups":[{"name":"File 分组","items":[{"id":"f","name":"File","domains":["file.example"]}]}]}"#,
        );
        temp.write("broken.json", "{ not json");
        temp.write(
            "dup/plugin.json",
            r#"{"id":"com.test.dir","name":"重复","groups":[{"name":"Dup","items":[{"id":"x","name":"X","domains":["dup.example"]}]}]}"#,
        );
        temp.write("empty-dir/readme.txt", "not a plugin");

        let plugins = load_installed_from(&temp.dir);
        let ids: Vec<&str> = plugins.iter().map(|p| p.id.as_str()).collect();
        assert_eq!(ids, vec!["com.test.dir", "com.test.file"]);
        assert_eq!(plugins[0].version, "1.2.3");
        assert_eq!(plugins[0].description, "目录插件描述");
        assert_eq!(plugins[0].author, "Tester");
        assert_eq!(plugins[0].homepage, "https://example.com/dir");
        assert_eq!(
            plugins[0].source,
            temp.dir.join("dir-plugin").join("plugin.json")
        );
        assert!(plugins[1].description.is_empty());

        let mut groups = vec![AccelerateProjectGroup {
            name: "Steam 服务".to_string(),
            items: vec![AccelerateProject {
                name: "Steam".to_string(),
                match_domain_names: "steamcommunity.com".to_string(),
                ..Default::default()
            }],
            ..Default::default()
        }];
        let added = attach_from(&mut groups, &temp.dir);
        assert_eq!(added, 2);
        assert_eq!(groups.len(), 3);
        assert_eq!(groups[0].name, "Steam 服务", "existing group untouched");
        assert_eq!(groups[1].name, "Steam 服务 (目录插件)");
        assert_eq!(groups[1].items[0].id, "plugin:com.test.dir:d");
        assert_eq!(groups[2].name, "File 分组");

        // The plugin entry is built by the same manifest tree as official data.
        let tree = manifest::build(&groups, "127.0.0.1");
        assert!(manifest::select(&tree, "steamcommunity.com", Some("https")).is_some());
        assert!(manifest::select(&tree, "dir.example", Some("https")).is_some());
        assert!(manifest::select(&tree, "file.example", Some("https")).is_some());
    }

    #[test]
    fn the_documented_example_plugin_is_valid() {
        let raw = include_str!("../../../docs/examples/plugins/demo/plugin.json");
        let plugin = manifest(raw);
        let groups = manifest_to_groups(&plugin).unwrap();
        assert_eq!(groups.len(), 1);
        let tree = manifest::build(&groups, "127.0.0.1");
        let site = manifest::select(&tree, "www.example.com", Some("https")).unwrap();
        assert_eq!(site.config().ips.len(), 2);
        let path = manifest::select(&tree, "path.example.org/private", Some("https")).unwrap();
        assert_eq!(path.config().alias.as_deref(), Some("mirror.example.net"));
    }

    #[test]
    fn a_missing_plugins_directory_means_no_plugins() {
        let temp = TempPlugins::new("missing");
        let missing = temp.dir.join("does-not-exist");
        assert!(load_installed_from(&missing).is_empty());
        let mut groups = Vec::new();
        assert_eq!(attach_from(&mut groups, &missing), 0);
        assert!(groups.is_empty());
    }
}
