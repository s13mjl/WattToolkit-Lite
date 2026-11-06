//! Data models mirroring the original WattToolkit accelerator project DTOs.

use serde::{Deserialize, Deserializer, Serialize};
use std::fmt;
use std::net::IpAddr;

/// Proxy acceleration modes (mirrors original ProxyMode enum, Windows subset).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum ProxyMode {
    /// Modify Hosts file to proxy (default).
    Hosts,
    /// Inject WinDivert driver to intercept DNS (Windows only).
    DnsIntercept,
    /// PAC proxy mode.
    Pac,
    /// System proxy mode.
    System,
}

impl ProxyMode {
    pub fn available() -> &'static [ProxyMode] {
        &[
            ProxyMode::Hosts,
            ProxyMode::DnsIntercept,
            ProxyMode::Pac,
            ProxyMode::System,
        ]
    }

    pub fn as_str(&self) -> &'static str {
        match self {
            ProxyMode::Hosts => "Hosts",
            ProxyMode::DnsIntercept => "DNSIntercept",
            ProxyMode::Pac => "PAC",
            ProxyMode::System => "System",
        }
    }

    pub fn display_name(&self) -> &'static str {
        match self {
            ProxyMode::Hosts => "Hosts 文件",
            ProxyMode::DnsIntercept => "DNS 拦截",
            ProxyMode::Pac => "PAC 代理",
            ProxyMode::System => "系统代理",
        }
    }

    pub fn from_str(s: &str) -> Option<Self> {
        match s {
            "Hosts" | "hosts" => Some(ProxyMode::Hosts),
            "DnsIntercept" | "dnsIntercept" => Some(ProxyMode::DnsIntercept),
            "Pac" | "pac" => Some(ProxyMode::Pac),
            "System" | "system" => Some(ProxyMode::System),
            _ => None,
        }
    }
}

impl Default for ProxyMode {
    fn default() -> Self {
        ProxyMode::Hosts
    }
}

impl fmt::Display for ProxyMode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Acceleration project proxy type (mirrors original ProxyType).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "camelCase")]
pub enum ProxyType {
    #[default]
    /// Normal local reverse proxy (the original `ProxyType.Local`; the aliases
    /// accept a hand-edited or original-tool cache that keeps the official name).
    #[serde(alias = "local", alias = "Local")]
    Normal,
    /// Reverse-proxy to `ForwardDomainNames:Port` (original
    /// `ProxyType.Redirect`, `IDomainConfig.Destination`).
    #[serde(alias = "Redirect")]
    Redirect,
    /// Server-side (remote) acceleration, Beta.
    #[serde(alias = "ServerAccelerate")]
    ServerAccelerate,
}

/// External two-level agent proxy type (mirrors original ExternalProxyType).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum ExternalProxyType {
    Http,
    Socks4,
    Socks5,
}

impl ExternalProxyType {
    pub fn as_scheme(&self) -> &'static str {
        match self {
            ExternalProxyType::Http => "http",
            ExternalProxyType::Socks4 => "socks4",
            ExternalProxyType::Socks5 => "socks5",
        }
    }
}

impl Default for ExternalProxyType {
    fn default() -> Self {
        ExternalProxyType::Socks5
    }
}

/// A single acceleration project (mirrors AccelerateProjectDTO).
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct AccelerateProject {
    pub id: String,
    pub name: String,
    #[serde(default)]
    pub order: i32,
    #[serde(default)]
    pub proxy_type: ProxyType,
    /// Matched domain names, semicolon-separated.
    pub match_domain_names: String,
    /// Forward/destination domain (optional).
    #[serde(default)]
    pub forward_domain_names: Option<String>,
    /// Upstream addresses configured by the manifest (original
    /// `ReverseProxyConfig.IPAddress`): offered ahead of the resolved DNS
    /// answers, so a reachable address for a blocked domain can be pinned
    /// without rebuilding the program. Only the order changes - every address is
    /// still validated by the TLS handshake, so a wrong one is skipped like any
    /// other failing candidate.
    #[serde(default, deserialize_with = "de_ip_list")]
    pub ip_address: Vec<IpAddr>,
    #[serde(default)]
    pub ignore_ssl_cert_verification: bool,
    /// Destination port for `ProxyType::Redirect` entries (original DTO
    /// `Port`); unused otherwise.
    #[serde(default)]
    pub port: u16,
    /// Fake TLS SNI (optional).
    #[serde(default)]
    pub fake_server_name: Option<String>,
    /// Fake User-Agent (original `FakeUserAgent`, surfaced to the reverse proxy
    /// as `IDomainConfig.UserAgent`). A `${origin}` substring is replaced with
    /// the client's own User-Agent, case-insensitively - verbatim from
    /// `HttpReverseProxyMiddleware` L134-L137.
    #[serde(default)]
    pub fake_user_agent: Option<String>,
    /// Listened domain names (semicolon-separated) written to hosts.
    pub listen_domain_names: String,
    #[serde(default)]
    pub checked: bool,
    /// Three-state enable: None = indeterminate, Some(true)=on, Some(false)=off.
    #[serde(default)]
    pub three_state_enable: Option<bool>,
    /// Nested child projects.
    #[serde(default)]
    pub items: Vec<AccelerateProject>,
}

/// Tolerant deserializer for the manifest's address field.
///
/// The field comes from the official microservice and has been seen in several
/// shapes (absent, `null`, an empty string, a single address, a list of
/// addresses), so a strict parser would make the *whole* manifest fail to load
/// and silently fall back to the built-in list. Every shape is accepted here and
/// unparsable entries are dropped: this function never fails.
fn de_ip_list<'de, D>(de: D) -> Result<Vec<IpAddr>, D::Error>
where
    D: Deserializer<'de>,
{
    fn parse(text: &str) -> Vec<IpAddr> {
        text.split(|c: char| c == ',' || c == ';' || c.is_whitespace())
            .filter_map(|t| t.trim().parse::<IpAddr>().ok())
            .collect()
    }
    Ok(
        match Option::<serde_json::Value>::deserialize(de).unwrap_or(None) {
            None | Some(serde_json::Value::Null) => Vec::new(),
            Some(serde_json::Value::String(s)) => parse(&s),
            Some(serde_json::Value::Number(n)) => parse(&n.to_string()),
            Some(serde_json::Value::Array(items)) => items
                .iter()
                .flat_map(|item| match item {
                    serde_json::Value::String(s) => parse(s),
                    serde_json::Value::Number(n) => parse(&n.to_string()),
                    _ => Vec::new(),
                })
                .collect(),
            Some(_) => Vec::new(),
        },
    )
}

impl Default for AccelerateProject {
    fn default() -> Self {
        Self {
            id: String::new(),
            name: String::new(),
            order: 0,
            proxy_type: ProxyType::Normal,
            match_domain_names: String::new(),
            forward_domain_names: None,
            ip_address: Vec::new(),
            ignore_ssl_cert_verification: false,
            port: 0,
            fake_server_name: None,
            fake_user_agent: None,
            listen_domain_names: String::new(),
            checked: false,
            three_state_enable: None,
            items: Vec::new(),
        }
    }
}

impl AccelerateProject {
    /// Recursively flatten all leaf projects.
    pub fn all_leaves(&self) -> Vec<&AccelerateProject> {
        let mut out = Vec::new();
        if self.items.is_empty() {
            out.push(self);
        } else {
            for c in &self.items {
                out.extend(c.all_leaves());
            }
        }
        out
    }

    /// Recursively collect the enabled IDs that are persisted.
    ///
    /// Only leaves are collected: a parent node is a container whose state is
    /// derived from its children, so persisting it would let a stale parent ID
    /// silently disable every child on the next start (the original project
    /// persists leaf nodes only - see ProxyService.GetAccelerateEnableAllIds).
    pub fn enabled_ids(&self) -> Vec<String> {
        let mut out = Vec::new();
        if self.items.is_empty() {
            if self.three_state_enable == Some(true) {
                out.push(self.id.clone());
            }
        } else {
            for c in &self.items {
                out.extend(c.enabled_ids());
            }
        }
        out
    }

    /// Restore three-state from a set of persisted (leaf) IDs.
    ///
    /// Children are restored first and a container's own state is then derived
    /// from them, so an expanded subtree keeps a consistent three-state value.
    pub fn restore_enable(&mut self, enabled: &std::collections::HashSet<String>) {
        if self.items.is_empty() {
            self.three_state_enable = Some(enabled.contains(&self.id));
        } else {
            for c in self.items.iter_mut() {
                c.restore_enable(enabled);
            }
            // Derive the container state from its children.
            let leaves = self.all_leaves();
            let on = leaves
                .iter()
                .filter(|l| l.three_state_enable == Some(true))
                .count();
            self.three_state_enable = if on == 0 {
                Some(false)
            } else if on == leaves.len() {
                Some(true)
            } else {
                None // indeterminate
            };
        }
    }
}

/// A group of acceleration projects (mirrors AccelerateProjectGroupDTO).
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct AccelerateProjectGroup {
    pub name: String,
    #[serde(default)]
    pub icon_url: Option<String>,
    #[serde(default)]
    pub order: i32,
    #[serde(default)]
    pub three_state_enable: Option<bool>,
    #[serde(default)]
    pub items: Vec<AccelerateProject>,
}

impl Default for AccelerateProjectGroup {
    fn default() -> Self {
        Self {
            name: String::new(),
            icon_url: None,
            order: 0,
            three_state_enable: None,
            items: Vec::new(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Lite's own manifest stores the field names in snake case and the proxy type
    /// in camel case, but a hand-edited file may keep the original's PascalCase
    /// enum names, and a leaf that says nothing about the destination still has to
    /// load - an unknown variant would fail the whole manifest.
    #[test]
    fn a_manifest_leaf_reads_proxy_type_and_port() {
        let leaf: AccelerateProject = serde_json::from_str(
            r#"{"id":"1","name":"m","match_domain_names":"a.com","proxy_type":"redirect",
                 "forward_domain_names":"mirror.example","port":443}"#,
        )
        .unwrap();
        assert_eq!(leaf.proxy_type, ProxyType::Redirect);
        assert_eq!(leaf.port, 443);
        assert_eq!(leaf.forward_domain_names.as_deref(), Some("mirror.example"));

        for (text, expected) in [
            (r#""local""#, ProxyType::Normal),
            (r#""Local""#, ProxyType::Normal),
            (r#""Redirect""#, ProxyType::Redirect),
            (r#""serverAccelerate""#, ProxyType::ServerAccelerate),
            (r#""ServerAccelerate""#, ProxyType::ServerAccelerate),
        ] {
            let parsed: ProxyType = serde_json::from_str(text).unwrap();
            assert_eq!(parsed, expected, "{text}");
        }

        let bare: AccelerateProject =
            serde_json::from_str(r#"{"id":"2","name":"n","match_domain_names":"b.com"}"#).unwrap();
        assert_eq!(bare.proxy_type, ProxyType::Normal);
        assert_eq!(bare.port, 0);
    }

    /// Restoring the saved selection is exact in both directions: a leaf is on iff
    /// the set names it, and a container reports what its leaves say. The original's
    /// `RestoreAccelerateEnableAllIds` only ever turns things **on** (a leaf whose
    /// data default is on comes back on even after the user turned it off, and an
    /// empty set skips the restore entirely). Those are defects rather than
    /// behaviour worth copying: here the selection really is what gets accelerated.
    #[test]
    fn restore_enable_honours_both_directions() {
        let mut project: AccelerateProject = serde_json::from_str(
            r#"{"id":"p","name":"p","match_domain_names":"",
                 "items":[
                   {"id":"on-before","name":"a","match_domain_names":"a.com","three_state_enable":true},
                   {"id":"off-before","name":"b","match_domain_names":"b.com","three_state_enable":false}
                 ]}"#,
        )
        .unwrap();
        let saved: std::collections::HashSet<String> =
            ["off-before".to_string()].into_iter().collect();
        project.restore_enable(&saved);
        assert_eq!(project.items[0].three_state_enable, Some(false));
        assert_eq!(project.items[1].three_state_enable, Some(true));
        assert_eq!(project.three_state_enable, None, "one of the two is on");

        project.restore_enable(&std::collections::HashSet::new());
        assert_eq!(project.three_state_enable, Some(false), "nothing selected");
    }
}
