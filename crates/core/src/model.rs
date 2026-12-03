//! Data models mirroring the original WattToolkit accelerator project DTOs.

use serde::{Deserialize, Deserializer, Serialize};
use std::fmt;
use std::net::IpAddr;

/// Proxy acceleration modes (mirrors original ProxyMode enum, Windows subset).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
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

/// A value that is neither a known name nor a known original enum number falls
/// back to the mode list's first entry, exactly like `ProxySettings.ProxyModeValue`
/// (`ProxyModes[0]` when the saved value is not in the list). A damaged field
/// must not discard the rest of the settings file.
impl<'de> Deserialize<'de> for ProxyMode {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        #[derive(Deserialize)]
        #[serde(untagged)]
        enum Raw {
            Text(String),
            Number(i64),
        }
        Ok(match Raw::deserialize(deserializer) {
            Ok(Raw::Text(text)) => ProxyMode::from_str(&text).unwrap_or_default(),
            // Original numbering: DNSIntercept=0, Hosts=1, System=2, VPN=3,
            // ProxyOnly=4, PAC=5.
            Ok(Raw::Number(0)) => ProxyMode::DnsIntercept,
            Ok(Raw::Number(2)) => ProxyMode::System,
            Ok(Raw::Number(5)) => ProxyMode::Pac,
            _ => ProxyMode::default(),
        })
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
    /// The original defines these two values but treats them like any other
    /// project: `IPAddress`/`ForwardDestination`/`Destination` all stay null
    /// (`AccelerateProjectDTO` only fills them for `Local`, `Redirect` and
    /// `ServerAccelerate`), so the request goes to its own host and
    /// `ForwardDomainNames` is not dialled.
    #[serde(alias = "DirectSuccess")]
    DirectSuccess,
    #[serde(alias = "DirectFailure")]
    DirectFailure,
    /// Server-side (remote) acceleration, Beta.
    #[serde(alias = "ServerAccelerate")]
    ServerAccelerate,
}

/// External two-level agent proxy type (mirrors original ExternalProxyType).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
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

/// Unknown names and numbers fall back to `Socks5`, the original's
/// `DefaultTwoLevelAgentProxyType` (also the `IsDefined()` fallback in
/// `ProxyService.Operate`), instead of failing the whole settings file.
impl<'de> Deserialize<'de> for ExternalProxyType {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        #[derive(Deserialize)]
        #[serde(untagged)]
        enum Raw {
            Text(String),
            Number(i64),
        }
        Ok(match Raw::deserialize(deserializer) {
            Ok(Raw::Text(text)) => match text.as_str() {
                "http" => ExternalProxyType::Http,
                "socks4" => ExternalProxyType::Socks4,
                "socks5" => ExternalProxyType::Socks5,
                _ => ExternalProxyType::default(),
            },
            Ok(Raw::Number(0)) => ExternalProxyType::Http,
            Ok(Raw::Number(1)) => ExternalProxyType::Socks4,
            _ => ExternalProxyType::default(),
        })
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
    /// Only leaves are collected. The original's `GetAccelerateEnableAllIds`
    /// also lists a container whose flag is true, but its restore
    /// (`RestoreAccelerateEnableAllIds`) recurses into containers and only
    /// matches leaf ids, so both sets restore identically and a stale parent id
    /// can never disable its children here.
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

    /// Restore three-state from a set of persisted IDs.
    ///
    /// Mirrors `RestoreAccelerateEnableAllIds` (`ProxyService.cs` L500-L513):
    /// only leaves whose ID was saved are switched on; every other leaf keeps
    /// the state the manifest gave it — the original never disables here.
    /// Containers are then derived from their children, which is what the
    /// original's checkbox bindings display.
    pub fn restore_enable(&mut self, enabled: &std::collections::HashSet<String>) {
        if self.items.is_empty() {
            if enabled.contains(&self.id) {
                self.three_state_enable = Some(true);
            }
        } else {
            for c in self.items.iter_mut() {
                c.restore_enable(enabled);
            }
            self.derive_containers();
        }
    }

    /// Derive a container's flag from its leaves; the original's DTO bindings
    /// recompute a parent checkbox whenever a child's state changes.
    pub fn recompute_enable(&mut self) {
        if self.items.is_empty() {
            return;
        }
        for c in self.items.iter_mut() {
            c.recompute_enable();
        }
        self.derive_containers();
    }

    fn derive_containers(&mut self) {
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

impl AccelerateProjectGroup {
    /// Derive the group flag from its items, matching the original group DTO:
    /// none on -> off, all on -> on, otherwise indeterminate.
    pub fn recompute_enable(&mut self) {
        for p in self.items.iter_mut() {
            p.recompute_enable();
        }
        let mut on = 0;
        let mut total = 0;
        for p in &self.items {
            let leaves = p.all_leaves();
            total += leaves.len();
            on += leaves
                .iter()
                .filter(|l| l.three_state_enable == Some(true))
                .count();
        }
        self.three_state_enable = if total == 0 || on == 0 {
            Some(false)
        } else if on == total {
            Some(true)
        } else {
            None
        };
    }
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

    /// Mirrors `RestoreAccelerateEnableAllIds`: saved leaves are switched on and
    /// every other leaf keeps the manifest's own state; nothing is disabled.
    #[test]
    fn restore_enable_only_turns_saved_leaves_on() {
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
        assert_eq!(
            project.items[0].three_state_enable,
            Some(true),
            "a leaf that is not saved keeps the manifest state"
        );
        assert_eq!(project.items[1].three_state_enable, Some(true));
        assert_eq!(project.three_state_enable, Some(true), "both leaves on");

        // An empty set leaves everything as the manifest had it; the original
        // skips the restore entirely behind `Any_Nullable()`.
        let mut untouched: AccelerateProject = serde_json::from_str(
            r#"{"id":"q","name":"q","match_domain_names":"",
                 "items":[{"id":"x","name":"x","match_domain_names":"x.com","three_state_enable":false}]}"#,
        )
        .unwrap();
        untouched.restore_enable(&std::collections::HashSet::new());
        assert_eq!(untouched.items[0].three_state_enable, Some(false));
    }
}
