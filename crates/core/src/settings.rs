//! Application settings, mirroring the original GeneralSettings and ProxySettings.

use crate::model::{ExternalProxyType, ProxyMode};
use crate::paths;
use serde::{Deserialize, Serialize};

/// General application settings (mirrors original GeneralSettings).
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct GeneralSettings {
    pub auto_run_on_startup: bool,
    pub minimize_on_startup: bool,
    pub tray_icon: bool,
    pub gpu: bool,
}

impl Default for GeneralSettings {
    fn default() -> Self {
        Self {
            auto_run_on_startup: false,
            minimize_on_startup: false,
            tray_icon: true,
            gpu: true,
        }
    }
}

/// Proxy/acceleration settings (mirrors original ProxySettings).
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct ProxySettings {
    pub proxy_mode: ProxyMode,
    pub system_proxy_ip: String,
    pub system_proxy_port: u16,
    pub proxy_master_dns: String,
    pub use_doh: bool,
    pub custom_doh_address: String,
    /// `ProxySettings.ProxyBeforeDNSCheck`: before the proxy starts, race the DNS
    /// candidates and use the fastest one as this run's server (`use_doh` picks the
    /// DoH list and the transport, otherwise the plain UDP list). The original
    /// defaults it to `true` (`IProxySettings.DefaultProxyBeforeDNSCheck`), and the
    /// winner is only handed to the proxy - it is never written back to settings.
    pub proxy_before_dns_check: bool,
    pub enable_http_proxy_to_https: bool,
    /// Whether the proxy may terminate TLS locally (decrypt) instead of passing
    /// the connection through as a bare tunnel. Read once at startup, so a change
    /// takes effect from the next start. Defaults to `true`, i.e. the behavior
    /// before the switch existed: a settings file written without this field must
    /// still read as "on", otherwise an upgrade would silently stop decrypting.
    ///
    /// Not every listener asks it: the `Hosts` mode's 443 listener decrypts
    /// unconditionally (its mechanism is "name -> 127.0.0.1 -> decrypt"), which is
    /// a registered legacy, so this switch does not reach it.
    pub enable_tls_decryption: bool,
    pub only_enable_proxy_script: bool,
    pub program_startup_run_proxy: bool,
    /// Script injection switch. The original defaults it to `false`
    /// (`IProxySettings.DefaultIsEnableScript`); this program has no script
    /// source, so only the toggle state is carried.
    pub is_enable_script: bool,
    pub two_level_agent_enable: bool,
    pub two_level_agent_type: ExternalProxyType,
    pub two_level_agent_ip: String,
    pub two_level_agent_port: u16,
    pub two_level_agent_user: String,
    pub two_level_agent_password: String,
    /// Enabled acceleration project IDs.
    pub support_proxy_services_status: Vec<String>,
}

impl Default for ProxySettings {
    fn default() -> Self {
        Self {
            proxy_mode: ProxyMode::default(),
            system_proxy_ip: "0.0.0.0".to_string(),
            system_proxy_port: 26561,
            proxy_master_dns: "223.5.5.5".to_string(),
            use_doh: true,
            custom_doh_address: String::new(),
            proxy_before_dns_check: true,
            enable_http_proxy_to_https: true,
            enable_tls_decryption: true,
            only_enable_proxy_script: false,
            program_startup_run_proxy: false,
            is_enable_script: false,
            two_level_agent_enable: false,
            two_level_agent_type: ExternalProxyType::default(),
            two_level_agent_ip: "127.0.0.1".to_string(),
            two_level_agent_port: 7890,
            two_level_agent_user: String::new(),
            two_level_agent_password: String::new(),
            support_proxy_services_status: Vec::new(),
        }
    }
}

/// Combined settings root persisted to disk.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct Settings {
    pub general: GeneralSettings,
    pub proxy: ProxySettings,
}

impl Default for Settings {
    fn default() -> Self {
        Self {
            general: GeneralSettings::default(),
            proxy: ProxySettings::default(),
        }
    }
}

impl Settings {
    fn file_path() -> std::path::PathBuf {
        paths::settings_dir().join("settings.json")
    }

    pub fn load() -> Self {
        let p = Self::file_path();
        if let Ok(bytes) = std::fs::read(&p) {
            if let Ok(s) = serde_json::from_slice::<Settings>(&bytes) {
                return s;
            }
        }
        Self::default()
    }

    pub fn save(&self) -> Result<(), String> {
        let p = Self::file_path();
        let json = serde_json::to_string_pretty(self).map_err(|e| e.to_string())?;
        std::fs::write(&p, json).map_err(|e| e.to_string())
    }
}

/// Registry value name for the auto-run entry (HKCU Run key).
const AUTO_RUN_VALUE: &str = "WattToolkit-Lite";

/// Enable or disable auto-run at startup via the HKCU Run key
/// (mirrors the original startup setting behavior).
pub fn set_auto_run_on_startup(enable: bool) -> Result<(), String> {
    use winreg::enums::HKEY_CURRENT_USER;
    use winreg::RegKey;
    let hkcu = RegKey::predef(HKEY_CURRENT_USER);
    let (run, _) = hkcu
        .create_subkey(r"Software\Microsoft\Windows\CurrentVersion\Run")
        .map_err(|e| e.to_string())?;
    if enable {
        let exe = std::env::current_exe().map_err(|e| e.to_string())?;
        run.set_value(AUTO_RUN_VALUE, &format!(r#""{}""#, exe.display()))
            .map_err(|e| e.to_string())?;
    } else {
        let _ = run.delete_value(AUTO_RUN_VALUE);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::Settings;

    /// The switch must *default to the current behavior*. A settings file written
    /// before the field existed (every install upgraded from an earlier build) has
    /// to read as "on", otherwise the upgrade would silently stop decrypting - the
    /// switch would lie about the behavior it reports.
    #[test]
    fn a_settings_file_that_predates_the_decryption_switch_reads_it_as_on() {
        // No `proxy` object at all, and an object carrying other `ProxySettings`
        // fields but not this one: both are shapes an older install can have.
        let empty: Settings = serde_json::from_str("{}").unwrap();
        assert!(empty.proxy.enable_tls_decryption);
        let partial: Settings =
            serde_json::from_str(r#"{"proxy":{"proxy_master_dns":"223.5.5.5"}}"#).unwrap();
        assert!(partial.proxy.enable_tls_decryption);
        // And the same value is what a fresh install (no file) starts from.
        assert!(Settings::default().proxy.enable_tls_decryption);
    }

    /// The fresh-install defaults mirror `IProxySettings` on Windows, so a new
    /// install starts from the same state as the original before any toggle.
    #[test]
    fn defaults_match_the_originals_proxy_settings() {
        let p = Settings::default().proxy;
        assert_eq!(p.proxy_mode, crate::model::ProxyMode::Hosts);
        assert_eq!(p.system_proxy_ip, "0.0.0.0");
        assert_eq!(p.system_proxy_port, 26561);
        assert_eq!(p.proxy_master_dns, "223.5.5.5");
        assert!(p.use_doh);
        assert!(p.proxy_before_dns_check);
        assert!(p.enable_http_proxy_to_https);
        assert!(!p.only_enable_proxy_script);
        assert!(!p.program_startup_run_proxy);
        assert!(!p.is_enable_script, "DefaultIsEnableScript is false");
        assert!(!p.two_level_agent_enable);
        assert_eq!(
            p.two_level_agent_type,
            crate::model::ExternalProxyType::Socks5
        );
        assert_eq!(p.two_level_agent_ip, "127.0.0.1");
        assert_eq!(p.two_level_agent_port, 7890);
        assert!(p.support_proxy_services_status.is_empty());
    }
}
