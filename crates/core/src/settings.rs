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

impl ProxySettings {
    /// `ProxyService.Operate` falls back on invalid ports before using them:
    /// `proxyPort = SystemProxyPortId.Value == 0 ? Default : Value`, and an
    /// undefined two-level agent port takes `DefaultTwoLevelAgentPortId`.
    fn normalize(&mut self) {
        if self.system_proxy_port == 0 {
            self.system_proxy_port = 26561;
        }
        if self.two_level_agent_port == 0 {
            self.two_level_agent_port = 7890;
        }
    }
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
            if let Ok(mut s) = serde_json::from_slice::<Settings>(&bytes) {
                s.proxy.normalize();
                return s;
            }
        }
        Self::default()
    }

    pub fn save(&self) -> Result<(), String> {
        let p = Self::file_path();
        let json = serde_json::to_string_pretty(self).map_err(|e| e.to_string())?;
        write_atomic(&p, json.as_bytes()).map_err(|e| e.to_string())
    }
}

/// Replace a file in one step: a crash or full disk mid-write must not leave a
/// truncated document behind, because the loader treats a corrupt file as "no
/// settings" and everything would be lost at once.
fn write_atomic(path: &std::path::Path, bytes: &[u8]) -> std::io::Result<()> {
    let tmp = path.with_extension("tmp");
    std::fs::write(&tmp, bytes)?;
    std::fs::rename(&tmp, path)
}

/// Registry value name the earlier Lite builds wrote (HKCU Run); removed on the
/// next toggle so an upgrade cannot leave two auto-start entries behind.
const LEGACY_RUN_VALUE: &str = "WattToolkit-Lite";

/// Task name mirrors `ScheduledTaskServiceImpl`: `{name}_{{{user}}}` with the
/// domain separator replaced, e.g. `WattToolkit-Lite_{DESKTOP-ABC_user}`.
fn auto_start_task_name(user: &str) -> String {
    format!("WattToolkit-Lite_{{{}}}", user.replace('\\', "_"))
}

fn current_user() -> String {
    let user = std::env::var("USERNAME").unwrap_or_default();
    let domain = std::env::var("USERDOMAIN").unwrap_or_default();
    if user.is_empty() {
        return "User".to_string();
    }
    if domain.is_empty() {
        user
    } else {
        format!("{domain}\\{user}")
    }
}

fn xml_escape(value: &str) -> String {
    value
        .replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
        .replace('\'', "&apos;")
}

/// The logon task the original registers
/// (`ScheduledTaskServiceImpl.PowerShell.GetScheduledTaskXml`): logon trigger,
/// interactive token, `HighestAvailable` (the proxy needs elevation for hosts,
/// WinDivert and the registry), the silent start arguments and no time limit.
fn boot_task_xml(exe: &std::path::Path, workdir: &std::path::Path, user: &str) -> String {
    let exe = xml_escape(&exe.display().to_string());
    let workdir = xml_escape(&workdir.display().to_string());
    let user = xml_escape(user);
    format!(
        r#"<?xml version="1.0" encoding="UTF-16"?><Task version="1.2" xmlns="http://schemas.microsoft.com/windows/2004/02/mit/task"><RegistrationInfo><Description>WattToolkit-Lite System Boot Run</Description></RegistrationInfo><Triggers><LogonTrigger><Enabled>true</Enabled><UserId>{user}</UserId></LogonTrigger></Triggers><Principals><Principal id="Author"><UserId>{user}</UserId><LogonType>InteractiveToken</LogonType><RunLevel>HighestAvailable</RunLevel></Principal></Principals><Settings><MultipleInstancesPolicy>IgnoreNew</MultipleInstancesPolicy><DisallowStartIfOnBatteries>false</DisallowStartIfOnBatteries><StopIfGoingOnBatteries>false</StopIfGoingOnBatteries><AllowHardTerminate>false</AllowHardTerminate><StartWhenAvailable>false</StartWhenAvailable><RunOnlyIfNetworkAvailable>false</RunOnlyIfNetworkAvailable><IdleSettings><Duration>PT10M</Duration><WaitTimeout>PT1H</WaitTimeout><StopOnIdleEnd>true</StopOnIdleEnd><RestartOnIdle>false</RestartOnIdle></IdleSettings><AllowStartOnDemand>true</AllowStartOnDemand><Enabled>true</Enabled><Hidden>false</Hidden><RunOnlyIfIdle>false</RunOnlyIfIdle><WakeToRun>false</WakeToRun><ExecutionTimeLimit>PT0S</ExecutionTimeLimit><Priority>5</Priority></Settings><Actions Context="Author"><Exec><Command>{exe}</Command><Arguments>-clt c -silence</Arguments><WorkingDirectory>{workdir}</WorkingDirectory></Exec></Actions></Task>"#
    )
}

fn remove_legacy_run_value() {
    use winreg::enums::HKEY_CURRENT_USER;
    use winreg::RegKey;
    let hkcu = RegKey::predef(HKEY_CURRENT_USER);
    if let Ok((run, _)) = hkcu.create_subkey(r"Software\Microsoft\Windows\CurrentVersion\Run") {
        let _ = run.delete_value(LEGACY_RUN_VALUE);
    }
}

/// Enable or disable auto-run at startup through a Task Scheduler logon task,
/// exactly like the original's `IScheduledTaskService.SetBootAutoStart`: the
/// task starts elevated at logon with `-clt c -silence`.
pub fn set_auto_run_on_startup(enable: bool) -> Result<(), String> {
    let user = current_user();
    let task = auto_start_task_name(&user);
    if enable {
        let exe = std::env::current_exe().map_err(|e| e.to_string())?;
        let workdir = exe
            .parent()
            .map(std::path::Path::to_path_buf)
            .unwrap_or_default();
        let xml = boot_task_xml(&exe, &workdir, &user);
        // Task Scheduler reads the XML as UTF-16 with a byte-order mark.
        let mut utf16 = vec![0xFF, 0xFE];
        for unit in xml.encode_utf16() {
            utf16.extend_from_slice(&unit.to_le_bytes());
        }
        let path =
            std::env::temp_dir().join(format!("wtlite-autostart-{}.xml", std::process::id()));
        std::fs::write(&path, &utf16).map_err(|e| e.to_string())?;
        let output = std::process::Command::new("schtasks")
            .args(["/Create", "/TN", &task, "/XML"])
            .arg(&path)
            .arg("/F")
            .output()
            .map_err(|e| e.to_string());
        let _ = std::fs::remove_file(&path);
        let output = output?;
        if !output.status.success() {
            return Err(format!(
                "schtasks /Create 失败: {}",
                String::from_utf8_lossy(&output.stderr).trim()
            ));
        }
    } else {
        // Deleting an absent task is an error to schtasks; nothing to clean.
        let _ = std::process::Command::new("schtasks")
            .args(["/Delete", "/TN", &task, "/F"])
            .output();
    }
    remove_legacy_run_value();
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

    /// A save replaces the file in one step: the temporary file is gone and the
    /// previous contents are overwritten even when the file already exists.
    #[test]
    fn a_save_replaces_the_file_without_leaving_a_temp_behind() {
        let dir = std::env::temp_dir().join(format!("wtlite-settings-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("settings.json");
        std::fs::write(&path, b"old").unwrap();
        super::write_atomic(&path, b"new").unwrap();
        assert_eq!(std::fs::read(&path).unwrap(), b"new");
        assert!(!dir.join("settings.tmp").exists());
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Invalid ports are replaced by the original's defaults before use, like
    /// `ProxyService.Operate` does for `SystemProxyPortId`/`TwoLevelAgentPortId`.
    #[test]
    fn invalid_ports_take_the_originals_defaults() {
        let mut p = crate::settings::ProxySettings {
            system_proxy_port: 0,
            two_level_agent_port: 0,
            ..Default::default()
        };
        p.normalize();
        assert_eq!(p.system_proxy_port, 26561);
        assert_eq!(p.two_level_agent_port, 7890);

        let mut valid = crate::settings::ProxySettings {
            system_proxy_port: 12345,
            two_level_agent_port: 1080,
            ..Default::default()
        };
        valid.normalize();
        assert_eq!(valid.system_proxy_port, 12345);
        assert_eq!(valid.two_level_agent_port, 1080);
    }

    /// An unknown mode/agent type falls back to the original's own fallback
    /// (`ProxyModes[0]` = Hosts, `DefaultTwoLevelAgentProxyType` = Socks5) while
    /// the rest of the file still loads; the original's numeric enum order is
    /// understood too.
    #[test]
    fn unknown_enum_values_fall_back_per_field() {
        let s: Settings = serde_json::from_str(
            r#"{"proxy":{"proxy_mode":"turbo","two_level_agent_type":"socks9","system_proxy_port":1234}}"#,
        )
        .unwrap();
        assert_eq!(s.proxy.proxy_mode, crate::model::ProxyMode::Hosts);
        assert_eq!(
            s.proxy.two_level_agent_type,
            crate::model::ExternalProxyType::Socks5
        );
        assert_eq!(s.proxy.system_proxy_port, 1234);

        let n: Settings = serde_json::from_str(r#"{"proxy":{"proxy_mode":2}}"#).unwrap();
        assert_eq!(n.proxy.proxy_mode, crate::model::ProxyMode::System);
        let a: Settings = serde_json::from_str(r#"{"proxy":{"two_level_agent_type":0}}"#).unwrap();
        assert_eq!(
            a.proxy.two_level_agent_type,
            crate::model::ExternalProxyType::Http
        );
    }

    /// The boot task mirrors `ScheduledTaskServiceImpl`'s XML: per-user logon
    /// trigger, interactive token, highest run level and the silent arguments.
    #[test]
    fn the_boot_task_name_and_xml_mirror_the_originals() {
        assert_eq!(
            super::auto_start_task_name(r"DESKTOP-ABC\user"),
            "WattToolkit-Lite_{DESKTOP-ABC_user}"
        );
        let xml = super::boot_task_xml(
            std::path::Path::new(r"C:\apps\wattoolkit-lite.exe"),
            std::path::Path::new(r"C:\apps"),
            r"DESKTOP-ABC\user",
        );
        assert!(
            xml.contains("<RunLevel>HighestAvailable</RunLevel>"),
            "{xml}"
        );
        assert!(
            xml.contains("<LogonType>InteractiveToken</LogonType>"),
            "{xml}"
        );
        assert!(
            xml.contains("<Arguments>-clt c -silence</Arguments>"),
            "{xml}"
        );
        assert!(
            xml.contains(r"<Command>C:\apps\wattoolkit-lite.exe</Command>"),
            "{xml}"
        );
        assert!(
            xml.contains("<ExecutionTimeLimit>PT0S</ExecutionTimeLimit>"),
            "{xml}"
        );
        assert!(xml.contains("<LogonTrigger>"), "{xml}");

        // Values that would break the document are escaped.
        let escaped = super::boot_task_xml(
            std::path::Path::new(r"C:\a&b\x.exe"),
            std::path::Path::new(r"C:\a&b"),
            r"DOM<AIN\user",
        );
        assert!(
            escaped.contains(r"<Command>C:\a&amp;b\x.exe</Command>"),
            "{escaped}"
        );
        assert!(
            escaped.contains(r"<UserId>DOM&lt;AIN\user</UserId>"),
            "{escaped}"
        );
    }
}
