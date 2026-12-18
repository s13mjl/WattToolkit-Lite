//! File-system paths (mirrors original IOPath concepts).

pub const APP_NAME: &str = "WattToolkit-Lite";

pub fn local_app_data() -> std::path::PathBuf {
    let base = std::env::var("LOCALAPPDATA")
        .unwrap_or_else(|_| std::env::temp_dir().to_string_lossy().to_string());
    let p = std::path::Path::new(&base).join(APP_NAME);
    let _ = std::fs::create_dir_all(&p);
    p
}

pub fn cache_dir() -> std::path::PathBuf {
    let p = local_app_data().join("cache");
    let _ = std::fs::create_dir_all(&p);
    p
}

pub fn log_dir() -> std::path::PathBuf {
    let p = local_app_data().join("logs");
    let _ = std::fs::create_dir_all(&p);
    p
}

pub fn cert_dir() -> std::path::PathBuf {
    let p = local_app_data().join("cert");
    let _ = std::fs::create_dir_all(&p);
    p
}

pub fn settings_dir() -> std::path::PathBuf {
    let p = local_app_data().join("settings");
    let _ = std::fs::create_dir_all(&p);
    p
}

/// Installed acceleration plugins: `<plugins>/<name>/plugin.json` (preferred)
/// or `<plugins>/<name>.json`, see `docs/plugin-development.md`.
pub fn plugins_dir() -> std::path::PathBuf {
    let p = local_app_data().join("plugins");
    let _ = std::fs::create_dir_all(&p);
    p
}

/// LOCAL_ACCELERATE cache file path.
pub fn local_accelerate_path() -> std::path::PathBuf {
    cache_dir().join("LOCAL_ACCELERATE.json")
}

/// Where the *original* stores its manifest cache
/// (`ProxyService.LoadOrSaveLocalAccelerate`: `Path.Combine(Plugin.Instance.AppDataDirectory,
/// "LOCAL_ACCELERATE.json")`, the plugin root being
/// `%LOCALAPPDATA%\{ProductName}\Plugins\Accelerator`). Read-only: this program
/// only reads the public acceleration list, never anything else from there. Both
/// product names the original has shipped under are tried, the current one
/// (`WattToolkit`) first.
pub fn original_accelerate_paths() -> Vec<std::path::PathBuf> {
    let base = std::env::var("LOCALAPPDATA").unwrap_or_default();
    if base.is_empty() {
        return Vec::new();
    }
    ["WattToolkit", "Steam++"]
        .iter()
        .map(|name| {
            std::path::Path::new(&base)
                .join(name)
                .join("Plugins")
                .join("Accelerator")
                .join("LOCAL_ACCELERATE.json")
        })
        .collect()
}
