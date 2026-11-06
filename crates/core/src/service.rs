//! Acceleration data service: load the acceleration project groups from the
//! local cache, falling back to the built-in list. Mirrors the original
//! AcceleratorService (local cache LOCAL_ACCELERATE first, then API, then
//! default). The API is unavailable in this secondary development, so the
//! chain is: local cache -> the original's own cache (read-only) -> built-in.

use crate::data;
use crate::model::AccelerateProjectGroup;
use crate::paths;
use std::sync::{Arc, Mutex, RwLock};
use std::time::SystemTime;

/// Holds the loaded acceleration groups and restore/enable helpers.
#[derive(Clone)]
pub struct AccelerateService {
    inner: Arc<RwLock<GroupsState>>,
    pub enabled_ids: Arc<Mutex<Vec<String>>>,
}

struct GroupsState {
    groups: Vec<AccelerateProjectGroup>,
    source: String,
    loaded_at: Option<SystemTime>,
}

impl AccelerateService {
    pub fn new() -> Self {
        Self {
            inner: Arc::new(RwLock::new(GroupsState {
                groups: Vec::new(),
                source: "none".into(),
                loaded_at: None,
            })),
            enabled_ids: Arc::new(Mutex::new(Vec::new())),
        }
    }

    fn store(&self, groups: Vec<AccelerateProjectGroup>, source: &str) {
        let mut groups = groups;
        // The original's DTO bindings show a parent checkbox as the summary of
        // its children; derive that once here so a loaded manifest never shows
        // a group state that disagrees with its leaves.
        for g in groups.iter_mut() {
            g.recompute_enable();
        }
        let mut g = self.inner.write().unwrap();
        g.groups = groups.clone();
        g.source = source.to_string();
        g.loaded_at = Some(SystemTime::now());
    }

    /// Load groups: local cache first, then built-in.
    ///
    /// Every reason the cache is not used is logged: a cache that cannot be read,
    /// cannot be parsed, or parses to nothing used to be dropped without a trace,
    /// which left the user with the built-in list and no hint about why the
    /// manifest had no effect.
    pub async fn load(&self) -> Result<Vec<AccelerateProjectGroup>, String> {
        // 1. Local cache.
        let path = paths::local_accelerate_path();
        if path.exists() {
            match tokio::fs::read(&path).await {
                Ok(bytes) => match serde_json::from_slice::<Vec<AccelerateProjectGroup>>(&bytes) {
                    Ok(groups) if !groups.is_empty() => {
                        self.store(groups.clone(), "local cache");
                        return Ok(groups);
                    }
                    Ok(_) => log::warn!(
                        target: "wtlite_core::service",
                        "加速清单 {} 解析结果为空，改用内置清单",
                        path.display()
                    ),
                    Err(e) => log::warn!(
                        target: "wtlite_core::service",
                        "加速清单 {} 解析失败（{e}），改用内置清单",
                        path.display()
                    ),
                },
                Err(e) => log::warn!(
                    target: "wtlite_core::service",
                    "加速清单 {} 读取失败（{e}），改用内置清单",
                    path.display()
                ),
            }
        }
        // 2. The manifest the original itself is using on this machine.
        if let Some(groups) = self.load_original() {
            return Ok(groups);
        }
        // 3. Built-in fallback.
        let groups = data::built_in_groups();
        self.store(groups.clone(), "built-in");
        Ok(groups)
    }

    /// Synchronous variant used by the UI at startup (std::fs read). Logs the
    /// same three failures as [`Self::load`].
    pub fn load_sync(&self) -> Result<Vec<AccelerateProjectGroup>, String> {
        let path = paths::local_accelerate_path();
        if path.exists() {
            match std::fs::read(&path) {
                Ok(bytes) => match serde_json::from_slice::<Vec<AccelerateProjectGroup>>(&bytes) {
                    Ok(groups) if !groups.is_empty() => {
                        self.store(groups.clone(), "local cache");
                        return Ok(groups);
                    }
                    Ok(_) => log::warn!(
                        target: "wtlite_core::service",
                        "加速清单 {} 解析结果为空，改用内置清单",
                        path.display()
                    ),
                    Err(e) => log::warn!(
                        target: "wtlite_core::service",
                        "加速清单 {} 解析失败（{e}），改用内置清单",
                        path.display()
                    ),
                },
                Err(e) => log::warn!(
                    target: "wtlite_core::service",
                    "加速清单 {} 读取失败（{e}），改用内置清单",
                    path.display()
                ),
            }
        }
        if let Some(groups) = self.load_original() {
            return Ok(groups);
        }
        let groups = data::built_in_groups();
        self.store(groups.clone(), "built-in");
        Ok(groups)
    }

    /// The original's own `LOCAL_ACCELERATE.json` (MessagePack + LZ4), read-only.
    /// It is the list the original on this machine accelerates with, so it beats
    /// this program's hand-written one; a missing or unreadable cache is logged
    /// and skipped.
    fn load_original(&self) -> Option<Vec<AccelerateProjectGroup>> {
        for path in paths::original_accelerate_paths() {
            if !path.exists() {
                continue;
            }
            match crate::manifest_cache::load(&path) {
                Ok(groups) => {
                    log::info!(
                        target: "wtlite_core::service",
                        "加速清单 {}（原版缓存）已加载：{} 个分组",
                        path.display(),
                        groups.len()
                    );
                    self.store(groups.clone(), "original cache");
                    return Some(groups);
                }
                Err(e) => log::warn!(
                    target: "wtlite_core::service",
                    "加速清单 {}（原版缓存）解析失败（{e}），继续下一条来源",
                    path.display()
                ),
            }
        }
        None
    }

    pub fn groups(&self) -> Vec<AccelerateProjectGroup> {
        self.inner.read().unwrap().groups.clone()
    }

    pub fn source(&self) -> String {
        self.inner.read().unwrap().source.clone()
    }

    /// Restore the three-state enable flags from the enabled IDs.
    ///
    /// The original guards this with `SupportProxyServicesStatus.Any_Nullable()`
    /// (`ProxyService.cs` L444): with nothing saved the manifest's own `Checked`
    /// values stand, so an empty list must not clear the selection.
    pub fn apply_enabled(&self, ids: &[String]) {
        if ids.is_empty() {
            return;
        }
        let set: std::collections::HashSet<String> = ids.iter().cloned().collect();
        let mut g = self.inner.write().unwrap();
        for grp in g.groups.iter_mut() {
            for proj in grp.items.iter_mut() {
                proj.restore_enable(&set);
            }
        }
        *self.enabled_ids.lock().unwrap() = ids.to_vec();
    }
}

impl Default for AccelerateService {
    fn default() -> Self {
        Self::new()
    }
}
