//! Acceleration data service: load the acceleration project groups the way
//! `ProxyService.Initialize` does. The original asks the vendor API first
//! (`client.All()`), rewrites its `LOCAL_ACCELERATE.json` on success and only
//! falls back to that cache when the request fails. The chain here is:
//! vendor API -> the newest readable cache on this machine (this program's JSON
//! cache or the original's MessagePack cache) -> built-in.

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
    /// The official groups before plugins are attached, so reloading plugins
    /// does not have to fetch or read the manifest again.
    base: Vec<AccelerateProjectGroup>,
    source: String,
    loaded_at: Option<SystemTime>,
}

/// Cache files that may answer when the API fails, newest first: this
/// program's JSON cache and the original's MessagePack caches on this machine.
fn cache_candidates() -> Vec<(std::path::PathBuf, bool)> {
    let mut list: Vec<(std::path::PathBuf, bool)> = vec![(paths::local_accelerate_path(), false)];
    list.extend(
        paths::original_accelerate_paths()
            .into_iter()
            .map(|path| (path, true)),
    );
    list.retain(|(path, _)| path.exists());
    let rank = |candidate: &(std::path::PathBuf, bool)| {
        (
            std::fs::metadata(&candidate.0)
                .and_then(|m| m.modified())
                .ok(),
            candidate.1,
        )
    };
    list.sort_by(|a, b| cache_order(rank(a), rank(b)));
    list
}

/// Newest modification time first; an equal one keeps the original's cache
/// ahead of the hand-written JSON. A missing timestamp ranks oldest.
fn cache_order(a: (Option<SystemTime>, bool), b: (Option<SystemTime>, bool)) -> std::cmp::Ordering {
    b.cmp(&a)
}

impl AccelerateService {
    pub fn new() -> Self {
        Self {
            inner: Arc::new(RwLock::new(GroupsState {
                groups: Vec::new(),
                base: Vec::new(),
                source: "none".into(),
                loaded_at: None,
            })),
            enabled_ids: Arc::new(Mutex::new(Vec::new())),
        }
    }

    fn store_with_base(
        &self,
        groups: Vec<AccelerateProjectGroup>,
        base: Vec<AccelerateProjectGroup>,
        source: &str,
    ) {
        let mut groups = groups;
        // The original's DTO bindings show a parent checkbox as the summary of
        // its children; derive that once here so a loaded manifest never shows
        // a group state that disagrees with its leaves.
        for g in groups.iter_mut() {
            g.recompute_enable();
        }
        let mut g = self.inner.write().unwrap();
        g.groups = groups;
        g.base = base;
        g.source = source.to_string();
        g.loaded_at = Some(SystemTime::now());
    }

    #[cfg(test)]
    fn store(&self, groups: Vec<AccelerateProjectGroup>, source: &str) {
        let base = groups.clone();
        self.store_with_base(groups, base, source);
    }

    /// Attach the installed plugins to a copy of the official groups (which
    /// also becomes the base for a later [`Self::reload_plugins`]) and return
    /// the resulting list.
    fn store_loaded(
        &self,
        base: Vec<AccelerateProjectGroup>,
        source: &str,
    ) -> Vec<AccelerateProjectGroup> {
        let mut groups = base.clone();
        crate::plugin::attach(&mut groups);
        self.store_with_base(groups.clone(), base, source);
        groups
    }

    /// Load groups: API first, then the newest readable cache, then built-in.
    ///
    /// Every reason the cache is not used is logged: a cache that cannot be read,
    /// cannot be parsed, or parses to nothing used to be dropped without a trace,
    /// which left the user with the built-in list and no hint about why the
    /// manifest had no effect.
    pub async fn load(&self) -> Result<Vec<AccelerateProjectGroup>, String> {
        // 1. Vendor API (`client.All()`), on a blocking thread like the DoH
        //    probes; a failure falls through to the caches.
        let this = self.clone();
        let api = tokio::task::spawn_blocking(move || this.load_api())
            .await
            .ok()
            .flatten();
        if let Some(groups) = api {
            return Ok(groups);
        }
        // 2. The newest readable cache on this machine, then the built-in list.
        let this = self.clone();
        let cached = tokio::task::spawn_blocking(move || this.load_cache_best())
            .await
            .ok()
            .flatten();
        if let Some(groups) = cached {
            return Ok(groups);
        }
        let groups = self.store_loaded(data::built_in_groups(), "built-in");
        Ok(groups)
    }

    /// Synchronous variant used by the UI at startup (std::fs read). Logs the
    /// same three failures as [`Self::load`].
    pub fn load_sync(&self) -> Result<Vec<AccelerateProjectGroup>, String> {
        if let Some(groups) = self.load_api() {
            return Ok(groups);
        }
        if let Some(groups) = self.load_cache_best() {
            return Ok(groups);
        }
        let groups = self.store_loaded(data::built_in_groups(), "built-in");
        Ok(groups)
    }

    /// Ask the vendor API for the manifest, exactly the request
    /// `ProxyService.Initialize` makes (`client.All()`), and write the answer to
    /// this program's JSON cache the way `LoadOrSaveLocalAccelerate` rewrites
    /// the original's. A failed request logs and returns `None` so the caches
    /// below answer instead.
    fn load_api(&self) -> Option<Vec<AccelerateProjectGroup>> {
        let groups = match crate::manifest_api::fetch() {
            Ok(groups) => data::scope_groups(groups),
            Err(e) => {
                log::warn!(
                    target: "wtlite_core::service",
                    "加速清单 API 请求失败（{e}），改用本地缓存"
                );
                return None;
            }
        };
        if groups.is_empty() {
            log::warn!(
                target: "wtlite_core::service",
                "加速清单 API 没有返回 Steam/Github 分组，改用本地缓存"
            );
            return None;
        }
        log::info!(
            target: "wtlite_core::service",
            "加速清单（API）已加载：{} 个分组",
            groups.len()
        );
        // The cache keeps the official list only; installed plugins are
        // attached for the runtime view after it has been written.
        self.save_cache(&groups);
        let groups = self.store_loaded(groups, "api");
        Some(groups)
    }

    /// `LoadOrSaveLocalAccelerate`: the successful API answer replaces the
    /// local cache, so the next offline start still has the newest list.
    fn save_cache(&self, groups: &[AccelerateProjectGroup]) {
        let path = paths::local_accelerate_path();
        match serde_json::to_vec_pretty(groups) {
            Ok(bytes) => match std::fs::write(&path, bytes) {
                Ok(()) => log::info!(
                    target: "wtlite_core::service",
                    "加速清单已写入本地缓存 {}",
                    path.display()
                ),
                Err(e) => log::warn!(
                    target: "wtlite_core::service",
                    "加速清单缓存 {} 写入失败（{e}）",
                    path.display()
                ),
            },
            Err(e) => log::warn!(
                target: "wtlite_core::service",
                "加速清单序列化失败（{e}）"
            ),
        }
    }

    /// The newest readable cache among this program's JSON cache and the
    /// original's MessagePack caches (`LOCAL_ACCELERATE.json`, read-only). The
    /// file that changed last is the best guess at the live list; an equal
    /// modification time keeps the original's cache ahead of the hand-written
    /// one. Unreadable, unparsable or out-of-scope caches are logged and skipped.
    fn load_cache_best(&self) -> Option<Vec<AccelerateProjectGroup>> {
        for (path, original) in cache_candidates() {
            let parsed = if original {
                crate::manifest_cache::load(&path).map_err(|e| e.to_string())
            } else {
                std::fs::read(&path)
                    .map_err(|e| e.to_string())
                    .and_then(|bytes| serde_json::from_slice(&bytes).map_err(|e| e.to_string()))
            };
            let groups = match parsed {
                Ok(groups) => data::scope_groups(groups),
                Err(e) => {
                    log::warn!(
                        target: "wtlite_core::service",
                        "加速清单 {} 解析失败（{e}），改用下一来源",
                        path.display()
                    );
                    continue;
                }
            };
            if groups.is_empty() {
                log::warn!(
                    target: "wtlite_core::service",
                    "加速清单 {} 没有 Steam/Github 项目，改用下一来源",
                    path.display()
                );
                continue;
            }
            let source = if original {
                "original cache"
            } else {
                "local cache"
            };
            log::info!(
                target: "wtlite_core::service",
                "加速清单 {}（{source}）已加载：{} 个分组",
                path.display(),
                groups.len()
            );
            let groups = self.store_loaded(groups, source);
            return Some(groups);
        }
        None
    }

    pub fn groups(&self) -> Vec<AccelerateProjectGroup> {
        self.inner.read().unwrap().groups.clone()
    }

    /// Re-scan the plugins directory and rebuild the runtime list from the
    /// official groups, returning the new list (and updating [`Self::groups`]).
    /// Before any official list has been loaded (startup in flight) the stored
    /// list is returned unchanged.
    pub fn reload_plugins(&self) -> Vec<AccelerateProjectGroup> {
        let (base, source) = {
            let g = self.inner.read().unwrap();
            if g.base.is_empty() {
                return g.groups.clone();
            }
            (g.base.clone(), g.source.clone())
        };
        let mut groups = base.clone();
        crate::plugin::attach(&mut groups);
        // The manifest source stays what it was: only the plugin layer changed.
        self.store_with_base(groups.clone(), base, &source);
        groups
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
            // The original's DTO bindings recompute a container checkbox from
            // its leaves; without this the group keeps the flag derived from
            // the manifest's `Checked` defaults and every consumer of this
            // snapshot (`App.groups` at startup) sees a stale group state.
            grp.recompute_enable();
        }
        *self.enabled_ids.lock().unwrap() = ids.to_vec();
    }
}

impl Default for AccelerateService {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The cache preference documented on `load_cache_best`: newest mtime
    /// wins, and on an exact tie the original's cache comes first.
    #[test]
    fn a_cache_tie_keeps_the_originals_file_ahead() {
        use std::cmp::Ordering;
        use std::time::Duration;

        let now = SystemTime::now();
        let earlier = now - Duration::from_secs(1);
        // Ties: the original (true) outranks the hand-written JSON (false).
        assert_eq!(
            cache_order((Some(now), false), (Some(now), true)),
            Ordering::Greater,
            "the original's cache sorts first on an equal timestamp"
        );
        // Newer always wins, whoever owns it.
        assert_eq!(
            cache_order((Some(now), false), (Some(earlier), true)),
            Ordering::Less
        );
        assert_eq!(
            cache_order((Some(earlier), true), (Some(now), false)),
            Ordering::Greater
        );
        // A missing timestamp ranks oldest.
        assert_eq!(
            cache_order((None, false), (Some(earlier), true)),
            Ordering::Greater
        );
    }

    /// The whole startup chain against the live API, with the cache written into
    /// a temporary app-data directory. Ignored (network) and must run alone: it
    /// swaps `LOCALAPPDATA`, which other tests also resolve their paths from.
    /// Run with `cargo test -p wtlite-core --lib -- --ignored --test-threads=1`.
    #[test]
    #[ignore = "network"]
    fn the_startup_chain_fetches_and_caches_the_manifest() {
        let dir = std::env::temp_dir().join(format!("wtlite-api-chain-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        std::env::set_var("LOCALAPPDATA", &dir);

        let service = AccelerateService::new();
        let groups = service
            .load_sync()
            .expect("the API answered and the chain returned groups");
        assert!(!groups.is_empty());
        assert_eq!(service.source(), "api");

        let cache = paths::local_accelerate_path();
        assert!(cache.exists(), "{} was not written", cache.display());
        let saved: Vec<AccelerateProjectGroup> =
            serde_json::from_slice(&std::fs::read(&cache).unwrap()).unwrap();
        assert_eq!(saved.len(), groups.len());

        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Restoring saved IDs must also refresh the derived group flag: the
    /// startup snapshot (`App.groups`) is taken right after this call, and a
    /// stale `Some(false)` would make the tree builder skip the whole group.
    #[test]
    fn restoring_enabled_ids_recomputes_the_group_flag() {
        fn leaf(id: &str) -> crate::model::AccelerateProject {
            crate::model::AccelerateProject {
                id: id.to_string(),
                name: id.to_string(),
                match_domain_names: format!("{id}.example.com"),
                three_state_enable: Some(false),
                ..Default::default()
            }
        }
        let service = AccelerateService::new();
        service.store(
            vec![crate::model::AccelerateProjectGroup {
                name: "Github".to_string(),
                three_state_enable: Some(false),
                items: vec![leaf("a"), leaf("b")],
                ..Default::default()
            }],
            "test",
        );
        service.apply_enabled(&["a".to_string()]);
        let saved = service.groups();
        assert_eq!(saved[0].three_state_enable, None);
        assert_eq!(saved[0].items[0].three_state_enable, Some(true));
        assert_eq!(saved[0].items[1].three_state_enable, Some(false));
    }

    /// The end-to-end shape of the bug above on the real built-in list: every
    /// GitHub project starts unchecked, so a cold start restores a saved GitHub
    /// id while the group flag is still the manifest's "off". The tree must
    /// still contain the enabled project.
    #[test]
    fn a_saved_github_selection_survives_the_startup_snapshot() {
        let service = AccelerateService::new();
        service.store(crate::data::built_in_groups(), "test");
        // The built-in `Github App` project id.
        service.apply_enabled(&["2b58c6ca-f776-4f28-ae57-eda1caa4130c".to_string()]);
        let tree = crate::manifest::build(&service.groups(), "127.0.0.1");
        assert!(
            tree.iter()
                .any(|node| node.patterns().iter().any(|p| p == "githubapp.com")),
            "the enabled GitHub project must build a node"
        );
    }
}
