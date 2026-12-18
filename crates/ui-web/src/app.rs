//! The whole application state, plus every action the UI can take.
//!
//! Nothing here knows about Win32 or HTTP: the browser frontend drives it
//! through `web`, and the tray shell drives it through the same methods. It is
//! shared behind a mutex, so no method may block for long - starting the proxy
//! and the network test already run on their own threads, and the few calls
//! that have to block (certificates, hosts) are made by the caller with the
//! lock released.

use std::collections::VecDeque;
use std::sync::mpsc;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use wtlite_core::cert::CertificateManager;
use wtlite_core::model::{AccelerateProjectGroup, ProxyMode};
use wtlite_core::nettest::TestResult;
use wtlite_core::{AccelerateService, ProxyManager, Settings};

use crate::state::{self, FlowChart, ProxyDialogData};

/// One line of the proxy log, numbered so the browser can ask for what it has
/// not seen yet instead of the whole buffer.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LogLine {
    pub seq: u64,
    pub text: String,
}

/// A transient message for the user; `id` lets the browser notice a new one
/// even when the text repeats.
#[derive(Clone, Debug)]
pub struct Toast {
    pub id: u64,
    pub text: String,
    pub at: Instant,
}

#[derive(Clone, Debug, Default)]
pub struct TrafficSnapshot {
    pub up_total: u64,
    pub up_rate: f64,
    pub down_total: u64,
    pub down_rate: f64,
    pub total: u64,
    /// (domain, bytes), heaviest first.
    pub rows: Vec<(String, u64)>,
    /// (read, write) rate samples, oldest first.
    pub samples: Vec<(f64, f64)>,
}

/// The four switches of the settings page's 通用 tab.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum GeneralField {
    AutoRunOnStartup,
    MinimizeOnStartup,
    TrayIcon,
    Gpu,
}

/// The switches of the settings page's 加速 tab.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum AccelField {
    StartupRun,
    HttpToHttps,
    Script,
}

/// Which kind of row of the acceleration tree a tick came from.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum SelectionKind {
    Group,
    Container,
    Leaf,
}

pub struct App {
    pub settings: Settings,
    pub proxy: ProxyManager,
    pub accel: AccelerateService,
    pub groups: Vec<AccelerateProjectGroup>,
    pub logs: VecDeque<LogLine>,
    pub log_seq: u64,
    pub log_rx: Option<tokio::sync::mpsc::UnboundedReceiver<String>>,
    /// The manifest load (vendor API, then the caches) runs on its own thread:
    /// the request waits up to five seconds, and doing that before the UI can
    /// answer is what a launch without a working network looks like.
    pub manifest_rx: Option<mpsc::Receiver<Vec<AccelerateProjectGroup>>>,
    pub start_error: Arc<Mutex<Option<String>>>,
    pub running: bool,
    /// A start is in flight on its worker thread. `is_running()` stays false
    /// until that thread reports, so without this the button can be pressed
    /// again and spawn a second concurrent `start_blocking`.
    pub starting: bool,
    pub testing: bool,
    pub net_results: Vec<TestResult>,
    pub test_rx: Option<mpsc::Receiver<Vec<TestResult>>>,
    pub chart: FlowChart,
    pub last_traffic: Instant,
    pub toast: Option<Toast>,
    pub toast_seq: u64,
    pub tray_enabled: bool,
    /// The settings page asked for a tray icon change; only the thread that
    /// owns the tray can carry it out, and it reports the result back.
    pub tray_pref_request: Option<bool>,
    /// Bumped whenever the acceleration tree changes, so the browser knows when
    /// to fetch it again.
    pub tree_rev: u64,
    /// Whether this instance owns the real settings file. A test builds an app
    /// without one (`App::for_test`), and a test that ticks a box must not
    /// rewrite the settings of the machine it runs on.
    pub persist: bool,
}

impl Default for App {
    fn default() -> Self {
        Self::new()
    }
}

impl App {
    pub fn new() -> Self {
        let settings = Settings::load();
        let proxy = ProxyManager::new();
        let log_rx = proxy.take_log_rx();
        let accel = AccelerateService::new();
        // The UI shows the built-in list immediately and the real manifest is
        // fetched on a worker thread; `tick` swaps it in when it arrives.
        let mut groups = wtlite_core::data::built_in_groups();
        let saved = settings.proxy.support_proxy_services_status.clone();
        state::apply_selection(&mut groups, &saved);
        accel.apply_enabled(&state::enabled_ids(&groups));
        let loader = accel.clone();
        let (manifest_tx, manifest_rx) = mpsc::channel();
        std::thread::spawn(move || {
            let groups = loader.load_sync().unwrap_or_default();
            let _ = manifest_tx.send(groups);
        });

        Self {
            settings,
            proxy,
            accel,
            groups,
            logs: VecDeque::with_capacity(state::LOG_LINES),
            log_seq: 0,
            log_rx,
            manifest_rx: Some(manifest_rx),
            start_error: Arc::new(Mutex::new(None)),
            running: false,
            starting: false,
            testing: false,
            net_results: Vec::new(),
            test_rx: None,
            chart: FlowChart::new(),
            last_traffic: Instant::now(),
            toast: None,
            toast_seq: 0,
            tray_enabled: false,
            tray_pref_request: None,
            tree_rev: 0,
            persist: true,
        }
    }

    /// An app without a settings file, a manifest fetch or a proxy runtime -
    /// what the tests need.
    #[cfg(test)]
    pub fn for_test() -> Self {
        let proxy = ProxyManager::new();
        let log_rx = proxy.take_log_rx();
        Self {
            settings: Settings::default(),
            proxy,
            accel: AccelerateService::new(),
            groups: wtlite_core::data::built_in_groups(),
            logs: VecDeque::new(),
            log_seq: 0,
            log_rx,
            manifest_rx: None,
            start_error: Arc::new(Mutex::new(None)),
            running: false,
            starting: false,
            testing: false,
            net_results: Vec::new(),
            test_rx: None,
            chart: FlowChart::new(),
            last_traffic: Instant::now(),
            toast: None,
            toast_seq: 0,
            tray_enabled: false,
            tray_pref_request: None,
            tree_rev: 0,
            persist: false,
        }
    }

    /// `ProxyService.AccelerateTime` + its 1 s timer: `ToDisplayString` is
    /// `{floor(TotalHours):00}:{Minutes:00}:{Seconds:00}` (BD.Common).
    pub fn status_text(&self) -> String {
        if !self.proxy.is_running() {
            return "已停止".to_string();
        }
        match self.elapsed_secs() {
            Some(secs) => format!(
                "运行中 {:02}:{:02}:{:02}",
                secs / 3600,
                (secs / 60) % 60,
                secs % 60
            ),
            None => "运行中".to_string(),
        }
    }

    pub fn elapsed_secs(&self) -> Option<u64> {
        if !self.proxy.is_running() {
            return None;
        }
        self.proxy
            .started_at()
            .map(|started| started.elapsed().map(|d| d.as_secs()).unwrap_or(0))
    }

    pub fn start_label(&self) -> &'static str {
        if self.proxy.is_running() {
            "停止加速"
        } else if self.starting {
            "正在启动…"
        } else {
            "启动加速"
        }
    }

    /// A start runs on its own thread, so the button has to stay out of reach
    /// until it settles: a second press would start a second `start_blocking`
    /// while `is_running()` is still false.
    pub fn start_enabled(&self) -> bool {
        self.proxy.is_running() || !self.starting
    }

    pub fn toast(&mut self, msg: impl Into<String>) {
        let text = msg.into();
        log::info!("[toast] {text}");
        self.toast_seq += 1;
        self.toast = Some(Toast {
            id: self.toast_seq,
            text,
            at: Instant::now(),
        });
    }

    pub fn push_log(&mut self, text: String) {
        self.log_seq += 1;
        self.logs.push_back(LogLine {
            seq: self.log_seq,
            text,
        });
        while self.logs.len() > state::LOG_LINES {
            self.logs.pop_front();
        }
    }

    pub fn clear_logs(&mut self) {
        self.logs.clear();
    }

    /// The lines written after `since`, oldest first, and whether the caller
    /// has fallen behind the buffer and has to start over from what is left.
    pub fn logs_since(&self, since: u64) -> (bool, Vec<LogLine>) {
        let Some(first) = self.logs.front() else {
            return (false, Vec::new());
        };
        let reset = since + 1 < first.seq;
        let from = if reset { 0 } else { since };
        (
            reset,
            self.logs
                .iter()
                .filter(|line| line.seq > from)
                .cloned()
                .collect(),
        )
    }

    /// The one place the settings file is written, so an app built for a test
    /// (`persist == false`) can never touch the settings of this machine.
    pub fn save_settings(&mut self) -> Result<(), String> {
        if !self.persist {
            return Ok(());
        }
        self.settings.save()
    }

    pub fn tick(&mut self) {
        if let Some(rx) = self.manifest_rx.take() {
            match rx.try_recv() {
                Ok(groups) => self.adopt_manifest(groups),
                Err(mpsc::TryRecvError::Empty) => self.manifest_rx = Some(rx),
                Err(mpsc::TryRecvError::Disconnected) => {}
            }
        }

        let mut drained = Vec::new();
        if let Some(rx) = self.log_rx.as_mut() {
            while let Ok(line) = rx.try_recv() {
                drained.push(line);
                if drained.len() >= 2000 {
                    break;
                }
            }
        }
        for line in drained {
            self.push_log(line);
        }

        let start_err = self.start_error.lock().unwrap().take();
        if let Some(err) = start_err {
            self.starting = false;
            self.push_log(format!("[ERROR] 启动加速失败: {err}"));
            self.toast(format!("启动加速失败: {err}"));
        }
        self.running = self.proxy.is_running();
        if self.running {
            self.starting = false;
        }

        if let Some(rx) = self.test_rx.take() {
            match rx.try_recv() {
                Ok(results) => {
                    self.net_results = results;
                    self.testing = false;
                }
                Err(mpsc::TryRecvError::Empty) => self.test_rx = Some(rx),
                Err(mpsc::TryRecvError::Disconnected) => self.testing = false,
            }
        }

        let expired = self
            .toast
            .as_ref()
            .is_some_and(|t| t.at.elapsed() > Duration::from_secs(3));
        if expired {
            self.toast = None;
        }
    }

    /// Swap in the manifest the worker thread loaded: the same list the startup
    /// used to wait for, but now arriving after the UI is already up.
    fn adopt_manifest(&mut self, groups: Vec<AccelerateProjectGroup>) {
        // The loader falls back to the built-in list, so an empty answer only
        // means it could not produce anything - keep the list already shown.
        if groups.is_empty() {
            return;
        }
        self.groups = groups;
        // The selection in the settings file was applied to the built-in list at
        // startup; the real manifest has its own ids and needs it applied again.
        state::apply_selection(
            &mut self.groups,
            &self.settings.proxy.support_proxy_services_status,
        );
        self.accel.apply_enabled(&state::enabled_ids(&self.groups));
        self.tree_rev += 1;
        log::info!(
            "manifest ready: groups={} enabled={}",
            self.groups.len(),
            state::enabled_ids(&self.groups).len()
        );
    }

    fn start_blocking_thread(&mut self, mode: ProxyMode) {
        let proxy = self.proxy.clone();
        let settings = self.settings.proxy.clone();
        let groups = self.groups.clone();
        let err = self.start_error.clone();
        std::thread::spawn(
            move || match proxy.start_blocking(mode, &settings, &groups) {
                Ok(()) => log::info!("proxy started ({mode:?})"),
                Err(e) => {
                    log::error!("proxy start failed: {e}");
                    *err.lock().unwrap() = Some(e);
                }
            },
        );
    }

    pub fn start_accel(&mut self) {
        if self.proxy.is_running() || self.starting {
            return;
        }
        let ids = state::enabled_ids(&self.groups);
        self.settings.proxy.support_proxy_services_status = ids;
        let _ = self.save_settings();
        let mode = self.settings.proxy.proxy_mode;
        self.starting = true;
        self.start_blocking_thread(mode);
        self.toast(format!("正在启动加速…（{}）", mode.display_name()));
    }

    pub fn stop_accel(&mut self) {
        self.starting = false;
        self.proxy.stop();
        // `stop()` gives up without shutting anything down when the per-mode side
        // effects cannot be restored: a failed hosts rewrite keeps the proxy up
        // on purpose, because the domains still point at the loopback listener.
        // Reporting 已停止 (and clearing the chart) would be a lie in that case.
        if self.proxy.is_running() {
            self.toast("停止加速失败：hosts 还原失败，加速仍在运行");
        } else {
            // The original clears its chart when the proxy stops.
            self.chart = FlowChart::new();
            self.toast("加速已停止");
        }
        self.running = self.proxy.is_running();
    }

    pub fn toggle_accel(&mut self) {
        if self.proxy.is_running() {
            self.stop_accel();
        } else {
            self.start_accel();
        }
    }

    /// Re-scan the plugins directory and swap the plugin groups into the
    /// acceleration tree. A running proxy holds the groups it started with, so
    /// the toast says a restart is needed - like every other setting cloned at
    /// start.
    pub fn reload_plugins(&mut self) -> Vec<wtlite_core::plugin::LoadedPlugin> {
        let running = self.proxy.is_running() || self.starting;
        let groups = self.accel.reload_plugins();
        if !groups.is_empty() {
            self.groups = groups;
            state::apply_selection(
                &mut self.groups,
                &self.settings.proxy.support_proxy_services_status,
            );
            let ids = state::enabled_ids(&self.groups);
            self.accel.apply_enabled(&ids);
            self.settings.proxy.support_proxy_services_status = ids;
            let _ = self.save_settings();
            self.tree_rev += 1;
        }
        let plugins = wtlite_core::plugin::load_installed();
        self.push_log(format!("[plugins] 已重新加载 {} 个插件", plugins.len()));
        if running {
            self.toast(format!(
                "已重新加载 {} 个插件（重启加速后生效）",
                plugins.len()
            ));
        } else {
            self.toast(format!("已重新加载 {} 个插件", plugins.len()));
        }
        plugins
    }

    pub fn switch_proxy_mode(&mut self, mode: ProxyMode) {
        if self.settings.proxy.proxy_mode == mode {
            return;
        }
        let was_running = self.proxy.is_running();
        self.settings.proxy.proxy_mode = mode;
        let _ = self.save_settings();
        if !was_running {
            self.toast(format!("加速模式: {}", mode.display_name()));
            return;
        }
        self.restart_accel(mode);
    }

    /// Stop a running proxy and start it again so the settings it cloned at
    /// start are read once more.
    fn restart_accel(&mut self, mode: ProxyMode) {
        self.proxy.stop();
        if self.proxy.is_running() {
            // A refused stop (a hosts rewrite that could not be restored keeps
            // the proxy up on purpose) leaves the old mode listening; say that
            // the new one waits instead of letting the selectors imply it is
            // already in use.
            self.toast(format!(
                "{} 将在下次启动生效：当前加速无法停止",
                mode.display_name()
            ));
            return;
        }
        self.chart = FlowChart::new();
        self.start_accel();
    }

    pub fn apply_proxy_dialog(&mut self, data: ProxyDialogData) {
        let mode_changed = data.mode != self.settings.proxy.proxy_mode;
        data.apply_to(&mut self.settings.proxy);
        let _ = self.save_settings();
        // The proxy clones its settings when it starts, so a saved change is
        // read by the next start; a mode change is applied right away, exactly
        // like the accelerator page's mode selector. While a start is in flight
        // nothing here can reach that run, so say so instead.
        if self.starting {
            self.toast("代理设置已保存（重启加速后生效）");
        } else if mode_changed && self.proxy.is_running() {
            self.restart_accel(self.settings.proxy.proxy_mode);
        } else if self.proxy.is_running() {
            self.toast("代理设置已保存（重启加速后生效）");
        } else {
            self.toast("代理设置已保存");
        }
    }

    /// Tick or untick a row of the acceleration tree. Returns whether the row
    /// exists.
    pub fn set_selection(&mut self, kind: SelectionKind, id: &str, on: bool) -> bool {
        let found = match kind {
            SelectionKind::Group => state::set_group(&mut self.groups, id, on),
            SelectionKind::Container => state::set_container(&mut self.groups, id, on),
            SelectionKind::Leaf => state::set_leaf(&mut self.groups, id, on),
        };
        if found {
            self.commit_selection();
        }
        found
    }

    fn commit_selection(&mut self) {
        let ids = state::enabled_ids(&self.groups);
        self.accel.apply_enabled(&ids);
        // The original writes `SupportProxyServicesStatus` on every toggle
        // (`ProxyService` L76-L77), not only when acceleration starts, so a
        // selection made and then abandoned still survives the next start.
        self.settings.proxy.support_proxy_services_status = ids;
        let _ = self.save_settings();
        self.tree_rev += 1;
    }

    /// The script switch of the accelerator page and of the settings page share
    /// one field, and neither page has a save button of its own for it, so it
    /// is persisted the moment it is flipped.
    pub fn set_script_enabled(&mut self, on: bool) {
        self.settings.proxy.is_enable_script = on;
        let _ = self.save_settings();
    }

    pub fn set_general(&mut self, field: GeneralField, on: bool) {
        match field {
            GeneralField::AutoRunOnStartup => {
                self.settings.general.auto_run_on_startup = on;
                let r = wtlite_core::settings::set_auto_run_on_startup(on);
                // The scheduled task is a side effect outside the settings file;
                // persist the switch in the same step (`SettingsProperty`
                // semantics in the original) so both can never disagree across
                // a crash that skips the Save button.
                match r {
                    Ok(()) => {
                        let _ = self.save_settings();
                        self.toast("开机自启动设置已更新");
                    }
                    Err(e) => {
                        // The task was not created, so a saved "on" would be a
                        // switch that lies about the behavior it reports: put the
                        // file back on the state that is real.
                        self.settings.general.auto_run_on_startup = !on;
                        let _ = self.save_settings();
                        self.toast(format!("开机自启动设置失败: {e}"));
                    }
                }
            }
            GeneralField::MinimizeOnStartup => self.settings.general.minimize_on_startup = on,
            GeneralField::TrayIcon => self.settings.general.tray_icon = on,
            GeneralField::Gpu => self.settings.general.gpu = on,
        }
    }

    pub fn set_accel_field(&mut self, field: AccelField, on: bool) {
        match field {
            AccelField::StartupRun => self.settings.proxy.program_startup_run_proxy = on,
            AccelField::HttpToHttps => self.settings.proxy.enable_http_proxy_to_https = on,
            AccelField::Script => self.set_script_enabled(on),
        }
    }

    /// The 通用 tab's save button: write everything, then apply the one
    /// setting that has an effect outside the file.
    pub fn save_general(&mut self) {
        let r = self.save_settings();
        self.toast(match r {
            Ok(()) => "设置已保存".to_string(),
            Err(e) => format!("保存失败: {e}"),
        });
        // Asked for after the save message, so that a tray icon which could not
        // be created is the message left on screen.
        self.tray_pref_request = Some(self.settings.general.tray_icon);
    }

    pub fn save_accel(&mut self) {
        let r = self.save_settings();
        self.toast(match r {
            Ok(()) => "设置已保存".to_string(),
            Err(e) => format!("保存失败: {e}"),
        });
    }

    pub fn take_tray_pref_request(&mut self) -> Option<bool> {
        self.tray_pref_request.take()
    }

    /// The tray owner carried out the request: record what it could do.
    pub fn apply_tray_result(&mut self, want: bool, actual: bool) {
        self.tray_enabled = actual;
        if want && !actual {
            self.toast("托盘图标创建失败，可重新运行程序打开界面");
        }
    }

    pub fn start_nettest(&mut self) {
        if self.testing {
            return;
        }
        self.testing = true;
        let (tx, rx) = mpsc::channel();
        self.test_rx = Some(rx);
        std::thread::spawn(move || {
            use wtlite_core::nettest;
            let rt = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build();
            let results = match rt {
                Ok(rt) => rt.block_on(async move {
                    let mut results = Vec::new();
                    results.push(nettest::check_nat().await);
                    results.push(
                        nettest::check_doh("阿里 DoH", wtlite_core::dns::dns_const::DNS_ALI_DOH)
                            .await,
                    );
                    results.push(
                        nettest::check_doh("DNSPod DoH", wtlite_core::dns::dns_const::DNSPOD_DOH)
                            .await,
                    );
                    results.push(
                        nettest::check_doh("Google DoH", wtlite_core::dns::dns_const::GOOGLE_DOH)
                            .await,
                    );
                    results.push(nettest::check_ipv6().await);
                    results.push(
                        nettest::check_domain("域名连接", nettest::default_test_domain()).await,
                    );
                    results
                }),
                Err(e) => vec![nettest::TestResult {
                    name: "网络检测".to_string(),
                    detail: format!("初始化失败: {e}"),
                    color: nettest::TestColor::Red,
                    latency_ms: None,
                }],
            };
            let _ = tx.send(results);
        });
    }

    /// One read of the flow statistics, with a chart sample at most once a
    /// second - the original's once-a-second refresh. An idle window therefore
    /// shows a flat line rather than a frozen one.
    pub fn refresh_traffic(&mut self) -> TrafficSnapshot {
        let stats = self.proxy.stats();
        let (flow, total, rows) = {
            let mut s = stats.lock().unwrap();
            let flow = s.statistics(Instant::now());
            let (total, rows) = state::traffic_snapshot(s.total_bytes, &s.by_domain);
            (flow, total, rows)
        };
        if self.last_traffic.elapsed() >= Duration::from_secs(1) {
            self.chart.push(flow.read_rate, flow.write_rate);
            self.last_traffic = Instant::now();
        }
        TrafficSnapshot {
            up_total: flow.total_read,
            up_rate: flow.read_rate,
            down_total: flow.total_write,
            down_rate: flow.write_rate,
            total,
            rows,
            samples: self.chart.samples().iter().copied().collect(),
        }
    }

    pub fn cert(&self) -> Arc<CertificateManager> {
        self.proxy.cert.clone()
    }

    pub fn note_cert(&mut self, action: &str, msg: String) {
        self.push_log(format!("[cert] {action}: {msg}"));
        self.toast(format!("证书: {msg}"));
    }

    pub fn note_hosts(&mut self, msg: String) {
        self.push_log(format!("[hosts] {msg}"));
        self.toast(msg);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The log buffer answers a browser that asks for what it has not seen,
    /// and tells one that fell behind the cap to start over.
    #[test]
    fn the_log_buffer_pages_and_resets() {
        let mut app = App::for_test();
        for i in 1..=5 {
            app.push_log(format!("line {i}"));
        }
        let (reset, all) = app.logs_since(0);
        assert!(!reset);
        assert_eq!(all.len(), 5);
        let (_, tail) = app.logs_since(3);
        assert_eq!(
            tail.iter().map(|l| l.seq).collect::<Vec<_>>(),
            vec![4, 5],
            "only the lines after the given sequence"
        );
        assert_eq!(app.logs_since(5), (false, Vec::new()), "nothing new");

        // Past the cap the oldest lines are gone, and a browser that still
        // wants them is told to start over.
        for i in 6..=(state::LOG_LINES as u64 + 10) {
            app.push_log(format!("line {i}"));
        }
        assert_eq!(app.logs.len(), state::LOG_LINES);
        let (reset, lines) = app.logs_since(3);
        assert!(reset, "line 3 is no longer in the buffer");
        assert_eq!(lines.len(), state::LOG_LINES);
        assert_eq!(lines[0].seq, 11);

        // Clearing keeps the numbering, so a browser that kept its old lines
        // never sees a line number it has already shown.
        let last = app.log_seq;
        app.clear_logs();
        assert_eq!(app.logs_since(0), (false, Vec::new()));
        app.push_log("after clear".into());
        let (_, lines) = app.logs_since(0);
        assert_eq!(lines[0].seq, last + 1);
    }

    /// A toast is identified by a number the browser has not seen yet, and it
    /// goes away on its own after three seconds.
    #[test]
    fn toasts_are_numbered_and_expire() {
        let mut app = App::for_test();
        assert!(app.toast.is_none());
        app.toast("加速已停止");
        app.toast("加速已停止");
        let toast = app.toast.clone().expect("a toast is on");
        assert_eq!(toast.id, 2, "the same text twice is still two toasts");
        assert_eq!(toast.text, "加速已停止");

        app.tick();
        assert!(app.toast.is_some(), "a fresh toast survives a tick");
        app.toast = Some(Toast {
            id: 3,
            text: "old".into(),
            at: Instant::now() - Duration::from_secs(4),
        });
        app.tick();
        assert!(
            app.toast.is_none(),
            "a toast older than three seconds is gone"
        );
    }

    /// Ticking a row writes the selection the proxy will get, and asks the
    /// browser to fetch the tree again.
    #[test]
    fn a_ticked_row_is_saved_and_bumps_the_tree() {
        let mut app = App::for_test();
        let rev = app.tree_rev;
        let leaf = app
            .groups
            .iter()
            .flat_map(|g| g.items.iter())
            .find(|p| p.items.is_empty())
            .expect("the built-in list has a leaf")
            .id
            .clone();
        assert!(app.set_selection(SelectionKind::Leaf, &leaf, true));
        assert_eq!(app.tree_rev, rev + 1);
        assert!(app
            .settings
            .proxy
            .support_proxy_services_status
            .contains(&leaf));

        // A group row switches every leaf below it.
        let name = app.groups[0].name.clone();
        assert!(app.set_selection(SelectionKind::Group, &name, true));
        let expected = state::enabled_ids(&app.groups);
        assert_eq!(
            app.settings.proxy.support_proxy_services_status, expected,
            "the saved ids are exactly the enabled leaves"
        );
        assert!(!app.set_selection(SelectionKind::Leaf, "no-such-id", true));
    }

    /// The start button must not offer a second start while one is in flight.
    #[test]
    fn the_start_button_waits_for_a_start_in_flight() {
        let mut app = App::for_test();
        assert_eq!(app.start_label(), "启动加速");
        assert!(app.start_enabled());
        app.starting = true;
        assert_eq!(app.start_label(), "正在启动…");
        assert!(!app.start_enabled());
        assert_eq!(app.status_text(), "已停止");
    }
}
