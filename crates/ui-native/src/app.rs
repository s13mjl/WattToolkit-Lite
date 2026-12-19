//! UI state machine: all control events are handled here, and every page is
//! populated from this single `App`.

use std::cell::Cell;
use std::collections::{HashMap, VecDeque};
use std::sync::mpsc;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use windows_sys::Win32::Foundation::{HWND, LPARAM, LRESULT, WPARAM};
use windows_sys::Win32::UI::Controls;
use windows_sys::Win32::UI::WindowsAndMessaging as wm;

use wtlite_core::model::ProxyMode;
use wtlite_core::nettest::TestResult;
use wtlite_core::{AccelerateService, ProxyManager, Settings};

use crate::actions::Action;
use crate::pages;
use crate::pages::accelerator::NodeRef;
use crate::state::{self, ProxyDialogData};
use crate::types::{AccTab, MainTab, SettingsTab};
use crate::ui::Ui;
use crate::win32::{self, controls, Fonts, Icons};
use crate::{ids, tray};

thread_local! {
    static STATUS_RUNNING: Cell<bool> = const { Cell::new(false) };
}

pub fn status_running() -> bool {
    STATUS_RUNNING.with(|s| s.get())
}

pub struct App {
    pub hwnd: HWND,
    pub dpi: u32,
    pub fonts: Fonts,
    pub icons: Icons,
    pub ui: Ui,
    pub settings: Settings,
    pub proxy: ProxyManager,
    pub accel: AccelerateService,
    pub groups: Vec<wtlite_core::AccelerateProjectGroup>,
    pub logs: VecDeque<String>,
    pub log_rx: Option<tokio::sync::mpsc::UnboundedReceiver<String>>,
    /// The manifest load (vendor API, then the caches) runs on its own thread:
    /// the request waits up to five seconds, and doing that before the window
    /// exists is what a launch without a working network looks like - a program
    /// that does not start.
    pub manifest_rx: Option<mpsc::Receiver<Vec<wtlite_core::AccelerateProjectGroup>>>,
    pub start_error: Arc<Mutex<Option<String>>>,
    pub main_tab: MainTab,
    pub acc_tab: AccTab,
    pub settings_tab: SettingsTab,
    /// Installed plugins, shown on the 插件 page and refreshed by 「重新加载」.
    pub plugins: Vec<wtlite_core::plugin::LoadedPlugin>,
    /// Row of `plugins` selected in the list.
    pub plugin_selected: usize,
    pub toast: Option<(String, Instant)>,
    pub running: bool,
    /// A start is in flight on its worker thread. `is_running()` stays false
    /// until that thread reports, so without this the button can be pressed
    /// again and spawn a second concurrent `start_blocking`.
    pub starting: bool,
    pub tray_enabled: bool,
    pub hidden_to_tray: bool,
    pub testing: bool,
    pub net_results: Vec<TestResult>,
    pub test_rx: Option<mpsc::Receiver<Vec<TestResult>>>,
    pub chart: crate::state::FlowChart,
    pub traffic_up_line: String,
    pub traffic_down_line: String,
    pub traffic_total: u64,
    pub traffic_rows: Vec<(String, u64)>,
    pub last_traffic: Instant,
    pub last_logs: Instant,
    pub logs_dirty: bool,
    /// Set once `WM_APP_INIT_SYNC` has run for the first time. Until then the
    /// tree's own state-image initialisation can report check-state changes that
    /// no user asked for, so only a recorded mouse click may be applied.
    pub trees_ready: bool,
    pub platform_nodes: HashMap<isize, NodeRef>,
    pub platform_groups: HashMap<String, isize>,
    pub platform_leaves: HashMap<String, isize>,
    pub services_leaves: HashMap<String, isize>,
    /// The services tree's group rows, so their check boxes can switch a whole
    /// group instead of doing nothing.
    pub service_groups: HashMap<String, isize>,
    pub actions: Vec<Action>,
    /// Last text written to the status bar, so the clock only repaints when a
    /// second actually ticks over.
    pub status_clock: String,
    /// Whether this instance owns the real settings file. A test builds a UI
    /// without one (`App::for_test`), and a test that clicks a tree box must not
    /// rewrite the settings of the machine it runs on.
    pub persist: bool,
}

impl Drop for App {
    fn drop(&mut self) {
        unsafe {
            self.icons.destroy();
            self.fonts.destroy();
        }
    }
}

impl App {
    pub fn new(icon: crate::IconData) -> Result<Self, String> {
        let dpi = win32::dpi();
        let fonts = unsafe { Fonts::new(dpi) };
        let icons = match unsafe { Icons::from_rgba(&icon.rgba, icon.width, icon.height) } {
            Ok(i) => i,
            Err(e) => {
                unsafe { fonts.destroy() };
                return Err(e);
            }
        };

        let settings = Settings::load();
        let proxy = ProxyManager::new();
        let log_rx = proxy.take_log_rx();
        let accel = AccelerateService::new();
        // The window shows the built-in list immediately and the real manifest is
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

        Ok(Self {
            hwnd: std::ptr::null_mut(),
            dpi,
            fonts,
            icons,
            ui: Ui::default(),
            settings,
            proxy,
            accel,
            groups,
            logs: VecDeque::with_capacity(1000),
            log_rx,
            manifest_rx: Some(manifest_rx),
            start_error: Arc::new(Mutex::new(None)),
            main_tab: MainTab::Accelerator,
            acc_tab: AccTab::Platform,
            settings_tab: SettingsTab::General,
            plugins: wtlite_core::plugin::load_installed(),
            plugin_selected: 0,
            toast: None,
            running: false,
            starting: false,
            tray_enabled: false,
            hidden_to_tray: false,
            testing: false,
            net_results: Vec::new(),
            test_rx: None,
            chart: crate::state::FlowChart::new(),
            traffic_up_line: crate::state::flow_line("上行流量", 0, 0.0),
            traffic_down_line: crate::state::flow_line("下行流量", 0, 0.0),
            traffic_total: 0,
            traffic_rows: Vec::new(),
            last_traffic: Instant::now(),
            last_logs: Instant::now(),
            logs_dirty: false,
            trees_ready: false,
            platform_nodes: HashMap::new(),
            platform_groups: HashMap::new(),
            platform_leaves: HashMap::new(),
            services_leaves: HashMap::new(),
            service_groups: HashMap::new(),
            actions: Vec::new(),
            status_clock: String::new(),
            persist: true,
        })
    }

    pub unsafe fn build_ui(&mut self) {
        let h = self.hwnd;
        let ss_title = windows_sys::Win32::System::SystemServices::SS_LEFT
            | windows_sys::Win32::System::SystemServices::SS_CENTERIMAGE;
        let ss_status = windows_sys::Win32::System::SystemServices::SS_RIGHT
            | windows_sys::Win32::System::SystemServices::SS_CENTERIMAGE;
        self.ui.title = pages::label(
            h,
            "WattToolkit-Lite",
            ss_title,
            ids::TITLE,
            self.fonts.title,
        );
        self.ui.status = pages::label(h, "已停止", ss_status, ids::STATUS, self.fonts.ui);
        self.ui.main_tabs =
            controls::make_tabs(h, ids::MAIN_TABS, win32::Rect::default(), self.fonts.ui);
        controls::tabs_add(self.ui.main_tabs, &["网络加速", "插件", "设置"]);
        controls::tabs_set_sel(self.ui.main_tabs, 0);

        pages::accelerator::build(self);
        pages::settings::build(self);
        pages::plugins::build(self);
        win32::set_text(self.ui.logs_edit, "(空)");
        self.refresh_status();
        self.layout();
        self.refresh_active_acc_page();
        let client = win32::client_rect(h);
        // One line that records what the UI actually built, so a problem report
        // can be checked against the real window instead of a guess. The binary
        // that is running is part of that: a report against an old copy of the
        // exe is otherwise indistinguishable from a bug that survived.
        let exe = std::env::current_exe()
            .map(|p| p.display().to_string())
            .unwrap_or_else(|_| "?".to_string());
        log::info!(
            "ui ready: exe={} client {}x{} dpi={} groups={} platform_rows={} services_rows={} enabled={}",
            exe,
            client.w,
            client.h,
            self.dpi,
            self.groups.len(),
            self.platform_leaves.len(),
            self.services_leaves.len(),
            state::enabled_ids(&self.groups).len()
        );
    }

    pub unsafe fn layout(&mut self) {
        self.ui.layout(
            self.hwnd,
            self.dpi,
            self.main_tab,
            self.acc_tab,
            self.settings_tab,
        );
        self.ui
            .apply_visibility(self.main_tab, self.acc_tab, self.settings_tab);
        // `apply_visibility` only knows which page is active; the net-test hint
        // also depends on whether there are results, and a layout pass happens
        // without a refresh (a resize, a restore from the tray).
        pages::accelerator::sync_nettest_hint(self);
    }

    unsafe fn write_status(&mut self) {
        let status = self.status_text();
        if status == self.status_clock {
            return;
        }
        win32::set_text(self.ui.status, &status);
        win32::invalidate(self.ui.status);
        self.status_clock = status;
    }

    /// `ProxyService.AccelerateTime` + its 1 s timer: `ToDisplayString` is
    /// `{floor(TotalHours):00}:{Minutes:00}:{Seconds:00}` (BD.Common). Both the
    /// timer and every state change read this, so the label never flips between
    /// the clocked and the plain wording.
    fn status_text(&self) -> String {
        if !self.proxy.is_running() {
            return "已停止".to_string();
        }
        match self.proxy.started_at() {
            Some(started) => {
                let secs = started.elapsed().map(|d| d.as_secs()).unwrap_or(0);
                format!(
                    "运行中 {:02}:{:02}:{:02}",
                    secs / 3600,
                    (secs / 60) % 60,
                    secs % 60
                )
            }
            None => "运行中".to_string(),
        }
    }

    pub unsafe fn refresh_status(&mut self) {
        let running = self.proxy.is_running();
        self.running = running;
        STATUS_RUNNING.with(|s| s.set(running));
        self.write_status();
        // A start runs on its own thread, so the button has to stay out of
        // reach until it settles: a second press would start a second
        // `start_blocking` while `is_running()` is still false. The mode
        // selectors are locked for the same reason - the run in flight already
        // cloned the settings, so a mode picked now would be saved but not used.
        if running {
            win32::set_text(self.ui.start, "停止加速");
        } else if self.starting {
            win32::set_text(self.ui.start, "正在启动…");
        } else {
            win32::set_text(self.ui.start, "启动加速");
        }
        win32::set_enabled(self.ui.start, running || !self.starting);
        win32::set_enabled(self.ui.mode_combo, !self.starting);
        win32::set_enabled(self.ui.accel_mode_combo, !self.starting);
        win32::invalidate(self.ui.start);
    }

    pub fn push_log(&mut self, line: String) {
        self.logs.push_back(line);
        while self.logs.len() > state::LOG_LINES {
            self.logs.pop_front();
        }
        self.logs_dirty = true;
    }

    /// The one place the settings file is written, so a UI built for a test
    /// (`persist == false`) can never touch the settings of this machine.
    pub fn save_settings(&mut self) -> Result<(), String> {
        if !self.persist {
            return Ok(());
        }
        self.settings.save()
    }

    pub unsafe fn toast(&mut self, msg: impl Into<String>) {
        let msg = msg.into();
        self.toast = Some((msg.clone(), Instant::now()));
        log::info!("[toast] {msg}");
        if !self.hidden_to_tray {
            crate::toast::show(self.hwnd, self.ui.toast, &msg, self.fonts.toast, self.dpi);
        }
    }

    pub fn queue(&mut self, action: Action) {
        self.actions.push(action);
    }

    pub unsafe fn tick(&mut self) {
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
            self.refresh_status();
            self.toast(format!("启动加速失败: {err}"));
        }
        if self.proxy.is_running() {
            self.starting = false;
        }

        // `ProxyService.AccelerateTime` + its 1 s timer: `ToDisplayString` is
        // `{floor(TotalHours):00}:{Minutes:00}:{Seconds:00}` (BD.Common).
        unsafe { self.write_status() };

        if self.main_tab == MainTab::Accelerator
            && self.acc_tab == AccTab::Logs
            && self.logs_dirty
            && self.last_logs.elapsed() >= Duration::from_millis(400)
        {
            // Skip (and retry on the next tick) while the user is reading or
            // selecting text in the panel: the rewrite would discard it.
            if !pages::accelerator::logs_paused(self) {
                pages::accelerator::refresh_logs(self);
            }
            self.last_logs = Instant::now();
        }

        if let Some(rx) = self.test_rx.take() {
            match rx.try_recv() {
                Ok(results) => {
                    self.net_results = results;
                    self.testing = false;
                    pages::accelerator::refresh_nettest(self);
                }
                Err(mpsc::TryRecvError::Empty) => {
                    self.test_rx = Some(rx);
                }
                Err(mpsc::TryRecvError::Disconnected) => {
                    self.testing = false;
                    pages::accelerator::refresh_nettest_button(self);
                }
            }
        }

        if self.proxy.is_running() != self.running {
            self.refresh_status();
        }

        if self.main_tab == MainTab::Accelerator
            && self.acc_tab == AccTab::Traffic
            && self.last_traffic.elapsed() >= Duration::from_secs(1)
        {
            pages::accelerator::refresh_traffic(self);
            self.last_traffic = Instant::now();
        }

        let expired = self
            .toast
            .as_ref()
            .is_some_and(|(_, t)| t.elapsed() > Duration::from_secs(3));
        if expired {
            self.toast = None;
        }
    }

    /// Swap in the manifest the worker thread loaded: the same list the startup
    /// used to wait for, but now arriving after the window is already on screen.
    unsafe fn adopt_manifest(&mut self, groups: Vec<wtlite_core::AccelerateProjectGroup>) {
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
        pages::accelerator::rebuild_platform(self);
        pages::accelerator::rebuild_services(self);
        pages::accelerator::sync_checks(self);
        log::info!(
            "manifest ready: groups={} platform_rows={} services_rows={} enabled={}",
            self.groups.len(),
            self.platform_leaves.len(),
            self.services_leaves.len(),
            state::enabled_ids(&self.groups).len()
        );
    }

    /// A row's check box was clicked (`controls::WM_APP_TREE_BOX`): the tree hands
    /// the click here instead of handling it, so that it never selects the row.
    pub unsafe fn on_tree_box(&mut self, tree: HWND, item: isize) {
        let Some(on) = controls::tree_check(tree, item) else {
            return;
        };
        if tree == self.ui.platform_tree {
            pages::accelerator::on_platform_check(self, item, !on);
        } else if tree == self.ui.services_tree {
            pages::accelerator::on_service_check(self, item, !on);
        }
    }

    /// `WM_DRAWITEM`: the traffic chart paints itself.
    pub unsafe fn on_draw_item(&mut self, lparam: LPARAM) -> LRESULT {
        let item = &*(lparam as *const windows_sys::Win32::UI::Controls::DRAWITEMSTRUCT);
        if item.CtlID as i32 != ids::TRAFFIC_CHART {
            return 0;
        }
        pages::accelerator::draw_flow_chart(item.hDC, &item.rcItem, &self.chart, self.fonts.ui);
        1
    }

    pub unsafe fn on_command(&mut self, wparam: WPARAM, _lparam: LPARAM) {
        let id = win32::wparam_id(wparam);
        let code = win32::wparam_code(wparam);
        match id {
            ids::START => {
                if self.proxy.is_running() {
                    self.stop_accel();
                } else {
                    self.start_accel();
                }
            }
            ids::MODE_COMBO if code == wm::CBN_SELCHANGE => {
                let mode = state::mode_from_index(win32::combo_sel(self.ui.mode_combo));
                self.switch_proxy_mode(mode);
            }
            ids::PROXY_SETTINGS => {
                let data = ProxyDialogData::from_settings(&self.settings.proxy);
                self.queue(Action::OpenProxyDialog(data));
            }
            ids::CERT_INSTALL => self.queue(Action::CertInstall),
            ids::CERT_REMOVE => self.queue(Action::CertRemove),
            ids::CERT_VIEW => {
                let info = self.proxy.cert.info();
                self.queue(Action::OpenCertDialog(info));
            }
            ids::CERT_OPEN_DIR => {
                self.queue(Action::ShellOpen(
                    wtlite_core::paths::cert_dir()
                        .to_string_lossy()
                        .into_owned(),
                ));
            }
            ids::HOSTS_EDIT => self.queue(Action::OpenHostsEditor),
            ids::HOSTS_OPEN => self.queue(Action::RevealHosts),
            ids::HOSTS_RESET => self.queue(Action::HostsReset),
            ids::OPEN_LOG_DIR => {
                self.queue(Action::ShellOpen(
                    wtlite_core::paths::log_dir().to_string_lossy().into_owned(),
                ));
            }
            ids::LOGS_CLEAR => {
                self.logs.clear();
                self.logs_dirty = false;
                pages::accelerator::refresh_logs(self);
            }
            ids::PLUGINS_RELOAD => self.reload_plugins(),
            ids::NETTEST_START => pages::accelerator::start_nettest(self),
            ids::SCRIPT_ENABLE | ids::ACCEL_SCRIPT => {
                let on = if id == ids::SCRIPT_ENABLE {
                    win32::get_check(self.ui.script_enable)
                } else {
                    win32::get_check(self.ui.accel_script)
                };
                self.settings.proxy.is_enable_script = on;
                pages::settings::sync_script(self);
                // The accelerator page's script switch has no save button of its
                // own, so writing it here is the only way the choice survives a
                // restart; the settings page's switch shares the same field and
                // is therefore persisted the moment it is flipped, too.
                let _ = self.save_settings();
            }
            ids::GEN_AUTORUN => {
                let on = win32::get_check(self.ui.gen_autorun);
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
                        // file and the box back on the state that is real.
                        self.settings.general.auto_run_on_startup = !on;
                        win32::set_check(self.ui.gen_autorun, !on);
                        let _ = self.save_settings();
                        self.toast(format!("开机自启动设置失败: {e}"));
                    }
                }
            }
            ids::GEN_MINIMIZE => {
                self.settings.general.minimize_on_startup = win32::get_check(self.ui.gen_minimize);
            }
            ids::GEN_TRAY => {
                self.settings.general.tray_icon = win32::get_check(self.ui.gen_tray);
            }
            ids::GEN_GPU => {
                self.settings.general.gpu = win32::get_check(self.ui.gen_gpu);
            }
            ids::GEN_SAVE => {
                let r = self.save_settings();
                self.toast(match r {
                    Ok(()) => "设置已保存".to_string(),
                    Err(e) => format!("保存失败: {e}"),
                });
                // Applied after the save message so that a tray icon which could
                // not be created is the message left on screen.
                self.apply_tray_pref();
            }
            ids::ACCEL_MODE_COMBO if code == wm::CBN_SELCHANGE => {
                // The settings page and the accelerator page edit the same
                // setting, so both go through one path: while the proxy runs the
                // new mode would otherwise only take effect at the next start,
                // and the accelerator page's selector would advertise a mode the
                // running proxy is not using.
                let mode = state::mode_from_index(win32::combo_sel(self.ui.accel_mode_combo));
                self.switch_proxy_mode(mode);
            }
            ids::ACCEL_STARTUP_RUN => {
                self.settings.proxy.program_startup_run_proxy =
                    win32::get_check(self.ui.accel_startup_run);
            }
            ids::ACCEL_HTTP_HTTPS => {
                self.settings.proxy.enable_http_proxy_to_https =
                    win32::get_check(self.ui.accel_http_https);
            }
            ids::ACCEL_SAVE => {
                let r = self.save_settings();
                self.toast(match r {
                    Ok(()) => "设置已保存".to_string(),
                    Err(e) => format!("保存失败: {e}"),
                });
            }
            // A static with SS_NOTIFY reports the second press of a double-click
            // as STN_DBLCLK; only the single click opens.
            ids::ABOUT_UPSTREAM if code == wm::STN_CLICKED => {
                self.queue(Action::ShellOpen(pages::settings::UPSTREAM_REPO_URL.into()));
            }
            ids::ABOUT_SECONDARY if code == wm::STN_CLICKED => {
                self.queue(Action::ShellOpen(
                    pages::settings::SECONDARY_REPO_URL.into(),
                ));
            }
            _ => {}
        }
    }

    pub unsafe fn on_notify(&mut self, lparam: LPARAM) -> LRESULT {
        let code = controls::notify_code(lparam);
        let id = controls::notify_id(lparam);
        if id == ids::MAIN_TABS && code == Controls::TCN_SELCHANGE {
            let tab = controls::tabs_sel(self.ui.main_tabs);
            self.main_tab = match tab {
                1 => MainTab::Plugins,
                2 => MainTab::Settings,
                _ => MainTab::Accelerator,
            };
            match self.main_tab {
                MainTab::Settings => {
                    pages::settings::sync(self);
                    self.layout();
                }
                MainTab::Plugins => {
                    self.layout();
                    pages::plugins::rebuild(self);
                }
                MainTab::Accelerator => {
                    pages::accelerator::update_mode_combo(self);
                    self.refresh_status();
                    self.layout();
                    self.refresh_active_acc_page();
                }
            }
            return 0;
        }
        if id == ids::ACC_TABS && code == Controls::TCN_SELCHANGE {
            self.acc_tab = AccTab::from_index(controls::tabs_sel(self.ui.acc_tabs));
            self.layout();
            self.refresh_active_acc_page();
            return 0;
        }
        if id == ids::SETTINGS_TABS && code == Controls::TCN_SELCHANGE {
            self.settings_tab = SettingsTab::from_index(controls::tabs_sel(self.ui.settings_tabs));
            pages::settings::sync(self);
            self.layout();
            return 0;
        }
        if id == ids::PLATFORM_TREE || id == ids::SERVICES_TREE {
            if code == Controls::TVN_ITEMCHANGEDW {
                let (item, new, old) = controls::tv_item_change(lparam);
                if controls::check_state_changed(new, old) {
                    // `uStateNew` is the state the control moved to; reading it
                    // back would still return the old image here.
                    let Some(ctrl) = controls::check_state(new) else {
                        return 0;
                    };
                    if id == ids::PLATFORM_TREE {
                        pages::accelerator::on_platform_check(self, item, ctrl);
                    } else {
                        pages::accelerator::on_service_check(self, item, ctrl);
                    }
                }
                return 0;
            }
        }
        if id == ids::PLUGINS_LIST && code == Controls::LVN_ITEMCHANGED {
            let info = &*(lparam as *const Controls::NMLISTVIEW);
            if info.iItem >= 0 && info.uNewState & Controls::LVIS_SELECTED != 0 {
                pages::plugins::on_select(self, info.iItem as usize);
            }
            return 0;
        }
        if id == ids::NETTEST_LIST && code == Controls::NM_CUSTOMDRAW {
            let cd = &mut *(lparam as *mut Controls::NMLVCUSTOMDRAW);
            if cd.nmcd.dwDrawStage == Controls::CDDS_PREPAINT {
                return Controls::CDRF_NOTIFYITEMDRAW as LRESULT;
            }
            if cd.nmcd.dwDrawStage == Controls::CDDS_ITEMPREPAINT {
                cd.clrText = pages::accelerator::test_result_color(cd.nmcd.lItemlParam);
                return Controls::CDRF_NEWFONT as LRESULT;
            }
        }
        0
    }

    unsafe fn refresh_active_acc_page(&mut self) {
        match self.acc_tab {
            AccTab::Platform | AccTab::Services => {
                // A check-box tree builds its state image list on its first paint
                // and drops the check images set before that. A tree that was
                // hidden until now (the services one after startup) would show
                // every box empty, so paint it first and then apply the model.
                let tree = if self.acc_tab == AccTab::Platform {
                    self.ui.platform_tree
                } else {
                    self.ui.services_tree
                };
                win32::invalidate(tree);
                win32::update_window(tree);
                pages::accelerator::sync_checks(self);
            }
            AccTab::Logs => {
                pages::accelerator::refresh_logs(self);
                self.last_logs = Instant::now();
            }
            AccTab::Traffic => {
                pages::accelerator::refresh_traffic(self);
                self.last_traffic = Instant::now();
            }
            AccTab::NetTest => {
                pages::accelerator::refresh_nettest(self);
            }
            _ => {}
        }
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

    pub unsafe fn start_accel(&mut self) {
        if self.proxy.is_running() || self.starting {
            return;
        }
        let ids = state::enabled_ids(&self.groups);
        self.settings.proxy.support_proxy_services_status = ids;
        let _ = self.save_settings();
        let mode = self.settings.proxy.proxy_mode;
        self.starting = true;
        self.start_blocking_thread(mode);
        self.refresh_status();
        self.toast(format!("正在启动加速…（{}）", mode.display_name()));
    }

    /// Re-scan the plugins directory, swap the plugin groups into the
    /// acceleration trees and refill the 插件 page. A running proxy keeps the
    /// groups it started with, so the toast says a restart is needed.
    pub unsafe fn reload_plugins(&mut self) {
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
            pages::accelerator::rebuild_platform(self);
            pages::accelerator::rebuild_services(self);
            pages::accelerator::sync_checks(self);
        }
        self.plugins = wtlite_core::plugin::load_installed();
        if self.plugin_selected >= self.plugins.len() {
            self.plugin_selected = 0;
        }
        pages::plugins::rebuild(self);
        let count = self.plugins.len();
        self.push_log(format!("[plugins] 已重新加载 {count} 个插件"));
        if running {
            self.toast(format!("已重新加载 {count} 个插件（重启加速后生效）"));
        } else {
            self.toast(format!("已重新加载 {count} 个插件"));
        }
    }

    pub unsafe fn stop_accel(&mut self) {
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
            self.chart = crate::state::FlowChart::new();
            win32::invalidate(self.ui.traffic_chart);
            self.toast("加速已停止");
        }
        self.refresh_status();
    }

    pub unsafe fn switch_proxy_mode(&mut self, mode: ProxyMode) {
        if self.settings.proxy.proxy_mode == mode {
            return;
        }
        let was_running = self.proxy.is_running();
        self.settings.proxy.proxy_mode = mode;
        let _ = self.save_settings();
        pages::accelerator::update_mode_combo(self);
        if !was_running {
            self.toast(format!("加速模式: {}", mode.display_name()));
            return;
        }
        self.restart_accel(mode);
    }

    /// Stop a running proxy and start it again so the settings it cloned at
    /// start are read once more.
    unsafe fn restart_accel(&mut self, mode: ProxyMode) {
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
            self.refresh_status();
            return;
        }
        self.chart = crate::state::FlowChart::new();
        win32::invalidate(self.ui.traffic_chart);
        self.start_accel();
    }

    pub unsafe fn apply_proxy_dialog(&mut self, data: ProxyDialogData) {
        let mode_changed = data.mode != self.settings.proxy.proxy_mode;
        data.apply_to(&mut self.settings.proxy);
        let _ = self.save_settings();
        pages::accelerator::update_mode_combo(self);
        pages::settings::sync(self);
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

    fn apply_tray_pref(&mut self) {
        let want = self.settings.general.tray_icon;
        if want == self.tray_enabled {
            return;
        }
        let actual = unsafe { tray::set_enabled(want) };
        self.tray_enabled = actual;
        if want && !actual {
            unsafe { self.toast("托盘图标创建失败，关闭窗口将退出程序") };
        }
    }

    pub fn on_close(&mut self) {
        if self.tray_enabled {
            self.queue(Action::HideToTray);
        } else {
            self.queue(Action::Exit);
        }
    }
}

#[cfg(test)]
impl App {
    /// A UI built without `App::new`: no settings file, no manifest fetch and no
    /// proxy runtime, only the controls - which is all the layout test needs.
    pub(crate) unsafe fn for_test(hwnd: HWND, dpi: u32, groups: Vec<wtlite_core::AccelerateProjectGroup>) -> Self {
        let fonts = Fonts::new(dpi);
        // An opaque grey icon. A fully transparent one makes the icon API fall
        // back to the AND mask, and the snapshot's About page would show a black
        // square where the logo goes.
        let mut rgba = vec![128u8; 256 * 256 * 4];
        for px in rgba.chunks_exact_mut(4) {
            px[3] = 255;
        }
        let icons = Icons::from_rgba(&rgba, 256, 256).expect("blank icon");
        let proxy = ProxyManager::new();
        let log_rx = proxy.take_log_rx();
        Self {
            hwnd,
            dpi,
            fonts,
            icons,
            ui: Ui::default(),
            settings: Settings::default(),
            proxy,
            accel: AccelerateService::new(),
            groups,
            logs: VecDeque::with_capacity(16),
            log_rx,
            manifest_rx: None,
            start_error: Arc::new(Mutex::new(None)),
            main_tab: MainTab::Accelerator,
            acc_tab: AccTab::Platform,
            settings_tab: SettingsTab::General,
            plugins: Vec::new(),
            plugin_selected: 0,
            toast: None,
            running: false,
            starting: false,
            tray_enabled: false,
            hidden_to_tray: false,
            testing: false,
            net_results: Vec::new(),
            test_rx: None,
            chart: crate::state::FlowChart::new(),
            traffic_up_line: crate::state::flow_line("上行流量", 0, 0.0),
            traffic_down_line: crate::state::flow_line("下行流量", 0, 0.0),
            traffic_total: 0,
            traffic_rows: Vec::new(),
            last_traffic: Instant::now(),
            last_logs: Instant::now(),
            logs_dirty: false,
            trees_ready: false,
            platform_nodes: HashMap::new(),
            platform_groups: HashMap::new(),
            platform_leaves: HashMap::new(),
            services_leaves: HashMap::new(),
            service_groups: HashMap::new(),
            actions: Vec::new(),
            status_clock: String::new(),
            persist: false,
        }
    }
}

#[cfg(test)]
mod layout_tests {
    use super::*;
    use crate::with_app;
    use windows_sys::Win32::Foundation::{POINT, RECT};
    use windows_sys::Win32::UI::WindowsAndMessaging as wm;

    /// Window procedure that also serves the colours and the owner-drawn chart:
    /// the snapshot then shows the same picture the real window procedure paints.
    unsafe extern "system" fn capture_proc(
        hwnd: HWND,
        msg: u32,
        wparam: WPARAM,
        lparam: LPARAM,
    ) -> LRESULT {
        if msg == wm::WM_CTLCOLORSTATIC {
            return crate::ctl_color_static(wparam, lparam);
        }
        if msg == wm::WM_DRAWITEM {
            return with_app(|app| app.on_draw_item(lparam)).unwrap_or(0);
        }
        if msg == crate::win32::controls::WM_APP_TREE_BOX {
            // The tree hands its clicks to the parent, so the harness has to do
            // what the real window procedure does with them.
            with_app(|app| app.on_tree_box(wparam as HWND, lparam as isize));
            return 0;
        }
        if msg == wm::WM_NOTIFY {
            record_notification(lparam);
            // The network-test list asks for its row colours through this
            // notification, so the snapshot shows them only if it is answered.
            return with_app(|app| app.on_notify(lparam)).unwrap_or(0);
        }
        wm::DefWindowProcW(hwnd, msg, wparam, lparam)
    }

    thread_local! {
        /// Whether `test_proc` is recording tree notifications, and what it saw:
        /// `(item, state new, state old, control id)`.
        static CAPTURING: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
        static CAPTURED: std::cell::RefCell<Vec<(isize, u32, u32, i32)>> =
            const { std::cell::RefCell::new(Vec::new()) };
    }

    unsafe extern "system" fn test_proc(
        hwnd: HWND,
        msg: u32,
        wparam: WPARAM,
        lparam: LPARAM,
    ) -> LRESULT {
        if msg == wm::WM_NOTIFY {
            record_notification(lparam);
        }
        wm::DefWindowProcW(hwnd, msg, wparam, lparam)
    }

    /// Record the tree notifications the window receives while `CAPTURING` is on.
    /// Shared by both test procedures, so a measurement can run against the one
    /// that really forwards to the app.
    unsafe fn record_notification(lparam: LPARAM) {
        if !CAPTURING.with(|c| c.get()) {
            return;
        }
        let hdr = &*(lparam as *const Controls::NMHDR);
        if hdr.code == Controls::TVN_ITEMCHANGEDW {
            let (item, new, old) = controls::tv_item_change(lparam);
            CAPTURED.with(|v| v.borrow_mut().push((item, new, old, hdr.idFrom as i32)));
        }
    }

    /// Read the selected bit straight from the control, which is what paints the
    /// row highlight.
    unsafe fn row_selected(tree: HWND, item: isize) -> bool {
        let mut tvi: Controls::TVITEMW = std::mem::zeroed();
        tvi.mask = Controls::TVIF_STATE;
        tvi.hItem = item;
        tvi.stateMask = Controls::TVIS_SELECTED;
        wm::SendMessageW(tree, Controls::TVM_GETITEMW, 0, &mut tvi as *mut _ as LPARAM) != 0
            && tvi.state & Controls::TVIS_SELECTED != 0
    }

    /// Register the plain window class every layout test builds its parent from.
    /// The harness runs all tests in one process and `RegisterClassExW` fails for
    /// a class that already exists, so the result is deliberately ignored - a test
    /// that relied on another one having registered it first used to fail
    /// depending on the order the harness picked.
    unsafe fn ensure_test_class() {
        let class = win32::wide("WtliteLayoutTest");
        let _ = win32::register_class(
            class.as_ptr(),
            Some(test_proc),
            std::ptr::null_mut(),
            std::ptr::null_mut(),
        );
    }

    /// Every visible control except the three tab controls (they are the paper
    /// the pages are painted on) and the combo boxes (whose window rectangle
    /// includes the dropped list, not just the visible face) has to keep to
    /// itself and inside the client area. That is the invariant the pure layout
    /// pass must satisfy on every page, at the default and the minimum size.
    fn problems(app: &App) -> Vec<String> {
        unsafe {
            let mut origin = POINT { x: 0, y: 0 };
            windows_sys::Win32::Graphics::Gdi::ClientToScreen(app.hwnd, &mut origin);
            let client = win32::client_rect(app.hwnd);
            let mut rects: Vec<(&'static str, win32::Rect)> = Vec::new();
            let mut out = Vec::new();
            for (name, hwnd) in app.ui.named_controls() {
                if hwnd.is_null() {
                    continue;
                }
                // `IsWindowVisible` would be false for every child of a window
                // that was never shown, so test the control's own style.
                let style = wm::GetWindowLongW(hwnd, wm::GWL_STYLE) as u32;
                if style & wm::WS_VISIBLE == 0 {
                    continue;
                }
                if matches!(
                    name,
                    "main_tabs" | "acc_tabs" | "settings_tabs" | "logs_bg"
                ) {
                    continue;
                }
                let mut class = [0u16; 64];
                let n = wm::GetClassNameW(hwnd, class.as_mut_ptr(), class.len() as i32);
                if String::from_utf16_lossy(&class[..n.max(0) as usize]) == "ComboBox" {
                    continue;
                }
                let mut rc: RECT = std::mem::zeroed();
                wm::GetWindowRect(hwnd, &mut rc);
                let r = win32::Rect::new(
                    rc.left - origin.x,
                    rc.top - origin.y,
                    rc.right - rc.left,
                    rc.bottom - rc.top,
                );
                if r.x < 0 || r.y < 0 || r.right() > client.w || r.bottom() > client.h {
                    out.push(format!("{name} {r:?} outside client {client:?}"));
                }
                // A control that is shown but never placed keeps the zero-sized
                // rectangle it was created with and is simply invisible.
                if r.w <= 0 || r.h <= 0 {
                    out.push(format!("{name} {r:?} has no size"));
                }
                rects.push((name, r));
            }
            for i in 0..rects.len() {
                for j in (i + 1)..rects.len() {
                    let (an, a) = rects[i];
                    let (bn, b) = rects[j];
                    let w = (a.right().min(b.right()) - a.x.max(b.x)).max(0);
                    let h = (a.bottom().min(b.bottom()) - a.y.max(b.y)).max(0);
                    if w > 0 && h > 0 {
                        out.push(format!("{an} {a:?} x {bn} {b:?}"));
                    }
                }
            }
            // Z-order: the page background and the three tab strips are the paper
            // the pages are drawn on, so every other control that overlaps one of
            // them has to be drawn above it - a control behind the paper is on
            // screen but invisible, which is what a blank page looks like. The
            // background itself has to stay above the tabs.
            let mut ranks: std::collections::HashMap<isize, usize> =
                std::collections::HashMap::new();
            let mut h = wm::GetWindow(app.hwnd, wm::GW_CHILD);
            let mut rank = 0usize;
            while !h.is_null() && rank < 512 {
                ranks.insert(h as isize, rank);
                h = wm::GetWindow(h, wm::GW_HWNDNEXT);
                rank += 1;
            }
            // Ranks count from the top of the z-order, so a larger rank is further
            // behind. The log panel's dark static must stay behind the read-only
            // edit it backs: the other way round the whole panel is a black block
            // and the log text (and the scrollbar) are invisible.
            if let (Some(&bg), Some(&edit)) = (
                ranks.get(&(app.ui.logs_bg as isize)),
                ranks.get(&(app.ui.logs_edit as isize)),
            ) {
                if bg <= edit {
                    out.push(format!(
                        "logs_bg rank {bg} is not behind logs_edit rank {edit}"
                    ));
                }
            }
            let paper: [(&str, HWND); 3] = [
                ("main_tabs", app.ui.main_tabs),
                ("acc_tabs", app.ui.acc_tabs),
                ("settings_tabs", app.ui.settings_tabs),
            ];
            let rect_of = |hwnd: HWND| {
                let mut rc: RECT = std::mem::zeroed();
                wm::GetWindowRect(hwnd, &mut rc);
                win32::Rect::new(
                    rc.left - origin.x,
                    rc.top - origin.y,
                    rc.right - rc.left,
                    rc.bottom - rc.top,
                )
            };
            for (paper_name, paper_hwnd) in paper {
                let Some(&paper_rank) = ranks.get(&(paper_hwnd as isize)) else {
                    continue;
                };
                let p = rect_of(paper_hwnd);
                for (name, hwnd) in app.ui.named_controls() {
                    if hwnd.is_null() || paper.iter().any(|(n, _)| *n == name) {
                        continue;
                    }
                    let Some(&r) = ranks.get(&(hwnd as isize)) else {
                        continue;
                    };
                    let c = rect_of(hwnd);
                    let overlap_w = (c.right().min(p.right()) - c.x.max(p.x)).max(0);
                    let overlap_h = (c.bottom().min(p.bottom()) - c.y.max(p.y)).max(0);
                    if overlap_w > 0 && overlap_h > 0 && r > paper_rank {
                        out.push(format!("{name} is drawn behind {paper_name}"));
                    }
                }
            }
            out
        }
    }

    fn check(dpi: u32, sizes: &[(i32, i32)]) {
        unsafe {
            let class = win32::wide("WtliteLayoutTest");

            ensure_test_class();
            let hwnd = wm::CreateWindowExW(
                0,
                class.as_ptr(),
                std::ptr::null(),
                wm::WS_POPUP,
                0,
                0,
                200,
                200,
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                win32::hinstance(),
                std::ptr::null(),
            );
            assert!(!hwnd.is_null(), "CreateWindowExW failed");
            let mut app = App::for_test(hwnd, dpi, Vec::new());
            app.build_ui();
            for &(client_w, client_h) in sizes {
                let (ow, oh) = win32::adjusted_window_size(client_w, client_h, dpi);
                wm::SetWindowPos(
                    hwnd,
                    std::ptr::null_mut(),
                    0,
                    0,
                    ow,
                    oh,
                    wm::SWP_NOMOVE | wm::SWP_NOZORDER | wm::SWP_NOACTIVATE,
                );
                for main in [MainTab::Accelerator, MainTab::Plugins, MainTab::Settings] {
                    for acc in [
                        AccTab::Platform,
                        AccTab::Services,
                        AccTab::Scripts,
                        AccTab::Logs,
                        AccTab::Traffic,
                        AccTab::NetTest,
                    ] {
                        for set in [
                            SettingsTab::General,
                            SettingsTab::Accelerate,
                            SettingsTab::About,
                        ] {
                            app.main_tab = main;
                            app.acc_tab = acc;
                            app.settings_tab = set;
                            app.layout();
                            let bad = problems(&app);
                            assert!(
                                bad.is_empty(),
                                "dpi {dpi} client {client_w}x{client_h} \
                                 {main:?}/{acc:?}/{set:?}: {bad:#?}"
                            );
                        }
                    }
                }
            }
            wm::DestroyWindow(hwnd);
        }
    }

    #[test]
    fn no_two_visible_controls_overlap_on_any_page() {
        check(96, &[(528, 508), (600, 520), (960, 680), (1100, 700), (1600, 1000)]);
        check(120, &[(660, 635), (1200, 850)]);
        check(144, &[(792, 762), (1440, 1020), (2400, 1500)]);
    }

    /// The tree has to carry every leaf of the manifest, and the check image the
    /// control ends up with has to equal the model - including after the first
    /// paint, which is where the tree builds its state image list and is why the
    /// program repaints before syncing. The last step flips a leaf in the model
    /// and re-applies, which is the path a click ends in.
    #[test]
    fn the_tree_carries_the_model_and_shows_it() {
        unsafe {
            let class = win32::wide("WtliteLayoutTest");

            ensure_test_class();
            let (ow, oh) = win32::adjusted_window_size(960, 680, 96);
            let hwnd = wm::CreateWindowExW(
                0,
                class.as_ptr(),
                std::ptr::null(),
                wm::WS_POPUP,
                -4000,
                -4000,
                ow,
                oh,
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                win32::hinstance(),
                std::ptr::null(),
            );
            assert!(!hwnd.is_null(), "CreateWindowExW failed");
            let mut app = App::for_test(hwnd, 96, wtlite_core::data::built_in_groups());
            app.build_ui();
            wm::ShowWindow(hwnd, wm::SW_SHOWNA);
            windows_sys::Win32::Graphics::Gdi::RedrawWindow(
                hwnd,
                std::ptr::null(),
                std::ptr::null_mut(),
                windows_sys::Win32::Graphics::Gdi::RDW_INVALIDATE
                    | windows_sys::Win32::Graphics::Gdi::RDW_UPDATENOW
                    | windows_sys::Win32::Graphics::Gdi::RDW_ALLCHILDREN,
            );
            let states = state::leaf_states(&app.groups);
            assert!(!states.is_empty(), "the manifest has leaves");
            assert_eq!(
                app.platform_leaves.len(),
                states.len(),
                "one platform row per leaf"
            );
            assert_eq!(
                app.services_leaves.len(),
                states.len(),
                "one service row per leaf"
            );
            pages::accelerator::sync_checks(&mut app);
            for (id, item) in &app.platform_leaves {
                assert_eq!(
                    controls::tree_check(app.ui.platform_tree, *item),
                    Some(states[id]),
                    "platform check image for {id}"
                );
                assert_eq!(
                    controls::tree_check(app.ui.services_tree, app.services_leaves[id]),
                    Some(states[id]),
                    "service check image for {id}"
                );
            }
            for g in &app.groups {
                assert_eq!(
                    controls::tree_check(app.ui.platform_tree, app.platform_groups[&g.name]),
                    Some(state::group_enabled(g)),
                    "group check image for {}",
                    g.name
                );
            }
            let (id, item) = app
                .platform_leaves
                .iter()
                .next()
                .map(|(id, item)| (id.clone(), *item))
                .expect("a leaf");
            assert!(state::set_leaf(&mut app.groups, &id, false));
            pages::accelerator::sync_checks(&mut app);
            assert_eq!(
                controls::tree_check(app.ui.platform_tree, item),
                Some(false),
                "the control follows the model"
            );

            // Every row of a check-box tree shows a check box, containers
            // included, so the container rows have to state the model too -
            // otherwise the box is a switch that does nothing.
            let containers: Vec<isize> = app
                .platform_nodes
                .iter()
                .filter(|(_, node)| matches!(node, NodeRef::Container(_)))
                .map(|(item, _)| *item)
                .collect();
            assert!(!containers.is_empty(), "the manifest has containers");
            for item in &containers {
                let Some(NodeRef::Container(id)) = app.platform_nodes.get(item) else {
                    unreachable!("filtered to containers")
                };
                let p = state::project(&app.groups, id).expect("the container exists");
                assert_eq!(
                    controls::tree_check(app.ui.platform_tree, *item),
                    Some(state::container_enabled(p)),
                    "container check image for {id}"
                );
            }
            // Ticking a container's box switches every leaf below it, and the
            // leaves the model just changed are what the control ends up showing.
            let container = containers[0];
            crate::note_tree_input(app.ui.platform_tree);
            controls::tree_set_check(app.ui.platform_tree, container, true);
            pages::accelerator::on_platform_check(&mut app, container, true);
            let container_id = match app.platform_nodes.get(&container) {
                Some(NodeRef::Container(id)) => id.clone(),
                other => panic!("expected a container, got {other:?}"),
            };
            let enabled = state::enabled_ids(&app.groups);
            let below: Vec<String> = app
                .groups
                .iter()
                .flat_map(|g| g.items.iter())
                .find(|p| p.id == container_id)
                .map(|p| p.enabled_ids())
                .unwrap_or_default();
            assert!(!below.is_empty(), "the container has leaves");
            for leaf in &below {
                assert!(
                    enabled.contains(leaf),
                    "ticking {container_id} enabled {leaf}"
                );
            }

            // The services tree's group row is the same switch.
            let (group_name, group_item) = app
                .service_groups
                .iter()
                .next()
                .map(|(name, item)| (name.clone(), *item))
                .expect("a services group");
            crate::note_tree_input(app.ui.services_tree);
            controls::tree_set_check(app.ui.services_tree, group_item, true);
            pages::accelerator::on_service_check(&mut app, group_item, true);
            let enabled = state::enabled_ids(&app.groups);
            let in_group: Vec<String> = app
                .groups
                .iter()
                .find(|g| g.name == group_name)
                .map(|g| g.items.iter().flat_map(|p| p.enabled_ids()).collect())
                .unwrap_or_default();
            assert!(!in_group.is_empty(), "the group has leaves");
            for leaf in &in_group {
                assert!(
                    enabled.contains(leaf),
                    "ticking {group_name} enabled {leaf}"
                );
            }
            assert_eq!(
                controls::tree_check(app.ui.services_tree, group_item),
                Some(true),
                "the group row shows what it switched"
            );
            wm::DestroyWindow(hwnd);
        }
    }

    /// Opening or closing a group is the control changing `TVIS_EXPANDED`, not a
    /// check. A `TVN_ITEMCHANGED` that reported a check image change on such a
    /// click would be applied to the model as if the box had been ticked, and
    /// that path rewrites every row of both trees and saves the settings file -
    /// the pause and the flicker seen while opening a group. This records what
    /// the control really reports while rows are opened and closed.
    #[test]
    fn opening_or_closing_a_row_reports_no_check_change() {
        unsafe {
            ensure_test_class();
            let class = win32::wide("WtliteLayoutTest");
            let (ow, oh) = win32::adjusted_window_size(960, 680, 96);
            let hwnd = wm::CreateWindowExW(
                0,
                class.as_ptr(),
                std::ptr::null(),
                wm::WS_POPUP,
                -4000,
                -4000,
                ow,
                oh,
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                win32::hinstance(),
                std::ptr::null(),
            );
            assert!(!hwnd.is_null(), "CreateWindowExW failed");
            let mut app = App::for_test(hwnd, 96, wtlite_core::data::built_in_groups());
            app.build_ui();
            wm::ShowWindow(hwnd, wm::SW_SHOWNA);
            let repaint = || {
                windows_sys::Win32::Graphics::Gdi::RedrawWindow(
                    hwnd,
                    std::ptr::null(),
                    std::ptr::null_mut(),
                    windows_sys::Win32::Graphics::Gdi::RDW_INVALIDATE
                        | windows_sys::Win32::Graphics::Gdi::RDW_UPDATENOW
                        | windows_sys::Win32::Graphics::Gdi::RDW_ALLCHILDREN,
                )
            };
            // The state image list is built by the first paint; only after that
            // do the images exist at all.
            repaint();
            let tree = app.ui.platform_tree;
            let states = state::leaf_states(&app.groups);
            assert!(!states.is_empty(), "the manifest has leaves");
            let mut rows: Vec<isize> = app.platform_groups.values().copied().collect();
            rows.extend(app.platform_leaves.values().copied());
            rows.extend(
                app.platform_nodes
                    .iter()
                    .filter(|(_, node)| matches!(node, NodeRef::Container(_)))
                    .map(|(item, _)| *item),
            );
            let before: Vec<Option<bool>> = rows
                .iter()
                .map(|item| controls::tree_check(tree, *item))
                .collect();

            // The recorder has to hear the notification before its silence means
            // anything, so feed it one first.
            CAPTURING.with(|c| c.set(true));
            let mut probe: Controls::NMTVITEMCHANGE = std::mem::zeroed();
            probe.hdr.hwndFrom = tree;
            probe.hdr.idFrom = ids::PLATFORM_TREE as usize;
            probe.hdr.code = Controls::TVN_ITEMCHANGEDW;
            probe.hItem = rows[0];
            probe.uStateNew = 2 << 12;
            probe.uStateOld = 1 << 12;
            // Through the window, so this also proves the class really runs the
            // recorder and not a plain `DefWindowProc`.
            wm::SendMessageW(hwnd, wm::WM_NOTIFY, 0, &probe as *const _ as LPARAM);
            assert_eq!(
                CAPTURED.with(|v| v.borrow().len()),
                1,
                "the recorder sees a notification"
            );
            CAPTURED.with(|v| v.borrow_mut().clear());

            for g in &app.groups {
                let item = app.platform_groups[&g.name];
                wm::SendMessageW(
                    tree,
                    Controls::TVM_EXPAND,
                    Controls::TVE_COLLAPSE as usize,
                    item,
                );
                wm::SendMessageW(tree, Controls::TVM_EXPAND, Controls::TVE_EXPAND as usize, item);
            }
            repaint();
            CAPTURING.with(|c| c.set(false));

            let seen = CAPTURED.with(|v| std::mem::take(&mut *v.borrow_mut()));
            let check_changes: Vec<_> = seen
                .iter()
                .filter(|(_, new, old, _)| controls::check_state_changed(*new, *old))
                .copied()
                .collect();
            assert!(
                check_changes.is_empty(),
                "opening and closing every group reported {} check change(s): {check_changes:?}",
                check_changes.len()
            );
            let after: Vec<Option<bool>> = rows
                .iter()
                .map(|item| controls::tree_check(tree, *item))
                .collect();
            assert_eq!(
                after, before,
                "no box changed while rows were opened and closed"
            );
            assert_eq!(
                state::leaf_states(&app.groups),
                states,
                "the model did not move"
            );
            wm::DestroyWindow(hwnd);
        }
    }

    /// Every row of either tree is a check box, so the selection the control adds
    /// on a press says nothing - it only paints one row as if it had been picked.
    /// The control's own window procedure is chained for this, so it does not
    /// depend on which notification the control sends or on it arriving before
    /// the paint.
    #[test]
    fn a_mouse_message_never_leaves_a_row_selected() {
        unsafe {
            ensure_test_class();
            let class = win32::wide("WtliteLayoutTest");
            let (ow, oh) = win32::adjusted_window_size(960, 680, 96);
            let hwnd = wm::CreateWindowExW(
                0,
                class.as_ptr(),
                std::ptr::null(),
                wm::WS_POPUP,
                -4000,
                -4000,
                ow,
                oh,
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                win32::hinstance(),
                std::ptr::null(),
            );
            assert!(!hwnd.is_null(), "CreateWindowExW failed");
            let mut app = App::for_test(hwnd, 96, wtlite_core::data::built_in_groups());
            app.build_ui();
            let tree = app.ui.platform_tree;
            let style = wm::GetWindowLongW(tree, wm::GWL_STYLE) as u32;
            assert_eq!(
                style & Controls::TVS_SHOWSELALWAYS,
                0,
                "an unfocused tree must not keep a row painted as selected"
            );
            let item = app.platform_groups[&app.groups[0].name];
            // The selection the control makes on its own when a row is pressed.
            wm::SendMessageW(
                tree,
                Controls::TVM_SELECTITEM,
                Controls::TVGN_CARET as usize,
                item,
            );
            assert!(
                row_selected(tree, item),
                "the control selects the row it was pressed on"
            );
            // One mouse message later nothing is selected any more.
            wm::SendMessageW(tree, wm::WM_LBUTTONUP, 0, 0);
            assert!(
                !controls::tree_has_selection(tree),
                "a mouse message must not leave a row selected"
            );
            assert!(!row_selected(tree, item));
            // A selection no mouse message made - the keyboard's - stays: it is
            // the only cursor a keyboard user has.
            wm::SendMessageW(
                tree,
                Controls::TVM_SELECTITEM,
                Controls::TVGN_CARET as usize,
                item,
            );
            wm::SendMessageW(tree, wm::WM_KEYDOWN, 0x28, 0);
            assert!(
                controls::tree_has_selection(tree),
                "the keyboard keeps the row it moved to"
            );
            wm::DestroyWindow(hwnd);
        }
    }

    /// A check change the control reports with no input behind it - first paint,
    /// a collapsed row being opened, a write that outlived its guard - must not
    /// move the model. The old build applied it, saved the settings file and
    /// rewrote every row from something the user never did.
    #[test]
    fn a_check_change_without_input_is_undone() {
        unsafe {
            ensure_test_class();
            let class = win32::wide("WtliteLayoutTest");
            let (ow, oh) = win32::adjusted_window_size(960, 680, 96);
            let hwnd = wm::CreateWindowExW(
                0,
                class.as_ptr(),
                std::ptr::null(),
                wm::WS_POPUP,
                -4000,
                -4000,
                ow,
                oh,
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                win32::hinstance(),
                std::ptr::null(),
            );
            assert!(!hwnd.is_null(), "CreateWindowExW failed");
            let mut app = App::for_test(hwnd, 96, wtlite_core::data::built_in_groups());
            app.build_ui();
            app.trees_ready = true;
            let tree = app.ui.platform_tree;
            let (id, item) = app
                .platform_leaves
                .iter()
                .next()
                .map(|(id, item)| (id.clone(), *item))
                .expect("a leaf");
            let model = state::leaf_states(&app.groups)[&id];
            // What the control would have changed itself; no input was recorded.
            controls::tree_set_check(tree, item, !model);
            pages::accelerator::on_platform_check(&mut app, item, !model);
            assert_eq!(
                state::leaf_states(&app.groups)[&id],
                model,
                "a report with no input behind it must not move the model"
            );
            assert_eq!(
                controls::tree_check(tree, item),
                Some(model),
                "the control is put back on the model"
            );
            wm::DestroyWindow(hwnd);
        }
    }

    /// Run the queued messages the way the real loop does.
    unsafe fn pump() {
        let mut msg: wm::MSG = std::mem::zeroed();
        for _ in 0..200 {
            if wm::PeekMessageW(&mut msg, std::ptr::null_mut(), 0, 0, wm::PM_REMOVE) == 0 {
                break;
            }
            wm::TranslateMessage(&msg);
            wm::DispatchMessageW(&msg);
        }
    }

    /// Post a click and run the messages the way the real loop does.
    unsafe fn click_and_pump(tree: HWND, x: i32, y: i32) -> Duration {
        let at = ((y as isize) << 16) | (x as isize & 0xffff);
        let started = Instant::now();
        // `MK_LBUTTON` - the bindings do not carry the key-state constant.
        wm::PostMessageW(tree, wm::WM_LBUTTONDOWN, 0x0001, at);
        wm::PostMessageW(tree, wm::WM_LBUTTONUP, 0, at);
        pump();
        started.elapsed()
    }

    /// The horizontal span and the middle row of one part of a row: `(lo, hi, y)`.
    /// Found with the control's own hit test, because that is what the mouse
    /// resolves against; `TVM_GETITEMRECT` answered nothing for an item that is on
    /// screen, and a guessed offset would click the wrong thing.
    unsafe fn part_span(tree: HWND, item: isize, flag: u32) -> Option<(i32, i32, i32)> {
        let client = win32::client_rect(tree);
        let mut row_y = None;
        for y in 0..client.h.min(400) {
            let mut info: Controls::TVHITTESTINFO = std::mem::zeroed();
            info.pt = POINT { x: 2, y };
            wm::SendMessageW(tree, Controls::TVM_HITTEST, 0, &mut info as *mut _ as LPARAM);
            if info.hItem == item {
                row_y = Some(y);
                break;
            }
        }
        let top = row_y?;
        // Down to the bottom of the same row, so the click lands in its middle
        // instead of on the row's first pixel.
        let mut bottom = top;
        for y in top..client.h {
            let mut info: Controls::TVHITTESTINFO = std::mem::zeroed();
            info.pt = POINT { x: 2, y };
            wm::SendMessageW(tree, Controls::TVM_HITTEST, 0, &mut info as *mut _ as LPARAM);
            if info.hItem != item {
                break;
            }
            bottom = y;
        }
        let y = (top + bottom) / 2;
        let (mut lo, mut hi) = (None, None);
        for x in 0..client.w {
            let mut info: Controls::TVHITTESTINFO = std::mem::zeroed();
            info.pt = POINT { x, y };
            wm::SendMessageW(tree, Controls::TVM_HITTEST, 0, &mut info as *mut _ as LPARAM);
            if info.hItem != item || info.flags & flag == 0 {
                continue;
            }
            if lo.is_none() {
                lo = Some(x);
            }
            hi = Some(x);
        }
        Some((lo?, hi?, y))
    }

    /// The point the mouse has to be at to hit one part of a row.
    unsafe fn part_point(tree: HWND, item: isize, flag: u32) -> Option<(i32, i32)> {
        part_span(tree, item, flag).map(|(lo, hi, y)| ((lo + hi) / 2, y))
    }

    unsafe fn row_state(tree: HWND, item: isize, mask: u32) -> u32 {
        let mut tvi: Controls::TVITEMW = std::mem::zeroed();
        tvi.mask = Controls::TVIF_STATE;
        tvi.hItem = item;
        tvi.stateMask = mask;
        if wm::SendMessageW(tree, Controls::TVM_GETITEMW, 0, &mut tvi as *mut _ as LPARAM) == 0 {
            return 0;
        }
        tvi.state & mask
    }

    /// A real click, posted and dispatched through the control, is the only way
    /// to see what the tree itself does: the check-box hit turns into a state
    /// image change *and* a row selection, and the expand glyph turns into an
    /// expansion. The selection it leaves behind is the one the user reported, so
    /// it is measured here instead of inferred.
    #[test]
    fn a_real_click_never_leaves_a_row_selected() {
        unsafe {
            let class = win32::wide("WtliteClickTest");
            let _ = win32::register_class(
                class.as_ptr(),
                Some(capture_proc),
                std::ptr::null_mut(),
                std::ptr::null_mut(),
            );
            let (ow, oh) = win32::adjusted_window_size(960, 680, 96);
            let hwnd = wm::CreateWindowExW(
                0,
                class.as_ptr(),
                std::ptr::null(),
                wm::WS_POPUP,
                -4000,
                -4000,
                ow,
                oh,
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                win32::hinstance(),
                std::ptr::null(),
            );
            assert!(!hwnd.is_null(), "CreateWindowExW failed");
            let mut app = App::for_test(hwnd, 96, wtlite_core::data::built_in_groups());
            app.build_ui();
            wm::ShowWindow(hwnd, wm::SW_SHOWNA);
            windows_sys::Win32::Graphics::Gdi::RedrawWindow(
                hwnd,
                std::ptr::null(),
                std::ptr::null_mut(),
                windows_sys::Win32::Graphics::Gdi::RDW_INVALIDATE
                    | windows_sys::Win32::Graphics::Gdi::RDW_UPDATENOW
                    | windows_sys::Win32::Graphics::Gdi::RDW_ALLCHILDREN,
            );
            app.trees_ready = true;
            pages::accelerator::sync_checks(&mut app);
            let tree = app.ui.platform_tree;
            let group = app.platform_groups[&app.groups[0].name];
            // The window has to answer the notifications, so the app lives where
            // `with_app` looks - the same place `main_proc` finds it.
            crate::APP.with(|cell| *cell.borrow_mut() = Some(Box::new(app)));
            let group_on = || with_app(|a| state::group_enabled(&a.groups[0])).unwrap();

            // 1. The check box itself. The control flips its own image on this
            // click; the model follows the `TVN_ITEMCHANGED` that reports it, and
            // that notification is a version 6 one - this harness has no
            // application manifest, so it runs the legacy control and never sees
            // it. The handler side of that is covered by the fabricated
            // notification tests above.
            let before = group_on();
            let (cx, cy) = part_point(tree, group, Controls::TVHT_ONITEMSTATEICON)
                .unwrap_or_else(|| panic!("no check box on the row of {group:#x}"));
            crate::note_tree_input(tree);
            let elapsed = click_and_pump(tree, cx, cy);
            let box_after = controls::tree_check(tree, group);
            println!(
                "check click at {cx},{cy}: box {before} -> {box_after:?}, selected={}, took {elapsed:?}",
                controls::tree_has_selection(tree)
            );
            assert_eq!(box_after, Some(!before), "the click lands on the box");
            assert!(
                !row_selected(tree, group),
                "the row must not be left painted as selected"
            );
            assert!(!controls::tree_has_selection(tree));
            let after = group_on();
            assert_eq!(after, !before, "the click on the box has to reach the model");

            // 2. The label. Pressing the text of a row is the other half of the
            // report: it must not leave the row looking picked either.
            let (lx, ly) = part_point(tree, group, Controls::TVHT_ONITEMLABEL)
                .unwrap_or_else(|| panic!("no label on the row of {group:#x}"));
            crate::note_tree_input(tree);
            click_and_pump(tree, lx, ly);
            assert!(
                !controls::tree_has_selection(tree),
                "a label click leaves no selected row"
            );
            assert!(!row_selected(tree, group));

            // 3. The expand glyph. Nothing about a box may change on it.
            CAPTURING.with(|c| c.set(true));
            let states = with_app(|a| state::leaf_states(&a.groups)).unwrap();
            let (rows, boxes) = with_app(|a| {
                let rows: Vec<isize> = a
                    .platform_groups
                    .values()
                    .copied()
                    .chain(a.platform_leaves.values().copied())
                    .collect();
                let boxes: Vec<Option<bool>> = rows
                    .iter()
                    .map(|item| controls::tree_check(a.ui.platform_tree, *item))
                    .collect();
                (rows, boxes)
            })
            .unwrap();
            let (gx, gy) = part_point(tree, group, Controls::TVHT_ONITEMBUTTON)
                .unwrap_or_else(|| panic!("no expand glyph on the row of {group:#x}"));
            crate::note_tree_input(tree);
            let elapsed = click_and_pump(tree, gx, gy);
            CAPTURING.with(|c| c.set(false));
            let expanded = row_state(tree, group, Controls::TVIS_EXPANDED) != 0;
            let seen = CAPTURED.with(|v| std::mem::take(&mut *v.borrow_mut()));
            let check_changes: Vec<_> = seen
                .iter()
                .filter(|(_, new, old, _)| controls::check_state_changed(*new, *old))
                .copied()
                .collect();
            println!(
                "expand click at {gx},{gy}: expanded={expanded}, \
                 notifications={}, check changes={}, took {elapsed:?}",
                seen.len(),
                check_changes.len()
            );
            assert!(expanded, "a row that was closed is opened by its glyph");
            assert!(
                check_changes.is_empty(),
                "opening a row reported a check change: {check_changes:?}"
            );
            let boxes_after: Vec<Option<bool>> = rows
                .iter()
                .map(|item| controls::tree_check(tree, *item))
                .collect();
            assert_eq!(boxes_after, boxes, "no box may change on an expand click");
            assert_eq!(
                with_app(|a| state::leaf_states(&a.groups)).unwrap(),
                states,
                "the model may not change on an expand click"
            );
            assert!(
                !controls::tree_has_selection(tree),
                "an expand click must not leave a selected row either"
            );
            crate::APP.with(|cell| drop(cell.borrow_mut().take()));
            wm::DestroyWindow(hwnd);
        }
    }

    /// Pressing the box must paint the box and nothing else: the report is that
    /// the row's text lights up.
    ///
    /// A window that is not in the foreground never paints its selection, so the
    /// control is given `TVS_SHOWSELALWAYS` for this test: the same theme part and
    /// the same paint the user sees, drawn here regardless. The highlight is shown
    /// to be really painted first, otherwise the rest of the check would pass
    /// without checking anything.
    #[test]
    fn a_check_box_click_paints_only_the_box() {
        unsafe {
            let (hwnd, app) = pixel_ui();
            let tree = app.ui.platform_tree;
            let style = wm::GetWindowLongW(tree, wm::GWL_STYLE);
            wm::SetWindowLongW(
                tree,
                wm::GWL_STYLE,
                style | Controls::TVS_SHOWSELALWAYS as i32,
            );
            // A leaf, not a group row: a group's box switches every row below it,
            // so only a leaf's box is the single box this test is about.
            let (leaf, lo, hi, y) = app
                .platform_leaves
                .values()
                .find_map(|item| {
                    part_span(tree, *item, Controls::TVHT_ONITEMSTATEICON)
                        .map(|(lo, hi, y)| (*item, lo, hi, y))
                })
                .expect("no leaf row on screen");
            let group = app.platform_groups[&app.groups[0].name];
            // One throwaway click first: the control adds its scroll bars on the
            // first click and that alone changes the client area.
            click_and_pump(tree, 600, 560);
            win32::update_window(tree);
            let plain = capture(tree);

            // The oracle: with a row selected the highlight really is painted.
            wm::SendMessageW(
                tree,
                Controls::TVM_SELECTITEM,
                Controls::TVGN_CARET as usize,
                group,
            );
            win32::invalidate(tree);
            win32::update_window(tree);
            let selected = capture(tree);
            assert!(
                differing_pixels(&plain, &selected) > 0,
                "a selected row has to be painted highlighted for this test to mean anything"
            );
            controls::tree_clear_selection(tree);
            win32::update_window(tree);
            let clean = capture(tree);
            assert_eq!(
                differing_pixels(&plain, &clean),
                0,
                "clearing the selection has to take the highlight away"
            );

            let box_before = controls::tree_check(tree, leaf);
            // The tree hands the click to the parent, which finds the app where the
            // real window procedure does.
            crate::APP.with(|cell| *cell.borrow_mut() = Some(Box::new(app)));
            crate::note_tree_input(tree);
            click_and_pump(tree, (lo + hi) / 2, y);
            win32::update_window(tree);
            let after = capture(tree);
            assert_eq!(
                (after.0, after.1),
                (plain.0, plain.1),
                "the client area of the tree changed size on a click"
            );
            assert_ne!(
                controls::tree_check(tree, leaf),
                box_before,
                "the click has to land on the box"
            );
            // A box is a small glyph; the highlight the user reports is a band
            // across the label. The longest run of changed pixels tells them
            // apart, and the group and container rows above may change their box
            // (they show the aggregate), which is why the area is not fixed.
            let w = plain.0;
            let mut changed = 0;
            let mut longest = 0;
            for row in 0..plain.1 {
                let mut run = 0;
                for x in 0..w {
                    let i = ((row * w + x) * 4) as usize;
                    if plain.2[i..i + 4] != after.2[i..i + 4] {
                        run += 1;
                        changed += 1;
                        longest = longest.max(run);
                    } else {
                        run = 0;
                    }
                }
            }
            assert!(
                longest <= hi - lo + 8,
                "the click painted a {longest} px wide band ({changed} px changed); \
                 the box is only {} px wide",
                hi - lo
            );
            wm::DestroyWindow(hwnd);
        }
    }

    /// Two clicks in quick succession do not arrive as two downs: the second one
    /// is `WM_LBUTTONDBLCLK`. Both have to toggle, otherwise every second click of
    /// a fast pair is lost - which is what "my clicks sometimes do not work" is.
    #[test]
    fn a_quick_second_click_toggles_again() {
        unsafe {
            let (hwnd, app) = pixel_ui();
            let tree = app.ui.platform_tree;
            let (leaf, lo, hi, y) = app
                .platform_leaves
                .values()
                .find_map(|item| {
                    part_span(tree, *item, Controls::TVHT_ONITEMSTATEICON)
                        .map(|(lo, hi, y)| (*item, lo, hi, y))
                })
                .expect("no leaf row on screen");
            crate::APP.with(|cell| *cell.borrow_mut() = Some(Box::new(app)));
            let box_state = || with_app(|a| controls::tree_check(a.ui.platform_tree, leaf)).unwrap();
            let before = box_state();
            let at = ((y as isize) << 16) | (((lo + hi) / 2) as isize & 0xffff);
            // The sequence a fast double click really produces: a down/up pair and
            // then a double-click/up pair, all of them queued before the app has
            // answered either one.
            wm::PostMessageW(tree, wm::WM_LBUTTONDOWN, 0x0001, at);
            wm::PostMessageW(tree, wm::WM_LBUTTONUP, 0, at);
            wm::PostMessageW(tree, wm::WM_LBUTTONDBLCLK, 0x0001, at);
            wm::PostMessageW(tree, wm::WM_LBUTTONUP, 0, at);
            pump();
            assert_eq!(
                box_state(),
                before,
                "two fast clicks are two toggles, so the box ends where it started"
            );
            // And one more single click moves it again.
            crate::note_tree_input(tree);
            click_and_pump(tree, (lo + hi) / 2, y);
            assert_ne!(box_state(), before, "a third click has to count too");
            crate::APP.with(|cell| drop(cell.borrow_mut().take()));
            wm::DestroyWindow(hwnd);
        }
    }

    /// The fetched manifest arrives a moment after startup and rebuilds both
    /// trees. A rebuild must keep the group the user opened open and the closed
    /// ones closed, and must not throw the view back to the first row - that is
    /// the tree jumping under the user's hands right after they open a group.
    #[test]
    fn a_rebuilt_tree_keeps_its_open_rows_and_its_view() {
        unsafe {
            ensure_test_class();
            let class = win32::wide("WtliteLayoutTest");
            let (ow, oh) = win32::adjusted_window_size(960, 680, 96);
            let hwnd = wm::CreateWindowExW(
                0,
                class.as_ptr(),
                std::ptr::null(),
                wm::WS_POPUP,
                -4000,
                -4000,
                ow,
                oh,
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                win32::hinstance(),
                std::ptr::null(),
            );
            assert!(!hwnd.is_null(), "CreateWindowExW failed");
            let mut app = App::for_test(hwnd, 96, wtlite_core::data::built_in_groups());
            app.build_ui();
            wm::ShowWindow(hwnd, wm::SW_SHOWNA);
            windows_sys::Win32::Graphics::Gdi::RedrawWindow(
                hwnd,
                std::ptr::null(),
                std::ptr::null_mut(),
                windows_sys::Win32::Graphics::Gdi::RDW_INVALIDATE
                    | windows_sys::Win32::Graphics::Gdi::RDW_UPDATENOW
                    | windows_sys::Win32::Graphics::Gdi::RDW_ALLCHILDREN,
            );
            let tree = app.ui.platform_tree;
            let first = app.groups[0].name.clone();
            let last = app.groups[app.groups.len() - 1].name.clone();
            let first_item = app.platform_groups[&first];
            let last_item = app.platform_groups[&last];
            assert!(
                !controls::tree_expanded(tree, first_item)
                    && !controls::tree_expanded(tree, last_item),
                "every group starts collapsed"
            );
            // Open the last group, leave the first one closed: the rebuild has to
            // remember both. Its children give the view something to scroll to, so
            // the top row is no longer the first row.
            controls::tree_expand(tree, last_item);
            wm::SendMessageW(tree, wm::WM_VSCROLL, wm::SB_LINEDOWN as usize, 0);
            let top_before = app
                .platform_nodes
                .get(&controls::tree_first_visible(tree))
                .map(|node| format!("{node:?}"))
                .expect("a first visible row");

            pages::accelerator::rebuild_platform(&mut app);

            let first_item = app.platform_groups[&first];
            let last_item = app.platform_groups[&last];
            assert!(
                !controls::tree_expanded(tree, first_item),
                "the group that was closed is still closed after the rebuild"
            );
            assert!(
                controls::tree_expanded(tree, last_item),
                "the group the user opened is still open after the rebuild"
            );
            let top_after = app
                .platform_nodes
                .get(&controls::tree_first_visible(tree))
                .map(|node| format!("{node:?}"));
            assert_eq!(
                top_after,
                Some(top_before),
                "the rebuild keeps the row that was at the top of the view"
            );
            wm::DestroyWindow(hwnd);
        }
    }


    /// The pages must be populated and exactly one of them shown: the failure
    /// mode this guards against is a control from another tab staying visible
    /// (two pages drawn on top of each other) or an empty combo/tab strip.
    #[test]
    fn only_the_active_page_is_shown_and_every_page_is_populated() {
        unsafe {
            const RIGHT_PANEL: &[&str] = &[
                "accel_heading",
                "start",
                "mode_label",
                "mode_combo",
                "proxy_settings",
                "cert_heading",
                "cert_install",
                "cert_remove",
                "cert_view",
                "cert_open_dir",
                "hosts_heading",
                "hosts_edit",
                "hosts_reset",
                "hosts_open",
                "open_log_dir",
            ];
            const ACC_PAGES: &[&[&str]] = &[
                &["platform_tree"],
                &["services_tree"],
                &["script_enable", "script_desc"],
                &["logs_bg", "logs_clear", "logs_label", "logs_edit"],
                &[
                    "traffic_up",
                    "traffic_down",
                    "traffic_total",
                    "traffic_chart",
                    "traffic_list",
                ],
                &["nettest_start", "nettest_hint", "nettest_list"],
            ];
            const ACC_TABS: [AccTab; 6] = [
                AccTab::Platform,
                AccTab::Services,
                AccTab::Scripts,
                AccTab::Logs,
                AccTab::Traffic,
                AccTab::NetTest,
            ];
            const SET_PAGES: &[&[&str]] = &[
                &["gen_autorun", "gen_minimize", "gen_tray", "gen_gpu", "gen_save"],
                &[
                    "accel_mode_label",
                    "accel_mode_combo",
                    "accel_startup_run",
                    "accel_http_https",
                    "accel_script",
                    "accel_save",
                ],
                &[
                    "about_icon",
                    "about_name",
                    "about_version",
                    "about_license_label",
                    "about_license",
                    "about_upstream_label",
                    "about_upstream",
                    "about_secondary_label",
                    "about_secondary",
                    "about_desc",
                ],
            ];
            const SET_TABS: [SettingsTab; 3] =
                [SettingsTab::General, SettingsTab::Accelerate, SettingsTab::About];

            let class = win32::wide("WtliteLayoutTest");


            ensure_test_class();
            let (ow, oh) = win32::adjusted_window_size(960, 680, 96);
            let hwnd = wm::CreateWindowExW(
                0,
                class.as_ptr(),
                std::ptr::null(),
                wm::WS_POPUP,
                -4000,
                -4000,
                ow,
                oh,
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                win32::hinstance(),
                std::ptr::null(),
            );
            assert!(!hwnd.is_null(), "CreateWindowExW failed");
            let mut app = App::for_test(hwnd, 96, wtlite_core::data::built_in_groups());
            app.build_ui();
            app.layout();

            assert_eq!(win32::text(app.ui.status), "已停止");
            assert_eq!(win32::text(app.ui.start), "启动加速");
            assert_eq!(win32::text(app.ui.logs_edit), "(空)");
            assert!(win32::text(app.ui.traffic_up).starts_with("上行流量"));
            assert!(win32::text(app.ui.traffic_down).starts_with("下行流量"));
            for (tabs, items) in [
                (app.ui.main_tabs, 3isize),
                (app.ui.acc_tabs, 6),
                (app.ui.settings_tabs, 3),
            ] {
                assert_eq!(
                    wm::SendMessageW(tabs, Controls::TCM_GETITEMCOUNT, 0, 0),
                    items,
                    "tab items"
                );
            }
            let modes = ProxyMode::available().len() as isize;
            assert_eq!(
                wm::SendMessageW(app.ui.mode_combo, wm::CB_GETCOUNT, 0, 0),
                modes,
                "accelerator mode list"
            );
            assert_eq!(
                wm::SendMessageW(app.ui.accel_mode_combo, wm::CB_GETCOUNT, 0, 0),
                modes,
                "settings mode list"
            );

            for main in [MainTab::Accelerator, MainTab::Plugins, MainTab::Settings] {
                for (ai, acc) in ACC_TABS.iter().enumerate() {
                    for (si, set) in SET_TABS.iter().enumerate() {
                        app.main_tab = main;
                        app.acc_tab = *acc;
                        app.settings_tab = *set;
                        app.layout();
                        let mut want: Vec<&str> =
                            vec!["title", "status", "main_tabs"];
                        if main == MainTab::Accelerator {
                            want.extend_from_slice(RIGHT_PANEL);
                            want.push("acc_tabs");
                            want.extend_from_slice(ACC_PAGES[ai]);
                        } else if main == MainTab::Plugins {
                            want.extend_from_slice(&[
                                "plugins_heading",
                                "plugins_count",
                                "plugins_reload",
                                "plugins_list",
                                "plugins_detail",
                            ]);
                        } else {
                            want.push("settings_tabs");
                            want.extend_from_slice(SET_PAGES[si]);
                        }
                        want.sort_unstable();
                        let mut got: Vec<&str> = Vec::new();
                        for (name, control) in app.ui.named_controls() {
                            if control.is_null() {
                                continue;
                            }
                            let style = wm::GetWindowLongW(control, wm::GWL_STYLE) as u32;
                            if style & wm::WS_VISIBLE != 0 {
                                got.push(name);
                            }
                        }
                        got.sort_unstable();
                        assert_eq!(got, want, "{main:?}/{acc:?}/{set:?}");
                    }
                }
            }
            wm::DestroyWindow(hwnd);
        }
    }

    /// The log panel and the traffic page have to show what they are handed: the
    /// newest 1000 log lines, the two flow totals, the byte total and one row per
    /// domain that is updated in place when only its count moves.
    #[test]
    fn the_log_panel_and_the_traffic_page_show_their_data() {
        use wtlite_core::proxy::FlowType;
        unsafe {
            let class = win32::wide("WtliteLayoutTest");

            ensure_test_class();
            let (ow, oh) = win32::adjusted_window_size(960, 680, 96);
            let hwnd = wm::CreateWindowExW(
                0,
                class.as_ptr(),
                std::ptr::null(),
                wm::WS_POPUP,
                -4000,
                -4000,
                ow,
                oh,
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                win32::hinstance(),
                std::ptr::null(),
            );
            assert!(!hwnd.is_null(), "CreateWindowExW failed");
            let mut app = App::for_test(hwnd, 96, wtlite_core::data::built_in_groups());
            app.build_ui();
            app.main_tab = MainTab::Accelerator;

            app.acc_tab = AccTab::Logs;
            app.layout();
            for i in 0..(crate::state::LOG_LINES + 205) {
                app.push_log(format!("line {i}"));
            }
            pages::accelerator::refresh_logs(&mut app);
            let text = win32::text(app.ui.logs_edit);
            assert_eq!(text.lines().count(), crate::state::LOG_LINES, "line window");
            assert!(text.starts_with("line 1204"), "newest first");

            app.acc_tab = AccTab::Traffic;
            app.layout();
            // The labels start with the text a refresh writes for no traffic, so
            // the page never reads "0 字节" next to "0.00 B".
            assert_eq!(win32::text(app.ui.traffic_total), "总流量: 0.00 B");
            assert!(win32::text(app.ui.traffic_up).starts_with("上行流量: 0.00 B"));
            assert!(win32::text(app.ui.traffic_down).starts_with("下行流量: 0.00 B"));
            let now = Instant::now();
            {
                let stats = app.proxy.stats();
                let mut s = stats.lock().unwrap();
                s.on_flow(FlowType::Read, 2048, now);
                s.on_flow(FlowType::Write, 4096, now);
                s.note_domain("store.steampowered.com", 2048);
                s.note_domain("store.steampowered.com", 4096);
            }
            pages::accelerator::refresh_traffic(&mut app);
            let up = win32::text(app.ui.traffic_up);
            assert!(up.starts_with("上行流量: 2.00 KB"), "{up}");
            assert!(win32::text(app.ui.traffic_down).starts_with("下行流量: 4.00 KB"));
            assert!(win32::text(app.ui.traffic_total).contains("6.00 KB"));
            assert_eq!(controls::list_count(app.ui.traffic_list), 1, "one domain row");
            assert_eq!(
                controls::list_cell(app.ui.traffic_list, 0, 1),
                "6.00 KB",
                "the byte column uses the page's units"
            );

            {
                let stats = app.proxy.stats();
                let mut s = stats.lock().unwrap();
                s.on_flow(FlowType::Read, 1024, Instant::now());
                s.note_domain("store.steampowered.com", 1024);
            }
            pages::accelerator::refresh_traffic(&mut app);
            assert_eq!(
                controls::list_count(app.ui.traffic_list),
                1,
                "the same domain stays one row"
            );
            let up = win32::text(app.ui.traffic_up);
            assert!(up.starts_with("上行流量: 3.00 KB"), "{up}");
            wm::DestroyWindow(hwnd);
        }
    }

    /// The start button's three states. Without this the "开始" state machine is
    /// invisible to a test: a second press during a start would spawn a second
    /// `start_blocking`, and the mode selectors would advertise a mode the run in
    /// flight never read.
    #[test]
    fn the_start_button_follows_the_run_state() {
        use windows_sys::Win32::UI::Input::KeyboardAndMouse::IsWindowEnabled;
        unsafe {
            let class = win32::wide("WtliteLayoutTest");

            ensure_test_class();
            let (ow, oh) = win32::adjusted_window_size(960, 680, 96);
            let hwnd = wm::CreateWindowExW(
                0,
                class.as_ptr(),
                std::ptr::null(),
                wm::WS_POPUP,
                -4000,
                -4000,
                ow,
                oh,
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                win32::hinstance(),
                std::ptr::null(),
            );
            assert!(!hwnd.is_null(), "CreateWindowExW failed");
            let mut app = App::for_test(hwnd, 96, wtlite_core::data::built_in_groups());
            app.build_ui();
            let enabled = |control: HWND| IsWindowEnabled(control) != 0;

            app.refresh_status();
            assert_eq!(win32::text(app.ui.start), "启动加速");
            assert!(enabled(app.ui.start), "a stopped proxy offers a start");
            assert!(enabled(app.ui.mode_combo));

            app.starting = true;
            app.refresh_status();
            assert_eq!(win32::text(app.ui.start), "正在启动…");
            assert!(!enabled(app.ui.start), "no second start while one runs");
            assert!(!enabled(app.ui.mode_combo), "the mode is locked while starting");
            assert!(!enabled(app.ui.accel_mode_combo));

            app.starting = false;
            app.refresh_status();
            assert_eq!(win32::text(app.ui.start), "启动加速");
            assert!(enabled(app.ui.start), "reachable again once the start settled");
            wm::DestroyWindow(hwnd);
        }
    }

    /// The proxy dialog is a plain popup window, so nothing but a real creation
    /// proves it has every field, the right grouping and a working cancel.
    #[test]
    fn the_proxy_dialog_builds_every_field() {
        use crate::dialogs;
        unsafe {
            let class = win32::wide("WtliteLayoutTest");

            ensure_test_class();
            let (ow, oh) = win32::adjusted_window_size(960, 680, 96);
            let hwnd = wm::CreateWindowExW(
                0,
                class.as_ptr(),
                std::ptr::null(),
                wm::WS_POPUP,
                -4000,
                -4000,
                ow,
                oh,
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                win32::hinstance(),
                std::ptr::null(),
            );
            assert!(!hwnd.is_null(), "CreateWindowExW failed");
            // The dialog's OK handler runs through `with_app`, so the App has to
            // live where the window procedure can see it.
            crate::APP.with(|cell| {
                *cell.borrow_mut() = Some(Box::new(App::for_test(hwnd, 96, Vec::new())));
            });
            with_app(|a| a.build_ui());
            assert!(dialogs::register(), "dialog classes");
            let (fonts, dpi, data) = with_app(|a| {
                (
                    a.fonts,
                    a.dpi,
                    ProxyDialogData::from_settings(&a.settings.proxy),
                )
            })
            .unwrap();
            dialogs::open_proxy(hwnd, fonts, dpi, data);
            let class_name = win32::wide("WtliteProxyDialog");
            let dlg = wm::FindWindowW(class_name.as_ptr(), std::ptr::null());
            assert!(!dlg.is_null(), "the proxy dialog was created");
            for id in [
                ids::proxy::MODE_LABEL,
                ids::proxy::MODE,
                ids::proxy::HINT,
                ids::proxy::PORT_LABEL,
                ids::proxy::PORT,
                ids::proxy::DNS_LABEL,
                ids::proxy::DNS,
                ids::proxy::USE_DOH,
                ids::proxy::DOH_LABEL,
                ids::proxy::DOH,
                ids::proxy::HTTP_HTTPS,
                ids::proxy::TLS_DECRYPT,
                ids::proxy::TLS_HINT,
                ids::proxy::TWO_LEVEL,
                ids::proxy::TWO_TYPE_LABEL,
                ids::proxy::TWO_TYPE,
                ids::proxy::TWO_IP_LABEL,
                ids::proxy::TWO_IP,
                ids::proxy::TWO_PORT_LABEL,
                ids::proxy::TWO_PORT,
                ids::proxy::TWO_USER_LABEL,
                ids::proxy::TWO_USER,
                ids::proxy::TWO_PASS_LABEL,
                ids::proxy::TWO_PASS,
                ids::proxy::BEFORE_DNS,
                wm::IDOK,
                wm::IDCANCEL,
            ] {
                assert!(
                    !wm::GetDlgItem(dlg, id).is_null(),
                    "dialog control id {id}"
                );
            }
            // The dialog is centred on the main window but never outside the work
            // area: the test window sits at -4000,-4000, so without the clamp the
            // whole dialog (buttons included) would be off-screen.
            let mut work: RECT = std::mem::zeroed();
            let mut dlg_rect: RECT = std::mem::zeroed();
            wm::GetWindowRect(dlg, &mut dlg_rect);
            assert!(
                wm::SystemParametersInfoW(
                    wm::SPI_GETWORKAREA,
                    0,
                    &mut work as *mut _ as *mut core::ffi::c_void,
                    0
                ) != 0
            );
            assert!(
                dlg_rect.left >= work.left
                    && dlg_rect.top >= work.top
                    && dlg_rect.right <= work.right
                    && dlg_rect.bottom <= work.bottom,
                "dialog {:?} is inside the work area {:?}",
                (
                    dlg_rect.left,
                    dlg_rect.top,
                    dlg_rect.right,
                    dlg_rect.bottom
                ),
                (work.left, work.top, work.right, work.bottom)
            );
            // The two-level fields start hidden while the switch is off.
            let style = wm::GetWindowLongW(wm::GetDlgItem(dlg, ids::proxy::TWO_IP), wm::GWL_STYLE) as u32;
            assert_eq!(style & wm::WS_VISIBLE, 0, "two-level fields hidden");
            // Every mode is offered, and the port carries the configured value.
            let modes = ProxyMode::available().len() as isize;
            assert_eq!(
                wm::SendMessageW(wm::GetDlgItem(dlg, ids::proxy::MODE), wm::CB_GETCOUNT, 0, 0),
                modes
            );
            assert_eq!(
                win32::text(wm::GetDlgItem(dlg, ids::proxy::PORT)),
                with_app(|a| a.settings.proxy.system_proxy_port.to_string()).unwrap()
            );
            // Cancel closes it without touching the settings.
            wm::SendMessageW(dlg, wm::WM_COMMAND, wm::IDCANCEL as usize, 0);
            assert_eq!(wm::IsWindow(dlg), 0, "the cancelled dialog is gone");

            // OK is the other half: the fields are read, applied and saved, and
            // the accelerator page's own selector follows.
            let data = with_app(|a| ProxyDialogData::from_settings(&a.settings.proxy)).unwrap();
            dialogs::open_proxy(hwnd, fonts, dpi, data);
            let dlg = wm::FindWindowW(class_name.as_ptr(), std::ptr::null());
            assert!(!dlg.is_null(), "the proxy dialog was created again");
            let port = wm::GetDlgItem(dlg, ids::proxy::PORT);
            win32::set_text(port, "28999");
            wm::SendMessageW(dlg, wm::WM_COMMAND, wm::IDOK as usize, 0);
            assert_eq!(wm::IsWindow(dlg), 0, "the accepted dialog is gone");
            let applied = with_app(|a| (a.settings.proxy.system_proxy_port, a.settings.proxy.proxy_mode));
            assert_eq!(applied.unwrap().0, 28999, "确定 applies the edited port");
            wm::DestroyWindow(hwnd);
            crate::APP.with(|cell| {
                cell.borrow_mut().take();
            });
        }
    }

    /// The flow chart is the only owner-drawn control: draw it into an offscreen
    /// bitmap and check that the page background and the rate polyline actually
    /// land on it.
    #[test]
    fn the_flow_chart_paints_its_background_and_both_series() {
        use windows_sys::Win32::Foundation::RECT;
        use windows_sys::Win32::Graphics::Gdi;
        unsafe {
            let fonts = Fonts::new(96);
            let screen = Gdi::GetDC(std::ptr::null_mut());
            let mem = Gdi::CreateCompatibleDC(screen);
            let bitmap = Gdi::CreateCompatibleBitmap(screen, 200, 100);
            let old = Gdi::SelectObject(mem, bitmap as Gdi::HGDIOBJ);
            let page_colour = Gdi::GetSysColor(Gdi::COLOR_BTNFACE) & 0x00FF_FFFF;
            let mut chart = crate::state::FlowChart::new();
            chart.push(0.0, 0.0);
            chart.push(1024.0, 512.0);
            let rect = RECT {
                left: 0,
                top: 0,
                right: 200,
                bottom: 100,
            };
            pages::accelerator::draw_flow_chart(mem, &rect, &chart, fonts.ui);
            let mut background = 0usize;
            let mut trace = 0usize;
            let mut trace_top = u32::MAX;
            for y in 0..100 {
                for x in 0..200 {
                    let px = Gdi::GetPixel(mem, x, y) as u32 & 0x00FF_FFFF;
                    if px == page_colour {
                        background += 1;
                    }
                    if px == win32::rgb(30, 144, 255) {
                        trace += 1;
                        trace_top = trace_top.min(y as u32);
                    }
                }
            }
            Gdi::SelectObject(mem, old);
            Gdi::DeleteObject(bitmap as Gdi::HGDIOBJ);
            Gdi::DeleteDC(mem);
            Gdi::ReleaseDC(std::ptr::null_mut(), screen);
            fonts.destroy();
            assert!(background > 1000, "page background painted: {background}");
            assert!(trace > 0, "the read-rate polyline is on the bitmap");
            // The ceiling sample is drawn at the top of the plot, which has to be
            // below the caption text: the caption is 12 px at 96 dpi plus its 2 px
            // inset, so nothing of the line may reach the first 14 rows.
            assert!(
                trace_top >= 14,
                "the polyline runs through the caption (top row {trace_top})"
            );
        }
    }

    /// The certificate window and the toast are the last two windows the program
    /// creates on its own: both have to carry the text they are given and a real
    /// size.
    #[test]
    fn the_certificate_dialog_and_the_toast_show_their_text() {
        use crate::{dialogs, toast};
        use windows_sys::Win32::Foundation::RECT;
        unsafe {
            let class = win32::wide("WtliteLayoutTest");

            ensure_test_class();
            let (ow, oh) = win32::adjusted_window_size(960, 680, 96);
            let hwnd = wm::CreateWindowExW(
                0,
                class.as_ptr(),
                std::ptr::null(),
                wm::WS_POPUP,
                -4000,
                -4000,
                ow,
                oh,
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                win32::hinstance(),
                std::ptr::null(),
            );
            assert!(!hwnd.is_null(), "CreateWindowExW failed");
            let mut app = App::for_test(hwnd, 96, Vec::new());
            app.build_ui();

            let _ = toast::register();
            let toast_hwnd = toast::create(hwnd);
            assert!(!toast_hwnd.is_null(), "toast window");
            toast::show(hwnd, toast_hwnd, "测试消息", app.fonts.toast, 96);
            assert_eq!(win32::text(toast_hwnd), "测试消息");
            let mut rc: RECT = std::mem::zeroed();
            wm::GetWindowRect(toast_hwnd, &mut rc);
            assert!(
                rc.right - rc.left > 0 && rc.bottom - rc.top > 0,
                "the toast has a size"
            );
            // The toast paints itself, so the only proof that it looks like a card
            // is its pixels: dark background, the green accent bar on the left and
            // light text in between.
            {
                use windows_sys::Win32::Graphics::Gdi;
                let (tw, th) = (rc.right - rc.left, rc.bottom - rc.top);
                // `show` centres the toast on the main window, which this test keeps
                // far off-screen; painting outside the screen is clipped away, so the
                // card is placed somewhere a BitBlt can read it.
                wm::SetWindowPos(
                    toast_hwnd,
                    std::ptr::null_mut(),
                    100,
                    100,
                    tw,
                    th,
                    wm::SWP_NOZORDER | wm::SWP_NOACTIVATE | wm::SWP_SHOWWINDOW,
                );
                Gdi::RedrawWindow(
                    toast_hwnd,
                    std::ptr::null(),
                    std::ptr::null_mut(),
                    Gdi::RDW_INVALIDATE | Gdi::RDW_UPDATENOW,
                );
                let screen = Gdi::GetDC(std::ptr::null_mut());
                let mem = Gdi::CreateCompatibleDC(screen);
                let bmp = Gdi::CreateCompatibleBitmap(screen, tw, th);
                let old = Gdi::SelectObject(mem, bmp as Gdi::HGDIOBJ);
                let dc = Gdi::GetDC(toast_hwnd);
                Gdi::BitBlt(mem, 0, 0, tw, th, dc, 0, 0, Gdi::SRCCOPY);
                Gdi::ReleaseDC(toast_hwnd, dc);
                let pixel = |x: i32, y: i32| Gdi::GetPixel(mem, x, y) as u32 & 0x00FF_FFFF;
                assert_eq!(
                    pixel(12, th / 2),
                    win32::rgb(78, 186, 126),
                    "the accent bar is on the left edge"
                );
                assert_eq!(
                    pixel(tw - 4, th / 2),
                    win32::rgb(42, 45, 51),
                    "the card's background is dark"
                );
                let mut light = 0;
                for y in 0..th {
                    for x in 24..(tw - 14).max(25) {
                        if pixel(x, y) & 0xff > 180 {
                            light += 1;
                        }
                    }
                }
                assert!(light > 20, "the message text is painted ({light} px)");
                Gdi::SelectObject(mem, old);
                Gdi::DeleteObject(bmp as Gdi::HGDIOBJ);
                Gdi::DeleteDC(mem);
                Gdi::ReleaseDC(std::ptr::null_mut(), screen);
            }
            toast::hide(toast_hwnd);

            let _ = dialogs::register();
            dialogs::open_cert(hwnd, app.fonts, app.dpi, "Subject: probe".to_string());
            let cert_class = win32::wide("WtliteCertDialog");
            let dlg = wm::FindWindowW(cert_class.as_ptr(), std::ptr::null());
            assert!(!dlg.is_null(), "the certificate dialog was created");
            let info = wm::GetDlgItem(dlg, ids::cert::INFO);
            assert!(!info.is_null(), "certificate text control");
            let text = win32::text(info);
            assert!(text.contains("Subject: probe"), "{text}");
            assert!(!wm::GetDlgItem(dlg, wm::IDOK).is_null(), "close button");
            wm::SendMessageW(dlg, wm::WM_COMMAND, wm::IDOK as usize, 0);
            assert_eq!(wm::IsWindow(dlg), 0, "the dialog closed");
            wm::DestroyWindow(hwnd);
        }
    }

    /// Everything above calls the handlers directly; this one goes through the
    /// message routing the window procedure uses, so a tab notification that
    /// stopped reaching its handler (or a command id that no longer matches)
    /// fails here.
    #[test]
    fn tab_and_command_messages_reach_their_handlers() {
        use windows_sys::Win32::UI::Controls::NMHDR;
        unsafe {
            let class = win32::wide("WtliteLayoutTest");

            ensure_test_class();
            let (ow, oh) = win32::adjusted_window_size(960, 680, 96);
            let hwnd = wm::CreateWindowExW(
                0,
                class.as_ptr(),
                std::ptr::null(),
                wm::WS_POPUP,
                -4000,
                -4000,
                ow,
                oh,
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                win32::hinstance(),
                std::ptr::null(),
            );
            assert!(!hwnd.is_null(), "CreateWindowExW failed");
            let mut app = App::for_test(hwnd, 96, wtlite_core::data::built_in_groups());
            app.build_ui();
            let visible = |control: HWND| {
                wm::GetWindowLongW(control, wm::GWL_STYLE) as u32 & wm::WS_VISIBLE != 0
            };
            let notify = |app: &mut App, id: i32, code: u32| {
                let hdr = NMHDR {
                    hwndFrom: std::ptr::null_mut(),
                    idFrom: id as usize,
                    code,
                };
                app.on_notify(&hdr as *const _ as LPARAM);
            };

            // Settings: the settings strip shows, the accelerator one hides.
            controls::tabs_set_sel(app.ui.main_tabs, 2);
            notify(&mut app, ids::MAIN_TABS, Controls::TCN_SELCHANGE);
            assert_eq!(app.main_tab, MainTab::Settings);
            assert!(visible(app.ui.settings_tabs));
            assert!(!visible(app.ui.acc_tabs));

            // Plugins: its own controls show, everything else hides.
            controls::tabs_set_sel(app.ui.main_tabs, 1);
            notify(&mut app, ids::MAIN_TABS, Controls::TCN_SELCHANGE);
            assert_eq!(app.main_tab, MainTab::Plugins);
            assert!(visible(app.ui.plugins_list));
            assert!(visible(app.ui.plugins_detail));
            assert!(!visible(app.ui.settings_tabs));
            assert!(!visible(app.ui.acc_tabs));

            // Back to the accelerator, then pick the traffic sub-tab.
            controls::tabs_set_sel(app.ui.main_tabs, 0);
            notify(&mut app, ids::MAIN_TABS, Controls::TCN_SELCHANGE);
            assert_eq!(app.main_tab, MainTab::Accelerator);
            controls::tabs_set_sel(app.ui.acc_tabs, 4);
            notify(&mut app, ids::ACC_TABS, Controls::TCN_SELCHANGE);
            assert_eq!(app.acc_tab, AccTab::Traffic);
            assert!(visible(app.ui.traffic_chart));
            assert!(!visible(app.ui.platform_tree));

            // Settings sub-tab (the settings strip is only on screen while the
            // Settings main tab is selected).
            app.main_tab = MainTab::Settings;
            app.layout();
            controls::tabs_set_sel(app.ui.settings_tabs, 2);
            notify(&mut app, ids::SETTINGS_TABS, Controls::TCN_SELCHANGE);
            assert_eq!(app.settings_tab, SettingsTab::About);
            assert!(visible(app.ui.about_desc));

            // A command id: clearing the log panel.
            app.main_tab = MainTab::Accelerator;
            app.acc_tab = AccTab::Logs;
            app.layout();
            app.push_log("x".to_string());
            pages::accelerator::refresh_logs(&mut app);
            assert_eq!(win32::text(app.ui.logs_edit).trim_end(), "x");
            app.on_command(ids::LOGS_CLEAR as usize, 0);
            assert_eq!(win32::text(app.ui.logs_edit), "(空)", "clear reached the panel");

            // The About links: a single click (STN_CLICKED) queues the shell open of
            // that URL, and the notification code rides in the high word of the same
            // `wparam` as the control id.
            for (id, expected) in [
                (ids::ABOUT_UPSTREAM, pages::settings::UPSTREAM_REPO_URL),
                (ids::ABOUT_SECONDARY, pages::settings::SECONDARY_REPO_URL),
            ] {
                let wparam = |code: u32| (id as usize) | ((code as usize) << 16);
                app.actions.clear();
                app.on_command(wparam(wm::STN_CLICKED), 0);
                match app.actions.pop() {
                    Some(Action::ShellOpen(url)) => assert_eq!(url, expected),
                    _ => panic!("no shell-open action for control {id}"),
                }
                // The second press of a double-click must not open it twice.
                app.on_command(wparam(wm::STN_DBLCLK), 0);
                assert!(
                    app.actions.is_empty(),
                    "STN_DBLCLK is ignored (id {id}, {} actions left)",
                    app.actions.len()
                );
            }
            wm::DestroyWindow(hwnd);
        }
    }

    /// The log panel keeps following the newest lines while it merely has focus,
    /// and stops rewriting only while the user selects text or scrolls into
    /// history. Pausing on focus alone made a click on the panel look like a log
    /// that stopped working.
    #[test]
    fn the_log_panel_keeps_updating_until_the_user_selects_or_scrolls() {
        unsafe {
            let class = win32::wide("WtliteLayoutTest");
            ensure_test_class();
            let (ow, oh) = win32::adjusted_window_size(960, 680, 96);
            let hwnd = wm::CreateWindowExW(
                0,
                class.as_ptr(),
                std::ptr::null(),
                wm::WS_POPUP,
                -4000,
                -4000,
                ow,
                oh,
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                win32::hinstance(),
                std::ptr::null(),
            );
            assert!(!hwnd.is_null(), "CreateWindowExW failed");
            let mut app = App::for_test(hwnd, 96, wtlite_core::data::built_in_groups());
            app.build_ui();
            app.main_tab = MainTab::Accelerator;
            app.acc_tab = AccTab::Logs;
            app.layout();
            for i in 0..200 {
                app.push_log(format!("line {i}"));
            }
            pages::accelerator::refresh_logs(&mut app);
            assert!(
                !pages::accelerator::logs_paused(&app),
                "the top of the panel is live"
            );
            wm::SendMessageW(app.ui.logs_edit, Controls::EM_SETSEL, 0, 3);
            assert!(
                pages::accelerator::logs_paused(&app),
                "a selection pauses the rewrite"
            );
            wm::SendMessageW(app.ui.logs_edit, Controls::EM_SETSEL, 0, 0);
            assert!(
                !pages::accelerator::logs_paused(&app),
                "clearing the selection resumes it"
            );
            wm::SendMessageW(app.ui.logs_edit, Controls::EM_LINESCROLL, 0, 5);
            assert!(
                win32::edit_first_visible_line(app.ui.logs_edit) > 0,
                "the panel scrolled"
            );
            assert!(
                pages::accelerator::logs_paused(&app),
                "history is not rewritten under the reader"
            );
            wm::DestroyWindow(hwnd);
        }
    }

    /// A checkbox whose id does not match its handler looks perfect on screen and
    /// changes nothing, so the settings switches are clicked here - through the
    /// real window procedure, which is what turns `BM_CLICK` into a command.
    #[test]
    fn the_settings_switches_reach_their_fields() {
        use windows_sys::Win32::Graphics::Gdi;
        unsafe {
            let class = win32::wide("WtliteMain");
            let _ = win32::register_class(
                class.as_ptr(),
                Some(crate::main_proc),
                std::ptr::null_mut(),
                std::ptr::null_mut(),
            );
            let dpi = 96;
            let (ow, oh) = win32::adjusted_window_size(960, 680, dpi);
            crate::APP.with(|cell| {
                *cell.borrow_mut() = Some(Box::new(App::for_test(
                    std::ptr::null_mut(),
                    dpi,
                    wtlite_core::data::built_in_groups(),
                )));
            });
            let title = win32::wide("WattToolkit-Lite");
            let hwnd = wm::CreateWindowExW(
                wm::WS_EX_CONTROLPARENT,
                class.as_ptr(),
                title.as_ptr(),
                wm::WS_OVERLAPPEDWINDOW | wm::WS_CLIPCHILDREN,
                40,
                40,
                ow,
                oh,
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                win32::hinstance(),
                std::ptr::null(),
            );
            assert!(!hwnd.is_null(), "CreateWindowExW(WtliteMain) failed");
            with_app(|a| {
                a.main_tab = MainTab::Settings;
                a.settings_tab = SettingsTab::General;
                a.layout();
            });
            Gdi::RedrawWindow(
                hwnd,
                std::ptr::null(),
                std::ptr::null_mut(),
                Gdi::RDW_INVALIDATE | Gdi::RDW_UPDATENOW | Gdi::RDW_ALLCHILDREN,
            );

            let click = |control: HWND| {
                assert!(!control.is_null(), "control exists");
                wm::SendMessageW(control, wm::BM_CLICK, 0, 0);
            };
            let (min_before, gpu_before, tray_before, gen_minimize, gen_gpu, gen_tray, gen_save) =
                with_app(|a| {
                    (
                        a.settings.general.minimize_on_startup,
                        a.settings.general.gpu,
                        a.settings.general.tray_icon,
                        a.ui.gen_minimize,
                        a.ui.gen_gpu,
                        a.ui.gen_tray,
                        a.ui.gen_save,
                    )
                })
                .unwrap();
            click(gen_minimize);
            click(gen_gpu);
            click(gen_tray);
            let after = with_app(|a| {
                (
                    a.settings.general.minimize_on_startup,
                    a.settings.general.gpu,
                    a.settings.general.tray_icon,
                )
            })
            .unwrap();
            assert_eq!(after.0, !min_before, "启动时最小化到托盘");
            assert_eq!(after.1, !gpu_before, "使用 GPU 加速渲染");
            assert_eq!(after.2, !tray_before, "显示托盘图标");
            click(gen_save);
            let toast = with_app(|a| a.toast.as_ref().map(|(m, _)| m.clone())).unwrap();
            assert_eq!(toast.as_deref(), Some("设置已保存"), "保存 reports back");
            wm::DestroyWindow(hwnd);
            crate::APP.with(|cell| {
                cell.borrow_mut().take();
            });
        }
    }

    /// The manifest has more rows than the default window shows, and expanding
    /// them scrolls the view to the last group - the rebuilt tree used to open
    /// showing its bottom, so the first groups looked missing.
    #[test]
    fn the_platform_tree_opens_at_its_first_row() {
        use windows_sys::Win32::Graphics::Gdi;
        unsafe {
            let class = win32::wide("WtliteLayoutTest");
            ensure_test_class();
            // A client of exactly 960x680, the size `run()` asks for.
            let hwnd = wm::CreateWindowExW(
                0,
                class.as_ptr(),
                std::ptr::null(),
                wm::WS_POPUP,
                -4000,
                -4000,
                960,
                680,
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                win32::hinstance(),
                std::ptr::null(),
            );
            assert!(!hwnd.is_null(), "CreateWindowExW failed");
            let mut app = App::for_test(hwnd, 96, wtlite_core::data::built_in_groups());
            app.build_ui();
            assert!(
                app.platform_leaves.len() > 20,
                "the tree has more rows than the view: {} leaves",
                app.platform_leaves.len()
            );
            wm::ShowWindow(hwnd, wm::SW_SHOWNA);
            Gdi::RedrawWindow(
                hwnd,
                std::ptr::null(),
                std::ptr::null_mut(),
                Gdi::RDW_INVALIDATE | Gdi::RDW_UPDATENOW | Gdi::RDW_ALLCHILDREN,
            );
            let root = controls::tree_root(app.ui.platform_tree);
            assert!(root != 0, "the tree has a root row");
            assert_eq!(
                controls::tree_first_visible(app.ui.platform_tree),
                root,
                "the tree must start at its first row"
            );
            wm::DestroyWindow(hwnd);
        }
    }

    /// Both trees open with every branch collapsed: a fresh start shows only
    /// the top-level group rows, not every leaf underneath. Rebuilding is the
    /// only path that may reopen rows, and only ones the user opened.
    #[test]
    fn the_trees_start_collapsed() {
        unsafe {
            let class = win32::wide("WtliteLayoutTest");
            ensure_test_class();
            let (ow, oh) = win32::adjusted_window_size(960, 680, 96);
            let hwnd = wm::CreateWindowExW(
                0,
                class.as_ptr(),
                std::ptr::null(),
                wm::WS_POPUP,
                -4000,
                -4000,
                ow,
                oh,
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                win32::hinstance(),
                std::ptr::null(),
            );
            assert!(!hwnd.is_null(), "CreateWindowExW failed");
            let mut app = App::for_test(hwnd, 96, wtlite_core::data::built_in_groups());
            app.build_ui();
            let platform = app.ui.platform_tree;
            assert!(!app.platform_groups.is_empty(), "the manifest has groups");
            for (name, item) in &app.platform_groups {
                assert!(
                    !controls::tree_expanded(platform, *item),
                    "platform group {name} starts collapsed"
                );
            }
            for (item, node) in &app.platform_nodes {
                if let NodeRef::Container(id) = node {
                    assert!(
                        !controls::tree_expanded(platform, *item),
                        "platform container {id} starts collapsed"
                    );
                }
            }
            let services = app.ui.services_tree;
            assert!(!app.service_groups.is_empty(), "the services have groups");
            for (name, item) in &app.service_groups {
                assert!(
                    !controls::tree_expanded(services, *item),
                    "services group {name} starts collapsed"
                );
            }
            wm::DestroyWindow(hwnd);
        }
    }

    /// The services tree stays hidden until its tab is opened, and a check-box tree
    /// builds its state image list on its first paint - which drops every check
    /// image set while it was hidden. The page then showed all boxes empty while
    /// the platform page showed the real selection, so the first click on an
    /// already-enabled service looked like it did nothing.
    #[test]
    fn the_services_page_shows_the_selection_the_platform_page_shows() {
        use windows_sys::Win32::UI::Controls::NMHDR;
        use windows_sys::Win32::Graphics::Gdi;
        unsafe {
            let class = win32::wide("WtliteLayoutTest");
            ensure_test_class();
            let (ow, oh) = win32::adjusted_window_size(960, 680, 96);
            let hwnd = wm::CreateWindowExW(
                0,
                class.as_ptr(),
                std::ptr::null(),
                wm::WS_POPUP,
                -4000,
                -4000,
                ow,
                oh,
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                win32::hinstance(),
                std::ptr::null(),
            );
            assert!(!hwnd.is_null(), "CreateWindowExW failed");
            let mut app = App::for_test(hwnd, 96, wtlite_core::data::built_in_groups());
            app.build_ui();
            wm::ShowWindow(hwnd, wm::SW_SHOWNA);
            let repaint = || {
                Gdi::RedrawWindow(
                    hwnd,
                    std::ptr::null(),
                    std::ptr::null_mut(),
                    Gdi::RDW_INVALIDATE | Gdi::RDW_UPDATENOW | Gdi::RDW_ALLCHILDREN,
                )
            };
            repaint();
            // `WM_APP_INIT_SYNC`: the first paint built the state image list and
            // dropped the images set while the window was hidden, so the model is
            // applied again once the window is on screen.
            app.trees_ready = true;
            pages::accelerator::sync_checks(&mut app);
            repaint();
            assert_eq!(app.acc_tab, AccTab::Platform);
            let states = state::leaf_states(&app.groups);
            assert!(!states.is_empty(), "the manifest has leaves");
            assert!(
                states.values().any(|on| *on),
                "the data has enabled leaves to tell apart"
            );
            for (id, item) in &app.platform_leaves {
                assert_eq!(
                    controls::tree_check(app.ui.platform_tree, *item),
                    Some(states[id]),
                    "platform check for {id}"
                );
            }

            // Open the services tab the way the tab strip does, then let the page
            // paint: this is where the images used to disappear.
            controls::tabs_set_sel(app.ui.acc_tabs, 1);
            let hdr = NMHDR {
                hwndFrom: std::ptr::null_mut(),
                idFrom: ids::ACC_TABS as usize,
                code: Controls::TCN_SELCHANGE,
            };
            app.on_notify(&hdr as *const _ as LPARAM);
            assert_eq!(app.acc_tab, AccTab::Services);
            repaint();
            for (id, item) in &app.services_leaves {
                assert_eq!(
                    controls::tree_check(app.ui.services_tree, *item),
                    Some(states[id]),
                    "service check for {id}"
                );
            }
            wm::DestroyWindow(hwnd);
        }
    }

    /// The log panel is a read-only edit painted on a dark static and both fill
    /// the same rectangle, so their stacking decides whether anything is visible.
    /// Hit-testing the middle of that rectangle is what the mouse does; it has to
    /// resolve to the edit. With the static on top the panel is a black block
    /// with no lines and no scrollbar.
    #[test]
    fn the_log_panel_shows_its_text_not_its_backdrop() {
        use windows_sys::Win32::Graphics::Gdi;
        unsafe {
            let class = win32::wide("WtliteLogPanelTest");
            let _ = win32::register_class(
                class.as_ptr(),
                Some(capture_proc),
                std::ptr::null_mut(),
                std::ptr::null_mut(),
            );
            let (ow, oh) = win32::adjusted_window_size(960, 680, 96);
            let hwnd = wm::CreateWindowExW(
                0,
                class.as_ptr(),
                std::ptr::null(),
                wm::WS_POPUP,
                0,
                0,
                ow,
                oh,
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                win32::hinstance(),
                std::ptr::null(),
            );
            assert!(!hwnd.is_null(), "CreateWindowExW failed");
            let mut app = App::for_test(hwnd, 96, wtlite_core::data::built_in_groups());
            app.build_ui();
            app.acc_tab = AccTab::Logs;
            app.layout();
            crate::DARK_BRUSH.with(|b| b.set(Gdi::CreateSolidBrush(win32::rgb(33, 36, 43))));
            wm::ShowWindow(hwnd, wm::SW_SHOWNOACTIVATE);
            Gdi::RedrawWindow(
                hwnd,
                std::ptr::null(),
                std::ptr::null_mut(),
                Gdi::RDW_INVALIDATE | Gdi::RDW_UPDATENOW | Gdi::RDW_ALLCHILDREN,
            );

            assert_eq!(win32::text(app.ui.logs_edit).trim_end(), "(空)");
            let edit = win32::client_rect(app.ui.logs_edit);
            assert!(edit.w > 0 && edit.h > 0, "the edit has no size");
            let mut wr: RECT = std::mem::zeroed();
            wm::GetWindowRect(app.ui.logs_edit, &mut wr);
            let mut origin = POINT { x: 0, y: 0 };
            Gdi::ClientToScreen(hwnd, &mut origin);
            let probe = POINT {
                x: (wr.left + wr.right) / 2 - origin.x,
                y: (wr.top + wr.bottom) / 2 - origin.y,
            };
            assert_eq!(
                wm::RealChildWindowFromPoint(hwnd, probe),
                app.ui.logs_edit,
                "the dark backdrop is above the log text"
            );

            wm::ShowWindow(hwnd, wm::SW_HIDE);
            wm::DestroyWindow(hwnd);
        }
    }

    /// A window with the app built into it, on screen and painted once.
    ///
    /// The pixels have to be really on screen: a `BitBlt` from the DC of a window
    /// parked outside the desktop reads nothing, and two blank captures compare
    /// equal - which would make every pixel test pass without checking anything.
    unsafe fn pixel_ui() -> (HWND, App) {
        let class = win32::wide("WtliteClickTest");
        let _ = win32::register_class(
            class.as_ptr(),
            Some(capture_proc),
            std::ptr::null_mut(),
            std::ptr::null_mut(),
        );
        let (ow, oh) = win32::adjusted_window_size(960, 680, 96);
        let hwnd = wm::CreateWindowExW(
            0,
            class.as_ptr(),
            std::ptr::null(),
            wm::WS_POPUP,
            0,
            0,
            ow,
            oh,
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            win32::hinstance(),
            std::ptr::null(),
        );
        assert!(!hwnd.is_null(), "CreateWindowExW failed");
        let mut app = App::for_test(hwnd, 96, wtlite_core::data::built_in_groups());
        app.build_ui();
        // The pixel tests click leaf rows; open every platform branch so leaves
        // are on screen (the collapsed startup state has its own test).
        let tree = app.ui.platform_tree;
        for item in app.platform_groups.values() {
            controls::tree_expand(tree, *item);
        }
        let containers: Vec<isize> = app
            .platform_nodes
            .iter()
            .filter(|(_, node)| matches!(node, NodeRef::Container(_)))
            .map(|(item, _)| *item)
            .collect();
        for item in containers {
            controls::tree_expand(tree, item);
        }
        wm::ShowWindow(hwnd, wm::SW_SHOWNA);
        // A tree only paints the selected row while its window is the active one,
        // which is the state a real click leaves behind.
        wm::SetForegroundWindow(hwnd);
        windows_sys::Win32::Graphics::Gdi::RedrawWindow(
            hwnd,
            std::ptr::null(),
            std::ptr::null_mut(),
            windows_sys::Win32::Graphics::Gdi::RDW_INVALIDATE
                | windows_sys::Win32::Graphics::Gdi::RDW_UPDATENOW
                | windows_sys::Win32::Graphics::Gdi::RDW_ALLCHILDREN,
        );
        app.trees_ready = true;
        pages::accelerator::sync_checks(&mut app);
        (hwnd, app)
    }

    /// How many pixels differ between two captures of the same client area.
    fn differing_pixels(a: &(i32, i32, Vec<u8>), b: &(i32, i32, Vec<u8>)) -> usize {
        if a.0 != b.0 || a.1 != b.1 {
            return usize::MAX;
        }
        a.2.chunks_exact(4)
            .zip(b.2.chunks_exact(4))
            .filter(|(x, y)| x != y)
            .count()
    }

    /// The client area of `hwnd` as top-down BGRA rows.
    unsafe fn capture(hwnd: HWND) -> (i32, i32, Vec<u8>) {
        use windows_sys::Win32::Graphics::Gdi;
        let client = win32::client_rect(hwnd);
        let src = Gdi::GetDC(hwnd);
        let mem = Gdi::CreateCompatibleDC(src);
        let bmp = Gdi::CreateCompatibleBitmap(src, client.w, client.h);
        let old = Gdi::SelectObject(mem, bmp as Gdi::HGDIOBJ);
        Gdi::BitBlt(mem, 0, 0, client.w, client.h, src, 0, 0, Gdi::SRCCOPY);
        let mut bmi: Gdi::BITMAPINFO = std::mem::zeroed();
        bmi.bmiHeader.biSize = std::mem::size_of::<Gdi::BITMAPINFOHEADER>() as u32;
        bmi.bmiHeader.biWidth = client.w;
        bmi.bmiHeader.biHeight = -client.h;
        bmi.bmiHeader.biPlanes = 1;
        bmi.bmiHeader.biBitCount = 32;
        let mut buf = vec![0u8; (client.w * client.h * 4) as usize];
        let lines = Gdi::GetDIBits(
            mem,
            bmp,
            0,
            client.h as u32,
            buf.as_mut_ptr() as *mut core::ffi::c_void,
            &mut bmi,
            Gdi::DIB_RGB_COLORS,
        );
        Gdi::SelectObject(mem, old);
        Gdi::DeleteObject(bmp as Gdi::HGDIOBJ);
        Gdi::DeleteDC(mem);
        Gdi::ReleaseDC(hwnd, src);
        assert_eq!(lines, client.h, "captured the client area");
        (client.w, client.h, buf)
    }

    /// BitBlt the window's client area into `%TEMP%\wtlite-ui-<name>.raw`
    /// (8-byte width/height header, then top-down BGRA).
    unsafe fn shoot(hwnd: HWND, name: &str) {
        dump(&capture(hwnd), name);
    }

    /// Write one captured client area to `%TEMP%\wtlite-ui-<name>.raw`.
    fn dump(cap: &(i32, i32, Vec<u8>), name: &str) {
        let (w, h, buf) = cap;
        let mut out = Vec::with_capacity(buf.len() + 8);
        out.extend_from_slice(&(*w as u32).to_le_bytes());
        out.extend_from_slice(&(*h as u32).to_le_bytes());
        out.extend_from_slice(buf);
        let path = std::env::temp_dir().join(format!("wtlite-ui-{name}.raw"));
        std::fs::write(&path, out).unwrap();
    }

    /// Not an assertion: build the real UI, show it and dump the client area as
    /// raw BGRA so the picture can be looked at (used while chasing visual
    /// problems). Ignored by default.
    #[test]
    #[ignore = "writes a snapshot per page to %TEMP%\\wtlite-ui-<page>.raw"]
    fn capture_ui_snapshot() {
        use windows_sys::Win32::Graphics::Gdi;
        unsafe {
            let class = win32::wide("WtliteCaptureTest");
            let _ = win32::register_class(
                class.as_ptr(),
                Some(capture_proc),
                std::ptr::null_mut(),
                std::ptr::null_mut(),
            );
            let (ow, oh) = win32::adjusted_window_size(960, 680, 96);
            let hwnd = wm::CreateWindowExW(
                0,
                class.as_ptr(),
                std::ptr::null(),
                wm::WS_POPUP,
                0,
                0,
                ow,
                oh,
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                win32::hinstance(),
                std::ptr::null(),
            );
            assert!(!hwnd.is_null(), "CreateWindowExW failed");
            // The App lives in the thread-local for the whole capture, exactly
            // like the real message loop: the traffic chart is an owner-drawn
            // static whose WM_DRAWITEM the parent answers, so an App the window
            // procedure cannot see would leave the chart blank.
            crate::APP.with(|cell| {
                *cell.borrow_mut() = Some(Box::new(App::for_test(
                    hwnd,
                    96,
                    wtlite_core::data::built_in_groups(),
                )));
            });
            with_app(|a| a.build_ui());
            with_app(|a| a.layout());
            // Created before the first paint, exactly like run() does, so the log
            // panel's first erase already has its brush.
            crate::DARK_BRUSH.with(|b| b.set(Gdi::CreateSolidBrush(win32::rgb(33, 36, 43))));
            wm::ShowWindow(hwnd, wm::SW_SHOWNA);
            // What `WM_APP_INIT_SYNC` does in the real message loop: the tree's
            // first paint builds its state image list and can drop the check images
            // set while the window was hidden, so paint once and apply the model
            // again. Skipping it would capture every box as empty.
            Gdi::RedrawWindow(
                hwnd,
                std::ptr::null(),
                std::ptr::null_mut(),
                Gdi::RDW_INVALIDATE | Gdi::RDW_UPDATENOW | Gdi::RDW_ALLCHILDREN,
            );
            with_app(|a| {
                a.trees_ready = true;
                pages::accelerator::sync_checks(a);
            });

            // Real content for the two pages that are empty without a run: the
            // log lines and the traffic table/chart are only interesting with
            // values in them.
            with_app(|a| {
                for i in 0..8 {
                    a.push_log(format!(
                        "2026-12-11 13:0{i}:0{i}Z INFO  wtlite_core::proxy] 加速示例日志行 {i} store.steampowered.com"
                    ));
                }
                let now = Instant::now();
                let stats = a.proxy.stats();
                let mut s = stats.lock().unwrap();
                s.on_flow(wtlite_core::proxy::FlowType::Read, 734_003, now);
                s.on_flow(wtlite_core::proxy::FlowType::Write, 2_884_812, now);
                s.note_domain("store.steampowered.com", 1_902_112);
                s.note_domain("avatars.steamstatic.com", 3_144_576);
                s.note_domain("api.github.com", 44_110);
            });
            // The network test's green/orange/red rows come from the list's
            // NM_CUSTOMDRAW notification, so they have to be in the picture too.
            with_app(|a| {
                use wtlite_core::nettest::{TestColor, TestResult};
                a.net_results = vec![
                    TestResult {
                        name: "NAT 类型".into(),
                        detail: "NAT1 (Full Cone)".into(),
                        color: TestColor::Green,
                        latency_ms: Some(12),
                    },
                    TestResult {
                        name: "阿里 DoH".into(),
                        detail: "43 ms".into(),
                        color: TestColor::Orange,
                        latency_ms: Some(43),
                    },
                    TestResult {
                        name: "Google DoH".into(),
                        detail: "超时".into(),
                        color: TestColor::Red,
                        latency_ms: None,
                    },
                ];
                pages::accelerator::refresh_nettest(a);
            });

            let cases: [(&str, MainTab, AccTab, SettingsTab); 9] = [
                ("platform", MainTab::Accelerator, AccTab::Platform, SettingsTab::General),
                ("services", MainTab::Accelerator, AccTab::Services, SettingsTab::General),
                ("scripts", MainTab::Accelerator, AccTab::Scripts, SettingsTab::General),
                ("logs", MainTab::Accelerator, AccTab::Logs, SettingsTab::General),
                ("traffic", MainTab::Accelerator, AccTab::Traffic, SettingsTab::General),
                ("nettest", MainTab::Accelerator, AccTab::NetTest, SettingsTab::General),
                ("general", MainTab::Settings, AccTab::Platform, SettingsTab::General),
                ("accelerate", MainTab::Settings, AccTab::Platform, SettingsTab::Accelerate),
                ("about", MainTab::Settings, AccTab::Platform, SettingsTab::About),
            ];
            // The default size and the minimum one: the six sub-tabs and every
            // page at their narrowest, which is where a layout breaks if it can.
            for (suffix, width, height) in [("", 960, 680), ("-min", 528, 508)] {
                let (ow, oh) = win32::adjusted_window_size(width, height, 96);
                wm::SetWindowPos(
                    hwnd,
                    std::ptr::null_mut(),
                    0,
                    0,
                    ow,
                    oh,
                    wm::SWP_NOMOVE | wm::SWP_NOZORDER | wm::SWP_NOACTIVATE,
                );
                for (name, main, acc, set) in cases {
                    with_app(|a| {
                        a.main_tab = main;
                        a.acc_tab = acc;
                        a.settings_tab = set;
                        a.layout();
                        // The pages are normally refreshed by the timer; the
                        // capture has no message loop, so ask for the content the
                        // page would show after a second on screen.
                        match acc {
                            AccTab::Logs => {
                                pages::accelerator::refresh_logs(a);
                            }
                            AccTab::Traffic => {
                                pages::accelerator::refresh_traffic(a);
                                pages::accelerator::refresh_traffic(a);
                            }
                            AccTab::Platform | AccTab::Services => {
                                // What a tab change does: paint the tree it is about
                                // to show, then apply the model's check images.
                                a.refresh_active_acc_page();
                            }
                            AccTab::NetTest => {
                                pages::accelerator::refresh_nettest(a);
                            }
                            _ => {}
                        }
                    });
                    let (main_tabs, acc_tabs, settings_tabs) =
                        with_app(|a| (a.ui.main_tabs, a.ui.acc_tabs, a.ui.settings_tabs)).unwrap();
                    controls::tabs_set_sel(
                        main_tabs,
                        match main {
                            MainTab::Accelerator => 0,
                            MainTab::Plugins => 1,
                            MainTab::Settings => 2,
                        },
                    );
                    controls::tabs_set_sel(
                        acc_tabs,
                        match acc {
                            AccTab::Platform => 0,
                            AccTab::Services => 1,
                            AccTab::Scripts => 2,
                            AccTab::Logs => 3,
                            AccTab::Traffic => 4,
                            AccTab::NetTest => 5,
                        },
                    );
                    controls::tabs_set_sel(settings_tabs, set.index() as i32);
                    Gdi::RedrawWindow(
                        hwnd,
                        std::ptr::null(),
                        std::ptr::null_mut(),
                        Gdi::RDW_INVALIDATE | Gdi::RDW_UPDATENOW | Gdi::RDW_ALLCHILDREN,
                    );
                    shoot(hwnd, &format!("{name}{suffix}"));
                }
            }

            // The proxy-settings dialog is the densest window of the program: every
            // field is placed by hand, so it gets a picture of its own.
            assert!(crate::dialogs::register(), "dialog classes");
            let (fonts, dpi, data) = with_app(|a| {
                (
                    a.fonts,
                    a.dpi,
                    ProxyDialogData::from_settings(&a.settings.proxy),
                )
            })
            .unwrap();
            crate::dialogs::open_proxy(hwnd, fonts, dpi, data);
            let dlg_class = win32::wide("WtliteProxyDialog");
            let dlg = wm::FindWindowW(dlg_class.as_ptr(), std::ptr::null());
            assert!(!dlg.is_null(), "the proxy dialog was created");
            Gdi::RedrawWindow(
                dlg,
                std::ptr::null(),
                std::ptr::null_mut(),
                Gdi::RDW_INVALIDATE | Gdi::RDW_UPDATENOW | Gdi::RDW_ALLCHILDREN,
            );
            shoot(dlg, "proxy-dialog");
            wm::DestroyWindow(dlg);

            crate::DARK_BRUSH.with(|b| {
                let brush = b.replace(std::ptr::null_mut());
                if !brush.is_null() {
                    Gdi::DeleteObject(brush as Gdi::HGDIOBJ);
                }
            });
            wm::ShowWindow(hwnd, wm::SW_HIDE);
            wm::DestroyWindow(hwnd);
            crate::APP.with(|cell| {
                cell.borrow_mut().take();
            });
        }
    }

    /// The program's own window: the real `main_proc`, a real message loop and the
    /// real paint path, captured from the running window. This harness binary has
    /// no `requireAdministrator` manifest, so it is the only way to run the
    /// program's window here - and it is the one check that exercises the window
    /// procedures `run()` installs instead of the test stand-ins.
    #[test]
    #[ignore = "writes %TEMP%\\wtlite-real-<page>.raw"]
    fn capture_real_window_snapshot() {
        use windows_sys::Win32::UI::Controls::NMHDR;
        use windows_sys::Win32::UI::WindowsAndMessaging::{MSG, PM_REMOVE};
        unsafe {
            let class = win32::wide("WtliteMain");
            assert!(
                win32::register_class(
                    class.as_ptr(),
                    Some(crate::main_proc),
                    std::ptr::null_mut(),
                    std::ptr::null_mut()
                ),
                "RegisterClassExW(WtliteMain)"
            );
            let dpi = 96;
            let (ow, oh) = win32::adjusted_window_size(960, 680, dpi);
            crate::APP.with(|cell| {
                *cell.borrow_mut() = Some(Box::new(App::for_test(
                    std::ptr::null_mut(),
                    dpi,
                    wtlite_core::data::built_in_groups(),
                )));
            });
            crate::DARK_BRUSH.with(|b| {
                b.set(windows_sys::Win32::Graphics::Gdi::CreateSolidBrush(win32::rgb(
                    33, 36, 43,
                )))
            });
            let title = win32::wide("WattToolkit-Lite");
            let hwnd = wm::CreateWindowExW(
                wm::WS_EX_CONTROLPARENT,
                class.as_ptr(),
                title.as_ptr(),
                wm::WS_OVERLAPPEDWINDOW | wm::WS_CLIPCHILDREN,
                40,
                40,
                ow,
                oh,
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                win32::hinstance(),
                std::ptr::null(),
            );
            assert!(!hwnd.is_null(), "CreateWindowExW(WtliteMain) failed");
            wm::ShowWindow(hwnd, wm::SW_SHOWNA);
            // `run()` posts this once the window is on screen; without it the tree
            // keeps the check images it built while hidden.
            wm::PostMessageW(hwnd, crate::WM_APP_INIT_SYNC, 0, 0);
            wm::SetTimer(hwnd, win32::TIMER_UI, 300, None);

            let mut pump = |millis: u64| {
                let mut msg: MSG = std::mem::zeroed();
                let deadline = Instant::now() + Duration::from_millis(millis);
                while Instant::now() < deadline {
                    while wm::PeekMessageW(&mut msg, std::ptr::null_mut(), 0, 0, PM_REMOVE) != 0 {
                        if msg.message == wm::WM_QUIT {
                            return;
                        }
                        wm::TranslateMessage(&msg);
                        wm::DispatchMessageW(&msg);
                    }
                    std::thread::sleep(Duration::from_millis(10));
                }
            };
            pump(400);
            shoot(hwnd, "real-platform");

            // Drive the pages through the real notification route.
            let tabs = with_app(|a| (a.ui.acc_tabs, a.ui.main_tabs)).unwrap();
            for (index, name) in [(3, "real-logs"), (4, "real-traffic"), (1, "real-services")] {
                controls::tabs_set_sel(tabs.0, index);
                let hdr = NMHDR {
                    hwndFrom: tabs.0,
                    idFrom: ids::ACC_TABS as usize,
                    code: Controls::TCN_SELCHANGE,
                };
                wm::SendMessageW(hwnd, wm::WM_NOTIFY, 0, &hdr as *const _ as LPARAM);
                pump(350);
                shoot(hwnd, name);
            }
            // The minimum size on the real window: six sub-tabs in a narrow strip
            // and the pages at their tightest.
            let (mw, mh) = win32::adjusted_window_size(528, 508, dpi);
            wm::SetWindowPos(
                hwnd,
                std::ptr::null_mut(),
                40,
                40,
                mw,
                mh,
                wm::SWP_NOZORDER | wm::SWP_NOACTIVATE,
            );
            for (index, name) in [(0, "real-min-platform"), (3, "real-min-logs")] {
                controls::tabs_set_sel(tabs.0, index);
                let hdr = NMHDR {
                    hwndFrom: tabs.0,
                    idFrom: ids::ACC_TABS as usize,
                    code: Controls::TCN_SELCHANGE,
                };
                wm::SendMessageW(hwnd, wm::WM_NOTIFY, 0, &hdr as *const _ as LPARAM);
                pump(300);
                shoot(hwnd, name);
            }
            wm::DestroyWindow(hwnd);
            pump(50);
            crate::DARK_BRUSH.with(|b| {
                let brush = b.replace(std::ptr::null_mut());
                if !brush.is_null() {
                    windows_sys::Win32::Graphics::Gdi::DeleteObject(
                        brush as windows_sys::Win32::Graphics::Gdi::HGDIOBJ,
                    );
                }
            });
            crate::APP.with(|cell| {
                cell.borrow_mut().take();
            });
        }
    }
}
