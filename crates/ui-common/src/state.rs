//! Pure UI logic: acceleration-tree toggling, log/traffic formatting and the
//! proxy-dialog <-> settings mapping. No Win32 here, so it is unit-testable.

use std::collections::{HashMap, VecDeque};

use wtlite_core::model::{AccelerateProject, AccelerateProjectGroup, ExternalProxyType, ProxyMode};
use wtlite_core::settings::ProxySettings;

/// Domains in a semicolon-separated manifest field.
pub fn count_domains(s: &str) -> usize {
    s.split(';')
        .map(|x| x.trim())
        .filter(|x| !x.is_empty())
        .count()
}

/// Split a semicolon-separated manifest field into its non-empty entries.
pub fn split_domains(s: &str) -> Vec<String> {
    s.split(';')
        .map(str::trim)
        .filter(|x| !x.is_empty())
        .map(str::to_string)
        .collect()
}

/// (rule entries with domains, matched domain patterns) over a slice of groups.
pub fn plugin_counts(groups: &[AccelerateProjectGroup]) -> (usize, usize) {
    fn walk(project: &AccelerateProject, rules: &mut usize, domains: &mut usize) {
        if !project.match_domain_names.trim().is_empty() {
            *rules += 1;
            *domains += count_domains(&project.match_domain_names);
        }
        for child in &project.items {
            walk(child, rules, domains);
        }
    }
    let (mut rules, mut domains) = (0, 0);
    for group in groups {
        for project in &group.items {
            walk(project, &mut rules, &mut domains);
        }
    }
    (rules, domains)
}

/// (enabled leaves, total leaves) under a project.
pub fn project_counts(p: &AccelerateProject) -> (usize, usize) {
    if p.items.is_empty() {
        (usize::from(p.three_state_enable == Some(true)), 1)
    } else {
        p.items.iter().fold((0, 0), |(on, total), c| {
            let (o, t) = project_counts(c);
            (on + o, total + t)
        })
    }
}

/// (enabled leaves, total leaves) under a group.
pub fn group_counts(g: &AccelerateProjectGroup) -> (usize, usize) {
    g.items.iter().fold((0, 0), |(on, total), p| {
        let (o, t) = project_counts(p);
        (on + o, total + t)
    })
}

pub fn count_project_leaves(p: &AccelerateProject) -> usize {
    project_counts(p).1
}

pub fn count_group_leaves(g: &AccelerateProjectGroup) -> usize {
    g.items.iter().map(count_project_leaves).sum()
}

/// The project (leaf or container) with this id anywhere in the tree.
pub fn project<'a>(
    groups: &'a [AccelerateProjectGroup],
    id: &str,
) -> Option<&'a AccelerateProject> {
    fn walk<'a>(p: &'a AccelerateProject, id: &str) -> Option<&'a AccelerateProject> {
        if p.id == id {
            return Some(p);
        }
        p.items.iter().find_map(|c| walk(c, id))
    }
    groups
        .iter()
        .flat_map(|g| g.items.iter())
        .find_map(|p| walk(p, id))
}

pub fn group_enabled(g: &AccelerateProjectGroup) -> bool {
    let (on, total) = g.items.iter().fold((0, 0), |(on, total), p| {
        let (o, t) = project_counts(p);
        (on + o, total + t)
    });
    total > 0 && on == total
}

/// A container row has one check box too (the tree control gives every row one),
/// so its box means the same thing a group's box means: every leaf below it is
/// enabled. A partly enabled container therefore shows an empty box, and ticking
/// it enables everything below.
pub fn container_enabled(p: &AccelerateProject) -> bool {
    let (on, total) = project_counts(p);
    total > 0 && on == total
}

/// All enabled leaf IDs (what the proxy actually receives).
pub fn enabled_ids(groups: &[AccelerateProjectGroup]) -> Vec<String> {
    groups
        .iter()
        .flat_map(|g| g.items.iter().flat_map(|p| p.enabled_ids()))
        .collect()
}

/// Mark exactly the leaves named in `ids` as enabled and derive every container
/// and group state from them. The settings file remembers the selection by id, so
/// this is what puts it on a list that was not loaded yet (an empty list means
/// "nothing selected yet" and keeps the manifest's own defaults).
pub fn apply_selection(groups: &mut [AccelerateProjectGroup], ids: &[String]) {
    if ids.is_empty() {
        return;
    }
    let set: std::collections::HashSet<&str> = ids.iter().map(String::as_str).collect();
    fn walk(p: &mut AccelerateProject, set: &std::collections::HashSet<&str>) {
        if p.items.is_empty() {
            p.three_state_enable = Some(set.contains(p.id.as_str()));
        } else {
            for c in &mut p.items {
                walk(c, set);
            }
        }
    }
    for g in groups.iter_mut() {
        for p in &mut g.items {
            walk(p, &set);
        }
    }
    recompute(groups);
}

fn each_leaf_mut(p: &mut AccelerateProject, f: &mut impl FnMut(&mut AccelerateProject)) {
    if p.items.is_empty() {
        f(p);
    } else {
        for c in &mut p.items {
            each_leaf_mut(c, f);
        }
    }
}

fn set_leaf_in(p: &mut AccelerateProject, id: &str, on: bool) -> bool {
    if p.items.is_empty() {
        if p.id == id {
            p.three_state_enable = Some(on);
            return true;
        }
        return false;
    }
    for c in &mut p.items {
        if set_leaf_in(c, id, on) {
            return true;
        }
    }
    false
}

fn derive(p: &mut AccelerateProject) -> (usize, usize) {
    if p.items.is_empty() {
        return (usize::from(p.three_state_enable == Some(true)), 1);
    }
    let (on, total) = p.items.iter_mut().fold((0, 0), |(on, total), c| {
        let (o, t) = derive(c);
        (on + o, total + t)
    });
    p.three_state_enable = if on == 0 {
        Some(false)
    } else if on == total {
        Some(true)
    } else {
        None
    };
    (on, total)
}

/// Recompute container/group states from the leaves after any toggle.
pub fn recompute(groups: &mut [AccelerateProjectGroup]) {
    for g in groups.iter_mut() {
        let (on, total) = g.items.iter_mut().fold((0, 0), |(on, total), p| {
            let (o, t) = derive(p);
            (on + o, total + t)
        });
        g.three_state_enable = if total == 0 {
            Some(false)
        } else if on == total {
            Some(true)
        } else if on == 0 {
            Some(false)
        } else {
            None
        };
    }
}

pub fn leaf_states(groups: &[AccelerateProjectGroup]) -> HashMap<String, bool> {
    fn walk(p: &AccelerateProject, out: &mut HashMap<String, bool>) {
        if p.items.is_empty() {
            out.insert(p.id.clone(), p.three_state_enable == Some(true));
        } else {
            for c in &p.items {
                walk(c, out);
            }
        }
    }
    let mut out = HashMap::new();
    for g in groups {
        for p in &g.items {
            walk(p, &mut out);
        }
    }
    out
}

pub fn set_leaf(groups: &mut [AccelerateProjectGroup], id: &str, on: bool) -> bool {
    let mut found = false;
    for g in groups.iter_mut() {
        for p in &mut g.items {
            if set_leaf_in(p, id, on) {
                found = true;
                break;
            }
        }
        if found {
            break;
        }
    }
    if found {
        recompute(groups);
    }
    found
}

pub fn set_group(groups: &mut [AccelerateProjectGroup], name: &str, on: bool) -> bool {
    let Some(g) = groups.iter_mut().find(|g| g.name == name) else {
        return false;
    };
    for p in &mut g.items {
        each_leaf_mut(p, &mut |leaf| leaf.three_state_enable = Some(on));
    }
    recompute(groups);
    true
}

pub fn set_container(groups: &mut [AccelerateProjectGroup], container_id: &str, on: bool) -> bool {
    fn find_and_set(p: &mut AccelerateProject, id: &str, on: bool) -> bool {
        if p.id == id {
            for leaf in p.items.iter_mut() {
                each_leaf_mut(leaf, &mut |l| l.three_state_enable = Some(on));
            }
            return true;
        }
        for c in &mut p.items {
            if find_and_set(c, id, on) {
                return true;
            }
        }
        false
    }

    let mut found = false;
    for g in groups.iter_mut() {
        for p in &mut g.items {
            if find_and_set(p, container_id, on) {
                found = true;
                break;
            }
        }
        if found {
            break;
        }
    }
    if found {
        recompute(groups);
    }
    found
}

/// Lines the log buffer keeps and the log panel shows: the "最新 1000 条"
/// promise in `logs_label` is this one number.
pub const LOG_LINES: usize = 1000;

/// Newest-first log text, at most `LOG_LINES` entries - the whole buffer, so
/// the panel shows everything the label promises.
pub fn logs_text(logs: &VecDeque<String>) -> String {
    if logs.is_empty() {
        return "(空)".to_string();
    }
    let mut out = String::with_capacity(logs.len().min(LOG_LINES) * 48);
    for line in logs.iter().rev().take(LOG_LINES) {
        out.push_str(line);
        out.push_str("\r\n");
    }
    out
}

/// The chart the original draws next to its flow labels (`ProxyChartView`): one
/// sample per second of both rates, the last 60 kept, plotted against the largest
/// value in the window so an idle connection is a flat line at the bottom.
pub struct FlowChart {
    samples: std::collections::VecDeque<(f64, f64)>,
}

impl FlowChart {
    pub fn new() -> Self {
        Self {
            samples: std::collections::VecDeque::new(),
        }
    }

    /// The original keeps 60 points (`if (reads.Count > 60) RemoveAt(0)`).
    pub fn push(&mut self, read: f64, write: f64) {
        self.samples.push_back((read.max(0.0), write.max(0.0)));
        while self.samples.len() > 60 {
            self.samples.pop_front();
        }
    }

    /// The kept samples, oldest first: the native window draws them through
    /// `points`/`ceiling`, the browser UI sends them to the page.
    pub fn samples(&self) -> &std::collections::VecDeque<(f64, f64)> {
        &self.samples
    }

    /// The top of the chart: the larger series, floored at 1 KiB/s so an idle
    /// chart does not divide by zero and still has a sensible label.
    pub fn ceiling(&self) -> f64 {
        let max = self
            .samples
            .iter()
            .fold(0.0f64, |m, (read, write)| m.max(*read).max(*write));
        max.max(1024.0)
    }

    /// Polyline points for one series inside a `w`×`h` box: oldest on the left,
    /// newest on the right edge. Empty until there are two points to join.
    pub fn points(&self, write: bool, w: i32, h: i32) -> Vec<(i32, i32)> {
        let n = self.samples.len();
        if n < 2 || w <= 0 || h <= 0 {
            return Vec::new();
        }
        let ceiling = self.ceiling();
        self.samples
            .iter()
            .enumerate()
            .map(|(i, sample)| {
                let rate = if write { sample.1 } else { sample.0 };
                let x = (i as i64 * w as i64 / (n as i64 - 1)) as i32;
                let y = h - ((rate / ceiling) * h as f64).round() as i32;
                (x, y.clamp(0, h))
            })
            .collect()
    }
}

impl Default for FlowChart {
    fn default() -> Self {
        Self::new()
    }
}

/// Sorted traffic snapshot: total bytes plus (domain, bytes) descending.
pub fn traffic_snapshot(total: u64, by_domain: &HashMap<String, u64>) -> (u64, Vec<(String, u64)>) {
    let mut rows: Vec<(String, u64)> = by_domain.iter().map(|(k, v)| (k.clone(), *v)).collect();
    rows.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
    (total, rows)
}

/// `IOPath.GetDisplayFileSizeString` (`BD.Common/IO/_/Path/IOPath.Size.cs` L21-L51):
/// divide by 1024 until the value falls below 1024, print it with two decimals and
/// that unit. Zero is `0.00 B` - the original's guard is `length > 0D`, so a
/// negative would print the same - and the ten-unit list is the cap: a value above
/// the last unit keeps that value with the last label.
pub fn display_file_size(bytes: f64) -> String {
    const UNITS: [&str; 10] = ["B", "KB", "MB", "GB", "TB", "PB", "EB", "ZB", "YB", "BB"];
    if bytes.is_nan() || bytes <= 0.0 {
        return format!("0.00 {}", UNITS[0]);
    }
    let mut length = bytes;
    for (i, unit) in UNITS.iter().enumerate() {
        if i > 0 {
            length /= 1024.0;
        }
        if length < 1024.0 {
            return format!("{length:.2} {unit}");
        }
    }
    format!("{length:.2} {}", UNITS[UNITS.len() - 1])
}

/// One flow line: the original's label with its running total
/// (`ProxyChartView.axaml`: `上行流量` above `textBlockRead`, `下行流量` above
/// `textBlockWrite`), plus the five-second rate the original only puts in the
/// chart's tooltip (`YToolTipLabelFormatter`) - there is no chart here, so the rate
/// goes beside the number it belongs to.
pub fn flow_line(label: &str, total_bytes: u64, rate: f64) -> String {
    format!(
        "{label}: {} ({}/s)",
        display_file_size(total_bytes as f64),
        display_file_size(rate)
    )
}

/// Port text from a dialog field. Anything unusable keeps the value the dialog
/// was opened with: empty, not a number, out of range, or `0` - a zero port
/// makes the listener bind an ephemeral port while the system proxy is told to
/// use port 0, which breaks every request until the setting is fixed.
pub fn parse_port(text: &str, fallback: u16) -> u16 {
    match text.trim().parse::<u16>() {
        Ok(port) if port > 0 => port,
        _ => fallback,
    }
}

pub fn mode_index(mode: ProxyMode) -> i32 {
    ProxyMode::available()
        .iter()
        .position(|m| *m == mode)
        .unwrap_or(0) as i32
}

pub fn mode_from_index(index: i32) -> ProxyMode {
    let avail = ProxyMode::available();
    avail
        .get(index.max(0) as usize)
        .copied()
        .unwrap_or(avail[0])
}

/// Mutable copy of the proxy-settings dialog fields (mirrors the old egui one).
#[derive(Clone, Debug)]
pub struct ProxyDialogData {
    pub mode: ProxyMode,
    pub port: u16,
    pub dns: String,
    pub use_doh: bool,
    pub doh_address: String,
    /// `ProxyBeforeDNSCheck`: race the DNS candidates when the proxy starts.
    pub before_dns_check: bool,
    pub enable_http_to_https: bool,
    pub enable_tls_decryption: bool,
    pub two_level_enable: bool,
    pub two_level_type: ExternalProxyType,
    pub two_level_ip: String,
    pub two_level_port: u16,
    pub two_level_user: String,
    pub two_level_password: String,
}

impl ProxyDialogData {
    pub fn from_settings(s: &ProxySettings) -> Self {
        Self {
            mode: s.proxy_mode,
            port: s.system_proxy_port,
            dns: s.proxy_master_dns.clone(),
            use_doh: s.use_doh,
            doh_address: s.custom_doh_address.clone(),
            before_dns_check: s.proxy_before_dns_check,
            enable_http_to_https: s.enable_http_proxy_to_https,
            enable_tls_decryption: s.enable_tls_decryption,
            two_level_enable: s.two_level_agent_enable,
            two_level_type: s.two_level_agent_type,
            two_level_ip: s.two_level_agent_ip.clone(),
            two_level_port: s.two_level_agent_port,
            two_level_user: s.two_level_agent_user.clone(),
            two_level_password: s.two_level_agent_password.clone(),
        }
    }

    pub fn apply_to(&self, s: &mut ProxySettings) {
        s.proxy_mode = self.mode;
        s.system_proxy_port = self.port;
        s.proxy_master_dns = self.dns.clone();
        s.use_doh = self.use_doh;
        s.custom_doh_address = self.doh_address.clone();
        s.proxy_before_dns_check = self.before_dns_check;
        s.enable_http_proxy_to_https = self.enable_http_to_https;
        s.enable_tls_decryption = self.enable_tls_decryption;
        s.two_level_agent_enable = self.two_level_enable;
        s.two_level_agent_type = self.two_level_type;
        s.two_level_agent_ip = self.two_level_ip.clone();
        s.two_level_agent_port = self.two_level_port;
        s.two_level_agent_user = self.two_level_user.clone();
        s.two_level_agent_password = self.two_level_password.clone();
    }
}

pub fn external_proxy_index(t: ExternalProxyType) -> i32 {
    match t {
        ExternalProxyType::Http => 0,
        ExternalProxyType::Socks4 => 1,
        ExternalProxyType::Socks5 => 2,
    }
}

pub fn external_proxy_from_index(index: i32) -> ExternalProxyType {
    match index {
        0 => ExternalProxyType::Http,
        1 => ExternalProxyType::Socks4,
        _ => ExternalProxyType::Socks5,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn leaf(id: &str, on: Option<bool>) -> AccelerateProject {
        AccelerateProject {
            id: id.into(),
            name: id.into(),
            listen_domain_names: "a.com;b.com;".into(),
            three_state_enable: on,
            ..Default::default()
        }
    }

    fn groups() -> Vec<AccelerateProjectGroup> {
        vec![AccelerateProjectGroup {
            name: "G".into(),
            items: vec![
                AccelerateProject {
                    id: "p1".into(),
                    name: "P1".into(),
                    items: vec![leaf("a", Some(true)), leaf("b", Some(false))],
                    ..Default::default()
                },
                leaf("c", Some(false)),
            ],
            ..Default::default()
        }]
    }

    #[test]
    fn counts_and_group_state() {
        let g = &groups()[0];
        assert_eq!(count_domains("a.com; b.com;;"), 2);
        assert_eq!(count_group_leaves(g), 3);
        assert!(!group_enabled(g));
        let mut gs = groups();
        assert!(set_group(&mut gs, "G", true));
        assert!(group_enabled(&gs[0]));
        assert_eq!(enabled_ids(&gs), vec!["a", "b", "c"]);
        assert!(set_leaf(&mut gs, "b", false));
        assert!(!group_enabled(&gs[0]));
        assert_eq!(enabled_ids(&gs), vec!["a", "c"]);
        assert!(set_container(&mut gs, "p1", true));
        assert!(group_enabled(&gs[0]));
        // A container's box means "everything below is on", so a partly enabled
        // container shows an empty box and ticking it turns the rest on.
        assert!(container_enabled(project(&gs, "p1").expect("p1")));
        assert!(set_container(&mut gs, "p1", false));
        assert!(!container_enabled(project(&gs, "p1").expect("p1")));
        assert_eq!(enabled_ids(&gs), vec!["c"]);
        assert!(project(&gs, "missing").is_none());
        // A container is found below the top level too.
        assert_eq!(project(&gs, "a").map(|p| p.id.as_str()), Some("a"));
    }

    #[test]
    fn a_saved_selection_lands_on_a_fresh_list() {
        // The settings file remembers ids, so a list that was just loaded (here
        // the built-in one) has to be marked exactly like the file says.
        let mut gs = groups();
        apply_selection(&mut gs, &["b".to_string()]);
        assert_eq!(enabled_ids(&gs), vec!["b"]);
        assert!(!group_enabled(&gs[0]));
        assert!(!container_enabled(project(&gs, "p1").expect("p1")));
        apply_selection(&mut gs, &["a".to_string(), "b".to_string()]);
        assert_eq!(enabled_ids(&gs), vec!["a", "b"]);
        assert!(container_enabled(project(&gs, "p1").expect("p1")));
        // Nothing saved yet keeps the manifest's own defaults.
        let mut fresh = groups();
        apply_selection(&mut fresh, &[]);
        assert_eq!(enabled_ids(&fresh), vec!["a"]);
    }

    #[test]
    fn logs_are_newest_first_and_capped() {
        let mut logs = VecDeque::new();
        assert_eq!(logs_text(&logs), "(空)");
        for i in 0..(LOG_LINES + 200) {
            logs.push_back(format!("line {i}"));
        }
        while logs.len() > LOG_LINES {
            logs.pop_front();
        }
        let text = logs_text(&logs);
        let first = text.lines().next().unwrap();
        assert_eq!(first, format!("line {}", LOG_LINES + 200 - 1));
        // The panel shows everything the buffer keeps.
        assert_eq!(text.lines().count(), LOG_LINES);
    }

    #[test]
    fn traffic_is_sorted_by_bytes_desc() {
        let map = HashMap::from([
            ("a".to_string(), 10u64),
            ("b".to_string(), 30u64),
            ("c".to_string(), 20u64),
        ]);
        let (total, rows) = traffic_snapshot(60, &map);
        assert_eq!(total, 60);
        assert_eq!(rows[0].0, "b");
        assert_eq!(rows[1].0, "c");
        assert_eq!(rows[2].0, "a");
    }

    /// `IOPath.GetDisplayFileSizeString`: 1024 is the divisor and the threshold at
    /// the same time, two decimals always, and the unit list is the cap.
    #[test]
    fn file_sizes_are_displayed_with_the_originals_units() {
        assert_eq!(display_file_size(0.0), "0.00 B");
        assert_eq!(display_file_size(1023.0), "1023.00 B");
        assert_eq!(display_file_size(1024.0), "1.00 KB");
        assert_eq!(display_file_size(1536.0), "1.50 KB");
        assert_eq!(display_file_size(1024.0 * 1024.0 * 1024.0), "1.00 GB");
        assert!(display_file_size(1024f64.powi(11)).ends_with(" BB"));
        assert_eq!(
            flow_line("上行流量", 2048, 512.0),
            "上行流量: 2.00 KB (512.00 B/s)"
        );
        // The original prints a zero rate as `0.00 B/s` too - no special case.
        assert_eq!(flow_line("下行流量", 0, 0.0), "下行流量: 0.00 B (0.00 B/s)");
    }

    #[test]
    fn ports_keep_the_previous_value_when_invalid() {
        assert_eq!(parse_port("26561", 1), 26561);
        assert_eq!(parse_port("", 1234), 1234);
        assert_eq!(parse_port("abc", 1234), 1234);
        // Out of range for u16, and zero, which is not a usable proxy port.
        assert_eq!(parse_port("65536", 1234), 1234);
        assert_eq!(parse_port("0", 1234), 1234);
    }

    #[test]
    fn proxy_dialog_round_trips_every_field() {
        let mut s = ProxySettings::default();
        let mut d = ProxyDialogData::from_settings(&s);
        d.mode = ProxyMode::Pac;
        d.port = 12345;
        d.dns = "1.1.1.1".into();
        d.use_doh = false;
        d.before_dns_check = false;
        d.doh_address = "https://example.test/resolve".into();
        d.enable_http_to_https = false;
        d.enable_tls_decryption = false;
        d.two_level_enable = true;
        d.two_level_type = ExternalProxyType::Http;
        d.two_level_ip = "10.0.0.2".into();
        d.two_level_port = 8080;
        d.two_level_user = "u".into();
        d.two_level_password = "p".into();
        d.apply_to(&mut s);
        let back = ProxyDialogData::from_settings(&s);
        assert_eq!(back.mode, d.mode);
        assert_eq!(back.port, d.port);
        assert_eq!(back.dns, d.dns);
        assert_eq!(back.use_doh, d.use_doh);
        assert_eq!(back.before_dns_check, d.before_dns_check);
        assert_eq!(back.doh_address, d.doh_address);
        assert_eq!(back.enable_http_to_https, d.enable_http_to_https);
        assert_eq!(back.enable_tls_decryption, d.enable_tls_decryption);
        assert_eq!(back.two_level_enable, d.two_level_enable);
        assert_eq!(back.two_level_type, d.two_level_type);
        assert_eq!(back.two_level_ip, d.two_level_ip);
        assert_eq!(back.two_level_port, d.two_level_port);
        assert_eq!(back.two_level_user, d.two_level_user);
        assert_eq!(back.two_level_password, d.two_level_password);
    }

    /// The chart keeps the original's 60 points, never divides by zero, and maps
    /// the window's largest rate to the top of the box with the newest point on
    /// the right edge.
    #[test]
    fn the_flow_chart_keeps_sixty_points_and_scales_to_its_ceiling() {
        let mut chart = FlowChart::new();
        assert!(
            chart.points(false, 100, 50).is_empty(),
            "nothing to join yet"
        );
        for i in 0..65 {
            chart.push(i as f64 * 1024.0, 0.0);
        }
        assert_eq!(chart.samples().len(), 60);
        assert_eq!(chart.samples()[0], (5.0 * 1024.0, 0.0), "oldest dropped");
        assert_eq!(chart.ceiling(), 64.0 * 1024.0);

        let points = chart.points(false, 100, 50);
        assert_eq!(points.len(), 60);
        assert_eq!(points[0].0, 0);
        assert_eq!(points[59].0, 100, "newest sample on the right edge");
        assert_eq!(points[59].1, 0, "the ceiling reaches the top");
        assert!(points.windows(2).all(|pair| pair[0].0 <= pair[1].0));

        // An idle window still has a sane ceiling (1 KiB/s), so the line sits on
        // the bottom edge instead of dividing by zero.
        let mut idle = FlowChart::new();
        idle.push(0.0, 0.0);
        idle.push(0.0, 0.0);
        assert_eq!(idle.ceiling(), 1024.0);
        let flat = idle.points(true, 10, 10);
        assert_eq!(flat, vec![(0, 10), (10, 10)]);
    }
}
