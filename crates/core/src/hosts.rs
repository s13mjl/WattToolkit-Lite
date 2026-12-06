//! Hosts file management, mirroring the original HostsFileServiceImpl.
//!
//! Uses marker blocks in the system hosts file so entries can be added and
//! removed atomically. The markers are the original's (`HostsFileServiceImpl`
//! L129-L132: `# Steam++ Start`/`End` and the Backup pair): the original's
//! `ContainsHostsByTag`/`RemoveHostsByTag` look for exactly those lines, so a
//! differently named block would survive it and two blocks would fight over the
//! same names. A block written by an earlier build of this program is recognised
//! and replaced.
//!
//! Entries that already existed for a managed domain are moved into a backup
//! block in the original's `#{line_number} {line_value}` form and restored when
//! acceleration stops, so starting and stopping the proxy does not destroy the
//! user's own hosts mappings - and a file managed alternately by the original
//! and this program still restores correctly in either direction.

use std::collections::HashSet;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Mutex;

const MARK_START: &str = "# Steam++ Start";
const MARK_END: &str = "# Steam++ End";
const BACKUP_MARK_START: &str = "# Steam++ Backup Start";
const BACKUP_MARK_END: &str = "# Steam++ Backup End";
/// Blocks written by earlier builds of this program: recognised so an upgrade
/// replaces them instead of leaving a second block behind.
const LEGACY_MARK_START: &str = "# WattToolkit-Lite Start";
const LEGACY_MARK_END: &str = "# WattToolkit-Lite End";
const LEGACY_BACKUP_MARK_START: &str = "# WattToolkit-Lite Backup Start";
const LEGACY_BACKUP_MARK_END: &str = "# WattToolkit-Lite Backup End";

/// The original uses `Environment.SystemDirectory` (normally
/// `C:\Windows\System32`); `%SystemRoot%` is the equivalent without a Win32
/// call. The previous literal lost its backslashes and wrote a drive-relative
/// file named `C:WindowsSystem32driversetchosts` in the current directory.
pub fn hosts_file_path() -> PathBuf {
    let windows = std::env::var_os("SystemRoot")
        .or_else(|| std::env::var_os("WINDIR"))
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from(r"C:\Windows"));
    windows
        .join("System32")
        .join("drivers")
        .join("etc")
        .join("hosts")
}

fn decode_utf16(bytes: &[u8], little_endian: bool) -> String {
    let units: Vec<u16> = bytes
        .chunks_exact(2)
        .map(|pair| {
            if little_endian {
                u16::from_le_bytes([pair[0], pair[1]])
            } else {
                u16::from_be_bytes([pair[0], pair[1]])
            }
        })
        .collect();
    String::from_utf16_lossy(&units)
}

fn decode_hosts(bytes: &[u8]) -> String {
    if let Some(rest) = bytes.strip_prefix(&[0xEF, 0xBB, 0xBF]) {
        String::from_utf8_lossy(rest).into_owned()
    } else if let Some(rest) = bytes.strip_prefix(&[0xFF, 0xFE]) {
        decode_utf16(rest, true)
    } else if let Some(rest) = bytes.strip_prefix(&[0xFE, 0xFF]) {
        decode_utf16(rest, false)
    } else {
        String::from_utf8_lossy(bytes).into_owned()
    }
}

fn read_hosts_at(path: &Path) -> Option<String> {
    let mut file = std::fs::File::open(path).ok()?;
    let mut bytes = Vec::new();
    file.read_to_end(&mut bytes).ok()?;
    Some(decode_hosts(&bytes))
}

/// Read the hosts file content (best effort).
pub fn read_hosts() -> Option<String> {
    read_hosts_at(&hosts_file_path())
}

#[derive(PartialEq, Eq, Clone, Copy)]
enum MarkKind {
    MainStart,
    MainEnd,
    BackupStart,
    BackupEnd,
}

/// Which block boundary this line is, whichever marker generation wrote it.
fn mark_kind(line: &str) -> Option<MarkKind> {
    if is_mark(line, MARK_START) || is_mark(line, LEGACY_MARK_START) {
        Some(MarkKind::MainStart)
    } else if is_mark(line, MARK_END) || is_mark(line, LEGACY_MARK_END) {
        Some(MarkKind::MainEnd)
    } else if is_mark(line, BACKUP_MARK_START) || is_mark(line, LEGACY_BACKUP_MARK_START) {
        Some(MarkKind::BackupStart)
    } else if is_mark(line, BACKUP_MARK_END) || is_mark(line, LEGACY_BACKUP_MARK_END) {
        Some(MarkKind::BackupEnd)
    } else {
        None
    }
}

fn is_mark(line: &str, mark: &str) -> bool {
    // The original normalizes whitespace before comparing markers.
    let normalized = line.split_whitespace().collect::<Vec<_>>().join(" ");
    normalized.eq_ignore_ascii_case(mark)
}

/// `Split(' ', RemoveEmptyEntries)`: the original splits a hosts line on the
/// single space only, so a tab-separated `{ip}{TAB}{host}` line stays one
/// (malformed) token and is written back untouched.
fn space_tokens(line: &str) -> Vec<&str> {
    line.split(' ').filter(|token| !token.is_empty()).collect()
}

/// How the original's `HandleLineV2` classifies one hosts line.
enum HostsLine<'a> {
    /// Written back untouched: blanks, comments, malformed entries and lines
    /// with more than one host name (the original only ever looks at the
    /// second token and rejects a third, non-comment one).
    Keep,
    /// Dropped without restoring: the original's V1 marker form
    /// `"{ip} {domain} #Steam++"` is a leftover of an older release.
    Drop,
    /// An effective mapping; the original matches its managers against this
    /// token with the dictionary's ordinal (case-sensitive) comparison.
    Mapping { domain: &'a str },
}

fn classify_hosts_line(line: &str) -> HostsLine<'_> {
    let tokens = space_tokens(line);
    if tokens.len() < 2 || tokens[0].starts_with('#') {
        return HostsLine::Keep;
    }
    if tokens.len() > 2 && !tokens[2].starts_with('#') {
        return HostsLine::Keep;
    }
    if tokens.len() == 3 && tokens[2] == "#Steam++" {
        return HostsLine::Drop;
    }
    HostsLine::Mapping { domain: tokens[1] }
}

/// A backup-block entry in the original's format: `#{line_number} {line_value}`;
/// the value is every token after the number joined by single spaces.
fn parse_backup_line(line: &str) -> Option<(usize, String)> {
    let tokens = space_tokens(line);
    if tokens.len() < 3 {
        return None;
    }
    let number = tokens[0].strip_prefix('#')?.parse::<usize>().ok()?;
    Some((number, tokens[1..].join(" ")))
}

/// The original removes one blank line directly in front of a start marker.
fn drop_trailing_blank(lines: &mut Vec<String>) {
    if lines
        .last()
        .map(|line| line.trim().is_empty())
        .unwrap_or(false)
    {
        lines.pop();
    }
}

/// `insert_mark_datas[domain] = ip`: a later duplicate replaces the earlier one.
fn block_kept_record(kept: &mut Vec<(String, String)>, domain: &str, text: &str) {
    let ip = space_tokens(text).first().copied().unwrap_or_default();
    if let Some(slot) = kept.iter_mut().find(|(seen, _)| seen == domain) {
        slot.1 = ip.to_string();
    } else {
        kept.push((domain.to_string(), ip.to_string()));
    }
}

/// `backup_insert_mark_datas[domain] = ...`: a later duplicate replaces the
/// earlier one.
fn fresh_record(
    fresh: &mut Vec<(String, usize, String)>,
    domain: &str,
    line_number: usize,
    text: &str,
) {
    if let Some(slot) = fresh
        .iter_mut()
        .find(|(seen, _, _)| seen.as_str() == domain)
    {
        slot.1 = line_number;
        slot.2 = text.to_string();
    } else {
        fresh.push((domain.to_string(), line_number, text.to_string()));
    }
}

/// `backup_datas.TryAdd(domain, ...)`: the first occurrence of a domain wins
/// and later duplicates are dropped.
fn carried_record(carried: &mut Vec<(Option<usize>, String)>, number: Option<usize>, text: String) {
    let domain = match classify_hosts_line(&text) {
        HostsLine::Mapping { domain } => Some(domain.to_string()),
        _ => None,
    };
    if let Some(domain) = domain {
        let duplicate = carried.iter().any(|(_, seen)| {
            matches!(
                classify_hosts_line(seen),
                HostsLine::Mapping { domain: other } if other == domain.as_str()
            )
        });
        if duplicate {
            return;
        }
    }
    carried.push((number, text));
}

fn join_hosts(lines: &[String]) -> String {
    let mut text = lines.join("\r\n");
    if !text.is_empty() {
        text.push_str("\r\n");
    }
    text
}

fn write_hosts_at(path: &Path, text: &str) -> Result<(), String> {
    const MAX_FILE_LENGTH: usize = 50 * 1024 * 1024;
    if text.len() > MAX_FILE_LENGTH {
        return Err("hosts 文件超过 50MB 上限".to_string());
    }
    let was_readonly = std::fs::metadata(path)
        .map(|meta| meta.permissions().readonly())
        .unwrap_or(false);
    if was_readonly {
        let mut permissions = std::fs::metadata(path)
            .map_err(|e| e.to_string())?
            .permissions();
        permissions.set_readonly(false);
        std::fs::set_permissions(path, permissions).map_err(|e| e.to_string())?;
    }
    // `HostsFileServiceImpl` writes with `Encoding.UTF8` on Windows (its
    // default branch), and .NET's `Encoding.UTF8` emits the BOM, so the file
    // keeps the marker this program's predecessor and the original both write.
    const BOM: &[u8] = &[0xEF, 0xBB, 0xBF];
    let mut bytes = Vec::with_capacity(BOM.len() + text.len());
    bytes.extend_from_slice(BOM);
    bytes.extend_from_slice(text.as_bytes());
    let result = std::fs::write(path, &bytes).map_err(|e| {
        if e.kind() == std::io::ErrorKind::PermissionDenied {
            format!("拒绝访问：修改 hosts 需要管理员权限（请以管理员身份运行本程序）: {e}")
        } else {
            e.to_string()
        }
    });
    if was_readonly {
        if let Ok(meta) = std::fs::metadata(path) {
            let mut permissions = meta.permissions();
            permissions.set_readonly(true);
            let _ = std::fs::set_permissions(path, permissions);
        }
    }
    result
}

/// Whether our marker block is present in the hosts file.
pub fn contains_by_tag() -> bool {
    match read_hosts() {
        Some(content) => content.lines().any(|line| {
            matches!(
                mark_kind(line),
                Some(MarkKind::MainStart | MarkKind::MainEnd)
            )
        }),
        None => false,
    }
}

#[derive(PartialEq, Eq, Clone, Copy)]
enum Phase {
    Main,
    Block,
    Backup,
}

/// A repeated `# Steam++ Start`/`End` marker makes the original throw; its
/// caller then backs the file up, writes the default sample and retries once.
///
/// The original's scan never leaves the backup phase (a `Backup End` line is
/// swallowed as backup content), so markers after a `Backup Start` cannot be
/// seen as duplicates - this check stops there too.
fn has_duplicate_markers(content: &str) -> bool {
    let mut start = false;
    let mut end = false;
    for raw in content.lines() {
        let line = raw.trim_end_matches('\r');
        match mark_kind(line) {
            Some(MarkKind::BackupStart) => break,
            Some(MarkKind::MainStart) => {
                if start {
                    return true;
                }
                start = true;
            }
            Some(MarkKind::MainEnd) => {
                // An end without its start is skipped, not recorded.
                if !start {
                    continue;
                }
                if end {
                    return true;
                }
                end = true;
            }
            _ => {}
        }
    }
    false
}

/// `HandleHosts`' recovery: copy the file to `{hosts}.spp.bak`, write the
/// default content and let the caller retry the operation once.
fn recover_duplicate_markers(path: &Path) -> Result<(), String> {
    let mut backup = path.as_os_str().to_os_string();
    backup.push(".spp.bak");
    std::fs::copy(path, PathBuf::from(backup)).map_err(|e| format!("备份 hosts 失败: {e}"))?;
    write_hosts_at(path, DEFAULT_HOSTS)
}

/// Replace our block with `entries`, preserving unrelated lines and moving
/// conflicting user entries into the backup block in the original's
/// `#{line_number} {line_value}` form.
fn update_hosts_at(path: &Path, entries: &[(String, String)]) -> Result<(), String> {
    if read_hosts_at(path).is_some_and(|content| has_duplicate_markers(&content)) {
        recover_duplicate_markers(path)?;
    }
    let content = read_hosts_at(path).unwrap_or_else(|| DEFAULT_HOSTS.to_string());
    // The original's dictionary is ordinal: matching is case-sensitive.
    let managed: HashSet<String> = entries
        .iter()
        .map(|(domain, _)| domain.trim().to_string())
        .filter(|domain| !domain.is_empty())
        .collect();
    let mut main_lines: Vec<String> = Vec::new();
    // `backup_insert_mark_datas`: conflicts found outside the block this run.
    let mut fresh: Vec<(String, usize, String)> = Vec::new();
    // `backup_datas`: entries read from an existing backup block.
    let mut carried: Vec<(Option<usize>, String)> = Vec::new();
    // `insert_mark_datas`: mapping lines that were already inside the block.
    let mut block_kept: Vec<(String, String)> = Vec::new();
    let mut phase = Phase::Main;
    // A block written by this program's predecessor (`# WattToolkit-Lite ...`)
    // is replaced wholesale on upgrade: its mappings belonged to the old build
    // and must not be carried into the block the original also manages.
    let mut legacy_block = false;

    for raw in content.lines() {
        let line = raw.trim_end_matches('\r');
        match phase {
            Phase::Main => {
                if mark_kind(line) == Some(MarkKind::MainStart) {
                    legacy_block = is_mark(line, LEGACY_MARK_START);
                    drop_trailing_blank(&mut main_lines);
                    phase = Phase::Block;
                } else if mark_kind(line) == Some(MarkKind::BackupStart) {
                    drop_trailing_blank(&mut main_lines);
                    phase = Phase::Backup;
                } else if matches!(
                    mark_kind(line),
                    Some(MarkKind::MainEnd | MarkKind::BackupEnd)
                ) {
                    // Stray end marker: do not copy it.
                } else {
                    match classify_hosts_line(line) {
                        HostsLine::Keep => main_lines.push(line.to_string()),
                        HostsLine::Drop => {}
                        HostsLine::Mapping { domain } if managed.contains(domain) => {
                            // The original's `line_num` counts only kept lines
                            // (every `skip:` decrements it), so a restored entry
                            // lands where the user had it even after drops.
                            fresh_record(&mut fresh, domain, main_lines.len() + 1, line);
                        }
                        HostsLine::Mapping { .. } => main_lines.push(line.to_string()),
                    }
                }
            }
            Phase::Block => {
                if matches!(
                    mark_kind(line),
                    Some(MarkKind::MainEnd | MarkKind::BackupEnd)
                ) {
                    phase = Phase::Main;
                    legacy_block = false;
                } else if legacy_block {
                    // The predecessor's block is dropped as a whole.
                } else {
                    match classify_hosts_line(line) {
                        // `insert_mark_datas`: a mapping line already inside
                        // the block survives the rewrite (a managed domain
                        // takes this run's address below).
                        HostsLine::Mapping { domain } => {
                            block_kept_record(&mut block_kept, domain, line)
                        }
                        // Comments and malformed lines inside the block land in
                        // the main area, exactly like the original's append.
                        _ => main_lines.push(line.to_string()),
                    }
                }
            }
            Phase::Backup => {
                if matches!(
                    mark_kind(line),
                    Some(MarkKind::MainEnd | MarkKind::BackupEnd)
                ) {
                    phase = Phase::Main;
                } else if let Some((number, text)) = parse_backup_line(line) {
                    carried_record(&mut carried, Some(number), text);
                } else if let HostsLine::Mapping { .. } = classify_hosts_line(line) {
                    carried_record(&mut carried, None, line.to_string());
                }
                // Comments and malformed lines inside the backup block are
                // dropped: the original writes neither.
            }
        }
    }

    let mut restore: Vec<(Option<usize>, String)> = Vec::new();
    let mut backup_lines: Vec<String> = fresh
        .iter()
        .map(|(_, number, text)| format!("#{number} {text}"))
        .collect();
    // The domains the regenerated block will carry (`insert_mark_datas`): this
    // run's entries plus the block lines kept above.
    let block_domains: Vec<&str> = entries
        .iter()
        .map(|(domain, _)| domain.trim())
        .chain(block_kept.iter().map(|(domain, _)| domain.as_str()))
        .collect();
    // Domains this run recorded as numbered conflicts outside the block
    // (`backup_insert_mark_datas`).
    let fresh_domains: Vec<&str> = fresh.iter().map(|(domain, _, _)| domain.as_str()).collect();
    for (number, text) in carried {
        match classify_hosts_line(&text) {
            HostsLine::Mapping { domain } if fresh_domains.contains(&domain) => {
                // The numbered record written this run stands in for it.
            }
            HostsLine::Mapping { domain } if block_domains.contains(&domain) => {
                // A carried-over entry whose domain returns to the block loses
                // its recorded number (`insert_or_remove_backup_datas`).
                backup_lines.push(text);
            }
            _ => restore.push((number, text)),
        }
    }
    for (number, text) in restore {
        let index = number
            .map(|line| line.saturating_sub(1).min(main_lines.len()))
            .unwrap_or(main_lines.len());
        main_lines.insert(index, text);
    }

    let mut out = main_lines;
    out.push(String::new());
    out.push(MARK_START.to_string());
    for (domain, kept_ip) in &block_kept {
        let ip = entries
            .iter()
            .find(|(managed, _)| managed.trim() == domain)
            .map(|(_, ip)| ip.trim())
            .unwrap_or(kept_ip.as_str());
        if !domain.is_empty() && !ip.is_empty() {
            out.push(format!("{ip} {domain}"));
        }
    }
    for (domain, ip) in entries {
        let domain = domain.trim();
        let ip = ip.trim();
        if !domain.is_empty()
            && !ip.is_empty()
            && !block_kept.iter().any(|(kept, _)| kept == domain)
        {
            out.push(format!("{ip} {domain}"));
        }
    }
    out.push(MARK_END.to_string());
    if !backup_lines.is_empty() {
        out.push(String::new());
        out.push(BACKUP_MARK_START.to_string());
        out.extend(backup_lines);
        out.push(BACKUP_MARK_END.to_string());
    }
    write_hosts_at(path, &join_hosts(&out))
}

/// Write a new hosts entry mapping (domain -> ip) inside our marker block.
pub fn update_hosts(entries: &[(String, String)]) -> Result<(), String> {
    update_hosts_at(&hosts_file_path(), entries)
}

/// Whether the file still carries our block with every expected entry and no
/// managed mapping outside it.
///
/// The original runs a `FileSystemWatcher` while Hosts acceleration is active
/// and re-merges the file on every external change; a mapping for a managed
/// host outside the block (say, `github.com` added by hand) is exactly what
/// that re-merge moves into the backup block, so it breaks "intact" here too.
pub fn block_is_intact(entries: &[(String, String)]) -> bool {
    block_is_intact_at(&hosts_file_path(), entries)
}

fn block_is_intact_at(path: &Path, entries: &[(String, String)]) -> bool {
    // Decode through the same reader the updater uses: the file starts with a
    // UTF-8 BOM (and may be UTF-16), and a raw `from_utf8_lossy` would glue the
    // BOM to the first line so a block at the top of the file never matched.
    let Some(text) = read_hosts_at(path) else {
        return false;
    };
    let lines: Vec<&str> = text.lines().map(str::trim).collect();
    let Some(start) = lines
        .iter()
        .position(|line| is_mark(line, MARK_START) || is_mark(line, LEGACY_MARK_START))
    else {
        return false;
    };
    let Some(end_offset) = lines[start + 1..]
        .iter()
        .position(|line| is_mark(line, MARK_END) || is_mark(line, LEGACY_MARK_END))
    else {
        return false;
    };
    let end = start + 1 + end_offset;
    let block = &lines[start..=end];
    let all_present = entries.iter().all(|(host, ip)| {
        block
            .iter()
            .any(|line| line.eq_ignore_ascii_case(&format!("{ip} {host}")))
    });
    if !all_present {
        return false;
    }
    // The original's merge matches managed domains ordinally, so an exact
    // second-token hit outside the block is a mapping it would move.
    lines.iter().enumerate().all(|(index, line)| {
        if index >= start && index <= end {
            return true;
        }
        let tokens = space_tokens(line);
        if tokens.len() < 2 || tokens[0].starts_with('#') {
            return true;
        }
        !entries.iter().any(|(host, _)| tokens[1] == host)
    })
}

fn remove_hosts_at(path: &Path) -> Result<(), String> {
    if read_hosts_at(path).is_some_and(|content| has_duplicate_markers(&content)) {
        recover_duplicate_markers(path)?;
    }
    let content = read_hosts_at(path).unwrap_or_else(|| DEFAULT_HOSTS.to_string());
    let mut main_lines: Vec<String> = Vec::new();
    let mut carried: Vec<(Option<usize>, String)> = Vec::new();
    let mut phase = Phase::Main;
    for raw in content.lines() {
        let line = raw.trim_end_matches('\r');
        match phase {
            Phase::Main => {
                if mark_kind(line) == Some(MarkKind::MainStart) {
                    drop_trailing_blank(&mut main_lines);
                    phase = Phase::Block;
                } else if mark_kind(line) == Some(MarkKind::BackupStart) {
                    drop_trailing_blank(&mut main_lines);
                    phase = Phase::Backup;
                } else if matches!(
                    mark_kind(line),
                    Some(MarkKind::MainEnd | MarkKind::BackupEnd)
                ) {
                    // Stray end marker.
                } else if !matches!(classify_hosts_line(line), HostsLine::Drop) {
                    main_lines.push(line.to_string());
                }
            }
            Phase::Block => {
                if matches!(
                    mark_kind(line),
                    Some(MarkKind::MainEnd | MarkKind::BackupEnd)
                ) {
                    phase = Phase::Main;
                }
            }
            Phase::Backup => {
                if matches!(
                    mark_kind(line),
                    Some(MarkKind::MainEnd | MarkKind::BackupEnd)
                ) {
                    phase = Phase::Main;
                } else if let Some((number, text)) = parse_backup_line(line) {
                    carried_record(&mut carried, Some(number), text);
                } else if let HostsLine::Mapping { .. } = classify_hosts_line(line) {
                    carried_record(&mut carried, None, line.to_string());
                }
            }
        }
    }
    for (number, text) in carried {
        let index = number
            .map(|line| line.saturating_sub(1).min(main_lines.len()))
            .unwrap_or(main_lines.len());
        main_lines.insert(index, text);
    }
    write_hosts_at(path, &join_hosts(&main_lines))
}

/// Remove our marker block from the hosts file, restoring backed-up entries.
pub fn remove_by_tag() -> Result<(), String> {
    remove_hosts_at(&hosts_file_path())
}

/// The default hosts file content written by ResetFile (Windows sample).
const DEFAULT_HOSTS: &str = "\
# Copyright (c) 1993-2009 Microsoft Corp.
#
# This is a sample HOSTS file used by Microsoft TCP/IP for Windows.
#
# This file contains the mappings of IP addresses to host names. Each
# entry should be kept on an individual line. The IP address should
# be placed in the first column followed by the corresponding host name.
# The IP address and the host name should be separated by at least one
# space.
#
# Additionally, comments (such as these) may be inserted on individual
# lines or following the machine name denoted by a '#' symbol.
#
# For example:
#
#      102.54.94.97     rhino.acme.com          # source server
#       38.25.63.10     x.acme.com              # x client host

# localhost name resolution is handled within DNS itself.
#\t127.0.0.1       localhost
#\t::1             localhost
";

/// Held by the Hosts-mode watcher while it checks and rewrites the file, and by
/// `reset_file` while it clears it: the original's `ResetFile` disposes its
/// `FileSystemWatcher` first, so a reset can never be undone by an in-flight
/// re-apply.
static HOSTS_WATCH_LOCK: Mutex<()> = Mutex::new(());

/// Set by `reset_file`; the watcher stops re-applying the block when it sees
/// this, and the next Hosts start clears it before writing again.
static RESET_REQUESTED: AtomicBool = AtomicBool::new(false);

pub(crate) fn watch_lock() -> &'static Mutex<()> {
    &HOSTS_WATCH_LOCK
}

pub(crate) fn reset_requested() -> bool {
    RESET_REQUESTED.load(Ordering::Relaxed)
}

pub(crate) fn clear_reset_requested() {
    RESET_REQUESTED.store(false, Ordering::Relaxed);
}

/// Reset the hosts file to the Windows default sample (mirrors ResetFile).
pub fn reset_file() -> Result<(), String> {
    let _guard = watch_lock().lock().unwrap();
    RESET_REQUESTED.store(true, Ordering::Relaxed);
    write_hosts_at(&hosts_file_path(), DEFAULT_HOSTS)
}

#[cfg(test)]
mod tests {
    use super::*;
    /// The watcher condition: the block and all entries must still be present.
    #[test]
    fn an_overwritten_hosts_file_is_detected() {
        let path = temp_hosts();
        let entries = vec![
            ("example.com".to_string(), "127.0.0.1".to_string()),
            ("example.org".to_string(), "10.0.0.1".to_string()),
        ];
        super::update_hosts_at(&path, &entries).unwrap();
        assert!(super::block_is_intact_at(&path, &entries));
        std::fs::write(
            &path,
            "127.0.0.1 other.test
",
        )
        .unwrap();
        assert!(!super::block_is_intact_at(&path, &entries));
        let _ = std::fs::remove_file(&path);
    }

    use super::*;
    use std::sync::atomic::{AtomicU64, Ordering};

    fn temp_hosts() -> PathBuf {
        static SEQ: AtomicU64 = AtomicU64::new(0);
        let name = format!(
            "wtlite-hosts-test-{}-{}.txt",
            std::process::id(),
            SEQ.fetch_add(1, Ordering::Relaxed)
        );
        let path = std::env::temp_dir().join(name);
        let _ = std::fs::remove_file(&path);
        path
    }

    /// A tab between IP and host is not the original's single-space separator:
    /// the line stays malformed and is written back untouched, not treated as a
    /// mapping to move into the backup block.
    #[test]
    fn a_tab_separated_mapping_is_left_untouched() {
        let path = temp_hosts();
        let tabbed = "1.2.3.4\texample.com";
        write_hosts_at(&path, &format!("{tabbed}\r\n")).unwrap();
        update_hosts_at(
            &path,
            &[("example.com".to_string(), "127.0.0.1".to_string())],
        )
        .unwrap();
        let updated = read_hosts_at(&path).unwrap();
        assert!(updated.contains(tabbed), "{updated}");
        assert!(updated.contains("127.0.0.1 example.com"), "{updated}");
        let _ = std::fs::remove_file(&path);
    }

    /// A missing hosts file is created from the Windows sample before the merge
    /// (the original's read path), not from an empty string.
    #[test]
    fn a_missing_hosts_file_starts_from_the_windows_sample() {
        let path = temp_hosts();
        let _ = std::fs::remove_file(&path);
        update_hosts_at(
            &path,
            &[("example.com".to_string(), "127.0.0.1".to_string())],
        )
        .unwrap();
        let updated = read_hosts_at(&path).unwrap();
        assert!(
            updated.contains("HOSTS file used by Microsoft"),
            "{updated}"
        );
        assert!(updated.contains(MARK_START), "{updated}");
        let _ = std::fs::remove_file(&path);
    }

    /// A managed mapping outside the block is what the original's watcher
    /// re-merges, so the file no longer counts as intact.
    #[test]
    fn a_managed_mapping_outside_the_block_breaks_intactness() {
        let path = temp_hosts();
        let entries = vec![("example.com".to_string(), "127.0.0.1".to_string())];
        write_hosts_at(
            &path,
            &format!(
                "5.6.7.8 example.com\r\n# Steam++ Start\r\n127.0.0.1 example.com\r\n# Steam++ End\r\n"
            ),
        )
        .unwrap();
        assert!(!block_is_intact_at(&path, &entries));
        write_hosts_at(
            &path,
            &format!("# Steam++ Start\r\n127.0.0.1 example.com\r\n# Steam++ End\r\n"),
        )
        .unwrap();
        assert!(block_is_intact_at(&path, &entries));
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn the_hosts_path_is_the_system32_path_with_real_separators() {
        let text = hosts_file_path().to_string_lossy().to_lowercase();
        assert!(
            text.ends_with("drivers\\etc\\hosts") || text.ends_with("drivers/etc/hosts"),
            "unexpected hosts path: {text}"
        );
        assert!(!text.contains("windowssystem32"), "{text}");
    }

    #[test]
    fn conflicting_user_entries_are_backed_up_and_restored() {
        let path = temp_hosts();
        write_hosts_at(
            &path,
            "127.0.0.1 localhost\r\n1.2.3.4 example.com\r\n# keep me\r\n",
        )
        .unwrap();
        update_hosts_at(
            &path,
            &[
                ("example.com".to_string(), "127.0.0.1".to_string()),
                ("new.example".to_string(), "127.0.0.1".to_string()),
            ],
        )
        .unwrap();
        let updated = read_hosts_at(&path).unwrap();
        assert!(updated.contains(MARK_START), "{updated}");
        assert!(updated.contains("127.0.0.1 example.com"), "{updated}");
        assert!(updated.contains("127.0.0.1 new.example"), "{updated}");
        assert!(updated.contains(BACKUP_MARK_START), "{updated}");
        // The original's numbered form: line 2 of the input file.
        assert!(updated.contains("#2 1.2.3.4 example.com"), "{updated}");
        assert!(updated.contains("127.0.0.1 localhost"), "{updated}");
        assert!(updated.contains("# keep me"), "{updated}");

        remove_hosts_at(&path).unwrap();
        let restored = read_hosts_at(&path).unwrap();
        assert!(!restored.contains(MARK_START), "{restored}");
        assert!(!restored.contains(BACKUP_MARK_START), "{restored}");
        assert!(restored.contains("1.2.3.4 example.com"), "{restored}");
        assert!(restored.contains("127.0.0.1 localhost"), "{restored}");
        assert!(restored.contains("# keep me"), "{restored}");
        let _ = std::fs::remove_file(&path);
    }

    /// The original's `#2 1.2.3.4 example.com` backup form is understood and
    /// restored without its line-number prefix.
    #[test]
    fn original_numbered_backup_entries_are_restored() {
        let path = temp_hosts();
        write_hosts_at(
            &path,
            "# header\r\n\r\n# Steam++ Start\r\n127.0.0.1 example.com\r\n# Steam++ End\r\n\r\n# Steam++ Backup Start\r\n#2 1.2.3.4 example.com\r\n# Steam++ Backup End\r\n",
        )
        .unwrap();
        remove_hosts_at(&path).unwrap();
        let restored = read_hosts_at(&path).unwrap();
        assert!(restored.contains("1.2.3.4 example.com"), "{restored}");
        assert!(!restored.contains("#2 1.2.3.4"), "{restored}");
        assert!(!restored.contains("Steam++ Start"), "{restored}");
        assert!(!restored.contains("Steam++ Backup"), "{restored}");
        let _ = std::fs::remove_file(&path);
    }

    /// A repeated start marker makes the original back the file up, reset it to
    /// the default sample and retry once.
    #[test]
    fn duplicate_markers_are_backed_up_and_reset_like_the_original() {
        let path = temp_hosts();
        write_hosts_at(
            &path,
            "127.0.0.1 localhost\r\n# Steam++ Start\r\n127.0.0.1 a.test\r\n# Steam++ Start\r\n# Steam++ End\r\n",
        )
        .unwrap();
        update_hosts_at(&path, &[("b.test".to_string(), "127.0.0.1".to_string())]).unwrap();
        let mut backup = path.as_os_str().to_os_string();
        backup.push(".spp.bak");
        let backup = PathBuf::from(backup);
        let saved = read_hosts_at(&backup).unwrap();
        assert!(saved.contains("# Steam++ Start"), "{saved}");
        assert!(saved.contains("127.0.0.1 a.test"), "{saved}");
        let updated = read_hosts_at(&path).unwrap();
        assert!(
            updated.contains("# Copyright (c) 1993-2009 Microsoft Corp."),
            "{updated}"
        );
        assert!(updated.contains("127.0.0.1 b.test"), "{updated}");
        assert_eq!(updated.matches("# Steam++ Start").count(), 1, "{updated}");
        let _ = std::fs::remove_file(&path);
        let _ = std::fs::remove_file(&backup);
    }

    /// `HandleLineV2` drops a V1-tagged line (`ip domain #Steam++`) instead of
    /// writing it back.
    #[test]
    fn v1_tagged_lines_are_dropped_like_the_original() {
        let path = temp_hosts();
        write_hosts_at(
            &path,
            "127.0.0.1 localhost\r\n1.2.3.4 old.example #Steam++\r\n",
        )
        .unwrap();
        update_hosts_at(
            &path,
            &[("other.example".to_string(), "127.0.0.1".to_string())],
        )
        .unwrap();
        let updated = read_hosts_at(&path).unwrap();
        assert!(!updated.contains("old.example"), "{updated}");
        assert!(updated.contains("127.0.0.1 localhost"), "{updated}");
        let _ = std::fs::remove_file(&path);
    }

    /// A line with two host names has a third, non-comment token; the
    /// original leaves it untouched even when its second token is managed.
    #[test]
    fn a_multi_host_line_is_left_untouched() {
        let path = temp_hosts();
        write_hosts_at(&path, "1.2.3.4 a.example b.example\r\n").unwrap();
        update_hosts_at(&path, &[("a.example".to_string(), "127.0.0.1".to_string())]).unwrap();
        let updated = read_hosts_at(&path).unwrap();
        assert!(updated.contains("1.2.3.4 a.example b.example"), "{updated}");
        assert!(!updated.contains("#1 1.2.3.4"), "{updated}");
        let _ = std::fs::remove_file(&path);
    }

    /// The original's dictionary is ordinal: a differently-cased host is not
    /// the managed name and stays outside the block.
    #[test]
    fn host_matching_is_ordinal_like_the_originals_dictionary() {
        let path = temp_hosts();
        write_hosts_at(&path, "1.2.3.4 EXAMPLE.com\r\n").unwrap();
        update_hosts_at(
            &path,
            &[("example.com".to_string(), "127.0.0.1".to_string())],
        )
        .unwrap();
        let updated = read_hosts_at(&path).unwrap();
        assert!(updated.contains("1.2.3.4 EXAMPLE.com"), "{updated}");
        assert!(!updated.contains("#1 1.2.3.4"), "{updated}");
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn an_unmanaged_backup_entry_is_restored_on_the_next_update() {
        let path = temp_hosts();
        write_hosts_at(&path, "127.0.0.1 localhost\r\n1.2.3.4 old.example\r\n").unwrap();
        update_hosts_at(
            &path,
            &[("old.example".to_string(), "127.0.0.1".to_string())],
        )
        .unwrap();
        update_hosts_at(
            &path,
            &[("other.example".to_string(), "127.0.0.1".to_string())],
        )
        .unwrap();
        let updated = read_hosts_at(&path).unwrap();
        // The block line survives the rewrite (`insert_mark_datas`), and the
        // carried backup entry moves into the backup block without its number
        // (`insert_or_remove_backup_datas`) instead of returning to the file.
        assert!(updated.contains("127.0.0.1 old.example"), "{updated}");
        assert!(updated.contains("1.2.3.4 old.example"), "{updated}");
        assert!(!updated.contains("#1 1.2.3.4 old.example"), "{updated}");
        assert!(updated.contains("127.0.0.1 other.example"), "{updated}");
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn a_read_only_hosts_file_is_written_and_keeps_its_attribute() {
        let path = temp_hosts();
        std::fs::write(&path, "127.0.0.1 localhost\r\n").unwrap();
        let mut permissions = std::fs::metadata(&path).unwrap().permissions();
        permissions.set_readonly(true);
        std::fs::set_permissions(&path, permissions).unwrap();
        update_hosts_at(
            &path,
            &[("example.com".to_string(), "127.0.0.1".to_string())],
        )
        .unwrap();
        assert!(std::fs::metadata(&path).unwrap().permissions().readonly());
        assert!(read_hosts_at(&path)
            .unwrap()
            .contains("127.0.0.1 example.com"));
        let mut permissions = std::fs::metadata(&path).unwrap().permissions();
        permissions.set_readonly(false);
        let _ = std::fs::set_permissions(&path, permissions);
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn utf16_hosts_files_are_decoded() {
        let path = temp_hosts();
        let mut bytes = vec![0xFF, 0xFE];
        for unit in "127.0.0.1 localhost\r\n".encode_utf16() {
            bytes.extend_from_slice(&unit.to_le_bytes());
        }
        std::fs::write(&path, bytes).unwrap();
        update_hosts_at(
            &path,
            &[("example.com".to_string(), "127.0.0.1".to_string())],
        )
        .unwrap();
        let text = read_hosts_at(&path).unwrap();
        assert!(text.contains("127.0.0.1 localhost"), "{text}");
        assert!(text.contains("127.0.0.1 example.com"), "{text}");
        let _ = std::fs::remove_file(&path);
    }
    /// A block written by an earlier build is replaced rather than left beside the
    /// new one, and the output carries the original's markers so the original can
    /// clean it up too.
    #[test]
    fn a_legacy_block_is_replaced_with_the_originals_markers() {
        let path = temp_hosts();
        write_hosts_at(
            &path,
            "# header\n# WattToolkit-Lite Start\n127.0.0.1 old.test\n# WattToolkit-Lite End\n",
        )
        .unwrap();
        update_hosts_at(&path, &[("new.test".to_string(), "1.2.3.4".to_string())]).unwrap();
        let content = read_hosts_at(&path).unwrap();
        assert!(content.contains(MARK_START), "{content}");
        assert!(content.contains("1.2.3.4 new.test"), "{content}");
        assert!(!content.contains("old.test"), "{content}");
        assert!(!content.contains("WattToolkit-Lite Start"), "{content}");
        let _ = std::fs::remove_file(&path);
    }
}
