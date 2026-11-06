//! Steam process control, mirroring `ISteamService` (`StartSteamWithParameter`,
//! `TryKillSteamProcess`, `IsRunningSteamProcess`) which the original's tray icon
//! exposes as 启动 Steam / 关闭 Steam.

use std::path::PathBuf;

/// `ISteamService`'s process list for killing: the client, its service, the
/// web helper and the overlay. The running check only looks at the first entry
/// (`GetSteamProcesses` uses `steamProcess[0]`).
const KILL_NAMES: &[&str] = &["steam", "steamservice", "steamwebhelper", "GameOverlayUI"];

#[cfg(windows)]
mod win {
    use super::KILL_NAMES;
    use windows_sys::Win32::Foundation::{CloseHandle, INVALID_HANDLE_VALUE};
    use windows_sys::Win32::System::Diagnostics::ToolHelp::{
        CreateToolhelp32Snapshot, Process32FirstW, Process32NextW, PROCESSENTRY32W,
        TH32CS_SNAPPROCESS,
    };
    use windows_sys::Win32::System::Threading::{OpenProcess, TerminateProcess};

    fn entry_name(entry: &PROCESSENTRY32W) -> String {
        let end = entry
            .szExeFile
            .iter()
            .position(|c| *c == 0)
            .unwrap_or(entry.szExeFile.len());
        String::from_utf16_lossy(&entry.szExeFile[..end])
    }

    /// Walk one ToolHelp32 snapshot; `f` sees every image name with its pid.
    fn for_each_process(mut f: impl FnMut(&str, u32)) {
        unsafe {
            let snapshot = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
            if snapshot == INVALID_HANDLE_VALUE {
                return;
            }
            let mut entry: PROCESSENTRY32W = std::mem::zeroed();
            entry.dwSize = std::mem::size_of::<PROCESSENTRY32W>() as u32;
            let mut ok = Process32FirstW(snapshot, &mut entry) != 0;
            while ok {
                f(&entry_name(&entry), entry.th32ProcessID);
                ok = Process32NextW(snapshot, &mut entry) != 0;
            }
            CloseHandle(snapshot);
        }
    }

    pub(super) fn is_running() -> bool {
        let target = KILL_NAMES[0];
        let mut found = false;
        for_each_process(|name, _| {
            if name.eq_ignore_ascii_case(target) {
                found = true;
            }
        });
        found
    }

    pub(super) fn kill() -> Result<usize, String> {
        use windows_sys::Win32::System::Threading::{WaitForSingleObject, PROCESS_TERMINATE};
        // SYNCHRONIZE (0x00100000): the right WaitForSingleObject needs, not
        // exported by this binding's Foundation module.
        const SYNCHRONIZE: u32 = 0x0010_0000;
        let mut killed = 0usize;
        let mut errors: Vec<String> = Vec::new();
        for_each_process(|name, pid| {
            if !KILL_NAMES.iter().any(|n| name.eq_ignore_ascii_case(n)) {
                return;
            }
            // `KillSteamProcessCore` kills, waits for the exit and turns any
            // failure into an exception the caller reports; the same shape here.
            let handle = unsafe { OpenProcess(PROCESS_TERMINATE | SYNCHRONIZE, 0, pid) };
            if handle.is_null() {
                errors.push(format!("{name} ({pid}) 无法打开"));
                return;
            }
            if unsafe { TerminateProcess(handle, 1) } != 0 {
                // A bounded wait: TerminateProcess returns before the process is
                // gone, and `.NET WaitForExit()` waits without a limit.
                unsafe { WaitForSingleObject(handle, 5000) };
                killed += 1;
            } else {
                errors.push(format!("{name} ({pid}) 无法终止"));
            }
            unsafe { CloseHandle(handle) };
        });
        if errors.is_empty() {
            Ok(killed)
        } else {
            Err(errors.join("; "))
        }
    }
}

/// `ISteamService.IsRunningSteamProcess`: any process named `steam`.
pub fn is_running() -> bool {
    #[cfg(windows)]
    {
        win::is_running()
    }
    #[cfg(not(windows))]
    {
        false
    }
}

/// `TryKillSteamProcess`: terminate every Steam-related process. Returns how many
/// were terminated.
pub fn kill() -> Result<usize, String> {
    #[cfg(windows)]
    {
        win::kill()
    }
    #[cfg(not(windows))]
    {
        Err("only supported on Windows".to_string())
    }
}

/// `ISteamService.SteamProgramPath`: the `SteamExe` value under
/// `HKCU\SOFTWARE\Valve\Steam` (the original also fixes the path's letter case
/// and separators, which does not change which file is started).
#[cfg(windows)]
pub fn program_path() -> Option<PathBuf> {
    use winreg::enums::HKEY_CURRENT_USER;
    use winreg::RegKey;
    let key = RegKey::predef(HKEY_CURRENT_USER)
        .open_subkey(r"SOFTWARE\Valve\Steam")
        .ok()?;
    let exe: String = key.get_value("SteamExe").ok()?;
    let exe = exe.trim().to_string();
    if exe.is_empty() {
        None
    } else {
        Some(PathBuf::from(exe))
    }
}

#[cfg(not(windows))]
pub fn program_path() -> Option<PathBuf> {
    None
}

/// `StartSteamWithParameter` with the default (empty) parameter:
/// `StartAsInvokerByExplorer` hands the executable to Explorer, so Steam starts
/// at the interactive user's integrity level instead of this elevated process's.
pub fn start() -> Result<(), String> {
    let exe = program_path().ok_or_else(|| "未找到 Steam 安装路径".to_string())?;
    if !exe.is_file() {
        return Err(format!("Steam 路径不存在: {}", exe.display()));
    }
    std::process::Command::new("explorer.exe")
        .arg(&exe)
        .spawn()
        .map(|_| ())
        .map_err(|e| e.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// `GetProcessesByName("steam")` matches the image name exactly; the kill
    /// list additionally covers the service, helper and overlay.
    #[test]
    fn the_process_names_match_the_service_list() {
        assert!(KILL_NAMES[0] == "steam");
        assert!(KILL_NAMES
            .iter()
            .any(|n| n.eq_ignore_ascii_case("GameOverlayUI")));
        assert!(!KILL_NAMES
            .iter()
            .any(|n| n.eq_ignore_ascii_case("steamwebhelper2")));
    }
}
