//! Native Win32 process enumeration, image path, graceful close, and termination.

use std::collections::{HashSet, VecDeque};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProcessEntry {
    pub pid: u32,
    pub parent_pid: u32,
    pub exe_name: String,
}

#[cfg(target_os = "windows")]
mod win {
    use super::ProcessEntry;
    use crate::win_native::decode_utf16_nul_slice;
    use windows::Win32::Foundation::{
        CloseHandle, FILETIME, HANDLE, MAX_PATH, STILL_ACTIVE, WAIT_TIMEOUT,
    };
    use windows::Win32::System::Diagnostics::ToolHelp::{
        CreateToolhelp32Snapshot, PROCESSENTRY32W, Process32FirstW, Process32NextW,
        TH32CS_SNAPPROCESS,
    };
    use windows::Win32::System::Threading::{
        GetExitCodeProcess, GetProcessTimes, OpenProcess, PROCESS_NAME_WIN32,
        PROCESS_QUERY_LIMITED_INFORMATION, PROCESS_SYNCHRONIZE, PROCESS_TERMINATE,
        QueryFullProcessImageNameW, TerminateProcess, WaitForSingleObject,
    };
    use windows::core::PWSTR;

    struct HandleGuard(HANDLE);

    impl Drop for HandleGuard {
        fn drop(&mut self) {
            if !self.0.is_invalid() {
                // SAFETY: `self.0` is an owned Win32 handle from `CreateToolhelp32Snapshot` or `OpenProcess`.
                unsafe {
                    let _ = CloseHandle(self.0);
                }
            }
        }
    }

    pub fn list_processes() -> Result<Vec<ProcessEntry>, String> {
        // SAFETY: `TH32CS_SNAPPROCESS` with pid 0 snapshots all processes on the system.
        let snap = unsafe { CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0) }
            .map_err(|e| format!("CreateToolhelp32Snapshot failed: {e}"))?;
        let _guard = HandleGuard(snap);

        let mut entry = PROCESSENTRY32W {
            dwSize: core::mem::size_of::<PROCESSENTRY32W>() as u32,
            ..Default::default()
        };
        let mut out = Vec::new();
        // SAFETY: `entry.dwSize` is initialized to `size_of::<PROCESSENTRY32W>()`.
        if unsafe { Process32FirstW(snap, &mut entry) }.is_err() {
            return Ok(out);
        }
        loop {
            out.push(ProcessEntry {
                pid: entry.th32ProcessID,
                parent_pid: entry.th32ParentProcessID,
                exe_name: decode_utf16_nul_slice(&entry.szExeFile),
            });
            // SAFETY: `snap` is valid and `entry.dwSize` remains initialized.
            if unsafe { Process32NextW(snap, &mut entry) }.is_err() {
                break;
            }
        }
        Ok(out)
    }

    pub fn query_process_image_path(pid: u32) -> Result<String, String> {
        // SAFETY: Opens target process only for limited query rights (no VM read required).
        let handle = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, false, pid) }
            .map_err(|e| format!("OpenProcess({pid}) failed: {e}"))?;
        let _guard = HandleGuard(handle);

        let mut buf = vec![0u16; MAX_PATH as usize * 4];
        let mut len = buf.len() as u32;
        // SAFETY: `buf` has `len` writable UTF-16 code units.
        unsafe {
            QueryFullProcessImageNameW(
                handle,
                PROCESS_NAME_WIN32,
                PWSTR(buf.as_mut_ptr()),
                &mut len,
            )
        }
        .map_err(|e| format!("QueryFullProcessImageNameW({pid}) failed: {e}"))?;
        Ok(String::from_utf16_lossy(&buf[..len as usize]))
    }

    fn query_process_creation_filetime(pid: u32) -> Result<FILETIME, String> {
        let handle = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, false, pid) }
            .map_err(|e| format!("OpenProcess({pid}) failed: {e}"))?;
        let _guard = HandleGuard(handle);
        let (mut created, mut exit, mut kernel, mut user) = (
            FILETIME::default(),
            FILETIME::default(),
            FILETIME::default(),
            FILETIME::default(),
        );
        unsafe { GetProcessTimes(handle, &mut created, &mut exit, &mut kernel, &mut user) }
            .map_err(|e| format!("GetProcessTimes({pid}) failed: {e}"))?;
        Ok(created)
    }

    pub fn query_process_start_unix(pid: u32) -> Result<u64, String> {
        let created = query_process_creation_filetime(pid)?;
        super::filetime_to_unix_secs(created.dwLowDateTime, created.dwHighDateTime)
            .ok_or_else(|| format!("Invalid FILETIME for pid {pid}"))
    }

    pub fn query_process_start_ms(pid: u32) -> Result<u64, String> {
        let created = query_process_creation_filetime(pid)?;
        super::filetime_to_unix_ms(created.dwLowDateTime, created.dwHighDateTime)
            .ok_or_else(|| format!("Invalid FILETIME for pid {pid}"))
    }

    pub fn terminate_process_by_pid(pid: u32, exit_code: u32) -> Result<(), String> {
        // SAFETY: Opens target process for termination.
        let handle = unsafe { OpenProcess(PROCESS_TERMINATE, false, pid) }
            .map_err(|e| format!("OpenProcess(TERMINATE, {pid}) failed: {e}"))?;
        let _guard = HandleGuard(handle);
        // SAFETY: `handle` is valid and owned.
        unsafe { TerminateProcess(handle, exit_code) }
            .map_err(|e| format!("TerminateProcess({pid}) failed: {e}"))
    }

    pub fn is_pid_alive(pid: u32) -> bool {
        if pid == 0 {
            return false;
        }
        // SAFETY: Opens target process with synchronize + limited-query rights only.
        if let Ok(handle) = unsafe {
            OpenProcess(
                PROCESS_SYNCHRONIZE | PROCESS_QUERY_LIMITED_INFORMATION,
                false,
                pid,
            )
        } {
            let _guard = HandleGuard(handle);
            // SAFETY: `handle` is a valid process handle for the synchronous check below.
            let wait = unsafe { WaitForSingleObject(handle, 0) };
            if wait != WAIT_TIMEOUT {
                return false;
            }
            let mut exit_code: u32 = 0;
            // SAFETY: `handle` has `PROCESS_QUERY_LIMITED_INFORMATION` and `exit_code` is writable.
            if unsafe { GetExitCodeProcess(handle, &mut exit_code) }.is_ok() {
                return exit_code == STILL_ACTIVE.0 as u32;
            }
            return true;
        }
        list_processes().is_ok_and(|procs| procs.iter().any(|p| p.pid == pid))
    }
}

pub fn is_pid_alive(pid: u32) -> bool {
    #[cfg(target_os = "windows")]
    {
        win::is_pid_alive(pid)
    }
    #[cfg(not(target_os = "windows"))]
    {
        let _ = pid;
        false
    }
}

pub fn list_processes() -> Result<Vec<ProcessEntry>, String> {
    #[cfg(target_os = "windows")]
    {
        win::list_processes()
    }
    #[cfg(not(target_os = "windows"))]
    {
        Ok(Vec::new())
    }
}

pub fn find_pids_by_exe_name(exe_name: &str) -> Result<Vec<u32>, String> {
    let target = super::extract_exe_basename(exe_name);
    let list = list_processes()?;
    Ok(list
        .into_iter()
        .filter(|p| super::extract_exe_basename(&p.exe_name).eq_ignore_ascii_case(target))
        .map(|p| p.pid)
        .collect())
}

pub fn is_process_running_by_name(exe_name: &str) -> bool {
    find_pids_by_exe_name(exe_name).is_ok_and(|pids| !pids.is_empty())
}

pub fn query_process_image_path(pid: u32) -> Result<String, String> {
    #[cfg(target_os = "windows")]
    {
        win::query_process_image_path(pid)
    }
    #[cfg(not(target_os = "windows"))]
    {
        let _ = pid;
        Err("query_process_image_path is only supported on Windows".to_string())
    }
}

/// Converts a Win32 `FILETIME` (100ns intervals since 1601-01-01 UTC) to Unix epoch ms.
pub fn filetime_to_unix_ms(low: u32, high: u32) -> Option<u64> {
    const WINDOWS_TO_UNIX_EPOCH_100NS: u64 = 116_444_736_000_000_000;
    let ticks = ((high as u64) << 32) | (low as u64);
    ticks
        .checked_sub(WINDOWS_TO_UNIX_EPOCH_100NS)
        .map(|d| d / 10_000)
        .filter(|&ms| ms > 0)
}

/// Converts a Win32 `FILETIME` (100ns intervals since 1601-01-01 UTC) to Unix epoch seconds.
pub fn filetime_to_unix_secs(low: u32, high: u32) -> Option<u64> {
    filetime_to_unix_ms(low, high).map(|ms| ms / 1000)
}

/// Returns the process creation time as Unix epoch seconds via native Win32 `GetProcessTimes`.
pub fn query_process_start_unix(pid: u32) -> Result<u64, String> {
    #[cfg(target_os = "windows")]
    {
        win::query_process_start_unix(pid)
    }
    #[cfg(not(target_os = "windows"))]
    {
        let _ = pid;
        Err("query_process_start_unix is only supported on Windows".to_string())
    }
}

/// Returns the process creation time as Unix epoch milliseconds via native Win32 `GetProcessTimes`.
pub fn query_process_start_ms(pid: u32) -> Result<u64, String> {
    #[cfg(target_os = "windows")]
    {
        win::query_process_start_ms(pid)
    }
    #[cfg(not(target_os = "windows"))]
    {
        let _ = pid;
        Err("query_process_start_ms is only supported on Windows".to_string())
    }
}

pub fn terminate_process_by_pid(pid: u32, exit_code: u32) -> Result<(), String> {
    #[cfg(target_os = "windows")]
    {
        win::terminate_process_by_pid(pid, exit_code)
    }
    #[cfg(not(target_os = "windows"))]
    {
        let _ = (pid, exit_code);
        Err("terminate_process_by_pid is only supported on Windows".to_string())
    }
}

/// Returns `true` when `exe_name` belongs to a supported Chromium-family sandbox browser.
pub fn is_chromium_exe_name(exe_name: &str) -> bool {
    let lower = exe_name.trim().to_ascii_lowercase();
    ["chrome", "chromium", "msedge", "brave"]
        .iter()
        .any(|b| lower.contains(b))
}

/// Traverses `entries` from `root_pids`, collecting matching root PIDs and all matching
/// descendant PIDs via `parent_pid` without inspecting process command lines.
pub fn collect_descendant_pids_matching<F>(
    entries: &[ProcessEntry],
    root_pids: &[u32],
    self_pid: u32,
    mut matches_exe: F,
) -> Vec<u32>
where
    F: FnMut(&str) -> bool,
{
    let mut visited = HashSet::new();
    let mut ordered = Vec::new();
    let mut queue = VecDeque::new();

    for &root_pid in root_pids {
        if root_pid == 0 || root_pid == self_pid || visited.contains(&root_pid) {
            continue;
        }
        if entries
            .iter()
            .any(|e| e.pid == root_pid && matches_exe(&e.exe_name))
        {
            visited.insert(root_pid);
            ordered.push(root_pid);
            queue.push_back(root_pid);
        }
    }

    while let Some(parent_pid) = queue.pop_front() {
        for entry in entries {
            if entry.parent_pid == parent_pid
                && entry.pid != 0
                && entry.pid != self_pid
                && matches_exe(&entry.exe_name)
                && visited.insert(entry.pid)
            {
                ordered.push(entry.pid);
                queue.push_back(entry.pid);
            }
        }
    }
    ordered
}

/// Lists live Chromium-family descendant PIDs rooted at `root_pids` via `CreateToolhelp32Snapshot`.
pub fn find_chromium_descendants(root_pids: &[u32]) -> Vec<u32> {
    if root_pids.is_empty() {
        return Vec::new();
    }
    let Ok(entries) = list_processes() else {
        return Vec::new();
    };
    collect_descendant_pids_matching(
        &entries,
        root_pids,
        std::process::id(),
        is_chromium_exe_name,
    )
}

/// Verifies inside `entries` that `pid` is a live Chromium-family process and (when `root_pid`
/// is also alive as a Chromium root) belongs to `root_pid`'s descendant tree.
pub fn is_pid_chromium_descendant_in(
    entries: &[ProcessEntry],
    pid: u32,
    root_pid: Option<u32>,
    self_pid: u32,
) -> bool {
    if pid == 0 || pid == self_pid {
        return false;
    }
    let Some(entry) = entries.iter().find(|e| e.pid == pid) else {
        return false;
    };
    if !is_chromium_exe_name(&entry.exe_name) {
        return false;
    }
    if let Some(root) = root_pid.filter(|&r| r != 0)
        && entries
            .iter()
            .any(|e| e.pid == root && is_chromium_exe_name(&e.exe_name))
    {
        return collect_descendant_pids_matching(entries, &[root], self_pid, is_chromium_exe_name)
            .contains(&pid);
    }
    true
}

/// Verifies against live OS processes that `pid` is a Chromium-family process belonging to
/// `root_pid`'s descendant tree (when `root_pid` is alive), blocking reused-PID false positives.
pub fn is_pid_chromium_descendant(pid: u32, root_pid: Option<u32>) -> bool {
    let self_pid = std::process::id();
    if pid == 0 || pid == self_pid {
        return false;
    }
    let Ok(entries) = list_processes() else {
        return false;
    };
    is_pid_chromium_descendant_in(&entries, pid, root_pid, self_pid)
}

/// Gracefully requests shutdown (`WM_CLOSE`) before falling back to hard termination,
/// parameterized for deterministic unit testing across platforms.
#[cfg_attr(not(target_os = "windows"), allow(dead_code))]
pub(crate) fn graceful_close_or_terminate_with<FClose, FAlive, FTerminate, FSleep>(
    pids: &[u32],
    graceful_wait_ms: u64,
    poll_interval_ms: u64,
    mut send_close: FClose,
    mut is_alive: FAlive,
    mut terminate: FTerminate,
    mut sleep_fn: FSleep,
) -> usize
where
    FClose: FnMut(&[u32]),
    FAlive: FnMut(u32) -> bool,
    FTerminate: FnMut(u32),
    FSleep: FnMut(u64),
{
    let mut targets = Vec::new();
    for &pid in pids {
        if pid != 0 && !targets.contains(&pid) {
            targets.push(pid);
        }
    }
    if targets.is_empty() {
        return 0;
    }
    let initial_count = targets.len();
    send_close(&targets);

    let step_ms = poll_interval_ms.max(1);
    let mut elapsed_ms = 0u64;
    while elapsed_ms < graceful_wait_ms {
        sleep_fn(step_ms);
        elapsed_ms = elapsed_ms.saturating_add(step_ms);
        targets.retain(|&pid| is_alive(pid));
        if targets.is_empty() {
            return initial_count;
        }
    }

    for &pid in &targets {
        terminate(pid);
    }
    for _ in 0..4 {
        sleep_fn(step_ms);
        targets.retain(|&pid| is_alive(pid));
        if targets.is_empty() {
            break;
        }
    }
    initial_count
}

/// Sends `WM_CLOSE` to top-level windows of `pids` and polls `is_pid_alive` up to
/// `graceful_wait_ms` before falling back to `terminate_process_by_pid` on remaining stragglers.
#[cfg_attr(not(target_os = "windows"), allow(dead_code))]
pub fn graceful_close_or_terminate_pids(
    pids: &[u32],
    graceful_wait_ms: u64,
    exit_code: u32,
) -> usize {
    #[cfg(target_os = "windows")]
    {
        graceful_close_or_terminate_with(
            pids,
            graceful_wait_ms,
            100,
            |batch| {
                let _ = crate::win_native::shell::close_windows_for_pids(batch);
            },
            is_pid_alive,
            |pid| {
                let _ = terminate_process_by_pid(pid, exit_code);
            },
            |ms| std::thread::sleep(std::time::Duration::from_millis(ms)),
        )
    }
    #[cfg(not(target_os = "windows"))]
    {
        let _ = (pids, graceful_wait_ms, exit_code);
        0
    }
}

#[cfg(test)]
#[path = "process_tests.rs"]
mod tests;
