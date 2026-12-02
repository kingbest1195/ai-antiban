//! Native Win32 process enumeration, image path, graceful close, and termination.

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
    use windows::Win32::Foundation::{CloseHandle, HANDLE, MAX_PATH, STILL_ACTIVE, WAIT_TIMEOUT};
    use windows::Win32::System::Diagnostics::ToolHelp::{
        CreateToolhelp32Snapshot, PROCESSENTRY32W, Process32FirstW, Process32NextW,
        TH32CS_SNAPPROCESS,
    };
    use windows::Win32::System::Threading::{
        GetExitCodeProcess, OpenProcess, PROCESS_NAME_WIN32, PROCESS_QUERY_LIMITED_INFORMATION,
        PROCESS_SYNCHRONIZE, PROCESS_TERMINATE, QueryFullProcessImageNameW, TerminateProcess,
        WaitForSingleObject,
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
mod tests {
    use super::*;
    use std::cell::{Cell, RefCell};
    use std::collections::HashSet;

    #[test]
    fn graceful_close_skips_terminate_when_windows_exit_on_wm_close() {
        let live: RefCell<HashSet<u32>> = RefCell::new([101, 102].into_iter().collect());
        let events: RefCell<Vec<String>> = RefCell::new(Vec::new());
        let polls = Cell::new(0usize);
        let closed = graceful_close_or_terminate_with(
            &[0, 101, 102, 101],
            1200,
            100,
            |batch| events.borrow_mut().push(format!("wm_close:{batch:?}")),
            |pid| live.borrow().contains(&pid),
            |pid| events.borrow_mut().push(format!("terminate:{pid}")),
            |_| {
                let next = polls.get() + 1;
                polls.set(next);
                if next == 2 {
                    live.borrow_mut().clear();
                }
            },
        );
        assert_eq!(closed, 2);
        assert_eq!(polls.get(), 2);
        assert_eq!(*events.borrow(), vec!["wm_close:[101, 102]"]);
    }

    #[test]
    fn graceful_close_falls_back_to_terminate_only_for_stubborn_pids() {
        let live: RefCell<HashSet<u32>> = RefCell::new([201, 202].into_iter().collect());
        let events: RefCell<Vec<String>> = RefCell::new(Vec::new());
        let polls = Cell::new(0usize);
        let closed = graceful_close_or_terminate_with(
            &[201, 202],
            500,
            100,
            |batch| events.borrow_mut().push(format!("wm_close:{batch:?}")),
            |pid| live.borrow().contains(&pid),
            |pid| {
                events.borrow_mut().push(format!("terminate:{pid}"));
                live.borrow_mut().remove(&pid);
            },
            |_| {
                let next = polls.get() + 1;
                polls.set(next);
                if next == 1 {
                    live.borrow_mut().remove(&201);
                }
            },
        );
        assert_eq!(closed, 2);
        assert_eq!(
            *events.borrow(),
            vec!["wm_close:[201, 202]", "terminate:202"]
        );
    }
}
