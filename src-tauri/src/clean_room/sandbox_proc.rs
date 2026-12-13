//! Process discovery and clean lifecycle termination for Clean Room sandbox browsers.

use std::path::{Path, PathBuf};
#[cfg(not(target_os = "windows"))]
use std::process::{Command, Stdio};
#[cfg(not(target_os = "windows"))]
use std::time::{Duration, Instant};

use super::browser_sandbox::SandboxProcessRegistry;
use super::sandbox_prefs::read_sandbox_meta;
pub(crate) use crate::win_native::process::is_chromium_exe_name;
use crate::win_native::process::{ProcessEntry, collect_descendant_pids_matching};

const TERMINATE_WAIT_TIMEOUT_MS: u64 = 1500;
const EXIT_TERMINATE_WAIT_TIMEOUT_MS: u64 = 250;
#[cfg(not(target_os = "windows"))]
const TERMINATE_POLL_INTERVAL_MS: u64 = 50;

/// Checks whether a live process command line belongs to a Zastava Clean Room sandbox
/// browser for `profile_dir` (requiring both a Chromium-family binary and `--user-data-dir=`
/// matching the exact normalized `profile_dir` path with a strict trailing boundary).
pub fn is_sandbox_browser_cmdline(cmdline: &str, profile_dir: &Path) -> bool {
    let raw_dir = profile_dir.to_string_lossy();
    let dir = raw_dir.trim();
    if dir.is_empty() || cmdline.trim().is_empty() {
        return false;
    }
    let cmd_lower = cmdline.to_ascii_lowercase();
    if !is_chromium_exe_name(&cmd_lower) {
        return false;
    }

    #[cfg(target_os = "windows")]
    let (haystack, needle) = {
        let h = cmd_lower.replace('/', "\\");
        let n = dir.replace('/', "\\").to_ascii_lowercase();
        let n = n.trim_end_matches('\\').to_string();
        (h, n)
    };
    #[cfg(not(target_os = "windows"))]
    let (haystack, needle) = {
        let n = dir.trim_end_matches('/').to_string();
        (cmdline.to_string(), n)
    };

    if needle.is_empty() {
        return false;
    }

    let flag = "--user-data-dir=";
    let haystack_lower = haystack.to_ascii_lowercase();
    let mut search_from = 0usize;
    while let Some(rel_idx) = haystack_lower[search_from..].find(flag) {
        let after_flag_idx = search_from + rel_idx + flag.len();
        let rest = &haystack[after_flag_idx..];
        let (opened_quote, after_quote) = if let Some(r) = rest.strip_prefix('"') {
            (Some('"'), r)
        } else if let Some(r) = rest.strip_prefix('\'') {
            (Some('\''), r)
        } else {
            (None, rest)
        };
        if let Some(after_dir) = after_quote.strip_prefix(&needle) {
            let after_sep = if cfg!(target_os = "windows") {
                after_dir.strip_prefix('\\').unwrap_or(after_dir)
            } else {
                after_dir.strip_prefix('/').unwrap_or(after_dir)
            };
            let next_char = after_sep.chars().next();
            let valid_boundary = match opened_quote {
                Some(q) => next_char.is_none() || next_char == Some(q),
                None => {
                    next_char.is_none()
                        || next_char.is_some_and(|c| c.is_whitespace() || c == '"' || c == '\'')
                }
            };
            if valid_boundary {
                return true;
            }
        }
        search_from = after_flag_idx;
    }
    false
}

/// Parses `<pid> <command>` lines (from `ps -axo pid=,command=` or Windows CIM output)
/// and returns unique PIDs whose command line belongs to `profile_dir`.
pub fn parse_ps_pids_for_profile(ps_output: &str, profile_dir: &Path) -> Vec<u32> {
    let raw_dir = profile_dir.to_string_lossy();
    if raw_dir.trim().is_empty() {
        return Vec::new();
    }
    let self_pid = std::process::id();
    let mut pids = Vec::new();
    for line in ps_output.lines() {
        let trimmed = line.trim_start();
        let Some((pid_str, cmdline)) = trimmed.split_once(char::is_whitespace) else {
            continue;
        };
        let Ok(pid) = pid_str.trim().parse::<u32>() else {
            continue;
        };
        if pid == 0 || pid == self_pid {
            continue;
        }
        if is_sandbox_browser_cmdline(cmdline.trim(), profile_dir) && !pids.contains(&pid) {
            pids.push(pid);
        }
    }
    pids
}

/// Traverses `entries` from verified Chromium `root_pids`, collecting the root PIDs and all
/// Chromium-family descendant PIDs via `parent_pid` without reading process command lines.
pub fn collect_sandbox_descendants(
    entries: &[ProcessEntry],
    root_pids: &[u32],
    self_pid: u32,
) -> Vec<u32> {
    collect_descendant_pids_matching(entries, root_pids, self_pid, is_chromium_exe_name)
}

/// Scans live OS processes for any sandbox browser running with `profile_dir`.
pub fn find_sandbox_pids_for_profile(profile_dir: &Path) -> Vec<u32> {
    if !crate::sysproxy::os_effects_enabled() || profile_dir.to_string_lossy().trim().is_empty() {
        return Vec::new();
    }
    #[cfg(target_os = "windows")]
    {
        let Some(meta) = read_sandbox_meta(profile_dir).filter(|m| m.pid != 0) else {
            return Vec::new();
        };
        crate::win_native::process::find_chromium_descendants(&[meta.pid])
    }
    #[cfg(not(target_os = "windows"))]
    {
        let Ok(out) = Command::new("ps")
            .args(["-axo", "pid=,command="])
            .stdin(Stdio::null())
            .stderr(Stdio::null())
            .output()
        else {
            return Vec::new();
        };
        if !out.status.success() {
            return Vec::new();
        }
        parse_ps_pids_for_profile(&String::from_utf8_lossy(&out.stdout), profile_dir)
    }
}

#[cfg(not(target_os = "windows"))]
pub(super) fn read_process_cmdline(pid: u32) -> Option<String> {
    let out = Command::new("ps")
        .args(["-p", &pid.to_string(), "-o", "command="])
        .stdin(Stdio::null())
        .stderr(Stdio::null())
        .output()
        .ok()?;
    if !out.status.success() {
        return None;
    }
    let s = String::from_utf8_lossy(&out.stdout).trim().to_string();
    if s.is_empty() { None } else { Some(s) }
}

fn is_pid_alive_for_profile(pid: u32, profile_dir: &Path) -> bool {
    if pid == 0 || pid == std::process::id() {
        return false;
    }
    #[cfg(target_os = "windows")]
    {
        let root_pid = read_sandbox_meta(profile_dir)
            .map(|m| m.pid)
            .filter(|&p| p != 0);
        crate::win_native::process::is_pid_chromium_descendant(pid, root_pid)
    }
    #[cfg(not(target_os = "windows"))]
    {
        read_process_cmdline(pid)
            .is_some_and(|cmdline| is_sandbox_browser_cmdline(&cmdline, profile_dir))
    }
}

#[cfg(not(target_os = "windows"))]
fn is_pid_alive_fast(pid: u32) -> bool {
    pid != 0
        && Command::new("kill")
            .args(["-0", &pid.to_string()])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
            .is_ok_and(|s| s.success())
}

fn send_term_to_pid(pid: u32) {
    #[cfg(target_os = "windows")]
    {
        let _ = crate::win_native::shell::close_windows_for_pids(&[pid]);
    }
    #[cfg(not(target_os = "windows"))]
    {
        let _ = Command::new("kill")
            .args(["-TERM", &pid.to_string()])
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status();
    }
}

/// Terminates a previously launched sandbox browser PID if OS effects are enabled AND
/// the live process command line still matches `profile_dir` (preventing reused-PID kills).
pub fn terminate_sandbox_pid(pid: u32, profile_dir: &Path) {
    if pid == 0
        || !crate::sysproxy::os_effects_enabled()
        || !is_pid_alive_for_profile(pid, profile_dir)
    {
        return;
    }
    send_term_to_pid(pid);
}

#[cfg(target_os = "windows")]
fn wait_and_force_kill_live(live: Vec<u32>, timeout_ms: u64) {
    if live.is_empty() {
        return;
    }
    let _ = crate::win_native::process::graceful_close_or_terminate_pids(&live, timeout_ms, 1);
}

#[cfg(not(target_os = "windows"))]
fn wait_and_force_kill_live(mut live: Vec<u32>, timeout_ms: u64) {
    if live.is_empty() {
        return;
    }
    for &pid in &live {
        send_term_to_pid(pid);
    }
    let deadline = Instant::now() + Duration::from_millis(timeout_ms);
    while Instant::now() < deadline {
        let step = deadline
            .saturating_duration_since(Instant::now())
            .min(Duration::from_millis(TERMINATE_POLL_INTERVAL_MS));
        if step.is_zero() {
            break;
        }
        std::thread::sleep(step);
        live.retain(|&pid| is_pid_alive_fast(pid));
        if live.is_empty() {
            return;
        }
    }
    for &pid in &live {
        let _ = Command::new("kill")
            .args(["-KILL", &pid.to_string()])
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status();
    }
    if timeout_ms >= 500 {
        std::thread::sleep(Duration::from_millis(TERMINATE_POLL_INTERVAL_MS));
    }
}

fn collect_profile_pids(profile_dir: &Path, tracked_pid: Option<u32>) -> Vec<u32> {
    let mut pids = Vec::new();
    if let Some(pid) = tracked_pid.filter(|&p| p != 0) {
        pids.push(pid);
    }
    if let Some(meta) = read_sandbox_meta(profile_dir)
        && meta.pid != 0
        && !pids.contains(&meta.pid)
    {
        pids.push(meta.pid);
    }
    for pid in find_sandbox_pids_for_profile(profile_dir) {
        if !pids.contains(&pid) {
            pids.push(pid);
        }
    }
    #[cfg(target_os = "windows")]
    if !pids.is_empty() {
        for desc in crate::win_native::process::find_chromium_descendants(&pids) {
            if !pids.contains(&desc) {
                pids.push(desc);
            }
        }
    }
    pids
}

fn terminate_pids_and_wait(pids: &[u32], profile_dir: &Path, timeout_ms: u64) -> usize {
    if pids.is_empty() || !crate::sysproxy::os_effects_enabled() {
        return 0;
    }
    let live: Vec<u32> = pids
        .iter()
        .copied()
        .filter(|&pid| is_pid_alive_for_profile(pid, profile_dir))
        .collect();
    let count = live.len();
    wait_and_force_kill_live(live, timeout_ms);
    count
}

fn discover_sandbox_profile_dirs(app_data_dir: &Path) -> Vec<(PathBuf, Option<u32>)> {
    let Ok(entries) = std::fs::read_dir(app_data_dir.join("clean-profiles")) else {
        return Vec::new();
    };
    entries
        .flatten()
        .filter_map(|entry| {
            let p = entry.path();
            if !p.is_dir() {
                return None;
            }
            let pid = read_sandbox_meta(&p).map(|m| m.pid).filter(|&id| id != 0);
            Some((p, pid))
        })
        .collect()
}

fn persisted_sandbox_targets(app_data_dir: Option<&Path>) -> Vec<(u32, PathBuf)> {
    let Some(data_dir) = app_data_dir else {
        return Vec::new();
    };
    discover_sandbox_profile_dirs(data_dir)
        .into_iter()
        .filter_map(|(p, pid)| pid.map(|id| (id, p)))
        .collect()
}

/// Injectable seam for enumerating `<app_data_dir>/clean-profiles/*` and terminating each
/// sandbox profile during `--cleanup` / uninstall.
pub fn terminate_orphaned_sandboxes_with<F>(app_data_dir: &Path, mut terminate_profile: F) -> usize
where
    F: FnMut(&Path, Option<u32>) -> usize,
{
    let mut total = 0usize;
    for (profile_dir, tracked_pid) in discover_sandbox_profile_dirs(app_data_dir) {
        total += terminate_profile(&profile_dir, tracked_pid);
    }
    total
}

/// Terminates any orphaned Clean Room sandbox browser processes under
/// `<app_data_dir>/clean-profiles/*` (used by `--cleanup` during uninstall).
pub fn terminate_orphaned_sandboxes_in(app_data_dir: &Path) -> usize {
    if !crate::sysproxy::os_effects_enabled() {
        return 0;
    }
    terminate_orphaned_sandboxes_with(app_data_dir, |profile_dir, tracked_pid| {
        if cfg!(target_os = "windows") && tracked_pid.is_none() {
            return 0;
        }
        let pids = collect_profile_pids(profile_dir, tracked_pid);
        terminate_pids_and_wait(&pids, profile_dir, TERMINATE_WAIT_TIMEOUT_MS)
    })
}

/// Terminates ALL live sandbox browser processes for `profile_id` / `profile_dir`
/// (from in-memory registry, persisted `.zastava-sandbox.json`, AND live OS process scan),
/// waiting up to 1500ms with `SIGKILL` / `TerminateProcess` fallback.
pub fn terminate_sandbox_for_profile(
    registry: &SandboxProcessRegistry,
    profile_dir: &Path,
    profile_id: &str,
) {
    let tracked = registry.remove(profile_id).map(|p| p.pid);
    let pids = collect_profile_pids(profile_dir, tracked);
    let _ = terminate_pids_and_wait(&pids, profile_dir, TERMINATE_WAIT_TIMEOUT_MS);
    let derived_dir = profile_dir.parent().and_then(|p| p.parent());
    if let Some(dir) = super::win_tz_sandbox::resolve_app_data_dir(derived_dir) {
        let _ = super::win_tz_sandbox::release_sandbox_windows_tz(&dir, profile_id);
    }
}

/// Terminates all tracked sandbox browser processes across `registry` (and any persisted
/// `.zastava-sandbox.json` under `app_data_dir/clean-profiles/`) on app shutdown/upgrade.
pub fn terminate_all_sandboxes(registry: &SandboxProcessRegistry, app_data_dir: Option<&Path>) {
    let tracked = registry.drain_all();
    if !crate::sysproxy::os_effects_enabled() {
        return;
    }
    for (profile_id, proc_info) in tracked {
        let profile_dir = app_data_dir
            .map(|d| d.join("clean-profiles").join(&profile_id))
            .unwrap_or_default();
        if !profile_dir.as_os_str().is_empty() {
            let pids = collect_profile_pids(&profile_dir, Some(proc_info.pid));
            let _ = terminate_pids_and_wait(&pids, &profile_dir, TERMINATE_WAIT_TIMEOUT_MS);
        }
    }
    if let Some(dir) = app_data_dir {
        let _ = terminate_orphaned_sandboxes_in(dir);
    }
    if let Some(dir) = super::win_tz_sandbox::resolve_app_data_dir(app_data_dir) {
        let _ = super::win_tz_sandbox::release_all_sandbox_windows_tz(&dir);
    }
}

/// Bounded (`<= 250ms`) app-exit termination of tracked and persisted sandbox browser PIDs.
pub fn terminate_all_sandboxes_on_exit(
    registry: &SandboxProcessRegistry,
    app_data_dir: Option<&Path>,
) {
    let tracked = registry.drain_all();
    if !crate::sysproxy::os_effects_enabled() {
        return;
    }

    let mut targets: Vec<(u32, PathBuf)> = Vec::new();
    for (profile_id, proc_info) in tracked {
        if proc_info.pid == 0 {
            continue;
        }
        let profile_dir = app_data_dir
            .map(|d| d.join("clean-profiles").join(&profile_id))
            .unwrap_or_default();
        if !profile_dir.as_os_str().is_empty() && !targets.iter().any(|(p, _)| *p == proc_info.pid)
        {
            targets.push((proc_info.pid, profile_dir));
        }
    }
    for (pid, p) in persisted_sandbox_targets(app_data_dir) {
        if !targets.iter().any(|(existing, _)| *existing == pid) {
            targets.push((pid, p));
        }
    }
    if !targets.is_empty() {
        let live: Vec<u32> = std::thread::scope(|s| {
            let handles: Vec<_> = targets
                .iter()
                .map(|(pid, dir)| {
                    let pid = *pid;
                    s.spawn(move || is_pid_alive_for_profile(pid, dir).then_some(pid))
                })
                .collect();
            handles
                .into_iter()
                .filter_map(|h| h.join().ok().flatten())
                .collect()
        });
        wait_and_force_kill_live(live, EXIT_TERMINATE_WAIT_TIMEOUT_MS);
    }
    if let Some(dir) = super::win_tz_sandbox::resolve_app_data_dir(app_data_dir) {
        let _ = super::win_tz_sandbox::release_all_sandbox_windows_tz(&dir);
    }
}

/// Checks OS liveness for a tracked sandbox PID without spawning `ps`, `sfltool`, or any LOLBin.
pub fn is_sandbox_pid_alive(pid: u32) -> bool {
    if pid == 0 || pid == std::process::id() {
        return false;
    }
    #[cfg(target_os = "windows")]
    {
        crate::win_native::process::is_pid_alive(pid)
    }
    #[cfg(unix)]
    {
        let Ok(pid_t) = libc::pid_t::try_from(pid) else {
            return false;
        };
        if pid_t <= 0 {
            return false;
        }
        let mut status: libc::c_int = 0;
        // SAFETY: `waitpid` with `WNOHANG` on validated positive `pid_t` is non-blocking and writes only to stack `status`.
        let w = unsafe { libc::waitpid(pid_t, &mut status, libc::WNOHANG) };
        if w == pid_t {
            return false;
        }
        if w == 0 {
            return true;
        }
        // SAFETY: `kill(pid_t, 0)` with validated positive `pid_t` only probes process existence without delivering a signal.
        let rc = unsafe { libc::kill(pid_t, 0) };
        if rc == 0 {
            true
        } else {
            std::io::Error::last_os_error().raw_os_error() == Some(libc::EPERM)
        }
    }
    #[cfg(not(any(target_os = "windows", unix)))]
    {
        false
    }
}
