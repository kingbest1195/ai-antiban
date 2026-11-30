//! Native start times of the *main* process of AI desktop apps (ChatGPT / Claude / Cursor /
//! Antigravity) for "Startup Proof": did the app start after Zastava enabled protection?
//!
//! - macOS: `libproc` (`proc_listallpids` + `proc_pidpath` + `proc_pidinfo(PROC_PIDTBSDINFO)`),
//!   no `ps`/shell spawn. Only `<App>.app/Contents/MacOS/<App>` counts; Electron helpers
//!   (`Helper`, `Renderer`, `GPU`, `ShipIt`) live in nested bundles/other binaries and are ignored.
//! - Windows (Zero-LOLBin, Rule 11): `CreateToolhelp32Snapshot` + `OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION)`
//!   + `GetProcessTimes`; no powershell/wmic/tasklist. Electron children share the exe name, so the
//!     EARLIEST creation time per app is the main process.
//!
//! All values are epoch milliseconds, directly comparable with `diagnostics::StartupTimeline`.

/// `(short name, mac main executable, windows exe)`; also the canonical output order.
const AI_APPS: [(&str, &str, &str); 4] = [
    ("ChatGPT", "ChatGPT", "chatgpt.exe"),
    ("Claude", "Claude", "claude.exe"),
    ("Cursor", "Cursor", "cursor.exe"),
    ("Antigravity", "Antigravity", "antigravity.exe"),
];

/// Windows directories where a same-named binary is a CLI, not the desktop app (e.g. Claude Code).
const WINDOWS_CLI_DIRS: [&str; 4] = [".claude", ".local", "node_modules", "npm"];

/// Epoch-ms start of the main process of one running AI app.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AiAppStart {
    pub name: &'static str,
    pub started_at_ms: u64,
}

/// `(sec, usec)` since the Unix epoch (macOS `pbi_start_tvsec`/`pbi_start_tvusec`) -> epoch ms.
pub fn tv_to_epoch_ms(sec: u64, usec: u64) -> Option<u64> {
    if sec == 0 {
        return None;
    }
    sec.checked_mul(1000)?.checked_add(usec / 1000)
}

/// Windows `FILETIME` (100 ns ticks since 1601-01-01) -> epoch ms; `None` for zero/pre-1970 values.
pub fn filetime_to_epoch_ms(low: u32, high: u32) -> Option<u64> {
    const EPOCH_DIFF_MS: u64 = 11_644_473_600_000;
    let ticks = (u64::from(high) << 32) | u64::from(low);
    (ticks / 10_000)
        .checked_sub(EPOCH_DIFF_MS)
        .filter(|&ms| ms > 0)
}

/// Maps the full image path (or bare exe name) of a process to an AI app short name when it is the
/// app's MAIN process; Electron helpers, updaters and CLI tools of the same vendor return `None`.
pub fn classify_ai_main_image(image: &str) -> Option<&'static str> {
    let norm = image.trim().replace('\\', "/");
    let parts: Vec<&str> = norm.split('/').filter(|p| !p.is_empty()).collect();
    let file = *parts.last()?;

    // macOS: `<X>.app/Contents/MacOS/<X>`.
    if let [.., bundle, "Contents", "MacOS", exe] = parts.as_slice() {
        return AI_APPS
            .iter()
            .find(|(_, mac_exe, _)| exe == mac_exe && *bundle == format!("{mac_exe}.app"))
            .map(|(name, _, _)| *name);
    }

    // Windows: `<exe>` (any directory), except known CLI install locations.
    let lower = file.to_ascii_lowercase();
    let (name, _, _) = AI_APPS.iter().find(|(_, _, win_exe)| lower == *win_exe)?;
    let in_cli_dir = parts[..parts.len() - 1]
        .iter()
        .any(|d| WINDOWS_CLI_DIRS.iter().any(|c| d.eq_ignore_ascii_case(c)));
    (!in_cli_dir).then_some(*name)
}

/// Collapses raw `(image, start_ms)` samples into one earliest start per AI app (canonical order).
pub fn earliest_per_app<I>(samples: I) -> Vec<AiAppStart>
where
    I: IntoIterator<Item = (String, u64)>,
{
    let mut best: [Option<u64>; AI_APPS.len()] = [None; AI_APPS.len()];
    for (image, started) in samples {
        let Some(name) = classify_ai_main_image(&image) else {
            continue;
        };
        if let Some(idx) = AI_APPS.iter().position(|(n, _, _)| *n == name) {
            best[idx] = Some(best[idx].map_or(started, |cur| cur.min(started)));
        }
    }
    AI_APPS
        .iter()
        .zip(best)
        .filter_map(|((name, _, _), ms)| {
            ms.map(|started_at_ms| AiAppStart {
                name,
                started_at_ms,
            })
        })
        .collect()
}

/// Short app name (`"Claude"`) for a [`super::DetectedAiProcess`] label (`"Claude Desktop"`).
pub fn short_name_for_label(label: &str) -> Option<&'static str> {
    match label {
        "Claude Desktop" => Some("Claude"),
        "ChatGPT Desktop" => Some("ChatGPT"),
        "Cursor IDE" => Some("Cursor"),
        "Antigravity" => Some("Antigravity"),
        _ => None,
    }
}

/// Fills `started_at_ms` of detected `kind == "app"` entries from the real process start times.
#[cfg_attr(not(target_os = "macos"), allow(dead_code))]
pub(super) fn enrich_started_at(detected: &mut [super::DetectedAiProcess], starts: &[AiAppStart]) {
    for item in detected.iter_mut().filter(|d| d.kind == "app" && d.running) {
        item.started_at_ms = short_name_for_label(&item.name)
            .and_then(|short| starts.iter().find(|s| s.name == short))
            .map(|s| s.started_at_ms);
    }
}

/// Real OS start of a specific PID (epoch ms), or `None` if unavailable.
pub fn pid_start_ms(pid: u32) -> Option<u64> {
    if pid == 0 {
        return None;
    }
    #[cfg(target_os = "macos")]
    {
        mac::pid_start_ms(pid as core::ffi::c_int)
    }
    #[cfg(target_os = "windows")]
    {
        win::pid_start_ms(pid)
    }
    #[cfg(not(any(target_os = "macos", target_os = "windows")))]
    {
        let _ = pid;
        None
    }
}

/// Real OS start of the Zastava process itself (epoch ms), `None` if the OS refuses.
pub fn current_process_start_ms() -> Option<u64> {
    #[cfg(target_os = "macos")]
    {
        mac::pid_start_ms(std::process::id() as i32)
    }
    #[cfg(target_os = "windows")]
    {
        win::self_start_ms()
    }
    #[cfg(not(any(target_os = "macos", target_os = "windows")))]
    {
        None
    }
}

/// Running AI apps with the epoch-ms start of their main process (read-only OS probe).
pub fn running_ai_app_starts() -> Vec<AiAppStart> {
    #[cfg(target_os = "macos")]
    {
        earliest_per_app(mac::raw_samples())
    }
    #[cfg(target_os = "windows")]
    {
        earliest_per_app(win::raw_samples())
    }
    #[cfg(not(any(target_os = "macos", target_os = "windows")))]
    {
        Vec::new()
    }
}

#[cfg(target_os = "macos")]
mod mac {
    use super::{classify_ai_main_image, tv_to_epoch_ms};
    use core::ffi::{c_int, c_void};

    pub(super) fn pid_start_ms(pid: c_int) -> Option<u64> {
        // SAFETY: `proc_bsdinfo` is plain-old-data; all-zero is a valid value.
        let mut info: libc::proc_bsdinfo = unsafe { core::mem::zeroed() };
        let size = core::mem::size_of::<libc::proc_bsdinfo>() as c_int;
        // SAFETY: `info` is a writable buffer of exactly `size` bytes.
        let got = unsafe {
            libc::proc_pidinfo(
                pid,
                libc::PROC_PIDTBSDINFO,
                0,
                (&mut info as *mut libc::proc_bsdinfo).cast::<c_void>(),
                size,
            )
        };
        if got < size {
            return None;
        }
        tv_to_epoch_ms(info.pbi_start_tvsec, info.pbi_start_tvusec)
    }

    fn pid_image_path(pid: c_int) -> Option<String> {
        let mut buf = vec![0u8; libc::PROC_PIDPATHINFO_MAXSIZE as usize];
        // SAFETY: `buf` is writable for `buf.len()` bytes.
        let n =
            unsafe { libc::proc_pidpath(pid, buf.as_mut_ptr().cast::<c_void>(), buf.len() as u32) };
        (n > 0).then(|| String::from_utf8_lossy(&buf[..n as usize]).into_owned())
    }

    fn list_pids() -> Vec<c_int> {
        // SAFETY: a null buffer with size 0 only asks for the number of processes.
        let count = unsafe { libc::proc_listallpids(core::ptr::null_mut(), 0) };
        if count <= 0 {
            return Vec::new();
        }
        let mut pids = vec![0 as c_int; count as usize + 128];
        let bytes = (pids.len() * core::mem::size_of::<c_int>()) as c_int;
        // SAFETY: `pids` is writable for `bytes` bytes.
        let got = unsafe { libc::proc_listallpids(pids.as_mut_ptr().cast::<c_void>(), bytes) };
        pids.truncate(got.max(0) as usize);
        pids.retain(|&p| p > 0);
        pids
    }

    pub(super) fn raw_samples() -> Vec<(String, u64)> {
        list_pids()
            .into_iter()
            .filter_map(|pid| {
                let path = pid_image_path(pid)?;
                classify_ai_main_image(&path)?;
                Some((path, pid_start_ms(pid)?))
            })
            .collect()
    }
}

#[cfg(target_os = "windows")]
mod win {
    use super::{classify_ai_main_image, filetime_to_epoch_ms};
    use crate::win_native::process::{list_processes, query_process_image_path};
    use windows::Win32::Foundation::{CloseHandle, FILETIME, HANDLE};
    use windows::Win32::System::Threading::{
        GetCurrentProcess, GetProcessTimes, OpenProcess, PROCESS_QUERY_LIMITED_INFORMATION,
    };

    fn creation_ms(handle: HANDLE) -> Option<u64> {
        let mut created = FILETIME::default();
        let mut exit = FILETIME::default();
        let mut kernel = FILETIME::default();
        let mut user = FILETIME::default();
        // SAFETY: `handle` is a valid process handle with query rights; all out-params are valid.
        unsafe { GetProcessTimes(handle, &mut created, &mut exit, &mut kernel, &mut user) }.ok()?;
        filetime_to_epoch_ms(created.dwLowDateTime, created.dwHighDateTime)
    }

    pub(super) fn self_start_ms() -> Option<u64> {
        // SAFETY: `GetCurrentProcess` returns a pseudo-handle that needs no closing.
        creation_ms(unsafe { GetCurrentProcess() })
    }

    pub(super) fn pid_start_ms(pid: u32) -> Option<u64> {
        // SAFETY: opens the target with limited-query rights only.
        let handle = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, false, pid) }.ok()?;
        let ms = creation_ms(handle);
        // SAFETY: `handle` was opened above and is closed exactly once.
        unsafe {
            let _ = CloseHandle(handle);
        }
        ms
    }

    pub(super) fn raw_samples() -> Vec<(String, u64)> {
        let Ok(procs) = list_processes() else {
            return Vec::new();
        };
        procs
            .into_iter()
            .filter(|p| classify_ai_main_image(&p.exe_name).is_some())
            .filter_map(|p| {
                // Prefer the full image path (CLI-dir exclusion); fall back to the exe name.
                let image = query_process_image_path(p.pid).unwrap_or(p.exe_name);
                classify_ai_main_image(&image)?;
                Some((image, pid_start_ms(p.pid)?))
            })
            .collect()
    }
}

#[cfg(test)]
#[path = "proc_start_tests.rs"]
mod tests;
