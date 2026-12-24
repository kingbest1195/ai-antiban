//! Native start times of the *main* process of AI desktop apps (ChatGPT / Claude / Codex /
//! Cursor / Antigravity / VSCode) for "Startup Proof": did the app start after Zastava enabled protection?
//!
//! - macOS: `libproc` (`proc_listallpids` + `proc_pidpath` + `proc_pidinfo(PROC_PIDTBSDINFO)`),
//!   no `ps`/shell spawn. Only `<App>.app/Contents/MacOS/<Exe>` counts (e.g.
//!   `Visual Studio Code.app/Contents/MacOS/Electron` for VS Code); Electron helpers
//!   (`Helper`, `Renderer`, `GPU`, `ShipIt`) live in nested bundles/other binaries and are ignored.
//! - Windows (Zero-LOLBin, Rule 11): `CreateToolhelp32Snapshot`, `OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION)`,
//!   `GetProcessTimes`, `QueryFullProcessImageNameW`, and Parent-PID tree classification via
//!   `PROCESSENTRY32W.th32ParentProcessID` (no `NtQueryInformationProcess`, no `GetProcAddress`,
//!   no powershell/wmic/tasklist). Electron child/worker/extension-host processes whose
//!   `parent_pid` belongs to another running process of the same AI app exe are filtered out,
//!   and the EARLIEST creation time per app wins as the main process.
//!
//! All values are epoch milliseconds, directly comparable with `diagnostics::StartupTimeline`.

/// Descriptor of one supported AI desktop app for process start probing.
struct AiAppSpec {
    name: &'static str,
    mac_bundles: &'static [&'static str],
    win_exe: &'static str,
}

const fn app_spec(
    name: &'static str,
    mac_bundles: &'static [&'static str],
    win_exe: &'static str,
) -> AiAppSpec {
    AiAppSpec {
        name,
        mac_bundles,
        win_exe,
    }
}

/// Supported AI desktop apps in canonical output order.
const AI_APPS: [AiAppSpec; 6] = [
    app_spec("ChatGPT", &["chatgpt.app"], "chatgpt.exe"),
    app_spec("Claude", &["claude.app"], "claude.exe"),
    app_spec("Codex", &["codex.app"], "codex.exe"),
    app_spec("Cursor", &["cursor.app"], "cursor.exe"),
    app_spec("Antigravity", &["antigravity.app"], "antigravity.exe"),
    app_spec(
        "VSCode",
        &[
            "visual studio code.app",
            "visual studio code - insiders.app",
            "vscodium.app",
        ],
        "code.exe",
    ),
];

/// Path markers where a same-named binary is a CLI/helper, not the desktop app.
const CLI_INSTALL_MARKERS: [&str; 15] = [
    "/.claude/",
    "/.codex/",
    "/.local/",
    "/node_modules/",
    "/npm/",
    "/nodejs/",
    "/nvm/",
    "/fnm/",
    "/bun/",
    "/cargo/",
    "/scoop/",
    "/homebrew/",
    "/usr/local/bin/",
    "/codex-cli/",
    "/codex_cli/",
];

const WINDOWS_CLI_DIRS: [&str; 12] = [
    ".claude",
    ".codex",
    ".local",
    "node_modules",
    "npm",
    "nodejs",
    "nvm",
    "fnm",
    "bun",
    "cargo",
    "scoop",
    "homebrew",
];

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
    if norm.is_empty() {
        return None;
    }
    let norm_lower = norm.to_ascii_lowercase();
    let parts: Vec<&str> = norm.split('/').filter(|p| !p.is_empty()).collect();
    let file = *parts.last()?;
    let lower = file.to_ascii_lowercase();

    // macOS: `<Bundle>.app/Contents/MacOS/<Exe>`, ignoring nested helper/framework bundles.
    if let [prefix @ .., bundle, "Contents", "MacOS", _exe] = parts.as_slice() {
        let nested = prefix.iter().any(|seg| {
            matches!(
                seg.to_ascii_lowercase().as_str(),
                "frameworks" | "helpers" | "plugins" | "library"
            )
        });
        if nested {
            return None;
        }
        let bundle_lower = bundle.to_ascii_lowercase();
        return AI_APPS
            .iter()
            .find(|app| app.mac_bundles.contains(&bundle_lower.as_str()))
            .map(|app| app.name);
    }
    if norm_lower.contains(".app/contents/") {
        return None;
    }

    let in_cli_dir = CLI_INSTALL_MARKERS.iter().any(|m| norm_lower.contains(m))
        || parts[..parts.len() - 1]
            .iter()
            .any(|d| WINDOWS_CLI_DIRS.iter().any(|c| d.eq_ignore_ascii_case(c)));
    if in_cli_dir {
        return None;
    }

    // Windows MSIX Codex Desktop path vs CLI (consistent with running_apps.rs).
    if (norm_lower.contains("windowsapps/openai.codex_")
        || norm_lower.contains("openai.codex_")
        || norm_lower.contains("codex desktop")
        || norm_lower.contains("codex-desktop"))
        && (lower == "codex.exe" || file == "Codex")
    {
        return Some("Codex");
    }

    // Desktop AI apps & IDEs on Windows: lowercase `codex.exe` outside Codex Desktop/MSIX is CLI.
    if lower == "codex.exe" {
        return (file.starts_with('C')).then_some("Codex");
    }

    AI_APPS
        .iter()
        .find(|app| lower == app.win_exe)
        .map(|app| app.name)
}

/// Classification result for a Windows AI app process via Parent-PID tree inspection.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WindowsAiProcMatch {
    pub app_name: &'static str,
    pub pid: u32,
    pub parent_pid: u32,
    pub image: String,
    pub is_main: bool,
}

/// Classifies Windows `(pid, parent_pid, image_or_exe)` entries using Parent-PID tree inspection:
/// an AI app process is a child/helper iff its `parent_pid` belongs to another running process
/// of the same AI app (`parent_pid != pid`), otherwise it is a main process.
pub fn classify_windows_process_tree<I>(entries: I) -> Vec<WindowsAiProcMatch>
where
    I: IntoIterator<Item = (u32, u32, String)>,
{
    use std::collections::{HashMap, HashSet};

    let mut candidates: Vec<(&'static str, u32, u32, String)> = Vec::new();
    let mut pids_by_app: HashMap<&'static str, HashSet<u32>> = HashMap::new();
    for (pid, parent_pid, image) in entries {
        if pid == 0 {
            continue;
        }
        let Some(app_name) = classify_ai_main_image(&image) else {
            continue;
        };
        pids_by_app.entry(app_name).or_default().insert(pid);
        candidates.push((app_name, pid, parent_pid, image));
    }
    candidates
        .into_iter()
        .map(|(app_name, pid, parent_pid, image)| {
            let has_same_app_parent = parent_pid != 0
                && parent_pid != pid
                && pids_by_app
                    .get(app_name)
                    .is_some_and(|pids| pids.contains(&parent_pid));
            WindowsAiProcMatch {
                app_name,
                pid,
                parent_pid,
                image,
                is_main: !has_same_app_parent,
            }
        })
        .collect()
}

/// Collapses Windows `(pid, parent_pid, image, start_ms)` samples into one earliest start per
/// main AI app process using Parent-PID tree classification.
pub fn earliest_windows_tree_per_app<I>(samples: I) -> Vec<AiAppStart>
where
    I: IntoIterator<Item = (u32, u32, String, u64)>,
{
    use std::collections::HashMap;

    let items: Vec<_> = samples.into_iter().collect();
    let mut starts_by_pid: HashMap<u32, u64> = HashMap::with_capacity(items.len());
    let tree = classify_windows_process_tree(items.into_iter().map(|(pid, ppid, img, ms)| {
        starts_by_pid.insert(pid, ms);
        (pid, ppid, img)
    }));
    earliest_per_app(tree.into_iter().filter_map(|m| {
        m.is_main
            .then(|| starts_by_pid.get(&m.pid).copied().map(|ms| (m.image, ms)))
            .flatten()
    }))
}

/// Returns `true` when a Windows Electron command line belongs to a child/worker/extension-host
/// process (`--type=renderer`, `--type=gpu-process`, `--type=utility`, `--type=extensionHost`,
/// `--ms-enable-electron-run-as-node`, etc.) rather than the main desktop window process.
pub fn is_electron_child_cmdline(cmdline: &str) -> bool {
    cmdline.split_whitespace().any(|token| {
        let arg = token.trim_matches('"');
        arg.starts_with("--type=") || arg.eq_ignore_ascii_case("--ms-enable-electron-run-as-node")
    })
}

/// Classifies a Windows process candidate from its image path and optional command line,
/// rejecting Electron child/worker/extension-host processes.
pub fn classify_windows_main_process(image: &str, cmdline: Option<&str>) -> Option<&'static str> {
    let name = classify_ai_main_image(image)?;
    if cmdline.is_some_and(is_electron_child_cmdline) {
        return None;
    }
    Some(name)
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
        if let Some(idx) = AI_APPS.iter().position(|app| app.name == name) {
            best[idx] = Some(best[idx].map_or(started, |cur| cur.min(started)));
        }
    }
    AI_APPS
        .iter()
        .zip(best)
        .filter_map(|(app, ms)| {
            ms.map(|started_at_ms| AiAppStart {
                name: app.name,
                started_at_ms,
            })
        })
        .collect()
}

/// Collapses Windows `(image, cmdline, start_ms)` samples into one earliest start per main process.
pub fn earliest_windows_per_app<I>(samples: I) -> Vec<AiAppStart>
where
    I: IntoIterator<Item = (String, Option<String>, u64)>,
{
    earliest_per_app(samples.into_iter().filter_map(|(image, cmdline, ms)| {
        classify_windows_main_process(&image, cmdline.as_deref()).map(|_| (image, ms))
    }))
}

/// Short app name (`"Claude"`) for a [`super::DetectedAiProcess`] label (`"Claude Desktop"`).
pub fn short_name_for_label(label: &str) -> Option<&'static str> {
    match label {
        "Claude Desktop" => Some("Claude"),
        "ChatGPT Desktop" => Some("ChatGPT"),
        "Codex" | "Codex Desktop" => Some("Codex"),
        "Cursor IDE" => Some("Cursor"),
        "Antigravity" => Some("Antigravity"),
        "VSCode" | "VS Code" | "Visual Studio Code" => Some("VSCode"),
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
    use super::{classify_ai_main_image, classify_windows_process_tree, filetime_to_epoch_ms};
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
        let candidates = procs
            .into_iter()
            .filter(|p| p.pid != 0 && classify_ai_main_image(&p.exe_name).is_some())
            .map(|p| {
                // Prefer the full image path (CLI-dir exclusion); fall back to the exe name.
                let image = query_process_image_path(p.pid).unwrap_or(p.exe_name);
                (p.pid, p.parent_pid, image)
            });
        classify_windows_process_tree(candidates)
            .into_iter()
            .filter(|m| m.is_main)
            .filter_map(|m| Some((m.image, pid_start_ms(m.pid)?)))
            .collect()
    }
}

#[cfg(test)]
#[path = "proc_start_tests.rs"]
mod tests;
