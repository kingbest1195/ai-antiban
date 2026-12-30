//! Unified cached native process scan for active apps, IDEs, browsers, and terminals.
//!
//! - macOS: in-process `libproc` (`proc_listallpids` + `proc_pidpath` + `proc_pidinfo(PROC_PIDTBSDINFO)`),
//!   zero `ps` subprocess spawns.
//! - Windows (Zero-LOLBin, Rule 11): `win_native::process::list_processes()` (`CreateToolhelp32Snapshot`)
//!   + `query_process_image_path` ONLY for ambiguous names (`claude.exe`, `codex.exe`, `code.exe`,
//!     `browser.exe`) + `query_process_start_ms` (`OpenProcess` + `GetProcessTimes`) for matched processes.
//! - Other OS: returns an empty snapshot cleanly.

use super::types::{CoverageStatus, Os, TERMINAL_REOPEN_HINT, steps, steps_of};
use crate::state::CliMode;
use std::collections::HashMap;

/// A single running process sample returned by a [`ProcessScanner`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RunningProcessSample {
    pub pid: u32,
    pub exe_path: String,
    pub started_at_ms: Option<u64>,
}

/// Aggregated running state for one canonical `KNOWN_IDS` entry.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct RunningAppSummary {
    pub running: bool,
    pub earliest_started_at_ms: Option<u64>,
}

/// Injectable process scanner seam so tests can feed deterministic snapshots on any OS.
pub trait ProcessScanner: Send + Sync {
    fn scan(&self, os: Os) -> Vec<RunningProcessSample>;
}

impl<F> ProcessScanner for F
where
    F: Fn(Os) -> Vec<RunningProcessSample> + Send + Sync,
{
    fn scan(&self, os: Os) -> Vec<RunningProcessSample> {
        self(os)
    }
}

/// Production native process scanner (respects `os_effects_enabled()`).
pub struct NativeProcessScanner;

impl ProcessScanner for NativeProcessScanner {
    fn scan(&self, os: Os) -> Vec<RunningProcessSample> {
        if !crate::sysproxy::os_effects_enabled() {
            return Vec::new();
        }
        scan_running_processes_native(os)
    }
}

fn classify_mac_bundle(bundle_lower: &str) -> Option<&'static str> {
    match bundle_lower {
        "terminal.app" => Some("terminal"),
        "iterm.app" | "iterm2.app" => Some("iterm2"),
        "warp.app" => Some("warp"),
        "ghostty.app" => Some("ghostty"),
        "alacritty.app" => Some("alacritty"),
        "kitty.app" => Some("kitty"),
        "wezterm.app" => Some("wezterm"),
        "claude.app" => Some("claude-desktop"),
        "chatgpt.app" => Some("chatgpt-desktop"),
        "codex.app" => Some("codex-desktop"),
        "antigravity.app" => Some("antigravity"),
        "cursor.app" => Some("cursor"),
        "visual studio code.app" | "visual studio code - insiders.app" | "vscodium.app" => {
            Some("vscode")
        }
        "windsurf.app" => Some("windsurf"),
        "safari.app" | "arc.app" | "comet.app" | "dia.app" | "chatgpt atlas.app"
        | "waterfox.app" | "chromium.app" => Some("browsers"),
        b if b.starts_with("google chrome")
            || b.starts_with("firefox")
            || b.starts_with("brave browser")
            || b.starts_with("microsoft edge")
            || b.starts_with("opera")
            || b.starts_with("vivaldi")
            || b.starts_with("zen")
            || b.starts_with("yandex") =>
        {
            Some("browsers")
        }
        b if [
            "intellij idea",
            "pycharm",
            "webstorm",
            "datagrip",
            "clion",
            "rider",
            "goland",
            "rubymine",
            "phpstorm",
            "fleet",
            "appcode",
            "android studio",
        ]
        .iter()
        .any(|jb| b.starts_with(jb)) =>
        {
            Some("jetbrains")
        }
        _ => None,
    }
}

fn is_cli_install_path(norm_lower: &str) -> bool {
    [
        "/.claude/",
        "/.codex/",
        "/.local/bin/",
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
    ]
    .iter()
    .any(|m| norm_lower.contains(m))
}

/// Maps a process executable path or name to a canonical `KNOWN_IDS` identifier.
///
/// Handles macOS `.app/Contents/MacOS/...` bundles (ignoring nested helper/framework bundles),
/// Windows executable paths/names, and terminal consoles accurately without substring false positives.
pub fn classify_running_process(exe_path: &str) -> Option<&'static str> {
    let trimmed = exe_path.trim();
    if trimmed.is_empty() {
        return None;
    }
    let norm = trimmed.replace('\\', "/");
    let norm_lower = norm.to_ascii_lowercase();
    let parts: Vec<&str> = norm.split('/').filter(|p| !p.is_empty()).collect();
    let basename = *parts.last()?;
    let base_lower = basename.to_ascii_lowercase();

    // macOS app bundle main binary: `<App>.app/Contents/MacOS/<Exe>`.
    // Ignore nested helper/framework bundles so only the main app process is matched.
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
        return classify_mac_bundle(&bundle.to_ascii_lowercase());
    }
    if norm_lower.contains(".app/contents/") {
        return None;
    }

    // Windows MSIX Codex Desktop path vs CLI.
    if norm_lower.contains("windowsapps/openai.codex_")
        || norm_lower.contains("openai.codex_")
        || norm_lower.contains("codex desktop")
        || norm_lower.contains("codex-desktop")
    {
        return Some("codex-desktop");
    }

    // Terminals / Consoles.
    match base_lower.as_str() {
        "windowsterminal.exe" | "wt.exe" => return Some("windows-terminal"),
        "wezterm-gui.exe" | "wezterm-gui" => return Some("wezterm"),
        "alacritty.exe" | "alacritty" => return Some("alacritty"),
        "kitty" => return Some("kitty"),
        "ghostty" => return Some("ghostty"),
        _ => {}
    }

    // Desktop AI apps & IDEs (Windows / bare executable names).
    if base_lower == "claude.exe" || basename == "Claude" {
        return Some(if is_cli_install_path(&norm_lower) {
            "claude-code"
        } else {
            "claude-desktop"
        });
    }
    if base_lower == "claude-code" || base_lower == "claude-code.exe" {
        return Some("claude-code");
    }
    if basename == "Codex.exe" || basename == "Codex" {
        return Some(if is_cli_install_path(&norm_lower) {
            "codex-cli"
        } else {
            "codex-desktop"
        });
    }
    if base_lower == "codex.exe" || base_lower == "codex" {
        return Some("codex-cli");
    }
    if base_lower == "chatgpt.exe" || basename == "ChatGPT" {
        return Some("chatgpt-desktop");
    }
    if base_lower == "antigravity.exe" || basename == "Antigravity" {
        return Some("antigravity");
    }
    if base_lower == "cursor.exe" || basename == "Cursor" {
        return Some("cursor");
    }
    if base_lower == "code.exe"
        || base_lower == "vscodium.exe"
        || base_lower == "code - insiders.exe"
    {
        return Some("vscode");
    }
    if base_lower == "windsurf.exe" || basename == "Windsurf" {
        return Some("windsurf");
    }
    if base_lower == "gemini" || base_lower == "gemini.exe" || base_lower == "gemini-cli" {
        return Some("gemini-cli");
    }
    if base_lower == "opencode" || base_lower == "opencode.exe" {
        return Some("opencode");
    }

    // JetBrains on Windows / Linux.
    let stem = base_lower.trim_end_matches(".exe");
    let stem_no_arch = stem.trim_end_matches("64");
    if matches!(
        stem_no_arch,
        "idea"
            | "pycharm"
            | "webstorm"
            | "datagrip"
            | "clion"
            | "rider"
            | "goland"
            | "rubymine"
            | "phpstorm"
            | "fleet"
            | "studio"
    ) {
        return Some("jetbrains");
    }

    // Browsers (Windows / bare exe names).
    if base_lower == "browser.exe" {
        return norm_lower.contains("yandex").then_some("browsers");
    }
    if matches!(
        base_lower.as_str(),
        "chrome.exe"
            | "msedge.exe"
            | "firefox.exe"
            | "brave.exe"
            | "opera.exe"
            | "vivaldi.exe"
            | "arc.exe"
            | "comet.exe"
            | "dia.exe"
            | "zen.exe"
            | "waterfox.exe"
            | "yandex.exe"
            | "chatgpt atlas.exe"
            | "atlas.exe"
            | "google-chrome"
            | "chromium"
            | "firefox"
    ) {
        return Some("browsers");
    }

    None
}

/// Summarizes raw process samples into a map keyed by canonical `KNOWN_IDS` ID.
pub fn summarize_running_processes(
    samples: &[RunningProcessSample],
) -> HashMap<&'static str, RunningAppSummary> {
    let mut out: HashMap<&'static str, RunningAppSummary> = HashMap::new();
    for sample in samples {
        let Some(id) = classify_running_process(&sample.exe_path) else {
            continue;
        };
        let entry = out.entry(id).or_default();
        entry.running = true;
        if let Some(started) = sample.started_at_ms {
            entry.earliest_started_at_ms = Some(
                entry
                    .earliest_started_at_ms
                    .map_or(started, |cur| cur.min(started)),
            );
        }
    }
    out
}

/// Computes coverage status, steps, detail, and reopen hint for a `terminal`-category app.
pub(super) fn terminal_fact(
    cli_protection_enabled: bool,
    cli_mode: CliMode,
    running: bool,
    earliest_started_at_ms: Option<u64>,
    cli_enabled_at_ms: Option<u64>,
) -> (CoverageStatus, Vec<String>, String, Option<String>) {
    if !cli_protection_enabled {
        return (
            CoverageStatus::Off,
            steps_of(&[steps::ENABLE_PROTECTION]),
            "Защита CLI не включена".to_string(),
            None,
        );
    }
    if cli_mode == CliMode::AiOnly {
        return (
            CoverageStatus::Off,
            steps_of(&[steps::SET_ENV_PROXY]),
            "Режим «Только ИИ-клиенты и IDE»: терминал не настроен (переключите на «Весь терминал» в Настройках)".to_string(),
            None,
        );
    }
    let needs_reopen = running
        && matches!(
            (earliest_started_at_ms, cli_enabled_at_ms),
            (Some(started), Some(enabled_at)) if started < enabled_at
        );
    if needs_reopen {
        return (
            CoverageStatus::Off,
            steps_of(&[steps::REOPEN_TERMINAL]),
            "Терминал открыт до включения защиты CLI: переоткройте окно".to_string(),
            Some(TERMINAL_REOPEN_HINT.to_string()),
        );
    }
    let detail = if running {
        "Защита терминала активна".to_string()
    } else {
        "Защита терминала включена (действует в новых терминалах)".to_string()
    };
    (CoverageStatus::Configured, Vec::new(), detail, None)
}

/// Native OS process scan (zero subprocesses).
pub fn scan_running_processes_native(os: Os) -> Vec<RunningProcessSample> {
    match os {
        Os::Macos => {
            #[cfg(target_os = "macos")]
            {
                mac::scan()
            }
            #[cfg(not(target_os = "macos"))]
            {
                Vec::new()
            }
        }
        Os::Windows => {
            #[cfg(target_os = "windows")]
            {
                win::scan()
            }
            #[cfg(not(target_os = "windows"))]
            {
                Vec::new()
            }
        }
        Os::Linux => Vec::new(),
    }
}

#[cfg(target_os = "macos")]
mod mac {
    use super::{RunningProcessSample, classify_running_process};
    use core::ffi::{c_int, c_void};

    fn tv_to_epoch_ms(sec: u64, usec: u64) -> Option<u64> {
        if sec == 0 {
            return None;
        }
        sec.checked_mul(1000)?.checked_add(usec / 1000)
    }

    fn pid_start_ms(pid: c_int) -> Option<u64> {
        let mut info: libc::proc_bsdinfo = unsafe { core::mem::zeroed() };
        let size = core::mem::size_of::<libc::proc_bsdinfo>() as c_int;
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

    pub(super) fn pid_image_path(pid: c_int) -> Option<String> {
        let mut buf = vec![0u8; libc::PROC_PIDPATHINFO_MAXSIZE as usize];
        let n =
            unsafe { libc::proc_pidpath(pid, buf.as_mut_ptr().cast::<c_void>(), buf.len() as u32) };
        if n <= 0 {
            return None;
        }
        let len = (n as usize).min(buf.len());
        let slice = &buf[..len];
        let nul_end = slice.iter().position(|&b| b == 0).unwrap_or(slice.len());
        let path = String::from_utf8_lossy(&slice[..nul_end]).into_owned();
        (!path.is_empty()).then_some(path)
    }

    fn list_pids() -> Vec<c_int> {
        let count = unsafe { libc::proc_listallpids(core::ptr::null_mut(), 0) };
        if count <= 0 {
            return Vec::new();
        }
        let mut pids = vec![0 as c_int; count as usize + 128];
        let bytes = (pids.len() * core::mem::size_of::<c_int>()) as c_int;
        let got = unsafe { libc::proc_listallpids(pids.as_mut_ptr().cast::<c_void>(), bytes) };
        pids.truncate((got.max(0) as usize).min(pids.len()));
        pids.retain(|&p| p > 0);
        pids
    }

    pub(super) fn scan() -> Vec<RunningProcessSample> {
        list_pids()
            .into_iter()
            .filter_map(|pid| {
                let exe_path = pid_image_path(pid)?;
                classify_running_process(&exe_path)?;
                Some(RunningProcessSample {
                    pid: pid as u32,
                    exe_path,
                    started_at_ms: pid_start_ms(pid),
                })
            })
            .collect()
    }
}

#[cfg(target_os = "macos")]
pub(super) fn mac_pid_image_path(pid: u32) -> Option<String> {
    mac::pid_image_path(pid as libc::c_int)
}

#[cfg(target_os = "windows")]
mod win {
    use super::{RunningProcessSample, classify_running_process};
    use crate::win_native::process::{
        list_processes, query_process_image_path, query_process_start_ms,
    };

    fn is_ambiguous_exe(exe_name: &str) -> bool {
        let base = crate::win_native::extract_exe_basename(exe_name);
        base.eq_ignore_ascii_case("claude.exe")
            || base.eq_ignore_ascii_case("codex.exe")
            || base.eq_ignore_ascii_case("code.exe")
            || base.eq_ignore_ascii_case("browser.exe")
    }

    pub(super) fn scan() -> Vec<RunningProcessSample> {
        let Ok(entries) = list_processes() else {
            return Vec::new();
        };
        entries
            .into_iter()
            .filter_map(|p| {
                if p.pid == 0 {
                    return None;
                }
                let ambiguous = is_ambiguous_exe(&p.exe_name);
                if !ambiguous && classify_running_process(&p.exe_name).is_none() {
                    return None;
                }
                let exe_path = if ambiguous {
                    query_process_image_path(p.pid).unwrap_or(p.exe_name)
                } else {
                    p.exe_name
                };
                classify_running_process(&exe_path)?;
                Some(RunningProcessSample {
                    pid: p.pid,
                    exe_path,
                    started_at_ms: query_process_start_ms(p.pid).ok(),
                })
            })
            .collect()
    }
}
