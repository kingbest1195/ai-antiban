#[cfg(target_os = "linux")]
use crate::auditor::antigravity_cleaner::is_linux_antigravity_process;
#[cfg(target_os = "macos")]
use crate::auditor::antigravity_cleaner::is_macos_antigravity_process;
#[cfg(target_os = "windows")]
use crate::auditor::antigravity_cleaner::is_windows_antigravity_process;
use crate::auditor::geo_matrix::ProviderId;

/// Returns `true` only when a Windows executable path belongs to Claude Desktop,
/// rejecting native Claude Code CLI (`claude.exe`) paths and bare unqualified names.
pub fn is_windows_claude_desktop_exe(executable_path: &str) -> bool {
    let normalized = executable_path
        .trim()
        .replace('\\', "/")
        .to_ascii_lowercase();
    if !normalized.ends_with("/claude.exe") {
        return false;
    }
    const CLI_EXCLUSIONS: &[&str] = &[
        "/.local/bin/",
        "/.claude/",
        "/npm/",
        "/nodejs/",
        "/scoop/",
        "/cargo/",
        "/claude-code/",
        "/claude_code/",
        "/nvm/",
        "/volta/",
        "/fnm/",
    ];
    if CLI_EXCLUSIONS.iter().any(|m| normalized.contains(m)) {
        return false;
    }
    const DESKTOP_MARKERS: &[&str] = &[
        "/windowsapps/claude_",
        "/anthropicclaude/",
        "/claude desktop/",
        "/claude-desktop/",
        "/program files/claude/",
        "/program files (x86)/claude/",
        "/appdata/local/programs/claude/",
    ];
    DESKTOP_MARKERS.iter().any(|m| normalized.contains(m))
}

/// Parses `PID|ExecutablePath` lines and returns only verified Windows Claude Desktop PIDs.
pub fn filter_windows_claude_desktop_pids(process_lines: &str) -> Vec<u32> {
    let mut pids: Vec<u32> = process_lines
        .lines()
        .filter_map(|line| {
            let (pid_raw, exe_path) = line.trim().split_once('|')?;
            let pid = pid_raw.trim().parse::<u32>().ok()?;
            (pid > 0 && is_windows_claude_desktop_exe(exe_path)).then_some(pid)
        })
        .collect();
    pids.sort_unstable();
    pids.dedup();
    pids
}

/// Returns `true` when a macOS process command line belongs to the Claude Desktop app bundle.
pub fn is_macos_claude_desktop_cmd(command_line: &str) -> bool {
    let lower = command_line.trim().to_ascii_lowercase();
    lower.contains("claude.app/contents/macos/claude")
        || lower.contains("claude.app/contents/frameworks/claude helper")
}

/// Soft-closes the running desktop client for `provider` (strictly respecting `os_effects_enabled()`).
pub fn soft_close_ai_client(provider: ProviderId) -> usize {
    if !crate::sysproxy::os_effects_enabled() {
        return 0;
    }
    match provider {
        ProviderId::Gemini | ProviderId::Antigravity => 0,
        ProviderId::Anthropic => soft_close_claude_desktop(),
        ProviderId::Openai => soft_close_chatgpt_desktop(),
    }
}

/// Soft-closes Antigravity Electron & hung `language_server` processes natively without touching
/// unrelated VS Code / Cursor / Windsurf processes or LOLBins.
pub fn soft_close_antigravity() -> usize {
    if !crate::sysproxy::os_effects_enabled() {
        return 0;
    }
    soft_close_antigravity_impl()
}

#[cfg(target_os = "windows")]
fn query_windows_claude_desktop_pids() -> Vec<u32> {
    let Ok(entries) = crate::win_native::process::list_processes() else {
        return Vec::new();
    };
    let mut pids: Vec<u32> = entries
        .into_iter()
        .filter(|p| p.pid > 0 && p.exe_name.eq_ignore_ascii_case("claude.exe"))
        .filter_map(|p| {
            let exe_path = crate::win_native::process::query_process_image_path(p.pid).ok()?;
            is_windows_claude_desktop_exe(&exe_path).then_some(p.pid)
        })
        .collect();
    pids.sort_unstable();
    pids.dedup();
    pids
}

#[cfg(target_os = "windows")]
fn terminate_windows_pids_and_wait<F: Fn() -> Vec<u32>>(query_pids: F) -> usize {
    let initial = query_pids();
    if initial.is_empty() {
        return 0;
    }
    crate::win_native::process::graceful_close_or_terminate_pids(&initial, 1200, 1)
}

#[cfg(target_os = "windows")]
fn soft_close_claude_desktop() -> usize {
    terminate_windows_pids_and_wait(query_windows_claude_desktop_pids)
}

#[cfg(target_os = "windows")]
fn soft_close_chatgpt_desktop() -> usize {
    terminate_windows_pids_and_wait(|| {
        crate::win_native::process::find_pids_by_exe_name("ChatGPT.exe").unwrap_or_default()
    })
}

#[cfg(target_os = "windows")]
fn soft_close_antigravity_impl() -> usize {
    terminate_windows_pids_and_wait(|| {
        let Ok(entries) = crate::win_native::process::list_processes() else {
            return Vec::new();
        };
        entries
            .into_iter()
            .filter(|p| p.pid > 0)
            .filter(|p| {
                crate::win_native::process::query_process_image_path(p.pid)
                    .map(|path| is_windows_antigravity_process(&p.exe_name, &path))
                    .unwrap_or_else(|_| p.exe_name.eq_ignore_ascii_case("antigravity.exe"))
            })
            .map(|p| p.pid)
            .collect()
    })
}

#[cfg(any(target_os = "macos", target_os = "linux"))]
fn ps_pid_commands() -> Vec<(String, String)> {
    let Ok(out) = crate::sysproxy::silent_command("ps")
        .args(["-axo", "pid=,command="])
        .output()
    else {
        return Vec::new();
    };
    if !out.status.success() {
        return Vec::new();
    }
    String::from_utf8_lossy(&out.stdout)
        .lines()
        .filter_map(|line| {
            let (pid, cmd) = line.trim().split_once(char::is_whitespace)?;
            Some((pid.trim().to_string(), cmd.to_string()))
        })
        .collect()
}

#[cfg(any(target_os = "macos", target_os = "linux"))]
fn poll_until_empty<F: Fn() -> Vec<String>>(iters: usize, query: F) -> Vec<String> {
    for _ in 0..iters {
        std::thread::sleep(std::time::Duration::from_millis(100));
        let rem = query();
        if rem.is_empty() {
            return rem;
        }
    }
    query()
}

#[cfg(target_os = "macos")]
fn collect_macos_desktop_pids(app: &str) -> Vec<String> {
    ps_pid_commands()
        .into_iter()
        .filter_map(|(pid, cmd)| {
            let matched = match app {
                "Claude" => is_macos_claude_desktop_cmd(&cmd),
                "ChatGPT" => cmd
                    .to_ascii_lowercase()
                    .contains("chatgpt.app/contents/macos/chatgpt"),
                "Antigravity" => is_macos_antigravity_process(&cmd),
                _ => false,
            };
            matched.then_some(pid)
        })
        .collect()
}

#[cfg(target_os = "macos")]
fn soft_close_macos_app(app: &str) -> usize {
    let initial = collect_macos_desktop_pids(app);
    if initial.is_empty() {
        return 0;
    }
    let script = format!("tell application \"{app}\" to quit");
    let _ = crate::sysproxy::silent_command("osascript")
        .args(["-e", &script])
        .output();
    let rem = poll_until_empty(8, || collect_macos_desktop_pids(app));
    if !rem.is_empty() {
        let _ = crate::sysproxy::silent_command("kill")
            .arg("-TERM")
            .args(&rem)
            .output();
        if app == "Antigravity" {
            let hung = poll_until_empty(4, || collect_macos_desktop_pids(app));
            if !hung.is_empty() {
                let _ = crate::sysproxy::silent_command("kill")
                    .arg("-KILL")
                    .args(&hung)
                    .output();
            }
        }
    }
    initial.len()
}

#[cfg(target_os = "macos")]
fn soft_close_claude_desktop() -> usize {
    soft_close_macos_app("Claude")
}

#[cfg(target_os = "macos")]
fn soft_close_chatgpt_desktop() -> usize {
    soft_close_macos_app("ChatGPT")
}

#[cfg(target_os = "macos")]
fn soft_close_antigravity_impl() -> usize {
    soft_close_macos_app("Antigravity")
}

#[cfg(target_os = "linux")]
fn collect_linux_antigravity_pids() -> Vec<String> {
    ps_pid_commands()
        .into_iter()
        .filter_map(|(pid, cmd)| is_linux_antigravity_process(&cmd).then_some(pid))
        .collect()
}

#[cfg(target_os = "linux")]
fn soft_close_antigravity_impl() -> usize {
    let initial = collect_linux_antigravity_pids();
    if initial.is_empty() {
        return 0;
    }
    let _ = crate::sysproxy::silent_command("kill")
        .arg("-TERM")
        .args(&initial)
        .output();
    let hung = poll_until_empty(4, collect_linux_antigravity_pids);
    if !hung.is_empty() {
        let _ = crate::sysproxy::silent_command("kill")
            .arg("-KILL")
            .args(&hung)
            .output();
    }
    initial.len()
}

#[cfg(not(any(target_os = "macos", target_os = "windows")))]
fn soft_close_claude_desktop() -> usize {
    0
}

#[cfg(not(any(target_os = "macos", target_os = "windows")))]
fn soft_close_chatgpt_desktop() -> usize {
    0
}

#[cfg(not(any(target_os = "macos", target_os = "windows", target_os = "linux")))]
fn soft_close_antigravity_impl() -> usize {
    0
}
