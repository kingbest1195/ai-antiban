use super::types::{CODEX_MSIX_BYPASS_DETAIL, CoverageStatus, steps, steps_of};
use crate::sysproxy::FileCtx;
use std::path::PathBuf;

fn env_dir(name: &str) -> Option<PathBuf> {
    std::env::var_os(name).map(PathBuf::from)
}

fn msix_package_roots(ctx: &FileCtx) -> Vec<PathBuf> {
    let mut dirs = Vec::new();
    let mut push_local = |local: PathBuf| {
        dirs.push(local.join("Packages"));
        dirs.push(local.join("Microsoft").join("WindowsApps"));
    };
    #[cfg(test)]
    push_local(ctx.local_appdata.clone());
    if let Some(local) = env_dir("LOCALAPPDATA") {
        push_local(local);
    }
    push_local(ctx.home.join("AppData").join("Local"));
    if let Some(pf) = env_dir("ProgramFiles") {
        dirs.push(pf.join("WindowsApps"));
    }
    if let Some(pf64) = env_dir("ProgramW6432") {
        dirs.push(pf64.join("WindowsApps"));
    }
    dirs.push(ctx.home.join("Program Files").join("WindowsApps"));
    dirs
}

/// Returns `true` when an MSIX package directory or WindowsApps alias matching `prefix` exists
/// under `%LOCALAPPDATA%\Packages\`, `%LOCALAPPDATA%\Microsoft\WindowsApps\`, or `WindowsApps`.
pub(super) fn has_msix_package(ctx: &FileCtx, prefix: &str) -> bool {
    let prefix_lower = prefix.to_ascii_lowercase();
    for root in msix_package_roots(ctx) {
        for child in ctx.fs.list_dir(&root) {
            let Some(name) = child.file_name().and_then(|n| n.to_str()) else {
                continue;
            };
            if name.to_ascii_lowercase().starts_with(&prefix_lower) {
                return true;
            }
        }
    }
    false
}

/// Fact for Codex Desktop (MSIX): WinINet PAC alone never covers its native backend, so without
/// live gateway traffic it always stays `Off` with actionable system-VPN / alternative guidance.
pub(super) fn codex_desktop_app_fact() -> (CoverageStatus, Vec<String>, String) {
    (
        CoverageStatus::Off,
        steps_of(&[steps::CODEX_MSIX_SYSTEM_VPN]),
        CODEX_MSIX_BYPASS_DETAIL.to_string(),
    )
}

/// Does a `ps -axo comm=` listing show a running Codex Desktop process (not lowercase `codex` CLI)?
pub(super) fn listing_has_codex_desktop(text: &str) -> bool {
    text.lines().any(|line| {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            return false;
        }
        let lower = trimmed.to_ascii_lowercase();
        if lower.contains("openai.codex_") {
            return true;
        }
        let basename = trimmed.rsplit(['/', '\\']).next().unwrap_or(trimmed).trim();
        basename == "Codex.exe" || basename == "Codex"
    })
}

/// Checks native Win32 `ProcessEntry` list for Codex Desktop (`Codex.exe` or `OpenAI.Codex_*`).
pub(super) fn entries_have_codex_desktop(
    entries: &[crate::win_native::process::ProcessEntry],
) -> bool {
    entries.iter().any(|p| {
        let name = p.exe_name.trim();
        name == "Codex.exe" || name.to_ascii_lowercase().contains("openai.codex_")
    })
}
