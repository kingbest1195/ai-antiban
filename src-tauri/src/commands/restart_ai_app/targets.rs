use std::net::SocketAddr;
use std::path::{Path, PathBuf};

/// Exact canonical app names surfaced by `get_startup_proof` (`apps[].name`).
pub const SUPPORTED_AI_APPS: [&str; 5] = ["ChatGPT", "Claude", "Cursor", "Antigravity", "VSCode"];

const NO_PROXY: &str = "localhost,127.0.0.1,::1";

/// Validates `raw` (including `"Visual Studio Code"` / `"VS Code"` aliases) and returns the
/// canonical `&'static str` from [`SUPPORTED_AI_APPS`].
pub fn canonical_ai_app_name(raw: &str) -> Option<&'static str> {
    let trimmed = raw.trim();
    if let Some(found) = SUPPORTED_AI_APPS
        .iter()
        .copied()
        .find(|&name| name == trimmed)
    {
        return Some(found);
    }
    match trimmed {
        "Visual Studio Code" | "VS Code" => Some("VSCode"),
        _ => None,
    }
}

/// Maps Telegram Guard remote-restart app identifiers (`claude`, `cursor`, `codex`, `antigravity`)
/// to canonical desktop app names.
pub fn canonical_guard_restart_app(raw: &str) -> Option<&'static str> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "claude" => Some("Claude"),
        "cursor" => Some("Cursor"),
        "codex" => Some("Codex"),
        "antigravity" => Some("Antigravity"),
        _ => None,
    }
}

pub(crate) fn canonical_restart_app_internal(raw: &str) -> Option<&'static str> {
    canonical_ai_app_name(raw).or_else(|| (raw.trim() == "Codex").then_some("Codex"))
}

/// Returns the macOS `.app` bundle base name (without `.app`) for `app_name`.
pub fn macos_bundle_name(app_name: &str) -> &str {
    match canonical_ai_app_name(app_name).unwrap_or_else(|| app_name.trim()) {
        "VSCode" => "Visual Studio Code",
        other => other,
    }
}

/// Extracts `/.../AppName.app` from a macOS executable path inside `<Bundle>.app/Contents/`.
pub fn macos_bundle_root_from_path(path: &str, app_name: &str) -> Option<PathBuf> {
    let bundle_name = macos_bundle_name(app_name);
    let norm = path.trim().replace('\\', "/");
    let marker = format!("/{bundle_name}.app/Contents/");
    let idx = norm.find(&marker)?;
    let end = idx + 1 + bundle_name.len() + ".app".len();
    Some(PathBuf::from(&norm[..end]))
}

/// Returns `true` when `path` is a live app runtime binary inside `<Bundle>.app/Contents/`
/// (excluding `Contents/Resources/` tools such as `cua_node/bin/node_repl` or `app/bin/code`).
pub fn is_macos_bundle_runtime_path(path: &str, app_name: &str) -> bool {
    let bundle_name = macos_bundle_name(app_name);
    let norm = path.trim().replace('\\', "/");
    let marker = format!("/{bundle_name}.app/Contents/");
    let Some(idx) = norm.find(&marker) else {
        return false;
    };
    let rest = &norm[idx + marker.len()..];
    matches!(
        rest.split('/').next(),
        Some("MacOS" | "Frameworks" | "Helpers" | "Library" | "PlugIns" | "XPCServices")
    )
}

/// Returns `true` when `path` is the main executable `<Bundle>.app/Contents/MacOS/<exe>`.
pub fn is_macos_main_process_path(path: &str, app_name: &str) -> bool {
    let bundle_name = macos_bundle_name(app_name);
    let norm = path.trim().replace('\\', "/");
    let parts: Vec<&str> = norm.split('/').filter(|p| !p.is_empty()).collect();
    if let [.., bundle, "Contents", "MacOS", exe] = parts.as_slice() {
        *bundle == format!("{bundle_name}.app")
            && (bundle_name != "Visual Studio Code" || *exe == "Electron")
    } else {
        false
    }
}

/// Builds `open` arguments to relaunch `target` (or the macOS bundle name if unresolved).
pub fn macos_open_args(
    app_name: &str,
    launch_target: Option<&Path>,
    gateway: Option<SocketAddr>,
) -> Vec<String> {
    let canonical = canonical_ai_app_name(app_name).unwrap_or(app_name);
    let app_arg = launch_target
        .map(|p| p.to_string_lossy().into_owned())
        .unwrap_or_else(|| macos_bundle_name(canonical).to_string());
    let mut args = vec!["-a".to_string(), app_arg];
    if canonical == "Antigravity"
        && let Some(gw) = gateway
    {
        let url = format!("http://{gw}");
        args.extend([
            "--env".to_string(),
            format!("HTTPS_PROXY={url}"),
            "--env".to_string(),
            format!("HTTP_PROXY={url}"),
            "--env".to_string(),
            format!("NO_PROXY={NO_PROXY}"),
        ]);
    }
    args
}

fn join_win_segments(base: &str, segments: &[&str]) -> PathBuf {
    let trimmed = base.trim_end_matches(['\\', '/']);
    let mut joined = String::from(trimmed);
    for seg in segments {
        joined.push('\\');
        joined.push_str(seg);
    }
    PathBuf::from(joined)
}

/// Returns standard Windows install paths for `app_name` (VS Code user & system installers).
pub fn windows_standard_app_paths(
    app_name: &str,
    local_app_data: Option<&str>,
    program_files: Option<&str>,
    program_files_x86: Option<&str>,
) -> Vec<PathBuf> {
    let canonical = canonical_ai_app_name(app_name).unwrap_or(app_name);
    if canonical != "VSCode" {
        return Vec::new();
    }
    let mut out = Vec::new();
    if let Some(dir) = local_app_data.filter(|s| !s.trim().is_empty()) {
        out.push(join_win_segments(
            dir,
            &["Programs", "Microsoft VS Code", "Code.exe"],
        ));
    }
    if let Some(dir) = program_files.filter(|s| !s.trim().is_empty()) {
        out.push(join_win_segments(dir, &["Microsoft VS Code", "Code.exe"]));
    }
    if let Some(dir) = program_files_x86.filter(|s| !s.trim().is_empty()) {
        out.push(join_win_segments(dir, &["Microsoft VS Code", "Code.exe"]));
    }
    out
}

/// Resolves the Windows launch executable: prefers an existing `launch_target`, then falls back
/// to standard per-app install directories tested via `exists`.
pub fn resolve_windows_launch_target_with<F>(
    app_name: &str,
    launch_target: Option<&Path>,
    local_app_data: Option<&str>,
    program_files: Option<&str>,
    program_files_x86: Option<&str>,
    exists: F,
) -> Option<PathBuf>
where
    F: Fn(&Path) -> bool,
{
    if let Some(target) = launch_target
        && exists(target)
    {
        return Some(target.to_path_buf());
    }
    windows_standard_app_paths(app_name, local_app_data, program_files, program_files_x86)
        .into_iter()
        .find(|candidate| exists(candidate))
        .or_else(|| launch_target.map(Path::to_path_buf))
}

#[cfg_attr(not(target_os = "windows"), allow(dead_code))]
pub(crate) fn resolve_windows_launch_target(
    app_name: &str,
    launch_target: Option<&Path>,
) -> Option<PathBuf> {
    let local_app_data = std::env::var("LOCALAPPDATA").ok();
    let program_files = std::env::var("ProgramFiles").ok();
    let program_files_x86 = std::env::var("ProgramFiles(x86)").ok();
    resolve_windows_launch_target_with(
        app_name,
        launch_target,
        local_app_data.as_deref(),
        program_files.as_deref(),
        program_files_x86.as_deref(),
        |p| p.exists(),
    )
}
