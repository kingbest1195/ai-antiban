//! Safe Antigravity Electron & CLI session cleaner and 1-click Reanimator with backup.
//! Strictly preserves `User/settings.json`, `User/globalStorage/state.vscdb`, `User/workspaceStorage`,
//! `extensions/`, `projects/`, `GEMINI.md`, `*.md`, `mcp_config.json`, `mcp.json`, `.rules`, `rules/`, `skills/`, `agents/`.

use std::fs;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};

use crate::auditor::cache_cleaner::{CleanResult, push_unique, soft_close_antigravity};
use crate::auditor::geo_matrix::ProviderId;

pub(crate) const ANTIGRAVITY_CLI_AUTH_ALLOWLIST: &[&str] = &[
    "oauth_creds.json",
    "google_accounts.json",
    "oauth_tokens.json",
    "auth_cache.json",
    "auth-cache.json",
    "token_cache.json",
    "session_cache.json",
    "mcp_oauth_tokens.json",
    "mcp-oauth-tokens.json",
    "auth_cache",
    "auth-cache",
    "oauth_cache",
];
const ANTIGRAVITY_CLI_REGION_EXTRA: &[&str] = &[
    "installation_id",
    "region_cache.json",
    "country_cache.json",
    "user_info.json",
    "code_assist_cache.json",
];
const ANTIGRAVITY_ELECTRON_AUTH_TARGETS: &[&str] = &[
    "Cookies",
    "Cookies-journal",
    "Local Storage",
    "Session Storage",
    "Partitions",
    "Network/Cookies",
    "Network/Cookies-journal",
    "Network/Network Persistent State",
    "Network/TransportSecurity",
    "Network/Trust Tokens",
    "Network/Trust Tokens-journal",
    "SharedStorage",
    "SharedStorage-wal",
    "DIPS",
    "DIPS-wal",
    "DIPS-shm",
    "Trust Tokens",
    "Trust Tokens-journal",
];
const ANTIGRAVITY_ELECTRON_REGION_EXTRA: &[&str] = &[
    "Local State",
    "TransportSecurity",
    "Network/Reporting and Nel",
    "Network/Reporting and Nel-journal",
    "Cache",
    "Code Cache",
    "GPUCache",
    "ant-device-registry.json",
    "ccd-ids.json",
    "dispatch-footprint-census.json",
];
const LOCK_FILENAMES: &[&str] = &[
    "SingletonLock",
    "SingletonCookie",
    "SingletonSocket",
    "lockfile",
    ".lock",
    "antigravity.lock",
    "language_server.lock",
];

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AntigravityArtifactsScan {
    pub found_dirs: usize,
    pub locks: Vec<String>,
    pub region_caches: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AntigravityReanimateResult {
    pub success: bool,
    pub message: String,
    pub terminated_count: usize,
    pub terminated_processes: Vec<String>,
    pub cleaned_locks: Vec<String>,
    pub cleaned_caches: Vec<String>,
    pub files_removed: usize,
    pub bytes_freed: u64,
    pub locked_targets: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub backup_path: Option<String>,
    pub preserved_sections: Vec<String>,
}

pub fn is_windows_antigravity_process(exe_name: &str, image_path: &str) -> bool {
    let exe = exe_name.trim().to_ascii_lowercase();
    let path = image_path.trim().replace('\\', "/").to_ascii_lowercase();
    if [
        "/microsoft vs code/",
        "/vs code/",
        "/vscode/",
        "/cursor/",
        "/windsurf/",
    ]
    .iter()
    .any(|m| path.contains(m))
    {
        return false;
    }
    if exe == "antigravity.exe" {
        return path.is_empty() || path.contains("antigravity");
    }
    exe.starts_with("language_server")
        && (path.contains("/antigravity/")
            || path.contains("/.antigravity/")
            || path.contains("/.gemini/antigravity"))
}

pub fn is_macos_antigravity_process(command_line: &str) -> bool {
    let lower = command_line.trim().to_ascii_lowercase();
    if [
        "visual studio code.app",
        "/code.app/",
        "cursor.app",
        "windsurf.app",
    ]
    .iter()
    .any(|m| lower.contains(m))
    {
        return false;
    }
    lower.contains("antigravity.app/contents/macos/antigravity")
        || lower.contains("antigravity.app/contents/frameworks/antigravity helper")
        || (lower.contains("language_server")
            && (lower.contains("antigravity.app/contents/")
                || lower.contains("/.antigravity/")
                || lower.contains("/.gemini/antigravity")
                || lower.contains("--app_data_dir antigravity")))
}

pub fn is_linux_antigravity_process(command_line: &str) -> bool {
    let lower = command_line.trim().to_ascii_lowercase();
    if ["/vscode/", "/code/", "/cursor/", "/windsurf/"]
        .iter()
        .any(|m| lower.contains(m))
    {
        return false;
    }
    (lower.contains("/antigravity") && !lower.contains("zastava"))
        || (lower.contains("language_server")
            && (lower.contains("/.antigravity/")
                || lower.contains("/.gemini/antigravity")
                || lower.contains("/antigravity/")))
}

pub fn detect_running_antigravity_process_labels() -> Vec<String> {
    if !crate::sysproxy::os_effects_enabled() {
        return Vec::new();
    }
    let mut labels = Vec::new();
    let mut push_lbl = |is_ls: bool| {
        push_unique(
            &mut labels,
            (if is_ls {
                "language_server (Antigravity)"
            } else {
                "Antigravity (Electron)"
            })
            .into(),
        )
    };
    #[cfg(target_os = "windows")]
    if let Ok(entries) = crate::win_native::process::list_processes() {
        for p in entries.into_iter().filter(|p| p.pid > 0) {
            if let Ok(path) = crate::win_native::process::query_process_image_path(p.pid)
                && is_windows_antigravity_process(&p.exe_name, &path)
            {
                push_lbl(
                    p.exe_name
                        .to_ascii_lowercase()
                        .starts_with("language_server"),
                );
            }
        }
    }
    #[cfg(any(target_os = "macos", target_os = "linux"))]
    if let Ok(out) = crate::sysproxy::silent_command("ps")
        .args(["-axo", "command="])
        .output()
        && out.status.success()
    {
        for cmd in String::from_utf8_lossy(&out.stdout).lines() {
            let ok = if cfg!(target_os = "macos") {
                is_macos_antigravity_process(cmd)
            } else {
                is_linux_antigravity_process(cmd)
            };
            if ok {
                push_lbl(cmd.to_ascii_lowercase().contains("language_server"));
            }
        }
    }
    labels
}

pub fn default_preserved_sections() -> Vec<String> {
    [
        "User/settings.json",
        "User/globalStorage/state.vscdb",
        "extensions",
        "projects",
        "GEMINI.md",
        "MCP",
        "mcp_config.json",
        "mcp.json",
        ".rules",
        "rules",
        "skills",
    ]
    .into_iter()
    .map(str::to_string)
    .collect()
}

pub fn is_antigravity_preserved(path: &Path) -> bool {
    for comp in path.components() {
        if let Some(s) = comp.as_os_str().to_str()
            && matches!(
                s.to_ascii_lowercase().as_str(),
                "user"
                    | "extensions"
                    | "projects"
                    | "rules"
                    | ".rules"
                    | "skills"
                    | "agents"
                    | "workspacestorage"
                    | "globalstorage"
            )
        {
            return true;
        }
    }
    let Some(name) = path.file_name().and_then(|n| n.to_str()) else {
        return true;
    };
    let lower = name.to_ascii_lowercase();
    lower == "gemini.md"
        || lower.ends_with(".md")
        || lower == "settings.json"
        || lower == "keybindings.json"
        || lower == "mcp.json"
        || lower == "mcp_config.json"
        || lower == ".rules"
        || lower.ends_with(".rules")
        || lower.starts_with("state.vscdb")
}

fn is_lock_file_name(name: &str) -> bool {
    let l = name.to_ascii_lowercase();
    matches!(
        l.as_str(),
        "singletonlock"
            | "singletoncookie"
            | "singletonsocket"
            | "lockfile"
            | ".lock"
            | "antigravity.lock"
            | "language_server.lock"
    ) || l.ends_with(".lock")
        || l.starts_with("singleton")
}

pub fn resolve_antigravity_electron_dirs_for_platform(
    os: &str,
    home: Option<&Path>,
    appdata: Option<&Path>,
    xdg_config: Option<&Path>,
) -> Vec<PathBuf> {
    let mut dirs = Vec::new();
    let mut push = |p: PathBuf| {
        if !dirs.contains(&p) {
            dirs.push(p)
        }
    };
    match os {
        "macos" => {
            if let Some(h) = home {
                push(h.join("Library/Application Support/Antigravity"));
            }
        }
        "windows" => {
            if let Some(r) = appdata {
                push(r.join("Antigravity"));
            }
            if let Some(h) = home {
                push(h.join("AppData/Roaming/Antigravity"));
            }
        }
        _ => {
            if let Some(c) = xdg_config {
                push(c.join("Antigravity"));
            }
            if let Some(h) = home {
                push(h.join(".config/Antigravity"));
            }
        }
    }
    dirs
}

pub fn resolve_antigravity_electron_dirs() -> Vec<PathBuf> {
    let home = crate::auditor::claude_exporter::get_home_dir();
    let os = if cfg!(target_os = "macos") {
        "macos"
    } else if cfg!(target_os = "windows") {
        "windows"
    } else {
        "linux"
    };
    resolve_antigravity_electron_dirs_for_platform(
        os,
        home.as_deref(),
        std::env::var_os("APPDATA").map(PathBuf::from).as_deref(),
        std::env::var_os("XDG_CONFIG_HOME")
            .map(PathBuf::from)
            .as_deref(),
    )
}

/// Resolves CLI (`~/.gemini`, `~/.gemini/antigravity*`, `~/.antigravity`) and Electron dirs under `home`.
pub fn resolve_antigravity_scan_dirs_in_home(
    home: &Path,
    appdata: Option<&Path>,
    xdg_config: Option<&Path>,
) -> (Vec<PathBuf>, Vec<PathBuf>) {
    let (mut cli, mut el) = (Vec::new(), Vec::new());
    let push_path = |list: &mut Vec<PathBuf>, p: PathBuf| {
        if !list.contains(&p) {
            list.push(p)
        }
    };
    let dot_gemini = home.join(".gemini");
    push_path(&mut cli, dot_gemini.clone());
    if let Ok(entries) = fs::read_dir(&dot_gemini) {
        for e in entries.flatten() {
            if e.file_name()
                .to_string_lossy()
                .to_ascii_lowercase()
                .starts_with("antigravity")
                && e.file_type().is_ok_and(|t| t.is_dir())
            {
                push_path(&mut cli, e.path());
            }
        }
    }
    push_path(&mut cli, home.join(".antigravity"));
    for rel in [
        ".config/antigravity",
        ".config/Antigravity",
        "Library/Application Support/Antigravity",
        "AppData/Roaming/Antigravity",
    ] {
        push_path(&mut el, home.join(rel));
    }
    if let Some(r) = appdata {
        push_path(&mut el, r.join("Antigravity"));
    }
    if let Some(x) = xdg_config {
        push_path(&mut el, x.join("Antigravity"));
        push_path(&mut el, x.join("antigravity"));
    }
    (cli, el)
}

fn ensure_private_dir(dir: &Path) -> std::io::Result<()> {
    fs::create_dir_all(dir)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(dir, fs::Permissions::from_mode(0o700));
    }
    Ok(())
}

fn backup_file(src: &Path, dst: &Path) -> std::io::Result<()> {
    if let Some(p) = dst.parent() {
        ensure_private_dir(p)?;
    }
    fs::copy(src, dst)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(dst, fs::Permissions::from_mode(0o600));
    }
    Ok(())
}

struct CleanCtx<'a> {
    backup_root: &'a Path,
    backup_prefix: &'a str,
    backup_dir: Option<PathBuf>,
    cleaned_targets: Vec<String>,
    cleaned_locks: Vec<String>,
    locked_targets: Vec<String>,
    files_removed: usize,
    bytes_freed: u64,
}

impl<'a> CleanCtx<'a> {
    fn new(backup_root: &'a Path, backup_prefix: &'a str) -> Self {
        Self {
            backup_root,
            backup_prefix,
            backup_dir: None,
            cleaned_targets: Vec::new(),
            cleaned_locks: Vec::new(),
            locked_targets: Vec::new(),
            files_removed: 0,
            bytes_freed: 0,
        }
    }

    fn ensure_backup_dir(&mut self) -> std::io::Result<&Path> {
        if self.backup_dir.is_none() {
            let now = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap_or_default();
            let base = format!("{}-{}", self.backup_prefix, now.as_secs());
            let first = self.backup_root.join(&base);
            let chosen = if !first.exists() {
                first
            } else {
                self.backup_root
                    .join(format!("{base}-{}", now.subsec_nanos()))
            };
            ensure_private_dir(&chosen)?;
            self.backup_dir = Some(chosen);
        }
        Ok(self.backup_dir.as_deref().unwrap())
    }

    fn backup_and_remove_file(&mut self, src: &Path, backup_rel: &Path, label: &str) {
        if is_antigravity_preserved(src) {
            return;
        }
        let Ok(meta) = fs::symlink_metadata(src) else {
            return;
        };
        if meta.file_type().is_symlink() || !meta.file_type().is_file() {
            return;
        }
        let size = meta.len();
        let Ok(bdir) = self.ensure_backup_dir() else {
            push_unique(&mut self.locked_targets, label.to_string());
            return;
        };
        if backup_file(src, &bdir.join(backup_rel)).is_err() || fs::remove_file(src).is_err() {
            push_unique(&mut self.locked_targets, label.to_string());
            return;
        }
        self.files_removed += 1;
        self.bytes_freed += size;
        push_unique(&mut self.cleaned_targets, label.to_string());
    }

    fn remove_lock_entry(&mut self, src: &Path, backup_rel: &Path, label: &str) {
        if is_antigravity_preserved(src) {
            return;
        }
        let Ok(meta) = fs::symlink_metadata(src) else {
            return;
        };
        if meta.file_type().is_dir() {
            return;
        }
        if meta.file_type().is_file() {
            let before = self.files_removed;
            self.backup_and_remove_file(src, backup_rel, label);
            if self.files_removed > before {
                push_unique(&mut self.cleaned_locks, label.to_string());
            }
            return;
        }
        if let Ok(bdir) = self.ensure_backup_dir() {
            let note = bdir.join(format!("{}.lockmeta.txt", backup_rel.display()));
            if let Some(p) = note.parent() {
                let _ = ensure_private_dir(p);
            }
            let target = fs::read_link(src)
                .map(|t| t.to_string_lossy().into_owned())
                .unwrap_or_else(|_| "socket".into());
            let _ = fs::write(note, target);
        }
        if fs::remove_file(src).is_ok() {
            self.files_removed += 1;
            push_unique(&mut self.cleaned_targets, label.to_string());
            push_unique(&mut self.cleaned_locks, label.to_string());
        } else {
            push_unique(&mut self.locked_targets, label.to_string());
        }
    }

    fn backup_and_remove_dir(&mut self, dir: &Path, backup_rel: &Path, label: &str) {
        if is_antigravity_preserved(dir) {
            return;
        }
        let Ok(entries) = fs::read_dir(dir) else {
            return;
        };
        let (locks_before, files_before) = (self.locked_targets.len(), self.files_removed);
        for entry in entries.flatten() {
            let p = entry.path();
            let Ok(meta) = fs::symlink_metadata(&p) else {
                continue;
            };
            let name = entry.file_name();
            let (sub_rel, sub_label) = (
                backup_rel.join(&name),
                format!("{label}/{}", name.to_string_lossy()),
            );
            if meta.file_type().is_dir() {
                self.backup_and_remove_dir(&p, &sub_rel, &sub_label);
            } else if meta.file_type().is_file() {
                self.backup_and_remove_file(&p, &sub_rel, &sub_label);
            }
        }
        if self.locked_targets.len() == locks_before
            && fs::remove_dir(dir).is_ok()
            && self.files_removed > files_before
        {
            push_unique(&mut self.cleaned_targets, label.to_string());
        }
    }

    fn clean_target(&mut self, root: &Path, target: &str, scope_prefix: &str, label_prefix: &str) {
        let path = root.join(target);
        if is_antigravity_preserved(&path) {
            return;
        }
        let Ok(meta) = fs::symlink_metadata(&path) else {
            return;
        };
        let (backup_rel, label) = (
            Path::new(scope_prefix).join(target),
            format!("{label_prefix}{target}"),
        );
        if meta.file_type().is_dir() {
            self.backup_and_remove_dir(&path, &backup_rel, &label);
        } else if meta.file_type().is_file() {
            self.backup_and_remove_file(&path, &backup_rel, &label);
        }
    }

    fn clean_electron_indexeddb(&mut self, electron_dir: &Path, scope_prefix: &str) {
        let Ok(entries) = fs::read_dir(electron_dir.join("IndexedDB")) else {
            return;
        };
        for entry in entries.flatten() {
            let name = entry.file_name();
            let name_str = name.to_string_lossy();
            let lower = name_str.to_ascii_lowercase();
            if lower.starts_with("vscode-webview") || is_antigravity_preserved(&entry.path()) {
                continue;
            }
            let is_auth = lower.starts_with("https_")
                || lower.starts_with("http_")
                || ["google", "antigravity", "oauth", "auth", "session"]
                    .iter()
                    .any(|kw| lower.contains(kw));
            if !is_auth {
                continue;
            }
            let Ok(emeta) = fs::symlink_metadata(entry.path()) else {
                continue;
            };
            let (backup_rel, label) = (
                Path::new(scope_prefix).join("IndexedDB").join(&name),
                format!("electron:IndexedDB/{name_str}"),
            );
            if emeta.file_type().is_dir() {
                self.backup_and_remove_dir(&entry.path(), &backup_rel, &label);
            } else if emeta.file_type().is_file() {
                self.backup_and_remove_file(&entry.path(), &backup_rel, &label);
            }
        }
    }
}

fn collect_root_lock_names(dir: &Path) -> Vec<String> {
    let mut found = Vec::new();
    for name in LOCK_FILENAMES {
        if !is_antigravity_preserved(&dir.join(name))
            && fs::symlink_metadata(dir.join(name)).is_ok()
        {
            push_unique(&mut found, (*name).to_string());
        }
    }
    if let Ok(entries) = fs::read_dir(dir) {
        for entry in entries.flatten() {
            let name = entry.file_name().to_string_lossy().into_owned();
            if is_lock_file_name(&name)
                && !is_antigravity_preserved(&entry.path())
                && !entry.file_type().is_ok_and(|t| t.is_dir())
            {
                push_unique(&mut found, name);
            }
        }
    }
    found
}

pub fn scan_antigravity_locks_and_caches_in_dirs(
    cli_dirs: &[PathBuf],
    electron_dirs: &[PathBuf],
) -> AntigravityArtifactsScan {
    let is_dir = |d: &&PathBuf| fs::symlink_metadata(d).is_ok_and(|m| m.file_type().is_dir());
    let mut scan = AntigravityArtifactsScan::default();
    for dir in cli_dirs.iter().filter(is_dir) {
        scan.found_dirs += 1;
        let tag = dir
            .file_name()
            .map(|n| n.to_string_lossy().into_owned())
            .unwrap_or_default();
        for lk in collect_root_lock_names(dir) {
            push_unique(&mut scan.locks, format!("{tag}/{lk}"));
        }
        for t in ANTIGRAVITY_CLI_AUTH_ALLOWLIST
            .iter()
            .chain(ANTIGRAVITY_CLI_REGION_EXTRA)
        {
            if !is_antigravity_preserved(&dir.join(t)) && fs::symlink_metadata(dir.join(t)).is_ok()
            {
                push_unique(&mut scan.region_caches, format!("{tag}/{t}"));
            }
        }
    }
    for dir in electron_dirs.iter().filter(is_dir) {
        scan.found_dirs += 1;
        for lk in collect_root_lock_names(dir) {
            push_unique(&mut scan.locks, format!("electron:{lk}"));
        }
        for t in ANTIGRAVITY_ELECTRON_AUTH_TARGETS
            .iter()
            .chain(ANTIGRAVITY_ELECTRON_REGION_EXTRA)
        {
            if !is_antigravity_preserved(&dir.join(t)) && fs::symlink_metadata(dir.join(t)).is_ok()
            {
                push_unique(&mut scan.region_caches, format!("electron:{t}"));
            }
        }
    }
    scan
}

pub fn scan_antigravity_locks_and_caches() -> AntigravityArtifactsScan {
    let Some(home) = crate::auditor::claude_exporter::get_home_dir() else {
        return AntigravityArtifactsScan::default();
    };
    let (cli, el) = resolve_antigravity_scan_dirs_in_home(
        &home,
        std::env::var_os("APPDATA").map(PathBuf::from).as_deref(),
        std::env::var_os("XDG_CONFIG_HOME")
            .map(PathBuf::from)
            .as_deref(),
    );
    scan_antigravity_locks_and_caches_in_dirs(&cli, &el)
}

fn empty_clean_result(message: impl Into<String>, found_dir: bool) -> CleanResult {
    CleanResult {
        provider: ProviderId::Gemini,
        cleaned_targets: Vec::new(),
        files_removed: 0,
        bytes_freed: 0,
        success: true,
        message: message.into(),
        found_dir,
        locked_targets: Vec::new(),
        backup_path: None,
        preserved_sections: default_preserved_sections(),
    }
}

fn run_clean_pass<'a>(
    cli_dirs: &[PathBuf],
    electron_dirs: &[PathBuf],
    backup_root: &'a Path,
    backup_prefix: &'a str,
    reanimator_mode: bool,
) -> (bool, CleanCtx<'a>) {
    let is_dir = |d: &&PathBuf| fs::symlink_metadata(d).is_ok_and(|m| m.file_type().is_dir());
    let (existing_cli, existing_el): (Vec<&PathBuf>, Vec<&PathBuf>) = (
        cli_dirs.iter().filter(is_dir).collect(),
        electron_dirs.iter().filter(is_dir).collect(),
    );
    let mut ctx = CleanCtx::new(backup_root, backup_prefix);
    if existing_cli.is_empty() && existing_el.is_empty() {
        return (false, ctx);
    }
    for (idx, dir) in existing_cli.iter().enumerate() {
        let name = dir
            .file_name()
            .map(|n| n.to_string_lossy().into_owned())
            .unwrap_or_else(|| format!("cli-{idx}"));
        let (scope, label_pfx) = (
            format!("cli/{name}"),
            if reanimator_mode {
                format!("{name}/")
            } else {
                String::new()
            },
        );
        if reanimator_mode {
            for lk in collect_root_lock_names(dir) {
                ctx.remove_lock_entry(
                    &dir.join(&lk),
                    &Path::new(&scope).join(&lk),
                    &format!("{name}/{lk}"),
                );
            }
            for t in ANTIGRAVITY_CLI_REGION_EXTRA {
                ctx.clean_target(dir, t, &scope, &label_pfx);
            }
        }
        for t in ANTIGRAVITY_CLI_AUTH_ALLOWLIST {
            ctx.clean_target(dir, t, &scope, &label_pfx);
        }
    }
    for (idx, dir) in existing_el.iter().enumerate() {
        let scope = format!("electron/{idx}");
        if reanimator_mode {
            for lk in collect_root_lock_names(dir) {
                ctx.remove_lock_entry(
                    &dir.join(&lk),
                    &Path::new(&scope).join(&lk),
                    &format!("electron:{lk}"),
                );
            }
            for t in ANTIGRAVITY_ELECTRON_REGION_EXTRA {
                ctx.clean_target(dir, t, &scope, "electron:");
            }
        }
        for t in ANTIGRAVITY_ELECTRON_AUTH_TARGETS {
            ctx.clean_target(dir, t, &scope, "electron:");
        }
        ctx.clean_electron_indexeddb(dir, &scope);
        let net_dir = dir.join("Network");
        if net_dir.is_dir() && fs::read_dir(&net_dir).is_ok_and(|mut e| e.next().is_none()) {
            let _ = fs::remove_dir(&net_dir);
        }
    }
    (true, ctx)
}

pub fn clean_antigravity_session_in_dirs(
    cli_dirs: &[PathBuf],
    electron_dirs: &[PathBuf],
    backup_root: &Path,
) -> CleanResult {
    let (found, ctx) = run_clean_pass(
        cli_dirs,
        electron_dirs,
        backup_root,
        "antigravity-session",
        false,
    );
    if !found {
        return empty_clean_result(
            "Папки Antigravity (~/.gemini, ~/.antigravity и профиль приложения) не найдены.",
            false,
        );
    }
    let success = ctx.locked_targets.is_empty();
    let message = if !success {
        format!(
            "Часть файлов сессии Antigravity заблокирована ({} не удалено).",
            ctx.locked_targets.len()
        )
    } else if ctx.files_removed == 0 {
        "Сессия Antigravity / Gemini уже чиста; настройки, расширения и GEMINI.md сохранены."
            .to_string()
    } else {
        format!(
            "Сессия Antigravity / Gemini очищена (удалено файлов: {}; создана резервная копия). Настройки, расширения, проекты, GEMINI.md, MCP, rules и skills сохранены.",
            ctx.files_removed
        )
    };
    CleanResult {
        provider: ProviderId::Gemini,
        cleaned_targets: ctx.cleaned_targets,
        files_removed: ctx.files_removed,
        bytes_freed: ctx.bytes_freed,
        success,
        message,
        found_dir: true,
        locked_targets: ctx.locked_targets,
        backup_path: ctx.backup_dir.map(|p| p.to_string_lossy().into_owned()),
        preserved_sections: default_preserved_sections(),
    }
}

pub fn reanimate_antigravity_in_dirs(
    cli_dirs: &[PathBuf],
    electron_dirs: &[PathBuf],
    backup_root: &Path,
    terminated_count: usize,
    terminated_processes: Vec<String>,
) -> AntigravityReanimateResult {
    let (_, ctx) = run_clean_pass(
        cli_dirs,
        electron_dirs,
        backup_root,
        "antigravity-reanimate",
        true,
    );
    let cleaned_locks = ctx.cleaned_locks;
    let cleaned_caches: Vec<String> = ctx
        .cleaned_targets
        .into_iter()
        .filter(|t| !cleaned_locks.contains(t))
        .collect();
    let success = ctx.locked_targets.is_empty();
    let message = if !success {
        format!(
            "Реанимация завершена частично: заблокировано целей — {}.",
            ctx.locked_targets.len()
        )
    } else if ctx.files_removed == 0 && terminated_count == 0 {
        "Antigravity уже чист: зависших процессов и старого кэша региона не найдено.".to_string()
    } else {
        format!(
            "Реанимация Antigravity выполнена: остановлено процессов — {terminated_count}, очищено временных файлов — {} (резервная копия создана).",
            ctx.files_removed
        )
    };
    AntigravityReanimateResult {
        success,
        message,
        terminated_count,
        terminated_processes,
        cleaned_locks,
        cleaned_caches,
        files_removed: ctx.files_removed,
        bytes_freed: ctx.bytes_freed,
        locked_targets: ctx.locked_targets,
        backup_path: ctx.backup_dir.map(|p| p.to_string_lossy().into_owned()),
        preserved_sections: default_preserved_sections(),
    }
}

pub fn reanimate_antigravity_with_backup_root(
    backup_root: Option<&Path>,
) -> AntigravityReanimateResult {
    let labels = detect_running_antigravity_process_labels();
    let terminated_count = soft_close_antigravity();
    let Some(home) = crate::auditor::claude_exporter::get_home_dir() else {
        return AntigravityReanimateResult {
            success: false,
            message: "Домашняя папка пользователя не найдена.".to_string(),
            terminated_count,
            terminated_processes: labels,
            cleaned_locks: Vec::new(),
            cleaned_caches: Vec::new(),
            files_removed: 0,
            bytes_freed: 0,
            locked_targets: Vec::new(),
            backup_path: None,
            preserved_sections: default_preserved_sections(),
        };
    };
    let (cli, el) = resolve_antigravity_scan_dirs_in_home(
        &home,
        std::env::var_os("APPDATA").map(PathBuf::from).as_deref(),
        std::env::var_os("XDG_CONFIG_HOME")
            .map(PathBuf::from)
            .as_deref(),
    );
    let fallback = home.join(".zastava/backups");
    reanimate_antigravity_in_dirs(
        &cli,
        &el,
        backup_root.unwrap_or(&fallback),
        terminated_count,
        labels,
    )
}

pub fn clean_antigravity_auth_cache_with_backup_root(backup_root: Option<&Path>) -> CleanResult {
    let _ = soft_close_antigravity();
    let Some(home) = crate::auditor::claude_exporter::get_home_dir() else {
        return empty_clean_result("Домашняя папка пользователя не найдена.", false);
    };
    let cli_dirs = [home.join(".gemini"), home.join(".antigravity")];
    let fallback = home.join(".zastava/backups");
    clean_antigravity_session_in_dirs(
        &cli_dirs,
        &resolve_antigravity_electron_dirs(),
        backup_root.unwrap_or(&fallback),
    )
}

pub fn clean_antigravity_auth_cache() -> CleanResult {
    let app_backup = crate::sysproxy::default_app_data_dir().map(|d| d.join("backups"));
    clean_antigravity_auth_cache_with_backup_root(app_backup.as_deref())
}

pub fn clean_antigravity_auth_cache_in_home(home_dir: &Path) -> CleanResult {
    let cli_dirs = [home_dir.join(".gemini"), home_dir.join(".antigravity")];
    let el = vec![
        home_dir.join("Library/Application Support/Antigravity"),
        home_dir.join("AppData/Roaming/Antigravity"),
        home_dir.join(".config/Antigravity"),
    ];
    clean_antigravity_session_in_dirs(&cli_dirs, &el, &home_dir.join(".zastava/backups"))
}

pub fn clean_antigravity_auth_cache_in_dirs(dirs: &[PathBuf]) -> CleanResult {
    let backup_root = dirs
        .first()
        .and_then(|p| p.parent())
        .unwrap_or_else(|| Path::new("."))
        .join(".zastava-backups");
    clean_antigravity_session_in_dirs(dirs, &[], &backup_root)
}

#[cfg(test)]
#[path = "antigravity_cleaner_tests.rs"]
mod tests;
