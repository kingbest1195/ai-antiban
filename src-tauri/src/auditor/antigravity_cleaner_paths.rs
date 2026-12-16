//! Path resolution, target allowlists, lock discovery, and preservation rules for Antigravity cleaner.

use std::fs;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use crate::auditor::cache_cleaner::push_unique;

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
pub(crate) const ANTIGRAVITY_CLI_REGION_EXTRA: &[&str] = &[
    "installation_id",
    "region_cache.json",
    "country_cache.json",
    "user_info.json",
    "code_assist_cache.json",
];
pub(crate) const ANTIGRAVITY_ELECTRON_AUTH_TARGETS: &[&str] = &[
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
pub(crate) const ANTIGRAVITY_ELECTRON_REGION_EXTRA: &[&str] = &[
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

pub(crate) fn collect_root_lock_names(dir: &Path) -> Vec<String> {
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
