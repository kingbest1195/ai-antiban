//! Safe Antigravity Electron & CLI session cleaner with pre-delete timestamped backup.
//!
//! Strictly preserves user data under all circumstances:
//! - `User/settings.json` (and `User/keybindings.json`, `User/snippets/`, `User/profiles/`)
//! - `User/globalStorage/state.vscdb` & `User/workspaceStorage` (extension & workspace state)
//! - `extensions` (`.antigravity/extensions`, `extensions/`)
//! - `projects`
//! - `GEMINI.md` (and `*.md`)
//! - MCP configs (`mcp.json`, `mcp_config.json`)
//! - `rules`, `skills`, `agents`

use std::fs;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use crate::auditor::cache_cleaner::{CleanResult, push_unique, soft_close_antigravity};
use crate::auditor::geo_matrix::ProviderId;

/// CLI / config auth files in `~/.gemini/` and `~/.antigravity/`.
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

/// Electron session / cookie / token storage targets inside Antigravity app data dir.
/// `User/`, `User/settings.json`, `User/globalStorage/state.vscdb`, `extensions/`, `projects/`
/// are intentionally excluded and protected by [`is_antigravity_preserved`].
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

pub fn default_preserved_sections() -> Vec<String> {
    [
        "User/settings.json",
        "User/globalStorage/state.vscdb",
        "extensions",
        "projects",
        "GEMINI.md",
        "MCP",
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
        || lower.starts_with("state.vscdb")
}

/// Resolves Antigravity Electron app data directories for `os` (`"macos"`, `"windows"`, `"linux"`).
pub fn resolve_antigravity_electron_dirs_for_platform(
    os: &str,
    home: Option<&Path>,
    appdata: Option<&Path>,
    xdg_config: Option<&Path>,
) -> Vec<PathBuf> {
    let mut dirs = Vec::new();
    match os {
        "macos" => {
            if let Some(h) = home {
                dirs.push(
                    h.join("Library")
                        .join("Application Support")
                        .join("Antigravity"),
                );
            }
        }
        "windows" => {
            if let Some(roaming) = appdata {
                dirs.push(roaming.join("Antigravity"));
            }
            if let Some(h) = home {
                let fallback = h.join("AppData").join("Roaming").join("Antigravity");
                if !dirs.contains(&fallback) {
                    dirs.push(fallback);
                }
            }
        }
        _ => {
            if let Some(cfg) = xdg_config {
                dirs.push(cfg.join("Antigravity"));
            }
            if let Some(h) = home {
                let fallback = h.join(".config").join("Antigravity");
                if !dirs.contains(&fallback) {
                    dirs.push(fallback);
                }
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
    let appdata = std::env::var_os("APPDATA").map(PathBuf::from);
    let xdg_config = std::env::var_os("XDG_CONFIG_HOME").map(PathBuf::from);
    resolve_antigravity_electron_dirs_for_platform(
        os,
        home.as_deref(),
        appdata.as_deref(),
        xdg_config.as_deref(),
    )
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
    if let Some(parent) = dst.parent() {
        ensure_private_dir(parent)?;
    }
    fs::copy(src, dst)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(dst, fs::Permissions::from_mode(0o600));
    }
    Ok(())
}

fn create_unique_backup_dir(backup_root: &Path) -> std::io::Result<PathBuf> {
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default();
    let base = format!("antigravity-session-{}", now.as_secs());
    let first = backup_root.join(&base);
    let chosen = if !first.exists() {
        first
    } else {
        backup_root.join(format!("{base}-{}", now.subsec_nanos()))
    };
    ensure_private_dir(&chosen)?;
    Ok(chosen)
}

struct CleanCtx<'a> {
    backup_root: &'a Path,
    backup_dir: Option<PathBuf>,
    cleaned_targets: Vec<String>,
    locked_targets: Vec<String>,
    files_removed: usize,
    bytes_freed: u64,
}

impl<'a> CleanCtx<'a> {
    fn new(backup_root: &'a Path) -> Self {
        Self {
            backup_root,
            backup_dir: None,
            cleaned_targets: Vec::new(),
            locked_targets: Vec::new(),
            files_removed: 0,
            bytes_freed: 0,
        }
    }

    fn ensure_backup_dir(&mut self) -> std::io::Result<&Path> {
        if self.backup_dir.is_none() {
            self.backup_dir = Some(create_unique_backup_dir(self.backup_root)?);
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
        if backup_file(src, &bdir.join(backup_rel)).is_err() {
            push_unique(&mut self.locked_targets, label.to_string());
            return;
        }
        if fs::remove_file(src).is_ok() {
            self.files_removed += 1;
            self.bytes_freed += size;
            push_unique(&mut self.cleaned_targets, label.to_string());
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
        let locks_before = self.locked_targets.len();
        let files_before = self.files_removed;
        for entry in entries.flatten() {
            let p = entry.path();
            let Ok(meta) = fs::symlink_metadata(&p) else {
                continue;
            };
            let name = entry.file_name();
            let sub_rel = backup_rel.join(&name);
            let sub_label = format!("{label}/{}", name.to_string_lossy());
            if meta.file_type().is_dir() {
                self.backup_and_remove_dir(&p, &sub_rel, &sub_label);
            } else if meta.file_type().is_file() {
                self.backup_and_remove_file(&p, &sub_rel, &sub_label);
            }
        }
        let no_new_locks = self.locked_targets.len() == locks_before;
        if no_new_locks && fs::remove_dir(dir).is_ok() && self.files_removed > files_before {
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
        let backup_rel = Path::new(scope_prefix).join(target);
        let label = format!("{label_prefix}{target}");
        if meta.file_type().is_dir() {
            self.backup_and_remove_dir(&path, &backup_rel, &label);
        } else if meta.file_type().is_file() {
            self.backup_and_remove_file(&path, &backup_rel, &label);
        }
    }

    fn clean_electron_indexeddb(&mut self, electron_dir: &Path, scope_prefix: &str) {
        let idb_dir = electron_dir.join("IndexedDB");
        if !fs::symlink_metadata(&idb_dir).is_ok_and(|m| m.file_type().is_dir()) {
            return;
        }
        let Ok(entries) = fs::read_dir(&idb_dir) else {
            return;
        };
        for entry in entries.flatten() {
            let name = entry.file_name();
            let name_str = name.to_string_lossy();
            let lower = name_str.to_ascii_lowercase();
            // Preserve VS Code / extension webview IndexedDBs.
            if lower.starts_with("vscode-webview") || is_antigravity_preserved(&entry.path()) {
                continue;
            }
            let is_auth_idb = lower.starts_with("https_")
                || lower.starts_with("http_")
                || ["google", "antigravity", "oauth", "auth", "session"]
                    .iter()
                    .any(|kw| lower.contains(kw));
            if !is_auth_idb {
                continue;
            }
            let backup_rel = Path::new(scope_prefix).join("IndexedDB").join(&name);
            let label = format!("electron:IndexedDB/{name_str}");
            let Ok(emeta) = fs::symlink_metadata(entry.path()) else {
                continue;
            };
            if emeta.file_type().is_dir() {
                self.backup_and_remove_dir(&entry.path(), &backup_rel, &label);
            } else if emeta.file_type().is_file() {
                self.backup_and_remove_file(&entry.path(), &backup_rel, &label);
            }
        }
    }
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

/// Backs up and removes ONLY Antigravity auth/session artifacts in `cli_dirs` (`~/.gemini`,
/// `~/.antigravity`) and `electron_dirs` (`Antigravity` Electron profile dir), preserving
/// `User/settings.json`, `state.vscdb`, `extensions`, `projects`, `GEMINI.md`, `MCP`, `rules`, `skills`.
pub fn clean_antigravity_session_in_dirs(
    cli_dirs: &[PathBuf],
    electron_dirs: &[PathBuf],
    backup_root: &Path,
) -> CleanResult {
    let is_real_dir = |d: &&PathBuf| fs::symlink_metadata(d).is_ok_and(|m| m.file_type().is_dir());
    let existing_cli: Vec<&PathBuf> = cli_dirs.iter().filter(is_real_dir).collect();
    let existing_electron: Vec<&PathBuf> = electron_dirs.iter().filter(is_real_dir).collect();
    if existing_cli.is_empty() && existing_electron.is_empty() {
        return empty_clean_result(
            "Папки Antigravity (~/.gemini, ~/.antigravity и профиль приложения) не найдены.",
            false,
        );
    }

    let mut ctx = CleanCtx::new(backup_root);
    for (idx, dir) in existing_cli.iter().enumerate() {
        let name = dir
            .file_name()
            .map(|n| n.to_string_lossy().into_owned())
            .unwrap_or_else(|| format!("cli-{idx}"));
        let scope = format!("cli/{name}");
        for target in ANTIGRAVITY_CLI_AUTH_ALLOWLIST {
            ctx.clean_target(dir, target, &scope, "");
        }
    }
    for (idx, dir) in existing_electron.iter().enumerate() {
        let scope = format!("electron/{idx}");
        for target in ANTIGRAVITY_ELECTRON_AUTH_TARGETS {
            ctx.clean_target(dir, target, &scope, "electron:");
        }
        ctx.clean_electron_indexeddb(dir, &scope);
        let net_dir = dir.join("Network");
        if net_dir.is_dir() && fs::read_dir(&net_dir).is_ok_and(|mut e| e.next().is_none()) {
            let _ = fs::remove_dir(&net_dir);
        }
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

pub fn clean_antigravity_auth_cache_with_backup_root(backup_root: Option<&Path>) -> CleanResult {
    let _ = soft_close_antigravity();
    let Some(home) = crate::auditor::claude_exporter::get_home_dir() else {
        return empty_clean_result("Домашняя папка пользователя не найдена.", false);
    };
    let cli_dirs = [home.join(".gemini"), home.join(".antigravity")];
    let electron_dirs = resolve_antigravity_electron_dirs();
    let fallback_backup = home.join(".zastava").join("backups");
    clean_antigravity_session_in_dirs(
        &cli_dirs,
        &electron_dirs,
        backup_root.unwrap_or(&fallback_backup),
    )
}

pub fn clean_antigravity_auth_cache() -> CleanResult {
    let app_backup = crate::sysproxy::default_app_data_dir().map(|d| d.join("backups"));
    clean_antigravity_auth_cache_with_backup_root(app_backup.as_deref())
}

pub fn clean_antigravity_auth_cache_in_home(home_dir: &Path) -> CleanResult {
    let cli_dirs = [home_dir.join(".gemini"), home_dir.join(".antigravity")];
    let electron_dirs = vec![
        home_dir
            .join("Library")
            .join("Application Support")
            .join("Antigravity"),
        home_dir.join("AppData").join("Roaming").join("Antigravity"),
        home_dir.join(".config").join("Antigravity"),
    ];
    let backup_root = home_dir.join(".zastava").join("backups");
    clean_antigravity_session_in_dirs(&cli_dirs, &electron_dirs, &backup_root)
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
