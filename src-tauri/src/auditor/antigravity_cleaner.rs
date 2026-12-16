//! Safe Antigravity Electron & CLI session cleaner and 1-click Reanimator with backup.
//! Strictly preserves `User/settings.json`, `User/globalStorage/state.vscdb`, `User/workspaceStorage`,
//! `extensions/`, `projects/`, `GEMINI.md`, `*.md`, `mcp_config.json`, `mcp.json`, `.rules`, `rules/`, `skills/`, `agents/`.

#[path = "antigravity_cleaner_ops.rs"]
mod ops;
#[path = "antigravity_cleaner_paths.rs"]
mod paths;

use std::fs;
use std::path::{Path, PathBuf};

use crate::auditor::cache_cleaner::{CleanResult, push_unique, soft_close_antigravity};
use crate::auditor::geo_matrix::ProviderId;

use ops::{empty_clean_result, run_clean_pass};
pub(crate) use paths::ANTIGRAVITY_CLI_AUTH_ALLOWLIST;
use paths::{
    ANTIGRAVITY_CLI_REGION_EXTRA, ANTIGRAVITY_ELECTRON_AUTH_TARGETS,
    ANTIGRAVITY_ELECTRON_REGION_EXTRA, collect_root_lock_names,
};
pub use paths::{
    AntigravityArtifactsScan, AntigravityReanimateResult, default_preserved_sections,
    is_antigravity_preserved, resolve_antigravity_electron_dirs,
    resolve_antigravity_electron_dirs_for_platform, resolve_antigravity_scan_dirs_in_home,
};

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
