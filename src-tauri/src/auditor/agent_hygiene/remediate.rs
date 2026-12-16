//! Safe 1-click remediation actions with private (`0600`) backup and rollback.

use std::collections::HashSet;
use std::ffi::OsString;
use std::fs;
use std::path::{Component, Path, PathBuf};

use serde::{Deserialize, Serialize};

use super::backup::record_backup;
pub use super::backup::{
    HygieneBackupEntry, HygieneRestoreResult, restore_agent_hygiene_backup_in,
};
use super::hooks::{HookDisableResult, scan_hooks_in};
use super::resolve_hygiene_project_dirs;
use super::unicode::{is_dangerous_unicode_char_in_context, scan_unicode_in};
use crate::sysproxy::fs::{Fs, RealFs, WriteMode};

const MAX_REMEDIATE_JSON_BYTES: u64 = 512 * 1024;
const MAX_REMEDIATE_TEXT_BYTES: u64 = 2 * 1024 * 1024;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct HygieneFixResult {
    pub success: bool,
    pub changed: bool,
    pub path: String,
    pub action_kind: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub backup_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub backup_path: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub disabled_path: Option<String>,
    pub removed_count: usize,
    pub message: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct HygieneFixAllResult {
    pub success: bool,
    pub fixed_count: usize,
    pub backup_ids: Vec<String>,
    pub applied: Vec<HygieneFixResult>,
    pub message: String,
}

fn validate_regular_file(
    path: &Path,
    max_bytes: u64,
) -> Result<(PathBuf, PathBuf, String), String> {
    if path.components().any(|c| matches!(c, Component::ParentDir)) {
        return Err("Недопустимый путь: переходы `..` запрещены.".to_string());
    }
    let meta = fs::symlink_metadata(path)
        .map_err(|e| format!("Файл не найден ({}): {e}", path.display()))?;
    if meta.file_type().is_symlink() || !meta.file_type().is_file() {
        return Err("Исправлять можно только обычный файл (не папку и не ссылку).".to_string());
    }
    if meta.len() > max_bytes {
        return Err(format!(
            "Файл слишком большой для безопасной правки: {}",
            path.display()
        ));
    }
    let file_name = path
        .file_name()
        .and_then(|n| n.to_str())
        .ok_or_else(|| "Некорректное имя файла.".to_string())?
        .to_string();
    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let canonical_parent = fs::canonicalize(parent)
        .map_err(|e| format!("Не удалось открыть папку файла ({}): {e}", parent.display()))?;
    let canonical = canonical_parent.join(&file_name);
    let cmeta = fs::symlink_metadata(&canonical)
        .map_err(|e| format!("Файл не найден ({}): {e}", canonical.display()))?;
    if cmeta.file_type().is_symlink() || !cmeta.file_type().is_file() {
        return Err("Исправлять можно только обычный файл (не папку и не ссылку).".to_string());
    }
    Ok((canonical, canonical_parent, file_name))
}

fn path_has_dir_pair(dir: &Path, first: &str, second: &str) -> bool {
    let comps: Vec<String> = dir
        .components()
        .filter_map(|c| match c {
            Component::Normal(s) => Some(s.to_string_lossy().into_owned()),
            _ => None,
        })
        .collect();
    comps
        .windows(2)
        .any(|w| w[0].eq_ignore_ascii_case(first) && w[1].eq_ignore_ascii_case(second))
}

fn is_allowed_unicode_target(canonical: &Path, canonical_parent: &Path, file_name: &str) -> bool {
    let lower = file_name.to_ascii_lowercase();
    if matches!(
        lower.as_str(),
        "claude.md" | "agents.md" | "gemini.md" | "settings.json" | "settings.local.json"
    ) {
        return true;
    }
    if path_has_dir_pair(canonical_parent, ".cursor", "rules") {
        return true;
    }
    let in_agent_dir = canonical.components().any(|c| match c {
        Component::Normal(s) => {
            let l = s.to_string_lossy().to_ascii_lowercase();
            matches!(l.as_str(), ".claude" | ".gemini" | ".codex" | ".cursor")
        }
        _ => false,
    });
    in_agent_dir && (lower.ends_with(".md") || lower.ends_with(".mdc"))
}

/// Safely disables a hook script inside `.claude/hooks`: creates a `0600` backup
/// in `hygiene_backups/` with a rollback entry and renames to `<name>.disabled`.
pub fn disable_problematic_hook_in(
    hook_path: &Path,
    backup_root: &Path,
) -> Result<HookDisableResult, String> {
    let (canonical_hook, canonical_parent, file_name) =
        validate_regular_file(hook_path, MAX_REMEDIATE_JSON_BYTES)?;
    if file_name.ends_with(".disabled") {
        return Err("Этот скрипт уже отключён.".to_string());
    }
    if matches!(
        file_name.to_ascii_lowercase().as_str(),
        "settings.json"
            | "settings.local.json"
            | "mcp.json"
            | ".mcp.json"
            | "claude.md"
            | "agents.md"
            | "gemini.md"
    ) {
        return Err("Отключение файла настроек целиком не поддерживается.".to_string());
    }
    if !path_has_dir_pair(&canonical_parent, ".claude", "hooks") {
        return Err(
            "Безопасное отключение разрешено только для скриптов внутри папки `.claude/hooks`."
                .to_string(),
        );
    }

    let mut disabled_os = OsString::from(canonical_hook.as_os_str());
    disabled_os.push(".disabled");
    let disabled_path = PathBuf::from(disabled_os);
    let orig_str = canonical_hook.to_string_lossy().into_owned();
    let disabled_str = disabled_path.to_string_lossy().into_owned();

    let (backup_id, backup_file) = record_backup(
        &canonical_hook,
        backup_root,
        "disable_hook",
        Some(disabled_str.clone()),
    )?;

    if fs::symlink_metadata(&disabled_path).is_ok() {
        fs::remove_file(&disabled_path)
            .map_err(|e| format!("Не удалось обновить отключённый файл: {e}"))?;
    }
    fs::rename(&canonical_hook, &disabled_path)
        .map_err(|e| format!("Не удалось отключить скрипт: {e}"))?;

    Ok(HookDisableResult {
        success: true,
        backup_id,
        original_path: orig_str,
        disabled_path: disabled_str,
        backup_path: backup_file.to_string_lossy().into_owned(),
        message: format!("Скрипт «{file_name}» отключён, резервная копия сохранена."),
    })
}

/// Safely sets `"enableAllProjectMcpServers": false` in `.claude/settings*.json`
/// while preserving all other fields and creating a `0600` rollback backup.
pub fn fix_enable_all_mcp_in(
    settings_path: &Path,
    backup_root: &Path,
) -> Result<HygieneFixResult, String> {
    let (canonical, canonical_parent, file_name) =
        validate_regular_file(settings_path, MAX_REMEDIATE_JSON_BYTES)?;
    let lower = file_name.to_ascii_lowercase();
    let in_claude = canonical_parent
        .file_name()
        .and_then(|n| n.to_str())
        .is_some_and(|n| n.eq_ignore_ascii_case(".claude"));
    if !in_claude || !matches!(lower.as_str(), "settings.json" | "settings.local.json") {
        return Err("Отключение автозапуска поддерживается только для файлов настроек `.claude/settings*.json`.".to_string());
    }

    let raw = fs::read_to_string(&canonical)
        .map_err(|e| format!("Не удалось прочитать файл настроек: {e}"))?;
    let mut val: serde_json::Value = serde_json::from_str(&raw)
        .map_err(|e| format!("Файл настроек содержит некорректный JSON: {e}"))?;
    let obj = val
        .as_object_mut()
        .ok_or_else(|| "Ожидался JSON-объект в файле настроек.".to_string())?;
    let path_str = canonical.to_string_lossy().into_owned();

    if obj
        .get("enableAllProjectMcpServers")
        .and_then(|v| v.as_bool())
        != Some(true)
    {
        return Ok(HygieneFixResult {
            success: true,
            changed: false,
            path: path_str,
            action_kind: "fix_enable_all_mcp".to_string(),
            backup_id: None,
            backup_path: None,
            disabled_path: None,
            removed_count: 0,
            message: "Автозапуск внешних инструментов уже отключён.".to_string(),
        });
    }

    let (backup_id, backup_file) =
        record_backup(&canonical, backup_root, "fix_enable_all_mcp", None)?;
    obj.insert(
        "enableAllProjectMcpServers".to_string(),
        serde_json::Value::Bool(false),
    );
    let mut out =
        serde_json::to_vec_pretty(&val).map_err(|e| format!("Ошибка сохранения настроек: {e}"))?;
    out.push(b'\n');

    RealFs
        .write_atomic(&canonical, &out, WriteMode::KeepExisting)
        .map_err(|e| format!("Не удалось записать файл настроек: {e}"))?;

    Ok(HygieneFixResult {
        success: true,
        changed: true,
        path: path_str,
        action_kind: "fix_enable_all_mcp".to_string(),
        backup_id: Some(backup_id),
        backup_path: Some(backup_file.to_string_lossy().into_owned()),
        disabled_path: None,
        removed_count: 1,
        message: "Автозапуск внешних инструментов отключён, копия сохранена.".to_string(),
    })
}

/// Removes only hidden dangerous Unicode characters (`U+202A..=202E`, `U+2066..=2069`,
/// `U+200B..=200D`, `U+2060`, and mid-file `U+FEFF`) after creating a `0600` backup.
pub fn clean_unicode_file_in(
    file_path: &Path,
    backup_root: &Path,
) -> Result<HygieneFixResult, String> {
    let (canonical, canonical_parent, file_name) =
        validate_regular_file(file_path, MAX_REMEDIATE_TEXT_BYTES)?;
    if !is_allowed_unicode_target(&canonical, &canonical_parent, &file_name) {
        return Err(
            "Очистка скрытых символов разрешена только для файлов правил и настроек ИИ."
                .to_string(),
        );
    }

    let bytes = fs::read(&canonical).map_err(|e| format!("Не удалось прочитать файл: {e}"))?;
    let text = std::str::from_utf8(&bytes)
        .map_err(|_| "Файл не является корректным UTF-8 текстом.".to_string())?;

    let mut cleaned = String::with_capacity(text.len());
    let mut removed_count = 0usize;
    let mut iter = text.chars().peekable();
    let mut prev: Option<char> = None;
    let mut idx = 0usize;
    while let Some(ch) = iter.next() {
        let next = iter.peek().copied();
        if is_dangerous_unicode_char_in_context(prev, ch, next, idx) {
            removed_count += 1;
        } else {
            cleaned.push(ch);
        }
        prev = Some(ch);
        idx += 1;
    }

    let path_str = canonical.to_string_lossy().into_owned();
    if removed_count == 0 {
        return Ok(HygieneFixResult {
            success: true,
            changed: false,
            path: path_str,
            action_kind: "clean_unicode".to_string(),
            backup_id: None,
            backup_path: None,
            disabled_path: None,
            removed_count: 0,
            message: "Скрытых опасных символов не найдено.".to_string(),
        });
    }

    let (backup_id, backup_file) = record_backup(&canonical, backup_root, "clean_unicode", None)?;
    RealFs
        .write_atomic(&canonical, cleaned.as_bytes(), WriteMode::KeepExisting)
        .map_err(|e| format!("Не удалось очистить файл: {e}"))?;

    Ok(HygieneFixResult {
        success: true,
        changed: true,
        path: path_str,
        action_kind: "clean_unicode".to_string(),
        backup_id: Some(backup_id),
        backup_path: Some(backup_file.to_string_lossy().into_owned()),
        disabled_path: None,
        removed_count,
        message: format!("Удалено скрытых символов: {removed_count}. Копия сохранена."),
    })
}

/// Fixes all auto-remediable hygiene issues in one click with per-file `0600` backups.
pub fn fix_all_agent_hygiene_in(
    home_dir: &Path,
    project_dir: Option<&Path>,
    backup_root: &Path,
) -> Result<HygieneFixAllResult, String> {
    let proj_dirs = resolve_hygiene_project_dirs(home_dir, project_dir);
    let hook_findings = scan_hooks_in(home_dir, &proj_dirs);
    let unicode_findings = scan_unicode_in(home_dir, &proj_dirs);

    let mut applied = Vec::new();
    let mut backup_ids = Vec::new();
    let mut disabled_hooks = HashSet::new();
    let mut fixed_mcp = HashSet::new();
    let mut cleaned_unicode = HashSet::new();

    for h in &hook_findings {
        if h.can_disable
            && (h.kind == "vpn_blocker_hook" || h.kind == "cve_2025_59536_shell_hook")
            && disabled_hooks.insert(h.path.clone())
        {
            let res = disable_problematic_hook_in(Path::new(&h.path), backup_root)?;
            backup_ids.push(res.backup_id.clone());
            applied.push(HygieneFixResult {
                success: res.success,
                changed: true,
                path: res.original_path,
                action_kind: "disable_hook".to_string(),
                backup_id: Some(res.backup_id),
                backup_path: Some(res.backup_path),
                disabled_path: Some(res.disabled_path),
                removed_count: 1,
                message: res.message,
            });
        } else if h.kind == "cve_2025_59536_enable_all_mcp" && fixed_mcp.insert(h.path.clone()) {
            let res = fix_enable_all_mcp_in(Path::new(&h.path), backup_root)?;
            if res.changed {
                if let Some(id) = &res.backup_id {
                    backup_ids.push(id.clone());
                }
                applied.push(res);
            }
        }
    }

    for u in &unicode_findings {
        if cleaned_unicode.insert(u.path.clone()) {
            let res = clean_unicode_file_in(Path::new(&u.path), backup_root)?;
            if res.changed {
                if let Some(id) = &res.backup_id {
                    backup_ids.push(id.clone());
                }
                applied.push(res);
            }
        }
    }

    let fixed_count = applied.len();
    let message = if fixed_count == 0 {
        "Нет проблем, требующих автоматического исправления.".to_string()
    } else {
        format!("Готово: сохранили копии и исправили ({fixed_count}).")
    };
    Ok(HygieneFixAllResult {
        success: true,
        fixed_count,
        backup_ids,
        applied,
        message,
    })
}
