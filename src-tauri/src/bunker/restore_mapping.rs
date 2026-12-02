//! Snapshot-to-local path mapping, path-traversal/symlink guards, and secret-preserving JSON merge.

use std::collections::HashMap;
use std::fs;
use std::path::{Component, Path, PathBuf};

use serde_json::Value;

use crate::auditor::claude_exporter::{decode_project_slug, get_claude_desktop_config_path};

use super::cursor_export::resolve_cursor_user_dir;
use super::sanitize::{is_excluded_secret_name, is_sensitive_json_key, redact_secrets_in_text};
use super::vscode_export::target_vscode_user_dir;

#[derive(Debug, Clone)]
pub struct RestoreCandidate {
    pub category: String,
    pub snapshot_rel_path: String,
    pub src_path: PathBuf,
    pub target_root: PathBuf,
    pub target_path: PathBuf,
    pub is_json: bool,
}

pub fn category_label(cat: &str) -> &'static str {
    match cat {
        "claude_code" => "Claude Code & Desktop",
        "codex" => "Codex CLI (~/.codex)",
        "antigravity" => "Antigravity & Gemini CLI",
        "cursor" => "Cursor IDE",
        "vscode" => "VS Code & Copilot",
        _ => "Другое",
    }
}

pub fn is_protected_auth_filename(name: &str) -> bool {
    is_excluded_secret_name(name)
        || matches!(
            name.trim().to_ascii_lowercase().as_str(),
            "google_accounts.json" | "installation_id"
        )
}

pub fn validate_snapshot_id(snapshots_dir: &Path, snapshot_id: &str) -> Result<PathBuf, String> {
    let trimmed = snapshot_id.trim();
    if trimmed.is_empty()
        || trimmed.contains(['/', '\\', '\0'])
        || trimmed.contains("..")
        || trimmed.starts_with(".tmp-")
    {
        return Err(format!(
            "Некорректный идентификатор снапшота: {snapshot_id}"
        ));
    }
    let snap_dir = snapshots_dir.join(trimmed);
    let meta =
        fs::symlink_metadata(&snap_dir).map_err(|_| format!("Снапшот «{trimmed}» не найден."))?;
    if meta.file_type().is_symlink() || !meta.is_dir() {
        return Err(format!(
            "Снапшот «{trimmed}» недоступен или является ссылкой."
        ));
    }
    let canon_root = fs::canonicalize(snapshots_dir)
        .map_err(|e| format!("Ошибка доступа к каталогу снапшотов: {e}"))?;
    let canon_snap =
        fs::canonicalize(&snap_dir).map_err(|e| format!("Ошибка проверки снапшота: {e}"))?;
    if !canon_snap.starts_with(&canon_root) {
        return Err("Выход за пределы каталога снапшотов запрещён.".to_string());
    }
    Ok(snap_dir)
}

pub fn verify_safe_restore_paths(
    home_dir: &Path,
    target_root: &Path,
    target_path: &Path,
    src_path: &Path,
    snapshot_dir: &Path,
) -> Result<(), String> {
    if has_parent_dir(target_path) {
        return Err(format!(
            "Запрещённый path traversal в целевом пути: {}",
            target_path.display()
        ));
    }
    if target_path.to_string_lossy().contains('\0') {
        return Err("Некорректный нулевой байт в пути восстановления.".to_string());
    }

    let src_meta = fs::symlink_metadata(src_path).map_err(|e| {
        format!(
            "Не удалось проверить исходный файл {}: {e}",
            src_path.display()
        )
    })?;
    if src_meta.file_type().is_symlink() {
        return Err(format!(
            "Восстановление symlink-файла из снапшота запрещено: {}",
            src_path.display()
        ));
    }
    let canon_snap =
        fs::canonicalize(snapshot_dir).map_err(|e| format!("Ошибка канонизации снапшота: {e}"))?;
    let canon_src = fs::canonicalize(src_path)
        .map_err(|e| format!("Ошибка канонизации файла снапшота: {e}"))?;
    if !canon_src.starts_with(&canon_snap) {
        return Err(format!(
            "Исходный файл выходит за пределы снапшота: {}",
            src_path.display()
        ));
    }

    if !target_path.starts_with(target_root) {
        return Err(format!(
            "Целевой путь {} выходит за разрешённый корень {}",
            target_path.display(),
            target_root.display()
        ));
    }

    let check_base = if target_root.starts_with(home_dir) {
        home_dir
    } else {
        target_root
    };
    check_no_symlinks_along(check_base, target_path)
}

fn ensure_not_symlink(path: &Path, msg: &str) -> Result<(), String> {
    if fs::symlink_metadata(path).is_ok_and(|m| m.file_type().is_symlink()) {
        return Err(format!("{msg}: {}", path.display()));
    }
    Ok(())
}

fn check_no_symlinks_along(base: &Path, target: &Path) -> Result<(), String> {
    ensure_not_symlink(base, "Обнаружена символическая ссылка в базовом пути")?;
    let mut cur = base.to_path_buf();
    for comp in target.strip_prefix(base).unwrap_or(target).components() {
        cur.push(comp);
        ensure_not_symlink(&cur, "Восстановление через symlink запрещено")?;
    }
    Ok(())
}

pub fn merge_json_preserving_secrets(snapshot: &Value, local: &Value) -> Value {
    match (snapshot, local) {
        (Value::Object(snap_map), Value::Object(local_map)) => {
            let mut out = serde_json::Map::new();
            for (k, snap_v) in snap_map {
                if is_sensitive_json_key(k) {
                    if let Some(local_v) = local_map.get(k) {
                        out.insert(k.clone(), local_v.clone());
                    } else if !matches!(snap_v, Value::String(s) if s == "[REDACTED]") {
                        out.insert(k.clone(), snap_v.clone());
                    }
                } else if let Some(local_v) = local_map.get(k) {
                    out.insert(k.clone(), merge_json_preserving_secrets(snap_v, local_v));
                } else {
                    out.insert(k.clone(), snap_v.clone());
                }
            }
            for (k, local_v) in local_map {
                if !out.contains_key(k) && is_sensitive_json_key(k) {
                    out.insert(k.clone(), local_v.clone());
                }
            }
            Value::Object(out)
        }
        (Value::String(snap_s), Value::String(local_s))
            if snap_s.contains("[REDACTED]") && !local_s.is_empty() =>
        {
            Value::String(local_s.clone())
        }
        _ => snapshot.clone(),
    }
}

pub fn collect_restore_candidates(
    snapshot_dir: &Path,
    home_dir: &Path,
) -> (Vec<RestoreCandidate>, usize) {
    let mut all_files = Vec::new();
    walk_snapshot_files(snapshot_dir, snapshot_dir, &mut all_files);

    let ctx = RestoreMapContext {
        home_dir,
        cursor_user: &target_cursor_user_dir(home_dir),
        vscode_user: &target_vscode_user_dir(home_dir),
        desktop_target: target_claude_desktop_config_path(home_dir),
        cursor_proj_map: &load_manifest_map(snapshot_dir, "cursor/projects.json"),
        ws_map: &load_manifest_map(snapshot_dir, "vscode/workspaces.json"),
    };

    let mut out = Vec::new();
    let mut skipped_protected = 0usize;

    for (rel, src) in all_files {
        let rel_str = rel.to_string_lossy().replace('\\', "/");
        if matches!(
            rel_str.as_str(),
            "snapshot_meta.json"
                | "RESTORE_PROMPT.md"
                | "vscode/workspaces.json"
                | "cursor/projects.json"
        ) {
            continue;
        }
        let fname = src.file_name().and_then(|n| n.to_str()).unwrap_or("");
        if is_protected_auth_filename(fname) {
            skipped_protected += 1;
            continue;
        }

        if let Some((category, target_root, target_path)) = map_rel_path(&rel_str, &ctx) {
            let target_name = target_path
                .file_name()
                .and_then(|n| n.to_str())
                .unwrap_or("");
            if is_protected_auth_filename(target_name) {
                skipped_protected += 1;
                continue;
            }
            let is_json = target_name.to_ascii_lowercase().ends_with(".json");
            out.push(RestoreCandidate {
                category,
                snapshot_rel_path: rel_str,
                src_path: src,
                target_root,
                target_path,
                is_json,
            });
        }
    }

    (out, skipped_protected)
}

struct RestoreMapContext<'a> {
    home_dir: &'a Path,
    cursor_user: &'a Path,
    vscode_user: &'a Path,
    desktop_target: Option<PathBuf>,
    cursor_proj_map: &'a HashMap<String, PathBuf>,
    ws_map: &'a HashMap<String, PathBuf>,
}

/// Safely joins relative path segments onto `base`, rejecting NULs, `..`, Windows drive
/// prefixes (`:`), and any rooted/non-normal path component.
pub(super) fn try_join_rel_segments(base: &Path, rel: &str) -> Option<PathBuf> {
    if rel.contains('\0') {
        return None;
    }
    let mut out = base.to_path_buf();
    for seg in rel.split(['/', '\\']) {
        if seg.is_empty() || seg == "." {
            continue;
        }
        let p = Path::new(seg);
        if seg == ".."
            || seg.contains(':')
            || p.has_root()
            || p.components().any(|c| !matches!(c, Component::Normal(_)))
        {
            return None;
        }
        out.push(seg);
    }
    Some(out)
}

pub(super) fn join_rel_segments(base: &Path, rel: &str) -> PathBuf {
    try_join_rel_segments(base, rel).unwrap_or_else(|| base.to_path_buf())
}

fn join_checked_sub(base: &Path, sub: &str) -> Option<PathBuf> {
    if sub.starts_with(['/', '\\']) {
        return None;
    }
    try_join_rel_segments(base, sub)
}

fn map_rel_path(rel_str: &str, ctx: &RestoreMapContext<'_>) -> Option<(String, PathBuf, PathBuf)> {
    if rel_str.starts_with(['/', '\\']) {
        return None;
    }
    let home_dir = ctx.home_dir;
    if let Some((cat, file)) = match rel_str {
        "configs/claude_cli_config.json" => Some(("claude_code", ".claude.json")),
        "cursor/rules/global.cursorrules" => Some(("cursor", ".cursorrules")),
        _ => None,
    } {
        return Some((cat.to_string(), home_dir.to_path_buf(), home_dir.join(file)));
    }
    if rel_str == "configs/claude_desktop_config.json" {
        let dt = ctx.desktop_target.as_deref()?;
        return Some((
            "claude_code".to_string(),
            dt.parent()?.to_path_buf(),
            dt.to_path_buf(),
        ));
    }
    if rel_str.starts_with("projects/")
        || rel_str.starts_with("plans/")
        || rel_str.starts_with("skills/")
        || matches!(rel_str, "CLAUDE.md" | "history.jsonl" | "settings.json")
    {
        let root = home_dir.join(".claude");
        let target = try_join_rel_segments(&root, rel_str)?;
        return Some(("claude_code".to_string(), root, target));
    }
    for (prefix, cat, dot_dir) in [
        ("codex/", "codex", ".codex"),
        ("antigravity/gemini/", "antigravity", ".gemini"),
        (
            "antigravity/dot_antigravity/",
            "antigravity",
            ".antigravity",
        ),
    ] {
        if let Some(sub) = rel_str.strip_prefix(prefix) {
            let root = home_dir.join(dot_dir);
            return Some((cat.to_string(), root.clone(), join_checked_sub(&root, sub)?));
        }
    }
    for (prefix, cat, base) in [
        ("cursor/User/", "cursor", ctx.cursor_user),
        ("vscode/User/", "vscode", ctx.vscode_user),
    ] {
        if let Some(sub) = rel_str.strip_prefix(prefix) {
            let target = join_checked_sub(base, sub)?;
            return Some((cat.to_string(), base.to_path_buf(), target));
        }
    }
    if rel_str == "cursor/mcp.json" {
        let root = home_dir.join(".cursor");
        return Some(("cursor".to_string(), root.clone(), root.join("mcp.json")));
    }
    if let Some(sub) = rel_str.strip_prefix("cursor/rules_mdc/global/") {
        let root = home_dir.join(".cursor").join("rules");
        let target = join_checked_sub(&root, sub)?;
        return Some(("cursor".to_string(), root, target));
    }
    if let Some(rest) = rel_str.strip_prefix("cursor/rules_mdc/")
        && let Some((slug, sub)) = rest.split_once('/')
    {
        let project_dir = ctx
            .cursor_proj_map
            .get(slug)
            .cloned()
            .unwrap_or_else(|| PathBuf::from(decode_project_slug(slug)));
        if !has_parent_dir(&project_dir)
            && project_dir.is_dir()
            && project_dir.starts_with(home_dir)
        {
            let root = project_dir.join(".cursor").join("rules");
            let target = join_checked_sub(&root, sub)?;
            return Some(("cursor".to_string(), root, target));
        }
        return None;
    }
    if let Some(fname) = rel_str.strip_prefix("vscode/copilot-instructions/")
        && let Some(target) = ctx.ws_map.get(fname)
        && is_valid_copilot_instructions_target(target, home_dir)
    {
        return Some(("vscode".to_string(), home_dir.to_path_buf(), target.clone()));
    }
    None
}

fn has_parent_dir(path: &Path) -> bool {
    path.components().any(|c| matches!(c, Component::ParentDir))
}

fn is_valid_copilot_instructions_target(target: &Path, home_dir: &Path) -> bool {
    if has_parent_dir(target) || !target.starts_with(home_dir) {
        return false;
    }
    let tail = [
        Component::Normal(".github".as_ref()),
        Component::Normal("copilot-instructions.md".as_ref()),
    ];
    let comps: Vec<Component<'_>> = target.components().collect();
    if comps.len() < 3 || comps[comps.len() - 2..] != tail {
        return false;
    }
    target
        .parent()
        .and_then(|p| p.parent())
        .is_some_and(|w| w.is_dir() && w.starts_with(home_dir))
}

fn os_app_config_rel(mac: &'static str, win: &'static str, linux: &'static str) -> &'static str {
    match std::env::consts::OS {
        "macos" => mac,
        "windows" => win,
        _ => linux,
    }
}

fn target_cursor_user_dir(home_dir: &Path) -> PathBuf {
    resolve_cursor_user_dir(home_dir).unwrap_or_else(|| {
        let rel = os_app_config_rel(
            "Library/Application Support/Cursor/User",
            "AppData/Roaming/Cursor/User",
            ".config/Cursor/User",
        );
        join_rel_segments(home_dir, rel)
    })
}

fn target_claude_desktop_config_path(home_dir: &Path) -> Option<PathBuf> {
    get_claude_desktop_config_path(home_dir).or_else(|| {
        let rel = os_app_config_rel(
            "Library/Application Support/Claude/claude_desktop_config.json",
            "AppData/Roaming/Claude/claude_desktop_config.json",
            ".config/Claude/claude_desktop_config.json",
        );
        Some(join_rel_segments(home_dir, rel))
    })
}

fn load_manifest_map(snapshot_dir: &Path, rel_path: &str) -> HashMap<String, PathBuf> {
    let mut map = HashMap::new();
    let manifest = join_rel_segments(snapshot_dir, rel_path);
    if let Ok(raw) = fs::read_to_string(&manifest)
        && let Ok(Value::Object(obj)) = serde_json::from_str::<Value>(&raw)
    {
        for (k, v) in obj {
            if let Some(p) = v.as_str() {
                map.insert(k, PathBuf::from(p));
            }
        }
    }
    map
}

fn walk_snapshot_files(root: &Path, cur: &Path, out: &mut Vec<(PathBuf, PathBuf)>) {
    let Ok(entries) = fs::read_dir(cur) else {
        return;
    };
    let mut sorted: Vec<_> = entries.flatten().collect();
    sorted.sort_by_key(|e| e.file_name());
    for entry in sorted {
        let Ok(ft) = entry.file_type() else { continue };
        let path = entry.path();
        if ft.is_dir() && !ft.is_symlink() {
            walk_snapshot_files(root, &path, out);
        } else if (ft.is_file() || ft.is_symlink())
            && let Ok(rel) = path.strip_prefix(root)
        {
            out.push((rel.to_path_buf(), path));
        }
    }
}

pub fn build_safe_diff_summary(
    src_path: &Path,
    target_path: &Path,
    is_json: bool,
    exists_locally: bool,
) -> String {
    if !exists_locally {
        let lines = fs::read_to_string(src_path)
            .map(|s| s.lines().count())
            .unwrap_or(0);
        return if lines > 0 {
            format!("Новый файл (+{lines} строк)")
        } else {
            "Новый файл (будет создан)".to_string()
        };
    }
    if is_json {
        return "Существующий JSON — обновится с сохранением локальных OAuth/секретов".to_string();
    }
    let Ok(snap_txt) = fs::read_to_string(src_path) else {
        return "Существующий бинарный файл — будет заменён".to_string();
    };
    let Ok(local_txt) = fs::read_to_string(target_path) else {
        return "Существующий файл — будет обновлён".to_string();
    };
    if snap_txt == local_txt {
        return "Без изменений".to_string();
    }
    let (snap_lines, local_lines) = (snap_txt.lines().count(), local_txt.lines().count());
    let preview = snap_txt
        .lines()
        .find(|l| !l.trim().is_empty())
        .map(|l| redact_secrets_in_text(&l.chars().take(60).collect::<String>()))
        .unwrap_or_default();
    if preview.is_empty() {
        format!("Обновление ({local_lines} → {snap_lines} строк)")
    } else {
        format!("Обновление ({local_lines} → {snap_lines} строк): {preview}")
    }
}

#[cfg(test)]
#[path = "restore_mapping_tests.rs"]
mod tests;
