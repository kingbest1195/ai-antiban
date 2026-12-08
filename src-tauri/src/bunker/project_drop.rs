//! Safe project-directory writer for bidirectional context teleport (`AGENTS.md`,
//! `.gemini/GEMINI.md`, `CLAUDE.md`) with symlink/path-traversal guards and `.zastava-backup`.

use std::fs;
use std::path::{Component, Path, PathBuf};

use serde::{Deserialize, Serialize};

use crate::core::context_teleport_agents::ContextDirection;

use super::sanitize::{ensure_private_dir, is_excluded_secret_name, write_private_file};

pub const ZASTAVA_BACKUP_DIR: &str = ".zastava-backup";

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct BidirectionalTeleportResult {
    pub direction: ContextDirection,
    pub primary_markdown: String,
    pub secrets_redacted_count: usize,
    pub sources_used: Vec<String>,
    pub files_written: Vec<String>,
    pub backup_files: Vec<String>,
    pub project_dir: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ProjectRestoreBackupResult {
    pub project_dir: String,
    pub restored_files: Vec<String>,
}

fn validate_rel_path(rel: &str) -> Result<PathBuf, String> {
    let clean = rel.trim();
    if clean.is_empty() || clean.contains('\0') {
        return Err("Пустой или некорректный относительный путь.".to_string());
    }
    let mut out = PathBuf::new();
    for comp in Path::new(clean).components() {
        match comp {
            Component::Normal(part) => {
                let s = part.to_string_lossy();
                if s.is_empty() || s.contains('\\') || s.contains(':') {
                    return Err(format!("Недопустимый сегмент пути: {clean}"));
                }
                out.push(part);
            }
            _ => {
                return Err(format!(
                    "Выход за пределы каталога проекта запрещён ({clean})."
                ));
            }
        }
    }
    let file_name = out
        .file_name()
        .and_then(|n| n.to_str())
        .ok_or_else(|| format!("Отсутствует имя файла: {clean}"))?;
    if is_excluded_secret_name(file_name) {
        return Err(format!("Перезапись файла секретов запрещена: {file_name}"));
    }
    Ok(out)
}

fn verify_project_root(project_dir: &Path) -> Result<PathBuf, String> {
    let meta = fs::symlink_metadata(project_dir)
        .map_err(|e| format!("Папка проекта недоступна ({}): {e}", project_dir.display()))?;
    if meta.file_type().is_symlink() || !meta.is_dir() {
        return Err(format!(
            "Путь проекта должен быть обычной папкой, а не ссылкой: {}",
            project_dir.display()
        ));
    }
    fs::canonicalize(project_dir).map_err(|e| format!("Не удалось проверить путь проекта: {e}"))
}

fn guard_no_symlinks(root: &Path, canon_root: &Path, rel: &Path) -> Result<PathBuf, String> {
    let mut cur = root.to_path_buf();
    for comp in rel.components() {
        cur.push(comp);
        if let Ok(meta) = fs::symlink_metadata(&cur)
            && meta.file_type().is_symlink()
        {
            return Err(format!(
                "Запись отменена: обнаружена символическая ссылка {}",
                cur.display()
            ));
        }
    }
    if let Some(parent) = cur.parent()
        && parent.exists()
    {
        let canon_parent = fs::canonicalize(parent)
            .map_err(|e| format!("Не удалось проверить каталог назначения: {e}"))?;
        if !canon_parent.starts_with(canon_root) {
            return Err("Обнаружен выход за пределы каталога проекта.".to_string());
        }
    }
    Ok(cur)
}

/// Safely drops `(rel_path, content)` pairs into `project_dir`, creating `.zastava-backup/<rel>`
/// before overwriting any existing file and rejecting symlinks or traversal segments.
pub fn drop_files_to_project(
    project_dir: &Path,
    files: &[(String, String)],
) -> Result<(Vec<String>, Vec<String>), String> {
    let canon_root = verify_project_root(project_dir)?;
    let mut written = Vec::with_capacity(files.len());
    let mut backups = Vec::new();

    for (rel_str, content) in files {
        let rel = validate_rel_path(rel_str)?;
        let target = guard_no_symlinks(project_dir, &canon_root, &rel)?;
        if let Ok(meta) = fs::symlink_metadata(&target) {
            if meta.is_dir() {
                return Err(format!(
                    "Нельзя перезаписать каталог файлом: {}",
                    target.display()
                ));
            }
            if meta.is_file() {
                let backup_rel = Path::new(ZASTAVA_BACKUP_DIR).join(&rel);
                let backup_target = guard_no_symlinks(project_dir, &canon_root, &backup_rel)?;
                if let Some(parent) = backup_target.parent() {
                    ensure_private_dir(parent)?;
                }
                let prev = fs::read(&target).map_err(|e| {
                    format!("Не удалось прочитать исходный файл перед бэкапом: {e}")
                })?;
                write_private_file(&backup_target, &prev)?;
                backups.push(backup_target.to_string_lossy().into_owned());
            }
        }
        if let Some(parent) = target.parent()
            && !parent.exists()
        {
            ensure_private_dir(parent)?;
        }
        write_private_file(&target, content.as_bytes())?;
        written.push(target.to_string_lossy().into_owned());
    }
    Ok((written, backups))
}

fn collect_backup_files(root: &Path, dir: &Path, out: &mut Vec<PathBuf>) -> Result<(), String> {
    let entries =
        fs::read_dir(dir).map_err(|e| format!("Не удалось прочитать .zastava-backup: {e}"))?;
    for entry in entries.flatten() {
        let p = entry.path();
        let meta = fs::symlink_metadata(&p)
            .map_err(|e| format!("Ошибка чтения метаданных бэкапа: {e}"))?;
        if meta.file_type().is_symlink() {
            return Err(format!(
                "В .zastava-backup обнаружена ссылка: {}",
                p.display()
            ));
        }
        if meta.is_dir() {
            collect_backup_files(root, &p, out)?;
        } else if meta.is_file() {
            let rel = p
                .strip_prefix(root)
                .map_err(|_| "Некорректный относительный путь бэкапа.".to_string())?;
            out.push(rel.to_path_buf());
        }
    }
    Ok(())
}

/// Restores all files saved in `<project_dir>/.zastava-backup/` back into `project_dir`.
pub fn restore_project_drop_backup(
    project_dir: &Path,
) -> Result<ProjectRestoreBackupResult, String> {
    let canon_root = verify_project_root(project_dir)?;
    let backup_root = guard_no_symlinks(project_dir, &canon_root, Path::new(ZASTAVA_BACKUP_DIR))?;
    if !backup_root.is_dir() {
        return Err("Резервная копия .zastava-backup в папке проекта не найдена.".to_string());
    }
    let mut rel_files = Vec::new();
    collect_backup_files(&backup_root, &backup_root, &mut rel_files)?;
    rel_files.sort();
    if rel_files.is_empty() {
        return Err("Папка .zastava-backup пуста.".to_string());
    }
    let mut restored_files = Vec::with_capacity(rel_files.len());
    for rel in rel_files {
        let bytes =
            fs::read(backup_root.join(&rel)).map_err(|e| format!("Ошибка чтения бэкапа: {e}"))?;
        let dst = guard_no_symlinks(project_dir, &canon_root, &rel)?;
        write_private_file(&dst, &bytes)?;
        restored_files.push(dst.to_string_lossy().into_owned());
    }
    Ok(ProjectRestoreBackupResult {
        project_dir: project_dir.to_string_lossy().into_owned(),
        restored_files,
    })
}
