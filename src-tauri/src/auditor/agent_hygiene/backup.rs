//! Private (`0600`) backup journal and atomic byte-for-byte rollback for Agent Hygiene.

use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::sync::atomic::{AtomicU64, Ordering};

use serde::{Deserialize, Serialize};

use crate::auditor::network::current_timestamp;
use crate::core::sanitize::{copy_private_file, ensure_private_dir};
use crate::sysproxy::fs::{Fs, RealFs, WriteMode};

static BACKUP_SEQ: AtomicU64 = AtomicU64::new(1);
static MANIFEST_LOCK: Mutex<()> = Mutex::new(());

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct HygieneBackupEntry {
    pub backup_id: String,
    pub original_path: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub disabled_path: Option<String>,
    pub backup_path: String,
    pub action_kind: String,
    pub created_at: u64,
    #[serde(default)]
    pub restored: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct HygieneRestoreResult {
    pub success: bool,
    pub backup_id: String,
    pub restored_path: String,
    pub action_kind: String,
    pub message: String,
}

fn backups_dir(backup_root: &Path) -> PathBuf {
    backup_root.join("hygiene_backups")
}

fn manifest_path(backup_root: &Path) -> PathBuf {
    backups_dir(backup_root).join("manifest.json")
}

fn load_manifest(path: &Path) -> Result<Vec<HygieneBackupEntry>, String> {
    if !path.exists() {
        return Ok(Vec::new());
    }
    let raw = fs::read(path).map_err(|e| format!("Не удалось прочитать журнал копий: {e}"))?;
    if raw.is_empty() {
        return Ok(Vec::new());
    }
    serde_json::from_slice(&raw).map_err(|e| format!("Повреждён журнал резервных копий: {e}"))
}

fn save_manifest(path: &Path, entries: &[HygieneBackupEntry]) -> Result<(), String> {
    let bytes = serde_json::to_vec_pretty(entries)
        .map_err(|e| format!("Ошибка сериализации журнала копий: {e}"))?;
    RealFs
        .write_atomic(path, &bytes, WriteMode::Private)
        .map_err(|e| format!("Не удалось сохранить журнал копий: {e}"))
}

pub(super) fn record_backup(
    canonical_src: &Path,
    backup_root: &Path,
    action_kind: &str,
    disabled_path: Option<String>,
) -> Result<(String, PathBuf), String> {
    let dir = backups_dir(backup_root);
    ensure_private_dir(&dir)?;

    let ts = current_timestamp();
    let seq = BACKUP_SEQ.fetch_add(1, Ordering::SeqCst);
    let backup_id = format!("hyg-{ts}-{seq}");
    let file_name = canonical_src
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("file");
    let backup_file = dir.join(format!("{backup_id}-{file_name}.bak"));

    let _guard = MANIFEST_LOCK
        .lock()
        .map_err(|_| "Блокировка журнала копий повреждена".to_string())?;
    copy_private_file(canonical_src, &backup_file)?;

    let mpath = manifest_path(backup_root);
    let mut entries = load_manifest(&mpath)?;
    entries.push(HygieneBackupEntry {
        backup_id: backup_id.clone(),
        original_path: canonical_src.to_string_lossy().into_owned(),
        disabled_path,
        backup_path: backup_file.to_string_lossy().into_owned(),
        action_kind: action_kind.to_string(),
        created_at: ts,
        restored: false,
    });
    save_manifest(&mpath, &entries)?;
    Ok((backup_id, backup_file))
}

/// Restores an exact byte-for-byte copy from `backup_id` and marks the backup entry restored.
pub fn restore_agent_hygiene_backup_in(
    backup_id: &str,
    backup_root: &Path,
) -> Result<HygieneRestoreResult, String> {
    let clean_id = backup_id.trim();
    if clean_id.is_empty() {
        return Err("Не указан идентификатор резервной копии.".to_string());
    }

    let _guard = MANIFEST_LOCK
        .lock()
        .map_err(|_| "Блокировка журнала копий повреждена".to_string())?;
    let mpath = manifest_path(backup_root);
    let mut entries = load_manifest(&mpath)?;
    let idx = entries
        .iter()
        .position(|e| e.backup_id == clean_id)
        .ok_or_else(|| "Резервная копия не найдена.".to_string())?;
    if entries[idx].restored {
        return Err("Эта резервная копия уже была восстановлена.".to_string());
    }

    let entry = entries[idx].clone();
    let backup_path = Path::new(&entry.backup_path);
    let bmeta = fs::symlink_metadata(backup_path)
        .map_err(|e| format!("Файл резервной копии не найден: {e}"))?;
    if bmeta.file_type().is_symlink() || !bmeta.file_type().is_file() {
        return Err("Некорректный файл резервной копии.".to_string());
    }
    let bytes = fs::read(backup_path).map_err(|e| format!("Не удалось прочитать копию: {e}"))?;

    let orig_path = Path::new(&entry.original_path);
    if let Some(parent) = orig_path.parent() {
        fs::create_dir_all(parent)
            .map_err(|e| format!("Не удалось подготовить папку восстановления: {e}"))?;
    }
    RealFs
        .write_atomic(orig_path, &bytes, WriteMode::KeepExisting)
        .map_err(|e| format!("Не удалось восстановить файл: {e}"))?;

    if let Some(disabled_str) = &entry.disabled_path {
        let dp = Path::new(disabled_str);
        if fs::symlink_metadata(dp).is_ok() {
            #[cfg(unix)]
            if let Ok(Some(mode)) = RealFs.mode(dp) {
                let _ = RealFs.set_mode(orig_path, mode);
            }
            fs::remove_file(dp)
                .map_err(|e| format!("Не удалось удалить временный файл .disabled: {e}"))?;
        }
    }

    entries[idx].restored = true;
    save_manifest(&mpath, &entries)?;

    Ok(HygieneRestoreResult {
        success: true,
        backup_id: entry.backup_id,
        restored_path: entry.original_path,
        action_kind: entry.action_kind,
        message: "Файл восстановлен как было.".to_string(),
    })
}
