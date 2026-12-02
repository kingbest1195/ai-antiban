//! 1-Click Safe Restore (`preview_bunker_restore`, `execute_bunker_restore`) for Data Bunker 2.0.
//!
//! Safety invariants:
//! 1. ALWAYS creates an automatic pre-restore safety snapshot (`auto-pre-restore-<ts>`) before any write.
//! 2. Fails closed on path traversal (`..`), out-of-root paths, or symlinks along source/target/ancestors.
//! 3. NEVER overwrites auth/cookie/device-id files; merges JSON configs preserving local OAuth/secret keys.

use std::collections::{BTreeMap, HashSet};
use std::fs;
use std::path::Path;

use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::state::BunkerSettings;

use super::bunker_snapshots_dir;
use super::restore_mapping::{
    build_safe_diff_summary, category_label, collect_restore_candidates,
    is_protected_auth_filename, merge_json_preserving_secrets, validate_snapshot_id,
    verify_safe_restore_paths,
};
use super::run_bunker_backup_with_prefix_in;
use super::sanitize::{copy_private_file, ensure_private_dir, write_private_file};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RestoreFilePreview {
    pub category: String,
    pub snapshot_rel_path: String,
    pub target_path: String,
    pub exists_locally: bool,
    pub snapshot_bytes: u64,
    pub local_bytes: Option<u64>,
    pub merges_secrets: bool,
    pub diff_summary: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RestoreCategoryPreview {
    pub category: String,
    pub label: String,
    pub files_count: usize,
    pub existing_count: usize,
    pub total_bytes: u64,
    pub files: Vec<RestoreFilePreview>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BunkerRestorePreview {
    pub snapshot_id: String,
    pub categories: Vec<RestoreCategoryPreview>,
    pub total_files: usize,
    pub existing_files: usize,
    pub skipped_protected_files: usize,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BunkerRestoreResult {
    pub snapshot_id: String,
    pub safety_snapshot_id: String,
    pub safety_snapshot_dir: String,
    pub restored_files: usize,
    pub skipped_files: usize,
    pub merged_json_files: usize,
    pub restored_paths: Vec<String>,
}

const CATEGORY_ORDER: &[&str] = &["claude_code", "codex", "antigravity", "cursor", "vscode"];

/// Generates a categorized preview & safe diff for restoring `snapshot_id`.
pub fn preview_bunker_restore_in(
    app_data_dir: &Path,
    home_dir: &Path,
    snapshot_id: &str,
) -> Result<BunkerRestorePreview, String> {
    let snapshots_dir = bunker_snapshots_dir(app_data_dir);
    let snapshot_dir = validate_snapshot_id(&snapshots_dir, snapshot_id)?;
    let (candidates, skipped_protected_files) = collect_restore_candidates(&snapshot_dir, home_dir);

    let mut grouped: BTreeMap<String, Vec<RestoreFilePreview>> = BTreeMap::new();
    let mut total_files = 0usize;
    let mut existing_files = 0usize;

    for cand in candidates {
        verify_safe_restore_paths(
            home_dir,
            &cand.target_root,
            &cand.target_path,
            &cand.src_path,
            &snapshot_dir,
        )?;
        let snap_bytes = fs::metadata(&cand.src_path).map(|m| m.len()).unwrap_or(0);
        let local_meta = fs::symlink_metadata(&cand.target_path).ok();
        let exists_locally = local_meta.as_ref().is_some_and(|m| m.is_file());
        let local_bytes = local_meta.filter(|m| m.is_file()).map(|m| m.len());
        if exists_locally {
            existing_files += 1;
        }
        total_files += 1;

        let diff_summary = build_safe_diff_summary(
            &cand.src_path,
            &cand.target_path,
            cand.is_json,
            exists_locally,
        );
        let item = RestoreFilePreview {
            category: cand.category.clone(),
            snapshot_rel_path: cand.snapshot_rel_path,
            target_path: cand.target_path.to_string_lossy().into_owned(),
            exists_locally,
            snapshot_bytes: snap_bytes,
            local_bytes,
            merges_secrets: cand.is_json && exists_locally,
            diff_summary,
        };
        grouped.entry(cand.category).or_default().push(item);
    }

    let mut categories = Vec::new();
    for cat in CATEGORY_ORDER {
        if let Some(files) = grouped.remove(*cat) {
            let files_count = files.len();
            let existing_count = files.iter().filter(|f| f.exists_locally).count();
            let total_bytes = files.iter().map(|f| f.snapshot_bytes).sum();
            categories.push(RestoreCategoryPreview {
                category: (*cat).to_string(),
                label: category_label(cat).to_string(),
                files_count,
                existing_count,
                total_bytes,
                files,
            });
        }
    }

    Ok(BunkerRestorePreview {
        snapshot_id: snapshot_id.trim().to_string(),
        categories,
        total_files,
        existing_files,
        skipped_protected_files,
    })
}

/// Restores selected categories from `snapshot_id` after creating a mandatory
/// `auto-pre-restore-<ts>` safety snapshot and verifying all path/symlink/auth guards.
pub fn execute_bunker_restore_in(
    app_data_dir: &Path,
    home_dir: &Path,
    settings: &BunkerSettings,
    snapshot_id: &str,
    categories: &[String],
) -> Result<BunkerRestoreResult, String> {
    let selected: HashSet<String> = categories
        .iter()
        .map(|c| c.trim().to_string())
        .filter(|c| CATEGORY_ORDER.contains(&c.as_str()))
        .collect();
    if selected.is_empty() {
        return Err("Выберите хотя бы одну категорию для восстановления.".to_string());
    }

    let snapshots_dir = bunker_snapshots_dir(app_data_dir);
    let snapshot_dir = validate_snapshot_id(&snapshots_dir, snapshot_id)?;
    let (all_candidates, skipped_protected) = collect_restore_candidates(&snapshot_dir, home_dir);

    let chosen: Vec<_> = all_candidates
        .into_iter()
        .filter(|c| selected.contains(&c.category))
        .collect();
    if chosen.is_empty() {
        return Err("В выбранных категориях нет безопасных файлов для восстановления.".to_string());
    }

    // Fail-closed preflight verification of every path before touching disk.
    for cand in &chosen {
        verify_safe_restore_paths(
            home_dir,
            &cand.target_root,
            &cand.target_path,
            &cand.src_path,
            &snapshot_dir,
        )?;
        let fname = cand
            .target_path
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("");
        if is_protected_auth_filename(fname) {
            return Err(format!(
                "Перезапись защищённого файла авторизации запрещена: {fname}"
            ));
        }
    }

    // Mandatory pre-restore safety snapshot of current local state BEFORE any write.
    let safety_res = run_bunker_backup_with_prefix_in(
        app_data_dir,
        home_dir,
        settings,
        "auto-pre-restore",
        Some("auto-pre-restore-"),
        None,
    )?;

    let mut restored_files = 0usize;
    let mut skipped_files = skipped_protected;
    let mut merged_json_files = 0usize;
    let mut restored_paths = Vec::new();

    for cand in chosen {
        // Re-verify immediately prior to write to minimize TOCTOU window.
        verify_safe_restore_paths(
            home_dir,
            &cand.target_root,
            &cand.target_path,
            &cand.src_path,
            &snapshot_dir,
        )?;
        if let Some(parent) = cand.target_path.parent() {
            ensure_private_dir(parent)?;
        }

        if cand.is_json && cand.target_path.is_file() {
            let snap_raw = fs::read_to_string(&cand.src_path)
                .map_err(|e| format!("Ошибка чтения {}: {e}", cand.src_path.display()))?;
            let local_raw = fs::read_to_string(&cand.target_path)
                .map_err(|e| format!("Ошибка чтения {}: {e}", cand.target_path.display()))?;
            if let (Ok(snap_val), Ok(local_val)) = (
                serde_json::from_str::<Value>(&snap_raw),
                serde_json::from_str::<Value>(&local_raw),
            ) {
                let merged = merge_json_preserving_secrets(&snap_val, &local_val);
                let bytes = serde_json::to_vec_pretty(&merged)
                    .map_err(|e| format!("Ошибка сериализации JSON: {e}"))?;
                write_private_file(&cand.target_path, &bytes)?;
                merged_json_files += 1;
                restored_files += 1;
                restored_paths.push(cand.target_path.to_string_lossy().into_owned());
            } else {
                // Do not clobber unparseable local JSON that may contain secrets.
                skipped_files += 1;
            }
        } else {
            copy_private_file(&cand.src_path, &cand.target_path)?;
            restored_files += 1;
            restored_paths.push(cand.target_path.to_string_lossy().into_owned());
        }
    }

    Ok(BunkerRestoreResult {
        snapshot_id: snapshot_id.trim().to_string(),
        safety_snapshot_id: safety_res.snapshot.id,
        safety_snapshot_dir: safety_res.snapshot.snapshot_dir,
        restored_files,
        skipped_files,
        merged_json_files,
        restored_paths,
    })
}
