//! Free Local Data Bunker 2.0: snapshot creation (Claude Code, Claude Desktop,
//! Cursor IDE, Codex CLI, Antigravity/Gemini, VS Code/Copilot), secret sanitization,
//! 1-Click Safe Restore, retention, Web JSON/ZIP converter + nudge, and auto-backup scheduler.

pub mod antigravity_export;
pub mod codex_export;
pub mod cursor_export;
pub mod payment_passport;
pub mod project_discover;
pub mod project_drop;
pub mod restore;
pub mod restore_prompt;
pub mod retention;
pub mod scheduler;
pub mod sources;
pub mod teleport;
pub mod vscode_export;
pub mod web_helper;
pub mod web_nudge;
pub mod zip_export;

mod restore_mapping;
mod sanitize;
mod web_parsers;

#[cfg(test)]
mod payment_passport_tests;
#[cfg(test)]
mod teleport_v4_tests;
#[cfg(test)]
mod tests;
#[cfg(test)]
mod tests_v34;
#[cfg(test)]
mod v34_restore_tests;

use std::fs;
use std::path::{Path, PathBuf};

use chrono::Local;
use serde::{Deserialize, Serialize};

use crate::auditor::network::current_timestamp;
use crate::state::BunkerSettings;

use restore_prompt::build_restore_prompt_md;
use retention::{list_snapshots, prune_old_snapshots, prune_old_teleports, write_snapshot_meta};
use sanitize::{copy_private_dir_filtered, ensure_private_dir, write_private_file};
use sources::{collect_source_summaries, populate_sources_into_snapshot};
use teleport::bunker_teleports_dir;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BunkerSourceSummary {
    pub kind: String,
    pub available: bool,
    pub label: String,
    pub path_hint: Option<String>,
    pub items_count: usize,
    pub total_bytes: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BunkerSnapshotMeta {
    pub id: String,
    pub created_at: u64,
    pub snapshot_dir: String,
    pub total_bytes: u64,
    pub files_count: usize,
    pub sources: Vec<String>,
    pub has_restore_prompt: bool,
    pub trigger: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BunkerStatus {
    pub settings: BunkerSettings,
    pub bunker_dir: String,
    pub snapshots_count: usize,
    pub total_snapshots_bytes: u64,
    pub latest_snapshot: Option<BunkerSnapshotMeta>,
    pub sources: Vec<BunkerSourceSummary>,
    pub has_any_local_data: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BunkerBackupResult {
    pub snapshot: BunkerSnapshotMeta,
    pub restore_prompt_path: String,
    pub exported_copy_dir: Option<String>,
    pub pruned_snapshots: usize,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WebExportConvertResult {
    pub source_path: String,
    pub detected_provider: String,
    pub output_dir: String,
    pub markdown_files: Vec<String>,
    pub conversations_count: usize,
    pub restore_prompt_path: String,
    pub restore_prompt_preview: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
pub struct BunkerSettingsPatch {
    #[serde(default)]
    pub auto_backup_enabled: Option<bool>,
    #[serde(default)]
    pub interval_hours: Option<u32>,
    #[serde(default)]
    pub retention_count: Option<usize>,
    #[serde(default)]
    pub max_total_mb: Option<u64>,
}

pub fn bunker_snapshots_dir(app_data_dir: &Path) -> PathBuf {
    app_data_dir.join("bunker").join("snapshots")
}

pub fn bunker_web_exports_dir(app_data_dir: &Path) -> PathBuf {
    app_data_dir.join("bunker").join("web-exports")
}

/// Inspects local AI data sources and existing snapshots to produce [`BunkerStatus`].
pub fn get_bunker_status_in(
    app_data_dir: &Path,
    home_dir: &Path,
    settings: &BunkerSettings,
) -> BunkerStatus {
    let sources = collect_source_summaries(app_data_dir, home_dir);
    let snapshots_dir = bunker_snapshots_dir(app_data_dir);
    let snapshots = list_snapshots(&snapshots_dir);
    let total_snapshots_bytes = snapshots.iter().map(|s| s.total_bytes).sum();
    let has_any_local_data = sources.iter().any(|s| s.available);

    BunkerStatus {
        settings: settings.clone(),
        bunker_dir: snapshots_dir.to_string_lossy().to_string(),
        snapshots_count: snapshots.len(),
        total_snapshots_bytes,
        latest_snapshot: snapshots.into_iter().next(),
        sources,
        has_any_local_data,
    }
}

/// Creates a sanitized snapshot at `<app_data_dir>/bunker/snapshots/<YYYY-MM-DD_HHMMSS>/`
/// via atomic `.tmp-<id>` staging, writes `RESTORE_PROMPT.md`, enforces FIFO + byte-quota
/// retention, and optionally copies to `destination_dir`.
pub fn run_bunker_backup_in(
    app_data_dir: &Path,
    home_dir: &Path,
    settings: &BunkerSettings,
    trigger: &str,
    destination_dir: Option<&Path>,
) -> Result<BunkerBackupResult, String> {
    run_bunker_backup_with_prefix_in(
        app_data_dir,
        home_dir,
        settings,
        trigger,
        None,
        destination_dir,
    )
}

/// Creates a sanitized snapshot with an optional `id_prefix` (e.g. `"auto-pre-restore-"`).
pub fn run_bunker_backup_with_prefix_in(
    app_data_dir: &Path,
    home_dir: &Path,
    settings: &BunkerSettings,
    trigger: &str,
    id_prefix: Option<&str>,
    destination_dir: Option<&Path>,
) -> Result<BunkerBackupResult, String> {
    let snapshots_dir = bunker_snapshots_dir(app_data_dir);
    retention::cleanup_stale_staging_dirs(&snapshots_dir);
    let (snapshot_id, staging_dir, final_dir) =
        allocate_staged_snapshot_dir_with_prefix(&snapshots_dir, id_prefix)?;

    let res = populate_snapshot_staging(&staging_dir, &final_dir, &snapshot_id, home_dir, trigger);
    let (meta, restore_prompt_path) = match res {
        Ok(ok) => ok,
        Err(err) => {
            let _ = fs::remove_dir_all(&staging_dir);
            return Err(err);
        }
    };

    if let Err(err) = fs::rename(&staging_dir, &final_dir) {
        let _ = fs::remove_dir_all(&staging_dir);
        return Err(format!(
            "Failed to finalize Bunker snapshot {}: {err}",
            final_dir.display()
        ));
    }

    let max_bytes = settings.max_total_mb.saturating_mul(1024 * 1024);
    let pruned_snapshots =
        prune_old_snapshots(&snapshots_dir, settings.retention_count, max_bytes)?;
    let _ = prune_old_teleports(
        &bunker_teleports_dir(app_data_dir),
        settings.retention_count,
        max_bytes,
    );

    let exported_copy_dir = match destination_dir {
        Some(dest) => {
            let copy_target = dest.join(format!("Zastava_Bunker_{snapshot_id}"));
            copy_private_dir_filtered(&final_dir, &copy_target)?;
            Some(copy_target.to_string_lossy().to_string())
        }
        None => None,
    };

    Ok(BunkerBackupResult {
        snapshot: meta,
        restore_prompt_path: restore_prompt_path.to_string_lossy().to_string(),
        exported_copy_dir,
        pruned_snapshots,
    })
}

fn populate_snapshot_staging(
    staging_dir: &Path,
    final_dir: &Path,
    snapshot_id: &str,
    home_dir: &Path,
    trigger: &str,
) -> Result<(BunkerSnapshotMeta, PathBuf), String> {
    let claude_dir = home_dir.join(".claude");
    let (mut files_count, mut total_bytes, sources) =
        populate_sources_into_snapshot(staging_dir, home_dir)?;

    let prompt_text = build_restore_prompt_md(home_dir, &claude_dir, Some(staging_dir));
    write_private_file(
        &staging_dir.join("RESTORE_PROMPT.md"),
        prompt_text.as_bytes(),
    )?;
    files_count += 1;
    total_bytes += prompt_text.len() as u64;

    let meta = BunkerSnapshotMeta {
        id: snapshot_id.to_string(),
        created_at: current_timestamp(),
        snapshot_dir: final_dir.to_string_lossy().to_string(),
        total_bytes,
        files_count,
        sources,
        has_restore_prompt: true,
        trigger: trigger.to_string(),
    };
    write_snapshot_meta(staging_dir, &meta)?;
    Ok((meta, final_dir.join("RESTORE_PROMPT.md")))
}

/// Clears Bunker snapshots safely (keeping newest 1 when `keep_latest` is `true`, or all
/// when `false`) and removes leftover `.tmp-*` staging directories.
pub fn clear_bunker_snapshots_in(
    app_data_dir: &Path,
    home_dir: &Path,
    settings: &BunkerSettings,
    keep_latest: bool,
) -> Result<BunkerStatus, String> {
    let snapshots_dir = bunker_snapshots_dir(app_data_dir);
    retention::cleanup_stale_staging_dirs(&snapshots_dir);
    let snapshots = list_snapshots(&snapshots_dir);
    let skip = usize::from(keep_latest);
    for old in snapshots.into_iter().skip(skip) {
        let dir = Path::new(&old.snapshot_dir);
        if dir.is_dir() {
            fs::remove_dir_all(dir)
                .map_err(|e| format!("Failed to remove snapshot {}: {e}", dir.display()))?;
        }
    }
    Ok(get_bunker_status_in(app_data_dir, home_dir, settings))
}

/// Generates an up-to-date `RESTORE_PROMPT.md` string covering all Bunker 2.0 sources.
pub fn generate_bunker_restore_prompt_in(app_data_dir: &Path, home_dir: &Path) -> String {
    let claude_dir = home_dir.join(".claude");
    let latest_dir = list_snapshots(&bunker_snapshots_dir(app_data_dir))
        .into_iter()
        .next()
        .map(|s| PathBuf::from(s.snapshot_dir));
    build_restore_prompt_md(home_dir, &claude_dir, latest_dir.as_deref())
}

/// Atomically allocates a unique timestamped subdirectory inside `parent_dir` using
/// `fs::create_dir` (avoiding `.exists()` TOCTOU races) and sets private permissions.
pub fn allocate_timestamped_dir(parent_dir: &Path) -> Result<(String, PathBuf), String> {
    ensure_private_dir(parent_dir)?;
    let base = Local::now().format("%Y-%m-%d_%H%M%S").to_string();
    for idx in 0..=999u32 {
        let id = if idx == 0 {
            base.clone()
        } else {
            format!("{base}_{idx:02}")
        };
        let candidate = parent_dir.join(&id);
        match fs::create_dir(&candidate) {
            Ok(()) => {
                ensure_private_dir(&candidate)?;
                return Ok((id, candidate));
            }
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => continue,
            Err(e) => {
                return Err(format!(
                    "Failed to allocate unique Bunker directory {}: {e}",
                    candidate.display()
                ));
            }
        }
    }
    Err("Failed to allocate unique Bunker snapshot directory".to_string())
}

#[cfg(test)]
fn allocate_snapshot_dir(snapshots_dir: &Path) -> Result<(String, PathBuf), String> {
    allocate_timestamped_dir(snapshots_dir)
}

fn allocate_staged_snapshot_dir_with_prefix(
    snapshots_dir: &Path,
    id_prefix: Option<&str>,
) -> Result<(String, PathBuf, PathBuf), String> {
    ensure_private_dir(snapshots_dir)?;
    let stamp = Local::now().format("%Y-%m-%d_%H%M%S").to_string();
    let base = match id_prefix {
        Some(pfx) => format!("{pfx}{stamp}"),
        None => stamp,
    };
    for idx in 0..=999u32 {
        let id = if idx == 0 {
            base.clone()
        } else {
            format!("{base}_{idx:02}")
        };
        let final_dir = snapshots_dir.join(&id);
        if final_dir.exists() {
            continue;
        }
        let staging_dir = snapshots_dir.join(format!(".tmp-{id}"));
        match fs::create_dir(&staging_dir) {
            Ok(()) => {
                ensure_private_dir(&staging_dir)?;
                return Ok((id, staging_dir, final_dir));
            }
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => continue,
            Err(e) => {
                return Err(format!(
                    "Failed to allocate Bunker staging directory {}: {e}",
                    staging_dir.display()
                ));
            }
        }
    }
    Err("Failed to allocate unique Bunker snapshot directory".to_string())
}
