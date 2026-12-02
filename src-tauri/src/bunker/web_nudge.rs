//! Proactive Zero-Telemetry Web-Export nudge (from local `ai_dna_stats.json`)
//! and `~/Downloads` auto-detect for recent `data-*.zip` / `conversations*.json` files.

use std::fs;
use std::path::{Path, PathBuf};
use std::time::UNIX_EPOCH;

use chrono::{Local, NaiveDate};
use serde::{Deserialize, Serialize};

use crate::core::context_teleport::ContextTeleportResult;
use crate::state::{AI_DNA_STATS_FILE_NAME, AiRhythmStats, AiRhythmSummary};

use super::sanitize::write_private_file;
use super::{WebExportConvertResult, bunker_web_exports_dir};

pub const WEB_EXPORT_FRESH_DAYS: u64 = 14;
pub const DOWNLOADS_SCAN_WINDOW_SECS: u64 = 48 * 3600;
const IMPORT_LEDGER_FILENAME: &str = "web_export_imports.json";
const MAX_LEDGER_ENTRIES: usize = 100;

pub const CLAUDE_EXPORT_URL: &str = "https://claude.ai/settings/data-privacy-controls";
pub const CHATGPT_EXPORT_URL: &str = "https://chatgpt.com/#settings/DataControls";

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WebExportNudge {
    pub should_nudge: bool,
    pub days_since_export: Option<u64>,
    pub recommended_url: Option<String>,
    pub recommended_provider: Option<String>,
    pub active_providers: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DetectedWebExport {
    pub path: String,
    pub file_name: String,
    pub size_bytes: u64,
    pub modified_at: u64,
    pub age_hours: u64,
    pub kind: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WebExportImportResult {
    pub convert: WebExportConvertResult,
    pub teleport: ContextTeleportResult,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct ImportedExportEntry {
    path: String,
    file_name: String,
    size_bytes: u64,
    modified_at: u64,
    imported_at: u64,
}

fn ledger_path(app_data_dir: &Path) -> PathBuf {
    app_data_dir.join("bunker").join(IMPORT_LEDGER_FILENAME)
}

fn mtime_secs(path: &Path) -> Option<u64> {
    fs::metadata(path)
        .ok()
        .and_then(|m| m.modified().ok())
        .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
        .map(|d| d.as_secs())
}

/// Finds the latest web-export timestamp (in Unix seconds) inside `bunker/web-exports`.
pub fn latest_web_export_timestamp(app_data_dir: &Path) -> Option<u64> {
    let dir = bunker_web_exports_dir(app_data_dir);
    let entries = fs::read_dir(&dir).ok()?;
    let mut latest: Option<u64> = None;
    for entry in entries.flatten() {
        let name = entry.file_name().to_string_lossy().to_string();
        if name.starts_with('.') {
            continue;
        }
        let p = entry.path();
        if !p.is_dir() {
            continue;
        }
        let prompt = p.join("RESTORE_PROMPT.md");
        let ts = mtime_secs(&prompt).or_else(|| mtime_secs(&p));
        if let Some(t) = ts {
            latest = Some(latest.map_or(t, |prev| prev.max(t)));
        }
    }
    latest
}

/// Evaluates Web-Export nudge directly from `<app_data_dir>/ai_dna_stats.json` and local exports.
pub fn check_web_export_nudge_in(app_data_dir: &Path, now_secs: u64) -> WebExportNudge {
    let today = Local::now().date_naive();
    check_web_export_nudge_at(app_data_dir, today, now_secs)
}

/// Deterministic helper for tests using an explicit `today` calendar date.
pub fn check_web_export_nudge_at(
    app_data_dir: &Path,
    today: NaiveDate,
    now_secs: u64,
) -> WebExportNudge {
    let stats_path = app_data_dir.join(AI_DNA_STATS_FILE_NAME);
    let stats = fs::read_to_string(&stats_path)
        .ok()
        .and_then(|raw| serde_json::from_str::<AiRhythmStats>(&raw).ok())
        .unwrap_or_default();
    let summary = stats.build_summary_at(WEB_EXPORT_FRESH_DAYS as u32, today);
    check_web_export_nudge_with_summary(app_data_dir, &summary, now_secs)
}

/// Evaluates Web-Export nudge from an `AiRhythmSummary` (over last 14d) + Bunker web exports.
pub fn check_web_export_nudge_with_summary(
    app_data_dir: &Path,
    summary_14d: &AiRhythmSummary,
    now_secs: u64,
) -> WebExportNudge {
    let mut claude_hits = 0u32;
    let mut chatgpt_hits = 0u32;
    for item in &summary_14d.product_totals {
        if item.product == "claude" {
            claude_hits = item.hits;
        } else if item.product == "chatgpt" {
            chatgpt_hits = item.hits;
        }
    }

    let mut active_providers = Vec::new();
    if claude_hits > 0 {
        active_providers.push("claude".to_string());
    }
    if chatgpt_hits > 0 {
        active_providers.push("chatgpt".to_string());
    }

    let latest_ts = latest_web_export_timestamp(app_data_dir);
    let days_since_export = latest_ts.map(|ts| now_secs.saturating_sub(ts) / 86_400);
    let has_fresh_export =
        latest_ts.is_some_and(|ts| now_secs.saturating_sub(ts) < WEB_EXPORT_FRESH_DAYS * 86_400);

    if active_providers.is_empty() || has_fresh_export {
        return WebExportNudge {
            should_nudge: false,
            days_since_export,
            recommended_url: None,
            recommended_provider: None,
            active_providers,
        };
    }

    let (provider, url) = if claude_hits >= chatgpt_hits {
        ("claude", CLAUDE_EXPORT_URL)
    } else {
        ("chatgpt", CHATGPT_EXPORT_URL)
    };

    WebExportNudge {
        should_nudge: true,
        days_since_export,
        recommended_url: Some(url.to_string()),
        recommended_provider: Some(provider.to_string()),
        active_providers,
    }
}

fn is_candidate_web_export_name(lower_name: &str) -> Option<&'static str> {
    if lower_name.starts_with("data-") && lower_name.ends_with(".zip") {
        Some("zip")
    } else if lower_name.starts_with("conversations") && lower_name.ends_with(".json") {
        Some("json")
    } else {
        None
    }
}

fn load_import_ledger(app_data_dir: &Path) -> Vec<ImportedExportEntry> {
    let path = ledger_path(app_data_dir);
    fs::read_to_string(&path)
        .ok()
        .and_then(|raw| serde_json::from_str::<Vec<ImportedExportEntry>>(&raw).ok())
        .unwrap_or_default()
}

/// Records `source_path` in the local Bunker ledger so it is not re-suggested in `Downloads`.
pub fn record_imported_web_export(
    app_data_dir: &Path,
    source_path: &Path,
    now_secs: u64,
) -> Result<(), String> {
    let meta = fs::metadata(source_path).map_err(|e| {
        format!(
            "Не удалось прочитать метаданные {}: {e}",
            source_path.display()
        )
    })?;
    let modified_at = mtime_secs(source_path).unwrap_or(now_secs);
    let file_name = source_path
        .file_name()
        .map_or_else(String::new, |n| n.to_string_lossy().into_owned());
    let path_str = fs::canonicalize(source_path)
        .unwrap_or_else(|_| source_path.to_path_buf())
        .to_string_lossy()
        .into_owned();

    let mut entries = load_import_ledger(app_data_dir);
    entries.retain(|e| {
        !(e.path == path_str && e.size_bytes == meta.len() && e.modified_at == modified_at)
    });
    entries.push(ImportedExportEntry {
        path: path_str,
        file_name,
        size_bytes: meta.len(),
        modified_at,
        imported_at: now_secs,
    });
    if entries.len() > MAX_LEDGER_ENTRIES {
        let drop_n = entries.len() - MAX_LEDGER_ENTRIES;
        entries.drain(0..drop_n);
    }

    let bytes = serde_json::to_vec_pretty(&entries)
        .map_err(|e| format!("Ошибка сериализации списка импортов: {e}"))?;
    write_private_file(&ledger_path(app_data_dir), &bytes)
}

/// Scans `downloads_dir` for recent (`< 48h`), not-yet-imported `data-*.zip` / `conversations*.json`.
pub fn scan_downloads_web_exports_in(
    app_data_dir: &Path,
    downloads_dir: &Path,
    now_secs: u64,
) -> Vec<DetectedWebExport> {
    if !downloads_dir.is_dir() {
        return Vec::new();
    }
    let ledger = load_import_ledger(app_data_dir);
    let Ok(entries) = fs::read_dir(downloads_dir) else {
        return Vec::new();
    };

    let mut found = Vec::new();
    for entry in entries.flatten() {
        let Ok(ft) = entry.file_type() else {
            continue;
        };
        if !ft.is_file() || ft.is_symlink() {
            continue;
        }
        let file_name = entry.file_name().to_string_lossy().into_owned();
        let lower = file_name.to_ascii_lowercase();
        let Some(kind) = is_candidate_web_export_name(&lower) else {
            continue;
        };
        let path = entry.path();
        let Ok(meta) = fs::metadata(&path) else {
            continue;
        };
        let Some(modified_at) = mtime_secs(&path) else {
            continue;
        };
        let age_secs = now_secs.saturating_sub(modified_at);
        if age_secs > DOWNLOADS_SCAN_WINDOW_SECS {
            continue;
        }

        let canon = fs::canonicalize(&path)
            .unwrap_or_else(|_| path.clone())
            .to_string_lossy()
            .into_owned();
        let already_imported = ledger.iter().any(|e| {
            (e.path == canon || e.file_name == file_name)
                && e.size_bytes == meta.len()
                && e.modified_at == modified_at
        });
        if already_imported {
            continue;
        }

        found.push(DetectedWebExport {
            path: path.to_string_lossy().into_owned(),
            file_name,
            size_bytes: meta.len(),
            modified_at,
            age_hours: age_secs / 3600,
            kind: kind.to_string(),
        });
    }

    found.sort_by(|a, b| {
        b.modified_at
            .cmp(&a.modified_at)
            .then_with(|| a.file_name.cmp(&b.file_name))
    });
    found
}
