//! Source registry and snapshot population across all Bunker 2.0 local AI sources.

use std::fs;
use std::path::Path;

use crate::auditor::claude_exporter::{get_claude_desktop_config_path, scan_claude_dir};

use super::antigravity_export::{export_antigravity_to, scan_antigravity_data};
use super::codex_export::{export_codex_to, scan_codex_data};
use super::cursor_export::{export_cursor_to, scan_cursor_data};
use super::sanitize::{
    copy_private_dir_filtered, copy_private_file, copy_sanitized_json_file,
    is_excluded_secret_name,
};
use super::vscode_export::{export_vscode_to, scan_vscode_data};
use super::{BunkerSourceSummary, bunker_web_exports_dir};

/// Collects metadata summaries for every Bunker source without copying secrets.
pub fn collect_source_summaries(app_data_dir: &Path, home_dir: &Path) -> Vec<BunkerSourceSummary> {
    let claude_dir = home_dir.join(".claude");
    let claude_scan = scan_claude_dir(&claude_dir, home_dir);
    let desktop_cfg = get_claude_desktop_config_path(home_dir);
    let cursor_scan = scan_cursor_data(home_dir, &claude_dir);
    let codex_scan = scan_codex_data(home_dir);
    let ag_scan = scan_antigravity_data(home_dir);
    let vscode_scan = scan_vscode_data(home_dir, &claude_dir);
    let web_exports_dir = bunker_web_exports_dir(app_data_dir);
    let (web_count, web_bytes) = count_dir_items(&web_exports_dir);

    vec![
        BunkerSourceSummary {
            kind: "claude_code".to_string(),
            available: claude_scan.exists || claude_scan.has_claude_json,
            label: "Claude Code (~/.claude)".to_string(),
            path_hint: (claude_scan.exists || claude_scan.has_claude_json)
                .then(|| "~/.claude".to_string()),
            items_count: claude_scan.projects_count + claude_scan.plans_count,
            total_bytes: claude_scan.total_size_bytes,
        },
        BunkerSourceSummary {
            kind: "claude_desktop".to_string(),
            available: desktop_cfg.is_some(),
            label: "Claude Desktop (MCP & config)".to_string(),
            path_hint: desktop_cfg.as_ref().map(|p| {
                p.file_name()
                    .map_or_else(String::new, |n| n.to_string_lossy().into_owned())
            }),
            items_count: usize::from(desktop_cfg.is_some()),
            total_bytes: desktop_cfg
                .as_ref()
                .and_then(|p| fs::metadata(p).ok())
                .map_or(0, |m| m.len()),
        },
        BunkerSourceSummary {
            kind: "cursor".to_string(),
            available: cursor_scan.available,
            label: "Cursor IDE (settings, MCP & .mdc rules)".to_string(),
            path_hint: cursor_scan.path_hint,
            items_count: cursor_scan.items_count,
            total_bytes: cursor_scan.total_bytes,
        },
        BunkerSourceSummary {
            kind: "codex".to_string(),
            available: codex_scan.available,
            label: "Codex CLI (~/.codex)".to_string(),
            path_hint: codex_scan.path_hint,
            items_count: codex_scan.items_count,
            total_bytes: codex_scan.total_bytes,
        },
        BunkerSourceSummary {
            kind: "antigravity".to_string(),
            available: ag_scan.available,
            label: "Antigravity & Gemini CLI".to_string(),
            path_hint: ag_scan.path_hint,
            items_count: ag_scan.items_count,
            total_bytes: ag_scan.total_bytes,
        },
        BunkerSourceSummary {
            kind: "vscode".to_string(),
            available: vscode_scan.available,
            label: "VS Code & Copilot".to_string(),
            path_hint: vscode_scan.path_hint,
            items_count: vscode_scan.items_count,
            total_bytes: vscode_scan.total_bytes,
        },
        BunkerSourceSummary {
            kind: "web_export".to_string(),
            available: web_count > 0,
            label: "Web Export (Claude / ChatGPT)".to_string(),
            path_hint: (web_count > 0).then(|| web_exports_dir.to_string_lossy().into_owned()),
            items_count: web_count,
            total_bytes: web_bytes,
        },
    ]
}

/// Copies all available, sanitized local AI sources into `staging_dir`.
pub fn populate_sources_into_snapshot(
    staging_dir: &Path,
    home_dir: &Path,
) -> Result<(usize, u64, Vec<String>), String> {
    let claude_dir = home_dir.join(".claude");
    let mut files_count = 0usize;
    let mut total_bytes = 0u64;
    let mut sources = Vec::new();

    let (cc_files, cc_bytes) = copy_claude_code_sources(&claude_dir, home_dir, staging_dir)?;
    if cc_files > 0 {
        sources.push("claude_code".to_string());
        files_count += cc_files;
        total_bytes += cc_bytes;
    }

    if let Some(desktop_cfg) = get_claude_desktop_config_path(home_dir) {
        let dst = staging_dir
            .join("configs")
            .join("claude_desktop_config.json");
        let bytes = copy_sanitized_json_file(&desktop_cfg, &dst)?;
        sources.push("claude_desktop".to_string());
        files_count += 1;
        total_bytes += bytes;
    }

    let (cur_files, cur_bytes, _cur_mcps) =
        export_cursor_to(home_dir, &claude_dir, &staging_dir.join("cursor"))?;
    if cur_files > 0 {
        sources.push("cursor".to_string());
        files_count += cur_files;
        total_bytes += cur_bytes;
    }

    let (codex_files, codex_bytes) = export_codex_to(home_dir, &staging_dir.join("codex"))?;
    if codex_files > 0 {
        sources.push("codex".to_string());
        files_count += codex_files;
        total_bytes += codex_bytes;
    }

    let (ag_files, ag_bytes) = export_antigravity_to(home_dir, &staging_dir.join("antigravity"))?;
    if ag_files > 0 {
        sources.push("antigravity".to_string());
        files_count += ag_files;
        total_bytes += ag_bytes;
    }

    let (vs_files, vs_bytes) =
        export_vscode_to(home_dir, &claude_dir, &staging_dir.join("vscode"))?;
    if vs_files > 0 {
        sources.push("vscode".to_string());
        files_count += vs_files;
        total_bytes += vs_bytes;
    }

    Ok((files_count, total_bytes, sources))
}

fn copy_claude_code_sources(
    claude_dir: &Path,
    home_dir: &Path,
    snapshot_dir: &Path,
) -> Result<(usize, u64), String> {
    let mut files = 0usize;
    let mut bytes = 0u64;

    if claude_dir.is_dir() {
        for sub in ["projects", "plans", "skills"] {
            let src = claude_dir.join(sub);
            if src.is_dir() {
                let (f, b) = copy_private_dir_filtered(&src, &snapshot_dir.join(sub))?;
                files += f;
                bytes += b;
            }
        }
        for item in ["CLAUDE.md", "history.jsonl", "settings.json"] {
            if is_excluded_secret_name(item) {
                continue;
            }
            let src = claude_dir.join(item);
            if src.is_file() {
                let dst = snapshot_dir.join(item);
                let b = if item.ends_with(".json") {
                    copy_sanitized_json_file(&src, &dst)?
                } else {
                    copy_private_file(&src, &dst)?
                };
                files += 1;
                bytes += b;
            }
        }
    }

    let cli_cfg = home_dir.join(".claude.json");
    if cli_cfg.is_file() {
        let dst = snapshot_dir.join("configs").join("claude_cli_config.json");
        bytes += copy_sanitized_json_file(&cli_cfg, &dst)?;
        files += 1;
    }

    Ok((files, bytes))
}

pub fn count_dir_items(dir: &Path) -> (usize, u64) {
    if !dir.is_dir() {
        return (0, 0);
    }
    let mut count = 0usize;
    let mut bytes = 0u64;
    if let Ok(entries) = fs::read_dir(dir) {
        for entry in entries.flatten() {
            let p = entry.path();
            if p.is_dir() {
                let (c, b) = count_dir_items(&p);
                count += c;
                bytes += b;
            } else if p.is_file()
                && let Ok(meta) = fs::metadata(&p)
            {
                count += 1;
                bytes += meta.len();
            }
        }
    }
    (count, bytes)
}
