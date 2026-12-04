//! Codex CLI (`~/.codex/`) exporter with strict `auth.json` exclusion and TOML/JSONL sanitization.

use std::fs;
use std::path::{Path, PathBuf};

use crate::core::sanitize_rules::{
    is_excluded_backup_dir, is_sanitized_json_ext, is_sanitized_text_ext,
};

use super::sanitize::{
    copy_private_file, copy_sanitized_json_file, copy_sanitized_text_file, ensure_private_dir,
    is_excluded_secret_name, is_sensitive_json_key, redact_secrets_in_text, write_private_file,
};

#[derive(Debug, Clone)]
pub struct CodexScanInfo {
    pub available: bool,
    pub path_hint: Option<String>,
    pub codex_dir: Option<PathBuf>,
    pub items_count: usize,
    pub total_bytes: u64,
}

fn is_codex_excluded(name: &str) -> bool {
    if is_excluded_secret_name(name) || is_excluded_backup_dir(name) {
        return true;
    }
    matches!(
        name.trim().to_ascii_lowercase().as_str(),
        "auth.json"
            | "log"
            | "logs"
            | "visualizations"
            | "card-chrome-profile"
            | "worktrees"
            | "vendor_imports"
            | "sqlite"
            | "shell_snapshots"
    )
}

fn is_codex_allowed_top_file(name: &str) -> bool {
    matches!(
        name.trim().to_ascii_lowercase().as_str(),
        "config.toml" | "instructions.md" | "agents.md" | "models_cache.json"
    )
}

fn is_codex_allowed_top_dir(name: &str) -> bool {
    matches!(
        name.trim().to_ascii_lowercase().as_str(),
        "rules" | "memories" | "skills" | "sessions"
    )
}

fn count_codex_subtree(dir: &Path) -> (usize, u64) {
    let mut count = 0usize;
    let mut bytes = 0u64;
    let Ok(entries) = fs::read_dir(dir) else {
        return (0, 0);
    };
    for entry in entries.flatten() {
        let name = entry.file_name().to_string_lossy().to_string();
        if is_codex_excluded(&name) {
            continue;
        }
        let Ok(ft) = entry.file_type() else {
            continue;
        };
        if ft.is_symlink() {
            continue;
        }
        let p = entry.path();
        if ft.is_dir() {
            let (c, b) = count_codex_subtree(&p);
            count += c;
            bytes += b;
        } else if ft.is_file()
            && let Ok(meta) = fs::metadata(&p)
        {
            count += 1;
            bytes += meta.len();
        }
    }
    (count, bytes)
}

/// Counts only strict top-level allowlisted `~/.codex/` files and subdirectories.
fn count_codex_dir(dir: &Path) -> (usize, u64) {
    let mut count = 0usize;
    let mut bytes = 0u64;
    let Ok(entries) = fs::read_dir(dir) else {
        return (0, 0);
    };
    for entry in entries.flatten() {
        let name = entry.file_name().to_string_lossy().to_string();
        if is_codex_excluded(&name) {
            continue;
        }
        let Ok(ft) = entry.file_type() else {
            continue;
        };
        if ft.is_symlink() {
            continue;
        }
        let p = entry.path();
        if ft.is_dir() && is_codex_allowed_top_dir(&name) {
            let (c, b) = count_codex_subtree(&p);
            count += c;
            bytes += b;
        } else if ft.is_file()
            && is_codex_allowed_top_file(&name)
            && let Ok(meta) = fs::metadata(&p)
        {
            count += 1;
            bytes += meta.len();
        }
    }
    (count, bytes)
}

/// Scans `~/.codex/` for `config.toml`, instructions, skills, and session transcripts.
pub fn scan_codex_data(home_dir: &Path) -> CodexScanInfo {
    let codex_dir = home_dir.join(".codex");
    let is_real_dir = fs::symlink_metadata(&codex_dir)
        .map(|m| m.is_dir() && !m.file_type().is_symlink())
        .unwrap_or(false);
    if !is_real_dir {
        return CodexScanInfo {
            available: false,
            path_hint: None,
            codex_dir: None,
            items_count: 0,
            total_bytes: 0,
        };
    }
    let (items_count, total_bytes) = count_codex_dir(&codex_dir);
    CodexScanInfo {
        available: items_count > 0,
        path_hint: (items_count > 0).then(|| "~/.codex".to_string()),
        codex_dir: Some(codex_dir),
        items_count,
        total_bytes,
    }
}

/// Sanitizes TOML key assignments whose key matches `is_sensitive_json_key`, plus inline tokens.
pub fn sanitize_toml_text(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    for (idx, line) in raw.lines().enumerate() {
        if idx > 0 {
            out.push('\n');
        }
        let trimmed = line.trim_start();
        if trimmed.starts_with('#') || trimmed.starts_with('[') {
            out.push_str(line);
            continue;
        }
        if let Some(eq_pos) = line.find('=') {
            let key_part = line[..eq_pos]
                .trim()
                .trim_matches(|c| c == '"' || c == '\'');
            if !key_part.is_empty() && is_sensitive_json_key(key_part) {
                out.push_str(&line[..=eq_pos]);
                out.push_str(" \"[REDACTED]\"");
                continue;
            }
        }
        out.push_str(line);
    }
    if raw.ends_with('\n') {
        out.push('\n');
    }
    redact_secrets_in_text(&out)
}

fn copy_codex_file(from: &Path, to: &Path, name: &str) -> Result<u64, String> {
    let lower = name.to_ascii_lowercase();
    if lower.ends_with(".toml") {
        let raw = fs::read_to_string(from)
            .map_err(|e| format!("Failed to read {}: {e}", from.display()))?;
        let clean = sanitize_toml_text(&raw);
        write_private_file(to, clean.as_bytes())?;
        Ok(clean.len() as u64)
    } else if is_sanitized_json_ext(&lower) {
        copy_sanitized_json_file(from, to)
    } else if is_sanitized_text_ext(&lower) {
        copy_sanitized_text_file(from, to, lower.ends_with(".jsonl"))
    } else {
        copy_private_file(from, to)
    }
}

fn copy_codex_subtree(src: &Path, dst: &Path) -> Result<(usize, u64), String> {
    ensure_private_dir(dst)?;
    let mut files = 0usize;
    let mut bytes = 0u64;
    let entries =
        fs::read_dir(src).map_err(|e| format!("Failed to read {}: {e}", src.display()))?;
    for entry in entries.flatten() {
        let name = entry.file_name().to_string_lossy().to_string();
        if is_codex_excluded(&name) {
            continue;
        }
        let Ok(ft) = entry.file_type() else {
            continue;
        };
        if ft.is_symlink() {
            continue;
        }
        let from = entry.path();
        let to = dst.join(&name);
        if ft.is_dir() {
            let (sf, sb) = copy_codex_subtree(&from, &to)?;
            files += sf;
            bytes += sb;
        } else if ft.is_file() {
            bytes += copy_codex_file(&from, &to, &name)?;
            files += 1;
        }
    }
    Ok((files, bytes))
}

/// Copies only strict top-level allowlisted `~/.codex/` files and subdirectories into `dst`.
fn copy_codex_dir_filtered(src: &Path, dst: &Path) -> Result<(usize, u64), String> {
    ensure_private_dir(dst)?;
    let mut files = 0usize;
    let mut bytes = 0u64;
    let entries =
        fs::read_dir(src).map_err(|e| format!("Failed to read {}: {e}", src.display()))?;
    for entry in entries.flatten() {
        let name = entry.file_name().to_string_lossy().to_string();
        if is_codex_excluded(&name) {
            continue;
        }
        let Ok(ft) = entry.file_type() else {
            continue;
        };
        if ft.is_symlink() {
            continue;
        }
        let from = entry.path();
        let to = dst.join(&name);
        if ft.is_dir() && is_codex_allowed_top_dir(&name) {
            let (sf, sb) = copy_codex_subtree(&from, &to)?;
            files += sf;
            bytes += sb;
        } else if ft.is_file() && is_codex_allowed_top_file(&name) {
            bytes += copy_codex_file(&from, &to, &name)?;
            files += 1;
        }
    }
    Ok((files, bytes))
}

/// Exports sanitized Codex CLI data from `~/.codex/` into `dst_codex_dir`, excluding `auth.json`.
pub fn export_codex_to(home_dir: &Path, dst_codex_dir: &Path) -> Result<(usize, u64), String> {
    let scan = scan_codex_data(home_dir);
    let Some(codex_dir) = scan.codex_dir else {
        return Ok((0, 0));
    };
    if !scan.available {
        return Ok((0, 0));
    }
    copy_codex_dir_filtered(&codex_dir, dst_codex_dir)
}
