//! Antigravity & Gemini CLI (`~/.gemini/`, `~/.antigravity/`) exporter.
//!
//! Safety invariant: strictly excludes `ant-device-registry.json`, `ccd-ids.json`,
//! `oauth_creds.json`, `google_accounts.json`, `Cookies`, `.credentials.json`, and `state.vscdb`,
//! and sanitizes `mcp_config.json` `env`/token values.

use std::fs;
use std::path::{Path, PathBuf};

use super::sanitize::{
    copy_private_dir_filtered, copy_private_file, copy_sanitized_json_file,
    copy_sanitized_text_file, ensure_private_dir, is_excluded_secret_name,
};

#[derive(Debug, Clone)]
pub struct AntigravityScanInfo {
    pub available: bool,
    pub path_hint: Option<String>,
    pub gemini_dir: Option<PathBuf>,
    pub antigravity_dir: Option<PathBuf>,
    pub items_count: usize,
    pub total_bytes: u64,
}

pub fn is_antigravity_excluded(name: &str) -> bool {
    if is_excluded_secret_name(name) {
        return true;
    }
    matches!(
        name.trim().to_ascii_lowercase().as_str(),
        "ant-device-registry.json"
            | "ccd-ids.json"
            | "oauth_creds.json"
            | "google_accounts.json"
            | "installation_id"
            | "auth.json"
            | "tmp"
            | "cache"
            | "extensions"
            | "browser_recordings"
            | "implicit"
    )
}

fn is_real_dir(path: &Path) -> bool {
    fs::symlink_metadata(path)
        .map(|m| m.is_dir() && !m.file_type().is_symlink())
        .unwrap_or(false)
}

fn is_real_file(path: &Path) -> bool {
    fs::symlink_metadata(path)
        .map(|m| m.is_file() && !m.file_type().is_symlink())
        .unwrap_or(false)
}

fn count_safe_tree(dir: &Path) -> (usize, u64) {
    let mut count = 0usize;
    let mut bytes = 0u64;
    let Ok(entries) = fs::read_dir(dir) else {
        return (0, 0);
    };
    for entry in entries.flatten() {
        let name = entry.file_name().to_string_lossy().to_string();
        if is_antigravity_excluded(&name) {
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
            let (c, b) = count_safe_tree(&p);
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

fn scan_root_stats(root: &Path, include_nested_ag: bool) -> (usize, u64) {
    if !is_real_dir(root) {
        return (0, 0);
    }
    let mut count = 0usize;
    let mut bytes = 0u64;
    for fname in ["GEMINI.md", "settings.json", "mcp_config.json"] {
        let p = root.join(fname);
        if !is_antigravity_excluded(fname)
            && is_real_file(&p)
            && let Ok(meta) = fs::metadata(&p)
        {
            count += 1;
            bytes += meta.len();
        }
    }
    for sub in ["rules", "skills", "plans", "global_workflows"] {
        let d = root.join(sub);
        if is_real_dir(&d) {
            let (c, b) = count_safe_tree(&d);
            count += c;
            bytes += b;
        }
    }
    if include_nested_ag {
        let (nc, nb) = scan_root_stats(&root.join("antigravity"), false);
        count += nc;
        bytes += nb;
    }
    (count, bytes)
}

/// Scans `~/.gemini/` and `~/.antigravity/` for rules, skills, plans, `GEMINI.md`, and `mcp_config.json`.
pub fn scan_antigravity_data(home_dir: &Path) -> AntigravityScanInfo {
    let gemini_cand = home_dir.join(".gemini");
    let ag_cand = home_dir.join(".antigravity");
    let gemini_dir = is_real_dir(&gemini_cand).then_some(gemini_cand);
    let antigravity_dir = is_real_dir(&ag_cand).then_some(ag_cand);

    let mut items_count = 0usize;
    let mut total_bytes = 0u64;
    if let Some(gd) = &gemini_dir {
        let (c, b) = scan_root_stats(gd, true);
        items_count += c;
        total_bytes += b;
    }
    if let Some(ad) = &antigravity_dir {
        let (c, b) = scan_root_stats(ad, false);
        items_count += c;
        total_bytes += b;
    }

    let path_hint = match (&gemini_dir, &antigravity_dir) {
        (Some(_), Some(_)) => Some("~/.gemini + ~/.antigravity".to_string()),
        (Some(_), None) => Some("~/.gemini".to_string()),
        (None, Some(_)) => Some("~/.antigravity".to_string()),
        (None, None) => None,
    };

    AntigravityScanInfo {
        available: items_count > 0,
        path_hint,
        gemini_dir,
        antigravity_dir,
        items_count,
        total_bytes,
    }
}

fn export_safe_root(
    src_root: &Path,
    dst_root: &Path,
    include_nested_ag: bool,
) -> Result<(usize, u64), String> {
    if !is_real_dir(src_root) {
        return Ok((0, 0));
    }
    let mut files = 0usize;
    let mut bytes = 0u64;

    for fname in ["GEMINI.md", "settings.json", "mcp_config.json"] {
        if is_antigravity_excluded(fname) {
            continue;
        }
        let src = src_root.join(fname);
        if is_real_file(&src) {
            ensure_private_dir(dst_root)?;
            let dst = dst_root.join(fname);
            let b = if fname.ends_with(".json") {
                copy_sanitized_json_file(&src, &dst)?
            } else {
                copy_sanitized_text_file(&src, &dst, false)?
            };
            files += 1;
            bytes += b;
        }
    }

    for sub in ["rules", "skills", "plans", "global_workflows"] {
        let src_sub = src_root.join(sub);
        if is_real_dir(&src_sub) {
            ensure_private_dir(dst_root)?;
            let (sf, sb) = copy_antigravity_dir(&src_sub, &dst_root.join(sub))?;
            files += sf;
            bytes += sb;
        }
    }

    if include_nested_ag {
        let nested = src_root.join("antigravity");
        if is_real_dir(&nested) {
            let (nf, nb) = export_safe_root(&nested, &dst_root.join("antigravity"), false)?;
            files += nf;
            bytes += nb;
        }
    }

    Ok((files, bytes))
}

fn copy_antigravity_dir(src: &Path, dst: &Path) -> Result<(usize, u64), String> {
    ensure_private_dir(dst)?;
    let mut files = 0usize;
    let mut bytes = 0u64;
    let entries =
        fs::read_dir(src).map_err(|e| format!("Failed to read {}: {e}", src.display()))?;
    for entry in entries.flatten() {
        let name = entry.file_name().to_string_lossy().to_string();
        if is_antigravity_excluded(&name) {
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
            let (sf, sb) = copy_private_dir_filtered(&from, &to)?;
            files += sf;
            bytes += sb;
        } else if ft.is_file() {
            let lower = name.to_ascii_lowercase();
            let b = if lower.ends_with(".json") {
                copy_sanitized_json_file(&from, &to)?
            } else if lower.ends_with(".md")
                || lower.ends_with(".txt")
                || lower.ends_with(".yaml")
                || lower.ends_with(".yml")
                || lower.ends_with(".toml")
            {
                copy_sanitized_text_file(&from, &to, false)?
            } else {
                copy_private_file(&from, &to)?
            };
            files += 1;
            bytes += b;
        }
    }
    Ok((files, bytes))
}

/// Exports sanitized Antigravity and Gemini CLI artifacts into `dst_ag_dir`.
pub fn export_antigravity_to(home_dir: &Path, dst_ag_dir: &Path) -> Result<(usize, u64), String> {
    let scan = scan_antigravity_data(home_dir);
    if !scan.available {
        return Ok((0, 0));
    }
    ensure_private_dir(dst_ag_dir)?;
    let mut files = 0usize;
    let mut bytes = 0u64;

    if let Some(gd) = &scan.gemini_dir {
        let (gf, gb) = export_safe_root(gd, &dst_ag_dir.join("gemini"), true)?;
        files += gf;
        bytes += gb;
    }
    if let Some(ad) = &scan.antigravity_dir {
        let (af, ab) = export_safe_root(ad, &dst_ag_dir.join("dot_antigravity"), false)?;
        files += af;
        bytes += ab;
    }

    Ok((files, bytes))
}
