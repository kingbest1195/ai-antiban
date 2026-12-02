//! Cross-platform VS Code / Copilot configuration and workspace `.github/copilot-instructions.md` exporter.
//!
//! Safety invariant: strictly excludes `state.vscdb`, auth tokens, and Cookies.

use std::collections::HashSet;
use std::fs;
use std::path::{Path, PathBuf};

use crate::auditor::claude_exporter::decode_project_slug;

use super::sanitize::{
    copy_private_dir_filtered, copy_private_file, copy_sanitized_json_file,
    copy_sanitized_text_file, ensure_private_dir, is_excluded_secret_name, write_private_file,
};

#[derive(Debug, Clone)]
pub struct VscodeScanInfo {
    pub available: bool,
    pub path_hint: Option<String>,
    pub user_dir: Option<PathBuf>,
    pub copilot_instructions: Vec<(String, PathBuf)>,
    pub items_count: usize,
    pub total_bytes: u64,
}

/// Resolves VS Code `User` configuration directory across macOS, Windows (`%APPDATA%`), and Linux.
pub fn resolve_vscode_user_dir(home_dir: &Path) -> Option<PathBuf> {
    resolve_vscode_candidates(home_dir)
        .into_iter()
        .find(|p| p.is_dir() && !is_symlink(p))
}

/// Returns the canonical target `Code/User` directory for restore on the current OS.
pub fn target_vscode_user_dir(home_dir: &Path) -> PathBuf {
    resolve_vscode_user_dir(home_dir).unwrap_or_else(|| {
        resolve_vscode_candidates(home_dir)
            .into_iter()
            .next()
            .unwrap_or_else(|| home_dir.join(".config").join("Code").join("User"))
    })
}

fn resolve_vscode_candidates(home_dir: &Path) -> Vec<PathBuf> {
    let mut candidates = Vec::new();
    #[cfg(target_os = "macos")]
    {
        candidates.push(
            home_dir
                .join("Library")
                .join("Application Support")
                .join("Code")
                .join("User"),
        );
    }
    #[cfg(target_os = "windows")]
    {
        candidates.push(
            home_dir
                .join("AppData")
                .join("Roaming")
                .join("Code")
                .join("User"),
        );
        if let Ok(appdata) = std::env::var("APPDATA") {
            let p = PathBuf::from(appdata).join("Code").join("User");
            if !candidates.contains(&p) {
                candidates.push(p);
            }
        }
    }
    #[cfg(not(any(target_os = "macos", target_os = "windows")))]
    {
        candidates.push(home_dir.join(".config").join("Code").join("User"));
    }
    candidates
}

fn is_symlink(path: &Path) -> bool {
    fs::symlink_metadata(path)
        .map(|m| m.file_type().is_symlink())
        .unwrap_or(false)
}

fn collect_copilot_instructions(
    home_dir: &Path,
    claude_dir: &Path,
    user_dir: Option<&Path>,
) -> Vec<(String, PathBuf)> {
    let mut workspace_roots = Vec::new();
    let mut seen_roots = HashSet::new();
    let mut push_root = |p: PathBuf| {
        if p.is_dir() && seen_roots.insert(p.clone()) {
            workspace_roots.push(p);
        }
    };

    let projects_dir = claude_dir.join("projects");
    if projects_dir.is_dir()
        && let Ok(entries) = fs::read_dir(&projects_dir)
    {
        for entry in entries.flatten() {
            if entry.path().is_dir() {
                let slug = entry.file_name().to_string_lossy().to_string();
                push_root(PathBuf::from(decode_project_slug(&slug)));
            }
        }
    }

    if let Some(ud) = user_dir {
        let storage_json = ud.join("globalStorage").join("storage.json");
        if storage_json.is_file()
            && !is_symlink(&storage_json)
            && fs::metadata(&storage_json).is_ok_and(|m| m.len() <= 5 * 1024 * 1024)
            && let Ok(raw) = fs::read_to_string(&storage_json)
            && let Ok(val) = serde_json::from_str::<serde_json::Value>(&raw)
        {
            for uri in extract_vscode_workspace_uris(&val) {
                if let Ok(parsed) = url::Url::parse(&uri)
                    && parsed.scheme() == "file"
                    && let Ok(path) = parsed.to_file_path()
                {
                    push_root(path);
                }
            }
        }
    }

    let _ = home_dir;
    let mut out = Vec::new();
    let mut seen_files = HashSet::new();
    for root in workspace_roots {
        let candidate = root.join(".github").join("copilot-instructions.md");
        if candidate.is_file() && !is_symlink(&candidate) && seen_files.insert(candidate.clone()) {
            let label = root.file_name().map_or_else(
                || "workspace".to_string(),
                |n| n.to_string_lossy().into_owned(),
            );
            out.push((label, candidate));
        }
    }
    out
}

fn extract_vscode_workspace_uris(val: &serde_json::Value) -> Vec<String> {
    let mut uris = Vec::new();
    if let Some(entries) = val
        .get("openedPathsList")
        .and_then(|v| v.get("entries"))
        .and_then(|v| v.as_array())
    {
        for item in entries {
            if let Some(u) = item.get("folderUri").and_then(|s| s.as_str()) {
                uris.push(u.to_string());
            }
        }
    }
    if let Some(obj) = val
        .get("profileAssociations")
        .and_then(|v| v.get("workspaces"))
        .and_then(|v| v.as_object())
    {
        for k in obj.keys() {
            if k.starts_with("file://") {
                uris.push(k.clone());
            }
        }
    }
    uris
}

fn count_safe_files(dir: &Path) -> (usize, u64) {
    let mut count = 0usize;
    let mut bytes = 0u64;
    if let Ok(entries) = fs::read_dir(dir) {
        for entry in entries.flatten() {
            let name = entry.file_name().to_string_lossy().to_string();
            if is_excluded_secret_name(&name) {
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
                let (c, b) = count_safe_files(&p);
                count += c;
                bytes += b;
            } else if ft.is_file()
                && let Ok(meta) = fs::metadata(&p)
            {
                count += 1;
                bytes += meta.len();
            }
        }
    }
    (count, bytes)
}

/// Scans VS Code `User` settings/snippets/MCP and workspace `.github/copilot-instructions.md`.
pub fn scan_vscode_data(home_dir: &Path, claude_dir: &Path) -> VscodeScanInfo {
    let user_dir = resolve_vscode_user_dir(home_dir);
    let copilot_instructions =
        collect_copilot_instructions(home_dir, claude_dir, user_dir.as_deref());
    let mut items_count = 0usize;
    let mut total_bytes = 0u64;

    if let Some(ud) = &user_dir {
        for name in ["settings.json", "keybindings.json", "mcp.json"] {
            let p = ud.join(name);
            if p.is_file()
                && !is_symlink(&p)
                && let Ok(meta) = fs::metadata(&p)
            {
                items_count += 1;
                total_bytes += meta.len();
            }
        }
        let snippets = ud.join("snippets");
        if snippets.is_dir() && !is_symlink(&snippets) {
            let (cnt, bytes) = count_safe_files(&snippets);
            items_count += cnt;
            total_bytes += bytes;
        }
    }

    for (_, path) in &copilot_instructions {
        if let Ok(meta) = fs::metadata(path) {
            items_count += 1;
            total_bytes += meta.len();
        }
    }

    let path_hint = (items_count > 0).then(|| {
        user_dir
            .as_ref()
            .map(|p| mask_vscode_hint(p))
            .unwrap_or_else(|| "~/.github/copilot-instructions.md".to_string())
    });

    VscodeScanInfo {
        available: items_count > 0,
        path_hint,
        user_dir,
        copilot_instructions,
        items_count,
        total_bytes,
    }
}

/// Exports sanitized VS Code / Copilot configuration into `dst_vscode_dir`.
pub fn export_vscode_to(
    home_dir: &Path,
    claude_dir: &Path,
    dst_vscode_dir: &Path,
) -> Result<(usize, u64), String> {
    let scan = scan_vscode_data(home_dir, claude_dir);
    if !scan.available {
        return Ok((0, 0));
    }
    ensure_private_dir(dst_vscode_dir)?;
    let mut files = 0usize;
    let mut bytes = 0u64;

    if let Some(ud) = &scan.user_dir {
        let user_dst = dst_vscode_dir.join("User");
        ensure_private_dir(&user_dst)?;
        for name in ["settings.json", "mcp.json"] {
            let src = ud.join(name);
            if src.is_file() && !is_symlink(&src) {
                bytes += copy_sanitized_json_file(&src, &user_dst.join(name))?;
                files += 1;
            }
        }
        let kb = ud.join("keybindings.json");
        if kb.is_file() && !is_symlink(&kb) {
            bytes += copy_private_file(&kb, &user_dst.join("keybindings.json"))?;
            files += 1;
        }
        let snippets = ud.join("snippets");
        if snippets.is_dir() && !is_symlink(&snippets) {
            let (cnt, b) = copy_private_dir_filtered(&snippets, &user_dst.join("snippets"))?;
            files += cnt;
            bytes += b;
        }
    }

    if !scan.copilot_instructions.is_empty() {
        let copilot_dst = dst_vscode_dir.join("copilot-instructions");
        ensure_private_dir(&copilot_dst)?;
        let mut manifest = serde_json::Map::new();
        for (idx, (label, src)) in scan.copilot_instructions.iter().enumerate() {
            let fname = format!("{}-{:02}.md", sanitize_slug(label), idx + 1);
            bytes += copy_sanitized_text_file(src, &copilot_dst.join(&fname), false)?;
            files += 1;
            manifest.insert(
                fname,
                serde_json::Value::String(src.to_string_lossy().into_owned()),
            );
        }
        let manifest_bytes = serde_json::to_vec_pretty(&serde_json::Value::Object(manifest))
            .map_err(|e| format!("Failed to serialize VS Code manifest: {e}"))?;
        write_private_file(&dst_vscode_dir.join("workspaces.json"), &manifest_bytes)?;
        files += 1;
        bytes += manifest_bytes.len() as u64;
    }

    Ok((files, bytes))
}

fn sanitize_slug(raw: &str) -> String {
    let cleaned: String = raw
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '-' || c == '_' {
                c
            } else {
                '_'
            }
        })
        .collect();
    let trimmed = cleaned.trim_matches('_');
    if trimmed.is_empty() {
        "workspace".to_string()
    } else {
        trimmed.chars().take(48).collect()
    }
}

fn mask_vscode_hint(path: &Path) -> String {
    let s = path.to_string_lossy();
    if let Some(idx) = s.find("AppData") {
        return format!("~/{}", s[idx..].replace('\\', "/"));
    }
    if let Some(idx) = s.find("Library") {
        return format!("~/{}", &s[idx..]);
    }
    if let Some(idx) = s.find(".config") {
        return format!("~/{}", &s[idx..]);
    }
    "~/Code/User".to_string()
}
