//! Path resolution, OAuth JSON, and filesystem helpers for Claude session management.

use std::fs;
use std::path::{Path, PathBuf};

use super::device_registry::{
    copy_dir_recursive, init_fresh_device_registry, is_real_dir, is_regular_file, is_symlink,
    read_json_bom_safe, remove_entry_safe, restrict_to_owner, write_json_atomic,
};

pub(super) const DESKTOP_SESSION_FILES: &[&str] = &[
    "Cookies",
    "Cookies-journal",
    "Preferences",
    "Local State",
    "TransportSecurity",
    "ant-device-registry.json",
    "ccd-ids.json",
    "dispatch-footprint-census.json",
    "DIPS",
    "DIPS-wal",
    "DIPS-shm",
    "SharedStorage",
    "SharedStorage-wal",
];
pub(super) const DESKTOP_SESSION_DIRS: &[&str] =
    &["Network", "Local Storage", "Session Storage", "IndexedDB"];
pub(super) const DESKTOP_CACHE_DIRS: &[&str] = &[
    "Cache",
    "Code Cache",
    "GPUCache",
    "DawnCache",
    "DawnGraphiteCache",
    "DawnWebGPUCache",
    "Service Worker",
    "Network Action Predictor",
    "WebStorage",
    "blob_storage",
    "Crashpad",
    "Sentry",
    "sentry",
];
pub(super) const XDG_CLAUDE_AUTH_FILES: &[&str] = &[
    ".credentials.json",
    "credentials.json",
    "auth.json",
    "oauth.json",
];

pub(super) fn claude_cli_credentials_path(home_dir: &Path) -> PathBuf {
    home_dir.join(".claude").join(".credentials.json")
}

pub(super) fn xdg_claude_dir(home_dir: &Path) -> PathBuf {
    home_dir.join(".config").join("claude")
}

fn claude_cli_config_path(home_dir: &Path) -> PathBuf {
    home_dir.join(".claude.json")
}

pub(super) fn has_desktop_auth_artifacts(claude_dir: &Path) -> bool {
    is_regular_file(&claude_dir.join("Cookies"))
        || is_regular_file(&claude_dir.join("Network").join("Cookies"))
        || is_regular_file(&claude_dir.join("Local State"))
        || is_regular_file(&claude_dir.join("Preferences"))
        || is_regular_file(&claude_dir.join("dispatch-footprint-census.json"))
        || is_real_dir(&claude_dir.join("Local Storage"))
        || is_real_dir(&claude_dir.join("Session Storage"))
        || is_real_dir(&claude_dir.join("IndexedDB"))
}

pub(super) fn read_cli_oauth_slice(
    home_dir: &Path,
) -> Option<serde_json::Map<String, serde_json::Value>> {
    let path = claude_cli_config_path(home_dir);
    if !is_regular_file(&path) {
        return None;
    }
    let content = read_json_bom_safe(&path).ok()?;
    let val: serde_json::Value = serde_json::from_str(&content).ok()?;
    let obj = val.as_object()?;
    let mut slice = serde_json::Map::new();
    for key in ["oauthAccount", "userID", "machineID", "machineId"] {
        if let Some(v) = obj.get(key)
            && !v.is_null()
        {
            slice.insert(key.to_string(), v.clone());
        }
    }
    (!slice.is_empty()).then_some(slice)
}

pub(crate) struct ParentIdsCleanOutcome {
    pub removed_names: Vec<String>,
    pub bytes_freed: u64,
    pub locked_names: Vec<String>,
}

pub(crate) fn is_claude_user_data_ids_file_name(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    lower.starts_with(".user-data-ids.") && lower.contains("claude")
}

/// Removes ONLY regular files matching `.user-data-ids.*claude*` (case-insensitive) in
/// `claude_dir.parent()`, never following symlinks and never touching other Electron apps.
pub(crate) fn clean_claude_parent_user_data_ids_with(
    claude_dir: &Path,
    remove_file_fn: &dyn Fn(&Path) -> std::io::Result<()>,
) -> ParentIdsCleanOutcome {
    let mut out = ParentIdsCleanOutcome {
        removed_names: Vec::new(),
        bytes_freed: 0,
        locked_names: Vec::new(),
    };
    let Some(parent) = claude_dir.parent() else {
        return out;
    };
    if !is_real_dir(parent) {
        return out;
    }
    let Ok(entries) = fs::read_dir(parent) else {
        return out;
    };
    let mut candidates: Vec<(String, PathBuf)> = entries
        .flatten()
        .filter_map(|e| {
            let name = e.file_name().to_str()?.to_string();
            is_claude_user_data_ids_file_name(&name).then(|| (name, e.path()))
        })
        .collect();
    candidates.sort_by(|a, b| a.0.cmp(&b.0));

    for (name, path) in candidates {
        let Ok(meta) = fs::symlink_metadata(&path) else {
            continue;
        };
        if !meta.file_type().is_file() {
            continue;
        }
        let size = meta.len();
        if remove_file_fn(&path).is_ok() {
            out.removed_names.push(name);
            out.bytes_freed += size;
        } else {
            out.locked_names.push(name);
        }
    }
    out
}

pub(crate) fn strip_cli_oauth_from_claude_json(home_dir: &Path) -> Result<bool, String> {
    let path = claude_cli_config_path(home_dir);
    if !is_regular_file(&path) {
        return Ok(false);
    }
    let content = read_json_bom_safe(&path)?;
    let Ok(mut val) = serde_json::from_str::<serde_json::Value>(&content) else {
        return Ok(false);
    };
    let Some(obj) = val.as_object_mut() else {
        return Ok(false);
    };
    let removed_oauth = obj.remove("oauthAccount").is_some();
    let removed_uid = obj.remove("userID").is_some();
    let removed_machine_upper = obj.remove("machineID").is_some();
    let removed_machine_camel = obj.remove("machineId").is_some();
    if removed_oauth || removed_uid || removed_machine_upper || removed_machine_camel {
        let updated = serde_json::to_string_pretty(&val).map_err(|e| e.to_string())?;
        write_json_atomic(&path, &updated)?;
        return Ok(true);
    }
    Ok(false)
}

pub(super) fn merge_cli_oauth_into_claude_json(
    home_dir: &Path,
    oauth_slice: &serde_json::Map<String, serde_json::Value>,
) -> Result<(), String> {
    let path = claude_cli_config_path(home_dir);
    let mut obj = if is_regular_file(&path) {
        let content = read_json_bom_safe(&path)?;
        serde_json::from_str::<serde_json::Value>(&content)
            .ok()
            .and_then(|v| v.as_object().cloned())
            .unwrap_or_default()
    } else {
        serde_json::Map::new()
    };
    for (k, v) in oauth_slice {
        obj.insert(k.clone(), v.clone());
    }
    let updated =
        serde_json::to_string_pretty(&serde_json::Value::Object(obj)).map_err(|e| e.to_string())?;
    write_json_atomic(&path, &updated)
}

pub(super) fn clean_prefixed_entries(dir: &Path, prefixes: &[&str]) -> Vec<String> {
    let mut removed = Vec::new();
    if !is_real_dir(dir) {
        return removed;
    }
    let Ok(entries) = fs::read_dir(dir) else {
        return removed;
    };
    let mut names: Vec<String> = entries
        .flatten()
        .filter_map(|e| e.file_name().to_str().map(str::to_string))
        .filter(|n| prefixes.iter().any(|p| n.starts_with(p)))
        .collect();
    names.sort();
    for name in names {
        if remove_entry_safe(&dir.join(&name)) {
            removed.push(name);
        }
    }
    removed
}

pub(super) fn clean_xdg_claude_auth(home_dir: &Path) -> Vec<String> {
    let xdg = xdg_claude_dir(home_dir);
    if !is_real_dir(&xdg) {
        return Vec::new();
    }
    let mut removed: Vec<String> = XDG_CLAUDE_AUTH_FILES
        .iter()
        .filter_map(|name| {
            let p = xdg.join(name);
            ((is_regular_file(&p) || is_symlink(&p)) && remove_entry_safe(&p))
                .then(|| format!(".config/claude/{name}"))
        })
        .collect();
    removed.extend(
        clean_prefixed_entries(&xdg, &["statsig", "telemetry"])
            .into_iter()
            .map(|n| format!(".config/claude/{n}")),
    );
    removed
}

pub(super) fn clean_cli_telemetry_artifacts(home_dir: &Path) -> Vec<String> {
    clean_prefixed_entries(&home_dir.join(".claude"), &["statsig", "telemetry"])
        .into_iter()
        .map(|n| format!(".claude/{n}"))
        .collect()
}

pub(super) fn clear_snapshot_dir(snapshot_dir: &Path) {
    if is_real_dir(snapshot_dir) {
        let _ = fs::remove_dir_all(snapshot_dir);
    }
}

pub(super) fn copy_desktop_session_entries(src_dir: &Path, dst_dir: &Path) -> (usize, bool) {
    if !is_real_dir(src_dir) {
        return (0, false);
    }
    let _ = fs::create_dir_all(dst_dir);
    let mut copied = 0;
    for name in DESKTOP_SESSION_FILES {
        let src = src_dir.join(name);
        let dst = dst_dir.join(name);
        if is_regular_file(&src) && fs::copy(&src, &dst).is_ok() {
            restrict_to_owner(&dst);
            copied += 1;
        }
    }
    for name in DESKTOP_SESSION_DIRS {
        let src = src_dir.join(name);
        let dst = dst_dir.join(name);
        if is_real_dir(&src)
            && let Ok(cnt) = copy_dir_recursive(&src, &dst)
        {
            copied += cnt;
        }
    }
    (copied, copied > 0)
}

pub(super) fn snapshot_desktop_dir(claude_dir: &Path, dst_dir: &Path) -> (bool, bool) {
    if !is_real_dir(claude_dir) {
        return (false, false);
    }
    let has_auth = has_desktop_auth_artifacts(claude_dir);
    let (_, copied) = copy_desktop_session_entries(claude_dir, dst_dir);
    (copied, has_auth)
}

pub(super) fn restore_desktop_dir(
    src_dir: &Path,
    claude_dir: &Path,
    isolated_device_id: &str,
) -> Result<usize, String> {
    fs::create_dir_all(claude_dir).map_err(|e| e.to_string())?;
    let (restored, _) = copy_desktop_session_entries(src_dir, claude_dir);
    if !is_regular_file(&claude_dir.join("ant-device-registry.json")) {
        init_fresh_device_registry(claude_dir, isolated_device_id)?;
    }
    Ok(restored)
}
