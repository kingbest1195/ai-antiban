//! Claude Desktop & Claude Code CLI session snapshot, restore, and cache/auth cleanup.

use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};

use super::device_registry::{
    create_private_file, init_fresh_device_registry, is_real_dir, is_regular_file, is_symlink,
    read_json_bom_safe, remove_entry_safe, restrict_to_owner, write_json_atomic,
};
use super::keychain::{KeychainBackend, OsKeychainBackend};
use super::session_helpers::{
    DESKTOP_CACHE_DIRS, DESKTOP_SESSION_DIRS, DESKTOP_SESSION_FILES, XDG_CLAUDE_AUTH_FILES,
    clear_snapshot_dir, merge_cli_oauth_into_claude_json, read_cli_oauth_slice,
    restore_desktop_dir, snapshot_desktop_dir,
};

pub(super) use super::session_helpers::{
    claude_cli_credentials_path, clean_cli_telemetry_artifacts, clean_prefixed_entries,
    clean_xdg_claude_auth, xdg_claude_dir,
};
pub(crate) use super::session_helpers::{
    clean_claude_parent_user_data_ids_with, strip_cli_oauth_from_claude_json,
};

const SNAPSHOT_CLI_CREDS: &str = "cli_credentials.json";
const SNAPSHOT_CLI_OAUTH: &str = "cli_oauth.json";
const SNAPSHOT_KEYCHAIN_BIN: &str = "cli_keychain.bin";
const SNAPSHOT_XDG_DIR: &str = "xdg_claude";

/// Removes active Claude Desktop session/device artifacts, parent `.user-data-ids.*claude*`
/// files, and (when `home_dir` is provided) Claude Code CLI credentials (`.claude/.credentials.json`,
/// `oauthAccount`/`userID`/`machineID` in `.claude.json`, `~/.config/claude` auth, Keychain) while
/// strictly preserving `claude_desktop_config.json`, `.claude/settings.json`, `mcpServers`, and `projects`.
pub(super) fn clean_claude_auth_artifacts_with_keychain(
    claude_dirs: &[PathBuf],
    home_dir: Option<&Path>,
    keychain: &dyn KeychainBackend,
) -> Result<usize, String> {
    let mut removed = 0;
    for claude_dir in claude_dirs {
        if is_real_dir(claude_dir) {
            for name in DESKTOP_SESSION_FILES {
                if remove_entry_safe(&claude_dir.join(name)) {
                    removed += 1;
                }
            }
            for dir in DESKTOP_SESSION_DIRS.iter().chain(DESKTOP_CACHE_DIRS.iter()) {
                if remove_entry_safe(&claude_dir.join(dir)) {
                    removed += 1;
                }
            }
            removed +=
                clean_prefixed_entries(&claude_dir.join("Network"), &["Reporting and Nel"]).len();
        }
        let parent_outcome =
            clean_claude_parent_user_data_ids_with(claude_dir, &|p| fs::remove_file(p));
        removed += parent_outcome.removed_names.len();
    }
    if let Some(home) = home_dir {
        let creds = claude_cli_credentials_path(home);
        if (is_regular_file(&creds) || is_symlink(&creds)) && fs::remove_file(&creds).is_ok() {
            removed += 1;
        }
        if strip_cli_oauth_from_claude_json(home)? {
            removed += 1;
        }
        removed += clean_xdg_claude_auth(home).len();
        removed += clean_cli_telemetry_artifacts(home).len();
    }
    if keychain.delete()? {
        removed += 1;
    }
    Ok(removed)
}

pub fn clean_claude_auth_artifacts(
    claude_dir: &Path,
    home_dir: Option<&Path>,
) -> Result<usize, String> {
    clean_claude_auth_artifacts_with_keychain(
        &[claude_dir.to_path_buf()],
        home_dir,
        &OsKeychainBackend,
    )
}

pub(super) fn snapshot_claude_session_with_home_and_keychain(
    claude_dirs: &[PathBuf],
    home_dir: Option<&Path>,
    keychain: &dyn KeychainBackend,
    snapshot_dir: &Path,
) -> Result<(bool, bool), String> {
    let desktop_exists = claude_dirs.iter().any(|d| is_real_dir(d));
    let cli_creds_exists =
        home_dir.is_some_and(|h| is_regular_file(&claude_cli_credentials_path(h)));
    let cli_oauth = home_dir.and_then(read_cli_oauth_slice);
    let xdg_has_auth = home_dir.is_some_and(|h| {
        let xdg = xdg_claude_dir(h);
        is_real_dir(&xdg)
            && XDG_CLAUDE_AUTH_FILES
                .iter()
                .any(|n| is_regular_file(&xdg.join(n)))
    });
    let keychain_data = keychain.read().filter(|b| !b.is_empty());

    if !desktop_exists
        && !cli_creds_exists
        && cli_oauth.is_none()
        && !xdg_has_auth
        && keychain_data.is_none()
    {
        return Ok((false, false));
    }

    clear_snapshot_dir(snapshot_dir);
    fs::create_dir_all(snapshot_dir).map_err(|e| e.to_string())?;
    let mut copied_any = false;
    let mut has_real_auth = cli_creds_exists
        || xdg_has_auth
        || keychain_data.is_some()
        || cli_oauth
            .as_ref()
            .is_some_and(|m| m.contains_key("oauthAccount") || m.contains_key("userID"));

    for (idx, claude_dir) in claude_dirs.iter().enumerate() {
        let target = if idx == 0 {
            snapshot_dir.to_path_buf()
        } else {
            snapshot_dir.join(format!("alt_{idx}"))
        };
        let (copied, auth) = snapshot_desktop_dir(claude_dir, &target);
        copied_any |= copied;
        has_real_auth |= auth;
    }

    if let Some(home) = home_dir {
        let creds_src = claude_cli_credentials_path(home);
        if is_regular_file(&creds_src) {
            let dst = snapshot_dir.join(SNAPSHOT_CLI_CREDS);
            if fs::copy(&creds_src, &dst).is_ok() {
                restrict_to_owner(&dst);
                copied_any = true;
            }
        }
        if let Some(oauth) = cli_oauth {
            let json = serde_json::to_string_pretty(&serde_json::Value::Object(oauth))
                .map_err(|e| e.to_string())?;
            write_json_atomic(&snapshot_dir.join(SNAPSHOT_CLI_OAUTH), &json)?;
            copied_any = true;
        }
        if xdg_has_auth {
            let xdg_src = xdg_claude_dir(home);
            let xdg_dst = snapshot_dir.join(SNAPSHOT_XDG_DIR);
            fs::create_dir_all(&xdg_dst).map_err(|e| e.to_string())?;
            for name in XDG_CLAUDE_AUTH_FILES {
                let src = xdg_src.join(name);
                let dst = xdg_dst.join(name);
                if is_regular_file(&src) && fs::copy(&src, &dst).is_ok() {
                    restrict_to_owner(&dst);
                    copied_any = true;
                }
            }
        }
    }

    if let Some(bytes) = keychain_data {
        let kc_path = snapshot_dir.join(SNAPSHOT_KEYCHAIN_BIN);
        let mut f = create_private_file(&kc_path).map_err(|e| e.to_string())?;
        f.write_all(&bytes).map_err(|e| e.to_string())?;
        f.sync_all().map_err(|e| e.to_string())?;
        restrict_to_owner(&kc_path);
        copied_any = true;
    }

    Ok((copied_any, has_real_auth))
}

pub(super) fn clean_claude_caches_with_dirs(
    claude_dirs: &[PathBuf],
    home_dir: Option<&Path>,
) -> Result<usize, String> {
    let mut cleaned_count = 0;
    for claude_dir in claude_dirs {
        if !is_real_dir(claude_dir) {
            continue;
        }
        for name in DESKTOP_CACHE_DIRS {
            if remove_entry_safe(&claude_dir.join(name)) {
                cleaned_count += 1;
            }
        }
        cleaned_count +=
            clean_prefixed_entries(&claude_dir.join("Network"), &["Reporting and Nel"]).len();
    }
    if let Some(home) = home_dir {
        cleaned_count += clean_cli_telemetry_artifacts(home).len();
        cleaned_count +=
            clean_prefixed_entries(&xdg_claude_dir(home), &["statsig", "telemetry"]).len();
    }
    Ok(cleaned_count)
}

pub(super) fn restore_claude_session_with_home_and_keychain(
    snapshot_dir: &Path,
    claude_dirs: &[PathBuf],
    home_dir: Option<&Path>,
    keychain: &dyn KeychainBackend,
    isolated_device_id: &str,
) -> Result<usize, String> {
    // Always purge previous account artifacts & keychain first so nothing leaks across profiles.
    clean_claude_auth_artifacts_with_keychain(claude_dirs, home_dir, keychain)?;
    if !is_real_dir(snapshot_dir) {
        for claude_dir in claude_dirs {
            init_fresh_device_registry(claude_dir, isolated_device_id)?;
        }
        return Ok(0);
    }
    let mut restored = 0;
    for (idx, claude_dir) in claude_dirs.iter().enumerate() {
        let src = if idx == 0 {
            snapshot_dir.to_path_buf()
        } else {
            snapshot_dir.join(format!("alt_{idx}"))
        };
        restored += restore_desktop_dir(&src, claude_dir, isolated_device_id)?;
    }

    if let Some(home) = home_dir {
        let cli_creds_snap = snapshot_dir.join(SNAPSHOT_CLI_CREDS);
        if is_regular_file(&cli_creds_snap) {
            let dst = claude_cli_credentials_path(home);
            if let Some(parent) = dst.parent() {
                fs::create_dir_all(parent).map_err(|e| e.to_string())?;
            }
            fs::copy(&cli_creds_snap, &dst).map_err(|e| e.to_string())?;
            restrict_to_owner(&dst);
            restored += 1;
        }
        let cli_oauth_snap = snapshot_dir.join(SNAPSHOT_CLI_OAUTH);
        if is_regular_file(&cli_oauth_snap)
            && let Ok(content) = read_json_bom_safe(&cli_oauth_snap)
            && let Ok(serde_json::Value::Object(map)) = serde_json::from_str(&content)
        {
            merge_cli_oauth_into_claude_json(home, &map)?;
            restored += 1;
        }
        let xdg_snap = snapshot_dir.join(SNAPSHOT_XDG_DIR);
        if is_real_dir(&xdg_snap) {
            let xdg_dst = xdg_claude_dir(home);
            fs::create_dir_all(&xdg_dst).map_err(|e| e.to_string())?;
            for name in XDG_CLAUDE_AUTH_FILES {
                let src = xdg_snap.join(name);
                let dst = xdg_dst.join(name);
                if is_regular_file(&src) {
                    fs::copy(&src, &dst).map_err(|e| e.to_string())?;
                    restrict_to_owner(&dst);
                    restored += 1;
                }
            }
        }
    }

    let kc_snap = snapshot_dir.join(SNAPSHOT_KEYCHAIN_BIN);
    if is_regular_file(&kc_snap)
        && let Ok(bytes) = fs::read(&kc_snap)
        && !bytes.is_empty()
    {
        keychain.write(&bytes)?;
        restored += 1;
    }

    Ok(restored)
}
