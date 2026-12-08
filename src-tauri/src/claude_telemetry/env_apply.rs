//! Layer 1 application for Claude Code `settings.json`, macOS shell RC, and Windows `HKCU\Environment`.

use std::collections::HashSet;
use std::path::Path;

use super::journal::{
    ClaudeTelemetryJournal, EnvBackend, TelemetryTarget, json_string_value,
    load_journal_or_default, mark_applied, read_utf8_opt, save_journal, upsert_entry,
};
use super::rollback::{
    apply_json_entry_restore, restore_shell_entry, restore_win_env_entry, rollback_in,
};
use super::{
    CLAUDE_PRIVACY_RC_END, CLAUDE_PRIVACY_RC_START, ClaudeTelemetryApplyReport,
    STRICT_EXTRA_SETTINGS_VARS, env_vars_for_global, env_vars_for_settings,
};
use crate::state::ClaudeTelemetryProfile;
use crate::sysproxy::fs::{Fs, WriteMode};
use crate::sysproxy::{acquire_claude_settings_lock, jsonc, upsert_marked_block};

const ENV_OBJECT_KEY: &str = "env";

fn build_shell_privacy_block(profile: ClaudeTelemetryProfile) -> String {
    let mut lines = vec![CLAUDE_PRIVACY_RC_START.to_string()];
    for (k, v) in env_vars_for_global(profile) {
        lines.push(format!("export {k}=\"{v}\""));
    }
    lines.push(CLAUDE_PRIVACY_RC_END.to_string());
    lines.join("\n")
}

/// Applies `profile` (`Safe` or `Strict`) across settings files, shell profiles, and Windows env.
#[allow(clippy::too_many_arguments)]
pub fn apply_in(
    fs: &dyn Fs,
    env: &dyn EnvBackend,
    journal_path: &Path,
    lock_dir: Option<&Path>,
    settings_paths: &[std::path::PathBuf],
    shell_files: &[std::path::PathBuf],
    profile: ClaudeTelemetryProfile,
    include_shell_env: bool,
    now_unix: u64,
) -> Result<ClaudeTelemetryApplyReport, String> {
    if profile == ClaudeTelemetryProfile::Off {
        return rollback_in(fs, env, journal_path, lock_dir, settings_paths, shell_files);
    }
    let mut journal = load_journal_or_default(fs, journal_path);
    journal.schema_version = super::journal::JOURNAL_SCHEMA_VERSION;
    let desired_settings = env_vars_for_settings(profile);
    let desired_keys: HashSet<&str> = desired_settings.iter().map(|(k, _)| *k).collect();
    let mut report = ClaudeTelemetryApplyReport {
        profile,
        applied_at_unix: Some(now_unix),
        ..Default::default()
    };

    // 1. Settings JSONC files under shared lock with `sysproxy::cli_protection`.
    {
        let _lock = acquire_claude_settings_lock(fs, lock_dir)?;
        for path in settings_paths {
            let file_str = path.to_string_lossy().into_owned();
            if let Err(err) = apply_single_settings_file(
                fs,
                journal_path,
                &mut journal,
                path,
                &desired_settings,
                &desired_keys,
            ) {
                report.unapplied_targets.push(file_str.clone());
                if err.contains("Permission denied")
                    || err.contains("read-only")
                    || err.contains("denied")
                {
                    report.read_only_targets.push(file_str);
                }
            } else {
                report.settings_paths.push(file_str);
            }
        }
    }

    // 2. Shell profiles on macOS/Unix (without `nc -z`).
    let block = build_shell_privacy_block(profile);
    for file in shell_files {
        let file_str = file.to_string_lossy().into_owned();
        let res = TelemetryTarget::ShellBlock {
            file: file_str.clone(),
        };
        let had_entry = journal.entries.iter().any(|e| e.target == res);
        let should_write =
            include_shell_env && (!file.ends_with(".bash_profile") || fs.exists(file) || had_entry);
        if should_write {
            match apply_shell_block(fs, journal_path, &mut journal, file, &res, &block) {
                Ok(()) => report.shell_files_updated.push(file_str),
                Err(_) => report.unapplied_targets.push(file_str),
            }
        } else if had_entry && restore_shell_entry(fs, &mut journal, &res).is_err() {
            report.unapplied_targets.push(file_str);
        }
    }

    // 3. Windows HKCU\Environment + WM_SETTINGCHANGE (Zero-LOLBin).
    if env.is_supported() {
        let desired_global = env_vars_for_global(profile);
        let global_set: HashSet<&str> = desired_global.iter().map(|(k, _)| *k).collect();
        let mut changed = false;
        for (k, v) in &desired_global {
            let target = TelemetryTarget::WinUserEnv {
                name: (*k).to_string(),
            };
            let cur = env.get_user_env(k)?;
            upsert_entry(&mut journal, target, cur, Some((*v).to_string()));
        }
        save_journal(fs, journal_path, &journal)?;
        for (k, v) in &desired_global {
            let target = TelemetryTarget::WinUserEnv {
                name: (*k).to_string(),
            };
            env.set_user_env(k, v)?;
            mark_applied(&mut journal, &target);
            changed = true;
        }
        let retire_win: Vec<TelemetryTarget> = journal
            .entries
            .iter()
            .filter_map(|e| match &e.target {
                TelemetryTarget::WinUserEnv { name } if !global_set.contains(name.as_str()) => {
                    Some(e.target.clone())
                }
                _ => None,
            })
            .collect();
        for target in retire_win {
            if restore_win_env_entry(env, &mut journal, &target)? {
                changed = true;
            }
        }
        if changed {
            env.broadcast_change()?;
            report.win_env_updated = true;
        }
    }

    journal.profile = profile;
    journal.applied_at_unix = Some(now_unix);
    save_journal(fs, journal_path, &journal)?;
    Ok(report)
}

fn apply_single_settings_file(
    fs: &dyn Fs,
    journal_path: &Path,
    journal: &mut ClaudeTelemetryJournal,
    path: &Path,
    desired: &[(&str, &str)],
    desired_keys: &HashSet<&str>,
) -> Result<(), String> {
    let file_str = path.to_string_lossy().into_owned();
    let existing = read_utf8_opt(fs, path)?;
    if let Some(t) = existing.as_deref().filter(|t| !jsonc::is_blank(t)) {
        jsonc::validate(t).map_err(|e| e.to_string())?;
    }

    for (k, v) in desired {
        let cur = match existing.as_deref().filter(|t| !jsonc::is_blank(t)) {
            Some(t) => jsonc::get(t, &[ENV_OBJECT_KEY, k])
                .map_err(|e| e.to_string())?
                .and_then(|f| json_string_value(f.raw).or_else(|| Some(f.raw.to_string()))),
            None => None,
        };
        let target = TelemetryTarget::JsonEnvKey {
            file: file_str.clone(),
            key: (*k).to_string(),
        };
        upsert_entry(journal, target, cur, Some((*v).to_string()));
    }
    save_journal(fs, journal_path, journal)?;

    let mut text = existing.unwrap_or_else(|| "{}\n".to_string());
    if jsonc::is_blank(&text) {
        text = "{}\n".to_string();
    }
    let env_found = jsonc::get(&text, &[ENV_OBJECT_KEY]).map_err(|e| e.to_string())?;
    if env_found.is_none() {
        text = jsonc::set(&text, &[ENV_OBJECT_KEY], "{}").map_err(|e| e.to_string())?;
    } else if env_found.is_some_and(|f| !f.is_object) {
        return Err("settings.json `env` field is not an object".to_string());
    }
    for (k, v) in desired {
        let raw_val = serde_json::to_string(v).map_err(|e| e.to_string())?;
        text = jsonc::set(&text, &[ENV_OBJECT_KEY, k], &raw_val).map_err(|e| e.to_string())?;
    }

    for (strict_k, _) in STRICT_EXTRA_SETTINGS_VARS {
        if desired_keys.contains(strict_k) {
            continue;
        }
        let target = TelemetryTarget::JsonEnvKey {
            file: file_str.clone(),
            key: (*strict_k).to_string(),
        };
        if let Some(idx) = journal.entries.iter().position(|e| e.target == target) {
            let entry = journal.entries[idx].clone();
            text = apply_json_entry_restore(&text, &entry)?;
            journal.entries.remove(idx);
        }
    }

    if let Some(parent) = path.parent().filter(|p| !p.as_os_str().is_empty()) {
        fs.create_private_dir_all(parent)
            .map_err(|e| format!("Cannot create dir {}: {e}", parent.display()))?;
    }
    let write_mode = if fs.exists(path) {
        WriteMode::KeepExisting
    } else {
        WriteMode::Private
    };
    fs.write_atomic(path, text.as_bytes(), write_mode)
        .map_err(|e| format!("Cannot write {}: {e}", path.display()))?;
    if matches!(fs.mode(path), Ok(Some(m)) if m & 0o077 != 0) {
        let _ = fs.set_mode(path, 0o600);
    }

    for (k, _) in desired {
        mark_applied(
            journal,
            &TelemetryTarget::JsonEnvKey {
                file: file_str.clone(),
                key: (*k).to_string(),
            },
        );
    }
    Ok(())
}

fn apply_shell_block(
    fs: &dyn Fs,
    journal_path: &Path,
    journal: &mut ClaudeTelemetryJournal,
    file: &Path,
    target: &TelemetryTarget,
    block: &str,
) -> Result<(), String> {
    let existing = read_utf8_opt(fs, file)?;
    let cur_block = match existing.as_deref() {
        Some(t) => {
            crate::sysproxy::find_marked_block(t, CLAUDE_PRIVACY_RC_START, CLAUDE_PRIVACY_RC_END)
                .map_err(|_| "Claude privacy markers are ambiguous".to_string())?
                .map(|r| t[r].replace("\r\n", "\n"))
        }
        None => None,
    };
    upsert_entry(journal, target.clone(), cur_block, Some(block.to_string()));
    save_journal(fs, journal_path, journal)?;

    let next = upsert_marked_block(
        existing.as_deref().unwrap_or(""),
        block,
        CLAUDE_PRIVACY_RC_START,
        CLAUDE_PRIVACY_RC_END,
    )
    .map_err(|_| "Claude privacy markers are ambiguous".to_string())?;
    let write_mode = if existing.is_some() {
        WriteMode::KeepExisting
    } else {
        WriteMode::Private
    };
    fs.write_atomic(file, next.as_bytes(), write_mode)
        .map_err(|e| format!("Cannot write {}: {e}", file.display()))?;
    mark_applied(journal, target);
    Ok(())
}
