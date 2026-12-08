//! Explicit rollback and foreign-edit rebase for `claude_telemetry_journal.json`.

use std::collections::HashSet;
use std::path::Path;

use super::journal::{
    ClaudeTelemetryJournal, EnvBackend, JournalEntryState, TelemetryJournalEntry, TelemetryTarget,
    json_string_value, load_journal_or_default, read_utf8_opt, save_journal,
};
use super::{CLAUDE_PRIVACY_RC_END, CLAUDE_PRIVACY_RC_START, ClaudeTelemetryApplyReport};
use crate::state::ClaudeTelemetryProfile;
use crate::sysproxy::fs::{Fs, WriteMode};
use crate::sysproxy::{
    acquire_claude_settings_lock, jsonc, remove_marked_block, upsert_marked_block,
};

const ENV_OBJECT_KEY: &str = "env";

pub(crate) fn apply_json_entry_restore(
    text: &str,
    entry: &TelemetryJournalEntry,
) -> Result<String, String> {
    let TelemetryTarget::JsonEnvKey { key, .. } = &entry.target else {
        return Ok(text.to_string());
    };
    if jsonc::is_blank(text) {
        return Ok(text.to_string());
    }
    let current = jsonc::get(text, &[ENV_OBJECT_KEY, key])
        .map_err(|e| e.to_string())?
        .and_then(|f| json_string_value(f.raw).or_else(|| Some(f.raw.to_string())));
    let can_restore = current == entry.applied_value
        || (entry.state == JournalEntryState::Pending && current == entry.baseline);
    if !can_restore {
        // User edited this key after Zastava wrote it: rebase by keeping the user's value.
        return Ok(text.to_string());
    }
    match &entry.baseline {
        Some(orig) => {
            let raw = serde_json::to_string(orig).map_err(|e| e.to_string())?;
            jsonc::set(text, &[ENV_OBJECT_KEY, key], &raw).map_err(|e| e.to_string())
        }
        None => jsonc::remove(text, &[ENV_OBJECT_KEY, key]).map_err(|e| e.to_string()),
    }
}

pub(crate) fn restore_shell_entry(
    fs: &dyn Fs,
    journal: &mut ClaudeTelemetryJournal,
    target: &TelemetryTarget,
) -> Result<(), String> {
    let Some(idx) = journal.entries.iter().position(|e| &e.target == target) else {
        return Ok(());
    };
    let entry = journal.entries[idx].clone();
    let TelemetryTarget::ShellBlock { file } = &entry.target else {
        return Ok(());
    };
    let path = Path::new(file);
    if let Some(text) = read_utf8_opt(fs, path)? {
        let next = match &entry.baseline {
            Some(prev) => {
                upsert_marked_block(&text, prev, CLAUDE_PRIVACY_RC_START, CLAUDE_PRIVACY_RC_END)
            }
            None => remove_marked_block(&text, CLAUDE_PRIVACY_RC_START, CLAUDE_PRIVACY_RC_END),
        }
        .map_err(|_| "Claude privacy markers are ambiguous".to_string())?;
        if next != text {
            fs.write_atomic(path, next.as_bytes(), WriteMode::KeepExisting)
                .map_err(|e| format!("Cannot restore {file}: {e}"))?;
        }
    }
    journal.entries.remove(idx);
    Ok(())
}

pub(crate) fn restore_win_env_entry(
    env: &dyn EnvBackend,
    journal: &mut ClaudeTelemetryJournal,
    target: &TelemetryTarget,
) -> Result<bool, String> {
    let Some(idx) = journal.entries.iter().position(|e| &e.target == target) else {
        return Ok(false);
    };
    let entry = journal.entries[idx].clone();
    let TelemetryTarget::WinUserEnv { name } = &entry.target else {
        return Ok(false);
    };
    let current = env.get_user_env(name)?;
    let can_restore = current == entry.applied_value
        || (entry.state == JournalEntryState::Pending && current == entry.baseline);
    let mut changed = false;
    if can_restore {
        match &entry.baseline {
            Some(orig) => env.set_user_env(name, orig)?,
            None => env.delete_user_env(name)?,
        }
        changed = true;
    }
    journal.entries.remove(idx);
    Ok(changed)
}

/// Explicitly rolls back all Zastava-owned entries from `claude_telemetry_journal.json`.
pub fn rollback_in(
    fs: &dyn Fs,
    env: &dyn EnvBackend,
    journal_path: &Path,
    lock_dir: Option<&Path>,
    _settings_paths: &[std::path::PathBuf],
    _shell_files: &[std::path::PathBuf],
) -> Result<ClaudeTelemetryApplyReport, String> {
    let mut journal = load_journal_or_default(fs, journal_path);
    let mut report = ClaudeTelemetryApplyReport {
        profile: ClaudeTelemetryProfile::Off,
        applied_at_unix: None,
        ..Default::default()
    };

    let json_files: Vec<String> = journal
        .entries
        .iter()
        .filter_map(|e| match &e.target {
            TelemetryTarget::JsonEnvKey { file, .. } => Some(file.clone()),
            _ => None,
        })
        .collect::<HashSet<_>>()
        .into_iter()
        .collect();

    {
        let _lock = acquire_claude_settings_lock(fs, lock_dir)?;
        for file in json_files {
            let path = Path::new(&file);
            let Ok(Some(mut text)) = read_utf8_opt(fs, path) else {
                journal.entries.retain(|e| {
                    !matches!(&e.target, TelemetryTarget::JsonEnvKey { file: f, .. } if f == &file)
                });
                continue;
            };
            let indices: Vec<usize> = journal
                .entries
                .iter()
                .enumerate()
                .filter_map(|(i, e)| {
                    matches!(&e.target, TelemetryTarget::JsonEnvKey { file: f, .. } if f == &file)
                        .then_some(i)
                })
                .collect();
            for &idx in indices.iter().rev() {
                text = apply_json_entry_restore(&text, &journal.entries[idx])?;
            }
            if let Err(e) = fs.write_atomic(path, text.as_bytes(), WriteMode::KeepExisting) {
                report.unapplied_targets.push(file.clone());
                if e.kind() == std::io::ErrorKind::PermissionDenied {
                    report.read_only_targets.push(file);
                }
            } else {
                for &idx in indices.iter().rev() {
                    journal.entries.remove(idx);
                }
                report.settings_paths.push(file);
            }
        }
    }

    let shell_targets: Vec<TelemetryTarget> = journal
        .entries
        .iter()
        .filter(|e| matches!(e.target, TelemetryTarget::ShellBlock { .. }))
        .map(|e| e.target.clone())
        .collect();
    for target in shell_targets {
        if restore_shell_entry(fs, &mut journal, &target).is_err()
            && let TelemetryTarget::ShellBlock { file } = target
        {
            report.unapplied_targets.push(file);
        }
    }

    if env.is_supported() {
        let win_targets: Vec<TelemetryTarget> = journal
            .entries
            .iter()
            .filter(|e| matches!(e.target, TelemetryTarget::WinUserEnv { .. }))
            .map(|e| e.target.clone())
            .collect();
        let mut changed = false;
        for target in win_targets {
            if restore_win_env_entry(env, &mut journal, &target)? {
                changed = true;
            }
        }
        if changed {
            env.broadcast_change()?;
            report.win_env_updated = true;
        }
    }

    journal.profile = ClaudeTelemetryProfile::Off;
    journal.applied_at_unix = None;
    save_journal(fs, journal_path, &journal)?;
    Ok(report)
}
