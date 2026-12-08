//! Persistent `claude_telemetry_journal.json` (`baseline -> pending -> applied`)
//! and `EnvBackend` abstraction for Windows `HKCU\Environment` + `WM_SETTINGCHANGE`.

use std::path::Path;

use serde::{Deserialize, Serialize};

use crate::state::ClaudeTelemetryProfile;
use crate::sysproxy::fs::{Fs, WriteMode};
use crate::sysproxy::os_effects_enabled;

pub const JOURNAL_SCHEMA_VERSION: u32 = 1;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum JournalEntryState {
    Pending,
    Applied,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Hash)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum TelemetryTarget {
    JsonEnvKey { file: String, key: String },
    ShellBlock { file: String },
    WinUserEnv { name: String },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TelemetryJournalEntry {
    pub target: TelemetryTarget,
    /// Value present before Zastava wrote (`None` = absent).
    pub baseline: Option<String>,
    /// Value Zastava wrote (or intends to write while `Pending`).
    pub applied_value: Option<String>,
    pub state: JournalEntryState,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ClaudeTelemetryJournal {
    pub schema_version: u32,
    pub profile: ClaudeTelemetryProfile,
    pub applied_at_unix: Option<u64>,
    pub entries: Vec<TelemetryJournalEntry>,
}

/// Abstract user environment backend so Windows `HKCU\Environment` + `WM_SETTINGCHANGE`
/// can be unit-tested on any OS without spawning LOLBins or touching the host registry.
pub trait EnvBackend {
    fn is_supported(&self) -> bool;
    fn get_user_env(&self, name: &str) -> Result<Option<String>, String>;
    fn set_user_env(&self, name: &str, value: &str) -> Result<(), String>;
    fn delete_user_env(&self, name: &str) -> Result<(), String>;
    fn broadcast_change(&self) -> Result<(), String>;
}

pub struct RealEnvBackend;

impl EnvBackend for RealEnvBackend {
    fn is_supported(&self) -> bool {
        cfg!(target_os = "windows")
    }

    fn get_user_env(&self, name: &str) -> Result<Option<String>, String> {
        #[cfg(target_os = "windows")]
        {
            if !os_effects_enabled() {
                return Ok(None);
            }
            crate::win_reg::get_string(
                crate::win_reg::RootKey::HkeyCurrentUser,
                "Environment",
                name,
            )
        }
        #[cfg(not(target_os = "windows"))]
        {
            let _ = name;
            Ok(None)
        }
    }

    fn set_user_env(&self, name: &str, value: &str) -> Result<(), String> {
        #[cfg(target_os = "windows")]
        {
            if !os_effects_enabled() {
                return Ok(());
            }
            crate::win_reg::set_sz(
                crate::win_reg::RootKey::HkeyCurrentUser,
                "Environment",
                name,
                value,
            )
        }
        #[cfg(not(target_os = "windows"))]
        {
            let _ = (name, value);
            Ok(())
        }
    }

    fn delete_user_env(&self, name: &str) -> Result<(), String> {
        #[cfg(target_os = "windows")]
        {
            if !os_effects_enabled() {
                return Ok(());
            }
            crate::win_reg::delete_value(
                crate::win_reg::RootKey::HkeyCurrentUser,
                "Environment",
                name,
            )
        }
        #[cfg(not(target_os = "windows"))]
        {
            let _ = name;
            Ok(())
        }
    }

    fn broadcast_change(&self) -> Result<(), String> {
        #[cfg(target_os = "windows")]
        if os_effects_enabled() {
            crate::sysproxy::broadcast_user_env_change();
        }
        let _ = os_effects_enabled();
        Ok(())
    }
}

pub fn load_journal_or_default(fs: &dyn Fs, path: &Path) -> ClaudeTelemetryJournal {
    match fs.read(path) {
        Ok(Some(bytes)) => {
            serde_json::from_slice(&bytes).unwrap_or_else(|_| ClaudeTelemetryJournal {
                schema_version: JOURNAL_SCHEMA_VERSION,
                ..Default::default()
            })
        }
        _ => ClaudeTelemetryJournal {
            schema_version: JOURNAL_SCHEMA_VERSION,
            ..Default::default()
        },
    }
}

pub(crate) fn save_journal(
    fs: &dyn Fs,
    path: &Path,
    journal: &ClaudeTelemetryJournal,
) -> Result<(), String> {
    if let Some(dir) = path.parent().filter(|p| !p.as_os_str().is_empty()) {
        fs.create_private_dir_all(dir)
            .map_err(|e| format!("Failed to create journal dir: {e}"))?;
    }
    let bytes = serde_json::to_vec_pretty(journal)
        .map_err(|e| format!("Failed to serialize telemetry journal: {e}"))?;
    fs.write_atomic(path, &bytes, WriteMode::Private)
        .map_err(|e| format!("Failed to persist telemetry journal: {e}"))
}

pub(crate) fn read_utf8_opt(fs: &dyn Fs, path: &Path) -> Result<Option<String>, String> {
    match fs.read(path) {
        Ok(None) => Ok(None),
        Ok(Some(b)) => String::from_utf8(b)
            .map(Some)
            .map_err(|_| format!("File is not valid UTF-8: {}", path.display())),
        Err(e) => Err(format!("Cannot read {}: {e}", path.display())),
    }
}

pub(crate) fn json_string_value(raw: &str) -> Option<String> {
    serde_json::from_str::<serde_json::Value>(raw)
        .ok()
        .and_then(|v| v.as_str().map(str::to_string))
}

pub(crate) fn upsert_entry(
    journal: &mut ClaudeTelemetryJournal,
    target: TelemetryTarget,
    current_val: Option<String>,
    desired_val: Option<String>,
) {
    if let Some(existing) = journal.entries.iter_mut().find(|e| e.target == target) {
        if existing.state == JournalEntryState::Applied && current_val != existing.applied_value {
            existing.baseline = current_val;
        }
        existing.applied_value = desired_val;
        existing.state = JournalEntryState::Pending;
    } else {
        journal.entries.push(TelemetryJournalEntry {
            target,
            baseline: current_val,
            applied_value: desired_val,
            state: JournalEntryState::Pending,
        });
    }
}

pub(crate) fn mark_applied(journal: &mut ClaudeTelemetryJournal, target: &TelemetryTarget) {
    if let Some(e) = journal.entries.iter_mut().find(|e| &e.target == target) {
        e.state = JournalEntryState::Applied;
    }
}
