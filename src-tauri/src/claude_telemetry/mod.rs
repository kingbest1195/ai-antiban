//! One-click Claude telemetry suppression (Layer 1 configs/env, Layer 2 desktop detection,
//! Layer 3 Proof-of-Privacy process verification).
//!
//! Uses a dedicated persistent `claude_telemetry_journal.json` isolated from `sysproxy/journal`
//! so gateway shutdown and app exit never roll back the user's Claude privacy settings.

pub mod env_apply;
pub mod hidden_radar;
pub mod journal;
pub mod rollback;
pub mod verify;

#[cfg(test)]
mod hidden_radar_tests;
#[cfg(test)]
mod tests;

use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use crate::state::{ClaudeTelemetryProfile, ClaudeTelemetryState};
use crate::sysproxy::fs::RealFs;
use crate::sysproxy::{Os, RealProbe, journal_base_dir, user_home_dir};

pub const CLAUDE_PRIVACY_JOURNAL_FILE: &str = "claude_telemetry_journal.json";
pub const CLAUDE_PRIVACY_RC_START: &str = "# >>> Zastava Claude Privacy >>>";
pub const CLAUDE_PRIVACY_RC_END: &str = "# <<< Zastava Claude Privacy <<<";

/// Safe ("Безопасная тишина") environment keys — never disables GrowthBook / Remote Control / 1h cache.
pub const SAFE_ENV_VARS: &[(&str, &str)] = &[
    ("DISABLE_ERROR_REPORTING", "1"),
    ("DISABLE_FEEDBACK_COMMAND", "1"),
    ("DISABLE_BUG_COMMAND", "1"),
    ("CLAUDE_CODE_DISABLE_FEEDBACK_SURVEY", "1"),
    ("CLAUDE_CODE_ENABLE_TELEMETRY", "0"),
    ("OTEL_METRICS_EXPORTER", "none"),
    ("OTEL_LOGS_EXPORTER", "none"),
    ("OTEL_TRACES_EXPORTER", "none"),
];

/// Additional keys applied ONLY in `Strict` ("Максимальная тишина") in `settings.json`.
pub const STRICT_EXTRA_SETTINGS_VARS: &[(&str, &str)] = &[
    ("DISABLE_TELEMETRY", "1"),
    ("CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC", "1"),
    ("DO_NOT_TRACK", "1"),
];

/// Additional keys applied ONLY in `Strict` in global shell / Windows `HKCU\Environment`.
pub const STRICT_EXTRA_GLOBAL_VARS: &[(&str, &str)] = &[
    ("DISABLE_TELEMETRY", "1"),
    ("CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC", "1"),
];

/// Returns the `(key, value)` list to write into `settings.json -> env` for `profile`.
pub fn env_vars_for_settings(profile: ClaudeTelemetryProfile) -> Vec<(&'static str, &'static str)> {
    match profile {
        ClaudeTelemetryProfile::Off => Vec::new(),
        ClaudeTelemetryProfile::Safe => SAFE_ENV_VARS.to_vec(),
        ClaudeTelemetryProfile::Strict => SAFE_ENV_VARS
            .iter()
            .chain(STRICT_EXTRA_SETTINGS_VARS.iter())
            .copied()
            .collect(),
    }
}

/// Returns the `(key, value)` list to write into shell RC / Windows `HKCU\Environment`.
pub fn env_vars_for_global(profile: ClaudeTelemetryProfile) -> Vec<(&'static str, &'static str)> {
    match profile {
        ClaudeTelemetryProfile::Off => Vec::new(),
        ClaudeTelemetryProfile::Safe => SAFE_ENV_VARS.to_vec(),
        ClaudeTelemetryProfile::Strict => SAFE_ENV_VARS
            .iter()
            .chain(STRICT_EXTRA_GLOBAL_VARS.iter())
            .copied()
            .collect(),
    }
}

/// Proof-of-Privacy verification status (§9.3).
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum ClaudePrivacyVerificationStatus {
    Protected,
    PartialRestartNeeded,
    PartialConfigOnly,
    Off,
}

/// Live Claude Code / Claude Desktop process observed during Proof-of-Privacy verification.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct LiveClaudeProcess {
    pub pid: u32,
    pub name: String,
    pub started_at_unix: Option<u64>,
    pub needs_restart: bool,
}

/// Result of applying or rolling back Layer 1 Claude privacy settings.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct ClaudeTelemetryApplyReport {
    pub profile: ClaudeTelemetryProfile,
    pub applied_at_unix: Option<u64>,
    pub settings_paths: Vec<String>,
    pub unapplied_targets: Vec<String>,
    pub read_only_targets: Vec<String>,
    pub shell_files_updated: Vec<String>,
    pub win_env_updated: bool,
}

/// Full status payload returned to the UI by `get_claude_telemetry_status`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ClaudeTelemetryStatus {
    pub profile: ClaudeTelemetryProfile,
    pub verification: ClaudePrivacyVerificationStatus,
    pub applied_at_unix: Option<u64>,
    pub strict_mode: bool,
    pub include_shell_env: bool,
    pub gateway_shield_active: bool,
    pub telemetry_blocked_count: u64,
    pub settings_files: Vec<String>,
    pub unapplied_targets: Vec<String>,
    pub claude_desktop_detected: bool,
    pub claude_desktop_dirs: Vec<String>,
    pub claude_desktop_config_exists: bool,
    pub live_processes: Vec<LiveClaudeProcess>,
    pub stale_processes_count: usize,
}

/// Resolves deduplicated Claude Code `settings.json` paths (`~/.claude/settings.json` and,
/// when valid and distinct, `$CLAUDE_CONFIG_DIR/settings.json`). Never touches `~/.claude.json`.
pub fn resolve_claude_settings_paths(
    home: &Path,
    claude_config_dir: Option<&Path>,
) -> Vec<PathBuf> {
    let default_dir = home.join(".claude");
    let mut out = vec![default_dir.join("settings.json")];
    if let Some(cfg_dir) = claude_config_dir.filter(|p| !p.as_os_str().is_empty()) {
        let candidate = cfg_dir.join("settings.json");
        let same_as_default = candidate == out[0]
            || (std::fs::canonicalize(cfg_dir).ok() == std::fs::canonicalize(&default_dir).ok()
                && cfg_dir.exists()
                && default_dir.exists());
        if !same_as_default {
            out.push(candidate);
        }
    }
    out
}

/// Resolves macOS/Unix interactive shell profile paths (`~/.zshrc`, `~/.bash_profile`).
pub fn resolve_shell_profile_paths(home: &Path) -> Vec<PathBuf> {
    if cfg!(windows) {
        Vec::new()
    } else {
        vec![home.join(".zshrc"), home.join(".bash_profile")]
    }
}

/// Resolves the private journal path inside `journal_base_dir(data_dir)`.
pub fn journal_path_for(data_dir: &Path) -> PathBuf {
    journal_base_dir(data_dir).join(CLAUDE_PRIVACY_JOURNAL_FILE)
}

fn current_claude_config_dir() -> Option<PathBuf> {
    std::env::var_os("CLAUDE_CONFIG_DIR")
        .filter(|v| !v.is_empty())
        .map(PathBuf::from)
}

/// Applies `profile` (`Safe` or `Strict`) to Layer 1 configs & environment using
/// `claude_telemetry_journal.json`. Calling with `Off` delegates to [`rollback_claude_telemetry`].
pub fn apply_claude_telemetry(
    data_dir: &Path,
    profile: ClaudeTelemetryProfile,
    include_shell_env: bool,
    now_unix: u64,
) -> Result<ClaudeTelemetryApplyReport, String> {
    if profile == ClaudeTelemetryProfile::Off {
        return rollback_claude_telemetry(data_dir);
    }
    let home = user_home_dir().ok_or_else(|| "Home directory not found".to_string())?;
    let lock_dir = journal_base_dir(data_dir);
    let journal_path = lock_dir.join(CLAUDE_PRIVACY_JOURNAL_FILE);
    let cfg_dir = current_claude_config_dir();
    let settings_paths = resolve_claude_settings_paths(&home, cfg_dir.as_deref());
    let shell_files = resolve_shell_profile_paths(&home);
    env_apply::apply_in(
        &RealFs,
        &journal::RealEnvBackend,
        &journal_path,
        Some(&lock_dir),
        &settings_paths,
        &shell_files,
        profile,
        include_shell_env,
        now_unix,
    )
}

/// Explicitly rolls back Zastava's changes from `claude_telemetry_journal.json`, restoring
/// user baselines and rebasing any keys the user edited after Zastava applied its values.
pub fn rollback_claude_telemetry(data_dir: &Path) -> Result<ClaudeTelemetryApplyReport, String> {
    let home = user_home_dir().ok_or_else(|| "Home directory not found".to_string())?;
    let lock_dir = journal_base_dir(data_dir);
    let journal_path = lock_dir.join(CLAUDE_PRIVACY_JOURNAL_FILE);
    let cfg_dir = current_claude_config_dir();
    let settings_paths = resolve_claude_settings_paths(&home, cfg_dir.as_deref());
    let shell_files = resolve_shell_profile_paths(&home);
    rollback::rollback_in(
        &RealFs,
        &journal::RealEnvBackend,
        &journal_path,
        Some(&lock_dir),
        &settings_paths,
        &shell_files,
    )
}

/// Runs Proof-of-Privacy inspection asynchronously (call inside `spawn_blocking`).
pub fn inspect_claude_telemetry_status(
    data_dir: &Path,
    state_cfg: &ClaudeTelemetryState,
    gateway_shield_active: bool,
    telemetry_blocked_count: u64,
    now_unix: u64,
) -> ClaudeTelemetryStatus {
    let lock_dir = journal_base_dir(data_dir);
    let journal_path = lock_dir.join(CLAUDE_PRIVACY_JOURNAL_FILE);
    let journal = journal::load_journal_or_default(&RealFs, &journal_path);
    let profile = if journal.profile.is_active() {
        journal.profile
    } else {
        state_cfg.profile
    };
    let applied_at_unix = journal.applied_at_unix.or(state_cfg.applied_at_unix);

    let home = user_home_dir();
    let cfg_dir = current_claude_config_dir();
    let settings_paths = home
        .as_deref()
        .map(|h| resolve_claude_settings_paths(h, cfg_dir.as_deref()))
        .unwrap_or_default();

    let cfg_check = verify::verify_config_layer(&RealFs, &settings_paths, profile, &journal);
    let desktop = verify::detect_claude_desktop(home.as_deref());
    let raw_procs = verify::probe_live_claude_processes(&RealProbe, Os::current(), now_unix);
    let (verification, live_processes) = verify::compute_verification_status(
        profile,
        applied_at_unix,
        cfg_check.all_ok,
        gateway_shield_active,
        &raw_procs,
    );
    let stale_processes_count = live_processes.iter().filter(|p| p.needs_restart).count();

    ClaudeTelemetryStatus {
        profile,
        verification,
        applied_at_unix,
        strict_mode: state_cfg.strict_mode || profile == ClaudeTelemetryProfile::Strict,
        include_shell_env: state_cfg.include_shell_env,
        gateway_shield_active,
        telemetry_blocked_count,
        settings_files: settings_paths
            .iter()
            .map(|p| p.to_string_lossy().into_owned())
            .collect(),
        unapplied_targets: cfg_check.unapplied_targets,
        claude_desktop_detected: desktop.detected,
        claude_desktop_dirs: desktop.dirs,
        claude_desktop_config_exists: desktop.config_exists,
        live_processes,
        stale_processes_count,
    }
}
