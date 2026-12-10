//! Claude Desktop autostart inspection & 1-click Zero-LOLBin guard (`ClaudeStartup` / Login Items).
//!
//! - Windows: inspects MSIX `HKCU\...\SystemAppData\Claude_*\ClaudeStartup\State` and Classic
//!   `HKCU\...\Run` + `Explorer\StartupApproved\Run` via native `advapi32` (`crate::win_reg`).
//!   Never invokes `powershell`, `cmd`, `reg`, `schtasks`, `sc`, or `wmic`, and never requests UAC.
//! - macOS: inspects `/Applications/Claude.app`, `~/Applications/Claude.app`, and
//!   `~/Library/Application Support/Claude` + `StartupProof` without `sfltool dumpbtm` (~43s)
//!   and without `osascript` (TCC prompt).
//!
//! All real OS probes/mutations respect [`crate::sysproxy::os_effects_enabled`] (`ZASTAVA_OS_DRY_RUN=1`).

use std::path::Path;

use serde::{Deserialize, Serialize};

use super::proc_start::running_ai_app_starts;
pub use crate::core::preflight::{
    ClaudeAutostartMsixRollback, ClaudeAutostartRollback, ClaudeAutostartRunRollback,
};
use crate::diagnostics::timeline_snapshot;

#[path = "claude_autostart_backend.rs"]
mod backend;
pub use backend::{
    RealClaudeOsBackend, disable_claude_autostart, disable_claude_autostart_in_dir,
    disable_claude_autostart_with, get_claude_autostart_status, open_os_login_items_settings,
    restore_claude_autostart, restore_claude_autostart_in_dir, restore_claude_autostart_with,
};

pub const CLAUDE_AUTOSTART_ROLLBACK_FILE: &str = "claude_autostart_rollback.json";

pub const SYSTEM_APP_DATA_SUBKEY: &str = r"Software\Classes\Local Settings\Software\Microsoft\Windows\CurrentVersion\AppModel\SystemAppData";
pub const CLAUDE_STARTUP_SUBKEY_NAME: &str = "ClaudeStartup";
pub const CLAUDE_STARTUP_STATE_VALUE: &str = "State";
pub const RUN_SUBKEY: &str = r"Software\Microsoft\Windows\CurrentVersion\Run";
pub const STARTUP_APPROVED_RUN_SUBKEY: &str =
    r"Software\Microsoft\Windows\CurrentVersion\Explorer\StartupApproved\Run";

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ClaudeAutostartStatus {
    pub installed: bool,
    pub platform: String,
    pub enabled: Option<bool>,
    pub policy_locked: bool,
    pub source: Option<String>,
    pub startup_proof: Option<String>,
    pub can_disable_one_click: bool,
    pub detail: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WindowsMsixStartupEntry {
    pub package_family_name: String,
    pub state: Option<u32>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WindowsRunEntry {
    pub name: String,
    pub value: String,
    pub is_expand_sz: bool,
    pub startup_approved_bytes: Option<Vec<u8>>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct WindowsClaudeProbe {
    pub has_claude_appdata_dir: bool,
    pub msix_entries: Vec<WindowsMsixStartupEntry>,
    pub run_entries: Vec<WindowsRunEntry>,
    pub startup_proof: Option<String>,
}

pub trait ClaudeOsBackend {
    fn platform(&self) -> &'static str;
    fn probe_windows(&self, startup_proof: Option<String>) -> WindowsClaudeProbe;
    fn set_msix_state(&self, package_family_name: &str, state: u32) -> Result<(), String>;
    fn delete_run_value(&self, name: &str) -> Result<(), String>;
    fn set_run_value(&self, name: &str, value: &str, is_expand_sz: bool) -> Result<(), String>;
    fn query_macos_installed(&self) -> bool;
}

pub fn current_claude_platform() -> &'static str {
    if cfg!(target_os = "windows") {
        "windows"
    } else if cfg!(target_os = "macos") {
        "macos"
    } else {
        "other"
    }
}

/// Parses MSIX `ClaudeStartup\State` (`REG_DWORD`) -> `(enabled, policy_locked)`.
/// `0` (Disabled) / `1` (DisabledByUser) => `(Some(false), false)`;
/// `2` (Enabled) => `(Some(true), false)`;
/// `3` (DisabledByPolicy) => `(Some(false), true)`;
/// `4` (EnabledByPolicy) => `(Some(true), true)`.
pub fn parse_msix_startup_state(state: u32) -> (Option<bool>, bool) {
    match state {
        0 | 1 => (Some(false), false),
        2 => (Some(true), false),
        3 => (Some(false), true),
        4 => (Some(true), true),
        _ => (None, false),
    }
}

/// Parses `Explorer\StartupApproved\Run` binary value: odd first byte means disabled (`false`),
/// even first byte (or missing value when present in `Run`) means enabled (`true`).
pub fn parse_startup_approved_enabled(raw_bytes: Option<&[u8]>) -> bool {
    match raw_bytes {
        Some([first, ..]) => (first & 1) == 0,
        _ => true,
    }
}

pub fn is_claude_msix_package_name(subkey_name: &str) -> bool {
    subkey_name.to_ascii_lowercase().starts_with("claude_")
}

/// Extracts the executable token from a Windows `Run` command line (handles quoted paths).
pub fn extract_command_exe(cmdline: &str) -> &str {
    let trimmed = cmdline.trim();
    if let Some(rest) = trimmed.strip_prefix('"')
        && let Some(end) = rest.find('"')
    {
        return &rest[..end];
    }
    trimmed.split_whitespace().next().unwrap_or("")
}

/// Identifies `HKCU\...\Run` entries belonging to Claude Desktop (excluding Zastava and CLI tools).
pub fn is_claude_run_entry(value_name: &str, value_data: &str) -> bool {
    let name_lower = value_name.trim().to_ascii_lowercase();
    let data_lower = value_data.trim().to_ascii_lowercase();
    if name_lower.contains("zastava") || data_lower.contains("zastava") {
        return false;
    }
    if name_lower == "claude"
        || name_lower.contains("claudefordesktop")
        || name_lower.contains("claude desktop")
        || name_lower.contains("anthropicclaude")
    {
        return true;
    }
    if super::proc_start::classify_ai_main_image(extract_command_exe(value_data)) == Some("Claude")
    {
        return true;
    }
    data_lower.contains("anthropicclaude") || data_lower.contains("claudefordesktop")
}

/// Maps running Claude main-process start time vs `protection_on_ms` to `StartupProof` verdict.
pub fn compute_claude_startup_proof(
    claude_started_at_ms: Option<u64>,
    protection_on_ms: Option<u64>,
) -> Option<String> {
    match (claude_started_at_ms, protection_on_ms) {
        (Some(app), Some(on)) if app >= on => Some("after_protection".to_string()),
        (Some(_), Some(_)) => Some("before_protection".to_string()),
        (Some(_), None) => Some("unknown".to_string()),
        (None, _) => None,
    }
}

/// Pure Windows status evaluator over collected Registry + FS + StartupProof facts.
pub fn evaluate_windows_probe(probe: &WindowsClaudeProbe) -> ClaudeAutostartStatus {
    let installed = probe.has_claude_appdata_dir
        || !probe.msix_entries.is_empty()
        || !probe.run_entries.is_empty();
    if !installed {
        return ClaudeAutostartStatus {
            installed: false,
            platform: "windows".to_string(),
            enabled: None,
            policy_locked: false,
            source: None,
            startup_proof: probe.startup_proof.clone(),
            can_disable_one_click: false,
            detail: None,
        };
    }

    let mut msix_enabled: Option<bool> = None;
    let mut msix_policy_locked = false;
    let mut msix_disableable = false;
    for entry in &probe.msix_entries {
        if let Some(st) = entry.state {
            let (en, locked) = parse_msix_startup_state(st);
            if locked {
                msix_policy_locked = true;
            }
            match en {
                Some(true) => {
                    msix_enabled = Some(true);
                    if !locked {
                        msix_disableable = true;
                    }
                }
                Some(false) if msix_enabled != Some(true) => {
                    msix_enabled = Some(false);
                }
                _ => {}
            }
        }
    }

    let mut run_enabled: Option<bool> = None;
    for entry in &probe.run_entries {
        if parse_startup_approved_enabled(entry.startup_approved_bytes.as_deref()) {
            run_enabled = Some(true);
        } else if run_enabled.is_none() {
            run_enabled = Some(false);
        }
    }

    let enabled = match (msix_enabled, run_enabled) {
        (Some(true), _) | (_, Some(true)) => Some(true),
        (Some(false), _) | (_, Some(false)) => Some(false),
        _ => Some(false),
    };
    let source = if msix_enabled == Some(true) {
        Some("msix_startup".to_string())
    } else if run_enabled == Some(true) {
        Some("hkcu_run".to_string())
    } else if !probe.msix_entries.is_empty() {
        Some("msix_startup".to_string())
    } else if !probe.run_entries.is_empty() {
        Some("hkcu_run".to_string())
    } else {
        None
    };

    let can_disable_one_click =
        enabled == Some(true) && (msix_disableable || run_enabled == Some(true));
    let policy_locked = msix_policy_locked;
    let detail = if enabled == Some(true) && policy_locked && !can_disable_one_click {
        Some(
            "Автозапуск Claude Desktop включён системной политикой (EnabledByPolicy) и не может быть изменён без администратора."
                .to_string(),
        )
    } else if enabled == Some(true) {
        Some("Claude Desktop запускается при входе в систему (до VPN и Заставы).".to_string())
    } else {
        Some("Автозапуск Claude Desktop отключён.".to_string())
    };

    ClaudeAutostartStatus {
        installed: true,
        platform: "windows".to_string(),
        enabled,
        policy_locked,
        source,
        startup_proof: probe.startup_proof.clone(),
        can_disable_one_click,
        detail,
    }
}

/// Pure macOS status evaluator (no `sfltool dumpbtm`, no `osascript`).
pub fn evaluate_macos_probe(
    installed: bool,
    startup_proof: Option<String>,
) -> ClaudeAutostartStatus {
    if !installed {
        return ClaudeAutostartStatus {
            installed: false,
            platform: "macos".to_string(),
            enabled: None,
            policy_locked: false,
            source: None,
            startup_proof: None,
            can_disable_one_click: false,
            detail: None,
        };
    }

    let detail = match startup_proof.as_deref() {
        Some("before_protection") => Some(
            "Claude Desktop запущен раньше защиты Заставы — проверьте «Объекты входа» в настройках macOS."
                .to_string(),
        ),
        Some("after_protection") => {
            Some("Claude Desktop запущен после включения защиты Заставы.".to_string())
        }
        _ => Some(
            "На macOS автозапуск Claude настраивается в «Системных настройках → Основные → Объекты входа»."
                .to_string(),
        ),
    };

    ClaudeAutostartStatus {
        installed: true,
        platform: "macos".to_string(),
        enabled: None,
        policy_locked: false,
        source: Some("macos_login_items".to_string()),
        startup_proof,
        can_disable_one_click: false,
        detail,
    }
}

pub fn query_macos_installed_in(system_app_path: &Path, home: Option<&Path>) -> bool {
    if system_app_path.exists() {
        return true;
    }
    if let Some(h) = home
        && (h.join("Applications").join("Claude.app").exists()
            || h.join("Library")
                .join("Application Support")
                .join("Claude")
                .exists())
    {
        return true;
    }
    false
}

pub fn query_macos_installed_paths(home: Option<&Path>) -> bool {
    query_macos_installed_in(Path::new("/Applications/Claude.app"), home)
}

fn query_claude_startup_proof_live() -> Option<String> {
    if !crate::sysproxy::os_effects_enabled() {
        return None;
    }
    let protection_on_ms = timeline_snapshot().protection_on_ms;
    let claude_started_ms = running_ai_app_starts()
        .into_iter()
        .find(|app| app.name == "Claude")
        .map(|app| app.started_at_ms);
    compute_claude_startup_proof(claude_started_ms, protection_on_ms)
}

pub fn query_status_with(
    backend: &dyn ClaudeOsBackend,
    startup_proof: Option<String>,
) -> ClaudeAutostartStatus {
    match backend.platform() {
        "windows" => evaluate_windows_probe(&backend.probe_windows(startup_proof)),
        "macos" => {
            let installed = backend.query_macos_installed();
            evaluate_macos_probe(installed, if installed { startup_proof } else { None })
        }
        other => ClaudeAutostartStatus {
            installed: false,
            platform: other.to_string(),
            enabled: None,
            policy_locked: false,
            source: None,
            startup_proof: None,
            can_disable_one_click: false,
            detail: None,
        },
    }
}

#[cfg(test)]
#[path = "claude_autostart_tests.rs"]
mod tests;
