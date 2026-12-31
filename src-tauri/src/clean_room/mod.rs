//! Clean Room pre-flight trace detector, browser discovery, hardened sandbox launcher,
//! and cross-platform timezone guard.

pub mod browser_discovery;
pub mod browser_sandbox;
pub mod cdp_tz;
mod cdp_ws;
pub mod detector;
pub mod detector_env;
pub mod quarantine;
pub mod route_preflight;
pub mod sandbox_prefs;
pub mod sandbox_proc;
pub mod sandbox_registry;
pub mod tz_guard;
pub mod win_tz_sandbox;

#[cfg(test)]
mod cdp_tz_tests;
#[cfg(test)]
mod collision_tests;
#[cfg(test)]
mod quarantine_tests;
#[cfg(test)]
mod tests;
#[cfg(test)]
mod win_tz_sandbox_tests;

use serde::{Deserialize, Serialize};

pub use crate::state::{CleanProfileStatus, CleanRoomProfile, CleanRoomState};
pub use route_preflight::CleanProfileRoutePreflight;

pub const MAX_CLEAN_PROFILE_ID_LEN: usize = 64;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TraceSeverity {
    Ok,
    Warning,
    Critical,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum CleanRoomFixAction {
    CleanAppCache { provider: String },
    SyncOsTimezone { target_iana: String },
    SwitchRouteOrVpn,
    CloseRunningApp { process_name: String },
    AcknowledgeSandboxIsolation,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CleanRoomFinding {
    pub id: String,
    pub category: String,
    pub title: String,
    pub detail: String,
    pub severity: TraceSeverity,
    pub path_hint: Option<String>,
    pub fix_action: Option<CleanRoomFixAction>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub conflict_profile_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub conflict_profile_label: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_opened_at: Option<u64>,
}

impl CleanRoomFinding {
    pub fn simple(
        id: impl Into<String>,
        category: impl Into<String>,
        title: impl Into<String>,
        detail: impl Into<String>,
        severity: TraceSeverity,
        path_hint: Option<String>,
        fix_action: Option<CleanRoomFixAction>,
    ) -> Self {
        Self {
            id: id.into(),
            category: category.into(),
            title: title.into(),
            detail: detail.into(),
            severity,
            path_hint,
            fix_action,
            conflict_profile_id: None,
            conflict_profile_label: None,
            last_opened_at: None,
        }
    }

    pub fn with_conflict(
        mut self,
        profile_id: impl Into<String>,
        profile_label: impl Into<String>,
        last_opened_at: Option<u64>,
    ) -> Self {
        self.conflict_profile_id = Some(profile_id.into());
        self.conflict_profile_label = Some(profile_label.into());
        self.last_opened_at = last_opened_at;
        self
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CleanRoomAuditReport {
    pub checked_at: u64,
    pub exit_ip: Option<String>,
    pub exit_country: Option<String>,
    pub exit_timezone: Option<String>,
    pub ip_is_tainted: bool,
    pub os_tz_matches_exit: bool,
    pub requires_os_sync: bool,
    pub findings: Vec<CleanRoomFinding>,
    pub critical_count: usize,
    pub warning_count: usize,
    /// Hard Readiness Gate: `true` ONLY when `critical_count == 0 && !manual_killswitch`.
    pub ready_to_launch: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub route_reachable: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub route_disabled: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub route_missing: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub route_error: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DetectedBrowser {
    pub engine: String,
    pub display_name: String,
    pub executable_path: String,
    pub available: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CreateCleanProfileInput {
    pub label: String,
    pub provider: String,
    pub browser_engine: String,
    #[serde(default)]
    pub bound_route_id: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LaunchCleanBrowserResult {
    pub profile_id: String,
    pub browser_engine: String,
    pub pid: Option<u32>,
    pub alias_port: u16,
    pub target_url: Option<String>,
    pub tz_applied: Option<String>,
    pub profile_dir: String,
}

/// Validates a Clean Room profile ID against path traversal and unsafe filesystem characters.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CleanProfileId(String);

impl CleanProfileId {
    pub fn parse(raw: &str) -> Result<Self, String> {
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            return Err("Идентификатор профиля не может быть пустым.".to_string());
        }
        if trimmed.len() > MAX_CLEAN_PROFILE_ID_LEN {
            return Err(format!(
                "Идентификатор профиля слишком длинный (максимум {MAX_CLEAN_PROFILE_ID_LEN} символов)."
            ));
        }
        if trimmed == "."
            || trimmed == ".."
            || trimmed.contains("..")
            || trimmed.contains('/')
            || trimmed.contains('\\')
            || trimmed.contains(':')
            || trimmed.contains('\0')
        {
            return Err("Недопустимый идентификатор профиля: запрещены символы пути.".to_string());
        }
        if !trimmed
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
        {
            return Err(
                "Недопустимый идентификатор профиля: разрешены только латинские буквы, цифры, '-' и '_'."
                    .to_string(),
            );
        }
        Ok(Self(trimmed.to_string()))
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}
