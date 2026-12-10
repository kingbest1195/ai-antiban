//! Layer 0 domain models for 1-Click Pre-Flight Guard & Auto-Fix (§10.2).
//!
//! Strictly pure: zero dependencies on `tauri`, `state`, `auditor`, `os_tz`, or `sysproxy`.

use serde::{Deserialize, Serialize};

pub const PREFLIGHT_ROLLBACK_FILE: &str = "preflight_rollback.json";
pub const PREFLIGHT_TIMEOUT_MS: u64 = 2800;

/// Target AI workspace for Pre-Flight Guard checks and auto-fix.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PreflightTargetAi {
    #[default]
    Claude,
    Antigravity,
    Codex,
    All,
}

impl PreflightTargetAi {
    /// Canonical provider key in `state.provider_routes` / `auditor::ProviderId`.
    pub fn provider_key(self) -> &'static str {
        match self {
            Self::Claude | Self::All => "anthropic",
            Self::Antigravity => "antigravity",
            Self::Codex => "openai",
        }
    }

    pub fn display_name(self) -> &'static str {
        match self {
            Self::Claude => "Claude",
            Self::Antigravity => "Antigravity",
            Self::Codex => "Codex",
            Self::All => "AI-клиенты",
        }
    }
}

/// Outcome of one Pre-Flight Guard step.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PreflightStepStatus {
    Ok,
    Fixed,
    NeedsUserAction,
    Warning,
    Blocked,
}

impl PreflightStepStatus {
    pub fn is_green(self) -> bool {
        matches!(self, Self::Ok | Self::Fixed | Self::Warning)
    }
}

/// Single step in the 5-step Pre-Flight Guard checklist (§10.2).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PreflightStepResult {
    pub step: u8,
    pub id: String,
    pub title: String,
    pub status: PreflightStepStatus,
    pub summary: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub action_hint: Option<String>,
    pub auto_fixed: bool,
}

/// Complete report returned by `run_preflight_guard`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PreflightReport {
    pub target: PreflightTargetAi,
    pub checked_at: u64,
    pub duration_ms: u64,
    pub green_light: bool,
    pub auto_fix_applied: bool,
    pub can_rollback: bool,
    pub steps: Vec<PreflightStepResult>,
}

/// Rollback record for a single Windows MSIX `ClaudeStartup\State` entry.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ClaudeAutostartMsixRollback {
    pub package_family_name: String,
    pub previous_state: u32,
}

/// Rollback record for a single Windows `HKCU\...\Run` entry removed for Claude Desktop.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ClaudeAutostartRunRollback {
    pub name: String,
    pub value: String,
    #[serde(default)]
    pub is_expand_sz: bool,
}

/// Reversible rollback payload for Claude Desktop autostart disabled during Pre-Flight.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ClaudeAutostartRollback {
    #[serde(default)]
    pub msix_entries: Vec<ClaudeAutostartMsixRollback>,
    #[serde(default)]
    pub run_entries: Vec<ClaudeAutostartRunRollback>,
}

impl ClaudeAutostartRollback {
    pub fn is_empty(&self) -> bool {
        self.msix_entries.is_empty() && self.run_entries.is_empty()
    }
}

/// Snapshot persisted to `app_data_dir/preflight_rollback.json` before applying auto-fixes (§10.2).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct PreflightRollbackSnapshot {
    pub created_at: u64,
    pub target: PreflightTargetAi,
    #[serde(default)]
    pub prev_tz: Option<String>,
    #[serde(default)]
    pub tz_synced_by_preflight: bool,
    #[serde(default)]
    pub prev_proxy_enabled: bool,
    #[serde(default)]
    pub proxy_enabled_by_preflight: bool,
    #[serde(default)]
    pub prev_route_id: Option<String>,
    #[serde(default)]
    pub route_provider_changed: Option<String>,
    #[serde(default)]
    pub prev_claude_env_slice: Option<String>,
    #[serde(default)]
    pub prev_claude_include_shell_env: Option<bool>,
    #[serde(default)]
    pub claude_telemetry_changed: bool,
    #[serde(default)]
    pub prev_sync_ai_tz_enabled: Option<bool>,
    #[serde(default)]
    pub prev_synced_ai_timezone: Option<String>,
    #[serde(default)]
    pub claude_autostart_rollback: Option<ClaudeAutostartRollback>,
}

impl PreflightRollbackSnapshot {
    /// Returns `true` when at least one setting was mutated and can be rolled back.
    pub fn has_changes(&self) -> bool {
        self.tz_synced_by_preflight
            || self.proxy_enabled_by_preflight
            || self.route_provider_changed.is_some()
            || self.claude_telemetry_changed
            || self.prev_sync_ai_tz_enabled.is_some()
            || self
                .claude_autostart_rollback
                .as_ref()
                .is_some_and(|rb| !rb.is_empty())
    }
}

/// Result of 1-click `rollback_last_preflight()`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PreflightRollbackResult {
    pub restored: bool,
    pub summary: String,
    pub restored_items: Vec<String>,
}

/// Evaluates whether all 5 steps allow launching the target AI safely.
pub fn compute_green_light(steps: &[PreflightStepResult]) -> bool {
    !steps.is_empty()
        && steps.iter().all(|s| {
            !matches!(
                s.status,
                PreflightStepStatus::NeedsUserAction | PreflightStepStatus::Blocked
            )
        })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn green_light_blocks_on_needs_user_action_or_blocked() {
        let ok_step = PreflightStepResult {
            step: 1,
            id: "connection_exit".to_string(),
            title: "Подключение и страна выхода".to_string(),
            status: PreflightStepStatus::Fixed,
            summary: "Готово".to_string(),
            action_hint: None,
            auto_fixed: true,
        };
        let mut vpn_step = PreflightStepResult {
            step: 4,
            id: "vpn_conflict".to_string(),
            title: "Конфликт других VPN / прокси".to_string(),
            status: PreflightStepStatus::NeedsUserAction,
            summary: "Обнаружен AmneziaVPN".to_string(),
            action_hint: Some("Отключите сторонний VPN перед запуском".to_string()),
            auto_fixed: false,
        };
        assert!(!compute_green_light(&[ok_step.clone(), vpn_step.clone()]));
        vpn_step.status = PreflightStepStatus::Ok;
        assert!(compute_green_light(&[ok_step, vpn_step]));
    }
}
