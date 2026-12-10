//! 1-Click Pre-Flight Guard & Auto-Fix (§10.2): parallel 5-step readiness check (<= 3s),
//! non-destructive auto-fix (`NeedsUserAction` on 3rd-party VPN conflicts), and 1-click rollback.

pub mod autofix;
pub mod runner;
mod steps;

use std::path::Path;

use crate::auditor::Auditor;
use crate::claude_telemetry::{self, ClaudeTelemetryApplyReport, ClaudeTelemetryStatus};
use crate::core::preflight::{
    ClaudeAutostartRollback, PREFLIGHT_ROLLBACK_FILE, PreflightReport, PreflightRollbackResult,
    PreflightTargetAi,
};
use crate::cowork_guard::claude_autostart::{
    self, ClaudeAutostartStatus, RealClaudeOsBackend, disable_claude_autostart_with,
    restore_claude_autostart_with,
};
use crate::os_tz::{self, OsTzSyncStatus};
use crate::state::{AppState, ClaudeTelemetryProfile, ClaudeTelemetryState};

pub use autofix::{has_preflight_rollback, rollback_last_preflight_with_env};
pub use runner::run_preflight_guard_with_env;

/// Injectable OS/env seam for deterministic E2E testing of Pre-Flight Guard & Rollback.
pub trait PreflightEnv: Send + Sync {
    fn is_sysproxy_active(&self) -> bool;
    fn enable_sysproxy(&self, pac_url: &str) -> Result<(), String>;
    fn disable_sysproxy(&self) -> Result<(), String>;
    fn detect_third_party_vpn(&self) -> Option<String>;
    fn has_chained_proxy(&self) -> bool;
    fn get_tz_status(
        &self,
        data_dir: &Path,
        target_iana: Option<&str>,
    ) -> Result<OsTzSyncStatus, String>;
    fn sync_os_timezone(
        &self,
        data_dir: &Path,
        target_iana: &str,
    ) -> Result<OsTzSyncStatus, String>;
    fn restore_os_timezone(&self, data_dir: &Path) -> Result<OsTzSyncStatus, String>;
    fn inspect_claude_privacy(
        &self,
        data_dir: &Path,
        state_cfg: &ClaudeTelemetryState,
        gateway_active: bool,
        now_unix: u64,
    ) -> ClaudeTelemetryStatus;
    fn apply_claude_privacy(
        &self,
        data_dir: &Path,
        profile: ClaudeTelemetryProfile,
        include_shell_env: bool,
        now_unix: u64,
    ) -> Result<ClaudeTelemetryApplyReport, String>;
    fn inspect_claude_autostart(&self) -> ClaudeAutostartStatus;
    fn disable_claude_autostart(&self) -> Result<Option<ClaudeAutostartRollback>, String>;
    fn restore_claude_autostart(&self, rollback: &ClaudeAutostartRollback) -> Result<(), String>;
}

pub struct RealPreflightEnv;

impl PreflightEnv for RealPreflightEnv {
    fn is_sysproxy_active(&self) -> bool {
        crate::sysproxy::is_sysproxy_active()
    }

    fn enable_sysproxy(&self, pac_url: &str) -> Result<(), String> {
        crate::sysproxy::enable_sysproxy(pac_url).map(|_| ())
    }

    fn disable_sysproxy(&self) -> Result<(), String> {
        crate::sysproxy::cleanup_all_persistent_settings();
        Ok(())
    }

    fn detect_third_party_vpn(&self) -> Option<String> {
        #[cfg(target_os = "macos")]
        {
            let (names, temp_dns) = crate::proxy::coverage::detect_macos_vpn_state(
                &crate::sysproxy::platform::RealPlatform,
            );
            if !names.is_empty() {
                return Some(names.join(", "));
            }
            if temp_dns {
                return Some("активный VPN-туннель (временные DNS)".to_string());
            }
            None
        }
        #[cfg(target_os = "windows")]
        {
            let adapters = crate::win_native::network::get_adapters_addresses().ok()?;
            adapters
                .into_iter()
                .find(|a| a.is_up && a.if_type == 131)
                .map(|a| {
                    if !a.friendly_name.trim().is_empty() {
                        a.friendly_name
                    } else {
                        a.description
                    }
                })
        }
        #[cfg(not(any(target_os = "macos", target_os = "windows")))]
        {
            None
        }
    }

    fn has_chained_proxy(&self) -> bool {
        crate::sysproxy::get_chained_proxy().is_some()
    }

    fn get_tz_status(
        &self,
        data_dir: &Path,
        target_iana: Option<&str>,
    ) -> Result<OsTzSyncStatus, String> {
        os_tz::get_os_timezone_sync_status_for_target(data_dir, target_iana)
    }

    fn sync_os_timezone(
        &self,
        data_dir: &Path,
        target_iana: &str,
    ) -> Result<OsTzSyncStatus, String> {
        os_tz::sync_os_timezone(data_dir, target_iana)
    }

    fn restore_os_timezone(&self, data_dir: &Path) -> Result<OsTzSyncStatus, String> {
        os_tz::restore_os_timezone(data_dir)
    }

    fn inspect_claude_privacy(
        &self,
        data_dir: &Path,
        state_cfg: &ClaudeTelemetryState,
        gateway_active: bool,
        now_unix: u64,
    ) -> ClaudeTelemetryStatus {
        claude_telemetry::inspect_claude_telemetry_status(
            data_dir,
            state_cfg,
            gateway_active,
            0,
            now_unix,
        )
    }

    fn apply_claude_privacy(
        &self,
        data_dir: &Path,
        profile: ClaudeTelemetryProfile,
        include_shell_env: bool,
        now_unix: u64,
    ) -> Result<ClaudeTelemetryApplyReport, String> {
        claude_telemetry::apply_claude_telemetry(data_dir, profile, include_shell_env, now_unix)
    }

    fn inspect_claude_autostart(&self) -> ClaudeAutostartStatus {
        claude_autostart::get_claude_autostart_status()
    }

    fn disable_claude_autostart(&self) -> Result<Option<ClaudeAutostartRollback>, String> {
        if !crate::sysproxy::os_effects_enabled() {
            return Ok(None);
        }
        let (rb, _) = disable_claude_autostart_with(&RealClaudeOsBackend, None)?;
        Ok((!rb.is_empty()).then_some(rb))
    }

    fn restore_claude_autostart(&self, rollback: &ClaudeAutostartRollback) -> Result<(), String> {
        if !crate::sysproxy::os_effects_enabled() || rollback.is_empty() {
            return Ok(());
        }
        restore_claude_autostart_with(&RealClaudeOsBackend, rollback, None).map(|_| ())
    }
}

/// Runs the 5-step Pre-Flight Guard check (and safe auto-fixes when `auto_fix == true`).
pub async fn run_preflight_guard(
    target: PreflightTargetAi,
    auto_fix: bool,
    sync_os_tz: bool,
    pac_url: Option<&str>,
    data_dir: &Path,
    state: &AppState,
    auditor: &Auditor,
) -> PreflightReport {
    run_preflight_guard_with_env(
        &RealPreflightEnv,
        target,
        auto_fix,
        sync_os_tz,
        pac_url,
        data_dir,
        state,
        auditor,
    )
    .await
}

/// Rolls back the most recent Pre-Flight auto-fix using `app_data_dir/preflight_rollback.json`.
pub async fn rollback_last_preflight(
    data_dir: &Path,
    state: &AppState,
    auditor: &Auditor,
) -> Result<PreflightRollbackResult, String> {
    let res = rollback_last_preflight_with_env(&RealPreflightEnv, data_dir, state).await?;
    auditor.resolver.check_cache().os.clear().await;
    Ok(res)
}

pub fn rollback_file_path(data_dir: &Path) -> std::path::PathBuf {
    data_dir.join(PREFLIGHT_ROLLBACK_FILE)
}

#[cfg(test)]
mod tests;
