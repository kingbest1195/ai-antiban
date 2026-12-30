use std::fs;
use std::future::Future;
use std::path::Path;
use std::pin::Pin;
use std::time::{Duration, Instant};

use super::tests::{FakePreflightEnv, clean_us_auditor};
use super::{PreflightEnv, run_preflight_guard_with_env};
use crate::claude_telemetry::{ClaudeTelemetryApplyReport, ClaudeTelemetryStatus};
use crate::core::preflight::{ClaudeAutostartRollback, PreflightStepStatus, PreflightTargetAi};
use crate::cowork_guard::claude_autostart::ClaudeAutostartStatus;
use crate::os_tz::OsTzSyncStatus;
use crate::state::{AppState, ClaudeTelemetryProfile, ClaudeTelemetryState};

#[tokio::test]
async fn preflight_finishes_within_3s_when_os_probes_hang() {
    struct HangingOsPreflightEnv(FakePreflightEnv);
    impl PreflightEnv for HangingOsPreflightEnv {
        fn is_sysproxy_active(&self) -> bool {
            self.0.is_sysproxy_active()
        }
        fn enable_sysproxy(&self, pac_url: &str) -> Result<(), String> {
            self.0.enable_sysproxy(pac_url)
        }
        fn disable_sysproxy(&self) -> Result<(), String> {
            self.0.disable_sysproxy()
        }
        fn detect_third_party_vpn(&self) -> Option<String> {
            self.0.detect_third_party_vpn()
        }
        fn has_chained_proxy(&self) -> bool {
            false
        }
        fn get_tz_status(
            &self,
            data_dir: &Path,
            target_iana: Option<&str>,
        ) -> Result<OsTzSyncStatus, String> {
            self.0.get_tz_status(data_dir, target_iana)
        }
        fn sync_os_timezone(
            &self,
            data_dir: &Path,
            target: &str,
        ) -> Result<OsTzSyncStatus, String> {
            self.0.sync_os_timezone(data_dir, target)
        }
        fn restore_os_timezone(&self, data_dir: &Path) -> Result<OsTzSyncStatus, String> {
            self.0.restore_os_timezone(data_dir)
        }
        fn inspect_claude_privacy(
            &self,
            data_dir: &Path,
            state_cfg: &ClaudeTelemetryState,
            gateway_active: bool,
            now_unix: u64,
        ) -> ClaudeTelemetryStatus {
            self.0
                .inspect_claude_privacy(data_dir, state_cfg, gateway_active, now_unix)
        }
        fn apply_claude_privacy(
            &self,
            data_dir: &Path,
            profile: ClaudeTelemetryProfile,
            include_shell_env: bool,
            now_unix: u64,
        ) -> Result<ClaudeTelemetryApplyReport, String> {
            self.0
                .apply_claude_privacy(data_dir, profile, include_shell_env, now_unix)
        }
        fn inspect_claude_autostart(&self) -> ClaudeAutostartStatus {
            self.0.inspect_claude_autostart()
        }
        fn disable_claude_autostart(&self) -> Result<Option<ClaudeAutostartRollback>, String> {
            self.0.disable_claude_autostart()
        }
        fn restore_claude_autostart(
            &self,
            rollback: &ClaudeAutostartRollback,
        ) -> Result<(), String> {
            self.0.restore_claude_autostart(rollback)
        }
        fn get_tz_status_bounded<'a>(
            &'a self,
            _data_dir: &'a Path,
            _target_iana: Option<&'a str>,
        ) -> Pin<Box<dyn Future<Output = Result<OsTzSyncStatus, String>> + Send + 'a>> {
            Box::pin(async move {
                tokio::time::sleep(Duration::from_secs(10)).await;
                Err("timeout".to_string())
            })
        }
        fn detect_third_party_vpn_bounded(
            &self,
        ) -> Pin<Box<dyn Future<Output = Option<String>> + Send + '_>> {
            Box::pin(async move {
                tokio::time::sleep(Duration::from_secs(10)).await;
                None
            })
        }
        fn inspect_claude_autostart_bounded(
            &self,
        ) -> Pin<Box<dyn Future<Output = ClaudeAutostartStatus> + Send + '_>> {
            Box::pin(async move {
                tokio::time::sleep(Duration::from_secs(10)).await;
                self.0.inspect_claude_autostart()
            })
        }
    }

    let tmp = tempfile::tempdir().unwrap();
    let home = tmp.path().join("home");
    let data = tmp.path().join("data");
    fs::create_dir_all(home.join(".claude")).unwrap();
    fs::create_dir_all(&data).unwrap();

    let auditor = clean_us_auditor().await;
    let state = AppState::load_or_default(data.join("state.json"));
    let env = HangingOsPreflightEnv(FakePreflightEnv::new(&home, &data, None));

    let t0 = Instant::now();
    let report = run_preflight_guard_with_env(
        &env,
        PreflightTargetAi::Claude,
        false,
        false,
        None,
        &data,
        &state,
        &auditor,
    )
    .await;
    assert!(
        t0.elapsed() < Duration::from_millis(3300),
        "preflight took too long: {:?}",
        t0.elapsed()
    );
    assert_eq!(report.steps.len(), 5);
}

#[tokio::test]
async fn preflight_recognizes_active_v50_tunnel_on_step1() {
    struct TunnelActivePreflightEnv(FakePreflightEnv);
    impl PreflightEnv for TunnelActivePreflightEnv {
        fn is_sysproxy_active(&self) -> bool {
            false
        }
        fn is_tunnel_active(&self) -> bool {
            true
        }
        fn enable_sysproxy(&self, pac_url: &str) -> Result<(), String> {
            self.0.enable_sysproxy(pac_url)
        }
        fn disable_sysproxy(&self) -> Result<(), String> {
            self.0.disable_sysproxy()
        }
        fn detect_third_party_vpn(&self) -> Option<String> {
            None
        }
        fn has_chained_proxy(&self) -> bool {
            false
        }
        fn get_tz_status(
            &self,
            data_dir: &Path,
            target_iana: Option<&str>,
        ) -> Result<OsTzSyncStatus, String> {
            self.0.get_tz_status(data_dir, target_iana)
        }
        fn sync_os_timezone(
            &self,
            data_dir: &Path,
            target: &str,
        ) -> Result<OsTzSyncStatus, String> {
            self.0.sync_os_timezone(data_dir, target)
        }
        fn restore_os_timezone(&self, data_dir: &Path) -> Result<OsTzSyncStatus, String> {
            self.0.restore_os_timezone(data_dir)
        }
        fn inspect_claude_privacy(
            &self,
            data_dir: &Path,
            state_cfg: &ClaudeTelemetryState,
            gateway_active: bool,
            now_unix: u64,
        ) -> ClaudeTelemetryStatus {
            self.0
                .inspect_claude_privacy(data_dir, state_cfg, gateway_active, now_unix)
        }
        fn apply_claude_privacy(
            &self,
            data_dir: &Path,
            profile: ClaudeTelemetryProfile,
            include_shell_env: bool,
            now_unix: u64,
        ) -> Result<ClaudeTelemetryApplyReport, String> {
            self.0
                .apply_claude_privacy(data_dir, profile, include_shell_env, now_unix)
        }
        fn inspect_claude_autostart(&self) -> ClaudeAutostartStatus {
            self.0.inspect_claude_autostart()
        }
        fn disable_claude_autostart(&self) -> Result<Option<ClaudeAutostartRollback>, String> {
            self.0.disable_claude_autostart()
        }
        fn restore_claude_autostart(
            &self,
            rollback: &ClaudeAutostartRollback,
        ) -> Result<(), String> {
            self.0.restore_claude_autostart(rollback)
        }
    }

    let tmp = tempfile::tempdir().unwrap();
    let home = tmp.path().join("home");
    let data = tmp.path().join("data");
    fs::create_dir_all(home.join(".claude")).unwrap();
    fs::create_dir_all(&data).unwrap();
    fs::write(home.join(".claude/settings.json"), r#"{"env":{}}"#).unwrap();

    // No legacy RouteSelection::Route — direct route with active v5.0 tunnel.
    let state = AppState::load_or_default(data.join("state.json"));
    let auditor = clean_us_auditor().await;
    let env = TunnelActivePreflightEnv(FakePreflightEnv::new(&home, &data, None));

    let report = run_preflight_guard_with_env(
        &env,
        PreflightTargetAi::Claude,
        false,
        false,
        None,
        &data,
        &state,
        &auditor,
    )
    .await;
    let step1 = report.steps.iter().find(|s| s.step == 1).unwrap();
    assert_eq!(step1.status, PreflightStepStatus::Ok, "step1={step1:?}");
    let step4 = report.steps.iter().find(|s| s.step == 4).unwrap();
    assert_eq!(step4.status, PreflightStepStatus::Ok, "step4={step4:?}");
}

#[test]
fn codex_msix_windows_step1_warns_without_elevated_tun() {
    use super::steps::{build_step1_for_os, should_warn_codex_msix_bypass};
    use crate::auditor::geo_matrix::CheckResult;
    use crate::proxy::coverage::CODEX_MSIX_BYPASS_DETAIL;
    use crate::routing::RouteSelection;

    let ok_geo = CheckResult::ok("GEO_OK", "US exit");
    let sel = RouteSelection::Direct;

    assert!(should_warn_codex_msix_bypass(
        PreflightTargetAi::Codex,
        true,
        true,
        false
    ));
    assert!(!should_warn_codex_msix_bypass(
        PreflightTargetAi::Codex,
        true,
        true,
        true
    ));
    assert!(!should_warn_codex_msix_bypass(
        PreflightTargetAi::Codex,
        false,
        true,
        false
    ));
    assert!(!should_warn_codex_msix_bypass(
        PreflightTargetAi::Claude,
        true,
        true,
        false
    ));
    assert!(!should_warn_codex_msix_bypass(
        PreflightTargetAi::Codex,
        true,
        false,
        false
    ));

    let warn = build_step1_for_os(
        PreflightTargetAi::Codex,
        true,
        false,
        &sel,
        Some(&ok_geo),
        "US",
        true,
        true,
        false,
    );
    assert_eq!(warn.status, PreflightStepStatus::Warning);
    assert_eq!(warn.summary, CODEX_MSIX_BYPASS_DETAIL);
    assert!(warn.action_hint.is_some());

    let ok_tun = build_step1_for_os(
        PreflightTargetAi::Codex,
        true,
        true,
        &sel,
        Some(&ok_geo),
        "US",
        true,
        true,
        true,
    );
    assert_eq!(ok_tun.status, PreflightStepStatus::Ok);
    assert!(ok_tun.summary.contains("защищён"));

    let ok_mac = build_step1_for_os(
        PreflightTargetAi::Codex,
        true,
        false,
        &sel,
        Some(&ok_geo),
        "US",
        false,
        true,
        false,
    );
    assert_eq!(ok_mac.status, PreflightStepStatus::Ok);
}
