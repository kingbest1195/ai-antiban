use std::fs;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use super::{PreflightEnv, rollback_last_preflight_with_env, run_preflight_guard_with_env};
use crate::auditor::Auditor;
use crate::auditor::seams::fakes::{FakeDns, FakeProbe, FakeSystem, FakeUdp};
use crate::auditor::seams::{AuditEnv, HttpProbeOutcome, LookupOutcome, UdpOutcome};
use crate::claude_telemetry::{
    self, ClaudeTelemetryApplyReport, ClaudeTelemetryStatus, env_apply, journal::EnvBackend,
};
use crate::core::preflight::{
    ClaudeAutostartMsixRollback, ClaudeAutostartRollback, PREFLIGHT_ROLLBACK_FILE,
    PreflightStepStatus, PreflightTargetAi,
};
use crate::cowork_guard::claude_autostart::ClaudeAutostartStatus;
use crate::os_tz::{self, OsTzPlatform, OsTzSyncStatus};
use crate::routing::parse_route_key;
use crate::state::{AppState, ClaudeTelemetryProfile, ClaudeTelemetryState};
use crate::sysproxy::fs::RealFs;

pub(super) struct FakeTzPlatform {
    tz: Mutex<String>,
}

impl OsTzPlatform for FakeTzPlatform {
    fn current_iana_timezone(&self) -> Result<String, String> {
        Ok(self.tz.lock().unwrap().clone())
    }
    fn current_windows_tz_id(&self) -> Result<Option<String>, String> {
        Ok(None)
    }
    fn is_auto_tz_enabled(&self) -> Result<Option<bool>, String> {
        Ok(Some(true))
    }
    fn apply_timezone(&self, target_iana: &str, _disable_auto_tz: bool) -> Result<(), String> {
        *self.tz.lock().unwrap() = target_iana.to_string();
        Ok(())
    }
    fn restore_timezone(
        &self,
        orig_iana: &str,
        _orig_win_id: Option<&str>,
        _restore_auto_tz: Option<bool>,
    ) -> Result<(), String> {
        *self.tz.lock().unwrap() = orig_iana.to_string();
        Ok(())
    }
}

struct NoopEnvBackend;
impl EnvBackend for NoopEnvBackend {
    fn is_supported(&self) -> bool {
        false
    }
    fn get_user_env(&self, _name: &str) -> Result<Option<String>, String> {
        Ok(None)
    }
    fn set_user_env(&self, _name: &str, _value: &str) -> Result<(), String> {
        Ok(())
    }
    fn delete_user_env(&self, _name: &str) -> Result<(), String> {
        Ok(())
    }
    fn broadcast_change(&self) -> Result<(), String> {
        Ok(())
    }
}

pub(super) struct FakePreflightEnv {
    pub(super) sysproxy_on: Mutex<bool>,
    pub(super) vpn_conflict: Option<String>,
    pub(super) tz_platform: FakeTzPlatform,
    pub(super) claude_settings_path: PathBuf,
    pub(super) journal_path: PathBuf,
    pub(super) claude_autostart: Mutex<ClaudeAutostartStatus>,
}

impl FakePreflightEnv {
    pub(super) fn new(home: &Path, data_dir: &Path, vpn_conflict: Option<&str>) -> Self {
        Self {
            sysproxy_on: Mutex::new(false),
            vpn_conflict: vpn_conflict.map(str::to_string),
            tz_platform: FakeTzPlatform {
                tz: Mutex::new("Europe/Moscow".to_string()),
            },
            claude_settings_path: home.join(".claude").join("settings.json"),
            journal_path: data_dir.join("claude_telemetry_journal.json"),
            claude_autostart: Mutex::new(ClaudeAutostartStatus {
                installed: false,
                platform: "windows".to_string(),
                enabled: None,
                policy_locked: false,
                source: None,
                startup_proof: None,
                can_disable_one_click: false,
                detail: None,
            }),
        }
    }
}

impl PreflightEnv for FakePreflightEnv {
    fn is_sysproxy_active(&self) -> bool {
        *self.sysproxy_on.lock().unwrap()
    }
    fn enable_sysproxy(&self, _pac_url: &str) -> Result<(), String> {
        *self.sysproxy_on.lock().unwrap() = true;
        Ok(())
    }
    fn disable_sysproxy(&self) -> Result<(), String> {
        *self.sysproxy_on.lock().unwrap() = false;
        Ok(())
    }
    fn detect_third_party_vpn(&self) -> Option<String> {
        self.vpn_conflict.clone()
    }
    fn has_chained_proxy(&self) -> bool {
        false
    }
    fn get_tz_status(
        &self,
        data_dir: &Path,
        target: Option<&str>,
    ) -> Result<OsTzSyncStatus, String> {
        os_tz::get_os_timezone_sync_status_with_keep_and_target(
            &self.tz_platform,
            data_dir,
            false,
            target,
        )
    }
    fn sync_os_timezone(&self, data_dir: &Path, target: &str) -> Result<OsTzSyncStatus, String> {
        os_tz::sync_os_timezone_with_keep(&self.tz_platform, data_dir, target, false)
    }
    fn restore_os_timezone(&self, data_dir: &Path) -> Result<OsTzSyncStatus, String> {
        os_tz::restore_os_timezone_with(&self.tz_platform, data_dir)
    }
    fn inspect_claude_privacy(
        &self,
        _data_dir: &Path,
        state_cfg: &ClaudeTelemetryState,
        gateway_active: bool,
        _now_unix: u64,
    ) -> ClaudeTelemetryStatus {
        let j = claude_telemetry::journal::load_journal_or_default(&RealFs, &self.journal_path);
        let prof = if j.profile.is_active() {
            j.profile
        } else {
            state_cfg.profile
        };
        let cfg = claude_telemetry::verify::verify_config_layer(
            &RealFs,
            std::slice::from_ref(&self.claude_settings_path),
            prof,
            &j,
        );
        let (ver, _) = claude_telemetry::verify::compute_verification_status(
            prof,
            j.applied_at_unix,
            cfg.all_ok,
            gateway_active,
            &[],
        );
        ClaudeTelemetryStatus {
            profile: prof,
            verification: ver,
            applied_at_unix: j.applied_at_unix,
            strict_mode: false,
            include_shell_env: false,
            gateway_shield_active: gateway_active,
            telemetry_blocked_count: 0,
            settings_files: vec![],
            unapplied_targets: cfg.unapplied_targets,
            claude_desktop_detected: false,
            claude_desktop_dirs: vec![],
            claude_desktop_config_exists: false,
            live_processes: vec![],
            stale_processes_count: 0,
        }
    }
    fn apply_claude_privacy(
        &self,
        data_dir: &Path,
        profile: ClaudeTelemetryProfile,
        _include_shell_env: bool,
        now_unix: u64,
    ) -> Result<ClaudeTelemetryApplyReport, String> {
        env_apply::apply_in(
            &RealFs,
            &NoopEnvBackend,
            &self.journal_path,
            Some(data_dir),
            std::slice::from_ref(&self.claude_settings_path),
            &[],
            profile,
            false,
            now_unix,
        )
    }
    fn inspect_claude_autostart(&self) -> ClaudeAutostartStatus {
        self.claude_autostart.lock().unwrap().clone()
    }
    fn disable_claude_autostart(&self) -> Result<Option<ClaudeAutostartRollback>, String> {
        let mut st = self.claude_autostart.lock().unwrap();
        if !st.installed || st.enabled != Some(true) || !st.can_disable_one_click {
            return Ok(None);
        }
        st.enabled = Some(false);
        st.can_disable_one_click = false;
        Ok(Some(ClaudeAutostartRollback {
            msix_entries: vec![ClaudeAutostartMsixRollback {
                package_family_name: "Claude_test".to_string(),
                previous_state: 2,
            }],
            run_entries: Vec::new(),
        }))
    }
    fn restore_claude_autostart(&self, rollback: &ClaudeAutostartRollback) -> Result<(), String> {
        if !rollback.is_empty() {
            let mut st = self.claude_autostart.lock().unwrap();
            st.enabled = Some(true);
            st.can_disable_one_click = true;
        }
        Ok(())
    }
}

pub(super) async fn clean_us_auditor() -> Auditor {
    let mut sys = FakeSystem::healthy();
    sys.timezone = Ok("America/New_York".into());
    sys.local_offset = Some(-18000);
    let env = AuditEnv {
        dns: Arc::new(FakeDns::new(LookupOutcome::NotFound)),
        probe: Arc::new(FakeProbe::new(HttpProbeOutcome::Response {
            status: 200,
            body: "ip=198.51.100.10\nloc=US\n".to_string(),
        })),
        udp: Arc::new(FakeUdp::new()),
        system: Arc::new(sys),
    };
    let auditor = Auditor::with_env(env).unwrap();
    let tel = crate::auditor::NetworkTelemetry {
        ip: "198.51.100.10".to_string(),
        country_code: "US".to_string(),
        hostname: None,
        asn: Some(64500),
        org: Some("Example US".to_string()),
        isp: Some("Example US".to_string()),
        timezone: Some("America/New_York".to_string()),
        resolved_at: crate::auditor::network::current_timestamp(),
    };
    auditor.resolver.set_cached(tel.clone()).await;
    auditor
        .resolver
        .set_cached_for_route(Some("r-us-1".to_string()), tel)
        .await;
    auditor
}

#[tokio::test]
async fn preflight_vpn_conflict_gives_needs_user_action_without_killing_vpn() {
    let tmp = tempfile::tempdir().unwrap();
    let home = tmp.path().join("home");
    let data = tmp.path().join("data");
    fs::create_dir_all(home.join(".claude")).unwrap();
    fs::create_dir_all(&data).unwrap();
    fs::write(home.join(".claude/settings.json"), r#"{"env":{}}"#).unwrap();

    let state = AppState::load_or_default(data.join("state.json"));
    let mut route = parse_route_key("socks5://127.0.0.1:1080#us", 1_700_000_000).unwrap();
    route.id = "r-us-1".to_string();
    state.upsert_route(route).await.unwrap();
    state
        .bind_provider_route("anthropic", Some("r-us-1"))
        .await
        .unwrap();
    let env = FakePreflightEnv::new(&home, &data, Some("AmneziaVPN"));

    // 1. When via_key && geo_ok, step 4 must be Ok even with a 3rd-party VPN active.
    let auditor_ok = clean_us_auditor().await;
    let report_ok = run_preflight_guard_with_env(
        &env,
        PreflightTargetAi::Claude,
        false,
        false,
        Some("http://127.0.0.1:8899/proxy.pac"),
        &data,
        &state,
        &auditor_ok,
    )
    .await;
    let step4_ok = report_ok.steps.iter().find(|s| s.step == 4).unwrap();
    assert_eq!(
        step4_ok.status,
        PreflightStepStatus::Ok,
        "step4_ok: {step4_ok:?}, step1_ok: {:?}",
        report_ok.steps.iter().find(|s| s.step == 1)
    );
    assert!(
        step4_ok.summary.contains("сторонний VPN не мешает"),
        "step4_ok: {step4_ok:?}, step1_ok: {:?}",
        report_ok.steps.iter().find(|s| s.step == 1)
    );

    // 2. When via_key && !geo_ok && vpn_conflict.is_some(), step 4 flags NeedsUserAction.
    let bad_env = AuditEnv {
        dns: Arc::new(FakeDns::new(LookupOutcome::NotFound)),
        probe: Arc::new(FakeProbe::new(HttpProbeOutcome::Response {
            status: 200,
            body: "ip=77.88.55.1\nloc=RU\n".to_string(),
        })),
        udp: Arc::new(FakeUdp::new()),
        system: Arc::new(FakeSystem::healthy()),
    };
    let auditor_bad = Auditor::with_env(bad_env).unwrap();
    let bad_tel = crate::auditor::NetworkTelemetry {
        ip: "77.88.55.1".to_string(),
        country_code: "RU".to_string(),
        hostname: None,
        asn: Some(12389),
        org: None,
        isp: None,
        timezone: Some("Europe/Moscow".to_string()),
        resolved_at: crate::auditor::network::current_timestamp(),
    };
    auditor_bad
        .resolver
        .set_cached_for_route(Some("r-us-1".to_string()), bad_tel)
        .await;

    let report = run_preflight_guard_with_env(
        &env,
        PreflightTargetAi::Claude,
        true,
        false,
        Some("http://127.0.0.1:8899/proxy.pac"),
        &data,
        &state,
        &auditor_bad,
    )
    .await;

    assert!(!report.green_light);
    let step4 = report.steps.iter().find(|s| s.step == 4).unwrap();
    assert_eq!(step4.status, PreflightStepStatus::NeedsUserAction);
    assert!(!step4.auto_fixed);
    assert!(step4.summary.contains("AmneziaVPN"));

    // Step 5 still applied "Safe" telemetry without setting DISABLE_TELEMETRY
    let step5 = report.steps.iter().find(|s| s.step == 5).unwrap();
    assert_eq!(step5.status, PreflightStepStatus::Fixed);
    let settings = fs::read_to_string(home.join(".claude/settings.json")).unwrap();
    assert!(settings.contains("DISABLE_ERROR_REPORTING"));
    assert!(!settings.contains("DISABLE_TELEMETRY"));

    // 3. When !via_key (working through user's own VPN), step 4 returns Ok without conflict.
    let direct_state = AppState::load_or_default(data.join("state_direct.json"));
    let report_direct = run_preflight_guard_with_env(
        &env,
        PreflightTargetAi::Claude,
        false,
        false,
        Some("http://127.0.0.1:8899/proxy.pac"),
        &data,
        &direct_state,
        &auditor_ok,
    )
    .await;
    let step4_direct = report_direct.steps.iter().find(|s| s.step == 4).unwrap();
    assert_eq!(step4_direct.status, PreflightStepStatus::Ok);
    assert_eq!(
        step4_direct.summary,
        "Работает через ваш VPN — конфликтов нет."
    );
}

#[tokio::test]
async fn preflight_autofix_and_rollback_restore_tz_and_settings_json() {
    let tmp = tempfile::tempdir().unwrap();
    let home = tmp.path().join("home");
    let data = tmp.path().join("data");
    fs::create_dir_all(home.join(".claude")).unwrap();
    fs::create_dir_all(&data).unwrap();
    let initial_settings = r#"{
  // keep user comment
  "hooks": { "PreToolUse": [] },
  "env": {
    "OTEL_METRICS_EXPORTER": "otlp"
  }
}
"#;
    fs::write(home.join(".claude/settings.json"), initial_settings).unwrap();

    let state = AppState::load_or_default(data.join("state.json"));
    let mut route = parse_route_key("socks5://127.0.0.1:1080#us", 1_700_000_000).unwrap();
    route.id = "r-us-1".to_string();
    state.upsert_route(route).await.unwrap();
    state
        .bind_provider_route("anthropic", Some("r-us-1"))
        .await
        .unwrap();
    let env = FakePreflightEnv::new(&home, &data, None);
    let auditor = clean_us_auditor().await;

    let report = run_preflight_guard_with_env(
        &env,
        PreflightTargetAi::Claude,
        true,
        true,
        Some("http://127.0.0.1:8899/proxy.pac"),
        &data,
        &state,
        &auditor,
    )
    .await;

    assert!(report.green_light);
    assert!(report.auto_fix_applied);
    assert!(report.can_rollback);
    assert!(data.join(PREFLIGHT_ROLLBACK_FILE).is_file());
    assert_eq!(
        env.tz_platform.current_iana_timezone().unwrap(),
        "America/New_York"
    );
    let applied_settings = fs::read_to_string(home.join(".claude/settings.json")).unwrap();
    assert!(applied_settings.contains("DISABLE_ERROR_REPORTING"));
    assert!(applied_settings.contains("hooks"));

    let rb = rollback_last_preflight_with_env(&env, &data, &state)
        .await
        .expect("rollback succeeds");
    assert!(rb.restored);
    assert!(!data.join(PREFLIGHT_ROLLBACK_FILE).exists());
    assert_eq!(
        env.tz_platform.current_iana_timezone().unwrap(),
        "Europe/Moscow"
    );
    assert!(!env.is_sysproxy_active());
    let restored_settings = fs::read_to_string(home.join(".claude/settings.json")).unwrap();
    assert!(restored_settings.contains("\"otlp\""));
    assert!(!restored_settings.contains("DISABLE_ERROR_REPORTING"));
    assert!(restored_settings.contains("hooks"));
}

#[tokio::test]
async fn preflight_finishes_within_3s_even_when_udp_hangs() {
    let tmp = tempfile::tempdir().unwrap();
    let home = tmp.path().join("home");
    let data = tmp.path().join("data");
    fs::create_dir_all(home.join(".claude")).unwrap();
    fs::create_dir_all(&data).unwrap();

    struct HangingUdp;
    impl crate::auditor::seams::UdpProbe for HangingUdp {
        fn exchange<'a>(
            &'a self,
            _server: &'a str,
            _request: &'a [u8],
            _accept: &'a (dyn Fn(&[u8]) -> bool + Send + Sync),
            _limit: Duration,
        ) -> crate::auditor::seams::BoxFuture<'a, UdpOutcome> {
            Box::pin(async move {
                tokio::time::sleep(Duration::from_secs(10)).await;
                UdpOutcome::Timeout
            })
        }
    }

    let env_audit = AuditEnv {
        dns: Arc::new(FakeDns::new(LookupOutcome::NotFound)),
        probe: Arc::new(FakeProbe::new(HttpProbeOutcome::Timeout)),
        udp: Arc::new(HangingUdp),
        system: Arc::new(FakeSystem::offline()),
    };
    let auditor = Auditor::with_env(env_audit).unwrap();
    let state = AppState::load_or_default(data.join("state.json"));
    let env = FakePreflightEnv::new(&home, &data, None);

    let t0 = Instant::now();
    let report = run_preflight_guard_with_env(
        &env,
        PreflightTargetAi::Antigravity,
        false,
        false,
        None,
        &data,
        &state,
        &auditor,
    )
    .await;
    assert!(t0.elapsed() < Duration::from_millis(3300));
    assert_eq!(report.steps.len(), 5);
}

#[tokio::test]
async fn preflight_claude_autostart_warns_only_for_claude_and_rolls_back() {
    let tmp = tempfile::tempdir().unwrap();
    let home = tmp.path().join("home");
    let data = tmp.path().join("data");
    fs::create_dir_all(home.join(".claude")).unwrap();
    fs::create_dir_all(&data).unwrap();
    fs::write(home.join(".claude/settings.json"), r#"{"env":{}}"#).unwrap();

    let state = AppState::load_or_default(data.join("state.json"));
    let mut route = parse_route_key("socks5://127.0.0.1:1080#us", 1_700_000_000).unwrap();
    route.id = "r-us-1".to_string();
    state.upsert_route(route).await.unwrap();
    state
        .bind_provider_route("anthropic", Some("r-us-1"))
        .await
        .unwrap();
    let auditor = clean_us_auditor().await;

    let env = FakePreflightEnv::new(&home, &data, None);
    *env.sysproxy_on.lock().unwrap() = true;
    *env.claude_autostart.lock().unwrap() = ClaudeAutostartStatus {
        installed: true,
        platform: "windows".to_string(),
        enabled: Some(true),
        policy_locked: false,
        source: Some("msix_startup".to_string()),
        startup_proof: Some("before_protection".to_string()),
        can_disable_one_click: true,
        detail: None,
    };

    // 1. Read-only check for Claude warns softly (green_light stays true).
    let warn_report = run_preflight_guard_with_env(
        &env,
        PreflightTargetAi::Claude,
        false,
        false,
        Some("http://127.0.0.1:8899/proxy.pac"),
        &data,
        &state,
        &auditor,
    )
    .await;
    assert!(warn_report.green_light);
    let step5 = warn_report.steps.iter().find(|s| s.step == 5).unwrap();
    assert_eq!(step5.status, PreflightStepStatus::Warning);

    // 2. Non-Claude target (Antigravity) does NOT warn for Claude autostart.
    let ag_report = run_preflight_guard_with_env(
        &env,
        PreflightTargetAi::Antigravity,
        false,
        false,
        Some("http://127.0.0.1:8899/proxy.pac"),
        &data,
        &state,
        &auditor,
    )
    .await;
    assert!(ag_report.green_light);

    // 3. Auto-fix disables Claude autostart and saves rollback in preflight_rollback.json.
    let fix_report = run_preflight_guard_with_env(
        &env,
        PreflightTargetAi::Claude,
        true,
        false,
        Some("http://127.0.0.1:8899/proxy.pac"),
        &data,
        &state,
        &auditor,
    )
    .await;
    assert!(fix_report.green_light);
    assert!(fix_report.can_rollback);
    let fixed_step5 = fix_report.steps.iter().find(|s| s.step == 5).unwrap();
    assert_eq!(fixed_step5.status, PreflightStepStatus::Fixed);
    assert_eq!(env.inspect_claude_autostart().enabled, Some(false));

    // 4. Rollback restores Claude autostart.
    let rb = rollback_last_preflight_with_env(&env, &data, &state)
        .await
        .unwrap();
    assert!(rb.restored);
    assert_eq!(env.inspect_claude_autostart().enabled, Some(true));

    // 5. after_protection or macOS never warns about Claude autostart (even if telemetry is off).
    env.claude_autostart.lock().unwrap().startup_proof = Some("after_protection".to_string());
    let after_report = run_preflight_guard_with_env(
        &env,
        PreflightTargetAi::Claude,
        false,
        false,
        Some("http://127.0.0.1:8899/proxy.pac"),
        &data,
        &state,
        &auditor,
    )
    .await;
    let after_s5 = after_report.steps.iter().find(|s| s.step == 5).unwrap();
    assert!(!after_s5.summary.contains("автозапуск"), "{after_s5:?}");

    env.claude_autostart.lock().unwrap().platform = "macos".to_string();
    env.claude_autostart.lock().unwrap().startup_proof = Some("before_protection".to_string());
    let mac_report = run_preflight_guard_with_env(
        &env,
        PreflightTargetAi::Claude,
        false,
        false,
        Some("http://127.0.0.1:8899/proxy.pac"),
        &data,
        &state,
        &auditor,
    )
    .await;
    assert!(mac_report.green_light);
    let mac_s5 = mac_report.steps.iter().find(|s| s.step == 5).unwrap();
    assert!(!mac_s5.summary.contains("автозапуск"), "{mac_s5:?}");
}

#[tokio::test]
async fn preflight_autofix_does_not_default_unknown_country_to_amsterdam() {
    let tmp = tempfile::tempdir().unwrap();
    let home = tmp.path().join("home");
    let data = tmp.path().join("data");
    fs::create_dir_all(home.join(".claude")).unwrap();
    fs::create_dir_all(&data).unwrap();
    let state = AppState::load_or_default(data.join("state.json"));
    let env = FakePreflightEnv::new(&home, &data, None);
    let auditor = clean_us_auditor().await;
    let mut steps = vec![crate::core::preflight::PreflightStepResult {
        step: 3,
        id: "timezone".to_string(),
        title: "Часовой пояс".to_string(),
        status: PreflightStepStatus::Warning,
        summary: "Не совпадает".to_string(),
        auto_fixed: false,
        action_hint: None,
    }];
    let ctx = super::autofix::PreflightCtx {
        target: PreflightTargetAi::Claude,
        sync_os_tz: true,
        pac_url: None,
        exit_tz: None,
        exit_country: Some("DE"),
        now_unix: 1_700_000_000,
    };

    let applied =
        super::autofix::apply_preflight_autofixes(&env, &ctx, &data, &state, &auditor, &mut steps)
            .await;
    assert_eq!(
        env.tz_platform.current_iana_timezone().unwrap(),
        "Europe/Moscow"
    );
    assert_eq!(steps[0].status, PreflightStepStatus::Warning);
    assert!(!steps[0].auto_fixed);
    let _ = applied;
}
