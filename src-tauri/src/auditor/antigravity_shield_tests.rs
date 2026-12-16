use std::sync::Arc;

use super::antigravity_shield::{
    AntigravityVectorStatus, apply_antigravity_full_preset, classify_conflicting_oauth_tools,
    diagnose_google_400, evaluate_antigravity_reanimator_with_inputs, evaluate_antigravity_shield,
};
use super::seams::fakes::{FakeDns, FakeProbe, FakeSystem, FakeUdp};
use super::seams::{AuditEnv, HttpProbeOutcome, LookupOutcome};
use super::{AuditProtectionFlags, Auditor};
use crate::routing::{Route, RouteSelection, parse_route_key};
use crate::state::{AppState, CleanProfileStatus, CleanRoomProfile, IpHistoryEntry};

fn make_nl_route(id: &str) -> Route {
    let mut r = parse_route_key("socks5://127.0.0.1:1080#nl-ag", 1_700_000_000).unwrap();
    r.id = id.to_string();
    r
}

#[tokio::test]
async fn antigravity_full_preset_binds_both_antigravity_and_gemini_to_same_route() {
    let tmp = tempfile::tempdir().unwrap();
    let state = AppState::load_or_default(tmp.path().join("state.json"));
    let route = make_nl_route("r-ag-full");
    state.upsert_route(route).await.unwrap();
    state
        .set_provider_monitoring("antigravity", false)
        .await
        .unwrap();

    let auditor = Auditor::new().unwrap();
    let bound = apply_antigravity_full_preset(&state, &auditor, Some("r-ag-full"))
        .await
        .expect("preset applies");
    assert_eq!(bound, "r-ag-full");

    assert!(!state.disabled_providers().await.contains("antigravity"));
    assert!(!state.disabled_providers().await.contains("gemini"));
    assert!(matches!(
        state.route_selection("antigravity").await,
        RouteSelection::Route(r) if r.id == "r-ag-full"
    ));
    assert!(matches!(
        state.route_selection("gemini").await,
        RouteSelection::Route(r) if r.id == "r-ag-full"
    ));
}

#[tokio::test]
async fn antigravity_shield_detects_dirty_dns_tz_and_gives_honest_400_diagnosis() {
    let tmp = tempfile::tempdir().unwrap();
    let state = AppState::load_or_default(tmp.path().join("state.json"));
    let mut sys = FakeSystem::healthy();
    sys.dns_listing = Ok(
        "search domain : rostelecom.ru\nnameserver[0] : 192.168.1.1\nnameserver[1] : 77.88.8.8"
            .into(),
    );
    sys.timezone = Ok("Europe/Moscow".into());
    sys.os_locales = Ok(vec!["ru_RU.UTF-8".into()]);
    let env = AuditEnv {
        dns: Arc::new(FakeDns::new(LookupOutcome::NotFound)),
        probe: Arc::new(FakeProbe::new(HttpProbeOutcome::Response {
            status: 200,
            body: "ip=77.88.55.1\nloc=RU\n".to_string(),
        })),
        udp: Arc::new(FakeUdp::new()),
        system: Arc::new(sys),
    };
    let auditor = Auditor::with_env(env).unwrap();
    auditor
        .resolver
        .set_cached(crate::auditor::NetworkTelemetry {
            ip: "77.88.55.1".to_string(),
            country_code: "RU".to_string(),
            hostname: None,
            asn: Some(12389),
            org: Some("Rostelecom".to_string()),
            isp: Some("Rostelecom".to_string()),
            timezone: Some("Europe/Moscow".to_string()),
            resolved_at: crate::auditor::network::current_timestamp(),
        })
        .await;
    auditor.set_protection_flags(AuditProtectionFlags::default());

    let report = evaluate_antigravity_shield(&auditor, &state, tmp.path()).await;
    assert!(!report.overall_ok);
    assert!(report.ru_banks_direct);
    assert_eq!(report.vectors.len(), 5);
    assert_eq!(report.vectors[0].status, AntigravityVectorStatus::Critical);
    assert_eq!(report.vectors[1].status, AntigravityVectorStatus::Warning);
    assert_eq!(report.vectors[3].status, AntigravityVectorStatus::Warning);

    let diag = diagnose_google_400(true, Some(400), Some("NL"), true);
    assert!(diag.network_clean);
    assert!(diag.likely_billing_region_mismatch);
    assert!(diag.explanation.contains("платёжного профиля"));

    let diag_empty = diagnose_google_400(true, Some(400), None, false);
    assert!(
        !diag_empty.explanation.contains("Выход (—)"),
        "{}",
        diag_empty.explanation
    );
    assert!(
        diag_empty.explanation.contains("Маршрут выхода"),
        "{}",
        diag_empty.explanation
    );

    let diag_dirty = diagnose_google_400(false, None, None, false);
    assert!(!diag_dirty.recommended_steps[0].contains("antigravity_full"));
    assert!(diag_dirty.recommended_steps[0].contains("Единый маршрут Antigravity"));
}

#[tokio::test]
async fn antigravity_shield_falls_back_to_bound_route_country_when_live_telemetry_fails() {
    let tmp = tempfile::tempdir().unwrap();
    let state = AppState::load_or_default(tmp.path().join("state.json"));
    let mut route = make_nl_route("r-ag-fallback");
    route.country = Some("NL".to_string());
    route.exit_ip = Some("185.212.102.40".to_string());
    state.upsert_route(route).await.unwrap();
    state
        .bind_provider_route("antigravity", Some("r-ag-fallback"))
        .await
        .unwrap();
    state
        .bind_provider_route("gemini", Some("r-ag-fallback"))
        .await
        .unwrap();

    let env = AuditEnv {
        dns: Arc::new(FakeDns::new(LookupOutcome::NotFound)),
        probe: Arc::new(FakeProbe::new(HttpProbeOutcome::ConnectFailed)),
        udp: Arc::new(FakeUdp::new()),
        system: Arc::new(FakeSystem::healthy()),
    };
    let auditor = Auditor::with_env(env).unwrap();
    let report = evaluate_antigravity_shield(&auditor, &state, tmp.path()).await;
    assert_eq!(report.exit_country.as_deref(), Some("NL"));
    assert_eq!(report.exit_ip.as_deref(), Some("185.212.102.40"));
    assert!(
        !report.billing_400_hint.contains("Выход (—)"),
        "{}",
        report.billing_400_hint
    );
}

#[tokio::test]
async fn antigravity_shield_recognizes_working_shared_direct_vpn_as_active_and_ok() {
    let tmp = tempfile::tempdir().unwrap();
    let state = AppState::load_or_default(tmp.path().join("state.json"));
    let host_tz = crate::os_tz::get_os_timezone_sync_status_for_target(tmp.path(), None)
        .ok()
        .and_then(|s| s.current_os_tz)
        .unwrap_or_else(|| "Europe/London".into());
    let mut sys = FakeSystem::healthy();
    sys.dns_listing = Ok("nameserver[0] : 1.1.1.1".into());
    sys.timezone = Ok(host_tz.clone());
    sys.os_locales = Ok(vec!["en_GB.UTF-8".into()]);
    let env = AuditEnv {
        dns: Arc::new(FakeDns::new(LookupOutcome::NotFound)),
        probe: Arc::new(FakeProbe::new(HttpProbeOutcome::Response {
            status: 200,
            body: "ip=51.140.10.20\nloc=GB\n".to_string(),
        })),
        udp: Arc::new(FakeUdp::new()),
        system: Arc::new(sys),
    };
    let auditor = Auditor::with_env(env).unwrap();
    auditor
        .resolver
        .set_cached(crate::auditor::NetworkTelemetry {
            ip: "51.140.10.20".to_string(),
            country_code: "GB".to_string(),
            hostname: None,
            asn: Some(5089),
            org: Some("UK VPN".to_string()),
            isp: Some("UK VPN".to_string()),
            timezone: Some(host_tz),
            resolved_at: crate::auditor::network::current_timestamp(),
        })
        .await;

    let report = evaluate_antigravity_shield(&auditor, &state, tmp.path()).await;
    assert!(
        report.antigravity_full_active,
        "direct VPN should be active"
    );
    assert!(
        report.overall_ok,
        "direct VPN with clean DNS/STUN/TZ should be overall_ok: {:?}",
        report.vectors
    );
    assert!(report.route_id.is_none());
    assert_eq!(report.vectors[0].status, AntigravityVectorStatus::Ok);
    assert!(report.vectors[0].summary.contains("текущий VPN (GB)"));
    assert_eq!(report.vectors[4].status, AntigravityVectorStatus::Ok);
    assert!(report.vectors[4].summary.contains("Сеть и время в порядке"));
}

#[test]
fn conflicting_oauth_tools_classifier_detects_cliproxyapi_and_ignores_zastava() {
    let tools = classify_conflicting_oauth_tools(
        &["CLIProxyAPI.exe", "/usr/local/bin/mitmdump", "antigravity"],
        &["http://127.0.0.1:8899", "http://127.0.0.1:8317"],
    );
    assert!(tools.iter().any(|t| t == "CLIProxyAPI"), "{tools:?}");
    assert!(tools.iter().any(|t| t == "mitmproxy"), "{tools:?}");
    assert!(tools.iter().any(|t| t.contains("8317")), "{tools:?}");
    assert!(!tools.iter().any(|t| t.contains("8899")), "{tools:?}");
}

#[tokio::test]
async fn reanimator_4_vectors_detect_failed_precondition_pac_only_ipv6_leak_and_room_jump() {
    let tmp = tempfile::tempdir().unwrap();
    let home = tmp.path().join("home");
    std::fs::create_dir_all(home.join(".config/antigravity")).unwrap();
    std::fs::write(home.join(".config/antigravity/SingletonLock"), "stale").unwrap();
    std::fs::write(home.join(".config/antigravity/Local State"), "{}").unwrap();

    let state = AppState::load_or_default(tmp.path().join("state.json"));
    let mut route = make_nl_route("r-ag-pac");
    route.country = Some("NL".to_string());
    state.upsert_route(route).await.unwrap();
    state
        .bind_provider_route("antigravity", Some("r-ag-pac"))
        .await
        .unwrap();
    {
        let mut w = state.write().await;
        w.clean_room.active_profile_id = Some("cr-1".to_string());
        w.clean_room.profiles.push(CleanRoomProfile {
            id: "cr-1".to_string(),
            label: "Google US".to_string(),
            provider: "antigravity".to_string(),
            browser_engine: "chromium".to_string(),
            bound_route_id: Some("r-ag-pac".to_string()),
            last_exit_ip: Some("198.51.100.1".to_string()),
            last_exit_country: Some("US".to_string()),
            status: CleanProfileStatus::Active,
            created_at: 1_700_000_000,
            last_opened_at: None,
            warmup_started_at: None,
            launchpad_step: 1,
            completed_checklist: Vec::new(),
            post_payment_quarantine: None,
        });
        w.ip_history
            .entry("antigravity".to_string())
            .or_default()
            .push(IpHistoryEntry::new(
                "198.51.100.1",
                "US",
                None,
                crate::auditor::network::current_timestamp().saturating_sub(60),
            ));
    }

    let mut sys = FakeSystem::healthy();
    sys.global_ipv6 = Some(true);
    let env = AuditEnv {
        dns: Arc::new(
            FakeDns::new(LookupOutcome::NotFound)
                .with("cloudcode-pa.googleapis.com", LookupOutcome::Addrs(vec!["2a00:1450:4010::1".parse().unwrap()])),
        ),
        probe: Arc::new(
            FakeProbe::new(HttpProbeOutcome::Response { status: 200, body: "ip=185.212.1.2\nloc=NL\n".into() })
                .with_route("2606:4700:4700::1111", HttpProbeOutcome::Response { status: 200, body: "loc=RU\n".into() })
                .with_route("cloudcode-pa.googleapis.com", HttpProbeOutcome::Response {
                    status: 400,
                    body: r#"{"error":{"code":400,"status":"FAILED_PRECONDITION","message":"User location is not supported"}}"#.into(),
                }),
        ),
        udp: Arc::new(FakeUdp::new()),
        system: Arc::new(sys),
    };
    let auditor = Auditor::with_env(env).unwrap();
    auditor
        .resolver
        .set_cached(crate::auditor::NetworkTelemetry {
            ip: "185.212.1.2".into(),
            country_code: "NL".into(),
            hostname: None,
            asn: None,
            org: None,
            isp: None,
            timezone: Some("Europe/Amsterdam".into()),
            resolved_at: crate::auditor::network::current_timestamp(),
        })
        .await;
    auditor.set_protection_flags(AuditProtectionFlags {
        sysproxy_active: true,
        ..Default::default()
    });

    let rep = evaluate_antigravity_reanimator_with_inputs(
        &auditor,
        &state,
        Some(&home),
        Some(&["CLIProxyAPI"]),
    )
    .await;
    assert!(!rep.overall_ok);
    assert!(rep.pac_only_warning);
    assert!(rep.failed_precondition_detected);
    assert!(rep.ipv6_leak_detected);
    assert!(rep.clean_room_country_jump);
    assert_eq!(rep.vectors.len(), 4);
    assert_eq!(rep.vectors[0].status, AntigravityVectorStatus::Critical);
    assert_eq!(rep.vectors[1].status, AntigravityVectorStatus::Warning);
    assert_eq!(rep.vectors[2].status, AntigravityVectorStatus::Critical);
    assert_eq!(rep.vectors[3].status, AntigravityVectorStatus::Critical);
    assert!(rep.conflicting_tools.contains(&"CLIProxyAPI".to_string()));
    for v in &rep.vectors {
        let joined = format!(
            "{} {} {}",
            v.title,
            v.summary,
            v.action_hint.as_deref().unwrap_or("")
        );
        for banned in [
            "language_server",
            "gRPC",
            "cloudcode-pa",
            "FAILED_PRECONDITION",
            "state.vscdb",
            "lock-файлы",
            "*.googleapis.com",
        ] {
            assert!(
                !joined.contains(banned),
                "jargon '{banned}' leaked into vector {}: {joined}",
                v.id
            );
        }
    }
}

#[tokio::test]
async fn reanimator_reports_pac_only_warning_even_when_cloudcode_responds_200() {
    let tmp = tempfile::tempdir().unwrap();
    let home = tmp.path().join("clean_home");
    std::fs::create_dir_all(&home).unwrap();
    let state = AppState::load_or_default(tmp.path().join("state.json"));
    let mut route = make_nl_route("r-ag-pac-only");
    route.country = Some("NL".to_string());
    state.upsert_route(route).await.unwrap();
    state
        .bind_provider_route("antigravity", Some("r-ag-pac-only"))
        .await
        .unwrap();

    let mut sys = FakeSystem::healthy();
    sys.global_ipv6 = Some(false);
    let env = AuditEnv {
        dns: Arc::new(FakeDns::new(LookupOutcome::NotFound)),
        probe: Arc::new(FakeProbe::new(HttpProbeOutcome::Response {
            status: 404,
            body: "Not Found".into(),
        })),
        udp: Arc::new(FakeUdp::new()),
        system: Arc::new(sys),
    };
    let auditor = Auditor::with_env(env).unwrap();
    auditor.set_protection_flags(AuditProtectionFlags {
        sysproxy_active: true,
        ..Default::default()
    });

    let rep =
        evaluate_antigravity_reanimator_with_inputs(&auditor, &state, Some(&home), Some(&[])).await;
    assert!(rep.pac_only_warning);
    assert!(!rep.failed_precondition_detected);
    assert_eq!(rep.vectors[0].status, AntigravityVectorStatus::Ok);
    assert_eq!(rep.vectors[0].title, "Проверка IPv6 для сервисов Google");
    assert_eq!(rep.vectors[1].status, AntigravityVectorStatus::Ok);
    assert_eq!(rep.vectors[1].title, "Старый кэш страны и зависшие файлы");
    assert_eq!(rep.vectors[2].status, AntigravityVectorStatus::Warning);
    assert_eq!(rep.vectors[2].title, "Доступность серверов Antigravity");
    assert_eq!(rep.vectors[3].status, AntigravityVectorStatus::Ok);
    assert_eq!(
        rep.vectors[3].title,
        "Стабильность страны для Google-аккаунта"
    );
}

#[test]
fn empty_reanimator_report_serializes_vec_fields_as_empty_arrays_never_omitted() {
    use super::antigravity_shield::AntigravityReanimatorReport;

    let report = AntigravityReanimatorReport {
        checked_at: 1_765_000_000,
        overall_ok: true,
        pac_only_warning: false,
        failed_precondition_detected: false,
        ipv6_leak_detected: false,
        clean_room_country_jump: false,
        exit_ip: None,
        exit_country: None,
        detected_locks: Vec::new(),
        detected_region_caches: Vec::new(),
        conflicting_tools: Vec::new(),
        vectors: Vec::new(),
    };
    let val = serde_json::to_value(&report).expect("serialize report");
    assert_eq!(val.get("detectedLocks"), Some(&serde_json::json!([])));
    assert_eq!(
        val.get("detectedRegionCaches"),
        Some(&serde_json::json!([]))
    );
    assert_eq!(val.get("conflictingTools"), Some(&serde_json::json!([])));
    assert_eq!(val.get("vectors"), Some(&serde_json::json!([])));
}
