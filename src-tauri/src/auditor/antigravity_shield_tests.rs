use std::sync::Arc;

use super::antigravity_shield::{
    AntigravityVectorStatus, apply_antigravity_full_preset, diagnose_google_400,
    evaluate_antigravity_shield,
};
use super::seams::fakes::{FakeDns, FakeProbe, FakeSystem, FakeUdp};
use super::seams::{AuditEnv, HttpProbeOutcome, LookupOutcome};
use super::{AuditProtectionFlags, Auditor};
use crate::routing::{Route, RouteSelection, parse_route_key};
use crate::state::AppState;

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
