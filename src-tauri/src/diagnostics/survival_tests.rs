use super::*;
use crate::auditor::rules::NetworkKind;
use crate::core::preflight::{PreflightStepResult, PreflightTargetAi};
use crate::routing::{Route, parse_route_key};
use crate::state::{ClaudeTelemetryProfile, V33State};

fn make_route(id: &str, key: &str) -> Route {
    let mut r = parse_route_key(key, 1_765_000_000).expect("valid route key");
    r.id = id.to_string();
    r.enabled = true;
    r
}

fn make_tel(ip: &str, cc: &str, asn: Option<u32>, isp: Option<&str>) -> NetworkTelemetry {
    NetworkTelemetry {
        ip: ip.to_string(),
        country_code: cc.to_string(),
        hostname: None,
        isp: isp.map(str::to_string),
        org: None,
        asn,
        timezone: Some("Europe/Amsterdam".to_string()),
        resolved_at: 1_765_000_000,
    }
}

#[test]
fn compute_protection_score_clamps_and_weights_all_factors() {
    let full = SurvivalFacts {
        sysproxy_active: true,
        address_purity: AddressPurity::Residential,
        dns_clean: true,
        webrtc_clean: true,
        ipv6_clean: true,
        timezone_aligned: true,
        ru_sites_direct: true,
        claude_silence_active: true,
        antigravity_shield_active: true,
        has_backup_route: true,
    };
    assert_eq!(compute_protection_score(&full), 100);

    let vps_no_backup = SurvivalFacts {
        address_purity: AddressPurity::Hosting,
        has_backup_route: false,
        ..full.clone()
    };
    assert_eq!(compute_protection_score(&vps_no_backup), 90);

    let minimal = SurvivalFacts {
        sysproxy_active: false,
        address_purity: AddressPurity::DatacenterRisk,
        dns_clean: false,
        webrtc_clean: false,
        ipv6_clean: false,
        timezone_aligned: false,
        ru_sites_direct: false,
        claude_silence_active: false,
        antigravity_shield_active: false,
        has_backup_route: false,
    };
    assert_eq!(compute_protection_score(&minimal), 0);
}

#[test]
fn classify_address_purity_distinguishes_residential_hosting_and_risk() {
    let mut asns = DangerousAsns::load_bundled().unwrap();
    asns.asns.retain(|e| e.asn != 14061 && e.asn != 212238);
    asns.asns.insert(
        0,
        crate::auditor::rules::AsnEntry {
            asn: 14061,
            name: "DigitalOcean".to_string(),
            kind: NetworkKind::Hosting,
            source: "test".to_string(),
            reason: String::new(),
        },
    );
    asns.asns.insert(
        0,
        crate::auditor::rules::AsnEntry {
            asn: 212238,
            name: "Datacamp VPN".to_string(),
            kind: NetworkKind::Vpn,
            source: "test".to_string(),
            reason: String::new(),
        },
    );

    let res = make_tel(
        "81.200.1.5",
        "NL",
        Some(3265),
        Some("KPN Telecom Broadband"),
    );
    assert_eq!(
        classify_address_purity(Some(&res), &asns),
        AddressPurity::Residential
    );

    let vps = make_tel("165.22.10.5", "NL", Some(14061), Some("DigitalOcean"));
    assert_eq!(
        classify_address_purity(Some(&vps), &asns),
        AddressPurity::Hosting
    );

    let mass_vpn = make_tel("45.10.20.30", "NL", Some(212238), Some("Datacamp"));
    assert_eq!(
        classify_address_purity(Some(&mass_vpn), &asns),
        AddressPurity::DatacenterRisk
    );

    let ru = make_tel("95.10.20.30", "RU", Some(12389), Some("Rostelecom"));
    assert_eq!(
        classify_address_purity(Some(&ru), &asns),
        AddressPurity::DatacenterRisk
    );

    assert_eq!(classify_address_purity(None, &asns), AddressPurity::Unknown);
}

#[test]
fn streak_advances_without_leaks_and_resets_only_on_confirmed_leak() {
    let mut stats = SurvivalStats::default();
    let t0 = 1_765_000_000;

    // Seed from existing AI DNA streak on upgrade.
    assert!(refresh_survival_streak(&mut stats, 6, false, t0));
    assert_eq!(stats.zero_leak_streak_days, 6);
    assert_eq!(stats.streak_started_at, Some(t0 - 6 * SECS_PER_DAY));

    // Two more clean days elapse -> streak advances to 8.
    assert!(refresh_survival_streak(
        &mut stats,
        6,
        false,
        t0 + 2 * SECS_PER_DAY
    ));
    assert_eq!(stats.zero_leak_streak_days, 8);

    // Normal operation without new day does not mutate or reset.
    assert!(!refresh_survival_streak(
        &mut stats,
        6,
        false,
        t0 + 2 * SECS_PER_DAY + 60
    ));
    assert_eq!(stats.zero_leak_streak_days, 8);

    // Confirmed leak resets streak to 0 and restarts clock.
    assert!(refresh_survival_streak(
        &mut stats,
        8,
        true,
        t0 + 3 * SECS_PER_DAY
    ));
    assert_eq!(stats.zero_leak_streak_days, 0);
    assert_eq!(stats.streak_started_at, Some(t0 + 3 * SECS_PER_DAY));
}

#[test]
fn confirmed_leak_detector_ignores_offline_timeouts_and_disabled_sysproxy() {
    let mk = |id: &str, status: PreflightStepStatus, summary: &str| PreflightStepResult {
        step: 2,
        id: id.to_string(),
        title: String::new(),
        status,
        summary: summary.to_string(),
        action_hint: None,
        auto_fixed: false,
    };
    let timeout_rep = PreflightReport {
        target: PreflightTargetAi::Claude,
        checked_at: 1,
        duration_ms: 100,
        green_light: true,
        auto_fix_applied: false,
        can_rollback: false,
        steps: vec![
            mk("connection_exit", PreflightStepStatus::Ok, "Ок"),
            mk(
                "dns_webrtc",
                PreflightStepStatus::Warning,
                "Проверка DNS не успела за 2.8 с.",
            ),
        ],
    };
    assert!(!is_confirmed_leak_from_preflight(true, &timeout_rep));

    let real_dns_leak = PreflightReport {
        steps: vec![
            mk("connection_exit", PreflightStepStatus::Ok, "Ок"),
            mk(
                "dns_webrtc",
                PreflightStepStatus::Warning,
                "DNS запросы уходят на провайдера РФ",
            ),
        ],
        ..timeout_rep
    };
    assert!(!is_confirmed_leak_from_preflight(false, &real_dns_leak));
    assert!(is_confirmed_leak_from_preflight(true, &real_dns_leak));
}

#[tokio::test]
async fn killswitch_blocked_leaks_sync_into_survival_summary_and_never_expose_pii() {
    crate::sysproxy::force_os_dry_run();
    let dir = tempfile::TempDir::new().unwrap();
    let state_path = dir.path().join("state.json");
    let state = AppState::load_or_default(state_path.clone());
    {
        let mut w = state.write().await;
        let r1 = make_route("r1", "socks5://user:pass@185.10.10.2:1080#Main");
        let r2 = make_route("r2", "socks5://user:pass@185.10.10.3:1080#Backup");
        w.routes = vec![r1, r2];
        w.default_route_id = Some("r1".to_string());
        w.provider_routes
            .insert("antigravity".to_string(), "r1".to_string());
        w.provider_routes
            .insert("gemini".to_string(), "r1".to_string());
        w.v4.claude_telemetry.profile = ClaudeTelemetryProfile::Safe;
        w.split_tunnel_mode = true;
        w.synced_ai_timezone = Some("Europe/Amsterdam".to_string());
        w.v33 = V33State::default();
    }
    state.save_async().await.unwrap();

    // Simulate 2 real Kill-Switch interceptions + 1 canary probe (must be ignored).
    state
        .stats()
        .record_intercepted("api.anthropic.com", "anthropic", "BLOCKED", "??");
    state.stats().record_intercepted(
        "canary-test.anthropic.zastava.local",
        "anthropic",
        "BLOCKED",
        "??",
    );
    state
        .stats()
        .record_intercepted("api.openai.com", "openai", "BLOCKED", "??");

    let auditor = Auditor::new().unwrap();
    auditor
        .resolver
        .set_cached_for_route(
            Some("r1".to_string()),
            make_tel(
                "185.10.10.2",
                "NL",
                Some(3265),
                Some("KPN Telecom Broadband"),
            ),
        )
        .await;
    let ai_dna = AiDnaStore::new_in_memory();
    ai_dna.record_domain_hit_at(
        "claude.ai",
        chrono::NaiveDate::from_ymd_opt(2026, 12, 10).unwrap(),
        14,
    );

    let summary = collect_survival_summary(&state, &auditor, &ai_dna).await;
    assert_eq!(summary.blocked_leaks_count, 2);
    assert!(summary.zero_leak_streak_days >= 1);
    assert!(summary.antigravity_shield_active);
    assert!(summary.claude_silence_active);
    assert!(summary.has_backup_route);
    assert_eq!(summary.active_ai_shields_count, 2);

    // Zero-Leak check on serialized summary JSON
    let json = serde_json::to_string(&summary).unwrap();
    for forbidden in [
        "185.10.10.2",
        "KPN",
        "NL",
        "3265",
        "anthropic.com",
        "user:pass",
    ] {
        assert!(
            !json.contains(forbidden),
            "Zero-Leak violated: {forbidden} in {json}"
        );
    }

    // Persisted to state.json
    let reloaded = AppState::load_from_file(&state_path).unwrap();
    assert_eq!(reloaded.v42.survival.blocked_leaks_count, 2);
}
