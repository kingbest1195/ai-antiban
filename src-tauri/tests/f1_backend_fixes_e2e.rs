use std::sync::Arc;
use tempfile::tempdir;
use zastava_lib::auditor::geo_matrix::CREATOR_PRESET_DOMAINS;
use zastava_lib::auditor::{
    Auditor, CheckResult, OverallStatus, UnknownReason, effective_check_counts, score_checks,
};
use zastava_lib::proxy::hold_queue::HoldQueue;
use zastava_lib::proxy::server::ProxyServer;
use zastava_lib::state::AppState;

#[tokio::test]
async fn creator_preset_toggles_live_pac_without_overwriting_custom_ai_domains_or_perplexity() {
    let dir = tempdir().unwrap();
    let state_path = dir.path().join("state.json");
    let state = AppState::load_or_default(state_path.clone());
    state
        .add_custom_ai_domain("studio-llm.example.org".to_string())
        .await
        .unwrap();

    let auditor = Auditor::new().unwrap();
    let hold_queue = Arc::new(HoldQueue::new());
    let server = ProxyServer::bind_ephemeral(auditor, state.clone(), hold_queue, None)
        .await
        .unwrap();

    let pac_initial = server.build_pac_script().await;
    assert!(pac_initial.contains("\"studio-llm.example.org\""));
    for d in CREATOR_PRESET_DOMAINS {
        assert!(!pac_initial.contains(&format!("\"{d}\"")), "unexpected {d}");
    }
    assert!(!pac_initial.contains("\"perplexity.ai\""));

    state.set_creator_preset_enabled(true).await.unwrap();
    assert!(state.is_creator_preset_enabled().await);
    let pac_enabled = server.build_pac_script().await;
    for d in CREATOR_PRESET_DOMAINS {
        assert!(pac_enabled.contains(&format!("\"{d}\"")), "missing {d}");
    }
    assert!(pac_enabled.contains("\"studio-llm.example.org\""));
    assert!(!pac_enabled.contains("\"perplexity.ai\""));

    // Turning creator preset off must preserve user custom_ai_domains.
    state.set_creator_preset_enabled(false).await.unwrap();
    assert!(!state.is_creator_preset_enabled().await);
    assert_eq!(
        state.get_custom_ai_domains().await,
        vec!["studio-llm.example.org".to_string()]
    );
    let pac_disabled = server.build_pac_script().await;
    assert!(pac_disabled.contains("\"studio-llm.example.org\""));
    for d in CREATOR_PRESET_DOMAINS {
        assert!(
            !pac_disabled.contains(&format!("\"{d}\"")),
            "stale {d} after disable"
        );
    }

    // State persists across reload from disk.
    state.set_creator_preset_enabled(true).await.unwrap();
    state.set_tmutil_excluded(true).await.unwrap();
    let reloaded = AppState::load_or_default(state_path);
    assert!(reloaded.is_creator_preset_enabled().await);
    assert!(reloaded.is_tmutil_excluded().await);
    assert_eq!(
        reloaded.get_custom_ai_domains().await,
        vec!["studio-llm.example.org".to_string()]
    );
}

#[test]
fn exempt_dns_unknown_syncs_effective_counts_to_12_of_12() {
    let mut checks = vec![CheckResult::ok("OK", "ok"); 14];
    checks[6] = CheckResult::unknown(
        "DNS_WHOAMI_TIMEOUT",
        "whoami timeout",
        UnknownReason::Timeout,
    );
    checks[10] = CheckResult::unknown(
        "DNS_RESOLVER_GEO_UNAVAILABLE",
        "geo unavailable",
        UnknownReason::NoData,
    );

    let verdict = score_checks(&checks, true);
    assert_eq!(verdict.overall_status, OverallStatus::Green);
    assert_eq!(verdict.trust_score, 100);
    assert!(!verdict.incomplete);
    assert!(verdict.dns_probe_exempt);
    assert_eq!(verdict.dns_probe_exempt_count, 2);
    assert_eq!(verdict.effective_passed_count, 12);
    assert_eq!(verdict.effective_total_count, 12);

    let counts = effective_check_counts(&checks);
    assert_eq!(counts.passed, 12);
    assert_eq!(counts.effective_total, 12);
    assert!(counts.dns_probe_exempt);
}

#[tokio::test]
async fn v2box_hybrid_route_suppresses_false_vpn_conflict_and_keeps_provider_toggle_synced() {
    use zastava_lib::commands::tray_window::should_suppress_vpn_conflict_for_test;
    use zastava_lib::routing::{
        Entry, EntryProto, Route, hybrid_key_routed_providers, is_default_route_direct,
    };

    let dir = tempdir().unwrap();
    let state = AppState::load_or_default(dir.path().join("state.json"));
    let route = Route {
        id: "r-nl-key".to_string(),
        label: "Zastava NL".to_string(),
        country: Some("NL".to_string()),
        exit_ip: None,
        expires_at: None,
        tier: None,
        quota_gb: None,
        issued_at: None,
        sub_url: None,
        grace_extended: false,
        entries: vec![Entry {
            proto: EntryProto::Socks5,
            host: "127.0.0.1".to_string(),
            port: 1080,
            username: None,
            password: None,
            sni: None,
        }],
        raw_key: "socks5://127.0.0.1:1080".to_string(),
        enabled: true,
        added_at: 0,
    };
    state.upsert_route(route).await.unwrap();
    state.set_default_route(None).await.unwrap();
    state
        .bind_provider_route("antigravity", Some("r-nl-key"))
        .await
        .unwrap();

    let data = state.get_data().await;
    assert!(is_default_route_direct(&data));
    assert_eq!(
        hybrid_key_routed_providers(&data),
        vec!["Antigravity".to_string()]
    );
    assert!(
        should_suppress_vpn_conflict_for_test(&data),
        "hybrid mode with default=Direct and Antigravity on key must suppress false vpn_conflict"
    );

    // Switch Antigravity Direct -> Key -> remains hybrid and conflict-free.
    state
        .bind_provider_route("antigravity", Some(zastava_lib::routing::DIRECT_ROUTE_ID))
        .await
        .unwrap();
    let direct_data = state.get_data().await;
    assert!(hybrid_key_routed_providers(&direct_data).is_empty());
    assert!(should_suppress_vpn_conflict_for_test(&direct_data));

    state
        .bind_provider_route("antigravity", Some("r-nl-key"))
        .await
        .unwrap();
    let back_to_key = state.get_data().await;
    assert_eq!(
        hybrid_key_routed_providers(&back_to_key),
        vec!["Antigravity".to_string()]
    );
    assert!(should_suppress_vpn_conflict_for_test(&back_to_key));
}

#[test]
fn third_party_vpn_conflict_clears_explicitly() {
    zastava_lib::sysproxy::clear_third_party_vpn_conflict();
    assert!(zastava_lib::sysproxy::third_party_vpn_conflict().is_none());
}
