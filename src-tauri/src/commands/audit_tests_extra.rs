use super::*;

#[test]
fn secondary_provider_never_hijacks_tray_while_primary_enabled_provider_is_active() {
    let mut st = state::AppStateData::default();
    // Pinned Gemini route on a Zastava Key must not hijack the tray while Anthropic is enabled on VPN.
    st.provider_routes
        .insert("gemini".to_string(), "fr-1".to_string());
    st.pinned_ips
        .insert("gemini".to_string(), "136.244.114.42".to_string());

    assert_eq!(
        primary_tray_provider(&st),
        Some(auditor::ProviderId::Anthropic)
    );
    assert!(should_sync_tray_for_audit(
        &st,
        auditor::ProviderId::Anthropic
    ));
    assert!(!should_sync_tray_for_audit(
        &st,
        auditor::ProviderId::Openai
    ));
    assert!(!should_sync_tray_for_audit(
        &st,
        auditor::ProviderId::Gemini
    ));

    // When Anthropic monitoring is disabled, OpenAI becomes the canonical tray provider.
    st.disabled_providers.insert("anthropic".to_string());
    assert_eq!(
        primary_tray_provider(&st),
        Some(auditor::ProviderId::Openai)
    );
    assert!(!should_sync_tray_for_audit(
        &st,
        auditor::ProviderId::Anthropic
    ));
    assert!(should_sync_tray_for_audit(&st, auditor::ProviderId::Openai));
    assert!(!should_sync_tray_for_audit(
        &st,
        auditor::ProviderId::Gemini
    ));

    // When both Anthropic and OpenAI are disabled, Gemini becomes the canonical tray provider.
    st.disabled_providers.insert("openai".to_string());
    assert_eq!(
        primary_tray_provider(&st),
        Some(auditor::ProviderId::Gemini)
    );
    assert!(should_sync_tray_for_audit(&st, auditor::ProviderId::Gemini));

    // When Anthropic, OpenAI, and Gemini are disabled, Antigravity becomes the canonical tray provider.
    st.disabled_providers.insert("gemini".to_string());
    assert_eq!(
        primary_tray_provider(&st),
        Some(auditor::ProviderId::Antigravity)
    );
    assert!(should_sync_tray_for_audit(
        &st,
        auditor::ProviderId::Antigravity
    ));

    // When all providers are disabled, no provider audit syncs the tray.
    st.disabled_providers.insert("antigravity".to_string());
    assert_eq!(primary_tray_provider(&st), None);
    assert!(!should_sync_tray_for_audit(
        &st,
        auditor::ProviderId::Gemini
    ));
    assert!(!should_sync_tray_for_audit(
        &st,
        auditor::ProviderId::Antigravity
    ));
}

#[tokio::test]
async fn green_manual_audit_on_pinned_ip_clears_cooldown_unless_safe_logout_or_killswitch() {
    let dir = tempfile::tempdir().unwrap();
    let state = state::AppState::load_or_default(dir.path().join("state.json"));
    let ok = auditor::CheckResult::ok("T", "t");
    let make_report = |status: auditor::OverallStatus, ip: &str| auditor::RiskReport {
        provider: auditor::ProviderId::Anthropic,
        overall_status: status,
        trust_score: 95,
        telemetry: auditor::NetworkTelemetry {
            ip: ip.into(),
            country_code: "NL".into(),
            hostname: None,
            asn: Some(1),
            org: None,
            isp: None,
            timezone: None,
            resolved_at: 0,
        },
        geo_result: ok.clone(),
        pinning_result: ok.clone(),
        travel_result: ok.clone(),
        dnsbl_result: ok.clone(),
        dnsbl_clean_count: "0/0".into(),
        asn_result: ok.clone(),
        ipv6_result: ok.clone(),
        timezone_result: ok.clone(),
        ipv6_exit: false,
        checks: vec![ok.clone()],
        unknown_count: 0,
        applicable_count: 14,
        incomplete: false,
        gateway_latency_ms: None,
        effective_passed_count: 14,
        effective_total_count: 14,
        dns_probe_exempt_count: 0,
        dns_probe_exempt: false,
    };

    state
        .set_pinned_ip_for("default", Some("198.51.100.10".to_string()))
        .await
        .unwrap();
    let until = state.start_ip_change_cooldown(600).await.unwrap();
    let now = until - 600;

    // Non-green status does not clear cooldown.
    assert!(
        !helpers::maybe_clear_cooldown_on_green_pinned_audit(
            &state,
            false,
            auditor::ProviderId::Anthropic,
            &make_report(auditor::OverallStatus::Yellow, "198.51.100.10"),
            now,
        )
        .await
    );
    // Non-pinned IP does not clear cooldown.
    assert!(
        !helpers::maybe_clear_cooldown_on_green_pinned_audit(
            &state,
            false,
            auditor::ProviderId::Anthropic,
            &make_report(auditor::OverallStatus::Green, "203.0.113.5"),
            now,
        )
        .await
    );
    // Manual kill-switch does not clear cooldown.
    assert!(
        !helpers::maybe_clear_cooldown_on_green_pinned_audit(
            &state,
            true,
            auditor::ProviderId::Anthropic,
            &make_report(auditor::OverallStatus::Green, "198.51.100.10"),
            now,
        )
        .await
    );
    // Green on pinned IP with non-safe_logout reason clears cooldown and persists it.
    assert!(
        helpers::maybe_clear_cooldown_on_green_pinned_audit(
            &state,
            false,
            auditor::ProviderId::Anthropic,
            &make_report(auditor::OverallStatus::Green, "198.51.100.10"),
            now,
        )
        .await
    );
    assert_eq!(state.get_data().await.ip_change_cooldown_until, None);

    // safe_logout cooldown MUST be preserved even on Green + pinned IP.
    let logout_until = state.record_safe_logout(now, 600).await.unwrap();
    assert!(
        !helpers::maybe_clear_cooldown_on_green_pinned_audit(
            &state,
            false,
            auditor::ProviderId::Anthropic,
            &make_report(auditor::OverallStatus::Green, "198.51.100.10"),
            now,
        )
        .await
    );
    assert_eq!(
        state.get_data().await.ip_change_cooldown_until,
        Some(logout_until)
    );
}
