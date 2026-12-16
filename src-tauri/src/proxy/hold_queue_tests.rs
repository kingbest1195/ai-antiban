use super::*;

#[tokio::test]
async fn test_connect_hold_and_allow_session() {
    let queue = HoldQueue::new();
    let id = "test-req-1".to_string();

    let rx = queue.register(id.clone(), "anthropic").await;

    let resolved = queue.resolve(&id, HoldResolution::Allow).await;
    assert!(resolved);

    let res = rx.await.expect("channel should resolve");
    assert_eq!(res, HoldResolution::Allow);
}

#[tokio::test]
async fn test_connect_hold_and_block() {
    let queue = HoldQueue::new();
    let id = "test-req-2".to_string();

    let rx = queue.register(id.clone(), "gemini").await;

    let resolved = queue.resolve(&id, HoldResolution::Block).await;
    assert!(resolved);

    let res = rx.await.expect("channel should resolve");
    assert_eq!(res, HoldResolution::Block);
}

#[tokio::test]
async fn test_resolve_all_for_provider() {
    let queue = HoldQueue::new();
    let rx1 = queue.register("req-1".into(), "openai").await;
    let rx2 = queue.register("req-2".into(), "openai").await;
    let rx3 = queue.register("req-3".into(), "anthropic").await;

    let count = queue
        .resolve_all_for_provider("openai", HoldResolution::Allow)
        .await;
    assert_eq!(count, 2);

    assert_eq!(rx1.await.unwrap(), HoldResolution::Allow);
    assert_eq!(rx2.await.unwrap(), HoldResolution::Allow);

    // Anthropic still in queue
    let res3 = queue.resolve("req-3", HoldResolution::Block).await;
    assert!(res3);
    assert_eq!(rx3.await.unwrap(), HoldResolution::Block);
}

#[tokio::test]
async fn test_coalesces_concurrent_provider_holds_and_skips_simulations() {
    let queue = HoldQueue::new();
    let _sim_rx = queue.register("sim-123".to_string(), "anthropic").await;

    let (id1, rx1, leader1) = queue
        .register_or_coalesce_provider("hold-1".to_string(), "anthropic")
        .await;
    assert!(leader1);
    assert_eq!(id1, "hold-1");

    let (id2, rx2, leader2) = queue
        .register_or_coalesce_provider("hold-2".to_string(), "anthropic")
        .await;
    assert!(!leader2);
    assert_eq!(id2, "hold-1");
    assert_eq!(queue.active_entry_count().await, 2); // sim-123 + hold-1

    assert!(queue.resolve(&id1, HoldResolution::Allow).await);
    assert_eq!(rx1.await.unwrap(), HoldResolution::Allow);
    assert_eq!(rx2.await.unwrap(), HoldResolution::Allow);
}

#[tokio::test]
async fn test_cancel_all_superseded_drains_all_holds_and_clears_alert() {
    let queue = HoldQueue::new();
    let (id1, rx1, leader1) = queue
        .register_or_coalesce_provider("hold-1".to_string(), "anthropic")
        .await;
    assert!(leader1);
    let (_id2, rx2, leader2) = queue
        .register_or_coalesce_provider("hold-2".to_string(), "anthropic")
        .await;
    assert!(!leader2);
    let rx3 = queue.register("hold-3".to_string(), "openai").await;

    queue.set_alert(RiskInterceptPayload {
        id: id1,
        provider: ProviderId::Anthropic,
        host: "api.anthropic.com".to_string(),
        report: None,
        ttl_seconds: DEFAULT_HOLD_TTL_SECS,
        scope: "provider".to_string(),
        network_change: None,
        is_simulation: false,
        detected_at_ms: 0,
        phase: PHASE_READY.to_string(),
        gate_reason: None,
        checkout_risk: None,
        affected_providers: Vec::new(),
    });
    assert!(queue.current_alert().is_some());
    assert_eq!(queue.active_entry_count().await, 2);

    let cancelled = queue.cancel_all_superseded().await;
    assert_eq!(cancelled, 3);
    assert_eq!(queue.active_entry_count().await, 0);
    assert!(queue.current_alert().is_none());
    assert_eq!(rx1.await.unwrap(), HoldResolution::Superseded);
    assert_eq!(rx2.await.unwrap(), HoldResolution::Superseded);
    assert_eq!(rx3.await.unwrap(), HoldResolution::Superseded);
}

#[tokio::test]
async fn test_is_active_and_has_active_non_sim_holds() {
    let queue = HoldQueue::new();
    assert!(!queue.is_active("hold-1").await);
    assert!(!queue.has_active_non_sim_holds().await);

    let _sim_rx = queue.register("sim-1".to_string(), "anthropic").await;
    assert!(queue.is_active("sim-1").await);
    assert!(!queue.has_active_non_sim_holds().await);

    let _real_rx = queue.register("hold-1".to_string(), "anthropic").await;
    assert!(queue.is_active("hold-1").await);
    assert!(queue.has_active_non_sim_holds().await);

    queue.cancel_all_superseded().await;
    assert!(!queue.is_active("hold-1").await);
    assert!(!queue.has_active_non_sim_holds().await);
}

#[tokio::test]
async fn test_cancel_all_superseded_preserves_checkout_holds_and_block_all_checkout_clears_them() {
    let queue = HoldQueue::new();
    let rx_net = queue.register("hold-net".to_string(), "anthropic").await;
    let (chk_id, rx_chk, leader) = queue
        .register_or_coalesce_provider("hold-chk".to_string(), "checkout:checkout.stripe.com")
        .await;
    assert!(leader);
    assert_eq!(chk_id, "hold-chk");

    queue.set_alert(RiskInterceptPayload {
        id: chk_id.clone(),
        provider: ProviderId::Anthropic,
        host: "checkout.stripe.com".to_string(),
        report: None,
        ttl_seconds: DEFAULT_HOLD_TTL_SECS,
        scope: "checkout".to_string(),
        network_change: None,
        is_simulation: false,
        detected_at_ms: 0,
        phase: PHASE_READY.to_string(),
        gate_reason: Some("PayShield check".to_string()),
        checkout_risk: None,
        affected_providers: Vec::new(),
    });

    // NetworkGuard recovery/transition supersedes only non-checkout holds.
    let superseded = queue.cancel_all_superseded().await;
    assert_eq!(superseded, 1);
    assert_eq!(rx_net.await.unwrap(), HoldResolution::Superseded);
    assert!(queue.is_active(&chk_id).await);
    assert_eq!(
        queue.current_alert().map(|a| a.id),
        Some("hold-chk".to_string())
    );

    // OS CloseRequested on alert-popup explicitly blocks checkout holds immediately.
    let blocked = queue.block_all_checkout_holds().await;
    assert_eq!(blocked, 1);
    assert_eq!(rx_chk.await.unwrap(), HoldResolution::Block);
    assert!(!queue.is_active(&chk_id).await);
    assert!(queue.current_alert().is_none());
}

#[tokio::test]
async fn test_has_active_non_checkout_alerts_or_holds_ignores_checkout_scope_and_entries() {
    let queue = HoldQueue::new();
    assert!(!queue.has_active_non_checkout_alerts_or_holds().await);

    let (chk_id, _rx_chk, _) = queue
        .register_or_coalesce_provider("checkout:stripe.com".to_string(), "checkout:stripe.com")
        .await;
    queue.set_alert(RiskInterceptPayload {
        id: chk_id.clone(),
        provider: ProviderId::Anthropic,
        host: "checkout.stripe.com".to_string(),
        report: None,
        ttl_seconds: DEFAULT_HOLD_TTL_SECS,
        scope: "checkout".to_string(),
        network_change: None,
        is_simulation: false,
        detected_at_ms: 0,
        phase: PHASE_READY.to_string(),
        gate_reason: Some("PayShield check".to_string()),
        checkout_risk: None,
        affected_providers: Vec::new(),
    });
    assert!(queue.has_active_non_sim_holds().await);
    assert!(
        !queue.has_active_non_checkout_alerts_or_holds().await,
        "checkout-only alert and hold must not count as non-checkout guard hold"
    );

    let _rx_net = queue.register("net-hold-1".to_string(), "anthropic").await;
    assert!(queue.has_active_non_checkout_alerts_or_holds().await);
    queue.remove("net-hold-1").await;
    assert!(!queue.has_active_non_checkout_alerts_or_holds().await);
}

#[test]
fn build_gate_reason_omits_english_code_prefix() {
    use crate::auditor::{CheckResult, NetworkTelemetry, OverallStatus, RiskReport};
    let ok = CheckResult::ok("OK", "ok");
    let crit = CheckResult::critical(
        "PINNED_IP_MISMATCH",
        "Текущий адрес (1.2.3.4) отличается от закреплённого (5.6.7.8). Запрос приостановлен для защиты аккаунта.",
        None,
    );
    let report = RiskReport {
        provider: ProviderId::Anthropic,
        overall_status: OverallStatus::Red,
        trust_score: 20,
        telemetry: NetworkTelemetry {
            ip: "1.2.3.4".to_string(),
            country_code: "RU".to_string(),
            hostname: None,
            asn: None,
            org: None,
            isp: None,
            timezone: None,
            resolved_at: 1,
        },
        geo_result: ok.clone(),
        pinning_result: crit.clone(),
        travel_result: ok.clone(),
        dnsbl_result: ok.clone(),
        dnsbl_clean_count: "0/0".to_string(),
        asn_result: ok.clone(),
        ipv6_result: ok.clone(),
        timezone_result: ok.clone(),
        ipv6_exit: false,
        checks: vec![crit],
        unknown_count: 0,
        applicable_count: 1,
        incomplete: false,
        gateway_latency_ms: None,
        effective_passed_count: 14,
        effective_total_count: 14,
        dns_probe_exempt_count: 0,
        dns_probe_exempt: false,
    };
    let reason = build_gate_reason(Some(&report), None, false);
    assert!(!reason.contains("PINNED_IP_MISMATCH"), "{reason}");
    assert!(reason.starts_with("Текущий адрес"), "{reason}");
}

#[tokio::test]
async fn test_coalesces_different_providers_into_active_unrouted_alert() {
    let queue = HoldQueue::new();
    let (id1, rx1, leader1) = queue
        .register_or_coalesce_provider("hold-openai".to_string(), "openai")
        .await;
    assert!(leader1);
    queue.set_alert(RiskInterceptPayload {
        id: id1.clone(),
        provider: ProviderId::Openai,
        host: "api.openai.com".to_string(),
        report: None,
        ttl_seconds: DEFAULT_HOLD_TTL_SECS,
        scope: "provider".to_string(),
        network_change: None,
        is_simulation: false,
        detected_at_ms: 0,
        phase: PHASE_READY.to_string(),
        gate_reason: None,
        checkout_risk: None,
        affected_providers: vec![ProviderId::Openai],
    });

    let (id2, rx2, leader2) = queue
        .register_or_coalesce_provider("hold-anthropic".to_string(), "anthropic")
        .await;
    assert!(!leader2);
    assert_eq!(id2, id1);
    assert_eq!(queue.active_entry_count().await, 1);

    let updated = queue
        .coalesce_into_active_unrouted_alert(ProviderId::Anthropic)
        .expect("should append anthropic to active alert");
    assert_eq!(
        updated.affected_providers,
        vec![ProviderId::Openai, ProviderId::Anthropic]
    );
    assert!(
        queue
            .coalesce_into_active_unrouted_alert(ProviderId::Anthropic)
            .is_none()
    );

    // Checkout hold must NOT coalesce into provider alert.
    let (chk_id, _rx_chk, chk_leader) = queue
        .register_or_coalesce_provider("checkout:stripe.com".to_string(), "checkout:stripe.com")
        .await;
    assert!(chk_leader);
    assert_ne!(chk_id, id1);

    assert!(queue.resolve(&id1, HoldResolution::Allow).await);
    assert_eq!(rx1.await.unwrap(), HoldResolution::Allow);
    assert_eq!(rx2.await.unwrap(), HoldResolution::Allow);
}
