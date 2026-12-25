use super::*;

#[tokio::test]
async fn scenario13_pin_unpin_and_toggle_strict_pinning_clear_until_change_and_preserve_manual() {
    use crate::auditor::AuditEnv;
    use crate::auditor::seams::fakes::{FakeDns, FakeProbe, FakeSystem, FakeUdp};
    use crate::auditor::seams::{HttpProbeOutcome, LookupOutcome};
    use crate::proxy::guard::ProbeFn;
    use crate::proxy::hold_queue::HoldQueue;
    use crate::proxy::{Gate, PauseMode};
    use std::time::Duration;

    let state = state::AppState::new_in_memory();
    for p in ["openai", "gemini", "antigravity"] {
        state.set_provider_monitoring(p, false).await.unwrap();
    }
    state.set_strict_pinning_enabled(true).await.unwrap();
    state
        .set_pinned_ip_for("default", Some("1.1.1.1".to_string()))
        .await
        .unwrap();
    state.block_provider("anthropic").await.unwrap();

    let auditor = auditor::Auditor::with_env(AuditEnv {
        dns: Arc::new(FakeDns::new(LookupOutcome::NotFound)),
        probe: Arc::new(FakeProbe::new(HttpProbeOutcome::Response {
            status: 200,
            body: "ip=203.0.113.55\nloc=DE\n".to_string(),
        })),
        udp: Arc::new(FakeUdp::new()),
        system: Arc::new(FakeSystem::healthy()),
    })
    .unwrap();
    let guard = Arc::new(proxy::NetworkGuard::new());
    let probe: ProbeFn = Arc::new(|| Box::pin(async { Some("203.0.113.55".to_string()) }));
    guard.start_with_test_env(
        auditor,
        state.clone(),
        Arc::new(HoldQueue::new()),
        Some(probe),
        None,
    );
    guard
        .seed_baseline_for_test("203.0.113.55", "DE", None)
        .await;

    let wait_open_unblocked = || async {
        for _ in 0..80 {
            if guard.gate_for(auditor::ProviderId::Anthropic) == Gate::Open
                && !state.is_provider_blocked("anthropic").await
                && guard.pause_mode() == PauseMode::None
            {
                return true;
            }
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
        false
    };

    // 1. pin_ip_and_reaudit normalizes IP, clears stale UntilNetworkChange, kicks re-audit & opens.
    guard
        .mark_paused_until_network_change(Some("PINNED_IP_MISMATCH".to_string()))
        .await;
    assert_eq!(guard.pause_mode(), PauseMode::UntilNetworkChange);
    helpers::pin_ip_and_reaudit(&state, &guard, " 203.0.113.55 ".to_string(), None)
        .await
        .unwrap();
    assert_eq!(
        state.get_data().await.pinned_ip.as_deref(),
        Some("203.0.113.55")
    );
    assert!(
        wait_open_unblocked().await,
        "pin_ip_and_reaudit must recover gate"
    );

    // 2. unpin_ip_and_reaudit clears stale UntilNetworkChange and recovers from pin mismatch.
    state
        .set_pinned_ip_for("default", Some("9.9.9.9".to_string()))
        .await
        .unwrap();
    state.block_provider("anthropic").await.unwrap();
    guard
        .mark_paused_until_network_change(Some("PINNED_IP_MISMATCH".to_string()))
        .await;
    helpers::unpin_ip_and_reaudit(&state, &guard, None)
        .await
        .unwrap();
    assert!(
        wait_open_unblocked().await,
        "unpin_ip_and_reaudit must recover gate"
    );

    // 3. toggle_strict_pinning_and_reaudit(false) clears stale UntilNetworkChange and recovers.
    state
        .set_pinned_ip_for("default", Some("9.9.9.9".to_string()))
        .await
        .unwrap();
    state.block_provider("anthropic").await.unwrap();
    guard
        .mark_paused_until_network_change(Some("PINNED_IP_MISMATCH".to_string()))
        .await;
    helpers::toggle_strict_pinning_and_reaudit(&state, &guard, false)
        .await
        .unwrap();
    assert!(
        wait_open_unblocked().await,
        "toggle_strict_pinning(false) must recover gate"
    );

    // 4. CRITICAL: PauseMode::Manual (Kill-Switch) is NEVER cleared by pin/unpin/strict_pinning/clear_stop_and_reaudit.
    assert!(guard.set_manual_killswitch(true, &state).await);
    assert_eq!(guard.pause_mode(), PauseMode::Manual);
    helpers::pin_ip_and_reaudit(&state, &guard, "203.0.113.55".to_string(), None)
        .await
        .unwrap();
    helpers::unpin_ip_and_reaudit(&state, &guard, None)
        .await
        .unwrap();
    helpers::toggle_strict_pinning_and_reaudit(&state, &guard, false)
        .await
        .unwrap();
    guard.clear_stop_and_reaudit(&state).await;
    assert_eq!(guard.pause_mode(), PauseMode::Manual);
    assert!(guard.is_manual_killswitch());
    assert_eq!(
        guard.gate_for(auditor::ProviderId::Anthropic),
        Gate::Blocked
    );

    // IPv6 canonical normalization normalizes compressed/padded forms.
    helpers::pin_ip_inner(&state, " 2001:0db8:0000::1 ".to_string(), None)
        .await
        .unwrap();
    assert_eq!(
        state
            .get_data()
            .await
            .pinned_ips
            .get("default")
            .map(String::as_str),
        Some("2001:db8::1")
    );
}

#[tokio::test]
async fn pin_and_unblock_enforce_anthropic_cooldown_override_gate() {
    let state = state::AppState::new_in_memory();
    let auditor = auditor::Auditor::new().unwrap();
    let hq = Arc::new(proxy::HoldQueue::new());
    let server = Arc::new(
        proxy::ProxyServer::bind_ephemeral(auditor.clone(), state.clone(), hq, None)
            .await
            .unwrap(),
    );
    let pm = proxy::ProxyManager::from_server(server);

    state
        .start_ip_change_cooldown_with_reason(14_400, "unexpected_ip_change")
        .await
        .unwrap();
    state.block_provider("anthropic").await.unwrap();

    // 1. pin_current_ip (global or anthropic) requires confirm_cooldown_override when cooldown active.
    let pin_err = helpers::pin_ip_and_reaudit_with_confirm(
        &state,
        &pm.guard,
        "185.10.10.50".to_string(),
        None,
        false,
    )
    .await
    .unwrap_err();
    let pin_json: serde_json::Value = serde_json::from_str(
        pin_err
            .strip_prefix(state::COOLDOWN_OVERRIDE_REQUIRED_PREFIX)
            .expect("expected COOLDOWN_OVERRIDE_REQUIRED prefix"),
    )
    .unwrap();
    assert_eq!(pin_json["reason"], "unexpected_ip_change");
    assert!(pin_json["remaining_secs"].as_u64().unwrap() > 0);
    assert_eq!(state.get_pinned_ip().await, None);

    // Unrouted OpenAI pin resolves to "default" (affecting unrouted/unpinned Anthropic) and
    // must ALSO return COOLDOWN_OVERRIDE_REQUIRED during active 4h cooldown.
    let openai_default_err = helpers::pin_ip_and_reaudit_with_confirm(
        &state,
        &pm.guard,
        "185.10.10.51".to_string(),
        Some("openai".to_string()),
        false,
    )
    .await
    .unwrap_err();
    assert!(openai_default_err.starts_with(state::COOLDOWN_OVERRIDE_REQUIRED_PREFIX));
    assert_eq!(state.get_pinned_ip().await, None);

    // Non-Anthropic pin with an explicit per-provider scope (routed or explicitly pinned) is never
    // blocked by Anthropic cooldown and does not overwrite "default".
    state
        .set_pinned_ip_for("openai", Some("185.10.10.52".to_string()))
        .await
        .unwrap();
    helpers::pin_ip_and_reaudit_with_confirm(
        &state,
        &pm.guard,
        "185.10.10.51".to_string(),
        Some("openai".to_string()),
        false,
    )
    .await
    .unwrap();
    assert_eq!(
        state
            .get_data()
            .await
            .pinned_ips
            .get("openai")
            .map(String::as_str),
        Some("185.10.10.51")
    );
    assert_eq!(state.get_pinned_ip().await, None);

    // Explicit confirm_cooldown_override = true bypasses the gate for Anthropic / default pin.
    helpers::pin_ip_and_reaudit_with_confirm(
        &state,
        &pm.guard,
        "185.10.10.50".to_string(),
        None,
        true,
    )
    .await
    .unwrap();
    assert_eq!(state.get_pinned_ip().await.as_deref(), Some("185.10.10.50"));

    // 2. unblock_provider_cmd requires confirm_cooldown_override for anthropic and bypasses when true.
    let unblock_err = helpers::unblock_provider_inner("anthropic", false, &state, &auditor, &pm)
        .await
        .unwrap_err();
    assert!(unblock_err.starts_with(state::COOLDOWN_OVERRIDE_REQUIRED_PREFIX));
    assert!(state.is_provider_blocked("anthropic").await);

    helpers::unblock_provider_inner("anthropic", true, &state, &auditor, &pm)
        .await
        .unwrap();
    assert!(!state.is_provider_blocked("anthropic").await);
}
