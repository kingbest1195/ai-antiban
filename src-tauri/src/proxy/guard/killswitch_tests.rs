use super::super::handover::MANUAL_TUNNEL_HANDOVER_UNTIL;
use super::*;
use crate::tunnel::profile_store::{TunnelGlobalsResetGuard, tunnel_global_test_lock};
use std::sync::Arc;

#[tokio::test]
async fn drop_clears_manual_tunnel_handover_entry() {
    let state = AppState::new_in_memory();
    let guard = Box::new(NetworkGuard::new());
    let key = guard.as_ref() as *const NetworkGuard as usize;
    assert!(guard.prepare_for_manual_tunnel_start(&state).await);
    assert!(
        MANUAL_TUNNEL_HANDOVER_UNTIL
            .lock()
            .unwrap()
            .contains_key(&key)
    );
    drop(guard);
    assert!(
        !MANUAL_TUNNEL_HANDOVER_UNTIL
            .lock()
            .unwrap()
            .contains_key(&key),
        "Drop for NetworkGuard must remove handover entry to prevent leak and ptr reuse"
    );
}

#[tokio::test]
async fn handover_cleared_and_suspends_on_ready_risk_alert_while_gate_pending() {
    let _lock = tunnel_global_test_lock().lock().await;
    let _reset = TunnelGlobalsResetGuard;

    let state = AppState::new_in_memory();
    let hold_queue = Arc::new(crate::proxy::hold_queue::HoldQueue::new());
    let guard = Arc::new(NetworkGuard::new());
    guard.install_noop_env_for_test(
        crate::auditor::Auditor::new().expect("auditor"),
        state.clone(),
        hold_queue.clone(),
    );
    guard
        .pause_until_network_change(&state, Some("RU home".to_string()))
        .await;
    assert!(guard.prepare_for_manual_tunnel_start(&state).await);
    assert_eq!(guard.pause_status().gate, "pending");
    assert!(guard.is_manual_tunnel_handover_active());

    crate::tunnel::set_active_mixed_port(Some(49200));
    crate::tunnel::profile_store::set_tunnel_fail_closed(false);

    // Still Pending with no risk alert -> stays alive.
    guard.emit_pause_status();
    assert!(guard.is_manual_tunnel_handover_active());
    assert!(!crate::tunnel::is_tunnel_fail_closed());

    // Completed AskPopup audit emits PHASE_READY while gate is still Pending:
    // must NOT kill mihomo before the user decides.
    hold_queue.set_alert(crate::proxy::hold_queue::RiskInterceptPayload {
        id: "alert-handover-bad-ip".to_string(),
        provider: ProviderId::Anthropic,
        host: "Смена сети · все ИИ-сервисы".to_string(),
        report: None,
        ttl_seconds: 30,
        scope: "network".to_string(),
        network_change: None,
        is_simulation: false,
        detected_at_ms: 0,
        phase: crate::proxy::hold_queue::PHASE_READY.to_string(),
        gate_reason: Some("Санкционный IP".to_string()),
        checkout_risk: None,
        affected_providers: vec![ProviderId::Anthropic],
    });
    guard.emit_pause_status();
    assert!(guard.is_manual_tunnel_handover_active());
    assert!(!crate::tunnel::is_tunnel_fail_closed());
    assert_eq!(
        crate::tunnel::active_mixed_port_addr(),
        Some("127.0.0.1:49200".parse().unwrap())
    );

    // Confirmed negative outcome (gate == "blocked") immediately clears handover and suspends.
    guard.set_gate(Gate::Blocked);
    guard.emit_pause_status();
    assert!(!guard.is_manual_tunnel_handover_active());
    assert!(crate::tunnel::is_tunnel_fail_closed());
    assert_eq!(crate::tunnel::active_mixed_port_addr(), None);
}

#[tokio::test]
async fn prepare_for_manual_tunnel_start_resets_blocked_provider_gates_to_pending() {
    let state = AppState::new_in_memory();
    let hold_queue = Arc::new(crate::proxy::hold_queue::HoldQueue::new());
    let guard = Arc::new(NetworkGuard::new());
    guard.install_noop_env_for_test(
        crate::auditor::Auditor::new().expect("auditor"),
        state.clone(),
        hold_queue,
    );

    // Only Anthropic is blocked while global gate and OpenAI remain Open.
    guard
        .provider_gates
        .get(&ProviderId::Anthropic)
        .unwrap()
        .send_replace(Gate::Blocked);
    assert_eq!(guard.gate(), Gate::Open);
    assert_eq!(guard.gate_for(ProviderId::Anthropic), Gate::Blocked);
    assert_eq!(guard.gate_for(ProviderId::Openai), Gate::Open);
    assert!(guard.any_provider_gate_blocked());

    assert!(guard.prepare_for_manual_tunnel_start(&state).await);
    assert!(
        !guard.any_provider_gate_blocked(),
        "blocked per-provider gate must be reset to Pending on manual handover"
    );
    assert_eq!(guard.gate_for(ProviderId::Anthropic), Gate::Pending);
    assert_eq!(guard.gate_for(ProviderId::Openai), Gate::Open);
    assert!(guard.is_manual_tunnel_handover_active());
}
