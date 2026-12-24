use std::time::Duration;

use super::{
    GUARD_NET_CHANGE_DEBOUNCE, LeadingTrailingDebounce, TEMP_DNS_CACHE_DEBOUNCE,
    should_resume_tunnel_after_wake,
};
use crate::proxy::NetworkGuard;

#[tokio::test(start_paused = true)]
async fn leading_trailing_debounce_executes_t0_and_t500ms_without_dropping() {
    // 1. 1200ms configd window: T=0 fires leading, T=500ms is NOT dropped and fires trailing at T=1200ms.
    let mut cfg_deb = LeadingTrailingDebounce::new(Duration::from_millis(1200));
    let t0 = tokio::time::Instant::now();
    assert!(cfg_deb.on_event(t0));
    assert_eq!(cfg_deb.next_deadline(), None);

    tokio::time::advance(Duration::from_millis(500)).await;
    let t500 = tokio::time::Instant::now();
    assert!(!cfg_deb.on_event(t500));
    assert_eq!(
        cfg_deb.next_deadline(),
        Some(t0 + Duration::from_millis(1200))
    );

    // Multiple intermediate churn events coalesce into that single trailing deadline.
    tokio::time::advance(Duration::from_millis(300)).await;
    assert!(!cfg_deb.on_event(tokio::time::Instant::now()));
    assert!(!cfg_deb.take_due(tokio::time::Instant::now()));

    tokio::time::advance(Duration::from_millis(400)).await;
    let t1200 = tokio::time::Instant::now();
    assert!(cfg_deb.take_due(t1200));
    assert_eq!(cfg_deb.next_deadline(), None);
    assert!(!cfg_deb.take_due(t1200));

    // 2. 350ms guard.on_os_network_changed window: T=0 fires leading, T=500ms fires immediately
    //    without trailing delay, and T=150ms schedules trailing at T=350ms.
    assert_eq!(GUARD_NET_CHANGE_DEBOUNCE, Duration::from_millis(350));
    #[cfg(target_os = "macos")]
    assert_eq!(TEMP_DNS_CACHE_DEBOUNCE, Duration::from_millis(1200));
    #[cfg(not(target_os = "macos"))]
    assert_eq!(TEMP_DNS_CACHE_DEBOUNCE, Duration::from_millis(350));

    let mut guard_deb = LeadingTrailingDebounce::new(GUARD_NET_CHANGE_DEBOUNCE);
    let g0 = tokio::time::Instant::now();
    assert!(guard_deb.on_event(g0));
    tokio::time::advance(Duration::from_millis(500)).await;
    let g500 = tokio::time::Instant::now();
    assert!(
        guard_deb.on_event(g500),
        "T=500ms follow-up on 350ms guard debounce must execute immediately"
    );
    assert_eq!(guard_deb.next_deadline(), None);

    tokio::time::advance(Duration::from_millis(150)).await;
    assert!(!guard_deb.on_event(tokio::time::Instant::now()));
    assert_eq!(
        guard_deb.next_deadline(),
        Some(g500 + GUARD_NET_CHANGE_DEBOUNCE)
    );
    tokio::time::advance(Duration::from_millis(200)).await;
    assert!(guard_deb.take_due(tokio::time::Instant::now()));
}

#[tokio::test]
async fn did_wake_allows_tunnel_resume_while_pending_or_grace_but_blocks_killswitch_pause_and_blocked_gates()
 {
    let auditor_routed = crate::auditor::Auditor::new().unwrap();
    let state_routed = crate::state::AppState::new_in_memory();
    for p in crate::state::KNOWN_PROVIDERS {
        state_routed
            .set_provider_monitoring(p, false)
            .await
            .unwrap();
    }
    let hold_routed = std::sync::Arc::new(crate::proxy::hold_queue::HoldQueue::new());
    let guard_open = std::sync::Arc::new(NetworkGuard::new());
    guard_open.start_with_test_env(auditor_routed, state_routed, hold_routed, None, None);
    assert!(should_resume_tunnel_after_wake(&guard_open));

    assert!(guard_open.on_os_wake().await);
    assert!(guard_open.is_wake_grace_active());
    assert!(should_resume_tunnel_after_wake(&guard_open));

    // Unrouted providers freeze to Pending on wake, yet Core Tunnel still resumes so
    // MixedPortSidecar users with no external VPN can probe through active_mixed_port_addr().
    let auditor = crate::auditor::Auditor::new().unwrap();
    let state = crate::state::AppState::new_in_memory();
    let hold_queue = std::sync::Arc::new(crate::proxy::hold_queue::HoldQueue::new());
    let guard = std::sync::Arc::new(NetworkGuard::new());
    guard.start_with_test_env(auditor, state.clone(), hold_queue, None, None);
    assert!(guard.on_os_wake().await);
    assert!(guard.any_provider_gate_pending());
    assert!(should_resume_tunnel_after_wake(&guard));

    // Manual killswitch, PauseMode, and Gate::Blocked strictly refuse post-wake resume.
    guard.set_manual_killswitch(true, &state).await;
    assert!(!should_resume_tunnel_after_wake(&guard));
    guard.set_manual_killswitch(false, &state).await;
    assert!(should_resume_tunnel_after_wake(&guard));

    guard.set_gate_for_test(crate::proxy::Gate::Blocked);
    assert!(!should_resume_tunnel_after_wake(&guard));
    guard.set_gate_for_test(crate::proxy::Gate::Pending);
    guard
        .pause_until_network_change(&state, Some("paused".to_string()))
        .await;
    assert!(!should_resume_tunnel_after_wake(&guard));
}
