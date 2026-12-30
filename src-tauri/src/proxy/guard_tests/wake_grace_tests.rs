use std::sync::atomic::Ordering;
use std::time::SystemTime;

use super::super::fingerprint::PeriodicSysproxySync;
use super::super::fingerprint_os::{UtunDebounceState, stabilize_non_default_utun_entries_in};
use super::super::probe_loop::probe_sync::{
    PeriodicSyncAction, plan_periodic_sysproxy_sync, plan_periodic_sysproxy_sync_with,
    runtime_protection_flags_from_state,
};
use super::super::types::Gate;
use super::*;

static STATE_LOCK: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

#[test]
fn clock_jump_detector_handles_frozen_instant_forward_and_ntp_rollback() {
    let t0_inst = Instant::now();
    let t0_sys = SystemTime::UNIX_EPOCH + Duration::from_secs(1_700_000_000);
    let mut det = ClockJumpDetector::with_clocks(t0_inst, t0_sys);

    assert!(
        det.check_at(
            t0_inst + Duration::from_secs(1),
            t0_sys + Duration::from_secs(1)
        )
        .is_none()
    );

    let inst_sleep = t0_inst + Duration::from_millis(1100);
    let sys_sleep = t0_sys + Duration::from_secs(8 * 3600 + 1);
    let fwd = det
        .check_at(inst_sleep, sys_sleep)
        .expect("8h jump with frozen Instant must trigger");
    assert_eq!(fwd.kind, ClockJumpKind::Forward);
    assert!(fwd.delta_secs > 28_000.0);

    let back = det
        .check_at(
            inst_sleep + Duration::from_millis(500),
            sys_sleep - Duration::from_secs(30),
        )
        .expect("30s NTP rollback must trigger");
    assert_eq!(back.kind, ClockJumpKind::Backward);
    assert!(back.delta_secs > 30.0);
}

#[test]
fn wake_event_deduplicator_suppresses_3s_duplicates_and_resets_on_sleep() {
    let mut dedup = WakeEventDeduplicator::new();
    let t0 = Instant::now();
    assert!(dedup.should_accept_wake(t0));
    assert!(!dedup.should_accept_wake(t0 + Duration::from_millis(500)));
    assert!(!dedup.should_accept_wake(t0 + Duration::from_millis(2900)));
    assert!(dedup.should_accept_wake(t0 + Duration::from_secs(3)));

    dedup.record_sleep();
    assert!(dedup.should_accept_wake(t0 + Duration::from_secs(4)));
}

#[tokio::test]
async fn gate_stays_pending_on_sleep_even_without_env() {
    let guard = NetworkGuard::new();
    assert_eq!(guard.gate(), Gate::Open);
    guard.on_os_sleep().await;
    assert!(guard.is_sleeping());
    assert_eq!(guard.gate(), Gate::Pending);
}

#[tokio::test]
async fn on_os_network_changed_calls_wake_while_internal_skips_wake() {
    let guard = std::sync::Arc::new(NetworkGuard::new());
    guard.loop_running.store(true, Ordering::SeqCst);

    // 1. OS network change opens 4s retry window and calls wake().
    guard.on_os_network_changed().await;
    assert!(guard.is_route_retry_window_active());
    assert!(!guard.is_wake_grace_active());
    assert!(
        tokio::time::timeout(Duration::from_millis(50), guard.wake_notify.notified())
            .await
            .is_ok(),
        "on_os_network_changed must call self.wake()"
    );

    // 2. Internal route-change hook opens retry window WITHOUT calling self.wake().
    guard.clear_wake_grace();
    guard.on_route_change_detected_internal().await;
    assert!(guard.is_route_retry_window_active());
    assert!(!guard.is_wake_grace_active());
    assert!(
        tokio::time::timeout(Duration::from_millis(30), guard.wake_notify.notified())
            .await
            .is_err(),
        "on_route_change_detected_internal must NOT call self.wake()"
    );

    // 3. probe_loop::plan_tick uses on_route_change_detected_internal on fp_moved (no wake()).
    let auditor = crate::auditor::Auditor::new().expect("auditor");
    let state = crate::state::AppState::new_in_memory();
    let hold_queue = std::sync::Arc::new(crate::proxy::hold_queue::HoldQueue::new());
    guard.start_with_test_env(auditor, state.clone(), hold_queue, None, None);
    guard.clear_wake_grace();
    let st_data = state.get_data().await;
    let env = guard.env.get().expect("test env installed");
    let _ = guard
        .plan_tick(env, "fp-1".to_string(), &st_data, &[])
        .await;
    let _ = guard
        .plan_tick(env, "fp-2".to_string(), &st_data, &[])
        .await;
    assert!(guard.is_route_retry_window_active());
    assert!(
        tokio::time::timeout(Duration::from_millis(30), guard.wake_notify.notified())
            .await
            .is_err(),
        "plan_tick fp_moved must NOT call self.wake()"
    );
}

#[tokio::test(start_paused = true)]
async fn bb2add3_four_second_retry_window_applies_to_network_changed_and_internal() {
    assert_eq!(NETWORK_CHANGE_RETRY_WINDOW_SECS, 4);
    let guard = NetworkGuard::new();

    guard.on_os_network_changed().await;
    assert!(guard.is_route_retry_window_active());
    assert!(!guard.is_wake_grace_active());
    tokio::time::advance(Duration::from_millis(3999)).await;
    assert!(guard.is_route_retry_window_active());
    tokio::time::advance(Duration::from_millis(1)).await;
    assert!(!guard.is_route_retry_window_active());

    guard.on_route_change_detected_internal().await;
    assert!(guard.is_route_retry_window_active());
    tokio::time::advance(Duration::from_millis(3999)).await;
    assert!(guard.is_route_retry_window_active());
    tokio::time::advance(Duration::from_millis(1)).await;
    assert!(!guard.is_route_retry_window_active());
}

#[test]
fn utun_zero_ms_fail_closed_and_debounce_invariants_preserved() {
    let mut st = UtunDebounceState::default();
    let t0 = Instant::now();
    let udp_a = "192.168.1.10|192.168.1.10|none";
    let udp_b = "10.0.0.5|10.0.0.5|none";

    // Initial utun4 recorded on udp_a.
    assert_eq!(
        stabilize_non_default_utun_entries_in(
            &mut st,
            udp_a,
            vec!["en0=192.168.1.10".into()],
            vec!["utun4=10.8.0.2".into()],
            t0,
        ),
        "en0=192.168.1.10,utun4=10.8.0.2"
    );

    // Additive IPv6 churn is debounced (2000ms) while utun4 stays up.
    assert_eq!(
        stabilize_non_default_utun_entries_in(
            &mut st,
            udp_a,
            vec!["en0=192.168.1.10".into()],
            vec!["utun4=10.8.0.2".into(), "utun4=fd7a:115c::/64".into()],
            t0 + Duration::from_millis(500),
        ),
        "en0=192.168.1.10,utun4=10.8.0.2"
    );

    // 0ms fail-closed on utun_dropped (same millisecond!).
    assert_eq!(
        stabilize_non_default_utun_entries_in(
            &mut st,
            udp_a,
            vec!["en0=192.168.1.10".into()],
            vec![],
            t0 + Duration::from_millis(500),
        ),
        "en0=192.168.1.10"
    );

    // 0ms fail-closed on udp_sig change: immediately adopts new non-default utun state.
    assert_eq!(
        stabilize_non_default_utun_entries_in(
            &mut st,
            udp_b,
            vec!["en0=10.0.0.5".into()],
            vec!["utun5=172.16.0.2".into()],
            t0 + Duration::from_millis(500),
        ),
        "en0=10.0.0.5,utun5=172.16.0.2"
    );
}

#[tokio::test]
async fn probe_sync_closes_sysproxy_sync_in_flight_bypass_and_reads_flags_from_state() {
    struct ResetSysState;
    impl Drop for ResetSysState {
        fn drop(&mut self) {
            crate::sysproxy::state().reset();
        }
    }

    let _g = STATE_LOCK.lock().await;
    let _reset = ResetSysState;
    let st = crate::sysproxy::state();
    st.reset();
    st.set_sys_proxy_active(true);
    st.set_cli_protection_active(true);
    st.set_os_pac_deferred(true);

    let flags = runtime_protection_flags_from_state();
    assert!(flags.sysproxy_active);
    assert!(flags.cli_or_sandbox_protection_active);
    assert!(flags.os_pac_deferred);

    st.set_cli_protection_active(false);
    st.set_browser_pac_policy_active(true);
    assert!(runtime_protection_flags_from_state().cli_or_sandbox_protection_active);

    // While sysproxy_sync_in_flight is true, even n.is_multiple_of(40) (n=0, 40, 80) MUST SkipBusy
    // on both macOS and Windows (no bypass into flag sync or reconcile).
    let in_flight = std::sync::atomic::AtomicBool::new(true);
    let mut tracker = PeriodicSysproxySync::default();
    for (n, is_win) in [(0, false), (40, false), (40, true), (80, true)] {
        assert_eq!(
            plan_periodic_sysproxy_sync(&in_flight, &mut tracker, "fp-a", n, is_win),
            PeriodicSyncAction::SkipBusy
        );
    }

    // Once idle, activation triggers SpawnSync and sets sysproxy_sync_in_flight = true.
    in_flight.store(false, Ordering::SeqCst);
    assert_eq!(
        plan_periodic_sysproxy_sync(&in_flight, &mut tracker, "fp-a", 1, true),
        PeriodicSyncAction::SpawnSync {
            needs_refresh: true,
            should_reconcile_prefs: false,
        }
    );
    assert!(in_flight.load(Ordering::SeqCst));
    // Subsequent tick at n=40 while still in flight is blocked (SkipBusy).
    assert_eq!(
        plan_periodic_sysproxy_sync(&in_flight, &mut tracker, "fp-a", 40, true),
        PeriodicSyncAction::SkipBusy
    );

    // When idle and needs_refresh=false on Windows at n=40, syncs flags directly from SysState.
    in_flight.store(false, Ordering::SeqCst);
    assert_eq!(
        plan_periodic_sysproxy_sync(&in_flight, &mut tracker, "fp-a", 40, true),
        PeriodicSyncAction::SyncFlagsFromState
    );
}

#[test]
fn periodic_sysproxy_sync_enforces_route_change_refresh_cooldown() {
    assert!(
        PeriodicSysproxySync::ROUTE_CHANGE_REFRESH_COOLDOWN >= Duration::from_secs(2)
            && PeriodicSysproxySync::ROUTE_CHANGE_REFRESH_COOLDOWN <= Duration::from_secs(3)
    );
    let cooldown = PeriodicSysproxySync::ROUTE_CHANGE_REFRESH_COOLDOWN;
    let mut sync = PeriodicSysproxySync::default();
    let t0 = Instant::now();

    // Initial activation refreshes immediately.
    assert!(sync.should_refresh_at("fp-a", true, false, t0));

    // Rapid route flaps inside cooldown are suppressed without losing the baseline "fp-a".
    assert!(!sync.should_refresh_at("fp-b", true, false, t0 + Duration::from_millis(250)));
    assert!(!sync.should_refresh_at("fp-c", true, false, t0 + Duration::from_millis(1500)));

    // If the route bounces back to "fp-a" after cooldown, no wasted refresh occurs.
    assert!(!sync.should_refresh_at("fp-a", true, false, t0 + cooldown));

    // Persistent change to "fp-b" waits inside cooldown, then refreshes once cooldown elapses.
    let mut sync2 = PeriodicSysproxySync::default();
    assert!(sync2.should_refresh_at("fp-a", true, false, t0));
    assert!(!sync2.should_refresh_at(
        "fp-b",
        true,
        false,
        t0 + cooldown - Duration::from_millis(100),
    ));
    assert!(sync2.should_refresh_at("fp-b", true, false, t0 + cooldown));

    // Another change right after that refresh is throttled until another cooldown elapses.
    let t1 = t0 + cooldown;
    assert!(!sync2.should_refresh_at("fp-c", true, false, t1 + Duration::from_millis(500)));
    assert!(sync2.should_refresh_at("fp-c", true, false, t1 + cooldown));

    // Turning sysproxy off resets cooldown so re-enabling refreshes immediately.
    assert!(!sync2.should_refresh_at(
        "fp-c",
        false,
        false,
        t1 + cooldown + Duration::from_millis(10),
    ));
    assert!(sync2.should_refresh_at(
        "fp-d",
        true,
        false,
        t1 + cooldown + Duration::from_millis(20),
    ));
}

#[tokio::test]
async fn probe_sync_configd_backoff_defers_without_mutating_sync_tracker() {
    struct ResetSysState;
    impl Drop for ResetSysState {
        fn drop(&mut self) {
            crate::sysproxy::state().reset();
        }
    }

    let _g = STATE_LOCK.lock().await;
    let _reset = ResetSysState;
    let st = crate::sysproxy::state();
    st.reset();
    st.set_sys_proxy_active(true);
    st.set_os_pac_deferred(false);

    let in_flight = std::sync::atomic::AtomicBool::new(false);
    let mut tracker = PeriodicSysproxySync::default();

    // During 15s configd backoff, SkipBusy is returned BEFORE should_refresh() mutates tracker.
    assert_eq!(
        plan_periodic_sysproxy_sync_with(&in_flight, true, &mut tracker, "fp-a", 1, false),
        PeriodicSyncAction::SkipBusy
    );
    assert!(!in_flight.load(Ordering::SeqCst));

    // Once backoff expires, OS PAC self-heal retries immediately on the same fp-a!
    assert_eq!(
        plan_periodic_sysproxy_sync_with(&in_flight, false, &mut tracker, "fp-a", 2, false),
        PeriodicSyncAction::SpawnSync {
            needs_refresh: true,
            should_reconcile_prefs: false,
        }
    );
    in_flight.store(false, Ordering::SeqCst);

    // Wait past ROUTE_CHANGE_REFRESH_COOLDOWN, then change route while backoff is active.
    let cooldown = PeriodicSysproxySync::ROUTE_CHANGE_REFRESH_COOLDOWN;
    let t0 = Instant::now();
    let mut tracker2 = PeriodicSysproxySync::default();
    assert!(tracker2.should_refresh_at("fp-a", true, false, t0));
    assert_eq!(
        plan_periodic_sysproxy_sync_with(&in_flight, true, &mut tracker2, "fp-b", 3, false),
        PeriodicSyncAction::SkipBusy
    );
    // Tracker must still hold "fp-a" (never consumed "fp-b" during backoff).
    assert!(tracker2.should_refresh_at("fp-b", true, false, t0 + cooldown));
}

#[tokio::test]
async fn waiter_partial_gate_does_not_resume_tunnel_until_all_providers_open() {
    let guard = std::sync::Arc::new(NetworkGuard::new());
    let mut status = guard.pause_status();
    assert_eq!(status.gate, "open");
    assert!(guard.should_resume_tunnel_from_status(&status));

    // Partial gate: global gate is "open" because other providers are open, but one is pending.
    status.pending_providers = vec!["openai".to_string()];
    assert!(!guard.should_resume_tunnel_from_status(&status));

    // Blocked provider also prevents resume.
    status.pending_providers.clear();
    status.blocked_providers = vec!["anthropic".to_string()];
    assert!(!guard.should_resume_tunnel_from_status(&status));

    // Paused / manual killswitch also prevents resume even if vectors are empty.
    status.blocked_providers.clear();
    guard.set_pause_mode_raw(super::super::types::PauseMode::UntilNetworkChange);
    assert!(!guard.should_resume_tunnel_from_status(&guard.pause_status()));
    guard.set_pause_mode_raw(super::super::types::PauseMode::None);
    assert!(guard.should_resume_tunnel_from_status(&guard.pause_status()));
}

#[test]
fn orchestrator_fingerprint_tracks_active_mixed_port_and_tunnel_node() {
    let guard = NetworkGuard::new();
    let fp_none = guard.local_route_fingerprint_with(None, None);
    let fp_port = guard.local_route_fingerprint_with(Some("http://127.0.0.1:49152".into()), None);
    let fp_node_a = guard
        .local_route_fingerprint_with(Some("http://127.0.0.1:49152".into()), Some("DE-1".into()));
    let fp_node_b = guard
        .local_route_fingerprint_with(Some("http://127.0.0.1:49152".into()), Some("NL-2".into()));
    assert_ne!(fp_none, fp_port);
    assert_ne!(fp_port, fp_node_a);
    assert_ne!(
        fp_node_a, fp_node_b,
        "switching tunnel node with same mixed_port must change route fingerprint"
    );
}

#[tokio::test]
async fn connect_and_orchestrator_share_effective_upstream_key_without_ping_pong() {
    let _global_lock = crate::tunnel::profile_store::tunnel_global_test_lock()
        .lock()
        .await;
    let _reset_globals = crate::tunnel::profile_store::TunnelGlobalsResetGuard;

    crate::tunnel::set_active_mixed_port(Some(49_152));
    crate::tunnel::set_active_tunnel_node(Some("us-node"));

    let guard = NetworkGuard::new();
    // Stabilize OS UDP/DNS/iface portion so parallel tests calling `invalidate_os_caches()`
    // cannot inject unrelated `iface=changed` noise while keeping exact upstream key semantics.
    *guard.test_fp_fn.lock().unwrap() = Some(std::sync::Arc::new(|up| {
        format!(
            "198.51.100.1|198.51.100.1|none|dns:1.1.1.1|if:utun0=10.0.0.2|upstream:{}",
            up.unwrap_or("")
        )
    }));
    let mut abort_rx = guard.subscribe_tunnel_abort();
    let initial_abort = *abort_rx.borrow_and_update();

    let orchestrator_fp = guard.current_local_route_fingerprint_for_test();
    assert!(
        orchestrator_fp.contains("upstream:http://127.0.0.1:49152#node:us-node"),
        "expected orchestrator fingerprint to contain active Core Tunnel upstream, got: {orchestrator_fp}"
    );

    // Seed baseline using the exact same shared helper that `server::connect` uses
    // when `sysproxy::chained_proxy` is `None`.
    let connect_upstream = super::super::resolve_effective_upstream_key(None);
    assert_eq!(
        connect_upstream.as_deref(),
        Some("http://127.0.0.1:49152#node:us-node")
    );
    guard
        .seed_baseline_for_test("198.51.100.10", "US", connect_upstream.as_deref())
        .await;
    guard.seed_route_fingerprint_for_test(orchestrator_fp).await;

    // Steady-state CONNECT check must NOT flip route_dirty or trigger `sync_default_route_moved`.
    assert!(
        !guard.check_route_fingerprint_sync(connect_upstream.as_deref()),
        "active Core Tunnel with chained_proxy=None must not ping-pong against orchestrator"
    );
    assert_eq!(
        *abort_rx.borrow(),
        initial_abort,
        "steady-state CONNECT must never abort active tunnels"
    );

    // Real node switch MUST still trigger fail-closed + tunnel abort.
    crate::tunnel::set_active_tunnel_node(Some("de-node"));
    let switched_upstream = super::super::resolve_effective_upstream_key(None);
    assert_eq!(
        switched_upstream.as_deref(),
        Some("http://127.0.0.1:49152#node:de-node")
    );
    assert!(
        guard.check_route_fingerprint_sync(switched_upstream.as_deref()),
        "real tunnel node switch must still trigger fail-closed"
    );
    assert!(
        *abort_rx.borrow() > initial_abort,
        "real tunnel node switch must abort active tunnels"
    );

    // Real route drop (tunnel cleared) MUST also trigger fail-closed + tunnel abort.
    let after_switch_abort = *abort_rx.borrow();
    guard
        .seed_baseline_for_test("198.51.100.11", "DE", switched_upstream.as_deref())
        .await;
    crate::tunnel::set_active_mixed_port(None);
    crate::tunnel::set_active_tunnel_node(None);
    let dropped_upstream = super::super::resolve_effective_upstream_key(None);
    assert_eq!(dropped_upstream, None);
    assert!(
        guard.check_route_fingerprint_sync(dropped_upstream.as_deref()),
        "dropping Core Tunnel upstream must trigger fail-closed"
    );
    assert!(
        *abort_rx.borrow() > after_switch_abort,
        "dropping Core Tunnel upstream must abort active tunnels"
    );
}
