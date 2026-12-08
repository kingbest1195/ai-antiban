use super::*;
use crate::auditor::{CheckResult, UnknownReason};
use crate::state::InterceptionBehavior;
use std::sync::atomic::{AtomicUsize, Ordering};

#[tokio::test(start_paused = true)]
async fn b1b_1_hybrid_pause_keeps_until_network_change_while_unrouted_blocked_and_no_speculative_restore()
 {
    let audit_calls = Arc::new(AtomicUsize::new(0));
    let calls_ref = Arc::clone(&audit_calls);
    let audit: AuditFn = Arc::new(move |provider, _force| {
        calls_ref.fetch_add(1, Ordering::SeqCst);
        Box::pin(async move {
            let mut r = test_report(provider, OverallStatus::Red, "5.5.5.5", "RU");
            r.geo_result = CheckResult::critical("GEO_BLOCKED", "RU", None);
            r.checks = vec![r.geo_result.clone()];
            Ok(r)
        })
    });
    let h = harness(audit, "5.5.5.5").await;
    let route = crate::routing::parse_route_key("socks5://1.2.3.4:1080#nl", 1).unwrap();
    let route_id = h.state.upsert_route(route).await.unwrap();
    h.state
        .bind_provider_route("anthropic", Some(&route_id))
        .await
        .unwrap();
    h.state
        .set_provider_monitoring("antigravity", false)
        .await
        .unwrap();

    // User pauses until network change: only unrouted providers (openai, gemini) are blocked;
    // routed `anthropic` stays Open.
    let status = h
        .guard
        .pause_until_network_change(&h.state, Some("Пауза гибрид".to_string()))
        .await;
    assert_eq!(status.mode, PauseMode::UntilNetworkChange);
    assert_eq!(h.guard.gate_for(ProviderId::Anthropic), Gate::Open);
    assert_eq!(h.guard.gate_for(ProviderId::Openai), Gate::Blocked);
    assert_eq!(h.guard.gate_for(ProviderId::Gemini), Gate::Blocked);

    // Add trusted exception ONLY for `openai` on 5.5.5.5; `gemini` remains blocked.
    h.state
        .add_trusted_exception("openai", "5.5.5.5")
        .await
        .unwrap();
    let shows_before = h.io.shows.load(Ordering::SeqCst);

    // Simulate local route fingerprint flap (`utun` / IPv6): must NOT speculatively call
    // `restore_locked` (gemini must stay Blocked) and must keep `PauseMode::UntilNetworkChange`!
    h.guard
        .begin_changed_probe(&h.env, Instant::now(), "fp-flap-hybrid".to_string(), true)
        .await;
    h.guard.wait_tick_settled_for_test().await;

    assert_eq!(h.guard.gate_for(ProviderId::Anthropic), Gate::Open);
    assert_eq!(h.guard.gate_for(ProviderId::Openai), Gate::Open);
    assert_eq!(h.guard.gate_for(ProviderId::Gemini), Gate::Blocked);
    assert!(h.state.is_provider_blocked("gemini").await);
    assert_eq!(h.guard.pause_mode(), PauseMode::UntilNetworkChange);
    assert_eq!(h.io.shows.load(Ordering::SeqCst), shows_before);
    assert!(audit_calls.load(Ordering::SeqCst) > 0);
}

#[tokio::test]
async fn b1b_2_confirm_provider_session_and_startup_baseline_do_not_hold_inner_lock_across_network()
{
    let resolve_calls = Arc::new(AtomicUsize::new(0));
    let resolve_calls2 = Arc::clone(&resolve_calls);
    let h = harness_env(
        slow_audit(Duration::from_millis(10), "2.2.2.2", OverallStatus::Green),
        "2.2.2.2",
        move |env| {
            env.resolve = Some(Arc::new(move || {
                resolve_calls2.fetch_add(1, Ordering::SeqCst);
                Box::pin(async move {
                    tokio::time::sleep(Duration::from_millis(300)).await;
                    Ok(
                        test_report(ProviderId::Anthropic, OverallStatus::Green, "2.2.2.2", "DE")
                            .telemetry,
                    )
                })
            }));
        },
    )
    .await;

    // 1. `confirm_provider_session` with slow `resolve_telemetry` must NOT hold `inner.lock()`.
    let guard_for_confirm = Arc::clone(&h.guard);
    let confirm_task = tokio::spawn(async move {
        guard_for_confirm
            .confirm_provider_session("anthropic", None)
            .await;
    });
    tokio::time::sleep(Duration::from_millis(30)).await;
    let lock_res = tokio::time::timeout(Duration::from_millis(50), h.guard.inner.lock()).await;
    assert!(
        lock_res.is_ok(),
        "guard.inner.lock() must stay unblocked while resolve_telemetry awaits network"
    );
    drop(lock_res);
    confirm_task.await.unwrap();
    assert!(resolve_calls.load(Ordering::SeqCst) >= 1);

    // 2. Startup baseline initialization (`baseline == None`) drops `inner` across `resolve_direct`.
    {
        let mut inner = h.guard.inner.lock().await;
        inner.baseline = None;
    }
    let guard_for_probe = Arc::clone(&h.guard);
    let env_for_probe = h.env.clone();
    let probe_task = tokio::spawn(async move {
        guard_for_probe
            .apply_regular_probe_unlocked(&env_for_probe, Some("2.2.2.2".to_string()), "fp", false)
            .await;
    });
    tokio::time::sleep(Duration::from_millis(10)).await;
    let lock_res2 = tokio::time::timeout(Duration::from_millis(50), h.guard.inner.lock()).await;
    assert!(
        lock_res2.is_ok(),
        "guard.inner.lock() must stay unblocked during startup baseline resolve_direct"
    );
    drop(lock_res2);
    probe_task.await.unwrap();
}

#[tokio::test(start_paused = true)]
async fn b1b_3_silent_pause_invariant_across_unpinned_ip_hops_and_pinned_recovery() {
    let phase = Arc::new(AtomicUsize::new(0));
    let phase_audit = Arc::clone(&phase);
    let cur_ip = Arc::new(std::sync::Mutex::new("2.2.2.2".to_string()));
    let ip_audit = Arc::clone(&cur_ip);
    let ip_probe = Arc::clone(&cur_ip);
    let h = harness_env(
        Arc::new(move |provider, _force| {
            let p = phase_audit.load(Ordering::SeqCst);
            let ip = ip_audit.lock().unwrap().clone();
            Box::pin(async move {
                match p {
                    0 => Ok(test_report(provider, OverallStatus::Green, &ip, "DE")),
                    1 => {
                        let mut r = test_report(provider, OverallStatus::Red, &ip, "RU");
                        r.geo_result = CheckResult::critical("GEO_BLOCKED", "RU", None);
                        r.checks = vec![r.geo_result.clone()];
                        Ok(r)
                    }
                    2 => Err("offline audit".to_string()),
                    _ => Ok(test_report(provider, OverallStatus::Green, &ip, "GB")),
                }
            })
        }),
        "2.2.2.2",
        move |env| {
            env.probe = Some(Arc::new(move || {
                let ip = ip_probe.lock().unwrap().clone();
                Box::pin(async move { Some(ip) })
            }));
        },
    )
    .await;

    h.guard
        .pause_until_network_change(&h.state, Some("Пауза".to_string()))
        .await;
    assert_eq!(h.guard.pause_mode(), PauseMode::UntilNetworkChange);
    let shows_initial = h.io.shows.load(Ordering::SeqCst);

    // Hop across clean unpinned (3.3.3.3), risky unpinned (4.4.4.4), and failed audit (5.5.5.5):
    // must keep PauseMode::UntilNetworkChange, Gate::Blocked, update paused_ip/handled_ip, 0 popups.
    for (p, next_ip) in [(0usize, "3.3.3.3"), (1, "4.4.4.4"), (2, "5.5.5.5")] {
        phase.store(p, Ordering::SeqCst);
        *cur_ip.lock().unwrap() = next_ip.to_string();
        h.guard.inner.lock().await.last_probe = None;
        h.guard.check_route_and_tick(&h.env).await;
        h.guard.wait_tick_settled_for_test().await;

        assert_eq!(h.guard.pause_mode(), PauseMode::UntilNetworkChange);
        assert_eq!(h.guard.gate(), Gate::Blocked);
        assert_eq!(h.io.shows.load(Ordering::SeqCst), shows_initial);
        assert!(h.env.hold_queue.current_alert().is_none());
        let inner = h.guard.inner.lock().await;
        assert_eq!(inner.paused_ip.as_deref(), Some(next_ip));
        assert_eq!(inner.handled_ip.as_deref(), Some(next_ip));
    }

    // Hop to pinned IP 6.6.6.6: silently clears pause and unblocks providers.
    h.state
        .set_pinned_ip_for("default", Some("6.6.6.6".to_string()))
        .await
        .unwrap();
    phase.store(3, Ordering::SeqCst);
    *cur_ip.lock().unwrap() = "6.6.6.6".to_string();
    h.guard.inner.lock().await.last_probe = None;
    h.guard.check_route_and_tick(&h.env).await;
    h.guard.wait_tick_settled_for_test().await;

    assert_eq!(h.guard.pause_mode(), PauseMode::None);
    assert_eq!(h.guard.gate(), Gate::Open);
    assert!(h.state.get_data().await.blocked_providers.is_empty());
    assert_eq!(h.io.shows.load(Ordering::SeqCst), shows_initial);
}

#[tokio::test(start_paused = true)]
async fn b1b_4_auto_lock_silent_untrusted_no_1s_storm_and_pinned_transient_backoff() {
    // Part A: untrusted baseline under AutoLockSilent does NOT re-audit every 1s once settled.
    let audit_calls = Arc::new(AtomicUsize::new(0));
    let calls_a = Arc::clone(&audit_calls);
    let h = harness(
        Arc::new(move |provider, _force| {
            calls_a.fetch_add(1, Ordering::SeqCst);
            Box::pin(async move {
                let mut r = test_report(provider, OverallStatus::Red, "5.5.5.5", "RU");
                r.geo_result = CheckResult::critical("GEO_BLOCKED", "RU", None);
                r.checks = vec![r.geo_result.clone()];
                Ok(r)
            })
        }),
        "5.5.5.5",
    )
    .await;
    h.state
        .set_interception_behavior(InterceptionBehavior::AutoLockSilent)
        .await
        .unwrap();
    h.state.block_provider("anthropic").await.unwrap();
    {
        let mut inner = h.guard.inner.lock().await;
        inner.baseline = Some(Baseline {
            ip: "5.5.5.5".to_string(),
            country: Some("RU".to_string()),
            trusted: false,
        });
        inner.observed_ip = Some("5.5.5.5".to_string());
        inner.handled_ip = Some("5.5.5.5".to_string());
        inner.needs_reaudit = false;
        inner.last_route_fp = Some(compute_local_route_fingerprint(None));
    }
    h.guard.sync_gates_with_state(&h.state).await;

    for _ in 0..5 {
        tokio::time::advance(Duration::from_secs(1)).await;
        h.guard.inner.lock().await.last_probe = None;
        h.guard.check_route_and_tick(&h.env).await;
        h.guard.wait_tick_settled_for_test().await;
    }
    assert_eq!(
        audit_calls.load(Ordering::SeqCst),
        0,
        "settled untrusted baseline must NOT re-spawn verify_and_restore_baseline every 1s"
    );

    // Part B: pinned provider transient GEO_UNKNOWN engages backoff after streak >= 2.
    let calls_b = Arc::new(AtomicUsize::new(0));
    let calls_b2 = Arc::clone(&calls_b);
    let h_pin = harness(
        Arc::new(move |provider, _force| {
            calls_b2.fetch_add(1, Ordering::SeqCst);
            Box::pin(async move {
                let mut r = test_report(provider, OverallStatus::Yellow, "1.1.1.1", "");
                r.geo_result =
                    CheckResult::unknown("GEO_UNKNOWN", "timeout", UnknownReason::Timeout);
                r.checks = vec![r.geo_result.clone()];
                Ok(r)
            })
        }),
        "1.1.1.1",
    )
    .await;
    h_pin
        .state
        .set_pinned_ip_for("default", Some("1.1.1.1".to_string()))
        .await
        .unwrap();
    h_pin.state.block_provider("anthropic").await.unwrap();
    {
        let mut inner = h_pin.guard.inner.lock().await;
        inner.observed_ip = Some("1.1.1.1".to_string());
        inner.last_route_fp = Some(compute_local_route_fingerprint(None));
    }
    h_pin.guard.sync_gates_with_state(&h_pin.state).await;

    // Tick 1 (streak = 1, delay = 0) & Tick 2 (streak = 2, engages 2s backoff):
    h_pin.guard.check_route_and_tick(&h_pin.env).await;
    h_pin.guard.wait_tick_settled_for_test().await;
    h_pin.guard.inner.lock().await.last_probe = None;
    h_pin.guard.check_route_and_tick(&h_pin.env).await;
    h_pin.guard.wait_tick_settled_for_test().await;
    let calls_after_streak2 = calls_b.load(Ordering::SeqCst);

    // Next 1s tick inside 2s backoff must perform 0 audits!
    tokio::time::advance(Duration::from_secs(1)).await;
    h_pin.guard.inner.lock().await.last_probe = None;
    h_pin.guard.check_route_and_tick(&h_pin.env).await;
    h_pin.guard.wait_tick_settled_for_test().await;
    assert_eq!(
        calls_b.load(Ordering::SeqCst),
        calls_after_streak2,
        "1s ticks inside transient pinned backoff window must not re-audit"
    );

    // Advancing past the 2s backoff allows the next scheduled re-audit.
    tokio::time::advance(Duration::from_millis(1200)).await;
    h_pin.guard.inner.lock().await.last_probe = None;
    h_pin.guard.check_route_and_tick(&h_pin.env).await;
    h_pin.guard.wait_tick_settled_for_test().await;
    assert!(
        calls_b.load(Ordering::SeqCst) > calls_after_streak2,
        "re-audit resumes once transient pinned backoff expires"
    );
}
