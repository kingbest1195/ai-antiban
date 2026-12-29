use super::*;

#[tokio::test(start_paused = true)]
async fn test_per_provider_pinned_ips_untraps_pause_and_recovers_after_transient_unknown_geo() {
    let phase = Arc::new(AtomicUsize::new(0));
    let phase_audit = Arc::clone(&phase);
    let audit: AuditFn = Arc::new(move |provider, _| {
        let cur = phase_audit.load(Ordering::SeqCst);
        Box::pin(async move {
            if provider == ProviderId::Anthropic && cur == 0 {
                let mut r = test_report(provider, OverallStatus::Yellow, "1.1.1.1", "");
                r.geo_result = CheckResult::unknown(
                    "GEO_UNKNOWN",
                    "timeout",
                    crate::auditor::UnknownReason::Timeout,
                );
                r.checks = vec![r.geo_result.clone()];
                return Ok(r);
            }
            Ok(test_report(provider, OverallStatus::Green, "1.1.1.1", "DE"))
        })
    });
    let h = harness(audit, "1.1.1.1").await;
    h.state
        .set_provider_monitoring("gemini", false)
        .await
        .unwrap();
    h.state
        .set_provider_monitoring("antigravity", false)
        .await
        .unwrap();
    h.state
        .set_pinned_ip_for("anthropic", Some("1.1.1.1".into()))
        .await
        .unwrap();
    h.state
        .set_pinned_ip_for("openai", Some("2.2.2.2".into()))
        .await
        .unwrap();
    h.state.set_strict_pinning_enabled(true).await.unwrap();
    h.state.block_provider("anthropic").await.unwrap();
    h.state.block_provider("openai").await.unwrap();
    h.guard.set_pause_mode_raw(PauseMode::UntilNetworkChange);
    {
        let mut inner = h.guard.inner.lock().await;
        inner.paused_ip = Some("1.1.1.1".to_string());
        inner.handled_ip = Some("1.1.1.1".to_string());
        inner.baseline = Some(Baseline {
            ip: "9.9.9.9".into(),
            country: Some("RU".into()),
            trusted: false,
        });
        inner.last_route_fp = Some(compute_local_route_fingerprint(None));
    }
    h.guard.sync_gates_with_state(&h.state).await;

    h.guard.check_route_and_tick(&h.env).await;
    for _ in 0..40 {
        let inner = h.guard.inner.lock().await;
        if inner.pending.is_none() && inner.needs_reaudit {
            break;
        }
        drop(inner);
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    assert!(h.guard.inner.lock().await.handled_ip.is_none());
    assert!(h.guard.inner.lock().await.needs_reaudit);

    phase.store(1, Ordering::SeqCst);
    h.guard.inner.lock().await.last_probe = None;
    h.guard.check_route_and_tick(&h.env).await;
    for _ in 0..40 {
        if !h.state.is_provider_blocked("anthropic").await {
            break;
        }
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    assert_eq!(h.guard.gate_for(ProviderId::Anthropic), Gate::Open);
    assert!(!h.state.is_provider_blocked("anthropic").await);
    assert_eq!(h.guard.gate_for(ProviderId::Openai), Gate::Blocked);
    assert!(h.state.is_provider_blocked("openai").await);
    // B1B-1: PauseMode::UntilNetworkChange stays active while unrouted `openai` remains blocked.
    assert_eq!(h.guard.pause_mode(), PauseMode::UntilNetworkChange);
    assert!(h.io.count("interceptor://resolved") >= 1);
    assert!(h.io.count("guard://pause-status-changed") >= 1);
}

#[tokio::test(start_paused = true)]
async fn rc1b_pause_on_non_pinned_home_ip_suppresses_repeat_popups_across_probe_none_and_flips() {
    let probe_ip = Arc::new(std::sync::Mutex::new(Some("77.88.55.10".to_string())));
    let probe_ip_env = Arc::clone(&probe_ip);
    let audit_calls = Arc::new(AtomicUsize::new(0));
    let calls_ref = Arc::clone(&audit_calls);
    let h = harness_env(
        Arc::new(move |provider, _| {
            calls_ref.fetch_add(1, Ordering::SeqCst);
            Box::pin(async move {
                let mut r = test_report(provider, OverallStatus::Red, "77.88.55.10", "RU");
                r.geo_result = CheckResult::critical("GEO_BLOCKED", "RU", None);
                r.checks = vec![r.geo_result.clone()];
                Ok(r)
            })
        }),
        "77.88.55.10",
        move |env| {
            env.probe = Some(Arc::new(move || {
                let ip = probe_ip_env.lock().unwrap().clone();
                Box::pin(async move { ip })
            }));
        },
    )
    .await;

    // Non-pinned home IP: user clicks "Оставить на паузе".
    let status = h
        .guard
        .pause_until_network_change(&h.state, Some("Пауза дома".to_string()))
        .await;
    assert_eq!(status.mode, PauseMode::UntilNetworkChange);
    {
        let mut inner = h.guard.inner.lock().await;
        inner.observed_ip = Some("77.88.55.10".to_string());
        inner.paused_ip = Some("77.88.55.10".to_string());
        inner.handled_ip = Some("77.88.55.10".to_string());
        inner.pending_pause_ip_bind = false;
        inner.last_route_fp = Some(compute_local_route_fingerprint(None));
    }
    let shows_before = h.io.shows.load(Ordering::SeqCst);
    let audits_before = audit_calls.load(Ordering::SeqCst);

    // 1. Force reaudit + route unbind sync signals must NOT break pause or kick reaudit.
    h.guard.kick_reaudit();
    h.guard.sync_provider_route_change("openai", false);
    assert_eq!(h.guard.pause_mode(), PauseMode::UntilNetworkChange);

    // 2. Repeated `probe_none` ticks on the paused home IP -> 0 repeat popups, pause holds.
    *probe_ip.lock().unwrap() = None;
    for _ in 0..4 {
        h.guard.inner.lock().await.last_probe = None;
        h.guard.check_route_and_tick(&h.env).await;
    }
    assert_eq!(h.guard.pause_mode(), PauseMode::UntilNetworkChange);
    assert_eq!(h.io.shows.load(Ordering::SeqCst), shows_before);

    // 3. Route fingerprint flap resolving back to the same paused non-pinned IP -> 0 popups & 0 audits.
    *probe_ip.lock().unwrap() = Some("77.88.55.10".to_string());
    h.guard
        .begin_changed_probe(&h.env, Instant::now(), "fp-flap-home".to_string(), true)
        .await;
    h.guard.wait_tick_settled_for_test().await;

    assert_eq!(h.guard.pause_mode(), PauseMode::UntilNetworkChange);
    assert_eq!(h.guard.gate(), Gate::Blocked);
    assert_eq!(h.io.shows.load(Ordering::SeqCst), shows_before);
    assert_eq!(audit_calls.load(Ordering::SeqCst), audits_before);
    assert!(h.env.hold_queue.current_alert().is_none());

    // 4. Regular tick even with stale `needs_reaudit = true` and `force_reaudit = true` keeps pause.
    h.guard.force_reaudit.store(true, Ordering::SeqCst);
    {
        let mut inner = h.guard.inner.lock().await;
        inner.needs_reaudit = true;
        inner.last_probe = None;
    }
    h.guard.check_route_and_tick(&h.env).await;
    h.guard.wait_tick_settled_for_test().await;
    assert_eq!(h.guard.pause_mode(), PauseMode::UntilNetworkChange);
    assert_eq!(h.guard.gate(), Gate::Blocked);
    assert_eq!(h.io.shows.load(Ordering::SeqCst), shows_before);
    assert_eq!(audit_calls.load(Ordering::SeqCst), audits_before);
}

#[tokio::test(start_paused = true)]
async fn rc1b_pause_during_detecting_survives_probe_none_series_and_binds_first_bad_ip() {
    let probe_ip = Arc::new(std::sync::Mutex::new(None::<String>));
    let probe_ip_env = Arc::clone(&probe_ip);
    let h = harness_env(
        Arc::new(move |provider, _| {
            Box::pin(async move {
                let mut r = test_report(provider, OverallStatus::Red, "91.198.174.1", "RU");
                r.geo_result = CheckResult::critical("GEO_BLOCKED", "RU", None);
                r.checks = vec![r.geo_result.clone()];
                Ok(r)
            })
        }),
        "91.198.174.1",
        move |env| {
            env.probe = Some(Arc::new(move || {
                let ip = probe_ip_env.lock().unwrap().clone();
                Box::pin(async move { ip })
            }));
        },
    )
    .await;

    // 1. Trigger detecting popup while probe is offline (`None`).
    let fp = compute_local_route_fingerprint(None);
    {
        let mut inner = h.guard.inner.lock().await;
        inner.last_route_fp = Some(format!("{fp}-old"));
        inner.route_dirty = true;
    }
    h.guard.check_route_and_tick(&h.env).await;
    assert_eq!(h.io.shows.load(Ordering::SeqCst), 1);

    // 2. User presses "Оставить на паузе" while paused_ip == None (detecting).
    let status = h
        .guard
        .pause_until_network_change(&h.state, Some("Пауза при детекте".to_string()))
        .await;
    assert_eq!(status.mode, PauseMode::UntilNetworkChange);
    assert!(h.guard.inner.lock().await.paused_ip.is_none());
    let shows_after_pause = h.io.shows.load(Ordering::SeqCst);

    // 3. Series of `probe_none` ticks -> 0 repeat popups, pause stays active.
    for _ in 0..4 {
        h.guard.inner.lock().await.last_probe = None;
        h.guard.check_route_and_tick(&h.env).await;
    }
    assert_eq!(h.guard.pause_mode(), PauseMode::UntilNetworkChange);
    assert_eq!(h.guard.gate(), Gate::Blocked);
    assert_eq!(h.io.shows.load(Ordering::SeqCst), shows_after_pause);

    // 4. First bad IP arrives -> binds paused_ip = "91.198.174.1" and keeps pause silently.
    *probe_ip.lock().unwrap() = Some("91.198.174.1".to_string());
    h.guard.inner.lock().await.last_probe = None;
    h.guard.check_route_and_tick(&h.env).await;
    h.guard.wait_probe_settled_for_test().await;
    assert_eq!(h.guard.pause_mode(), PauseMode::UntilNetworkChange);
    assert_eq!(h.guard.gate(), Gate::Blocked);
    assert_eq!(h.io.shows.load(Ordering::SeqCst), shows_after_pause);
    {
        let inner = h.guard.inner.lock().await;
        assert_eq!(inner.paused_ip.as_deref(), Some("91.198.174.1"));
        assert!(!inner.pending_pause_ip_bind);
    }

    // 5. Real direct `handle_regular_probe_offline_locked` with non-empty non_blocked & paused_ip == None
    //    must still suppress PHASE_DETECTING popup while paused until network change.
    {
        let mut inner = h.guard.inner.lock().await;
        inner.paused_ip = None;
        inner.pending_pause_ip_bind = true;
        inner.probe_in_flight = false;
        h.guard
            .handle_regular_probe_offline_locked(&h.env, &mut inner, &fp, false, Instant::now())
            .await;
    }
    assert_eq!(h.guard.pause_mode(), PauseMode::UntilNetworkChange);
    assert_eq!(h.io.shows.load(Ordering::SeqCst), shows_after_pause);
}

#[tokio::test(start_paused = true)]
async fn rc1b_real_ip_change_to_clean_pinned_ip_clears_pause() {
    let cur_ip = Arc::new(std::sync::Mutex::new("77.88.55.10".to_string()));
    let ip_audit = Arc::clone(&cur_ip);
    let ip_probe = Arc::clone(&cur_ip);
    let h = harness_env(
        Arc::new(move |provider, _| {
            let ip = ip_audit.lock().unwrap().clone();
            Box::pin(async move {
                if ip == "185.10.20.30" {
                    Ok(test_report(provider, OverallStatus::Green, &ip, "DE"))
                } else {
                    let mut r = test_report(provider, OverallStatus::Red, &ip, "RU");
                    r.geo_result = CheckResult::critical("GEO_BLOCKED", "RU", None);
                    r.checks = vec![r.geo_result.clone()];
                    Ok(r)
                }
            })
        }),
        "77.88.55.10",
        move |env| {
            env.probe = Some(Arc::new(move || {
                let ip = ip_probe.lock().unwrap().clone();
                Box::pin(async move { Some(ip) })
            }));
        },
    )
    .await;

    h.state
        .set_pinned_ip_for("default", Some("185.10.20.30".to_string()))
        .await
        .unwrap();
    h.guard
        .pause_until_network_change(&h.state, Some("Пауза до VPN".to_string()))
        .await;
    assert_eq!(h.guard.pause_mode(), PauseMode::UntilNetworkChange);
    let shows_before = h.io.shows.load(Ordering::SeqCst);

    // Real switch to clean pinned IP 185.10.20.30 clears pause & opens gates.
    *cur_ip.lock().unwrap() = "185.10.20.30".to_string();
    h.guard.inner.lock().await.last_probe = None;
    h.guard.check_route_and_tick(&h.env).await;
    h.guard.wait_tick_settled_for_test().await;

    assert_eq!(h.guard.pause_mode(), PauseMode::None);
    assert_eq!(h.guard.gate(), Gate::Open);
    assert!(h.state.get_data().await.blocked_providers.is_empty());
    assert_eq!(h.io.shows.load(Ordering::SeqCst), shows_before);
}

#[tokio::test(start_paused = true)]
async fn rc2b_kick_reaudit_not_dropped_when_user_pins_paused_ip() {
    let audit_calls = Arc::new(AtomicUsize::new(0));
    let calls_ref = Arc::clone(&audit_calls);
    let h = harness_env(
        Arc::new(move |provider, _| {
            calls_ref.fetch_add(1, Ordering::SeqCst);
            Box::pin(async move {
                Ok(test_report(
                    provider,
                    OverallStatus::Green,
                    "77.88.55.10",
                    "NL",
                ))
            })
        }),
        "77.88.55.10",
        |env| {
            env.probe = Some(Arc::new(|| {
                Box::pin(async { Some("77.88.55.10".to_string()) })
            }));
        },
    )
    .await;

    h.guard
        .pause_until_network_change(&h.state, Some("Пауза на старом IP".to_string()))
        .await;
    {
        let mut inner = h.guard.inner.lock().await;
        inner.observed_ip = Some("77.88.55.10".to_string());
        inner.paused_ip = Some("77.88.55.10".to_string());
        inner.handled_ip = Some("77.88.55.10".to_string());
        inner.pending_pause_ip_bind = false;
        inner.last_route_fp = Some(compute_local_route_fingerprint(None));
    }
    let shows_before = h.io.shows.load(Ordering::SeqCst);
    let audits_before = audit_calls.load(Ordering::SeqCst);

    // User pins the currently paused IP and calls kick_reaudit() without manually clearing pause.
    h.state
        .set_pinned_ip_for("default", Some("77.88.55.10".to_string()))
        .await
        .unwrap();
    h.guard.kick_reaudit();
    tokio::task::yield_now().await;
    h.guard.wait_tick_settled_for_test().await;

    assert!(
        audit_calls.load(Ordering::SeqCst) > audits_before,
        "explicit kick_reaudit() must NOT be silently dropped while paused"
    );
    assert_eq!(h.guard.pause_mode(), PauseMode::None);
    assert_eq!(h.guard.gate(), Gate::Open);
    assert_eq!(h.io.shows.load(Ordering::SeqCst), shows_before);
}
