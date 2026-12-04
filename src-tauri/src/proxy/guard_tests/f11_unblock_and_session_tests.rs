use super::*;
use std::sync::atomic::AtomicBool;

fn warning_report(provider: ProviderId, ip: &str, cc: &str) -> RiskReport {
    let mut r = test_report(provider, OverallStatus::Yellow, ip, cc);
    r.asn_result = CheckResult::warning("ASN_HOSTING", "Datacenter exit", None);
    let travel = CheckResult::warning("TRAVEL_ASN_JUMP_SAME_COUNTRY", "ASN jump", None);
    r.travel_result = travel.clone();
    r.checks = vec![
        CheckResult::ok("GEO_ALLOWED", cc),
        r.asn_result.clone(),
        travel,
    ];
    r
}

fn unknown_geo_report(provider: ProviderId, ip: &str) -> RiskReport {
    let mut r = test_report(provider, OverallStatus::Yellow, ip, "");
    r.geo_result = CheckResult::unknown(
        "GEO_UNKNOWN",
        "timeout",
        crate::auditor::UnknownReason::Timeout,
    );
    r.checks = vec![r.geo_result.clone()];
    r
}

#[tokio::test(start_paused = true)]
async fn scenario12_ask_popup_timeout_then_ip_change_unblocks_popup_for_clean_warning_unknown_and_failed()
 {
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
                    0 => Ok(warning_report(provider, &ip, "NL")),
                    1 => Ok(test_report(provider, OverallStatus::Green, &ip, "DE")),
                    2 => Ok(unknown_geo_report(provider, &ip)),
                    _ => Err("audit network timeout".to_string()),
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

    // 1. Trigger AskPopup on 2.2.2.2 and let the 60s hold expire -> PauseMode::UntilNetworkChange.
    h.change("2.2.2.2").await;
    let enr1 = h.io.wait_for("interceptor://enriched", 2000).await.unwrap();
    assert_eq!(enr1.0["phase"], PHASE_READY);
    assert_eq!(h.io.shows.load(Ordering::SeqCst), 1);

    tokio::time::advance(Duration::from_secs(DEFAULT_HOLD_TTL_SECS + 1)).await;
    for _ in 0..20 {
        if h.guard.pause_mode() == PauseMode::UntilNetworkChange {
            break;
        }
        tokio::task::yield_now().await;
    }
    assert_eq!(h.guard.pause_mode(), PauseMode::UntilNetworkChange);
    assert_eq!(h.guard.gate(), Gate::Blocked);

    // 2. Switch IP to clean 3.3.3.3 (DE Green): must clear UntilNetworkChange BEFORE popup open!
    phase.store(1, Ordering::SeqCst);
    *cur_ip.lock().unwrap() = "3.3.3.3".to_string();
    h.guard.inner.lock().await.last_probe = None;
    h.guard.check_route_and_tick(&h.env).await;
    let ready2 =
        h.io.wait_for_count("interceptor://risk-detected", 2, 2000)
            .await
            .expect("AskPopup must open on clean 3.3.3.3 after 60s timeout");
    assert_eq!(ready2.0["phase"], PHASE_READY);
    assert_eq!(h.guard.pause_mode(), PauseMode::None);
    assert!(h.env.hold_queue.current_alert().is_some());
    assert!(h.io.shows.load(Ordering::SeqCst) >= 2);

    // Re-pause via 60s timeout on 3.3.3.3, then switch to warning/unknown-geo 4.4.4.4 (NL).
    tokio::time::advance(Duration::from_secs(DEFAULT_HOLD_TTL_SECS + 1)).await;
    for _ in 0..20 {
        if h.guard.pause_mode() == PauseMode::UntilNetworkChange {
            break;
        }
        tokio::task::yield_now().await;
    }
    assert_eq!(h.guard.pause_mode(), PauseMode::UntilNetworkChange);

    phase.store(2, Ordering::SeqCst);
    *cur_ip.lock().unwrap() = "4.4.4.4".to_string();
    h.guard.inner.lock().await.last_probe = None;
    h.guard.check_route_and_tick(&h.env).await;
    let ready3 =
        h.io.wait_for_count("interceptor://risk-detected", 3, 2000)
            .await
            .expect("AskPopup must open on unknown-geo 4.4.4.4 after 60s timeout");
    assert_eq!(ready3.0["phase"], PHASE_READY);
    assert_eq!(h.guard.pause_mode(), PauseMode::None);
    assert!(h.io.shows.load(Ordering::SeqCst) >= 3);

    // AllowSession opens traffic cleanly.
    let alert_id = ready3.0["id"].as_str().unwrap().to_string();
    h.guard
        .allow_network_alert(&alert_id, &all_providers())
        .await
        .unwrap();
    assert_eq!(h.guard.gate(), Gate::Open);
    assert!(h.state.get_data().await.blocked_providers.is_empty());

    // 3. Partial UntilNetworkChange + unblocked provider switching to 6.6.6.6 where audit fails ->
    //    audit_outcome_fallback clears UntilNetworkChange and opens PHASE_FAILED popup!
    phase.store(3, Ordering::SeqCst);
    h.guard.set_pause_mode_raw(PauseMode::UntilNetworkChange);
    h.state.block_provider("openai").await.unwrap();
    h.guard.sync_gates_with_state(&h.state).await;
    *cur_ip.lock().unwrap() = "6.6.6.6".to_string();
    h.guard.inner.lock().await.paused_ip = Some("4.4.4.4".to_string());
    h.guard.inner.lock().await.last_probe = None;
    h.guard.check_route_and_tick(&h.env).await;
    let failed =
        h.io.wait_for_count("interceptor://enriched", 2, 2000)
            .await
            .expect("AskPopup must enrich PHASE_FAILED on audit failure after pause + IP change");
    assert_eq!(failed.0["phase"], PHASE_FAILED);
    assert_eq!(h.guard.pause_mode(), PauseMode::None);
    assert!(h.env.hold_queue.current_alert().is_some());
}

#[tokio::test(start_paused = true)]
async fn scenario12_show_detecting_popup_never_opens_empty_and_skips_all_pinned() {
    let h = harness(
        slow_audit(Duration::from_secs(10), "9.9.9.9", OverallStatus::Green),
        "9.9.9.9",
    )
    .await;
    h.state
        .set_pinned_ip_for("default", Some("9.9.9.9".to_string()))
        .await
        .unwrap();

    // 1. Silent pending for all_pinned: show_detecting_popup_if_pending must NEVER open alert-popup.
    {
        let mut inner = h.guard.inner.lock().await;
        h.guard
            .prepare_silent_pending_locked(&h.env, &mut inner, "9.9.9.9", &["anthropic"], &[]);
    }
    h.guard.show_detecting_popup_if_pending().await;
    assert!(h.env.hold_queue.current_alert().is_none());
    assert_eq!(h.io.shows.load(Ordering::SeqCst), 0);

    // 2. Unresolved non-pinned AskPopup stall promotes pending into hold_queue (PHASE_DETECTING)
    //    before opening alert-popup, so current_alert() is NEVER None when popup opens.
    h.state.clear_all_pinned_ips().await.unwrap();
    h.guard.show_detecting_popup_if_pending().await;
    let alert = h
        .env
        .hold_queue
        .current_alert()
        .expect("non-pinned AskPopup stall promoted to hold_queue");
    assert_eq!(alert.phase, PHASE_DETECTING);
    assert_eq!(h.io.shows.load(Ordering::SeqCst), 1);
}

#[tokio::test(start_paused = true)]
async fn scenario13_transient_probe_glitch_retains_session_allowance_while_pending_fail_closed() {
    let online = Arc::new(AtomicBool::new(false));
    let online_probe = Arc::clone(&online);
    let h = harness_env(
        Arc::new(|provider, _| {
            Box::pin(async move {
                let mut r = test_report(provider, OverallStatus::Red, "5.5.5.5", "RU");
                r.geo_result = CheckResult::critical("GEO_BLOCKED", "RU", None);
                r.checks = vec![r.geo_result.clone()];
                Ok(r)
            })
        }),
        "5.5.5.5",
        move |env| {
            env.probe = Some(Arc::new(move || {
                let ok = online_probe.load(Ordering::SeqCst);
                Box::pin(async move { ok.then(|| "5.5.5.5".to_string()) })
            }));
        },
    )
    .await;

    // Seed trusted RU baseline allowed for the current session.
    for p in KNOWN_PROVIDERS {
        h.state.allow_provider_for_session(p).await.unwrap();
    }
    {
        let mut inner = h.guard.inner.lock().await;
        inner.baseline = Some(Baseline {
            ip: "5.5.5.5".to_string(),
            country: Some("RU".to_string()),
            trusted: true,
        });
        inner.last_route_fp = Some(h.guard.current_local_route_fingerprint());
        inner.route_dirty = true;
    }

    // 1. Transient route flicker where all offline retries in round #1 fail (< 2 failures):
    //    gate freezes fail-closed to Pending, WITHOUT erasing session_allowed_providers.
    h.guard.check_route_and_tick(&h.env).await;
    assert_eq!(h.guard.gate(), Gate::Pending);
    for _ in 0..40 {
        tokio::time::advance(Duration::from_millis(250)).await;
        tokio::task::yield_now().await;
        if !h.guard.inner.lock().await.probe_in_flight {
            break;
        }
    }
    assert_eq!(h.guard.gate_for(ProviderId::Anthropic), Gate::Pending);
    assert!(
        h.state.is_provider_session_allowed("anthropic").await,
        "transient <2 failure glitch must keep Gate::Pending without erasing session_allowed_providers"
    );

    // 2. Trusted baseline "5.5.5.5" returns -> gate restores Open using retained session allowance!
    online.store(true, Ordering::SeqCst);
    h.guard.inner.lock().await.last_probe = None;
    h.guard.check_route_and_tick(&h.env).await;
    h.guard.wait_tick_settled_for_test().await;
    assert_eq!(h.guard.gate_for(ProviderId::Anthropic), Gate::Open);
    assert!(h.state.is_provider_session_allowed("anthropic").await);
}

#[tokio::test]
async fn scenario13_policy_is_ip_pinned_for_state_supports_multi_ip_2relay() {
    let state = AppState::new_in_memory();
    state.set_strict_pinning_enabled(true).await.unwrap();
    state
        .add_pinned_ip_for("default", "185.10.10.10")
        .await
        .unwrap();
    state
        .add_pinned_ip_for("default", "95.217.1.1")
        .await
        .unwrap();
    let st = state.get_data().await;
    assert!(is_ip_pinned_for_state(
        &st,
        ProviderId::Anthropic,
        "185.10.10.10"
    ));
    assert!(is_ip_pinned_for_state(
        &st,
        ProviderId::Anthropic,
        "95.217.1.1"
    ));
    assert!(!is_ip_pinned_for_state(
        &st,
        ProviderId::Anthropic,
        "45.10.10.10"
    ));
    let report = test_report(
        ProviderId::Anthropic,
        OverallStatus::Green,
        "95.217.1.1",
        "NL",
    );
    assert!(report_allowed_for_state(&report, &st, false));
}
