use super::*;
use crate::state::InterceptionBehavior;
use std::sync::atomic::Ordering;

fn asn_jump_audit(ip: &'static str, cc: &'static str) -> AuditFn {
    Arc::new(move |provider, _force| {
        Box::pin(async move {
            let mut r = test_report(provider, OverallStatus::Yellow, ip, cc);
            let jump = CheckResult::warning(
                "TRAVEL_ASN_JUMP_SAME_COUNTRY",
                "Резкая смена дата-центра/ASN внутри NL (AS20473 -> AS24940) за 10м без 4-часовой паузы.",
                None,
            );
            r.travel_result = jump.clone();
            r.checks = vec![
                CheckResult::ok("GEO_ALLOWED", cc),
                CheckResult::ok("STRICT_PINNING_DISABLED", "ok"),
                jump,
            ];
            Ok(r)
        })
    })
}

#[tokio::test(start_paused = true)]
async fn guard_holds_and_requires_confirmation_on_same_country_asn_jump() {
    let h = harness(asn_jump_audit("95.217.1.1", "NL"), "95.217.1.1").await;
    h.change("95.217.1.1").await;

    let ev =
        h.io.wait_for("interceptor://enriched", 2000)
            .await
            .expect("enriched alert on TRAVEL_ASN_JUMP_SAME_COUNTRY");
    assert_eq!(ev.0["phase"], "ready");
    let gate_reason = ev.0["gate_reason"].as_str().unwrap_or("");
    assert!(
        gate_reason.contains("Резкая смена дата-центра/ASN")
            && gate_reason.contains("AS20473 -> AS24940"),
        "unexpected gate_reason: {gate_reason}"
    );
    assert_eq!(h.guard.gate(), Gate::Pending);
    assert!(h.env.hold_queue.current_alert().is_some());

    // §7.6: Explicit Allow without persist_exception=true opens the gate for the session
    // and NEVER auto-persists into trusted_exceptions; explicit persist_exception=true does.
    let id = ev.0["id"].as_str().unwrap().to_string();
    h.guard
        .allow_network_alert(&id, &all_providers())
        .await
        .expect("explicit allow");
    assert_eq!(h.guard.gate(), Gate::Open);
    assert!(h.state.is_provider_session_allowed("anthropic").await);
    assert!(
        !h.state
            .is_ip_trusted_for_provider("anthropic", "95.217.1.1")
            .await
    );
    h.state
        .add_trusted_exception("anthropic", "95.217.1.1")
        .await
        .expect("explicit persist");
    assert!(
        h.state
            .is_ip_trusted_for_provider("anthropic", "95.217.1.1")
            .await
    );
}

#[tokio::test(start_paused = true)]
async fn guard_blocks_under_auto_lock_silent_on_same_country_asn_jump() {
    let h = harness(asn_jump_audit("95.217.1.1", "NL"), "95.217.1.1").await;
    h.state
        .set_interception_behavior(InterceptionBehavior::AutoLockSilent)
        .await
        .unwrap();
    h.change("95.217.1.1").await;

    h.io.wait_for("network://changed", 2000)
        .await
        .expect("network://changed");
    assert_eq!(h.io.shows.load(Ordering::SeqCst), 0);
    assert_eq!(h.guard.gate(), Gate::Blocked);
    for p in KNOWN_PROVIDERS {
        assert!(h.state.is_provider_blocked(p).await);
    }
    assert!(h.guard.gate_reason().as_deref().is_some_and(|r| {
        r.contains("Резкая смена дата-центра/ASN") && r.contains("AS20473 -> AS24940")
    }));
}

#[tokio::test(start_paused = true)]
async fn guard_still_allows_pinned_ip_return_without_popup() {
    let h = harness(asn_jump_audit("95.217.1.1", "NL"), "95.217.1.1").await;
    h.state
        .set_pinned_ip(Some("95.217.1.1".to_string()))
        .await
        .unwrap();
    h.change("95.217.1.1").await;

    h.io.wait_for("network://changed", 2000)
        .await
        .expect("pinned IP accepted");
    assert_eq!(h.io.shows.load(Ordering::SeqCst), 0);
    assert_eq!(h.guard.gate(), Gate::Open);
}

#[tokio::test(start_paused = true)]
async fn guard_enforces_ip_change_cooldown_under_ask_popup_and_auto_lock_silent() {
    // 1. AskPopup with active 4h cooldown holds even on a Green audit with Russian reason text.
    let h = harness(
        slow_audit(Duration::from_millis(20), "9.9.9.9", OverallStatus::Green),
        "9.9.9.9",
    )
    .await;
    h.state.start_ip_change_cooldown(14_400).await.unwrap();
    h.change("9.9.9.9").await;

    let ev =
        h.io.wait_for("interceptor://enriched", 2000)
            .await
            .expect("enriched cooldown alert");
    assert_eq!(ev.0["phase"], "ready");
    let reason = ev.0["gate_reason"].as_str().unwrap_or("");
    assert!(
        reason.contains("охлаждения"),
        "expected Russian cooldown reason, got: {reason}"
    );
    assert_eq!(h.guard.gate(), Gate::Pending);

    // Explicit allow opens gate.
    let id = ev.0["id"].as_str().unwrap().to_string();
    h.guard
        .allow_network_alert(&id, &all_providers())
        .await
        .expect("allow during cooldown");
    assert_eq!(h.guard.gate(), Gate::Open);

    // 2. AutoLockSilent with active 4h cooldown blocks instead of silent accept_locked.
    let h2 = harness(
        slow_audit(Duration::from_millis(20), "8.8.8.8", OverallStatus::Green),
        "8.8.8.8",
    )
    .await;
    h2.state
        .set_interception_behavior(InterceptionBehavior::AutoLockSilent)
        .await
        .unwrap();
    h2.state.start_ip_change_cooldown(14_400).await.unwrap();
    h2.change("8.8.8.8").await;

    h2.io
        .wait_for("network://changed", 2000)
        .await
        .expect("network://changed");
    assert_eq!(h2.io.shows.load(Ordering::SeqCst), 0);
    assert_eq!(h2.guard.gate(), Gate::Blocked);
    assert!(
        h2.guard
            .gate_reason()
            .as_deref()
            .is_some_and(|r| r.contains("охлаждения"))
    );

    // 3. Clearing cooldown under AutoAllowTrusted allows subsequent Green IP change silently.
    h2.state.clear_ip_change_cooldown().await.unwrap();
    h2.state
        .set_interception_behavior(InterceptionBehavior::AutoAllowTrusted)
        .await
        .unwrap();
    h2.change("7.7.7.7").await;
    h2.io
        .wait_for_count("network://changed", 2, 2000)
        .await
        .expect("network://changed after cooldown cleared");
    assert_eq!(h2.guard.gate(), Gate::Open);
    assert!(h2.state.get_data().await.blocked_providers.is_empty());
}

#[tokio::test(start_paused = true)]
async fn guard_allows_pinned_ip_even_during_active_cooldown() {
    let h = harness(
        slow_audit(Duration::from_millis(20), "9.9.9.9", OverallStatus::Green),
        "9.9.9.9",
    )
    .await;
    h.state
        .set_pinned_ip(Some("9.9.9.9".to_string()))
        .await
        .unwrap();
    h.state
        .start_ip_change_cooldown_with_reason(14_400, "unexpected_ip_change")
        .await
        .unwrap();
    h.change("9.9.9.9").await;

    h.io.wait_for("network://changed", 2000)
        .await
        .expect("pinned IP allowed during cooldown");
    assert_eq!(h.io.shows.load(Ordering::SeqCst), 0);
    assert_eq!(h.guard.gate(), Gate::Open);
    assert_eq!(
        h.state.get_data().await.ip_change_cooldown_until,
        None,
        "stale unexpected_ip_change cooldown should auto-clear on green pinned IP"
    );

    // Explicit safe_logout cooldown must NOT be auto-cleared even on a pinned green IP.
    h.state
        .start_ip_change_cooldown_with_reason(14_400, "safe_logout")
        .await
        .unwrap();
    h.change("9.9.9.9").await;
    h.io.wait_for_count("network://changed", 2, 2000)
        .await
        .expect("pinned IP allowed during safe_logout cooldown");
    assert!(
        h.state.get_data().await.ip_change_cooldown_until.is_some(),
        "safe_logout cooldown must stay armed on pinned IP"
    );
}

#[tokio::test(start_paused = true)]
async fn sec7_6_allow_network_alert_respects_persist_flag_and_manual_killswitch() {
    // 1. persist_exception=true writes confirmed fresh tel.ip to trusted_exceptions.
    let h = harness(asn_jump_audit("95.217.2.2", "NL"), "95.217.2.2").await;
    h.change("95.217.2.2").await;
    let ev =
        h.io.wait_for("interceptor://enriched", 2000)
            .await
            .expect("enriched alert");
    let id = ev.0["id"].as_str().unwrap().to_string();

    h.guard
        .allow_network_alert_with(&id, &all_providers(), true)
        .await
        .expect("explicit persist allow");
    assert_eq!(h.guard.gate(), Gate::Open);
    assert!(h.state.is_provider_session_allowed("anthropic").await);
    assert!(
        h.state
            .is_ip_trusted_for_provider("anthropic", "95.217.2.2")
            .await
    );

    // 2. Manual Kill-Switch blocks allow_network_alert_with BEFORE setting session_allowed_providers.
    let h2 = harness(asn_jump_audit("95.217.3.3", "NL"), "95.217.3.3").await;
    h2.change("95.217.3.3").await;
    let ev2 = h2
        .io
        .wait_for("interceptor://enriched", 2000)
        .await
        .expect("enriched alert");
    let id2 = ev2.0["id"].as_str().unwrap().to_string();

    h2.guard.set_manual_killswitch(true, &h2.state).await;
    let err = h2
        .guard
        .allow_network_alert_with(&id2, &all_providers(), true)
        .await
        .expect_err("manual killswitch must reject allow");
    assert_eq!(err.code, AllowErrorCode::BlockedByManualKillswitch);
    assert!(!h2.state.is_provider_session_allowed("anthropic").await);
    assert!(
        !h2.state
            .is_ip_trusted_for_provider("anthropic", "95.217.3.3")
            .await
    );
}

#[tokio::test(start_paused = true)]
async fn auto_arms_4h_cooldown_on_unexpected_anthropic_ip_change_within_4h_and_respects_4h_gap() {
    let now_u64 = crate::auditor::network::current_timestamp();

    // 1. Intentional >= 4h gap does NOT auto-arm cooldown.
    let h_gap = harness(
        slow_audit(
            Duration::from_millis(20),
            "185.10.10.2",
            OverallStatus::Green,
        ),
        "185.10.10.2",
    )
    .await;
    h_gap
        .state
        .record_ip_history_for_selection(
            "anthropic",
            &crate::routing::RouteSelection::Direct,
            IpHistoryEntry::new("185.10.10.1", "NL", Some(20473), now_u64 - 14_500),
        )
        .await
        .unwrap();
    h_gap.change("185.10.10.2").await;
    h_gap
        .io
        .wait_for("interceptor://enriched", 2000)
        .await
        .expect("alert after >=4h gap");
    let st_gap = h_gap.state.get_data().await;
    assert_eq!(
        st_gap.ip_change_cooldown_remaining_secs(now_u64 as i64),
        None
    );

    // 2. Pinned exit IP does NOT auto-arm cooldown even within < 4h.
    let h_pin = harness(
        slow_audit(
            Duration::from_millis(20),
            "185.10.10.3",
            OverallStatus::Green,
        ),
        "185.10.10.3",
    )
    .await;
    h_pin
        .state
        .set_pinned_ip(Some("185.10.10.3".to_string()))
        .await
        .unwrap();
    h_pin
        .state
        .record_ip_history_for_selection(
            "anthropic",
            &crate::routing::RouteSelection::Direct,
            IpHistoryEntry::new("185.10.10.1", "NL", Some(20473), now_u64 - 600),
        )
        .await
        .unwrap();
    h_pin.change("185.10.10.3").await;
    h_pin
        .io
        .wait_for("network://changed", 2000)
        .await
        .expect("pinned IP accepted");
    assert_eq!(
        h_pin
            .state
            .get_data()
            .await
            .ip_change_cooldown_remaining_secs(now_u64 as i64),
        None
    );

    // 3. Unexpected unpinned exit IP/ASN jump within < 4h auto-arms 4h cooldown with
    //    reason "unexpected_ip_change".
    let h_jump = harness(
        slow_audit(
            Duration::from_millis(20),
            "185.10.10.4",
            OverallStatus::Green,
        ),
        "185.10.10.4",
    )
    .await;
    h_jump
        .state
        .record_ip_history_for_selection(
            "anthropic",
            &crate::routing::RouteSelection::Direct,
            IpHistoryEntry::new("185.10.10.1", "NL", Some(20473), now_u64 - 600),
        )
        .await
        .unwrap();
    h_jump.change("185.10.10.4").await;
    let ev = h_jump
        .io
        .wait_for("interceptor://enriched", 2000)
        .await
        .expect("cooldown alert on unexpected anthropic IP jump");
    assert!(
        ev.0["gate_reason"]
            .as_str()
            .unwrap_or("")
            .contains("охлаждения"),
        "expected cooldown gate_reason, got: {:?}",
        ev.0["gate_reason"]
    );
    let st_jump = h_jump.state.get_data().await;
    let cur_now = crate::auditor::network::current_timestamp() as i64;
    let rem = st_jump
        .ip_change_cooldown_remaining_secs(cur_now)
        .expect("cooldown must be auto-armed");
    assert!(rem > 14_300 && rem <= 14_400, "unexpected rem={rem}");
    assert_eq!(
        st_jump.ip_change_cooldown_reason.as_deref(),
        Some("unexpected_ip_change")
    );
}

#[tokio::test]
async fn is_report_allowed_for_connect_gates_unrouted_anthropic_during_active_cooldown_even_without_baseline()
 {
    let guard = NetworkGuard::new();
    let report = test_report(
        ProviderId::Anthropic,
        OverallStatus::Green,
        "185.10.10.9",
        "NL",
    );
    let now = crate::auditor::network::current_timestamp() as i64;

    let mut st = crate::state::AppStateData::default();
    st.start_ip_change_cooldown_with_reason(now, 14_400, "unexpected_ip_change");

    // Cold start (trusted_baseline_ip == None): Green unpinned Anthropic MUST be blocked/gated during cooldown.
    assert!(
        !guard
            .is_report_allowed_for_connect(&report, &st, false)
            .await,
        "unrouted unpinned Anthropic must not pass CONNECT silently during 4h cooldown"
    );

    // Routed Anthropic (fixed Zastava key) and sibling providers (OpenAI) remain allowed.
    assert!(
        guard
            .is_report_allowed_for_connect(&report, &st, true)
            .await
    );
    let openai_report = test_report(
        ProviderId::Openai,
        OverallStatus::Green,
        "185.10.10.9",
        "NL",
    );
    assert!(
        guard
            .is_report_allowed_for_connect(&openai_report, &st, false)
            .await
    );

    // Pinned IP or trusted_exception or session allowance permits CONNECT cleanly.
    let mut st_pinned = st.clone();
    st_pinned.pinned_ip = Some("185.10.10.9".to_string());
    assert!(
        guard
            .is_report_allowed_for_connect(&report, &st_pinned, false)
            .await
    );

    let mut st_session = st.clone();
    st_session
        .session_allowed_providers
        .insert("anthropic".to_string());
    assert!(
        guard
            .is_report_allowed_for_connect(&report, &st_session, false)
            .await
    );

    let mut st_excepted = st;
    st_excepted
        .trusted_exceptions
        .insert("anthropic".to_string(), vec!["185.10.10.9".to_string()]);
    assert!(
        guard
            .is_report_allowed_for_connect(&report, &st_excepted, false)
            .await
    );
}
