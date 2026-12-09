use super::*;
use std::sync::atomic::Ordering;

#[tokio::test(start_paused = true)]
async fn test_detecting_hidden_by_5s_timeout_reshows_popup_on_ready_and_failed() {
    // 1. Slow audit -> PHASE_DETECTING shown once -> UI hides after 5s timeout -> ready re-shows!
    let h = harness_env(
        slow_audit(Duration::from_secs(7), "9.9.9.9", OverallStatus::Red),
        "9.9.9.9",
        |env| {
            env.audit_timeout = Duration::from_secs(15);
        },
    )
    .await;
    h.change("9.9.9.9").await;
    let det =
        h.io.wait_for("interceptor://risk-detected", 500)
            .await
            .expect("detecting emitted");
    let id = alert_id(&det);
    assert_eq!(det.0["phase"], PHASE_DETECTING);
    assert_eq!(h.io.shows.load(Ordering::SeqCst), 1);
    assert_eq!(
        h.guard.inner.lock().await.popup_shown_alert_id.as_deref(),
        Some(id.as_str())
    );

    // Simulate 5s preloader timeout calling `hide_alert_popup_cmd`.
    h.guard.mark_popup_hidden_by_ui().await;
    {
        let inner = h.guard.inner.lock().await;
        assert!(inner.popup_shown_alert_id.is_none());
        assert_eq!(
            inner.popup_hidden_detecting_id.as_deref(),
            Some(id.as_str())
        );
    }
    // Held CONNECT arriving while still PHASE_DETECTING must NOT re-pop the empty preloader.
    h.guard.show_detecting_popup_if_pending().await;
    assert_eq!(h.io.shows.load(Ordering::SeqCst), 1);

    // When the 7s audit finishes (`ready`), `enriched` keeps `id` AND re-shows `alert-popup`.
    let enr =
        h.io.wait_for("interceptor://enriched", 10_000)
            .await
            .expect("ready enriched after 5s hide");
    assert_eq!(enr.0["id"], id.as_str());
    assert_eq!(enr.0["phase"], PHASE_READY);
    assert_eq!(h.io.shows.load(Ordering::SeqCst), 2);
    assert_eq!(
        h.guard.inner.lock().await.popup_shown_alert_id.as_deref(),
        Some(id.as_str())
    );

    // 2. Same 5s timeout flow when the audit eventually fails (`PHASE_FAILED`): also re-shows!
    let failing_audit: AuditFn = Arc::new(|_p, _f| {
        Box::pin(async move {
            tokio::time::sleep(Duration::from_secs(10)).await;
            Err("audit failed".to_string())
        })
    });
    let h_fail = harness_env(failing_audit, "8.8.8.8", |env| {
        env.audit_timeout = Duration::from_secs(7);
    })
    .await;
    h_fail.change("8.8.8.8").await;
    let det_f = h_fail
        .io
        .wait_for("interceptor://risk-detected", 500)
        .await
        .expect("detecting emitted");
    let id_f = alert_id(&det_f);
    assert_eq!(h_fail.io.shows.load(Ordering::SeqCst), 1);

    h_fail.guard.mark_popup_hidden_by_ui().await;
    let enr_f = h_fail
        .io
        .wait_for("interceptor://enriched", 10_000)
        .await
        .expect("failed enriched after 5s hide");
    assert_eq!(enr_f.0["id"], id_f.as_str());
    assert_eq!(enr_f.0["phase"], PHASE_FAILED);
    assert_eq!(h_fail.io.shows.load(Ordering::SeqCst), 2);
}

#[tokio::test(start_paused = true)]
async fn test_emit_ready_and_failed_reuse_active_detecting_id_without_duplicate_show() {
    let h = harness(
        slow_audit(Duration::from_secs(10), "9.9.9.9", OverallStatus::Red),
        "9.9.9.9",
    )
    .await;
    h.change("9.9.9.9").await;
    let det =
        h.io.wait_for("interceptor://risk-detected", 500)
            .await
            .expect("detecting emitted");
    let id = alert_id(&det);
    assert_eq!(h.io.shows.load(Ordering::SeqCst), 1);

    let results = vec![
        (
            ProviderId::Anthropic,
            Ok(test_report(
                ProviderId::Anthropic,
                OverallStatus::Red,
                "9.9.9.9",
                "RU",
            )),
        ),
        (
            ProviderId::Openai,
            Ok(test_report(
                ProviderId::Openai,
                OverallStatus::Red,
                "9.9.9.9",
                "RU",
            )),
        ),
        (
            ProviderId::Gemini,
            Ok(test_report(
                ProviderId::Gemini,
                OverallStatus::Red,
                "9.9.9.9",
                "RU",
            )),
        ),
    ];
    let st = h.state.get_data().await;
    let summary = summarize(&results, &st.enabled_unrouted_providers()).expect("summary");
    {
        let mut inner = h.guard.inner.lock().await;
        h.guard
            .emit_ready_network_alert_locked(
                &h.env,
                &mut inner,
                None,
                "9.9.9.9".to_string(),
                &summary,
                &[],
                &["anthropic", "openai", "gemini"],
                Some(id.clone()),
                None,
                None,
                Instant::now(),
            )
            .await;
        assert_eq!(inner.popup_shown_alert_id.as_deref(), Some(id.as_str()));
    }
    let enr =
        h.io.first("interceptor://enriched")
            .expect("enriched ready");
    assert_eq!(enr.0["id"], id.as_str());
    assert_eq!(enr.0["phase"], PHASE_READY);
    assert_eq!(h.io.count("interceptor://risk-detected"), 1);
    assert_eq!(h.io.shows.load(Ordering::SeqCst), 1);

    let h2 = harness(
        slow_audit(Duration::from_secs(10), "8.8.8.8", OverallStatus::Red),
        "8.8.8.8",
    )
    .await;
    h2.change("8.8.8.8").await;
    let id2 = alert_id(
        &h2.io
            .wait_for("interceptor://risk-detected", 500)
            .await
            .expect("detecting 2"),
    );
    {
        let mut inner = h2.guard.inner.lock().await;
        h2.guard
            .emit_failed_network_alert_locked(
                &h2.env,
                &mut inner,
                None,
                "8.8.8.8".to_string(),
                &[],
                &["anthropic"],
                &[],
                Some(id2.clone()),
                Instant::now(),
            )
            .await;
        assert_eq!(inner.popup_shown_alert_id.as_deref(), Some(id2.as_str()));
    }
    let enr2 = h2
        .io
        .first("interceptor://enriched")
        .expect("enriched failed");
    assert_eq!(enr2.0["id"], id2.as_str());
    assert_eq!(enr2.0["phase"], PHASE_FAILED);
    assert_eq!(h2.io.count("interceptor://risk-detected"), 1);
    assert_eq!(h2.io.shows.load(Ordering::SeqCst), 1);
}

#[tokio::test(start_paused = true)]
async fn test_handle_change_during_visible_detecting_does_not_retrigger_show_popup() {
    let h = harness(
        slow_audit(Duration::from_millis(80), "8.8.8.8", OverallStatus::Red),
        "8.8.8.8",
    )
    .await;
    h.change("9.9.9.9").await;
    assert_eq!(h.io.shows.load(Ordering::SeqCst), 1);

    // Route/IP flap while PHASE_DETECTING popup is already visible must not call `show_alert_popup` again.
    h.change("8.8.8.8").await;
    assert_eq!(h.io.shows.load(Ordering::SeqCst), 1);

    let enr =
        h.io.wait_for("interceptor://enriched", 2000)
            .await
            .expect("enriched after flap");
    assert_eq!(enr.0["phase"], PHASE_READY);
    assert_eq!(h.io.shows.load(Ordering::SeqCst), 1);
}
