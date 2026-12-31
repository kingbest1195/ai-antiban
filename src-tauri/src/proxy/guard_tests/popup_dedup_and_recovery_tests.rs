use super::*;
use crate::state::InterceptionBehavior;

#[tokio::test(start_paused = true)]
async fn popup_reason_cooldown_survives_invalidate_alert_and_resets_on_restore() {
    let audit: AuditFn = Arc::new(|p, _| {
        Box::pin(async move { Ok(test_report(p, OverallStatus::Green, "70.34.208.239", "SE")) })
    });
    let h = harness(audit, "70.34.208.239").await;

    {
        let mut inner = h.guard.inner.lock().await;
        h.guard.maybe_show_popup_with_key_locked(
            &h.env,
            &mut inner,
            "alert-uuid-1",
            "detecting:route_changed",
            std::time::Instant::now(),
        );
        assert_eq!(h.io.shows.load(Ordering::SeqCst), 1);

        // Simulate a route flap invalidating the alert and minting a new UUID.
        inner.invalidate_alert();
        h.guard.maybe_show_popup_with_key_locked(
            &h.env,
            &mut inner,
            "alert-uuid-2",
            "detecting:route_changed",
            std::time::Instant::now(),
        );
        assert_eq!(
            h.io.shows.load(Ordering::SeqCst),
            1,
            "same reason key across UUID churn must be throttled"
        );

        // Distinct phase/reason key (e.g. detecting -> ready enrichment) still shows immediately.
        h.guard.maybe_show_popup_with_key_locked(
            &h.env,
            &mut inner,
            "alert-uuid-2",
            "ready:geo_blocked",
            std::time::Instant::now(),
        );
        assert_eq!(h.io.shows.load(Ordering::SeqCst), 2);

        // Clean recovery resets popup cooldown state so a future threat pops up at once.
        h.guard.restore_locked(&h.env, &mut inner).await;
        h.guard.maybe_show_popup_with_key_locked(
            &h.env,
            &mut inner,
            "alert-uuid-3",
            "detecting:route_changed",
            std::time::Instant::now(),
        );
        assert_eq!(h.io.shows.load(Ordering::SeqCst), 3);
    }
}

#[tokio::test(start_paused = true)]
async fn transient_offline_drop_a_none_a_recovers_and_clears_non_logout_cooldown() {
    let audit: AuditFn = Arc::new(|p, _| {
        Box::pin(async move { Ok(test_report(p, OverallStatus::Green, "70.34.208.239", "SE")) })
    });
    let h = harness(audit, "70.34.208.239").await;
    h.state
        .set_interception_behavior(InterceptionBehavior::AskPopup)
        .await
        .unwrap();
    h.state
        .start_ip_change_cooldown_with_reason(1800, "unexpected_ip_change")
        .await
        .unwrap();
    h.state.block_provider("anthropic").await.unwrap();
    h.guard.set_pause_mode_raw(PauseMode::UntilNetworkChange);
    {
        let mut inner = h.guard.inner.lock().await;
        inner.baseline = Some(Baseline {
            ip: "70.34.208.239".to_string(),
            country: Some("SE".to_string()),
            trusted: true,
        });
        inner.paused_ip = Some("70.34.208.239".to_string());
        inner.paused_due_to_offline = true;
    }

    // Returning to the same trusted baseline IP A after transient offline pause must re-audit and recover.
    let mut inner = h.guard.inner.lock().await;
    let check = h
        .guard
        .evaluate_regular_pause_locked(
            &h.env,
            &mut inner,
            "70.34.208.239".to_string(),
            Some("70.34.208.239"),
        )
        .await;
    assert!(matches!(
        check,
        super::super::audit_reconfirm::RegularPauseCheck::ClearAndContinue {
            paused_recheck: true,
            ..
        }
    ));

    let results = vec![(
        ProviderId::Anthropic,
        Ok(test_report(
            ProviderId::Anthropic,
            OverallStatus::Green,
            "70.34.208.239",
            "SE",
        )),
    )];
    let old = inner.baseline.clone();
    h.guard
        .apply_audit_outcome_locked(
            &h.env,
            &mut inner,
            "70.34.208.239".to_string(),
            old.as_ref(),
            &results,
            &std::collections::HashSet::new(),
            None,
            false,
            None,
            Instant::now(),
        )
        .await;
    drop(inner);

    assert_eq!(h.guard.gate(), Gate::Open);
    assert_eq!(h.guard.pause_mode(), PauseMode::None);
    assert_eq!(h.state.get_data().await.ip_change_cooldown_until, None);
    assert!(h.io.hides.load(Ordering::SeqCst) >= 1);
}

#[tokio::test(start_paused = true)]
async fn safe_logout_cooldown_and_real_a_to_b_change_stay_strictly_protected() {
    // 1. safe_logout cooldown must NOT clear even when returning to trusted baseline A.
    let audit_a: AuditFn = Arc::new(|p, _| {
        Box::pin(async move { Ok(test_report(p, OverallStatus::Green, "70.34.208.239", "SE")) })
    });
    let h = harness(audit_a, "70.34.208.239").await;
    h.state
        .start_ip_change_cooldown_with_reason(14_400, "safe_logout")
        .await
        .unwrap();
    {
        let mut inner = h.guard.inner.lock().await;
        inner.baseline = Some(Baseline {
            ip: "70.34.208.239".to_string(),
            country: Some("SE".to_string()),
            trusted: true,
        });
        let old = inner.baseline.clone();
        let results = vec![(
            ProviderId::Anthropic,
            Ok(test_report(
                ProviderId::Anthropic,
                OverallStatus::Green,
                "70.34.208.239",
                "SE",
            )),
        )];
        h.guard
            .apply_audit_outcome_locked(
                &h.env,
                &mut inner,
                "70.34.208.239".to_string(),
                old.as_ref(),
                &results,
                &std::collections::HashSet::new(),
                None,
                false,
                None,
                Instant::now(),
            )
            .await;
    }
    assert!(h.state.get_data().await.ip_change_cooldown_until.is_some());

    // 2. Real IP change A -> B while cooldown is active MUST stay blocked/pending (never cleared).
    let audit_b: AuditFn = Arc::new(|p, _| {
        Box::pin(async move { Ok(test_report(p, OverallStatus::Green, "198.51.100.7", "US")) })
    });
    let h2 = harness(audit_b, "198.51.100.7").await;
    h2.state
        .start_ip_change_cooldown_with_reason(1800, "unexpected_ip_change")
        .await
        .unwrap();
    h2.change("198.51.100.7").await;
    let ev = h2
        .io
        .wait_for("interceptor://enriched", 2000)
        .await
        .expect("real A->B change must hold with enriched alert");
    assert_eq!(h2.guard.gate(), Gate::Pending);
    assert!(h2.state.get_data().await.ip_change_cooldown_until.is_some());
    assert!(
        ev.0["gate_reason"]
            .as_str()
            .unwrap_or("")
            .contains("охлаждения")
    );
}

#[tokio::test(start_paused = true)]
async fn sanctioned_a_to_sanctioned_b_within_cooldown_always_shows_popup() {
    let audit: AuditFn = Arc::new(|p, _| {
        Box::pin(async move { Ok(test_report(p, OverallStatus::Red, "5.216.89.1", "RU")) })
    });
    let h = harness(audit, "5.216.89.1").await;
    let mut inner = h.guard.inner.lock().await;
    h.guard.maybe_show_popup_with_key_locked(
        &h.env,
        &mut inner,
        "alert-a",
        "ready:sanctioned:5.216.89.1",
        Instant::now(),
    );
    assert_eq!(h.io.shows.load(Ordering::SeqCst), 1);

    // Same gate_reason, different sanctioned IP within <10s must show!
    h.guard.maybe_show_popup_with_key_locked(
        &h.env,
        &mut inner,
        "alert-b",
        "ready:sanctioned:5.216.89.2",
        Instant::now(),
    );
    assert_eq!(h.io.shows.load(Ordering::SeqCst), 2);
}

#[tokio::test(start_paused = true)]
async fn non_offline_return_a_to_b_to_a_preserves_ip_change_cooldown() {
    let audit: AuditFn = Arc::new(|p, _| {
        Box::pin(async move { Ok(test_report(p, OverallStatus::Green, "70.34.208.239", "SE")) })
    });
    let h = harness(audit, "70.34.208.239").await;
    h.state
        .start_ip_change_cooldown_with_reason(1800, "unexpected_ip_change")
        .await
        .unwrap();
    let mut inner = h.guard.inner.lock().await;
    inner.baseline = Some(Baseline {
        ip: "70.34.208.239".to_string(),
        country: Some("SE".to_string()),
        trusted: true,
    });
    inner.paused_due_to_offline = false;
    let old = inner.baseline.clone();
    let results = vec![(
        ProviderId::Anthropic,
        Ok(test_report(
            ProviderId::Anthropic,
            OverallStatus::Green,
            "70.34.208.239",
            "SE",
        )),
    )];
    h.guard
        .apply_audit_outcome_locked(
            &h.env,
            &mut inner,
            "70.34.208.239".to_string(),
            old.as_ref(),
            &results,
            &std::collections::HashSet::new(),
            None,
            false,
            None,
            Instant::now(),
        )
        .await;
    drop(inner);
    assert!(
        h.state.get_data().await.ip_change_cooldown_until.is_some(),
        "A->B->A without offline pause must keep ip_change_cooldown_until"
    );
}
