use super::*;
use crate::state::InterceptionBehavior;

#[tokio::test(start_paused = true)]
async fn test_partial_blocked_switch_to_trusted_exception_clears_lock_without_trap() {
    let audit: AuditFn = Arc::new(|provider, _force| {
        Box::pin(async move {
            let mut r = test_report(provider, OverallStatus::Red, "7.7.7.7", "DE");
            r.checks = vec![CheckResult::critical(
                "IMPOSSIBLE_TRAVEL_CRITICAL",
                "RU -> DE",
                None,
            )];
            Ok(r)
        })
    });
    let h = harness(audit, "7.7.7.7").await;
    h.state
        .set_interception_behavior(InterceptionBehavior::AutoLockSilent)
        .await
        .unwrap();
    h.state
        .set_provider_monitoring("gemini", false)
        .await
        .unwrap();
    h.state
        .set_provider_monitoring("antigravity", false)
        .await
        .unwrap();
    h.state.block_provider("anthropic").await.unwrap();
    h.state.block_provider("openai").await.unwrap();
    h.state
        .add_trusted_exception("anthropic", "7.7.7.7")
        .await
        .unwrap();
    h.guard.set_pause_mode_raw(PauseMode::UntilNetworkChange);
    {
        let mut inner = h.guard.inner.lock().await;
        inner.paused_ip = Some("9.9.9.9".to_string());
    }
    h.guard.sync_gates_with_state(&h.state).await;

    h.change("7.7.7.7").await;
    h.io.wait_for("network://changed", 2000)
        .await
        .expect("trusted exception recovery");
    assert_eq!(h.guard.gate_for(ProviderId::Anthropic), Gate::Open);
    assert!(!h.state.is_provider_blocked("anthropic").await);
    assert_eq!(h.guard.gate_for(ProviderId::Openai), Gate::Blocked);
    assert!(h.state.is_provider_blocked("openai").await);
    // B1B-1: PauseMode::UntilNetworkChange stays active while unrouted `openai` remains blocked.
    assert_eq!(h.guard.pause_mode(), PauseMode::UntilNetworkChange);
    assert!(h.io.count("interceptor://resolved") >= 1);
}

#[tokio::test]
async fn restore_locked_emits_recovered_to_trusted_and_shows_unfocused_popup() {
    let audit: AuditFn = Arc::new(|p, _| {
        Box::pin(async move { Ok(test_report(p, OverallStatus::Green, "185.212.102.40", "NL")) })
    });
    let h = harness(audit, "185.212.102.40").await;
    h.state
        .set_pinned_ip(Some("185.212.102.40".to_string()))
        .await
        .unwrap();
    h.state.block_provider("anthropic").await.unwrap();
    h.guard.set_gate(Gate::Blocked);
    {
        let mut inner = h.guard.inner.lock().await;
        inner.baseline = Some(Baseline {
            ip: "185.212.102.40".to_string(),
            country: Some("NL".to_string()),
            trusted: true,
        });
        h.guard.restore_locked(&h.env, &mut inner).await;
    }

    assert_eq!(h.guard.gate(), Gate::Open);
    let (ev, _) =
        h.io.first("guard://recovered-to-trusted")
            .expect("guard://recovered-to-trusted event emitted");
    assert_eq!(ev["ip"], "185.212.102.40");
    assert_eq!(ev["country"], "NL");
    assert_eq!(ev["pinned"], true);
    assert_eq!(ev["restored_count"], 1);
    assert_eq!(h.io.unfocused_shows.load(Ordering::SeqCst), 1);
}
