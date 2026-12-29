use super::helpers::{
    ResolveInterceptionOutcome, ResolveInterceptionParams, resolve_interception_with_params,
};
use super::*;
use std::sync::Arc;

async fn resolve_interception_core(
    id: &str,
    action: proxy::InterceptionAction,
    provider: &str,
    scope: Option<&str>,
    proxy_manager: &proxy::ProxyManager,
    state: &state::AppState,
    auditor: &auditor::Auditor,
) -> Result<ResolveInterceptionOutcome, proxy::AllowError> {
    resolve_interception_core_with(
        id,
        action,
        provider,
        scope,
        false,
        proxy_manager,
        state,
        auditor,
    )
    .await
}

#[allow(clippy::too_many_arguments)]
async fn resolve_interception_core_with(
    id: &str,
    action: proxy::InterceptionAction,
    provider: &str,
    scope: Option<&str>,
    persist_exception: bool,
    proxy_manager: &proxy::ProxyManager,
    state: &state::AppState,
    auditor: &auditor::Auditor,
) -> Result<ResolveInterceptionOutcome, proxy::AllowError> {
    resolve_interception_core_with_override(
        id,
        action,
        provider,
        scope,
        persist_exception,
        false,
        proxy_manager,
        state,
        auditor,
    )
    .await
}

#[allow(clippy::too_many_arguments)]
async fn resolve_interception_core_with_override(
    id: &str,
    action: proxy::InterceptionAction,
    provider: &str,
    scope: Option<&str>,
    persist_exception: bool,
    confirm_cooldown_override: bool,
    proxy_manager: &proxy::ProxyManager,
    state: &state::AppState,
    auditor: &auditor::Auditor,
) -> Result<ResolveInterceptionOutcome, proxy::AllowError> {
    Box::pin(resolve_interception_with_params(
        ResolveInterceptionParams {
            id,
            action,
            provider,
            scope,
            persist_exception,
            confirm_cooldown_override,
            proxy_manager,
            state,
            auditor,
        },
    ))
    .await
}

#[test]
fn simulation_network_change_uses_pinned_history_or_defaults() {
    let mut data = state::AppStateData::default();
    let nc = build_simulation_network_change(&data, "anthropic");
    assert_eq!(nc.old_ip.as_deref(), Some("185.212.102.40"));
    assert_eq!(nc.old_country.as_deref(), Some("NL"));
    assert_eq!(nc.new_ip.as_deref(), Some("185.220.101.5"));
    assert_eq!(nc.new_country.as_deref(), Some("TR"));

    data.ip_history.insert(
        "anthropic".to_string(),
        vec![state::IpHistoryEntry::new(
            "45.83.220.10".to_string(),
            "DE".to_string(),
            Some(24940),
            1,
        )],
    );
    let nc_hist = build_simulation_network_change(&data, "anthropic");
    assert_eq!(nc_hist.old_ip.as_deref(), Some("45.83.220.10"));
    assert_eq!(nc_hist.old_country.as_deref(), Some("DE"));

    data.pinned_ip = Some("91.199.10.20".to_string());
    let nc_pinned = build_simulation_network_change(&data, "anthropic");
    assert_eq!(nc_pinned.old_ip.as_deref(), Some("91.199.10.20"));
    assert_eq!(nc_pinned.old_country.as_deref(), Some("DE"));
}

#[test]
fn simulation_gate_reason_and_pause_mode_serde_work() {
    let data = state::AppStateData::default();
    let nc = build_simulation_network_change(&data, "anthropic");
    let sim_reason = proxy::hold_queue::build_gate_reason(None, Some(&nc), true);
    assert!(!sim_reason.trim().is_empty());
    assert!(sim_reason.contains("185.212.102.40"));
    assert!(sim_reason.contains("185.220.101.5"));

    let parsed: proxy::guard::PauseMode =
        serde_json::from_str("\"until_network_change\"").expect("parse PauseMode");
    assert_eq!(parsed, proxy::guard::PauseMode::UntilNetworkChange);
}

#[tokio::test]
async fn resolve_interception_single_provider_allow_persists_exception_and_keeps_unrelated_block() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("state.json");
    let state = state::AppState::load_or_default(path.clone());
    state.block_provider("anthropic").await.unwrap();
    state.block_provider("openai").await.unwrap();

    let auditor = auditor::Auditor::new().unwrap();
    let tel = auditor::NetworkTelemetry {
        ip: "5.5.5.5".to_string(),
        country_code: "RU".to_string(),
        hostname: None,
        asn: Some(1),
        org: None,
        isp: None,
        timezone: None,
        resolved_at: crate::auditor::network::current_timestamp(),
    };
    auditor.resolver.set_cached(tel).await;

    let hq = Arc::new(proxy::HoldQueue::new());
    let server = Arc::new(
        proxy::ProxyServer::bind_ephemeral(auditor.clone(), state.clone(), hq, None)
            .await
            .unwrap(),
    );
    let pm = proxy::ProxyManager::from_server(server);
    pm.guard.sync_gates_with_state(&state).await;
    let rx = pm
        .hold_queue
        .register("hold-1".to_string(), "anthropic")
        .await;

    // Default AllowSession (persist_exception = false): ephemeral session only, never writes trusted_exceptions.
    resolve_interception_core(
        "hold-1",
        proxy::InterceptionAction::AllowSession,
        "anthropic",
        Some("provider"),
        &pm,
        &state,
        &auditor,
    )
    .await
    .unwrap();
    assert!(
        !state
            .is_ip_trusted_for_provider("anthropic", "5.5.5.5")
            .await
    );

    // Explicit persist_exception = true writes trusted_exceptions.
    let rx2 = pm
        .hold_queue
        .register("hold-2".to_string(), "anthropic")
        .await;
    resolve_interception_core_with(
        "hold-2",
        proxy::InterceptionAction::AllowSession,
        "anthropic",
        Some("provider"),
        true,
        &pm,
        &state,
        &auditor,
    )
    .await
    .unwrap();
    assert_eq!(rx2.await.unwrap(), proxy::HoldResolution::Allow);

    assert_eq!(rx.await.unwrap(), proxy::HoldResolution::Allow);
    assert!(!state.is_provider_blocked("anthropic").await);
    assert!(
        state
            .is_ip_trusted_for_provider("anthropic", "5.5.5.5")
            .await
    );
    assert_eq!(
        pm.guard.gate_for(auditor::ProviderId::Anthropic),
        proxy::Gate::Open
    );
    // Unrelated openai remains blocked and un-excepted.
    assert!(state.is_provider_blocked("openai").await);
    assert!(!state.is_ip_trusted_for_provider("openai", "5.5.5.5").await);
    assert_eq!(
        pm.guard.gate_for(auditor::ProviderId::Openai),
        proxy::Gate::Blocked
    );

    // Reloading clears session_allowed but keeps trusted_exceptions.
    drop(state);
    let reloaded = state::AppState::load_or_default(path);
    assert!(!reloaded.is_provider_session_allowed("anthropic").await);
    assert!(
        reloaded
            .is_ip_trusted_for_provider("anthropic", "5.5.5.5")
            .await
    );
}

#[tokio::test]
async fn resolve_interception_network_block_skips_disabled_and_routed_providers() {
    let state = state::AppState::new_in_memory();
    state
        .set_provider_monitoring("gemini", false)
        .await
        .unwrap();
    let route = crate::routing::parse_route_key("socks5://1.2.3.4:1080#nl", 1).unwrap();
    let route_id = state.upsert_route(route).await.unwrap();
    state
        .bind_provider_route("openai", Some(&route_id))
        .await
        .unwrap();

    let auditor = auditor::Auditor::new().unwrap();
    let hq = std::sync::Arc::new(proxy::HoldQueue::new());
    let server = std::sync::Arc::new(
        proxy::ProxyServer::bind_ephemeral(auditor.clone(), state.clone(), hq, None)
            .await
            .unwrap(),
    );
    let pm = proxy::ProxyManager::from_server(server);
    let _rx = pm
        .hold_queue
        .register("net-1".to_string(), proxy::ALL_PROVIDERS)
        .await;

    resolve_interception_core(
        "net-1",
        proxy::InterceptionAction::BlockUntilNetworkChange,
        proxy::ALL_PROVIDERS,
        Some("network"),
        &pm,
        &state,
        &auditor,
    )
    .await
    .unwrap();

    // Only enabled unrouted provider `anthropic` was blocked; disabled `gemini` & routed `openai` stay open.
    assert!(state.is_provider_blocked("anthropic").await);
    assert!(!state.is_provider_blocked("openai").await);
    assert!(!state.is_provider_blocked("gemini").await);
    assert_eq!(
        pm.guard.gate_for(auditor::ProviderId::Anthropic),
        proxy::Gate::Blocked
    );
    assert_eq!(
        pm.guard.gate_for(auditor::ProviderId::Openai),
        proxy::Gate::Open
    );
    assert_eq!(
        pm.guard.gate_for(auditor::ProviderId::Gemini),
        proxy::Gate::Open
    );
}

#[tokio::test]
async fn toggle_or_clear_stop_unblocks_automatic_pause_without_engaging_manual_killswitch() {
    let state = state::AppState::new_in_memory();
    state.block_provider("anthropic").await.unwrap();
    let auditor = auditor::Auditor::new().unwrap();
    let hq = std::sync::Arc::new(proxy::HoldQueue::new());
    let server = std::sync::Arc::new(
        proxy::ProxyServer::bind_ephemeral(auditor, state.clone(), hq, None)
            .await
            .unwrap(),
    );
    server.guard.sync_gates_with_state(&state).await;
    assert!(!server.guard.is_manual_killswitch());
    assert!(server.guard.any_provider_gate_closed());
    assert_eq!(
        server.guard.gate_for(auditor::ProviderId::Anthropic),
        proxy::Gate::Blocked
    );

    let (now_manual, should_emit_changed) =
        toggle_or_clear_stop_core(None, &server.guard, &state).await;
    assert!(
        !now_manual,
        "clearing automatic provider blocks must NOT engage manual_killswitch"
    );
    assert!(should_emit_changed);
    assert!(!server.guard.is_manual_killswitch());
    assert!(!server.guard.any_provider_gate_closed());
    assert!(state.get_data().await.blocked_providers.is_empty());
}

#[tokio::test]
async fn resolve_interception_superseded_block_and_open_guide_are_noops_and_never_reblock() {
    let state = state::AppState::new_in_memory();
    let auditor = auditor::Auditor::new().unwrap();
    let hq = Arc::new(proxy::HoldQueue::new());
    let server = Arc::new(
        proxy::ProxyServer::bind_ephemeral(auditor.clone(), state.clone(), hq, None)
            .await
            .unwrap(),
    );
    let pm = proxy::ProxyManager::from_server(server);

    // Provider hold superseded by network recovery must NOT re-block on OpenGuideAndBlock.
    let _rx_prov = pm
        .hold_queue
        .register("hold-prov-1".to_string(), "anthropic")
        .await;
    pm.hold_queue.cancel_all_superseded().await;

    let out_guide = resolve_interception_core(
        "hold-prov-1",
        proxy::InterceptionAction::OpenGuideAndBlock,
        "anthropic",
        Some("provider"),
        &pm,
        &state,
        &auditor,
    )
    .await
    .unwrap();
    assert!(!out_guide.applied);
    assert!(!out_guide.open_guide);
    assert!(!state.is_provider_blocked("anthropic").await);
    assert_eq!(
        pm.guard.gate_for(auditor::ProviderId::Anthropic),
        proxy::Gate::Open
    );

    // Explicit BlockUntilNetworkChange when browser closed socket (!exact_match && adopted_pending.is_none())
    // MUST still pause and block `provider` + bind paused_ip from alert telemetry / observed_ip.
    pm.guard.seed_observed_ip_if_none("77.88.55.1").await;
    let out_block = resolve_interception_core(
        "hold-closed-socket",
        proxy::InterceptionAction::BlockUntilNetworkChange,
        "anthropic",
        Some("provider"),
        &pm,
        &state,
        &auditor,
    )
    .await
    .unwrap();
    assert!(out_block.applied);
    assert!(
        out_block
            .pause_status
            .as_ref()
            .is_some_and(|s| s.mode == proxy::guard::PauseMode::UntilNetworkChange)
    );
    assert!(state.is_provider_blocked("anthropic").await);
    assert_eq!(
        pm.guard.gate_for(auditor::ProviderId::Anthropic),
        proxy::Gate::Blocked
    );
    assert_eq!(
        pm.guard.current_observed_ip().await.as_deref(),
        Some("77.88.55.1")
    );
    state.unblock_provider("anthropic").await.unwrap();
    pm.guard
        .clear_pause_on_network_change(Some(&state), false)
        .await;
    pm.guard.sync_gates_with_state(&state).await;

    // Active provider hold still blocks as expected.
    let rx_active = pm
        .hold_queue
        .register("hold-active-1".to_string(), "anthropic")
        .await;
    let out_active = resolve_interception_core(
        "hold-active-1",
        proxy::InterceptionAction::BlockUntilNetworkChange,
        "anthropic",
        Some("provider"),
        &pm,
        &state,
        &auditor,
    )
    .await
    .unwrap();
    assert!(out_active.applied);
    assert_eq!(rx_active.await.unwrap(), proxy::HoldResolution::Block);
    assert!(state.is_provider_blocked("anthropic").await);
    assert_eq!(
        pm.guard.gate_for(auditor::ProviderId::Anthropic),
        proxy::Gate::Blocked
    );
}

#[tokio::test]
async fn b1b_2_stale_id_block_until_network_change_adopts_active_pending_without_slow_audit() {
    let state = state::AppState::new_in_memory();
    let auditor = auditor::Auditor::new().unwrap();
    let hq = Arc::new(proxy::HoldQueue::new());
    let server = Arc::new(
        proxy::ProxyServer::bind_ephemeral(auditor.clone(), state.clone(), hq, None)
            .await
            .unwrap(),
    );
    let pm = proxy::ProxyManager::from_server(server);

    // Active alert rotated to "new-net-2", while UI still sends stale "old-net-1".
    let rx_new = pm
        .hold_queue
        .register("new-net-2".to_string(), proxy::ALL_PROVIDERS)
        .await;
    pm.hold_queue.set_alert(proxy::RiskInterceptPayload {
        id: "new-net-2".to_string(),
        provider: auditor::ProviderId::Anthropic,
        host: "Смена сети · все ИИ-сервисы".to_string(),
        report: None,
        ttl_seconds: proxy::hold_queue::DEFAULT_HOLD_TTL_SECS,
        scope: "network".to_string(),
        network_change: None,
        is_simulation: false,
        detected_at_ms: 1,
        phase: proxy::hold_queue::PHASE_DETECTING.to_string(),
        gate_reason: Some("Проверка сети".to_string()),
        checkout_risk: None,
        affected_providers: Vec::new(),
    });

    let out = resolve_interception_core(
        "old-net-1",
        proxy::InterceptionAction::BlockUntilNetworkChange,
        proxy::ALL_PROVIDERS,
        Some("network"),
        &pm,
        &state,
        &auditor,
    )
    .await
    .unwrap();
    assert!(out.applied);
    assert!(
        out.pause_status
            .as_ref()
            .is_some_and(|s| s.mode == proxy::guard::PauseMode::UntilNetworkChange)
    );
    assert_eq!(rx_new.await.unwrap(), proxy::HoldResolution::Block);
    assert_eq!(
        pm.guard.pause_mode(),
        proxy::guard::PauseMode::UntilNetworkChange
    );
    assert!(state.is_provider_blocked("anthropic").await);
}

#[tokio::test]
async fn resolve_interception_applies_to_all_coalesced_affected_providers() {
    let state = state::AppState::new_in_memory();
    let auditor = auditor::Auditor::new().unwrap();
    let hq = Arc::new(proxy::HoldQueue::new());
    let server = Arc::new(
        proxy::ProxyServer::bind_ephemeral(auditor.clone(), state.clone(), hq, None)
            .await
            .unwrap(),
    );
    let pm = proxy::ProxyManager::from_server(server);
    let rx_block = pm
        .hold_queue
        .register("coal-block".to_string(), "openai")
        .await;
    pm.hold_queue.set_alert(proxy::RiskInterceptPayload {
        id: "coal-block".to_string(),
        provider: auditor::ProviderId::Openai,
        host: "api.openai.com:443".to_string(),
        report: None,
        ttl_seconds: proxy::hold_queue::DEFAULT_HOLD_TTL_SECS,
        scope: "provider".to_string(),
        network_change: None,
        is_simulation: false,
        detected_at_ms: 1,
        phase: proxy::hold_queue::PHASE_READY.to_string(),
        gate_reason: Some("IP changed".to_string()),
        checkout_risk: None,
        affected_providers: vec![auditor::ProviderId::Openai, auditor::ProviderId::Anthropic],
    });

    let out_block = resolve_interception_core(
        "coal-block",
        proxy::InterceptionAction::BlockUntilNetworkChange,
        "openai",
        Some("provider"),
        &pm,
        &state,
        &auditor,
    )
    .await
    .unwrap();
    assert!(out_block.applied);
    assert_eq!(rx_block.await.unwrap(), proxy::HoldResolution::Block);
    assert!(state.is_provider_blocked("openai").await);
    assert!(state.is_provider_blocked("anthropic").await);

    let rx_allow = pm
        .hold_queue
        .register("coal-allow".to_string(), "openai")
        .await;
    pm.hold_queue.set_alert(proxy::RiskInterceptPayload {
        id: "coal-allow".to_string(),
        provider: auditor::ProviderId::Openai,
        host: "api.openai.com:443".to_string(),
        report: None,
        ttl_seconds: proxy::hold_queue::DEFAULT_HOLD_TTL_SECS,
        scope: "provider".to_string(),
        network_change: None,
        is_simulation: false,
        detected_at_ms: 2,
        phase: proxy::hold_queue::PHASE_READY.to_string(),
        gate_reason: Some("IP changed".to_string()),
        checkout_risk: None,
        affected_providers: vec![auditor::ProviderId::Openai, auditor::ProviderId::Anthropic],
    });

    let out_allow = resolve_interception_core(
        "coal-allow",
        proxy::InterceptionAction::AllowSession,
        "openai",
        Some("provider"),
        &pm,
        &state,
        &auditor,
    )
    .await
    .unwrap();
    assert!(out_allow.applied);
    assert_eq!(rx_allow.await.unwrap(), proxy::HoldResolution::Allow);
    assert!(state.is_provider_session_allowed("openai").await);
    assert!(state.is_provider_session_allowed("anthropic").await);
    assert!(!state.is_provider_blocked("openai").await);
    assert!(!state.is_provider_blocked("anthropic").await);
}

#[tokio::test]
async fn resolve_interception_allow_session_enforces_anthropic_cooldown_override_gate() {
    let state = state::AppState::new_in_memory();
    state.block_provider("anthropic").await.unwrap();
    state
        .start_ip_change_cooldown_with_reason(14_400, "unexpected_ip_change")
        .await
        .unwrap();

    let auditor = auditor::Auditor::new().unwrap();
    let tel = auditor::NetworkTelemetry {
        ip: "185.10.10.77".to_string(),
        country_code: "NL".to_string(),
        hostname: None,
        asn: Some(20473),
        org: None,
        isp: None,
        timezone: None,
        resolved_at: crate::auditor::network::current_timestamp(),
    };
    auditor.resolver.set_cached(tel).await;

    let hq = Arc::new(proxy::HoldQueue::new());
    let server = Arc::new(
        proxy::ProxyServer::bind_ephemeral(auditor.clone(), state.clone(), hq, None)
            .await
            .unwrap(),
    );
    let pm = proxy::ProxyManager::from_server(server);
    pm.guard.sync_gates_with_state(&state).await;

    let rx = pm
        .hold_queue
        .register("hold-cd-1".to_string(), "anthropic")
        .await;
    let err = resolve_interception_core_with_override(
        "hold-cd-1",
        proxy::InterceptionAction::AllowSession,
        "anthropic",
        Some("provider"),
        false,
        false,
        &pm,
        &state,
        &auditor,
    )
    .await
    .err()
    .expect("AllowSession during active cooldown without override must fail");
    let json: serde_json::Value = serde_json::from_str(
        err.message
            .strip_prefix(state::COOLDOWN_OVERRIDE_REQUIRED_PREFIX)
            .expect("expected COOLDOWN_OVERRIDE_REQUIRED message"),
    )
    .unwrap();
    assert_eq!(json["reason"], "unexpected_ip_change");
    assert!(json["remaining_secs"].as_u64().unwrap() > 0);
    assert!(state.is_provider_blocked("anthropic").await);

    // Explicit confirm_cooldown_override = true bypasses gate and allows session.
    let out = resolve_interception_core_with_override(
        "hold-cd-1",
        proxy::InterceptionAction::AllowSession,
        "anthropic",
        Some("provider"),
        false,
        true,
        &pm,
        &state,
        &auditor,
    )
    .await
    .unwrap();
    assert!(out.applied);
    assert_eq!(rx.await.unwrap(), proxy::HoldResolution::Allow);
    assert!(!state.is_provider_blocked("anthropic").await);
}

#[tokio::test]
async fn rc1b_stale_alert_block_until_network_change_with_empty_block_targets_still_pauses_and_seeds_ip()
 {
    let state = state::AppState::new_in_memory();
    for p in ["anthropic", "openai", "gemini", "antigravity"] {
        state.set_provider_monitoring(p, false).await.unwrap();
    }
    let auditor = auditor::Auditor::new().unwrap();
    let hq = Arc::new(proxy::HoldQueue::new());
    let server = Arc::new(
        proxy::ProxyServer::bind_ephemeral(auditor.clone(), state.clone(), hq, None)
            .await
            .unwrap(),
    );
    let pm = proxy::ProxyManager::from_server(server);

    // Active alert exists (so adopted_pending is Some), while block_targets resolves to empty.
    pm.hold_queue.set_alert(proxy::RiskInterceptPayload {
        id: "active-empty-targets".to_string(),
        provider: auditor::ProviderId::Anthropic,
        host: "Смена сети · все ИИ-сервисы".to_string(),
        report: None,
        ttl_seconds: proxy::hold_queue::DEFAULT_HOLD_TTL_SECS,
        scope: "network".to_string(),
        network_change: Some(proxy::hold_queue::NetworkChange {
            old_ip: Some("1.1.1.1".to_string()),
            old_country: Some("DE".to_string()),
            new_ip: Some("77.88.55.99".to_string()),
            new_country: Some("RU".to_string()),
        }),
        is_simulation: false,
        detected_at_ms: 1,
        phase: proxy::hold_queue::PHASE_READY.to_string(),
        gate_reason: Some("Проверка сети".to_string()),
        checkout_risk: None,
        affected_providers: Vec::new(),
    });

    let out = resolve_interception_core(
        "stale-id-999",
        proxy::InterceptionAction::BlockUntilNetworkChange,
        proxy::ALL_PROVIDERS,
        Some("network"),
        &pm,
        &state,
        &auditor,
    )
    .await
    .unwrap();

    assert!(out.applied);
    assert_eq!(
        pm.guard.pause_mode(),
        proxy::guard::PauseMode::UntilNetworkChange
    );
    assert!(
        out.pause_status
            .as_ref()
            .is_some_and(|s| s.mode == proxy::guard::PauseMode::UntilNetworkChange)
    );
    assert_eq!(
        pm.guard.current_observed_ip().await.as_deref(),
        Some("77.88.55.99")
    );
}
