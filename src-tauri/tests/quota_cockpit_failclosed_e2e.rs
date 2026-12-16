//! Fail-closed network guard, blocked provider, missing route, and chained proxy E2E tests
//! for AI Quota & Account Cockpit (`F2`).

#[path = "quota_cockpit_e2e_support/mod.rs"]
mod support;

use support::{
    MockForwardProxy, MockHttpServer, acquire_sys_lock, activate_pro_in_state,
    bind_local_mock_route, make_cockpit_env,
};
use tempfile::TempDir;
use zastava_lib::commands::quota_cockpit::{
    get_quota_cockpit_snapshot_with_env, save_quota_api_key_in,
};
use zastava_lib::proxy::NetworkGuard;
use zastava_lib::state::AppState;
use zastava_lib::sysproxy::set_chained_proxy;

#[tokio::test]
async fn fail_closed_on_paused_gate_blocked_and_missing_route_makes_zero_http_requests() {
    let _sys_lock = acquire_sys_lock().await;
    let tmp = TempDir::new().unwrap();
    let state = AppState::load_or_default(tmp.path().join("state.json"));
    let guard = NetworkGuard::new();
    let now = 1_797_350_000u64;
    let srv = MockHttpServer::start(|path, _| match path {
        "/user/balance" => (
            200,
            r#"{"balance_infos":[{"currency":"USD","total_balance":"9.5"}]}"#.to_string(),
        ),
        "/api/v1/key" => (200, r#"{"data":{"limit_remaining":15.0}}"#.to_string()),
        _ => (200, r#"{"ok":true}"#.to_string()),
    });
    let proxy = MockForwardProxy::spawn(srv.addr).await;
    bind_local_mock_route(&state, "r-fc-mock", proxy.addr).await;
    {
        let mut w = state.write().await;
        activate_pro_in_state(&mut w, now);
    }
    save_quota_api_key_in(&state, tmp.path(), "deepseek", "sk-ds-fc-1", now)
        .await
        .unwrap();
    save_quota_api_key_in(&state, tmp.path(), "openrouter", "sk-or-fc-1", now)
        .await
        .unwrap();
    let env = make_cockpit_env(tmp.path(), &srv.base_url, vec![srv.base_url.clone()], now);
    // Warm cache when open
    let _ = get_quota_cockpit_snapshot_with_env(&state, Some(&guard), true, &env)
        .await
        .unwrap();
    let baseline_hits = srv.hit_count();
    assert!(baseline_hits >= 3);

    // 1. Gate::Blocked on antigravity -> 0 HTTP requests, network_paused=true, stale_offline
    let _ = state.block_provider("antigravity").await;
    guard.sync_gates_with_state(&state).await;
    let s_blocked = get_quota_cockpit_snapshot_with_env(&state, Some(&guard), true, &env)
        .await
        .unwrap();
    assert_eq!(srv.hit_count(), baseline_hits);
    assert!(s_blocked.network_paused);
    assert!(s_blocked.antigravity.health_probes.is_empty());
    assert_eq!(s_blocked.deepseek.status, "stale_offline");
    assert_eq!(s_blocked.openrouter.status, "stale_offline");

    // 2. is_paused() -> 0 HTTP requests
    guard.pause_until_network_change(&state, None).await;
    let s_paused = get_quota_cockpit_snapshot_with_env(&state, Some(&guard), true, &env)
        .await
        .unwrap();
    assert_eq!(srv.hit_count(), baseline_hits);
    assert!(s_paused.network_paused);

    // 3. RouteSelection::Missing -> 0 HTTP requests even when guard is Open and not paused
    let open_guard = NetworkGuard::new();
    {
        let mut w = state.write().await;
        w.blocked_providers.clear();
        w.default_route_id = Some("missing-route-id".to_string());
    }
    let s_missing = get_quota_cockpit_snapshot_with_env(&state, Some(&open_guard), true, &env)
        .await
        .unwrap();
    assert_eq!(srv.hit_count(), baseline_hits);
    assert!(s_missing.antigravity.health_probes.is_empty());
    assert_eq!(s_missing.deepseek.status, "stale_offline");
    assert_eq!(s_missing.openrouter.status, "stale_offline");
}

#[tokio::test]
async fn direct_with_chained_proxy_routes_api_balance_and_ag_probe_through_chained_proxy() {
    let _sys_lock = acquire_sys_lock().await;
    let tmp = TempDir::new().unwrap();
    let state = AppState::load_or_default(tmp.path().join("state.json"));
    let guard = NetworkGuard::new();
    let now = 1_797_350_000u64;

    let srv = MockHttpServer::start(|path, _| match path {
        "/user/balance" => (
            200,
            r#"{"balance_infos":[{"currency":"USD","total_balance":"33.25"}]}"#.to_string(),
        ),
        "/api/v1/key" => (200, r#"{"data":{"limit_remaining":21.5}}"#.to_string()),
        _ => (200, r#"{"ok":true}"#.to_string()),
    });
    let proxy = MockForwardProxy::spawn(srv.addr).await;
    set_chained_proxy(Some(proxy.http_url()));

    {
        let mut w = state.write().await;
        activate_pro_in_state(&mut w, now);
    }
    save_quota_api_key_in(&state, tmp.path(), "deepseek", "sk-ds-cp-1", now)
        .await
        .unwrap();
    save_quota_api_key_in(&state, tmp.path(), "openrouter", "sk-or-cp-1", now)
        .await
        .unwrap();
    let env = make_cockpit_env(tmp.path(), &srv.base_url, vec![srv.base_url.clone()], now);

    let snap = get_quota_cockpit_snapshot_with_env(&state, Some(&guard), true, &env)
        .await
        .unwrap();
    assert!(!snap.network_paused);
    assert_eq!(snap.antigravity.health_probes.len(), 1);
    assert!(snap.antigravity.health_probes[0].reachable);
    assert_eq!(snap.deepseek.balance_usd, Some(33.25));
    assert_eq!(snap.openrouter.limit_remaining_usd, Some(21.5));
    assert_eq!(
        proxy.hit_count(),
        3,
        "all 3 Direct requests must pass through chained_proxy"
    );
    assert_eq!(srv.hit_count(), 3);
}

#[tokio::test]
async fn direct_cold_start_without_chained_proxy_or_vpn_and_blocked_providers_makes_zero_http_requests()
 {
    let _sys_lock = acquire_sys_lock().await;
    let tmp = TempDir::new().unwrap();
    let state = AppState::load_or_default(tmp.path().join("state.json"));
    let guard = NetworkGuard::new();
    let now = 1_797_350_000u64;

    let srv = MockHttpServer::start(|_, _| (200, r#"{"ok":true}"#.to_string()));
    {
        let mut w = state.write().await;
        activate_pro_in_state(&mut w, now);
    }
    save_quota_api_key_in(&state, tmp.path(), "deepseek", "sk-ds-cold-1", now)
        .await
        .unwrap();
    save_quota_api_key_in(&state, tmp.path(), "openrouter", "sk-or-cold-1", now)
        .await
        .unwrap();
    let env = make_cockpit_env(tmp.path(), &srv.base_url, vec![srv.base_url.clone()], now);

    // 1. Direct cold start without chained_proxy and without VPN -> 0 HTTP calls
    let cold = get_quota_cockpit_snapshot_with_env(&state, Some(&guard), true, &env)
        .await
        .unwrap();
    assert_eq!(srv.hit_count(), 0);
    assert!(cold.antigravity.health_probes.is_empty());
    assert_eq!(cold.deepseek.status, "stale_offline");
    assert_eq!(cold.openrouter.status, "stale_offline");

    // 2. Direct cold start with !blocked_providers.is_empty() -> 0 HTTP calls and network_paused=true
    let _ = state.block_provider("openai").await;
    let blocked = get_quota_cockpit_snapshot_with_env(&state, Some(&guard), true, &env)
        .await
        .unwrap();
    assert_eq!(srv.hit_count(), 0);
    assert!(blocked.network_paused);
    assert!(!blocked.include_network);
    assert!(blocked.antigravity.health_probes.is_empty());
    assert_eq!(blocked.deepseek.status, "stale_offline");
    assert_eq!(blocked.openrouter.status, "stale_offline");
}
