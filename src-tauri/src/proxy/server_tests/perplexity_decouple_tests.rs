use std::sync::atomic::Ordering;

use super::f9_resilience_tests::{send_connect_head, spawn_key_proxy_env};
use crate::auditor::geo_matrix::ProviderId;
use crate::proxy::guard::Gate;

#[tokio::test]
#[allow(clippy::await_holding_lock)]
async fn perplexity_and_comet_bypass_anthropic_block_by_default_and_route_when_opted_in() {
    let _drift_lock = crate::proxy::domain_drift::DRIFT_TEST_LOCK
        .lock()
        .unwrap_or_else(|e| e.into_inner());
    crate::proxy::domain_drift::clear_for_test();
    crate::diagnostics::clear_for_test();

    let (state, server, route, key_attempts, srv_task) =
        spawn_key_proxy_env("perplexity-key").await;
    // Bind Anthropic to a dead route (accepts and drops immediately for instant cross-platform
    // failure instead of Windows ~2s loopback SYN-retry on unbound port 1) AND set Gate::Blocked.
    let dead_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let dead_port = dead_listener.local_addr().unwrap().port();
    let dead_task = tokio::spawn(async move {
        while let Ok((sock, _)) = dead_listener.accept().await {
            drop(sock);
        }
    });
    let dead_route =
        super::wake_retry_and_vpn_tests::socks5_route("dead-anthropic-route", dead_port);
    state.upsert_route(dead_route.clone()).await.unwrap();
    state
        .bind_provider_route("anthropic", Some(&dead_route.id))
        .await
        .unwrap();
    server.guard.set_gate_for_test(Gate::Blocked);
    assert_eq!(server.guard.gate_for(ProviderId::Anthropic), Gate::Blocked);

    // Scenario A (proxy_perplexity = false, default):
    // 1. PAC excludes perplexity.ai / pplx.ai while keeping claude.ai.
    let pac_off = server.build_pac_script().await;
    assert!(pac_off.contains("\"claude.ai\""));
    assert!(!pac_off.contains("\"perplexity.ai\""));
    assert!(!pac_off.contains("\"pplx.ai\""));

    // 2. CONNECT perplexity.ai / pplx.ai succeeds DIRECT without Anthropic 403/502 or drift spam.
    for host in ["perplexity.ai", "pplx.ai"] {
        let resp = send_connect_head(server.bound_addr, host).await;
        assert!(
            resp.contains("200 Connection Established"),
            "{host} must bypass Anthropic outage: {resp}"
        );
    }
    assert_eq!(server.direct_connects.load(Ordering::SeqCst), 2);
    assert_eq!(key_attempts.load(Ordering::SeqCst), 0);
    assert!(
        crate::proxy::domain_drift::recorded_unmapped_companion_domains().is_empty(),
        "perplexity.ai / pplx.ai must not pollute domain:drift when proxy_perplexity == false"
    );

    // 3. claude.ai still goes strictly through Anthropic's route and fails closed when down.
    let claude_resp = send_connect_head(server.bound_addr, "claude.ai").await;
    assert!(
        claude_resp.contains("403") || claude_resp.contains("502"),
        "claude.ai must still fail closed on missing Anthropic route: {claude_resp}"
    );

    // Scenario B (proxy_perplexity = true):
    // Rebind default route to the live SOCKS5 key and opt in to Perplexity proxying.
    state.bind_provider_route("anthropic", None).await.unwrap();
    state.set_default_route(Some(&route.id)).await.unwrap();
    state.set_proxy_perplexity(true).await.unwrap();

    let pac_on = server.build_pac_script().await;
    assert!(pac_on.contains("\"perplexity.ai\""));
    assert!(pac_on.contains("\"pplx.ai\""));

    let on_resp = send_connect_head(server.bound_addr, "perplexity.ai").await;
    assert!(
        on_resp.contains("200 Connection Established"),
        "got: {on_resp}"
    );
    assert_eq!(server.direct_connects.load(Ordering::SeqCst), 2);
    assert!(key_attempts.load(Ordering::SeqCst) >= 1);

    // Scenario C: Comet browser policy target (`ai.perplexity.comet`) remains preserved.
    assert!(
        crate::sysproxy::browser_policies::CHROMIUM_BROWSERS
            .iter()
            .any(|b| b.id == "ai.perplexity.comet"),
        "ai.perplexity.comet must stay managed by Chromium PAC policies"
    );
    assert!(
        crate::sysproxy::browser_policies::MACOS_CHROMIUM_DOMAIN_NAMES
            .contains(&"ai.perplexity.comet"),
        "ai.perplexity.comet must stay in macOS Chromium policy domains"
    );

    crate::proxy::domain_drift::clear_for_test();
    dead_task.abort();
    srv_task.abort();
}

#[tokio::test]
async fn creator_preset_and_custom_ai_domains_bypass_openai_gate_block_and_only_stop_on_killswitch() {
    let (state, server, route, key_attempts, srv_task) =
        spawn_key_proxy_env("creator-key").await;
    state
        .add_custom_ai_domain("studio-llm.example.org".to_string())
        .await
        .unwrap();
    state.set_creator_preset_enabled(true).await.unwrap();

    // OpenAI & Anthropic gates are Blocked ("network changed"), yet manual_killswitch is OFF.
    server.guard.set_gate_for_test(Gate::Blocked);
    assert_eq!(server.guard.gate_for(ProviderId::Openai), Gate::Blocked);
    assert_eq!(server.guard.gate_for(ProviderId::Anthropic), Gate::Blocked);

    // 1. Direct mode ("Через ваш VPN", no active route): midjourney.com, suno.com, and
    //    custom studio-llm.example.org must NOT be blocked by OpenAI/Anthropic Gate::Blocked.
    for host in ["midjourney.com", "suno.com", "studio-llm.example.org"] {
        let resp = send_connect_head(server.bound_addr, host).await;
        assert!(
            resp.contains("200 Connection Established"),
            "{host} must bypass OpenAI Gate::Blocked in Direct mode: {resp}"
        );
    }
    assert_eq!(server.direct_connects.load(Ordering::SeqCst), 3);

    // 2. With an active Zastava route: they route through the active key even while Gate::Blocked.
    state.set_default_route(Some(&route.id)).await.unwrap();
    for host in ["midjourney.com", "studio-llm.example.org"] {
        let resp = send_connect_head(server.bound_addr, host).await;
        assert!(
            resp.contains("200 Connection Established"),
            "{host} must succeed via active_route despite Gate::Blocked: {resp}"
        );
    }
    assert!(key_attempts.load(Ordering::SeqCst) >= 2);

    // 3. Explicit manual kill-switch MUST block creator & custom domains with 403.
    server.guard.set_manual_killswitch(true, &state).await;
    for host in ["midjourney.com", "studio-llm.example.org"] {
        let resp = send_connect_head(server.bound_addr, host).await;
        assert!(
            resp.contains("403"),
            "{host} must be blocked by manual killswitch: {resp}"
        );
    }

    srv_task.abort();
}
