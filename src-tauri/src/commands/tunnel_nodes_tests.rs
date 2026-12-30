//! Unit & integration tests for Layer 3 tunnel node selection, per-provider routing,
//! subscription source persistence/refresh, country inference, and ping SSRF/fail-closed guards.

use std::sync::{Arc, Mutex};

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use serde_json::json;
use tempfile::tempdir;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

use super::tunnel_nodes::{
    apply_refreshed_subscription_profile, infer_country_code, ping_tunnel_nodes_core,
    refresh_tunnel_subscription_core, set_provider_tunnel_node_core,
};
use super::{
    TunnelRuntime, build_tunnel_config, get_tunnel_status_core, import_tunnel_profile_core,
    select_tunnel_node_core, start_tunnel_core,
};
use crate::commands::routes::bind_provider_route_core;
use crate::proxy::NetworkGuard;
use crate::routing::DIRECT_ROUTE_ID;
use crate::state::{AppState, V50State};
use crate::tunnel::fakes::FakeTunnelBackend;
use crate::tunnel::{
    ClashApiClient, ParsedProxyNode, ParsedUpstreamProfile, PersistedTunnelProfile, ProxyProtocol,
    TunnelBackend, TunnelConfig, load_active_profile, save_active_profile,
};

async fn spawn_mock_clash_delay_server(secret: &str) -> (u16, Arc<Mutex<Vec<String>>>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let requests = Arc::new(Mutex::new(Vec::new()));
    let req_log = Arc::clone(&requests);
    let expected_auth = format!("Bearer {secret}");

    tokio::spawn(async move {
        while let Ok((mut stream, _)) = listener.accept().await {
            let req_log = Arc::clone(&req_log);
            let expected_auth = expected_auth.clone();
            tokio::spawn(async move {
                let mut buf = [0u8; 8192];
                let n = stream.read(&mut buf).await.unwrap_or(0);
                if n == 0 {
                    return;
                }
                let text = String::from_utf8_lossy(&buf[..n]);
                let mut lines = text.split("\r\n");
                let req_line = lines.next().unwrap_or("");
                let mut parts = req_line.split_whitespace();
                let method = parts.next().unwrap_or("").to_string();
                let target = parts.next().unwrap_or("").to_string();
                let has_auth = lines.any(|l| {
                    l.split_once(':').is_some_and(|(k, v)| {
                        k.eq_ignore_ascii_case("authorization") && v.trim() == expected_auth
                    })
                });
                if !has_auth {
                    let _ = stream
                        .write_all(b"HTTP/1.1 401 Unauthorized\r\nContent-Length: 0\r\n\r\n")
                        .await;
                    return;
                }
                req_log.lock().unwrap().push(format!("{method} {target}"));
                let (status, body) = if method == "GET" && target.contains("/delay?") {
                    if target.contains("FI") {
                        ("200 OK", r#"{"delay":145}"#.to_string())
                    } else {
                        ("200 OK", r#"{"delay":42}"#.to_string())
                    }
                } else if method == "PUT" {
                    ("204 No Content", String::new())
                } else {
                    ("200 OK", "{}".to_string())
                };
                let resp = format!(
                    "HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = stream.write_all(resp.as_bytes()).await;
            });
        }
    });

    (port, requests)
}

#[test]
fn v50_and_persisted_profile_backward_compat_and_source_url_redaction() {
    let dir = tempdir().unwrap();
    let legacy_v50: V50State = serde_json::from_str("{}").unwrap();
    assert_eq!(legacy_v50.selected_tunnel_node, None);
    assert!(legacy_v50.provider_tunnel_nodes.is_empty());

    let legacy_profile_path = dir.path().join("active_profile.json");
    std::fs::write(
        &legacy_profile_path,
        r#"{"id":"old-1","name":"Legacy","nodes":[{"name":"NL-1","protocol":"vless","server":"185.10.10.1","port":443,"uuid":null,"password":null,"username":null,"method":null,"alter_id":null,"flow":null,"transport":"tcp","security":"none","sni":null,"alpn":[],"fingerprint":null,"allow_insecure":false,"ws_path":null,"ws_host":null,"ws_headers":{},"grpc_service_name":null,"h2_path":null,"h2_hosts":[],"xhttp":null,"reality":null,"fragment":null,"outline_prefix":null,"udp":true,"obfs":null,"obfs_password":null,"up_mbps":null,"down_mbps":null,"congestion_control":null,"udp_relay_mode":null,"private_key":null,"peer_public_key":null,"preshared_key":null,"amnezia_wg":null,"zastava_route":null}]}"#,
    )
    .unwrap();
    let loaded_legacy = load_active_profile(dir.path(), Some("old-1"))
        .unwrap()
        .unwrap();
    assert_eq!(loaded_legacy.source_url, None);

    let secret_url = "https://sub.example.com/feed?token=TOP_SECRET_SUB_123";
    let with_url = PersistedTunnelProfile {
        id: "new-1".to_string(),
        name: "WithSub".to_string(),
        nodes: vec![ParsedProxyNode::new(
            "🇳🇱 NL-Core",
            ProxyProtocol::Vless,
            "185.10.10.2",
            443,
        )],
        source_url: Some(secret_url.to_string()),
    };
    let dbg = format!("{with_url:?}");
    assert!(!dbg.contains("TOP_SECRET_SUB_123"));
    assert!(dbg.contains("source_url_present: true"));

    save_active_profile(dir.path(), &with_url).unwrap();
    let roundtrip = load_active_profile(dir.path(), Some("new-1"))
        .unwrap()
        .unwrap();
    assert_eq!(roundtrip.source_url.as_deref(), Some(secret_url));
}

#[test]
fn country_code_inference_handles_flags_tokens_and_avoids_false_positives() {
    assert_eq!(infer_country_code("🇳🇱 NL-Amsterdam").as_deref(), Some("NL"));
    assert_eq!(infer_country_code("🇩🇪 Frankfurt #2").as_deref(), Some("DE"));
    assert_eq!(infer_country_code("UK-London-Fast").as_deref(), Some("GB"));
    assert_eq!(infer_country_code("FI-XHTTP-Backup").as_deref(), Some("FI"));
    assert_eq!(infer_country_code("AI-Cloud-Node"), None);
    assert_eq!(infer_country_code("test-it-node"), None);
}

#[tokio::test]
async fn source_url_present_flag_never_leaks_secret_url_in_dto() {
    let dir = tempdir().unwrap();
    let state = AppState::new_in_memory();
    let runtime = TunnelRuntime::with_backend(Arc::new(FakeTunnelBackend::new()))
        .with_runtime_dir(dir.path().to_path_buf());

    // Inline key has source_url_present == false
    import_tunnel_profile_core(
        "vless://11111111-2222-3333-4444-555555555555@185.10.10.1:443?security=reality&pbk=PBK#NL-1".to_string(),
        &state,
        &runtime,
    )
    .await
    .unwrap();
    let st_inline = get_tunnel_status_core(&state, None, &runtime)
        .await
        .unwrap();
    assert!(!st_inline.source_url_present);

    // Simulate zastava:// key with unreachable valid public sub_url + inline fallback node
    let zkey_json = json!({
        "v": 2,
        "id": "z-sub-leak-test",
        "label": "NL Sub",
        "sub_url": "https://sub.invalid/feed/SECRET_TOKEN_XYZ_999",
        "entry": [{"proto": "https", "host": "185.10.10.2", "port": 443, "username": "u", "password": "p"}]
    });
    let zuri = format!(
        "zastava://{}",
        URL_SAFE_NO_PAD.encode(zkey_json.to_string().as_bytes())
    );
    import_tunnel_profile_core(zuri, &state, &runtime)
        .await
        .unwrap();
    let st_sub = get_tunnel_status_core(&state, None, &runtime)
        .await
        .unwrap();
    assert!(st_sub.source_url_present);
    let serialized = serde_json::to_string(&st_sub).unwrap();
    assert!(!serialized.contains("SECRET_TOKEN_XYZ_999"));
    assert!(!format!("{st_sub:?}").contains("SECRET_TOKEN_XYZ_999"));
}

#[tokio::test]
async fn select_node_and_provider_node_work_stopped_and_running() {
    let _global_tunnel_guard = crate::tunnel::profile_store::tunnel_global_test_lock()
        .lock()
        .await;
    let _reset_globals = crate::tunnel::profile_store::TunnelGlobalsResetGuard;
    let secret = "w1b-test-sec";
    let (port, reqs) = spawn_mock_clash_delay_server(secret).await;
    let client = ClashApiClient::from_loopback_port(port, secret).unwrap();
    let fake = Arc::new(FakeTunnelBackend::new().with_clash_api(client));
    let runtime = TunnelRuntime::with_backend(fake.clone());
    let state = AppState::new_in_memory();

    import_tunnel_profile_core(
        "vless://11111111-2222-3333-4444-555555555555@185.10.10.1:443?type=tcp&security=reality&pbk=PBK#🇳🇱 NL-Primary\nvless://22222222-3333-3333-4444-666666666666@185.10.10.2:443?type=xhttp&security=tls#🇩🇪 DE-Backup".to_string(),
        &state,
        &runtime,
    )
    .await
    .unwrap();

    // Stopped status includes rich nodes list
    let stopped_st = get_tunnel_status_core(&state, None, &runtime)
        .await
        .unwrap();
    assert_eq!(stopped_st.state, "stopped");
    assert_eq!(stopped_st.nodes.len(), 2);
    assert_eq!(stopped_st.nodes[0].country_code.as_deref(), Some("NL"));
    assert_eq!(stopped_st.nodes[1].country_code.as_deref(), Some("DE"));
    assert!(stopped_st.nodes[1].is_backup);

    // Pre-connect node selection while stopped
    let pre_sel = select_tunnel_node_core("🇩🇪 DE-Backup", &state, None, &runtime)
        .await
        .unwrap();
    assert_eq!(pre_sel.active_node.as_deref(), Some("🇩🇪 DE-Backup"));
    assert_eq!(
        state.get_data().await.v50.selected_tunnel_node.as_deref(),
        Some("🇩🇪 DE-Backup")
    );

    // Provider node validation & pre-connect setting
    assert!(
        set_provider_tunnel_node_core(
            "unknown_ai".to_string(),
            Some("🇩🇪 DE-Backup".to_string()),
            &state,
            None,
            &runtime,
        )
        .await
        .is_err()
    );
    assert!(
        set_provider_tunnel_node_core(
            "anthropic".to_string(),
            Some("Missing-Node".to_string()),
            &state,
            None,
            &runtime,
        )
        .await
        .is_err()
    );
    let prov_pre = set_provider_tunnel_node_core(
        "anthropic".to_string(),
        Some("🇳🇱 NL-Primary".to_string()),
        &state,
        None,
        &runtime,
    )
    .await
    .unwrap();
    assert_eq!(
        prov_pre.provider_nodes.get("anthropic").map(String::as_str),
        Some("🇳🇱 NL-Primary")
    );

    let cfg = build_tunnel_config(&state, None, &runtime).await;
    assert_eq!(cfg.selected_node.as_deref(), Some("🇩🇪 DE-Backup"));
    assert_eq!(
        cfg.provider_nodes.get("anthropic").map(String::as_str),
        Some("🇳🇱 NL-Primary")
    );

    // Starting tunnel honors pre-selected node
    let running = start_tunnel_core(&state, None, &runtime).await.unwrap();
    assert_eq!(running.state, "running");
    assert_eq!(running.active_node.as_deref(), Some("🇩🇪 DE-Backup"));

    // Hot-switching provider node while running does not overwrite active_node
    let prov_run = set_provider_tunnel_node_core(
        "openai".to_string(),
        Some("🇳🇱 NL-Primary".to_string()),
        &state,
        None,
        &runtime,
    )
    .await
    .unwrap();
    assert_eq!(prov_run.active_node.as_deref(), Some("🇩🇪 DE-Backup"));

    // Clearing provider node switches ZASTAVA_<PROVIDER> back to ZASTAVA_PROXY
    let prov_clr =
        set_provider_tunnel_node_core("openai".to_string(), None, &state, None, &runtime)
            .await
            .unwrap();
    assert!(!prov_clr.provider_nodes.contains_key("openai"));

    // Hot-switching main node while running updates both Clash API & v50.selected_tunnel_node
    let main_run = select_tunnel_node_core("🇳🇱 NL-Primary", &state, None, &runtime)
        .await
        .unwrap();
    assert_eq!(main_run.active_node.as_deref(), Some("🇳🇱 NL-Primary"));
    assert_eq!(
        state.get_data().await.v50.selected_tunnel_node.as_deref(),
        Some("🇳🇱 NL-Primary")
    );

    let recorded = reqs.lock().unwrap().clone();
    assert!(recorded.iter().any(|r| r == "PUT /proxies/ZASTAVA_OPENAI"));
    assert!(recorded.iter().any(|r| r == "PUT /proxies/ZASTAVA_PROXY"));
}

#[tokio::test]
async fn ping_tunnel_nodes_enforces_fail_closed_ssrf_and_clash_delay() {
    let secret = "ping-sec";
    let (port, reqs) = spawn_mock_clash_delay_server(secret).await;
    let client = ClashApiClient::from_loopback_port(port, secret).unwrap();
    let fake = Arc::new(FakeTunnelBackend::new().with_clash_api(client));
    let runtime = TunnelRuntime::with_backend(fake.clone());
    let state = AppState::new_in_memory();
    let guard = NetworkGuard::new();

    // Load profile with one public node and one private/loopback IP node (simulating legacy profile)
    *runtime.active_profile.write().await = Some(super::ActiveTunnelProfile {
        id: "ping-prof".to_string(),
        name: "PingProf".to_string(),
        nodes: vec![
            ParsedProxyNode::new("NL-Public", ProxyProtocol::Vless, "185.10.10.1", 443),
            ParsedProxyNode::new("SSRF-Local", ProxyProtocol::Vless, "127.0.0.1", 8080),
            ParsedProxyNode::new("FI-Public", ProxyProtocol::Vless, "185.10.10.2", 443),
        ],
        source_url: None,
    });

    // 1. Fail-closed / killswitch blocks ping completely
    guard.set_manual_killswitch(true, &state).await;
    assert!(
        ping_tunnel_nodes_core(&state, Some(&guard), &runtime)
            .await
            .is_err()
    );
    guard.set_manual_killswitch(false, &state).await;

    // 2. Stopped SSRF guard rejects 127.0.0.1 without connecting
    *runtime.active_profile.write().await = Some(super::ActiveTunnelProfile {
        id: "ssrf-prof".to_string(),
        name: "SSRFProf".to_string(),
        nodes: vec![
            ParsedProxyNode::new("SSRF-Loopback", ProxyProtocol::Vless, "127.0.0.1", 8080),
            ParsedProxyNode::new("SSRF-Priv", ProxyProtocol::Vless, "10.0.0.5", 443),
            ParsedProxyNode::new("SSRF-Localhost", ProxyProtocol::Vless, "localhost", 443),
        ],
        source_url: None,
    });
    let ssrf_pings = ping_tunnel_nodes_core(&state, Some(&guard), &runtime)
        .await
        .unwrap();
    assert_eq!(ssrf_pings.len(), 3);
    for p in &ssrf_pings {
        assert!(!p.alive);
        assert_eq!(p.delay_ms, None);
        assert!(p.error.as_deref().unwrap_or("").contains("SSRF"));
    }

    // 3. Running mode queries Clash API /proxies/{name}/delay and caches results in status.nodes
    *runtime.active_profile.write().await = Some(super::ActiveTunnelProfile {
        id: "clash-prof".to_string(),
        name: "ClashProf".to_string(),
        nodes: vec![
            ParsedProxyNode::new("🇳🇱 NL-Node", ProxyProtocol::Vless, "185.10.10.1", 443),
            ParsedProxyNode::new("🇫🇮 FI-Node", ProxyProtocol::Vless, "185.10.10.2", 443),
        ],
        source_url: None,
    });
    state.write().await.v50.tunnel_profile_id = Some("clash-prof".to_string());
    fake.start(&TunnelConfig {
        nodes: vec![
            ParsedProxyNode::new("🇳🇱 NL-Node", ProxyProtocol::Vless, "185.10.10.1", 443),
            ParsedProxyNode::new("🇫🇮 FI-Node", ProxyProtocol::Vless, "185.10.10.2", 443),
        ],
        controller_port: port,
        controller_secret: secret.to_string(),
        ..TunnelConfig::default()
    })
    .await
    .unwrap();

    let clash_pings = ping_tunnel_nodes_core(&state, Some(&guard), &runtime)
        .await
        .unwrap();
    assert_eq!(clash_pings.len(), 2);
    assert_eq!(clash_pings[0].delay_ms, Some(42));
    assert!(clash_pings[0].alive);
    assert_eq!(clash_pings[1].delay_ms, Some(145));
    assert!(clash_pings[1].alive);

    let st = get_tunnel_status_core(&state, Some(&guard), &runtime)
        .await
        .unwrap();
    assert_eq!(st.nodes[0].delay_ms, Some(42));
    assert_eq!(st.nodes[0].alive, Some(true));
    assert_eq!(st.nodes[1].delay_ms, Some(145));
    assert!(
        reqs.lock()
            .unwrap()
            .iter()
            .any(|r| r.contains("/delay?timeout=2500"))
    );
}

#[tokio::test]
async fn refresh_subscription_preserves_valid_selection_and_reloads_when_running() {
    let _global_tunnel_guard = crate::tunnel::profile_store::tunnel_global_test_lock()
        .lock()
        .await;
    let _reset_globals = crate::tunnel::profile_store::TunnelGlobalsResetGuard;
    let dir = tempdir().unwrap();
    let fake = Arc::new(FakeTunnelBackend::new());
    let runtime =
        TunnelRuntime::with_backend(fake.clone()).with_runtime_dir(dir.path().to_path_buf());
    let state = AppState::new_in_memory();

    // Missing source_url returns clean error
    import_tunnel_profile_core(
        "vless://11111111-2222-3333-4444-555555555555@185.10.10.1:443?security=reality&pbk=PBK#NL-1".to_string(),
        &state,
        &runtime,
    )
    .await
    .unwrap();
    assert!(
        refresh_tunnel_subscription_core(&state, None, &runtime)
            .await
            .is_err()
    );

    // Select NL-1 & bind openai to Old-Node, start tunnel, then apply refreshed subscription
    select_tunnel_node_core("NL-1", &state, None, &runtime)
        .await
        .unwrap();
    start_tunnel_core(&state, None, &runtime).await.unwrap();
    state
        .write()
        .await
        .v50
        .provider_tunnel_nodes
        .insert("openai".to_string(), "Removed-Node".to_string());

    let fetched = ParsedUpstreamProfile {
        profile_name: Some("Refreshed Sub".to_string()),
        nodes: vec![
            ParsedProxyNode::new("NL-1", ProxyProtocol::Vless, "185.10.10.10", 443),
            ParsedProxyNode::new("DE-New", ProxyProtocol::Vless, "185.10.10.11", 443),
        ],
        source_url: Some("https://sub.example.com/refresh?tok=SECRET".to_string()),
        sub_url: None,
        pro_token: None,
        subscription_userinfo: None,
    };

    let dto = apply_refreshed_subscription_profile(
        fetched,
        "https://sub.example.com/refresh?tok=SECRET".to_string(),
        &state,
        None,
        &runtime,
    )
    .await
    .unwrap();

    assert!(dto.source_url_present);
    assert_eq!(dto.profile_name.as_deref(), Some("Refreshed Sub"));
    assert_eq!(dto.node_count, 2);
    // NL-1 preserved, Removed-Node evicted
    assert_eq!(
        state.get_data().await.v50.selected_tunnel_node.as_deref(),
        Some("NL-1")
    );
    assert!(!dto.provider_nodes.contains_key("openai"));
    assert_eq!(fake.call_log().await.reload_modes.len(), 1);
}

#[tokio::test]
async fn provider_route_and_tunnel_node_are_mutually_exclusive_and_sync_clash() {
    let _global_tunnel_guard = crate::tunnel::profile_store::tunnel_global_test_lock()
        .lock()
        .await;
    let _reset_globals = crate::tunnel::profile_store::TunnelGlobalsResetGuard;
    let secret = "mutex-sec";
    let (port, reqs) = spawn_mock_clash_delay_server(secret).await;
    let client = ClashApiClient::from_loopback_port(port, secret).unwrap();
    let fake = Arc::new(FakeTunnelBackend::new().with_clash_api(client));
    let runtime = TunnelRuntime::with_backend(fake.clone());
    let state = AppState::new_in_memory();
    let guard = NetworkGuard::new();

    import_tunnel_profile_core(
        "vless://11111111-2222-3333-4444-555555555555@185.10.10.1:443?type=tcp&security=reality&pbk=PBK#🇳🇱 NL-Primary".to_string(),
        &state,
        &runtime,
    )
    .await
    .unwrap();
    start_tunnel_core(&state, Some(&guard), &runtime)
        .await
        .unwrap();

    // 1. Set tunnel node for anthropic -> verify provider_tunnel_nodes set
    set_provider_tunnel_node_core(
        "anthropic".to_string(),
        Some("🇳🇱 NL-Primary".to_string()),
        &state,
        Some(&guard),
        &runtime,
    )
    .await
    .unwrap();
    assert_eq!(
        state
            .get_data()
            .await
            .v50
            .provider_tunnel_nodes
            .get("anthropic")
            .map(String::as_str),
        Some("🇳🇱 NL-Primary")
    );

    // 2. Invalid route_id fails BEFORE clearing v50.provider_tunnel_nodes
    assert!(
        bind_provider_route_core(
            "anthropic",
            Some("non-existent-route"),
            &state,
            &guard,
            &runtime
        )
        .await
        .is_err()
    );
    assert_eq!(
        state
            .get_data()
            .await
            .v50
            .provider_tunnel_nodes
            .get("anthropic")
            .map(String::as_str),
        Some("🇳🇱 NL-Primary")
    );

    // 3. Bind anthropic to DIRECT_ROUTE_ID -> atomically clears provider_tunnel_nodes & syncs Clash
    bind_provider_route_core("anthropic", Some(DIRECT_ROUTE_ID), &state, &guard, &runtime)
        .await
        .unwrap();
    let after_direct = state.get_data().await;
    assert_eq!(
        after_direct
            .provider_routes
            .get("anthropic")
            .map(String::as_str),
        Some(DIRECT_ROUTE_ID)
    );
    assert!(
        !after_direct
            .v50
            .provider_tunnel_nodes
            .contains_key("anthropic")
    );

    let cfg = build_tunnel_config(&state, Some(&guard), &runtime).await;
    assert_eq!(
        cfg.provider_routes.get("anthropic").map(String::as_str),
        Some(DIRECT_ROUTE_ID)
    );

    // 4. Setting tunnel node again atomically removes anthropic from provider_routes
    set_provider_tunnel_node_core(
        "anthropic".to_string(),
        Some("🇳🇱 NL-Primary".to_string()),
        &state,
        Some(&guard),
        &runtime,
    )
    .await
    .unwrap();
    let after_node = state.get_data().await;
    assert!(!after_node.provider_routes.contains_key("anthropic"));
    assert_eq!(
        after_node
            .v50
            .provider_tunnel_nodes
            .get("anthropic")
            .map(String::as_str),
        Some("🇳🇱 NL-Primary")
    );

    // 5. Unbinding provider route (None) clears tunnel node & hot-switches group to ZASTAVA_PROXY
    bind_provider_route_core("anthropic", None, &state, &guard, &runtime)
        .await
        .unwrap();
    let after_clear = state.get_data().await;
    assert!(!after_clear.provider_routes.contains_key("anthropic"));
    assert!(
        !after_clear
            .v50
            .provider_tunnel_nodes
            .contains_key("anthropic")
    );
    assert!(
        reqs.lock()
            .unwrap()
            .iter()
            .any(|r| r == "PUT /proxies/ZASTAVA_ANTHROPIC")
    );
}

#[tokio::test]
async fn refresh_tunnel_subscription_enforces_fail_closed_guard() {
    let fake = Arc::new(FakeTunnelBackend::new());
    let runtime = TunnelRuntime::with_backend(fake);
    let state = AppState::new_in_memory();
    let guard = NetworkGuard::new();

    *runtime.active_profile.write().await = Some(super::ActiveTunnelProfile {
        id: "fc-sub".to_string(),
        name: "SubProf".to_string(),
        nodes: vec![ParsedProxyNode::new(
            "NL-1",
            ProxyProtocol::Vless,
            "185.10.10.1",
            443,
        )],
        source_url: Some("https://sub.example.com/feed?tok=SECRET".to_string()),
    });

    guard.set_manual_killswitch(true, &state).await;
    let err = refresh_tunnel_subscription_core(&state, Some(&guard), &runtime)
        .await
        .unwrap_err();
    assert!(
        err.contains("Включён ручной Kill-Switch"),
        "expected localized fail-closed kill-switch error, got: {err}"
    );
    assert!(
        !err.contains("manual kill-switch is active"),
        "raw English leaked: {err}"
    );
}

#[tokio::test]
async fn ping_tunnel_nodes_allowed_during_cooldown_and_strict_pinning_but_blocked_on_killswitch() {
    let _global_tunnel_guard = crate::tunnel::profile_store::tunnel_global_test_lock()
        .lock()
        .await;
    let _reset_globals = crate::tunnel::profile_store::TunnelGlobalsResetGuard;
    let fake = Arc::new(FakeTunnelBackend::new());
    let runtime = TunnelRuntime::with_backend(fake);
    let state = AppState::new_in_memory();
    let guard = NetworkGuard::new();

    state.set_strict_pinning_enabled(true).await.unwrap();
    state.start_ip_change_cooldown(600).await.unwrap();

    // Active cooldown + strict pinning + fail_closed_active must NOT block node ping.
    crate::tunnel::profile_store::set_tunnel_fail_closed(true);
    let res = ping_tunnel_nodes_core(&state, Some(&guard), &runtime).await;
    assert!(
        res.is_ok(),
        "ping must succeed during cooldown/strict_pinning, got: {res:?}"
    );

    // Manual kill-switch MUST block node ping.
    guard.set_manual_killswitch(true, &state).await;
    let err = ping_tunnel_nodes_core(&state, Some(&guard), &runtime)
        .await
        .unwrap_err();
    assert!(
        err.contains("kill-switch"),
        "expected kill-switch error, got: {err}"
    );
}
