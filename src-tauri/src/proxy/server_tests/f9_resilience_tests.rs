use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

use super::super::tunnel_relay::pump_with_drains;
use super::super::*;
use super::coverage_and_holds_tests::offline_test_auditor;
use super::wake_retry_and_vpn_tests::{socks5_route, spawn_flaky_socks5_server};
use crate::auditor::geo_matrix::ProviderId;
use crate::auditor::network::NetworkTelemetry;
use crate::auditor::seams::fakes::{FakeDns, FakeProbe, FakeSystem, FakeUdp};
use crate::auditor::seams::{HttpProbeOutcome, LookupOutcome};
use crate::auditor::{AuditEnv, AuditProtectionFlags, Auditor};
use crate::proxy::guard::Gate;
use crate::proxy::hold_queue::{HoldQueue, HoldResolution};
use crate::proxy::upstream::UpstreamStream;
use crate::routing::{DIRECT_ROUTE_ID, RouteSelection, select_any_active_route};
use crate::state::{AppState, KNOWN_PROVIDERS};

async fn tcp_pair() -> (TcpStream, TcpStream) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let c = TcpStream::connect(addr);
    let a = listener.accept();
    let (c_res, a_res) = tokio::join!(c, a);
    (c_res.unwrap(), a_res.unwrap().0)
}

#[tokio::test]
async fn tunnel_relay_asymmetric_half_close_preserves_slow_server_and_drains_client_close() {
    assert_eq!(HALF_CLOSE_DRAIN_TIMEOUT, Duration::from_secs(45));
    assert_eq!(HALF_CLOSE_SERVER_DRAIN_TIMEOUT, Duration::from_secs(300));

    let guard = Arc::new(NetworkGuard::new());
    let client_drain = Duration::from_millis(120);
    let server_drain = Duration::from_secs(2);

    // 1. Client shuts down write side (`c2t.done && !t2c.done`); server thinks for 350ms (>120ms).
    let (mut client_app, mut relay_client) = tcp_pair().await;
    let (relay_target_tcp, mut server_app) = tcp_pair().await;
    let mut relay_target = UpstreamStream::Plain(relay_target_tcp);
    let g1 = Arc::clone(&guard);
    let relay_task = tokio::spawn(async move {
        pump_with_drains(
            &mut relay_client,
            &mut relay_target,
            &g1,
            TunnelPolicy::KillSwitchOnly,
            None,
            None,
            client_drain,
            server_drain,
        )
        .await
    });

    client_app.write_all(b"PROMPT").await.unwrap();
    client_app.shutdown().await.unwrap();

    let mut req = [0u8; 6];
    server_app.read_exact(&mut req).await.unwrap();
    assert_eq!(&req, b"PROMPT");
    tokio::time::sleep(Duration::from_millis(350)).await;
    server_app.write_all(b"THINKING_ANSWER").await.unwrap();
    server_app.shutdown().await.unwrap();

    let mut resp = Vec::new();
    tokio::time::timeout(Duration::from_secs(2), client_app.read_to_end(&mut resp))
        .await
        .expect("slow server response must not be truncated by client_drain")
        .unwrap();
    assert_eq!(&resp, b"THINKING_ANSWER");
    relay_task.await.unwrap().unwrap();

    // 2. Server closes write side (`t2c.done && !c2t.done`) while client stays open -> drains at ~120ms.
    let (_client_idle, mut relay_client2) = tcp_pair().await;
    let (relay_target_tcp2, server_app2) = tcp_pair().await;
    let mut relay_target2 = UpstreamStream::Plain(relay_target_tcp2);
    drop(server_app2);
    let started = std::time::Instant::now();
    let res = tokio::time::timeout(
        Duration::from_millis(800),
        pump_with_drains(
            &mut relay_client2,
            &mut relay_target2,
            &guard,
            TunnelPolicy::KillSwitchOnly,
            None,
            None,
            client_drain,
            server_drain,
        ),
    )
    .await
    .expect("server half-close must drain on short client_drain, not server_drain");
    assert!(res.is_ok());
    assert!(started.elapsed() < Duration::from_millis(600));
}

#[tokio::test]
async fn canary_protected_retries_transient_probe_error_and_allows_over_600ms_latency() {
    crate::sysproxy::force_os_dry_run();
    // Delay 750ms (> old 600ms CANARY_PROBE_TIMEOUT_MS, < new 2500ms) after 1 transient EOF.
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let attempts = Arc::new(AtomicUsize::new(0));
    let attempts_bg = Arc::clone(&attempts);
    tokio::spawn(async move {
        while let Ok((mut sock, _)) = listener.accept().await {
            let n = attempts_bg.fetch_add(1, Ordering::SeqCst) + 1;
            tokio::spawn(async move {
                if n == 1 {
                    let _ = sock.shutdown().await;
                    return;
                }
                let mut g = [0u8; 3];
                if sock.read_exact(&mut g).await.is_err() {
                    return;
                }
                let _ = sock.write_all(&[0x05, 0x00]).await;
                let mut head = [0u8; 4];
                if sock.read_exact(&mut head).await.is_err() {
                    return;
                }
                let mut rest = [0u8; 6];
                let _ = sock.read_exact(&mut rest).await;
                tokio::time::sleep(Duration::from_millis(750)).await;
                let _ = sock
                    .write_all(&[0x05, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
                    .await;
                tokio::time::sleep(Duration::from_millis(50)).await;
            });
        }
    });

    let server = Arc::new(
        ProxyServer::bind_ephemeral(
            offline_test_auditor(),
            AppState::new_in_memory(),
            Arc::new(HoldQueue::new()),
            None,
        )
        .await
        .unwrap(),
    );
    let route = socks5_route("canary-slow-retry", port);
    let (mut client_read, mut client_write) = tcp_pair().await;
    let res = server
        .canary_protected(
            &mut client_write,
            "canary.zastava.local",
            ProviderId::Anthropic,
            Some(&route),
            "NL",
        )
        .await;
    if let Err(e) = &res
        && e.kind() == std::io::ErrorKind::PermissionDenied
    {
        return;
    }
    res.expect("canary_protected must succeed within 2500ms after transient retry");
    drop(client_write);
    let mut out = String::new();
    client_read.read_to_string(&mut out).await.unwrap();
    assert!(out.contains("PROTECTED"), "{out}");
    assert!(attempts.load(Ordering::SeqCst) >= 2);
}

#[tokio::test]
async fn try_silent_recovery_on_startup_recovers_routed_without_pin_and_keeps_unrouted_pin_guard() {
    crate::sysproxy::force_os_dry_run();
    let nl_tel = NetworkTelemetry {
        ip: "185.220.10.50".to_string(),
        country_code: "NL".to_string(),
        hostname: None,
        asn: Some(20473),
        org: Some("Choopa".to_string()),
        isp: Some("Choopa".to_string()),
        timezone: Some("Europe/Amsterdam".to_string()),
        resolved_at: crate::auditor::network::current_timestamp(),
    };
    let env = AuditEnv {
        dns: Arc::new(FakeDns::new(LookupOutcome::Timeout)),
        probe: Arc::new(FakeProbe::new(HttpProbeOutcome::Timeout)),
        udp: Arc::new(FakeUdp::new()),
        system: Arc::new(FakeSystem::healthy()),
    };
    let auditor = Auditor::with_env(env).unwrap();
    auditor.set_protection_flags(AuditProtectionFlags {
        sysproxy_active: true,
        cli_or_sandbox_protection_active: true,
        os_pac_deferred: false,
    });

    let (port, _) = spawn_flaky_socks5_server(0).await;
    let route = socks5_route("silent-rec-key", port);
    auditor
        .resolver
        .set_cached_for_route(Some(route.id.clone()), nl_tel.clone())
        .await;

    let state = AppState::new_in_memory();
    state.upsert_route(route.clone()).await.unwrap();
    // Simulate stale direct-network block with NO pinned IP in state before binding a Zastava Key.
    state.block_provider("anthropic").await.unwrap();

    let server = Arc::new(
        ProxyServer::bind_ephemeral(auditor, state.clone(), Arc::new(HoldQueue::new()), None)
            .await
            .unwrap(),
    );
    // Make `has_baseline()` true so `is_cold_startup == false`, then sync blocked gate.
    server.guard.ensure_open_for_verified(&nl_tel).await;
    server.guard.sync_gates_with_state(&state).await;
    assert_eq!(server.guard.gate_for(ProviderId::Anthropic), Gate::Blocked);

    // Negative control: unrouted (`routed = false`) without pin/exception must NOT recover.
    assert!(
        !server
            .try_silent_recovery_on_startup(ProviderId::Anthropic, &RouteSelection::Direct, false)
            .await
    );
    assert!(state.is_provider_blocked("anthropic").await);

    // Switch on Zastava Key and recover without requiring a prior pinned IP.
    state
        .bind_provider_route("anthropic", Some(&route.id))
        .await
        .unwrap();
    let recovered = server
        .try_silent_recovery_on_startup(ProviderId::Anthropic, &RouteSelection::Route(route), true)
        .await;
    assert!(recovered, "routed provider must recover without prior pin");
    assert!(!state.is_provider_blocked("anthropic").await);
    assert_eq!(server.guard.gate_for(ProviderId::Anthropic), Gate::Open);
}

fn test_telemetry(ip: &str, cc: &str) -> NetworkTelemetry {
    NetworkTelemetry {
        ip: ip.to_string(),
        country_code: cc.to_string(),
        hostname: None,
        asn: Some(20473),
        org: Some("Choopa".to_string()),
        isp: Some("Choopa".to_string()),
        timezone: Some("Europe/Amsterdam".to_string()),
        resolved_at: crate::auditor::network::current_timestamp(),
    }
}

fn offline_auditor_protected() -> Auditor {
    let auditor = offline_test_auditor();
    auditor.set_protection_flags(AuditProtectionFlags {
        sysproxy_active: true,
        cli_or_sandbox_protection_active: true,
        os_pac_deferred: false,
    });
    auditor
}

pub(super) async fn send_connect_head(addr: std::net::SocketAddr, host: &str) -> String {
    let mut c = TcpStream::connect(addr).await.unwrap();
    let req = format!("CONNECT {host}:443 HTTP/1.1\r\nHost: {host}:443\r\n\r\n");
    c.write_all(req.as_bytes()).await.unwrap();
    let mut buf = [0u8; 1024];
    let n = tokio::time::timeout(Duration::from_secs(10), c.read(&mut buf))
        .await
        .unwrap()
        .unwrap();
    String::from_utf8_lossy(&buf[..n]).into_owned()
}

async fn spawn_sink_upstream() -> std::net::SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        while let Ok((mut s, _)) = listener.accept().await {
            tokio::spawn(async move {
                let mut buf = [0u8; 256];
                let _ = s.read(&mut buf).await;
                let _ = s
                    .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok")
                    .await;
            });
        }
    });
    addr
}

#[tokio::test]
async fn artem_silent_403_local_gate_blocked_never_blocks_routed_zastava_key() {
    crate::sysproxy::force_os_dry_run();
    let direct_addr = spawn_sink_upstream().await;
    let (port, key_attempts) = spawn_flaky_socks5_server(0).await;
    let route = socks5_route("artem-key", port);

    // 1. Clean routed telemetry + local Gate::Blocked -> must route 200 via key, never silent 403.
    let auditor = offline_auditor_protected();
    auditor
        .resolver
        .set_cached_for_route(
            Some(route.id.clone()),
            test_telemetry("185.220.10.50", "NL"),
        )
        .await;
    let state = AppState::new_in_memory();
    state.upsert_route(route.clone()).await.unwrap();
    state
        .bind_provider_route("openai", Some(&route.id))
        .await
        .unwrap();
    let hold_queue = Arc::new(HoldQueue::new());
    let server = Arc::new(
        ProxyServer::bind_ephemeral(
            auditor,
            state.clone(),
            Arc::clone(&hold_queue),
            Some(direct_addr),
        )
        .await
        .unwrap(),
    );
    server.guard.set_gate_for_test(Gate::Blocked);
    let srv = Arc::clone(&server);
    let srv_task = tokio::spawn(async move { srv.run().await });

    let resp = send_connect_head(server.bound_addr, "chatgpt.com").await;
    assert!(resp.contains("200 Connection Established"), "got: {resp}");
    assert_eq!(server.direct_connects.load(Ordering::SeqCst), 0);
    assert!(key_attempts.load(Ordering::SeqCst) >= 1);
    srv_task.abort();

    // 2. Even when routed audit fails Step 4 (reaches L424-425), local Gate::Blocked must NOT
    //    return silent 403 — it must reach HoldQueue and tunnel when user allows.
    let auditor2 = offline_auditor_protected();
    auditor2
        .resolver
        .set_cached_for_route(Some(route.id.clone()), test_telemetry("95.165.10.20", "RU"))
        .await;
    let state2 = AppState::new_in_memory();
    state2.upsert_route(route.clone()).await.unwrap();
    state2
        .bind_provider_route("openai", Some(&route.id))
        .await
        .unwrap();
    let hq2 = Arc::new(HoldQueue::new());
    let server2 = Arc::new(
        ProxyServer::bind_ephemeral(auditor2, state2, Arc::clone(&hq2), Some(direct_addr))
            .await
            .unwrap()
            .with_hold_ttl(Duration::from_secs(3)),
    );
    server2.guard.set_gate_for_test(Gate::Blocked);
    let srv2 = Arc::clone(&server2);
    let srv_task2 = tokio::spawn(async move { srv2.run().await });

    let connect_fut = tokio::spawn(send_connect_head(server2.bound_addr, "chatgpt.com"));
    let alert = tokio::time::timeout(Duration::from_secs(2), async {
        loop {
            if let Some(a) = hq2.current_alert() {
                break a;
            }
            tokio::time::sleep(Duration::from_millis(15)).await;
        }
    })
    .await
    .expect("local Gate::Blocked must not silent-403 before HoldQueue");
    hq2.resolve(&alert.id, HoldResolution::Allow).await;
    let resp2 = connect_fut.await.unwrap();
    assert!(resp2.contains("200 Connection Established"), "got: {resp2}");
    assert_eq!(server2.direct_connects.load(Ordering::SeqCst), 0);
    srv_task2.abort();
}

type KeyProxyEnv = (
    AppState,
    Arc<ProxyServer>,
    crate::routing::Route,
    Arc<AtomicUsize>,
    tokio::task::JoinHandle<()>,
);

pub(super) async fn spawn_key_proxy_env(route_id: &str) -> KeyProxyEnv {
    crate::sysproxy::force_os_dry_run();
    let direct_addr = spawn_sink_upstream().await;
    let (port, key_attempts) = spawn_flaky_socks5_server(0).await;
    let route = socks5_route(route_id, port);
    let nl = test_telemetry("185.220.10.50", "NL");
    let auditor = offline_auditor_protected();
    auditor
        .resolver
        .set_cached_for_route(Some(route.id.clone()), nl.clone())
        .await;
    auditor.resolver.set_cached_for_route(None, nl).await;
    let state = AppState::new_in_memory();
    state.upsert_route(route.clone()).await.unwrap();
    let hq = Arc::new(HoldQueue::new());
    let server = Arc::new(
        ProxyServer::bind_ephemeral(auditor, state.clone(), hq, Some(direct_addr))
            .await
            .unwrap(),
    );
    let srv = Arc::clone(&server);
    let srv_task = tokio::spawn(async move { srv.run().await });
    (state, server, route, key_attempts, srv_task)
}

#[tokio::test]
async fn global_key_and_anthropic_disabled_still_route_custom_ai_domains_via_global_key() {
    let (state, server, route, key_attempts, srv_task) = spawn_key_proxy_env("global-key").await;
    state.set_default_route(Some(&route.id)).await.unwrap();
    state
        .set_provider_monitoring("anthropic", false)
        .await
        .unwrap();
    state
        .add_custom_ai_domain("custom-llm.org".to_string())
        .await
        .unwrap();
    assert_eq!(
        select_any_active_route(&state.get_data().await),
        RouteSelection::Route(route.clone())
    );
    let resp = send_connect_head(server.bound_addr, "custom-llm.org").await;
    assert!(resp.contains("200 Connection Established"), "got: {resp}");
    assert_eq!(server.direct_connects.load(Ordering::SeqCst), 0);
    assert!(key_attempts.load(Ordering::SeqCst) >= 1);
    srv_task.abort();
}

#[tokio::test]
async fn shared_google_auth_with_only_anthropic_key_on_routes_via_anthropic_key() {
    let (state, server, route, key_attempts, srv_task) = spawn_key_proxy_env("ant-only").await;
    state
        .bind_provider_route("anthropic", Some(&route.id))
        .await
        .unwrap();
    // Even with gemini/antigravity unpinned Direct (or disabled), Google Auth routes via Anthropic's Key.
    let r1 = send_connect_head(server.bound_addr, "accounts.google.com").await;
    assert!(r1.contains("200 Connection Established"), "got: {r1}");
    state
        .set_provider_monitoring("gemini", false)
        .await
        .unwrap();
    state
        .set_provider_monitoring("antigravity", false)
        .await
        .unwrap();
    let r2 = send_connect_head(server.bound_addr, "oauth2.googleapis.com").await;
    assert!(r2.contains("200 Connection Established"), "got: {r2}");
    assert_eq!(server.direct_connects.load(Ordering::SeqCst), 0);
    assert!(key_attempts.load(Ordering::SeqCst) >= 2);
    srv_task.abort();
}

#[tokio::test]
async fn x_oauth_domains_route_via_zastava_key_only_when_proxy_x_oauth_enabled() {
    let (state, server, route, key_attempts, srv_task) = spawn_key_proxy_env("x-oauth-key").await;
    state.set_default_route(Some(&route.id)).await.unwrap();

    assert!(!server.build_pac_script().await.contains("\"x.com\""));
    let r_off = send_connect_head(server.bound_addr, "x.com").await;
    assert!(r_off.contains("200 Connection Established"), "got: {r_off}");
    assert_eq!(server.direct_connects.load(Ordering::SeqCst), 1);
    assert_eq!(key_attempts.load(Ordering::SeqCst), 0);

    state.set_proxy_x_oauth(true).await.unwrap();
    assert!(server.build_pac_script().await.contains("\"x.com\""));
    let r_on = send_connect_head(server.bound_addr, "x.com").await;
    assert!(r_on.contains("200 Connection Established"), "got: {r_on}");
    assert_eq!(server.direct_connects.load(Ordering::SeqCst), 1);
    assert!(key_attempts.load(Ordering::SeqCst) >= 1);
    srv_task.abort();
}

#[tokio::test]
async fn direct_override_keeps_shared_hosts_and_cloudflare_direct_over_default_and_sibling_keys() {
    let (state, server, route, key_attempts, srv_task) =
        spawn_key_proxy_env("zst_stored_global").await;
    server
        .guard
        .ensure_open_for_verified(&test_telemetry("185.220.10.50", "NL"))
        .await;
    state.set_default_route(Some(&route.id)).await.unwrap();
    for p in KNOWN_PROVIDERS {
        state
            .bind_provider_route(p, Some(DIRECT_ROUTE_ID))
            .await
            .unwrap();
    }
    let hosts = [
        "accounts.google.com",
        "oauth2.googleapis.com",
        "browser-intake-datadoghq.com",
        "challenges.cloudflare.com",
    ];
    for host in hosts {
        let resp = send_connect_head(server.bound_addr, host).await;
        assert!(
            resp.contains("200 Connection Established"),
            "{host}: {resp}"
        );
    }
    assert_eq!(server.direct_connects.load(Ordering::SeqCst), 4);
    assert_eq!(key_attempts.load(Ordering::SeqCst), 0);

    // Disabling stored default_route_id must still keep challenges.cloudflare.com Direct (no route-down 403).
    state.set_route_enabled(&route.id, false).await.unwrap();
    let cf = send_connect_head(server.bound_addr, "challenges.cloudflare.com").await;
    assert!(cf.contains("200 Connection Established"), "got: {cf}");
    assert_eq!(server.direct_connects.load(Ordering::SeqCst), 5);

    // Re-enable route for anthropic only while gemini/antigravity remain explicitly DIRECT_ROUTE_ID.
    state.set_route_enabled(&route.id, true).await.unwrap();
    state.set_default_route(None).await.unwrap();
    state
        .bind_provider_route("anthropic", Some(&route.id))
        .await
        .unwrap();
    let auth = send_connect_head(server.bound_addr, "accounts.google.com").await;
    assert!(auth.contains("200 Connection Established"), "got: {auth}");
    assert_eq!(server.direct_connects.load(Ordering::SeqCst), 6);
    assert_eq!(key_attempts.load(Ordering::SeqCst), 0);
    srv_task.abort();
}

#[tokio::test]
async fn freeze_open_gates_pending_preserves_routed_provider_gates() {
    crate::sysproxy::force_os_dry_run();
    let (port, _) = spawn_flaky_socks5_server(0).await;
    let route = socks5_route("freeze-key", port);
    let state = AppState::new_in_memory();
    state.upsert_route(route.clone()).await.unwrap();
    state
        .bind_provider_route("anthropic", Some(&route.id))
        .await
        .unwrap();

    let guard = Arc::new(NetworkGuard::new());
    guard.start_with_test_env(
        offline_test_auditor(),
        state.clone(),
        Arc::new(HoldQueue::new()),
        None,
        None,
    );

    guard.freeze_open_gates_pending();
    assert_eq!(guard.gate_for(ProviderId::Anthropic), Gate::Open);
    assert_eq!(guard.gate_for(ProviderId::Openai), Gate::Pending);
    assert_eq!(guard.gate_for(ProviderId::Gemini), Gate::Pending);
    assert_eq!(guard.gate_for(ProviderId::Antigravity), Gate::Pending);
    assert_eq!(guard.gate(), Gate::Pending);

    // When all providers are routed (Global Key), none freeze and global gate stays Open.
    state.set_default_route(Some(&route.id)).await.unwrap();
    guard.sync_gates_with_state(&state).await;
    guard.freeze_open_gates_pending();
    for pid in [
        ProviderId::Anthropic,
        ProviderId::Openai,
        ProviderId::Gemini,
        ProviderId::Antigravity,
    ] {
        assert_eq!(guard.gate_for(pid), Gate::Open);
    }
    assert_eq!(guard.gate(), Gate::Open);
}

#[tokio::test]
async fn fp_moved_arms_retry_window_plain_payment_routes_and_hold_timeout_allows_routed() {
    crate::sysproxy::force_os_dry_run();
    let direct_addr = spawn_sink_upstream().await;
    let (port, key_attempts) = spawn_flaky_socks5_server(0).await;
    let route = socks5_route("fp-pay-key", port);
    let state = AppState::new_in_memory();
    state.upsert_route(route.clone()).await.unwrap();
    state.set_default_route(Some(&route.id)).await.unwrap();

    let server = Arc::new(
        ProxyServer::bind_ephemeral(
            offline_auditor_protected(),
            state.clone(),
            Arc::new(HoldQueue::new()),
            Some(direct_addr),
        )
        .await
        .unwrap()
        .with_hold_ttl(Duration::from_millis(80)),
    );
    let fp_step = Arc::new(AtomicUsize::new(0));
    let fp_step_bg = Arc::clone(&fp_step);
    server
        .guard
        .set_route_fingerprint_fn_for_test(Some(Arc::new(move |_| {
            if fp_step_bg.fetch_add(1, Ordering::SeqCst) == 0 {
                "10.0.0.1|utun0|upstream:none".to_string()
            } else {
                "10.0.0.2|utun4|upstream:none".to_string()
            }
        })));
    server.guard.start_with_test_env(
        offline_auditor_protected(),
        state.clone(),
        Arc::new(HoldQueue::new()),
        None,
        None,
    );
    server.guard.tick_test().await;
    assert!(!server.guard.is_route_retry_window_active());
    server.guard.tick_test().await;
    assert!(server.guard.is_route_retry_window_active());

    let srv = Arc::clone(&server);
    let srv_task = tokio::spawn(async move { srv.run().await });

    // Plain HTTP to payment/KYC host routes through Zastava Key instead of going Direct.
    let mut http_c = TcpStream::connect(server.bound_addr).await.unwrap();
    http_c
        .write_all(b"GET http://api.stripe.com/pay HTTP/1.1\r\nHost: api.stripe.com\r\n\r\n")
        .await
        .unwrap();
    let mut hbuf = [0u8; 256];
    let _ = tokio::time::timeout(Duration::from_secs(2), http_c.read(&mut hbuf)).await;
    assert_eq!(server.direct_connects.load(Ordering::SeqCst), 0);
    assert!(key_attempts.load(Ordering::SeqCst) >= 1);

    // 60s hold-TTL timeout on a routed provider's RU violation must fail closed (403, never 200).
    let ru = test_telemetry("95.165.10.20", "RU");
    server
        .auditor
        .resolver
        .set_cached_for_route(Some(route.id.clone()), ru.clone())
        .await;
    let run_hold =
        |host: &'static str, p: ProviderId, r: Option<crate::routing::Route>, s: RouteSelection| {
            let (srv, st) = (Arc::clone(&server), state.clone());
            async move {
                let rep = srv
                    .auditor
                    .evaluate_all_with(p, &st, &s, false)
                    .await
                    .unwrap();
                let (mut rd, mut wr) = tcp_pair().await;
                srv.handle_connect_hold(&mut wr, host, 443, p, r.as_ref(), &s, &rep)
                    .await
                    .unwrap();
                drop(wr);
                let mut buf = String::new();
                rd.read_to_string(&mut buf).await.unwrap();
                buf
            }
        };
    let out = run_hold(
        "claude.ai",
        ProviderId::Anthropic,
        Some(route.clone()),
        RouteSelection::Route(route.clone()),
    )
    .await;
    assert!(
        out.contains("403 Forbidden") && !out.contains("200 Connection Established"),
        "got: {out}"
    );
    assert!(
        state
            .get_data()
            .await
            .blocked_providers
            .contains("anthropic")
    );

    // Unrouted hold that gains a route while waiting supersedes cleanly on timeout (send_routing_changed).
    state.set_default_route(None).await.unwrap();
    server.auditor.resolver.set_cached_for_route(None, ru).await;
    let (state_bg, route_id_bg) = (state.clone(), route.id.clone());
    tokio::spawn(async move {
        tokio::time::sleep(Duration::from_millis(15)).await;
        let _ = state_bg
            .bind_provider_route("openai", Some(&route_id_bg))
            .await;
    });
    let out2 = run_hold(
        "api.openai.com",
        ProviderId::Openai,
        None,
        RouteSelection::Direct,
    )
    .await;
    assert!(
        out2.contains("503 Service Unavailable") && out2.contains("Маршрут Заставы"),
        "got: {out2}"
    );
    assert!(!out2.contains("200 Connection Established"), "got: {out2}");
    srv_task.abort();
}
