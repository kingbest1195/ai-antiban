//! Real-socket E2E tests for Stage 2 F2 & F3:
//! (a) Clean Room alias isolates target-level SOCKS5 errors (`0x04`/`0x05`) as `502` without
//!     marking the route unreachable, wiping audit cache, blaming `Anthropic`, or setting `vpn_conflict`;
//! (b) Zastava Key entry failure preserves `vpn_conflict` while excluding post-auth `phase=connect`;
//! (c) Slow single-entry custom SOCKS5 (>5.5s handshake) succeeds on Attempt #1 without 5s cutoff;
//! (d) `domain_drift` ignores `gemini-api-docs-mcp.dev` and `antigravity-cli-auto-updater-*`.

use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

use zastava_lib::auditor::geo_matrix::ProviderId;
use zastava_lib::auditor::network::{NetworkTelemetry, current_timestamp};
use zastava_lib::auditor::seams::fakes::{FakeDns, FakeProbe, FakeSystem, FakeUdp};
use zastava_lib::auditor::seams::{HttpProbeOutcome, LookupOutcome};
use zastava_lib::auditor::{AuditEnv, AuditProtectionFlags, Auditor};
use zastava_lib::proxy::ProxyServer;
use zastava_lib::proxy::hold_queue::HoldQueue;
use zastava_lib::proxy::server::VERDICT_ROUTE_DOWN;
use zastava_lib::routing::{Entry, EntryProto, Route, RouteDownReason, RouteSelection};
use zastava_lib::state::AppState;

fn socks5_route(id: &str, port: u16, raw_key: String) -> Route {
    Route {
        id: id.to_string(),
        label: "F9 Resilience".to_string(),
        country: Some("NL".to_string()),
        exit_ip: None,
        expires_at: None,
        tier: None,
        quota_gb: None,
        issued_at: None,
        sub_url: None,
        grace_extended: false,
        entries: vec![Entry {
            proto: EntryProto::Socks5,
            host: "127.0.0.1".to_string(),
            port,
            username: None,
            password: None,
            sni: None,
        }],
        raw_key,
        enabled: true,
        added_at: 0,
    }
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
        resolved_at: current_timestamp(),
    }
}

fn offline_auditor_protected() -> Auditor {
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
    auditor
}

async fn send_connect_head(addr: std::net::SocketAddr, host: &str) -> String {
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

async fn spawn_replying_socks5_server(
    reply_rep: u8,
    connect_delay: Duration,
) -> (u16, Arc<AtomicUsize>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let attempts = Arc::new(AtomicUsize::new(0));
    let attempts_bg = Arc::clone(&attempts);
    tokio::spawn(async move {
        while let Ok((mut sock, _)) = listener.accept().await {
            attempts_bg.fetch_add(1, Ordering::SeqCst);
            tokio::spawn(async move {
                let mut hdr = [0u8; 2];
                if sock.read_exact(&mut hdr).await.is_err() {
                    return;
                }
                let mut methods = vec![0u8; hdr[1] as usize];
                if sock.read_exact(&mut methods).await.is_err() {
                    return;
                }
                if sock.write_all(&[0x05, 0x00]).await.is_err() {
                    return;
                }
                let mut req_head = [0u8; 4];
                if sock.read_exact(&mut req_head).await.is_err() {
                    return;
                }
                match req_head[3] {
                    0x01 => {
                        let mut rest = [0u8; 6];
                        if sock.read_exact(&mut rest).await.is_err() {
                            return;
                        }
                    }
                    0x03 => {
                        let mut len = [0u8; 1];
                        if sock.read_exact(&mut len).await.is_err() {
                            return;
                        }
                        let mut rest = vec![0u8; len[0] as usize + 2];
                        if sock.read_exact(&mut rest).await.is_err() {
                            return;
                        }
                    }
                    0x04 => {
                        let mut rest = [0u8; 18];
                        if sock.read_exact(&mut rest).await.is_err() {
                            return;
                        }
                    }
                    _ => return,
                }
                if !connect_delay.is_zero() {
                    tokio::time::sleep(connect_delay).await;
                }
                let _ = sock
                    .write_all(&[0x05, reply_rep, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
                    .await;
                if reply_rep == 0x00 {
                    tokio::time::sleep(Duration::from_millis(100)).await;
                }
            });
        }
    });
    (port, attempts)
}

#[tokio::test]
async fn clean_room_alias_socks5_target_rejection_returns_502_without_marking_route_down_or_blaming_anthropic()
 {
    zastava_lib::sysproxy::force_os_dry_run();
    for rep in [0x04u8, 0x05u8] {
        let (port, attempts) = spawn_replying_socks5_server(rep, Duration::ZERO).await;
        let route_id = format!("r-clean-socks5-{rep}");
        let route = socks5_route(&route_id, port, format!("socks5://127.0.0.1:{port}"));
        assert!(route.allows_local_entries());

        let state = AppState::new_in_memory();
        state.upsert_route(route.clone()).await.unwrap();
        state.route_health().mark_reachable(&route.id);

        let auditor = offline_auditor_protected();
        auditor
            .resolver
            .set_cached_for_route(None, test_telemetry("185.220.10.50", "NL"))
            .await;
        let cached_report = auditor
            .evaluate_all_with(
                ProviderId::Anthropic,
                &state,
                &RouteSelection::Direct,
                false,
            )
            .await
            .unwrap();
        let server = Arc::new(
            ProxyServer::bind_ephemeral(auditor, state.clone(), Arc::new(HoldQueue::new()), None)
                .await
                .unwrap(),
        );
        server
            .seed_route_report_for_test(ProviderId::Anthropic, &route.id, cached_report)
            .await;

        let alias = Arc::new(
            server
                .bind_alias_on(Some(route.id.clone()), None, None, None)
                .await
                .unwrap(),
        );
        let alias_addr = alias.bound_addr;
        let alias_task = tokio::spawn(async move { alias.run().await });

        let resp = send_connect_head(alias_addr, "proton.me").await;
        assert!(
            resp.starts_with("HTTP/1.1 502 Bad Gateway"),
            "REP=0x{rep:02x} must return 502, got: {resp}"
        );
        assert!(attempts.load(Ordering::SeqCst) >= 1);
        assert_eq!(server.direct_connect_count(), 0);
        assert_eq!(
            state
                .route_health()
                .get(&route.id)
                .and_then(|h| h.reachable),
            Some(true),
            "target-level SOCKS5 REP=0x{rep:02x} must NOT flip route reachable=false"
        );
        assert_eq!(
            server.route_report_count_for_test().await,
            1,
            "target-level SOCKS5 REP=0x{rep:02x} must NOT wipe audit cache"
        );

        let snap = state.stats().snapshot().await;
        assert!(
            !snap
                .recent_events
                .iter()
                .any(|e| e.host == "proton.me" || e.provider == "anthropic"),
            "target-level rejection must not emit ROUTE_DOWN / anthropic event: {:?}",
            snap.recent_events
        );
        let diag = zastava_lib::diagnostics::dump();
        assert!(
            !diag
                .iter()
                .any(|l| l.contains(&format!("route={}", route.id))
                    && l.contains("provider=anthropic")),
            "must never blame anthropic on non-AI Clean Room host: {diag:?}"
        );

        let payload = server
            .build_route_unavailable_payload_for_test(
                &route.id,
                "clean_room",
                RouteDownReason::Unreachable,
                Some("all entry nodes failed (entry #1 socks5 127.0.0.1:1080: SOCKS5 connect failed: Host unreachable (code: 0x04))"),
                Some("AmneziaVPN".to_string()),
            )
            .await;
        assert_eq!(payload.vpn_conflict, None);
        assert_eq!(payload.provider, "clean_room");

        alias_task.abort();
    }

    // Genuine entry outage on untyped Clean Room alias scopes failure to clean_room (never anthropic)
    // and keeps vpn_conflict=None for custom third-party routes.
    let dead_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let dead_port = dead_listener.local_addr().unwrap().port();
    drop(dead_listener);
    let dead_route = socks5_route(
        "r-clean-dead-1",
        dead_port,
        format!("socks5://127.0.0.1:{dead_port}"),
    );
    let state_dead = AppState::new_in_memory();
    state_dead.upsert_route(dead_route.clone()).await.unwrap();
    let server_dead = Arc::new(
        ProxyServer::bind_ephemeral(
            offline_auditor_protected(),
            state_dead.clone(),
            Arc::new(HoldQueue::new()),
            None,
        )
        .await
        .unwrap(),
    );
    let alias_dead = Arc::new(
        server_dead
            .bind_alias_on(Some(dead_route.id.clone()), None, None, None)
            .await
            .unwrap(),
    );
    let alias_dead_addr = alias_dead.bound_addr;
    let alias_dead_task = tokio::spawn(async move { alias_dead.run().await });

    let resp_dead = send_connect_head(alias_dead_addr, "proton.me").await;
    assert!(resp_dead.starts_with("HTTP/1.1 502"), "{resp_dead}");
    assert!(resp_dead.contains("clean_room"), "{resp_dead}");
    assert!(!resp_dead.contains("anthropic"), "{resp_dead}");
    let snap_dead = state_dead.stats().snapshot().await;
    let ev = snap_dead
        .recent_events
        .iter()
        .find(|e| e.host == "proton.me" && e.action == VERDICT_ROUTE_DOWN)
        .expect("expected clean_room ROUTE_DOWN event");
    assert_eq!(ev.provider, "clean_room");
    let custom_payload = server_dead
        .build_route_unavailable_payload_for_test(
            &dead_route.id,
            "clean_room",
            RouteDownReason::Unreachable,
            Some("all entry nodes failed (entry #1 socks5 127.0.0.1:1080: Connection refused)"),
            Some("AmneziaVPN".to_string()),
        )
        .await;
    assert_eq!(
        custom_payload.vpn_conflict, None,
        "custom r-... route must NEVER trigger vpn_conflict"
    );
    alias_dead_task.abort();
}

#[tokio::test]
async fn zastava_key_entry_failure_preserves_vpn_conflict_and_excludes_post_auth_connect() {
    zastava_lib::sysproxy::force_os_dry_run();
    let dead_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let dead_port = dead_listener.local_addr().unwrap().port();
    drop(dead_listener);

    let zst_route = socks5_route(
        "zst_vpn_conflict_1",
        dead_port,
        "zastava://eyJ2IjoyfQ".to_string(),
    );
    assert!(!zst_route.allows_local_entries());

    let state = AppState::new_in_memory();
    state.upsert_route(zst_route.clone()).await.unwrap();
    state
        .bind_provider_route("anthropic", Some(&zst_route.id))
        .await
        .unwrap();

    let auditor = offline_auditor_protected();
    auditor
        .resolver
        .set_cached_for_route(
            Some(zst_route.id.clone()),
            test_telemetry("185.220.10.50", "NL"),
        )
        .await;
    let server = Arc::new(
        ProxyServer::bind_ephemeral(auditor, state.clone(), Arc::new(HoldQueue::new()), None)
            .await
            .unwrap(),
    );

    let srv = Arc::clone(&server);
    let srv_task = tokio::spawn(async move { srv.run().await });
    let resp = send_connect_head(server.bound_addr, "claude.ai").await;
    assert!(resp.starts_with("HTTP/1.1 502"), "{resp}");
    assert_eq!(
        state
            .route_health()
            .get(&zst_route.id)
            .and_then(|h| h.reachable),
        Some(false)
    );
    srv_task.abort();

    for entry_err in [
        "all entry nodes failed (entry #1 socks5 198.51.100.10:443: Connection refused)",
        "all entry nodes failed (entry #1 https 198.51.100.10:443: TLS handshake failed: unexpected EOF)",
        "all entry nodes failed (entry #1 https 198.51.100.10:443: entry DNS lookup timed out)",
    ] {
        let payload = server
            .build_route_unavailable_payload_for_test(
                &zst_route.id,
                "anthropic",
                RouteDownReason::Unreachable,
                Some(entry_err),
                Some("AmneziaVPN".to_string()),
            )
            .await;
        assert_eq!(
            payload.vpn_conflict.as_deref(),
            Some("AmneziaVPN"),
            "expected vpn_conflict for Zastava Key entry error: {entry_err}"
        );
    }

    let post_auth_payload = server
        .build_route_unavailable_payload_for_test(
            &zst_route.id,
            "anthropic",
            RouteDownReason::Unreachable,
            Some("all entry nodes failed (entry #1 socks5 198.51.100.10:1080: SOCKS5 connect failed: Host unreachable (code: 0x04))"),
            Some("AmneziaVPN".to_string()),
        )
        .await;
    assert_eq!(post_auth_payload.vpn_conflict, None);
}

#[tokio::test]
async fn slow_single_entry_socks5_succeeds_on_attempt_one_without_5s_cutoff() {
    zastava_lib::sysproxy::force_os_dry_run();
    // 5.6s handshake delay: exceeds legacy 5s Attempt #1 cap, fits inside relaxed 8s cap.
    let (port, attempts) = spawn_replying_socks5_server(0x00, Duration::from_millis(5600)).await;
    let custom_route = socks5_route(
        "r-slow-socks5-1",
        port,
        format!("socks5://127.0.0.1:{port}"),
    );
    assert!(custom_route.allows_local_entries());

    let state = AppState::new_in_memory();
    state.upsert_route(custom_route.clone()).await.unwrap();
    let server = Arc::new(
        ProxyServer::bind_ephemeral(
            offline_auditor_protected(),
            state,
            Arc::new(HoldQueue::new()),
            None,
        )
        .await
        .unwrap(),
    );
    let alias = Arc::new(
        server
            .bind_alias_on(Some(custom_route.id.clone()), None, None, None)
            .await
            .unwrap(),
    );
    let alias_addr = alias.bound_addr;
    let alias_task = tokio::spawn(async move { alias.run().await });

    let resp = send_connect_head(alias_addr, "example.com").await;
    assert!(resp.contains("200 Connection Established"), "got: {resp}");
    assert_eq!(
        attempts.load(Ordering::SeqCst),
        1,
        "slow single-entry custom SOCKS5 (>5.5s) must succeed on Attempt #1 without premature 5s cutoff"
    );
    alias_task.abort();

    // Multi-entry and Zastava Key routes retain the 5s Attempt #1 cap + retry behavior.
    let (multi_port, multi_attempts) =
        spawn_replying_socks5_server(0x00, Duration::from_millis(5600)).await;
    let mut multi_route = socks5_route(
        "r-multi-fast-cap",
        multi_port,
        format!("socks5://127.0.0.1:{multi_port}"),
    );
    multi_route.entries.push(multi_route.entries[0].clone());
    let multi_res = server
        .connect_route_with_wake_retry_for_test(
            &multi_route,
            "api.anthropic.com",
            443,
            Duration::from_secs(6),
        )
        .await;
    assert!(
        multi_res.is_err(),
        "5s Attempt #1 cap must apply to multi-entry routes"
    );
    assert_eq!(
        multi_attempts.load(Ordering::SeqCst),
        4,
        "2-entry route must cut Attempt #1 at 5s (2 entries) and fast-retry Attempt #2 (2 entries)"
    );
}

#[test]
fn domain_drift_ignores_gemini_docs_mcp_and_antigravity_auto_updater() {
    let _lock = zastava_lib::proxy::domain_drift::DRIFT_TEST_LOCK
        .lock()
        .unwrap_or_else(|e| e.into_inner());
    zastava_lib::proxy::domain_drift::clear_for_test();

    assert!(!zastava_lib::proxy::domain_drift::observe_direct_host(
        "gemini-api-docs-mcp.dev"
    ));
    assert!(!zastava_lib::proxy::domain_drift::observe_direct_host(
        "edge.gemini-api-docs-mcp.dev:443"
    ));
    assert!(!zastava_lib::proxy::domain_drift::observe_direct_host(
        "antigravity-cli-auto-updater-7f9a2b-uc.a.run.app"
    ));
    assert!(zastava_lib::proxy::domain_drift::observe_direct_host(
        "edge.gemini.example"
    ));
    assert_eq!(
        zastava_lib::proxy::domain_drift::recorded_unmapped_companion_domains(),
        vec!["edge.gemini.example".to_string()]
    );

    zastava_lib::proxy::domain_drift::clear_for_test();
}
