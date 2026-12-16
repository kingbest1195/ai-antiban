//! E2E tests for F4 (§5 Scenario 5: no false [BLOCKED] on open tunnels / Claude Desktop Bridge)
//! and F11 (§5 Scenario 16: < 300ms CONNECT cancellation on route change / kill-switch / shutdown,
//! plus bounded `await_decision_for` without active interactive AskPopup).

use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

use zastava_lib::auditor::geo_matrix::ProviderId;
use zastava_lib::auditor::network::{NetworkTelemetry, current_timestamp};
use zastava_lib::auditor::seams::fakes::{FakeDns, FakeProbe, FakeSystem, FakeUdp};
use zastava_lib::auditor::seams::{BoxFuture, HttpProbeOutcome, IpProbe, LookupOutcome};
use zastava_lib::auditor::{AuditEnv, Auditor};
use zastava_lib::proxy::hold_queue::{
    DEFAULT_HOLD_TTL_SECS, HoldQueue, PHASE_READY, RiskInterceptPayload,
};
use zastava_lib::proxy::transit::{DialFn, ResolveFn, Transit};
use zastava_lib::proxy::{Gate, ProxyServer};
use zastava_lib::routing::{DIRECT_ROUTE_ID, Entry, EntryProto, Route};
use zastava_lib::state::{AppState, InterceptionBehavior};

struct BlackholeProbe;

impl IpProbe for BlackholeProbe {
    fn get<'a>(&'a self, _url: &'a str, _limit: Duration) -> BoxFuture<'a, HttpProbeOutcome> {
        Box::pin(async {
            std::future::pending::<()>().await;
            unreachable!()
        })
    }
}

fn offline_auditor() -> Auditor {
    Auditor::with_env(AuditEnv {
        dns: Arc::new(FakeDns::new(LookupOutcome::NotFound)),
        probe: Arc::new(FakeProbe::new(HttpProbeOutcome::Timeout)),
        udp: Arc::new(FakeUdp::new()),
        system: Arc::new(FakeSystem::healthy()),
    })
    .expect("offline auditor")
}

fn clean_auditor(ip: &str, cc: &str) -> Auditor {
    let body = format!("ip={ip}\nloc={cc}\n");
    Auditor::with_env(AuditEnv {
        dns: Arc::new(FakeDns::new(LookupOutcome::NotFound)),
        probe: Arc::new(FakeProbe::new(HttpProbeOutcome::Response {
            status: 200,
            body,
        })),
        udp: Arc::new(FakeUdp::new()),
        system: Arc::new(FakeSystem::healthy()),
    })
    .expect("clean auditor")
}

fn blackhole_audit_auditor() -> Auditor {
    Auditor::with_env(AuditEnv {
        dns: Arc::new(FakeDns::new(LookupOutcome::NotFound)),
        probe: Arc::new(BlackholeProbe),
        udp: Arc::new(FakeUdp::new()),
        system: Arc::new(FakeSystem::healthy()),
    })
    .expect("blackhole audit auditor")
}

fn blackhole_transit(chained: Option<String>) -> (Transit, Arc<AtomicUsize>) {
    let dials = Arc::new(AtomicUsize::new(0));
    let dials_bg = Arc::clone(&dials);
    let resolver: ResolveFn = Arc::new(|_| {
        Box::pin(async { Ok(vec!["93.184.216.34".parse().expect("valid public ip")]) })
    });
    let dial: DialFn = Arc::new(move |_| {
        dials_bg.fetch_add(1, Ordering::SeqCst);
        Box::pin(async {
            std::future::pending::<()>().await;
            unreachable!()
        })
    });
    let mut transit = Transit::with_backends(resolver, dial, Arc::new(Instant::now));
    if let Some(cp) = chained {
        transit = transit.with_chained(Arc::new(move || Some(cp.clone())));
    }
    (transit, dials)
}

async fn spawn_echo_upstream() -> Option<SocketAddr> {
    let l = match TcpListener::bind("127.0.0.1:0").await {
        Ok(l) => l,
        Err(e) if e.kind() == std::io::ErrorKind::PermissionDenied => return None,
        Err(e) => panic!("bind echo: {e}"),
    };
    let addr = l.local_addr().unwrap();
    tokio::spawn(async move {
        while let Ok((mut s, _)) = l.accept().await {
            tokio::spawn(async move {
                let mut buf = [0u8; 512];
                while let Ok(n) = s.read(&mut buf).await {
                    if n == 0 || s.write_all(&buf[..n]).await.is_err() {
                        break;
                    }
                }
            });
        }
    });
    Some(addr)
}

/// Accepts TCP sockets and never replies (simulates a blackhole SOCKS5 / HTTP proxy port).
async fn spawn_blackhole_tcp_listener() -> Option<SocketAddr> {
    let l = match TcpListener::bind("127.0.0.1:0").await {
        Ok(l) => l,
        Err(e) if e.kind() == std::io::ErrorKind::PermissionDenied => return None,
        Err(e) => panic!("bind blackhole: {e}"),
    };
    let addr = l.local_addr().unwrap();
    tokio::spawn(async move {
        let mut held = Vec::new();
        while let Ok((s, _)) = l.accept().await {
            held.push(s);
        }
    });
    Some(addr)
}

async fn start_server(
    auditor: Auditor,
    state: AppState,
    hold_queue: Arc<HoldQueue>,
    upstream_redirect: Option<SocketAddr>,
    transit: Option<Transit>,
) -> Option<Arc<ProxyServer>> {
    zastava_lib::sysproxy::force_os_dry_run();
    let mut srv =
        match ProxyServer::bind_ephemeral(auditor, state, hold_queue, upstream_redirect).await {
            Ok(s) => s,
            Err(e) if e.kind() == std::io::ErrorKind::PermissionDenied => return None,
            Err(e) => panic!("bind proxy: {e}"),
        };
    if let Some(t) = transit {
        srv = srv.with_transit(t);
    }
    let srv = Arc::new(srv);
    let bg = Arc::clone(&srv);
    tokio::spawn(async move { bg.run().await });
    Some(srv)
}

async fn send_connect_raw(addr: SocketAddr, host: &str, user_agent: Option<&str>) -> TcpStream {
    let mut c = TcpStream::connect(addr).await.expect("connect gateway");
    let ua_hdr = user_agent
        .map(|ua| format!("User-Agent: {ua}\r\n"))
        .unwrap_or_default();
    let req = format!("CONNECT {host}:443 HTTP/1.1\r\nHost: {host}:443\r\n{ua_hdr}\r\n");
    c.write_all(req.as_bytes()).await.unwrap();
    c.flush().await.unwrap();
    c
}

async fn read_head_labeled(c: &mut TcpStream, timeout: Duration, label: &str) -> String {
    let mut buf = [0u8; 2048];
    let n = tokio::time::timeout(timeout, c.read(&mut buf))
        .await
        .unwrap_or_else(|_| panic!("timed out reading gateway response ({label})"))
        .unwrap_or_else(|e| panic!("read gateway response ({label}): {e}"));
    String::from_utf8_lossy(&buf[..n]).into_owned()
}

fn socks5_route(id: &str, port: u16) -> Route {
    Route {
        id: id.to_string(),
        label: id.to_string(),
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
        raw_key: format!("socks5://127.0.0.1:{port}"),
        enabled: true,
        added_at: 0,
    }
}

#[tokio::test]
async fn scenario5_open_tunnels_and_claude_bridge_no_false_blocked_and_canary_closed_gate_recorded()
{
    let Some(echo_addr) = spawn_echo_upstream().await else {
        return;
    };
    let state = AppState::new_in_memory();
    state.allow_provider_for_session("anthropic").await.unwrap();
    let hold_queue = Arc::new(HoldQueue::new());
    let auditor = clean_auditor("1.1.1.1", "NL");
    let Some(server) = start_server(
        auditor.clone(),
        state.clone(),
        hold_queue.clone(),
        Some(echo_addr),
        None,
    )
    .await
    else {
        return;
    };
    server.guard.start_with_test_env(
        auditor,
        state.clone(),
        hold_queue.clone(),
        Some(Arc::new(|| Box::pin(async { Some("1.1.1.1".to_string()) }))),
        None,
    );
    server
        .guard
        .seed_baseline_for_test("1.1.1.1", "NL", None)
        .await;

    // Hold in Gate::Pending first, then open: neither Claude Desktop Bridge nor open tunnel
    // may record [BLOCKED] or record_intercepted_leak!
    server.guard.on_os_sleep().await;
    assert_eq!(server.guard.gate_for(ProviderId::Anthropic), Gate::Pending);
    let addr = server.bound_addr;
    let bridge_task = tokio::spawn(async move {
        let mut c = send_connect_raw(
            addr,
            "claude.ai",
            Some("Mozilla/5.0 AppleWebKit/537.36 Claude/1.0.0 Chrome/130.0.0.0 Electron/33.0.0 Safari/537.36"),
        )
        .await;
        let head = read_head_labeled(&mut c, Duration::from_secs(3), "s5-bridge").await;
        assert!(head.starts_with("HTTP/1.1 200"), "bridge head: {head}");
        c.write_all(b"ping-bridge").await.unwrap();
        let mut echo = [0u8; 11];
        c.read_exact(&mut echo).await.unwrap();
        assert_eq!(&echo, b"ping-bridge");
    });
    let api_task = tokio::spawn(async move {
        let mut c = send_connect_raw(addr, "api.anthropic.com", Some("curl/8.7.1")).await;
        let head = read_head_labeled(&mut c, Duration::from_secs(3), "s5-api").await;
        assert!(head.starts_with("HTTP/1.1 200"), "api head: {head}");
    });

    tokio::time::sleep(Duration::from_millis(60)).await;
    state.allow_provider_for_session("anthropic").await.unwrap();
    server.guard.sync_gates_with_state(&state).await;
    assert_eq!(server.guard.gate_for(ProviderId::Anthropic), Gate::Open);
    bridge_task.await.unwrap();
    api_task.await.unwrap();

    let stats_open = state.stats().snapshot().await;
    assert_eq!(stats_open.intercepted_leaks, 0, "{stats_open:?}");
    assert!(
        !stats_open
            .recent_events
            .iter()
            .any(|e| e.action == "BLOCKED"),
        "open tunnels must not emit [BLOCKED]: {:?}",
        stats_open.recent_events
    );
    assert_eq!(server.ai_dna.snapshot().total_intercepted_leaks, 0);

    // Canary on Pending & non-canary on closed (Blocked) gate MUST still record denial.
    server.guard.on_os_sleep().await;
    assert_eq!(server.guard.gate_for(ProviderId::Anthropic), Gate::Pending);
    let mut c_canary = send_connect_raw(addr, "canary-test.anthropic.zastava.local", None).await;
    let canary_head = read_head_labeled(&mut c_canary, Duration::from_secs(1), "s5-canary").await;
    assert!(
        canary_head.contains("503") && canary_head.contains("INTERCEPTED_BY_KILLSWITCH"),
        "expected canary intercept: {canary_head}"
    );

    server.guard.freeze_for_test().await;
    let mut c_blocked = send_connect_raw(addr, "api.anthropic.com", None).await;
    let blocked_head =
        read_head_labeled(&mut c_blocked, Duration::from_secs(1), "s5-blocked").await;
    assert!(blocked_head.starts_with("HTTP/1.1 403"), "{blocked_head}");

    let stats_blocked = state.stats().snapshot().await;
    assert!(stats_blocked.intercepted_leaks >= 1, "{stats_blocked:?}");
    assert!(
        stats_blocked
            .recent_events
            .iter()
            .any(|e| e.action == "BLOCKED" && e.host == "api.anthropic.com"),
        "expected [BLOCKED] event for closed gate: {:?}",
        stats_blocked.recent_events
    );
    assert!(server.ai_dna.snapshot().total_intercepted_leaks >= 1);
}

#[tokio::test]
async fn scenario16_blackhole_connect_ai_transit_and_transit_aborted_under_300ms() {
    // 1. Unrouted AI `connect_ai_transit` over blackhole direct dialer aborted by `abort_active_tunnels()`.
    let state = AppState::new_in_memory();
    state.allow_provider_for_session("anthropic").await.unwrap();
    let (transit, dials) = blackhole_transit(None);
    let Some(srv) = start_server(
        offline_auditor(),
        state.clone(),
        Arc::new(HoldQueue::new()),
        None,
        Some(transit),
    )
    .await
    else {
        return;
    };

    let mut c = send_connect_raw(srv.bound_addr, "api.anthropic.com", None).await;
    tokio::time::sleep(Duration::from_millis(100)).await;
    assert_eq!(dials.load(Ordering::SeqCst), 1);
    let t0 = Instant::now();
    srv.guard.abort_active_tunnels();
    let head = read_head_labeled(&mut c, Duration::from_millis(300), "s16-ai-direct").await;
    let elapsed = t0.elapsed();
    assert!(
        elapsed < Duration::from_millis(300) && head.starts_with("HTTP/1.1 403"),
        "expected <300ms 403 abort, took {elapsed:?}: {head}"
    );

    // 2. Unrouted AI `connect_ai_transit` over blackhole chained proxy aborted with 0 direct fallback.
    let Some(bh_cp) = spawn_blackhole_tcp_listener().await else {
        return;
    };
    let (transit_cp, dials_cp) = blackhole_transit(Some(format!("http://{bh_cp}")));
    let state_cp = AppState::new_in_memory();
    state_cp
        .allow_provider_for_session("anthropic")
        .await
        .unwrap();
    let Some(srv_cp) = start_server(
        offline_auditor(),
        state_cp.clone(),
        Arc::new(HoldQueue::new()),
        None,
        Some(transit_cp),
    )
    .await
    else {
        return;
    };
    let mut c_cp = send_connect_raw(srv_cp.bound_addr, "claude.ai", None).await;
    tokio::time::sleep(Duration::from_millis(100)).await;
    let t0 = Instant::now();
    srv_cp.guard.abort_active_tunnels();
    let head_cp = read_head_labeled(&mut c_cp, Duration::from_millis(300), "s16-ai-chained").await;
    assert!(
        t0.elapsed() < Duration::from_millis(300) && head_cp.starts_with("HTTP/1.1 403"),
        "expected <300ms 403 abort on chained blackhole: {head_cp}"
    );
    assert_eq!(dials_cp.load(Ordering::SeqCst), 0);
    assert_eq!(srv_cp.direct_connect_count(), 0);

    // 3. Payment/KYC `connect_ai_transit` in `transit_tunnel` aborted by kill-switch in <300ms,
    //    and non-AI `connect_transit` aborted by shutdown in <300ms.
    let (transit_t, _) = blackhole_transit(None);
    let state_t = AppState::new_in_memory();
    let Some(srv_t) = start_server(
        offline_auditor(),
        state_t.clone(),
        Arc::new(HoldQueue::new()),
        None,
        Some(transit_t),
    )
    .await
    else {
        return;
    };
    let mut c_pay = send_connect_raw(srv_t.bound_addr, "api.stripe.com", None).await;
    tokio::time::sleep(Duration::from_millis(100)).await;
    let t0 = Instant::now();
    srv_t.guard.set_manual_killswitch(true, &state_t).await;
    let pay_head = read_head_labeled(&mut c_pay, Duration::from_millis(300), "s16-pay-ks").await;
    assert!(
        t0.elapsed() < Duration::from_millis(300) && pay_head.starts_with("HTTP/1.1 503"),
        "expected <300ms 503 on payment killswitch: {pay_head}"
    );

    let mut c_non_ai = send_connect_raw(srv_t.bound_addr, "ghcr.io", None).await;
    tokio::time::sleep(Duration::from_millis(100)).await;
    let t0 = Instant::now();
    srv_t.guard.abort_all_tunnels_on_shutdown();
    let transit_head = read_head_labeled(
        &mut c_non_ai,
        Duration::from_millis(300),
        "s16-transit-shutdown",
    )
    .await;
    assert!(
        t0.elapsed() < Duration::from_millis(300) && transit_head.starts_with("HTTP/1.1 503"),
        "expected <300ms 503 on transit shutdown abort: {transit_head}"
    );
}

#[tokio::test]
async fn scenario16_blackhole_route_entry_and_step3_audit_aborted_under_300ms() {
    let Some(bh_socks) = spawn_blackhole_tcp_listener().await else {
        return;
    };

    // 1. Routed `connect_route_with_wake_retry` aborted by RouteWatch::stale() and kill-switch <300ms.
    let state = AppState::new_in_memory();
    state
        .upsert_route(socks5_route("bh-route", bh_socks.port()))
        .await
        .unwrap();
    state
        .bind_provider_route("anthropic", Some("bh-route"))
        .await
        .unwrap();
    state.allow_provider_for_session("anthropic").await.unwrap();
    let Some(srv) = start_server(
        offline_auditor(),
        state.clone(),
        Arc::new(HoldQueue::new()),
        None,
        None,
    )
    .await
    else {
        return;
    };

    let mut c_route = send_connect_raw(srv.bound_addr, "claude.ai", None).await;
    tokio::time::sleep(Duration::from_millis(100)).await;
    let t0 = Instant::now();
    state
        .bind_provider_route("anthropic", Some(DIRECT_ROUTE_ID))
        .await
        .unwrap();
    let head_stale =
        read_head_labeled(&mut c_route, Duration::from_millis(300), "s16-route-stale").await;
    assert!(
        t0.elapsed() < Duration::from_millis(300) && head_stale.starts_with("HTTP/1.1 503"),
        "expected <300ms 503 on RouteWatch::stale: {head_stale}"
    );

    // Re-bind blackhole route and abort via manual kill-switch.
    state
        .bind_provider_route("anthropic", Some("bh-route"))
        .await
        .unwrap();
    let mut c_ks = send_connect_raw(srv.bound_addr, "claude.ai", None).await;
    tokio::time::sleep(Duration::from_millis(100)).await;
    let t0 = Instant::now();
    srv.guard.set_manual_killswitch(true, &state).await;
    let head_ks = read_head_labeled(&mut c_ks, Duration::from_millis(300), "s16-route-ks").await;
    assert!(
        t0.elapsed() < Duration::from_millis(300) && head_ks.starts_with("HTTP/1.1 403"),
        "expected <300ms 403 on routed kill-switch: {head_ks}"
    );

    // 2. Step-3 `evaluate_all_with` aborted by `abort_active_tunnels()` and `RouteWatch::stale()` <300ms.
    let state_step3 = AppState::new_in_memory();
    state_step3
        .upsert_route(socks5_route("r-new", bh_socks.port()))
        .await
        .unwrap();
    let Some(srv_s3) = start_server(
        blackhole_audit_auditor(),
        state_step3.clone(),
        Arc::new(HoldQueue::new()),
        None,
        None,
    )
    .await
    else {
        return;
    };
    let mut c_s3_abort = send_connect_raw(srv_s3.bound_addr, "api.openai.com", None).await;
    tokio::time::sleep(Duration::from_millis(100)).await;
    let t0 = Instant::now();
    srv_s3.guard.abort_active_tunnels();
    let head_s3 =
        read_head_labeled(&mut c_s3_abort, Duration::from_millis(300), "s16-s3-abort").await;
    assert!(
        t0.elapsed() < Duration::from_millis(300) && head_s3.starts_with("HTTP/1.1 403"),
        "expected <300ms 403 on Step-3 abort_active_tunnels: {head_s3}"
    );

    let mut c_s3_route = send_connect_raw(srv_s3.bound_addr, "api.openai.com", None).await;
    tokio::time::sleep(Duration::from_millis(100)).await;
    let t0 = Instant::now();
    state_step3
        .bind_provider_route("openai", Some("r-new"))
        .await
        .unwrap();
    let head_s3_route =
        read_head_labeled(&mut c_s3_route, Duration::from_millis(300), "s16-s3-route").await;
    assert!(
        t0.elapsed() < Duration::from_millis(300) && head_s3_route.starts_with("HTTP/1.1 503"),
        "expected <300ms 503 on Step-3 RouteWatch::stale: {head_s3_route}"
    );

    // 3. Clean Room alias `connect_route_with_wake_retry` aborted by route disable in <300ms.
    let state_alias = AppState::new_in_memory();
    state_alias
        .upsert_route(socks5_route("alias-bh", bh_socks.port()))
        .await
        .unwrap();
    let Some(srv_main) = start_server(
        offline_auditor(),
        state_alias.clone(),
        Arc::new(HoldQueue::new()),
        None,
        None,
    )
    .await
    else {
        return;
    };
    let alias = Arc::new(
        srv_main
            .bind_alias(Some("alias-bh".to_string()))
            .await
            .expect("bind alias"),
    );
    let alias_addr = alias.bound_addr;
    let alias_task = tokio::spawn(async move { alias.run().await });
    let mut c_alias = send_connect_raw(alias_addr, "claude.ai", None).await;
    tokio::time::sleep(Duration::from_millis(100)).await;
    let t0 = Instant::now();
    state_alias
        .set_route_enabled("alias-bh", false)
        .await
        .unwrap();
    let head_alias =
        read_head_labeled(&mut c_alias, Duration::from_millis(300), "s16-alias-stale").await;
    assert!(
        t0.elapsed() < Duration::from_millis(300) && head_alias.starts_with("HTTP/1.1 503"),
        "expected <300ms 503 on alias route change: {head_alias}"
    );
    alias_task.abort();
}

#[tokio::test(start_paused = true)]
async fn scenario16_await_decision_for_bounds_non_popup_and_preserves_popup_and_wake_grace() {
    zastava_lib::sysproxy::force_os_dry_run();
    let state = AppState::new_in_memory();
    state
        .set_interception_behavior(InterceptionBehavior::AutoLockSilent)
        .await
        .unwrap();
    let hold_queue = Arc::new(HoldQueue::new());
    let guard = Arc::new(zastava_lib::proxy::NetworkGuard::new());
    guard.start_with_test_env(
        offline_auditor(),
        state.clone(),
        hold_queue.clone(),
        None,
        None,
    );
    guard.seed_baseline_for_test("1.1.1.1", "NL", None).await;

    // 1. Without active AskPopup (`current_alert().is_none()`), `!probe_in_flight`, outside WakeGrace:
    //    `await_decision_for` must fail-closed promptly (~5.7s) instead of hanging 75s.
    guard.on_os_sleep().await;
    assert_eq!(guard.gate_for(ProviderId::Anthropic), Gate::Pending);
    let t0 = tokio::time::Instant::now();
    let decision = guard.await_decision_for(ProviderId::Anthropic).await;
    let elapsed = t0.elapsed();
    assert_eq!(decision, Gate::Blocked);
    assert!(
        elapsed >= Duration::from_secs(5) && elapsed <= Duration::from_secs(7),
        "expected bounded 5-6s settle window without AskPopup, got {elapsed:?}"
    );

    // 2. With active interactive AskPopup (`current_alert().is_some()`): MUST NOT cut short at 6s!
    hold_queue.set_alert(RiskInterceptPayload {
        id: "alert-1".to_string(),
        provider: ProviderId::Anthropic,
        host: "claude.ai".to_string(),
        report: Some(zastava_lib::auditor::RiskReport {
            provider: ProviderId::Anthropic,
            overall_status: zastava_lib::auditor::OverallStatus::Red,
            trust_score: 10,
            telemetry: NetworkTelemetry {
                ip: "9.9.9.9".to_string(),
                country_code: "RU".to_string(),
                hostname: None,
                asn: Some(1),
                org: None,
                isp: None,
                timezone: None,
                resolved_at: current_timestamp(),
            },
            geo_result: zastava_lib::auditor::CheckResult::critical("GEO", "RU", None),
            pinning_result: zastava_lib::auditor::CheckResult::ok("PIN", "ok"),
            travel_result: zastava_lib::auditor::CheckResult::ok("TRV", "ok"),
            dnsbl_result: zastava_lib::auditor::CheckResult::ok("DNS", "ok"),
            dnsbl_clean_count: "0/0".to_string(),
            asn_result: zastava_lib::auditor::CheckResult::ok("ASN", "ok"),
            ipv6_result: zastava_lib::auditor::CheckResult::ok("V6", "ok"),
            timezone_result: zastava_lib::auditor::CheckResult::ok("TZ", "ok"),
            ipv6_exit: false,
            checks: vec![],
            unknown_count: 0,
            applicable_count: 14,
            incomplete: false,
            gateway_latency_ms: None,
            effective_passed_count: 14,
            effective_total_count: 14,
            dns_probe_exempt_count: 0,
            dns_probe_exempt: false,
        }),
        ttl_seconds: DEFAULT_HOLD_TTL_SECS,
        scope: "network".to_string(),
        network_change: None,
        is_simulation: false,
        detected_at_ms: 1,
        phase: PHASE_READY.to_string(),
        gate_reason: Some("AskPopup active".to_string()),
        checkout_risk: None,
        affected_providers: Vec::new(),
    });
    guard.on_os_sleep().await;
    assert_eq!(guard.gate_for(ProviderId::Anthropic), Gate::Pending);
    let g_popup = Arc::clone(&guard);
    let mut handle =
        tokio::spawn(async move { g_popup.await_decision_for(ProviderId::Anthropic).await });
    tokio::time::sleep(Duration::from_secs(15)).await;
    assert!(
        tokio::time::timeout(Duration::from_millis(10), &mut handle)
            .await
            .is_err(),
        "await_decision_for must keep waiting while interactive AskPopup is open"
    );
    guard.sync_gates_with_state(&state).await;
    assert_eq!(handle.await.unwrap(), Gate::Open);
    hold_queue.remove("alert-1").await;

    // 3. During active WakeGrace without popup: MUST NOT cut short at 6s while WakeGrace is active!
    assert!(guard.on_os_wake().await);
    assert_eq!(guard.gate_for(ProviderId::Anthropic), Gate::Pending);
    let g_wake = Arc::clone(&guard);
    let mut handle_wake =
        tokio::spawn(async move { g_wake.await_decision_for(ProviderId::Anthropic).await });
    tokio::time::sleep(Duration::from_secs(10)).await;
    assert!(
        tokio::time::timeout(Duration::from_millis(10), &mut handle_wake)
            .await
            .is_err(),
        "await_decision_for must not time out prematurely during active WakeGrace"
    );
    guard.sync_gates_with_state(&state).await;
    assert_eq!(handle_wake.await.unwrap(), Gate::Open);

    // 4. AutoAllowTrusted without active popup also bounds wait to 5-6s instead of 75s.
    guard.clear_wake_grace();
    state
        .set_interception_behavior(InterceptionBehavior::AutoAllowTrusted)
        .await
        .unwrap();
    guard.on_os_sleep().await;
    assert_eq!(guard.gate_for(ProviderId::Anthropic), Gate::Pending);
    let t0_allow = tokio::time::Instant::now();
    let allow_decision = guard.await_decision_for(ProviderId::Anthropic).await;
    let allow_elapsed = t0_allow.elapsed();
    assert_eq!(allow_decision, Gate::Blocked);
    assert!(
        allow_elapsed >= Duration::from_secs(5) && allow_elapsed <= Duration::from_secs(7),
        "expected bounded 5-6s settle under AutoAllowTrusted without popup, got {allow_elapsed:?}"
    );
}
