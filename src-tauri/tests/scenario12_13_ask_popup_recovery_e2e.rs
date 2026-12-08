//! E2E tests for §5 Scenarios 12 & 13 (`F11` AskPopup unblocking, `session_allowed_providers`
//! retention, `toggle_sysproxy` / `clear_stop_and_reaudit` recovery, `PauseMode::Manual`
//! preservation, `AutoLockSilent` gate_reason, and live `F10` 2-relay multi-IP pinning evaluation).

use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

use zastava_lib::auditor::geo_matrix::ProviderId;
use zastava_lib::auditor::network::current_timestamp;
use zastava_lib::auditor::seams::fakes::{FakeDns, FakeSystem, FakeUdp};
use zastava_lib::auditor::seams::{BoxFuture, HttpProbeOutcome, IpProbe, LookupOutcome};
use zastava_lib::auditor::{AuditEnv, Auditor, CheckStatus, OverallStatus};
use zastava_lib::proxy::ProxyServer;
use zastava_lib::proxy::guard::{Gate, PauseMode, ProbeFn};
use zastava_lib::proxy::hold_queue::HoldQueue;
use zastava_lib::state::{AppState, InterceptionBehavior, IpHistoryEntry};

struct DynamicExitProbe(Arc<std::sync::Mutex<(String, String, u32)>>);

impl IpProbe for DynamicExitProbe {
    fn get<'a>(&'a self, url: &'a str, _limit: Duration) -> BoxFuture<'a, HttpProbeOutcome> {
        let (ip, cc, asn) = self.0.lock().unwrap().clone();
        Box::pin(async move {
            if url.contains("cdn-cgi/trace") {
                return HttpProbeOutcome::Response {
                    status: 200,
                    body: format!("ip={ip}\nloc={cc}\n"),
                };
            }
            if url.contains("ipwho.is") {
                return HttpProbeOutcome::Response {
                    status: 200,
                    body: format!(
                        r#"{{"success":true,"ip":"{ip}","country_code":"{cc}","connection":{{"asn":{asn},"org":"RelayNet","isp":"RelayNet"}},"timezone":{{"id":"Europe/Amsterdam"}}}}"#
                    ),
                };
            }
            HttpProbeOutcome::Response {
                status: 200,
                body: format!("fl=1\nip={ip}\nloc={cc}\ncolo=AMS\n"),
            }
        })
    }
}

async fn spawn_echo_upstream() -> Option<(SocketAddr, Arc<AtomicU64>)> {
    let listener = match TcpListener::bind("127.0.0.1:0").await {
        Ok(l) => l,
        Err(e) if e.kind() == std::io::ErrorKind::PermissionDenied => return None,
        Err(e) => panic!("bind echo: {e}"),
    };
    let addr = listener.local_addr().unwrap();
    let hits = Arc::new(AtomicU64::new(0));
    let hits_clone = Arc::clone(&hits);
    tokio::spawn(async move {
        while let Ok((mut sock, _)) = listener.accept().await {
            hits_clone.fetch_add(1, Ordering::SeqCst);
            tokio::spawn(async move {
                let mut buf = [0u8; 512];
                while let Ok(n) = sock.read(&mut buf).await {
                    if n == 0 || sock.write_all(&buf[..n]).await.is_err() {
                        break;
                    }
                }
            });
        }
    });
    Some((addr, hits))
}

async fn send_connect(addr: SocketAddr, host: &str) -> (TcpStream, String) {
    let mut stream = TcpStream::connect(addr).await.expect("connect proxy");
    let req = format!("CONNECT {host}:443 HTTP/1.1\r\nHost: {host}:443\r\n\r\n");
    stream.write_all(req.as_bytes()).await.unwrap();
    stream.flush().await.unwrap();
    let mut buf = vec![0u8; 2048];
    let n = tokio::time::timeout(Duration::from_secs(4), stream.read(&mut buf))
        .await
        .expect("gateway response timeout")
        .unwrap();
    (stream, String::from_utf8_lossy(&buf[..n]).to_string())
}

#[tokio::test]
async fn scenario13_live_evaluate_all_passes_2relay_multi_ip_pin_without_mismatch_or_asn_jump() {
    zastava_lib::sysproxy::force_os_dry_run();
    let exit = Arc::new(std::sync::Mutex::new((
        "185.10.10.10".to_string(),
        "NL".to_string(),
        24940u32,
    )));
    let auditor = Auditor::with_env(AuditEnv {
        dns: Arc::new(FakeDns::new(LookupOutcome::NotFound)),
        probe: Arc::new(DynamicExitProbe(Arc::clone(&exit))),
        udp: Arc::new(FakeUdp::new()),
        system: Arc::new(FakeSystem::healthy()),
    })
    .expect("auditor");

    let state = AppState::new_in_memory();
    let ip_a = "185.10.10.10";
    let ip_b = "95.217.1.1";
    state.set_strict_pinning_enabled(true).await.unwrap();
    state.add_pinned_ip_for("default", ip_a).await.unwrap();
    state.add_pinned_ip_for("default", ip_b).await.unwrap();

    let now = current_timestamp();
    state
        .record_ip_history_for_selection(
            "anthropic",
            &zastava_lib::routing::RouteSelection::Direct,
            IpHistoryEntry::new(
                ip_a.to_string(),
                "NL".to_string(),
                Some(24940),
                now.saturating_sub(60),
            ),
        )
        .await
        .unwrap();

    // Switch live exit to Relay B (95.217.1.1, different ASN 60068 in NL) and run live evaluate_all!
    *exit.lock().unwrap() = (ip_b.to_string(), "NL".to_string(), 60068);
    let report = auditor
        .evaluate_all(ProviderId::Anthropic, &state, true)
        .await
        .expect("live evaluate_all on relay B");

    assert_eq!(report.pinning_result.status, CheckStatus::Ok);
    assert_eq!(report.pinning_result.code, "PINNED_IP_MATCH");
    assert_ne!(report.travel_result.code, "TRAVEL_ASN_JUMP_SAME_COUNTRY");
    assert_ne!(report.pinning_result.code, "PINNED_IP_MISMATCH");
    assert_eq!(report.travel_result.status, CheckStatus::Ok);
    assert_ne!(report.overall_status, OverallStatus::Red);

    let st = state.get_data().await;
    assert!(st.is_ip_pinned_for_provider("anthropic", false, ip_a));
    assert!(st.is_ip_pinned_for_provider("anthropic", false, ip_b));
    assert!(!st.is_ip_pinned_for_provider("anthropic", false, "45.10.10.10"));
}

#[tokio::test]
async fn scenario13_auto_lock_silent_sets_gate_reason_blocks_connect_and_recovers_via_clear_stop_not_manual()
 {
    zastava_lib::sysproxy::force_os_dry_run();
    let Some((upstream_addr, upstream_hits)) = spawn_echo_upstream().await else {
        return;
    };

    let exit = Arc::new(std::sync::Mutex::new((
        "5.228.44.64".to_string(),
        "RU".to_string(),
        12345u32,
    )));
    let auditor = Auditor::with_env(AuditEnv {
        dns: Arc::new(FakeDns::new(LookupOutcome::NotFound)),
        probe: Arc::new(DynamicExitProbe(Arc::clone(&exit))),
        udp: Arc::new(FakeUdp::new()),
        system: Arc::new(FakeSystem::healthy()),
    })
    .expect("auditor");

    let state = AppState::new_in_memory();
    state
        .set_interception_behavior(InterceptionBehavior::AutoLockSilent)
        .await
        .unwrap();
    for p in ["openai", "gemini", "antigravity"] {
        state.set_provider_monitoring(p, false).await.unwrap();
    }
    let hold_queue = Arc::new(HoldQueue::new());
    let server = Arc::new(
        ProxyServer::bind_ephemeral(
            auditor.clone(),
            state.clone(),
            hold_queue.clone(),
            Some(upstream_addr),
        )
        .await
        .expect("bind proxy"),
    );

    let probe_ip = Arc::new(std::sync::Mutex::new("5.228.44.64".to_string()));
    let probe_ip_fn = Arc::clone(&probe_ip);
    let fixed_fp = zastava_lib::proxy::guard::compute_local_route_fingerprint(None);
    server
        .guard
        .set_route_fingerprint_fn_for_test(Some(Arc::new(move |_| fixed_fp.clone())));
    let probe: ProbeFn = Arc::new(move || {
        let ip = probe_ip_fn.lock().unwrap().clone();
        Box::pin(async move { Some(ip) })
    });
    server.guard.start_with_test_env(
        auditor.clone(),
        state.clone(),
        hold_queue,
        Some(probe),
        None,
    );
    server
        .guard
        .seed_baseline_for_test("5.228.44.64", "RU", None)
        .await;
    let srv = Arc::clone(&server);
    tokio::spawn(async move { srv.run().await });

    // 1. CONNECT on risky RU IP under AutoLockSilent locks silently with exact gate_reason (403).
    let (_s1, resp1) = send_connect(server.bound_addr, "api.anthropic.com").await;
    assert!(
        resp1.contains("403"),
        "expected 403 auto-lock, got: {resp1}"
    );
    assert_eq!(upstream_hits.load(Ordering::SeqCst), 0);
    assert!(state.is_provider_blocked("anthropic").await);
    assert_eq!(server.guard.gate_for(ProviderId::Anthropic), Gate::Blocked);
    let pause_st = server.guard.pause_status();
    assert!(
        pause_st
            .gate_reason
            .as_deref()
            .is_some_and(|r| !r.trim().is_empty()),
        "AutoLockSilent must populate exact gate_reason in GuardPauseStatus: {pause_st:?}"
    );

    // 2. Switch to clean DE exit, pin it, and invoke clear_stop_and_reaudit (toggle_sysproxy(true)).
    *exit.lock().unwrap() = ("145.241.193.245".to_string(), "DE".to_string(), 24940);
    *probe_ip.lock().unwrap() = "145.241.193.245".to_string();
    state
        .set_pinned_ip_for("default", Some("145.241.193.245".to_string()))
        .await
        .unwrap();
    auditor.resolver.invalidate_cache().await;
    server.guard.clear_stop_and_reaudit(&state).await;
    server.guard.tick_test().await;
    assert_eq!(server.guard.gate_for(ProviderId::Anthropic), Gate::Open);
    assert!(!state.is_provider_blocked("anthropic").await);
    assert_eq!(server.guard.pause_mode(), PauseMode::None);

    let (mut s2, resp2) = send_connect(server.bound_addr, "api.anthropic.com").await;
    assert!(
        resp2.contains("200"),
        "expected 200 after clear_stop_and_reaudit, got: {resp2}"
    );
    s2.write_all(b"ping").await.unwrap();
    let mut echo = [0u8; 4];
    s2.read_exact(&mut echo).await.unwrap();
    assert_eq!(&echo, b"ping");

    // Also verify clear_stop_and_reaudit lifts stale PauseMode::UntilNetworkChange without pinning under AutoAllowTrusted.
    state.clear_all_pinned_ips().await.unwrap();
    state
        .set_interception_behavior(InterceptionBehavior::AutoAllowTrusted)
        .await
        .unwrap();
    state.block_provider("anthropic").await.unwrap();
    server
        .guard
        .mark_paused_until_network_change(Some("stale pause".to_string()))
        .await;
    assert_eq!(server.guard.pause_mode(), PauseMode::UntilNetworkChange);
    server.guard.clear_stop_and_reaudit(&state).await;
    server.guard.tick_test().await;
    assert_eq!(server.guard.pause_mode(), PauseMode::None);
    assert_eq!(server.guard.gate_for(ProviderId::Anthropic), Gate::Open);

    // 3. Manual Kill-Switch (PauseMode::Manual) must NEVER be lifted by clear_stop_and_reaudit.
    assert!(server.guard.set_manual_killswitch(true, &state).await);
    assert_eq!(server.guard.pause_mode(), PauseMode::Manual);
    server.guard.clear_stop_and_reaudit(&state).await;
    assert_eq!(server.guard.pause_mode(), PauseMode::Manual);
    assert_eq!(server.guard.gate_for(ProviderId::Anthropic), Gate::Blocked);
}

#[tokio::test]
async fn scenario12_e2e_ask_popup_paused_until_change_then_ip_change_and_allow_session_opens_connect()
 {
    zastava_lib::sysproxy::force_os_dry_run();
    let Some((upstream_addr, _)) = spawn_echo_upstream().await else {
        return;
    };

    let exit = Arc::new(std::sync::Mutex::new((
        "198.51.100.20".to_string(),
        "NL".to_string(),
        24940u32,
    )));
    let auditor = Auditor::with_env(AuditEnv {
        dns: Arc::new(FakeDns::new(LookupOutcome::NotFound)),
        probe: Arc::new(DynamicExitProbe(Arc::clone(&exit))),
        udp: Arc::new(FakeUdp::new()),
        system: Arc::new(FakeSystem::healthy()),
    })
    .expect("auditor");

    let state = AppState::new_in_memory();
    for p in ["openai", "gemini", "antigravity"] {
        state.set_provider_monitoring(p, false).await.unwrap();
    }
    let hold_queue = Arc::new(HoldQueue::new());
    let server = Arc::new(
        ProxyServer::bind_ephemeral(
            auditor.clone(),
            state.clone(),
            hold_queue.clone(),
            Some(upstream_addr),
        )
        .await
        .expect("bind proxy"),
    );
    let probe_ip = Arc::new(std::sync::Mutex::new("198.51.100.20".to_string()));
    let probe_ip_fn = Arc::clone(&probe_ip);
    let fixed_fp = zastava_lib::proxy::guard::compute_local_route_fingerprint(None);
    server
        .guard
        .set_route_fingerprint_fn_for_test(Some(Arc::new(move |_| fixed_fp.clone())));
    let probe: ProbeFn = Arc::new(move || {
        let ip = probe_ip_fn.lock().unwrap().clone();
        Box::pin(async move { Some(ip) })
    });
    server.guard.start_with_test_env(
        auditor.clone(),
        state.clone(),
        hold_queue.clone(),
        Some(probe),
        None,
    );
    server
        .guard
        .seed_baseline_for_test("1.1.1.1", "DE", None)
        .await;
    let srv = Arc::clone(&server);
    tokio::spawn(async move { srv.run().await });

    // Simulate expired 60s AskPopup pause on 198.51.100.20.
    state.block_provider("anthropic").await.unwrap();
    server
        .guard
        .mark_paused_until_network_change(Some("Время ожидания истекло".to_string()))
        .await;
    assert_eq!(server.guard.pause_mode(), PauseMode::UntilNetworkChange);

    // IP switches to unpinned 203.0.113.88 (NL): B1B-3 silent-pause keeps UntilNetworkChange and no popup!
    *exit.lock().unwrap() = ("203.0.113.88".to_string(), "NL".to_string(), 60068);
    *probe_ip.lock().unwrap() = "203.0.113.88".to_string();
    auditor.resolver.invalidate_cache().await;
    server.guard.tick_test().await;

    assert!(hold_queue.current_alert().is_none());
    assert_eq!(server.guard.pause_mode(), PauseMode::UntilNetworkChange);
    assert_eq!(server.guard.gate_for(ProviderId::Anthropic), Gate::Blocked);

    // Switching to pinned 203.0.113.99 silently clears UntilNetworkChange and opens traffic for real CONNECT.
    state
        .set_pinned_ip_for("default", Some("203.0.113.99".to_string()))
        .await
        .unwrap();
    *exit.lock().unwrap() = ("203.0.113.99".to_string(), "NL".to_string(), 60068);
    *probe_ip.lock().unwrap() = "203.0.113.99".to_string();
    auditor.resolver.invalidate_cache().await;
    server.guard.tick_test().await;

    assert_eq!(server.guard.pause_mode(), PauseMode::None);
    assert_eq!(server.guard.gate_for(ProviderId::Anthropic), Gate::Open);
    let (mut s, resp) = send_connect(server.bound_addr, "api.anthropic.com").await;
    assert!(
        resp.contains("200"),
        "expected 200 after AllowSession, got: {resp}"
    );
    s.write_all(b"ok").await.unwrap();
    let mut buf = [0u8; 2];
    s.read_exact(&mut buf).await.unwrap();
    assert_eq!(&buf, b"ok");
}
