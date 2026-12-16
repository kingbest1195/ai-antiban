//! End-to-End and integration tests for v3.3.1 Sleep/Wake lifecycle,
//! clock-jump fallback, cache invalidation, 20s wake-recovery grace, and NTP rollback protection.

use std::net::{IpAddr, Ipv4Addr};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::time::{Duration, Instant, SystemTime};

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

use zastava_lib::auditor::geo_matrix::ProviderId;
use zastava_lib::auditor::network::{NetworkTelemetry, current_timestamp};
use zastava_lib::auditor::payment_readiness::{PaymentReadinessInput, evaluate_payment_readiness};
use zastava_lib::auditor::seams::fakes::{FakeDns, FakeProbe, FakeSystem, FakeUdp};
use zastava_lib::auditor::seams::{BoxFuture, HttpProbeOutcome, IpProbe, LookupOutcome};
use zastava_lib::auditor::{
    AuditEnv, AuditProtectionFlags, Auditor, CheckResult, OverallStatus, RiskReport,
};
use zastava_lib::proxy::guard::{ProbeFn, ResolveFn};
use zastava_lib::proxy::hold_queue::{HoldQueue, PHASE_FAILED};
use zastava_lib::proxy::server::{CheckoutGuardState, RouteReportCache};
use zastava_lib::proxy::transit::DnsCache;
use zastava_lib::proxy::{
    ClockJumpDetector, ClockJumpKind, Gate, NetworkGuard, PauseMode, ProxyServer,
    WakeEventDeduplicator, os_caches_populated_for_test, seed_os_caches_for_test,
};
use zastava_lib::state::{AppState, InterceptionBehavior};

static GLOBAL_WAKE_TEST_LOCK: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

fn test_auditor(probe_outcome: HttpProbeOutcome) -> Auditor {
    let env = AuditEnv {
        dns: Arc::new(FakeDns::new(LookupOutcome::NotFound)),
        probe: Arc::new(FakeProbe::new(probe_outcome)),
        udp: Arc::new(FakeUdp::new()),
        system: Arc::new(FakeSystem::healthy()),
    };
    Auditor::with_env(env).expect("test auditor")
}

fn green_nl_telemetry(ip: &str) -> NetworkTelemetry {
    NetworkTelemetry {
        ip: ip.to_string(),
        country_code: "NL".to_string(),
        hostname: Some("nl.vpn.example.net".to_string()),
        asn: Some(20473),
        org: Some("Choopa".to_string()),
        isp: Some("Choopa".to_string()),
        timezone: Some("Europe/Amsterdam".to_string()),
        resolved_at: current_timestamp(),
    }
}

fn green_nl_report(provider: ProviderId, ip: &str) -> RiskReport {
    let ok = CheckResult::ok("OK", "ok");
    RiskReport {
        provider,
        overall_status: OverallStatus::Green,
        trust_score: 95,
        telemetry: green_nl_telemetry(ip),
        geo_result: ok.clone(),
        pinning_result: ok.clone(),
        travel_result: ok.clone(),
        dnsbl_result: ok.clone(),
        dnsbl_clean_count: "4/4".to_string(),
        asn_result: ok.clone(),
        ipv6_result: ok.clone(),
        timezone_result: ok.clone(),
        ipv6_exit: false,
        checks: vec![ok],
        unknown_count: 0,
        applicable_count: 8,
        incomplete: false,
        gateway_latency_ms: Some(12),
        effective_passed_count: 14,
        effective_total_count: 14,
        dns_probe_exempt_count: 0,
        dns_probe_exempt: false,
    }
}

struct ToggleProbe {
    online: Arc<AtomicBool>,
}

impl IpProbe for ToggleProbe {
    fn get<'a>(&'a self, url: &'a str, _limit: Duration) -> BoxFuture<'a, HttpProbeOutcome> {
        let is_up = self.online.load(Ordering::SeqCst);
        let url = url.to_string();
        Box::pin(async move {
            if is_up && url.contains("ipwho.is") {
                HttpProbeOutcome::Response {
                    status: 200,
                    body: r#"{"ip":"94.142.241.10","country_code":"NL","connection":{"asn":1136,"org":"KPN B.V.","isp":"KPN B.V.","domain":"kpn.net"},"timezone":{"id":"Europe/Amsterdam"}}"#.to_string(),
                }
            } else {
                HttpProbeOutcome::Timeout
            }
        })
    }
}

fn toggle_env(
    online: &Arc<AtomicBool>,
    probe_calls: Option<Arc<AtomicU64>>,
) -> (Auditor, ProbeFn, ResolveFn) {
    let auditor = Auditor::with_env(AuditEnv {
        dns: Arc::new(FakeDns::new(LookupOutcome::NotFound)),
        probe: Arc::new(ToggleProbe {
            online: Arc::clone(online),
        }),
        udp: Arc::new(FakeUdp::new()),
        system: Arc::new(FakeSystem::healthy()),
    })
    .expect("toggle auditor");
    auditor.set_protection_flags(AuditProtectionFlags {
        sysproxy_active: true,
        cli_or_sandbox_protection_active: true,
        os_pac_deferred: false,
    });
    let online_probe = Arc::clone(online);
    let online_resolve = Arc::clone(online);
    let probe: ProbeFn = Arc::new(move || {
        if let Some(c) = &probe_calls {
            c.fetch_add(1, Ordering::SeqCst);
        }
        let is_up = online_probe.load(Ordering::SeqCst);
        Box::pin(async move { is_up.then(|| "94.142.241.10".to_string()) })
    });
    let resolve: ResolveFn = Arc::new(move || {
        let is_up = online_resolve.load(Ordering::SeqCst);
        Box::pin(async move {
            if is_up {
                Ok(green_nl_telemetry("94.142.241.10"))
            } else {
                Err("network unreachable".to_string())
            }
        })
    });
    (auditor, probe, resolve)
}

async fn offline_guard(
    behavior: InterceptionBehavior,
) -> (AppState, Arc<HoldQueue>, Arc<NetworkGuard>) {
    let state = AppState::new_in_memory();
    state.set_interception_behavior(behavior).await.unwrap();
    let hold_queue = Arc::new(HoldQueue::new());
    let guard = Arc::new(NetworkGuard::new());
    let probe: ProbeFn = Arc::new(|| Box::pin(async { None }));
    let resolve: ResolveFn =
        Arc::new(|| Box::pin(async { Err("network unreachable".to_string()) }));
    guard.start_with_test_env(
        test_auditor(HttpProbeOutcome::Timeout),
        state.clone(),
        hold_queue.clone(),
        Some(probe),
        Some(resolve),
    );
    guard
        .seed_baseline_for_test("94.142.241.10", "NL", None)
        .await;
    (state, hold_queue, guard)
}

async fn spawn_echo_upstream() -> Option<(std::net::SocketAddr, Arc<AtomicU64>)> {
    let listener = match TcpListener::bind("127.0.0.1:0").await {
        Ok(l) => l,
        Err(e) if e.kind() == std::io::ErrorKind::PermissionDenied => return None,
        Err(e) => panic!("bind echo upstream: {e}"),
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

async fn send_connect_expect_timeout_or_resp(
    addr: std::net::SocketAddr,
    host: &str,
    wait: Duration,
) -> Option<String> {
    let mut stream = TcpStream::connect(addr).await.expect("connect proxy");
    let req = format!("CONNECT {host}:443 HTTP/1.1\r\nHost: {host}:443\r\n\r\n");
    stream.write_all(req.as_bytes()).await.unwrap();
    stream.flush().await.unwrap();
    let mut buf = vec![0u8; 2048];
    match tokio::time::timeout(wait, stream.read(&mut buf)).await {
        Ok(Ok(n)) => Some(String::from_utf8_lossy(&buf[..n]).to_string()),
        Ok(Err(_)) | Err(_) => None,
    }
}

#[test]
fn scenario_1_clock_jump_detector_catches_macos_frozen_instant_and_ntp_rollback() {
    let inst0 = Instant::now();
    let sys0 = SystemTime::UNIX_EPOCH + Duration::from_secs(1_700_000_000);
    let mut detector = ClockJumpDetector::with_clocks(inst0, sys0);

    // Regular 250ms guard ticks do not trigger.
    assert!(
        detector
            .check_at(
                inst0 + Duration::from_millis(250),
                sys0 + Duration::from_millis(250)
            )
            .is_none()
    );

    // 8-hour macOS sleep where Instant only advances 50ms while SystemTime jumps +8h.
    let inst1 = inst0 + Duration::from_millis(300);
    let sys1 = sys0 + Duration::from_secs(8 * 3600) + Duration::from_millis(250);
    let ev_fwd = detector
        .check_at(inst1, sys1)
        .expect("8h SystemTime jump with frozen Instant must trigger");
    assert_eq!(ev_fwd.kind, ClockJumpKind::Forward);
    assert!(ev_fwd.delta_secs > 28_700.0);

    // Backward NTP step of 25s while Instant advances 250ms.
    let ev_back = detector
        .check_at(
            inst1 + Duration::from_millis(250),
            sys1 - Duration::from_secs(25),
        )
        .expect("25s backward NTP jump must trigger");
    assert_eq!(ev_back.kind, ClockJumpKind::Backward);
    assert!(ev_back.delta_secs > 25.0);
}

#[tokio::test]
async fn scenario_2_sleep_forces_fail_closed_pending_revokes_session_and_prevents_wake_leak() {
    let _serial = GLOBAL_WAKE_TEST_LOCK.lock().await;
    zastava_lib::sysproxy::force_os_dry_run();
    let Some((upstream_addr, upstream_hits)) = spawn_echo_upstream().await else {
        return;
    };

    let auditor = test_auditor(HttpProbeOutcome::Timeout);
    auditor
        .resolver
        .set_cached(green_nl_telemetry("94.142.241.10"))
        .await;
    auditor
        .resolver
        .seed_last_route_client_for_test("route-1")
        .await;

    let state = AppState::new_in_memory();
    state
        .allow_provider_for_session("anthropic")
        .await
        .expect("seed session allowance");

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
    let guard = Arc::clone(&server.guard);
    let offline_probe: ProbeFn = Arc::new(|| Box::pin(async { None }));
    let resolve: ResolveFn =
        Arc::new(|| Box::pin(async { Err("offline during wake".to_string()) }));
    guard.start_with_test_env(
        auditor.clone(),
        state.clone(),
        hold_queue,
        Some(offline_probe),
        Some(resolve),
    );
    guard
        .seed_baseline_for_test("94.142.241.10", "NL", None)
        .await;

    let mut abort_rx = guard.subscribe_tunnel_abort();
    let initial_abort = *abort_rx.borrow_and_update();
    let srv = Arc::clone(&server);
    let proxy_addr = server.bound_addr;
    let server_task = tokio::spawn(async move { srv.run().await });

    guard.on_os_sleep().await;

    assert!(guard.is_sleeping());
    assert_eq!(guard.gate_for(ProviderId::Anthropic), Gate::Pending);
    assert!(
        state.get_data().await.session_allowed_providers.is_empty(),
        "session_allowed_providers must be revoked on sleep"
    );
    assert!(
        !auditor.resolver.has_last_route_client_for_test().await,
        "last_route_client must be cleared on sleep"
    );
    assert!(
        *abort_rx.borrow_and_update() > initial_abort,
        "active unrouted tunnels must be aborted on sleep"
    );

    // Wake while still offline: first CONNECT must stay held fail-closed with zero upstream hits.
    assert!(guard.on_os_wake().await);
    assert_eq!(guard.gate_for(ProviderId::Anthropic), Gate::Pending);

    let connect_res = send_connect_expect_timeout_or_resp(
        proxy_addr,
        "api.anthropic.com",
        Duration::from_millis(250),
    )
    .await;
    assert_eq!(
        upstream_hits.load(Ordering::SeqCst),
        0,
        "CONNECT right after wake while offline must never leak to upstream (resp={connect_res:?})"
    );
    server_task.abort();
}

#[tokio::test]
async fn scenario_3_wake_invalidates_all_caches() {
    let _serial = GLOBAL_WAKE_TEST_LOCK.lock().await;
    zastava_lib::sysproxy::force_os_dry_run();
    let auditor = test_auditor(HttpProbeOutcome::Timeout);
    let guard = Arc::new(NetworkGuard::new());
    guard.start_with_test_env(
        auditor.clone(),
        AppState::new_in_memory(),
        Arc::new(HoldQueue::new()),
        None,
        None,
    );

    // 1) IFACE_CACHE + DNS_CACHE
    seed_os_caches_for_test();
    assert_eq!(os_caches_populated_for_test(), (true, true));

    // 2) CheckCache
    let _ = auditor
        .resolver
        .check_cache()
        .dnsbl
        .get_or_compute("1.2.3.4", Duration::from_secs(600), |_| true, async {
            (CheckResult::ok("DNSBL", "clean"), "clean".to_string())
        })
        .await;
    assert!(!auditor.resolver.check_cache().dnsbl.is_empty().await);

    // 3) RouteReportCache
    let route_cache = RouteReportCache::default();
    route_cache
        .seed_for_test(
            ProviderId::Anthropic,
            "route-nl",
            green_nl_report(ProviderId::Anthropic, "94.142.241.10"),
        )
        .await;
    assert_eq!(route_cache.len_for_test().await, 1);

    // 4) DnsCache (transit)
    let dns_cache = DnsCache::new(
        Arc::new(|_| Box::pin(async { Ok(vec![IpAddr::V4(Ipv4Addr::new(1, 2, 3, 4))]) })),
        Arc::new(Instant::now),
    );
    let _ = dns_cache.resolve("example.com").await.unwrap();
    assert_eq!(dns_cache.len(), 1);

    // 5) CheckoutGuardState
    let checkout_guard = CheckoutGuardState::new();
    checkout_guard.allow_domain_15m("checkout.stripe.com").await;
    checkout_guard
        .set_cached_report(evaluate_payment_readiness(&PaymentReadinessInput::default()))
        .await;
    assert!(
        checkout_guard
            .is_domain_allowed("checkout.stripe.com")
            .await
    );
    assert!(checkout_guard.cached_report().await.is_some());

    // 6) HealGuard
    zastava_lib::sysproxy::test_support::seed_global_heal_for_test("Wi-Fi");
    assert!(zastava_lib::sysproxy::test_support::is_global_heal_suspended_for_test("Wi-Fi"));

    // 7) last_route_client
    auditor
        .resolver
        .seed_last_route_client_for_test("route-nl")
        .await;
    assert!(auditor.resolver.has_last_route_client_for_test().await);

    // Trigger wake!
    assert!(guard.on_os_wake().await);

    assert_eq!(os_caches_populated_for_test(), (false, false));
    assert!(auditor.resolver.check_cache().dnsbl.is_empty().await);
    assert_eq!(route_cache.len_for_test().await, 0);
    assert!(dns_cache.is_empty());
    assert!(
        !checkout_guard
            .is_domain_allowed("checkout.stripe.com")
            .await
    );
    assert!(checkout_guard.cached_report().await.is_none());
    assert!(!zastava_lib::sysproxy::test_support::is_global_heal_suspended_for_test("Wi-Fi"));
    assert!(!auditor.resolver.has_last_route_client_for_test().await);
}

#[tokio::test(start_paused = true)]
async fn scenario_4_slow_wifi_and_vpn_recovery_stays_pending_without_phase_failed_or_autoblock() {
    let _serial = GLOBAL_WAKE_TEST_LOCK.lock().await;
    zastava_lib::sysproxy::force_os_dry_run();
    let online = Arc::new(AtomicBool::new(false));
    let probe_calls = Arc::new(AtomicU64::new(0));
    let (auditor, probe, resolve) = toggle_env(&online, Some(Arc::clone(&probe_calls)));
    let state = AppState::new_in_memory();
    state
        .set_interception_behavior(InterceptionBehavior::AskPopup)
        .await
        .unwrap();
    auditor
        .resolver
        .set_cached(green_nl_telemetry("94.142.241.10"))
        .await;

    let hold_queue = Arc::new(HoldQueue::new());
    let auditor_clone = auditor.clone();
    let guard = Arc::new(NetworkGuard::new());
    guard.start_with_test_env(
        auditor,
        state.clone(),
        hold_queue.clone(),
        Some(probe),
        Some(resolve),
    );
    guard
        .seed_baseline_for_test("94.142.241.10", "NL", None)
        .await;

    // Sleep -> Wake while Wi-Fi + VPN are still down.
    guard.on_os_sleep().await;
    assert!(guard.on_os_wake().await);
    assert!(guard.is_wake_grace_active());
    assert_eq!(guard.gate_for(ProviderId::Anthropic), Gate::Pending);

    // Start background loop and simulate 8 seconds of offline Wi-Fi/VPN negotiation.
    guard.start_loop_for_test();
    for _ in 0..8 {
        guard.reset_probe_timer_for_test().await;
        guard.wake();
        tokio::time::sleep(Duration::from_secs(1)).await;
    }

    // Must remain fail-closed Pending, WITHOUT PHASE_FAILED and WITHOUT UntilNetworkChange autoblock!
    assert_eq!(guard.gate_for(ProviderId::Anthropic), Gate::Pending);
    assert_eq!(guard.pause_mode(), PauseMode::None);
    assert!(state.get_data().await.blocked_providers.is_empty());
    assert!(
        hold_queue
            .current_alert()
            .is_none_or(|a| a.phase != PHASE_FAILED),
        "must not emit premature PHASE_FAILED during 20s wake grace"
    );

    // Now at second 9, Wi-Fi + VPN finish reconnecting with clean NL IP.
    online.store(true, Ordering::SeqCst);
    guard.wake();
    for _ in 0..40 {
        tokio::time::sleep(Duration::from_millis(250)).await;
        if guard.gate_for(ProviderId::Anthropic) == Gate::Open {
            break;
        }
    }
    guard.wait_probe_settled_for_test().await;
    assert!(probe_calls.load(Ordering::SeqCst) >= 2);
    let _ = &auditor_clone;

    assert_eq!(
        guard.gate_for(ProviderId::Anthropic),
        Gate::Open,
        "gate must automatically recover to Open once VPN comes back"
    );
    assert_eq!(guard.pause_mode(), PauseMode::None);
    assert!(!guard.is_wake_grace_active());
}

#[tokio::test]
async fn scenario_5_dedup_double_wake_events_within_3s() {
    let _serial = GLOBAL_WAKE_TEST_LOCK.lock().await;
    let mut dedup = WakeEventDeduplicator::new();
    let t0 = Instant::now();
    // PBT_APMRESUMEAUTOMATIC followed 150ms later by PBT_APMRESUMESUSPEND -> 2nd is ignored.
    assert!(dedup.should_accept_wake(t0));
    assert!(!dedup.should_accept_wake(t0 + Duration::from_millis(150)));
    assert!(!dedup.should_accept_wake(t0 + Duration::from_secs(2)));
    // Outside 3s window -> accepted.
    assert!(dedup.should_accept_wake(t0 + Duration::from_secs(3)));

    // Guard-level deduplication: two immediate on_os_wake() calls only process the first.
    zastava_lib::sysproxy::force_os_dry_run();
    let guard = Arc::new(NetworkGuard::new());
    assert!(guard.on_os_wake().await);
    assert!(
        !guard.on_os_wake().await,
        "second wake within 3s without intervening sleep must be deduplicated"
    );

    // Actual sleep resets deduplicator so next wake runs immediately.
    guard.on_os_sleep().await;
    assert!(guard.on_os_wake().await);
}

#[test]
fn scenario_6_network_telemetry_is_fresh_rejects_ntp_clock_rollback() {
    let tel = NetworkTelemetry {
        ip: "94.142.241.10".to_string(),
        country_code: "NL".to_string(),
        hostname: None,
        asn: Some(20473),
        org: None,
        isp: None,
        timezone: None,
        resolved_at: 1_700_000_500,
    };
    // Clock rolled back 10s by NTP: must be treated as stale (not fresh!).
    assert!(!tel.is_fresh_at(1_700_000_490, 15));
    // Normal forward clock within TTL: fresh.
    assert!(tel.is_fresh_at(1_700_000_510, 15));
    // Expired TTL: stale.
    assert!(!tel.is_fresh_at(1_700_000_515, 15));
}

#[tokio::test(start_paused = true)]
async fn scenario_7_offline_wake_with_no_baseline_escapes_pending_after_20s_grace() {
    let _serial = GLOBAL_WAKE_TEST_LOCK.lock().await;
    zastava_lib::sysproxy::force_os_dry_run();
    let online = Arc::new(AtomicBool::new(false));
    let (auditor, probe, resolve) = toggle_env(&online, None);
    let state = AppState::new_in_memory();
    state
        .set_interception_behavior(InterceptionBehavior::AskPopup)
        .await
        .unwrap();

    let hold_queue = Arc::new(HoldQueue::new());
    let guard = Arc::new(NetworkGuard::new());
    guard.start_with_test_env(
        auditor,
        state.clone(),
        hold_queue.clone(),
        Some(probe),
        Some(resolve),
    );
    // Intentionally leave baseline = None (cold offline startup + wake).
    assert!(guard.on_os_wake().await);
    assert!(guard.is_wake_grace_active());
    assert_eq!(guard.gate_for(ProviderId::Anthropic), Gate::Pending);

    guard.start_loop_for_test();
    for _ in 0..23 {
        guard.reset_probe_timer_for_test().await;
        guard.wake();
        tokio::time::sleep(Duration::from_secs(1)).await;
        if hold_queue
            .current_alert()
            .is_some_and(|a| a.phase == PHASE_FAILED)
        {
            break;
        }
    }
    guard.wait_probe_settled_for_test().await;

    assert!(!guard.is_wake_grace_active());
    let alert = hold_queue
        .current_alert()
        .expect("offline wake without baseline must emit PHASE_FAILED after 20s grace");
    assert_eq!(alert.phase, PHASE_FAILED);
    assert_eq!(guard.gate_for(ProviderId::Anthropic), Gate::Pending);

    // Once network comes back online, regular probe establishes baseline and recovers to Open.
    online.store(true, Ordering::SeqCst);
    for _ in 0..40 {
        guard.reset_probe_timer_for_test().await;
        guard.wake();
        tokio::time::sleep(Duration::from_millis(250)).await;
        if guard.gate_for(ProviderId::Anthropic) == Gate::Open {
            break;
        }
    }
    guard.wait_probe_settled_for_test().await;
    assert_eq!(guard.gate_for(ProviderId::Anthropic), Gate::Open);
}

#[tokio::test(start_paused = true)]
async fn scenario_8_alert_id_none_at_20s_grace_boundary_emits_phase_failed_and_locks_autolock() {
    let _serial = GLOBAL_WAKE_TEST_LOCK.lock().await;
    zastava_lib::sysproxy::force_os_dry_run();

    // Part A: AskPopup — in-flight offline retry started during grace (alert_id = None)
    // must immediately emit PHASE_FAILED right as 20s wake grace expires.
    let (_state, hold_queue, guard) = offline_guard(InterceptionBehavior::AskPopup).await;
    guard.on_os_sleep().await;
    assert!(guard.on_os_wake().await);
    guard.start_loop_for_test();

    // Trigger 2 offline probes inside grace (t=0..2s) so run_changed_probe_background starts with alert_id=None.
    for _ in 0..2 {
        guard.reset_probe_timer_for_test().await;
        guard.wake();
        tokio::time::sleep(Duration::from_millis(1100)).await;
    }
    assert!(guard.is_wake_grace_active());
    assert!(hold_queue.current_alert().is_none());

    // Advance straight to 20s boundary without forcing a new regular tick; in-flight handler emits PHASE_FAILED.
    for _ in 0..80 {
        tokio::time::sleep(Duration::from_millis(250)).await;
        if hold_queue
            .current_alert()
            .is_some_and(|a| a.phase == PHASE_FAILED)
        {
            break;
        }
    }
    assert!(!guard.is_wake_grace_active());
    let alert = hold_queue
        .current_alert()
        .expect("PHASE_FAILED must be emitted immediately on 20s wake-grace boundary");
    assert_eq!(alert.phase, PHASE_FAILED);

    // Part B: AutoLockSilent — transitions from Pending to Blocked on 20s wake-grace expiry.
    let (state2, _hold_queue2, guard2) = offline_guard(InterceptionBehavior::AutoLockSilent).await;
    guard2.on_os_sleep().await;
    assert!(guard2.on_os_wake().await);
    guard2.start_loop_for_test();

    for _ in 0..2 {
        guard2.reset_probe_timer_for_test().await;
        guard2.wake();
        tokio::time::sleep(Duration::from_millis(1100)).await;
    }
    for _ in 0..80 {
        tokio::time::sleep(Duration::from_millis(250)).await;
        if guard2.gate_for(ProviderId::Anthropic) == Gate::Blocked {
            break;
        }
    }
    assert_eq!(guard2.gate_for(ProviderId::Anthropic), Gate::Blocked);
    assert!(!state2.get_data().await.blocked_providers.is_empty());
}
