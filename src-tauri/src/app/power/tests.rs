use std::time::Duration;

use super::{
    GUARD_NET_CHANGE_DEBOUNCE, LeadingTrailingDebounce, TEMP_DNS_CACHE_DEBOUNCE,
    should_resume_tunnel_after_wake,
};
use crate::proxy::NetworkGuard;

#[tokio::test(start_paused = true)]
async fn leading_trailing_debounce_executes_t0_and_t500ms_without_dropping() {
    // 1. 1200ms configd window: T=0 fires leading, T=500ms is NOT dropped and fires trailing at T=1200ms.
    let mut cfg_deb = LeadingTrailingDebounce::new(Duration::from_millis(1200));
    let t0 = tokio::time::Instant::now();
    assert!(cfg_deb.on_event(t0));
    assert_eq!(cfg_deb.next_deadline(), None);

    tokio::time::advance(Duration::from_millis(500)).await;
    let t500 = tokio::time::Instant::now();
    assert!(!cfg_deb.on_event(t500));
    assert_eq!(
        cfg_deb.next_deadline(),
        Some(t0 + Duration::from_millis(1200))
    );

    // Multiple intermediate churn events coalesce into that single trailing deadline.
    tokio::time::advance(Duration::from_millis(300)).await;
    assert!(!cfg_deb.on_event(tokio::time::Instant::now()));
    assert!(!cfg_deb.take_due(tokio::time::Instant::now()));

    tokio::time::advance(Duration::from_millis(400)).await;
    let t1200 = tokio::time::Instant::now();
    assert!(cfg_deb.take_due(t1200));
    assert_eq!(cfg_deb.next_deadline(), None);
    assert!(!cfg_deb.take_due(t1200));

    // 2. 350ms guard.on_os_network_changed window: T=0 fires leading, T=500ms fires immediately
    //    without trailing delay, and T=150ms schedules trailing at T=350ms.
    assert_eq!(GUARD_NET_CHANGE_DEBOUNCE, Duration::from_millis(350));
    #[cfg(target_os = "macos")]
    assert_eq!(TEMP_DNS_CACHE_DEBOUNCE, Duration::from_millis(1200));
    #[cfg(not(target_os = "macos"))]
    assert_eq!(TEMP_DNS_CACHE_DEBOUNCE, Duration::from_millis(350));

    let mut guard_deb = LeadingTrailingDebounce::new(GUARD_NET_CHANGE_DEBOUNCE);
    let g0 = tokio::time::Instant::now();
    assert!(guard_deb.on_event(g0));
    tokio::time::advance(Duration::from_millis(500)).await;
    let g500 = tokio::time::Instant::now();
    assert!(
        guard_deb.on_event(g500),
        "T=500ms follow-up on 350ms guard debounce must execute immediately"
    );
    assert_eq!(guard_deb.next_deadline(), None);

    tokio::time::advance(Duration::from_millis(150)).await;
    assert!(!guard_deb.on_event(tokio::time::Instant::now()));
    assert_eq!(
        guard_deb.next_deadline(),
        Some(g500 + GUARD_NET_CHANGE_DEBOUNCE)
    );
    tokio::time::advance(Duration::from_millis(200)).await;
    assert!(guard_deb.take_due(tokio::time::Instant::now()));
}

#[tokio::test]
async fn did_wake_allows_tunnel_resume_while_pending_or_grace_but_blocks_killswitch_pause_and_blocked_gates()
 {
    let auditor_routed = crate::auditor::Auditor::new().unwrap();
    let state_routed = crate::state::AppState::new_in_memory();
    for p in crate::state::KNOWN_PROVIDERS {
        state_routed
            .set_provider_monitoring(p, false)
            .await
            .unwrap();
    }
    let hold_routed = std::sync::Arc::new(crate::proxy::hold_queue::HoldQueue::new());
    let guard_open = std::sync::Arc::new(NetworkGuard::new());
    guard_open.start_with_test_env(auditor_routed, state_routed, hold_routed, None, None);
    assert!(should_resume_tunnel_after_wake(&guard_open));

    assert!(guard_open.on_os_wake().await);
    assert!(guard_open.is_wake_grace_active());
    assert!(should_resume_tunnel_after_wake(&guard_open));

    // Unrouted providers freeze to Pending on wake, yet Core Tunnel still resumes so
    // MixedPortSidecar users with no external VPN can probe through active_mixed_port_addr().
    let auditor = crate::auditor::Auditor::new().unwrap();
    let state = crate::state::AppState::new_in_memory();
    let hold_queue = std::sync::Arc::new(crate::proxy::hold_queue::HoldQueue::new());
    let guard = std::sync::Arc::new(NetworkGuard::new());
    guard.start_with_test_env(auditor, state.clone(), hold_queue, None, None);
    assert!(guard.on_os_wake().await);
    assert!(guard.any_provider_gate_pending());
    assert!(should_resume_tunnel_after_wake(&guard));

    // Manual killswitch, PauseMode, and Gate::Blocked strictly refuse post-wake resume.
    guard.set_manual_killswitch(true, &state).await;
    assert!(!should_resume_tunnel_after_wake(&guard));
    guard.set_manual_killswitch(false, &state).await;
    assert!(should_resume_tunnel_after_wake(&guard));

    guard.set_gate_for_test(crate::proxy::Gate::Blocked);
    assert!(!should_resume_tunnel_after_wake(&guard));
    guard.set_gate_for_test(crate::proxy::Gate::Pending);
    guard
        .pause_until_network_change(&state, Some("paused".to_string()))
        .await;
    assert!(!should_resume_tunnel_after_wake(&guard));
}

#[tokio::test]
async fn will_sleep_then_did_wake_resumes_mixed_port_sidecar_and_opens_pending_gates() {
    let _global_tunnel_guard = crate::tunnel::profile_store::tunnel_global_test_lock()
        .lock()
        .await;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    use crate::auditor::{CheckResult, NetworkTelemetry, OverallStatus, RiskReport};
    use crate::commands::tunnel::{
        TunnelRuntime, import_tunnel_profile_core, resume_tunnel_if_eligible, start_tunnel_core,
        suspend_tunnel_for_fail_closed,
    };
    use crate::proxy::Gate;
    use crate::proxy::guard::AuditFn;
    use crate::tunnel::fakes::FakeTunnelBackend;
    use crate::tunnel::{
        TunnelActiveBackend, TunnelBackend, TunnelCapabilities, TunnelConfig, TunnelError,
        TunnelFuture, TunnelLifecycleState, TunnelStatus, active_mixed_port_addr,
        is_tunnel_fail_closed, set_active_mixed_port, set_active_tunnel_node,
        sync_active_mixed_port_from_status,
    };

    struct MixedPortResetGuard;
    impl Drop for MixedPortResetGuard {
        fn drop(&mut self) {
            set_active_mixed_port(None);
            set_active_tunnel_node(None);
            crate::tunnel::profile_store::set_tunnel_fail_closed(false);
        }
    }
    let _reset = MixedPortResetGuard;

    // Stub HTTP proxy pretending to be Core Tunnel's MixedPortSidecar.
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let proxy_port = listener.local_addr().unwrap().port();
    let proxy_hits = Arc::new(AtomicUsize::new(0));
    let proxy_hits_bg = Arc::clone(&proxy_hits);
    tokio::spawn(async move {
        while let Ok((mut s, _)) = listener.accept().await {
            proxy_hits_bg.fetch_add(1, Ordering::SeqCst);
            tokio::spawn(async move {
                let mut buf = [0u8; 1024];
                let _ = s.read(&mut buf).await;
                let body = "fl=1\nip=198.51.100.200\nloc=DE\n";
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = s.write_all(resp.as_bytes()).await;
            });
        }
    });

    struct FixedPortSidecarBackend {
        inner: FakeTunnelBackend,
        port: u16,
    }
    impl TunnelBackend for FixedPortSidecarBackend {
        fn capabilities(&self) -> TunnelCapabilities {
            TunnelCapabilities {
                supports_tun: false,
                supports_mixed_port: true,
                signing_gate_reason: None,
            }
        }
        fn start<'a>(&'a self, cfg: &'a TunnelConfig) -> TunnelFuture<'a, Result<(), TunnelError>> {
            let mut patched = cfg.clone();
            patched.mixed_port = self.port;
            Box::pin(async move { self.inner.start(&patched).await })
        }
        fn reload<'a>(
            &'a self,
            cfg: &'a TunnelConfig,
        ) -> TunnelFuture<'a, Result<(), TunnelError>> {
            self.inner.reload(cfg)
        }
        fn reset_connections<'a>(
            &'a self,
            hosts: &'a [String],
        ) -> TunnelFuture<'a, Result<usize, TunnelError>> {
            self.inner.reset_connections(hosts)
        }
        fn stop<'a>(&'a self) -> TunnelFuture<'a, Result<(), TunnelError>> {
            self.inner.stop()
        }
        fn stop_keeping_fail_closed<'a>(
            &'a self,
            reason: &'a str,
        ) -> TunnelFuture<'a, Result<(), TunnelError>> {
            self.inner.stop_keeping_fail_closed(reason)
        }
        fn status<'a>(&'a self) -> TunnelFuture<'a, Result<TunnelStatus, TunnelError>> {
            Box::pin(async move {
                let mut st = self.inner.status().await?;
                if st.state == TunnelLifecycleState::Running {
                    st.active_backend = TunnelActiveBackend::MixedPortSidecar;
                    st.mixed_port = Some(self.port);
                }
                Ok(st)
            })
        }
    }

    let backend = Arc::new(FixedPortSidecarBackend {
        inner: FakeTunnelBackend::new(),
        port: proxy_port,
    });
    let rt = TunnelRuntime::with_backend(backend);
    let state = crate::state::AppState::new_in_memory();
    let auditor = crate::auditor::Auditor::new().unwrap();
    let hold_queue = Arc::new(crate::proxy::hold_queue::HoldQueue::new());
    let guard = Arc::new(NetworkGuard::new());

    let audit: AuditFn = Arc::new(|provider, _| {
        Box::pin(async move {
            let ok = CheckResult::ok("Geo", "DE");
            Ok(RiskReport {
                provider,
                overall_status: OverallStatus::Green,
                trust_score: 96,
                telemetry: NetworkTelemetry {
                    ip: "198.51.100.200".into(),
                    country_code: "DE".into(),
                    hostname: None,
                    asn: Some(24940),
                    org: None,
                    isp: None,
                    timezone: None,
                    resolved_at: 0,
                },
                geo_result: ok.clone(),
                pinning_result: ok.clone(),
                travel_result: ok.clone(),
                dnsbl_result: ok.clone(),
                dnsbl_clean_count: "0/0".into(),
                asn_result: ok.clone(),
                ipv6_result: ok.clone(),
                timezone_result: ok.clone(),
                ipv6_exit: false,
                checks: vec![ok],
                unknown_count: 0,
                applicable_count: 14,
                incomplete: false,
                gateway_latency_ms: None,
                effective_passed_count: 0,
                effective_total_count: 0,
                dns_probe_exempt_count: 0,
                dns_probe_exempt: false,
            })
        })
    });
    guard.start_with_test_env_and_audit(auditor, state.clone(), hold_queue, audit, None, None);
    guard.set_probe_urls_for_test(
        "http://192.0.2.1/cdn-cgi/trace".to_string(),
        "http://192.0.2.2/".to_string(),
    );

    import_tunnel_profile_core(
        "vless://11111111-2222-3333-4444-555555555555@185.10.10.1:443?type=tcp&security=reality&pbk=PUBKEY#DE-1".to_string(),
        &state,
        &rt,
    )
    .await
    .unwrap();
    start_tunnel_core(&state, Some(&guard), &rt).await.unwrap();
    assert_eq!(active_mixed_port_addr().map(|a| a.port()), Some(proxy_port));

    // 1. WillSleep: suspend Core Tunnel and freeze unrouted gates to fail-closed Pending.
    let suspended = suspend_tunnel_for_fail_closed(&state, Some(&guard), &rt)
        .await
        .unwrap();
    assert_eq!(suspended.state, "stopped");
    assert_eq!(active_mixed_port_addr(), None);
    assert!(is_tunnel_fail_closed());
    guard.on_os_sleep().await;
    assert_eq!(guard.gate(), Gate::Pending);

    // 2. DidWake: gates stay frozen Pending while wake grace activates; should_resume_tunnel_after_wake
    //    allows Core Tunnel resume, populating active_mixed_port_addr() and calling guard.wake().
    assert!(guard.on_os_wake().await);
    assert!(guard.any_provider_gate_pending());
    assert!(guard.is_wake_grace_active());
    assert!(should_resume_tunnel_after_wake(&guard));

    let resumed = resume_tunnel_if_eligible(&state, Some(&guard), &rt)
        .await
        .expect("Core Tunnel must resume on wake while gates are Pending");
    assert_eq!(resumed.state, "running");
    assert!(!is_tunnel_fail_closed());
    assert_eq!(active_mixed_port_addr().map(|a| a.port()), Some(proxy_port));
    sync_active_mixed_port_from_status(&rt.backend().status().await.unwrap());

    // 3. Post-wake probe runs through active_mixed_port_addr(), verifies exit IP, and opens gates!
    guard.wake();
    guard.tick_test().await;
    assert!(
        proxy_hits.load(Ordering::SeqCst) >= 1,
        "post-wake probe must route through active_mixed_port_addr()"
    );
    assert_eq!(guard.gate(), Gate::Open);
    assert!(!guard.any_provider_gate_pending());
}
