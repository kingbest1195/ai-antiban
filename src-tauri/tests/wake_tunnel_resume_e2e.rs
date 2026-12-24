//! Process-isolated E2E test for sleep/wake Core Tunnel resume and pending gate opening.
//! Runs in its own OS process so concurrent `proxy::guard` unit tests cannot mutate
//! `ACTIVE_MIXED_PORT` mid-test.

use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

use zastava_lib::auditor::{Auditor, CheckResult, NetworkTelemetry, OverallStatus, RiskReport};
use zastava_lib::commands::tunnel::{
    TunnelRuntime, import_tunnel_profile_core, resume_tunnel_if_eligible, start_tunnel_core,
    suspend_tunnel_for_fail_closed,
};
use zastava_lib::proxy::guard::AuditFn;
use zastava_lib::proxy::hold_queue::HoldQueue;
use zastava_lib::proxy::{Gate, NetworkGuard};
use zastava_lib::should_resume_tunnel_after_wake;
use zastava_lib::state::AppState;
use zastava_lib::tunnel::fakes::FakeTunnelBackend;
use zastava_lib::tunnel::profile_store::set_tunnel_fail_closed;
use zastava_lib::tunnel::{
    TunnelActiveBackend, TunnelBackend, TunnelCapabilities, TunnelConfig, TunnelError,
    TunnelFuture, TunnelLifecycleState, TunnelStatus, active_mixed_port_addr,
    is_tunnel_fail_closed, set_active_mixed_port, set_active_tunnel_node,
    sync_active_mixed_port_from_status,
};

#[tokio::test]
async fn will_sleep_then_did_wake_resumes_mixed_port_sidecar_and_opens_pending_gates() {
    struct MixedPortResetGuard;
    impl Drop for MixedPortResetGuard {
        fn drop(&mut self) {
            set_active_mixed_port(None);
            set_active_tunnel_node(None);
            set_tunnel_fail_closed(false);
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
    let state = AppState::new_in_memory();
    let auditor = Auditor::new().unwrap();
    let hold_queue = Arc::new(HoldQueue::new());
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
