use super::*;
use crate::auditor::{Auditor, NetworkTelemetry, OverallStatus, RiskReport};
use crate::proxy::guard::types::{AuditFn, Baseline, Gate, GuardIo};
use crate::proxy::hold_queue::HoldQueue;
use crate::state::AppState;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

#[derive(Default)]
struct RecordingIo {
    events: Mutex<Vec<(String, serde_json::Value)>>,
}

impl RecordingIo {
    fn count(&self, name: &str) -> usize {
        self.events
            .lock()
            .unwrap()
            .iter()
            .filter(|(n, _)| n == name)
            .count()
    }

    fn first(&self, name: &str) -> Option<serde_json::Value> {
        self.events
            .lock()
            .unwrap()
            .iter()
            .find(|(n, _)| n == name)
            .map(|(_, p)| p.clone())
    }
}

impl GuardIo for RecordingIo {
    fn emit(&self, event: &str, payload: serde_json::Value) {
        self.events
            .lock()
            .unwrap()
            .push((event.to_string(), payload));
    }
    fn show_alert_popup(&self, _timing: Option<(String, Instant)>) {}
    fn hide_alert_popup(&self) {}
    fn tray_report(&self, _report: &RiskReport, _is_pinned: bool, _has_blocked: bool) {}
    fn tray_status(&self, _color: &str, _title: Option<&str>) {}
}

async fn spawn_untrusted_tls_stub(cn: &str, san: &str) -> (String, Arc<AtomicUsize>) {
    use tokio_rustls::TlsAcceptor;
    use tokio_rustls::rustls::ServerConfig;
    use tokio_rustls::rustls::pki_types::{PrivateKeyDer, PrivatePkcs8KeyDer};

    let mut params = rcgen::CertificateParams::new(vec![san.to_string()]).unwrap();
    params
        .distinguished_name
        .push(rcgen::DnType::CommonName, cn);
    let key = rcgen::KeyPair::generate().unwrap();
    let cert = params.self_signed(&key).unwrap();
    let provider = Arc::new(tokio_rustls::rustls::crypto::ring::default_provider());
    let cfg = ServerConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(
            vec![cert.der().clone()],
            PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(key.serialize_der())),
        )
        .unwrap();
    let acceptor = TlsAcceptor::from(Arc::new(cfg));
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let hits = Arc::new(AtomicUsize::new(0));
    let hits_bg = Arc::clone(&hits);
    tokio::spawn(async move {
        while let Ok((sock, _)) = listener.accept().await {
            hits_bg.fetch_add(1, Ordering::SeqCst);
            let acc = acceptor.clone();
            tokio::spawn(async move {
                let _ = acc.accept(sock).await;
            });
        }
    });
    (format!("https://127.0.0.1:{port}/"), hits)
}

#[tokio::test]
async fn concurrent_probe_races_trace_and_ipify_without_sequential_stall() {
    // Slow CF trace (500ms) + fast ipify (instant) -> resolves in <250ms.
    let slow_cf = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let slow_cf_addr = slow_cf.local_addr().unwrap();
    tokio::spawn(async move {
        if let Ok((mut s, _)) = slow_cf.accept().await {
            let mut buf = [0u8; 512];
            let _ = s.read(&mut buf).await;
            tokio::time::sleep(Duration::from_millis(500)).await;
            let _ = s
                .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 11\r\n\r\nip=1.1.1.1\n")
                .await;
        }
    });

    let fast_ipify = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let fast_ipify_addr = fast_ipify.local_addr().unwrap();
    tokio::spawn(async move {
        if let Ok((mut s, _)) = fast_ipify.accept().await {
            let mut buf = [0u8; 512];
            let _ = s.read(&mut buf).await;
            let _ = s
                .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 13\r\n\r\n203.0.113.42\n")
                .await;
        }
    });

    let client = build_probe_client(None).unwrap();
    let t0 = Instant::now();
    let outcome = probe_ip_urls(
        &client,
        &format!("http://{slow_cf_addr}/cdn-cgi/trace"),
        &format!("http://{fast_ipify_addr}/"),
    )
    .await;
    assert_eq!(outcome.ip.as_deref(), Some("203.0.113.42"));
    assert!(t0.elapsed() < Duration::from_millis(300));

    // Fast failing CF trace + slower valid ipify -> still awaits ipify!
    let fail_cf = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let fail_cf_addr = fail_cf.local_addr().unwrap();
    tokio::spawn(async move {
        if let Ok((mut s, _)) = fail_cf.accept().await {
            let mut buf = [0u8; 512];
            let _ = s.read(&mut buf).await;
            let _ = s
                .write_all(b"HTTP/1.1 503 Service Unavailable\r\nContent-Length: 0\r\n\r\n")
                .await;
        }
    });
    let slow_ipify = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let slow_ipify_addr = slow_ipify.local_addr().unwrap();
    tokio::spawn(async move {
        if let Ok((mut s, _)) = slow_ipify.accept().await {
            let mut buf = [0u8; 512];
            let _ = s.read(&mut buf).await;
            tokio::time::sleep(Duration::from_millis(40)).await;
            let _ = s
                .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 13\r\n\r\n198.51.100.7\n")
                .await;
        }
    });

    let outcome2 = probe_ip_urls(
        &client,
        &format!("http://{fail_cf_addr}/cdn-cgi/trace"),
        &format!("http://{slow_ipify_addr}/"),
    )
    .await;
    assert_eq!(outcome2.ip.as_deref(), Some("198.51.100.7"));
    assert!(outcome2.network_error);
}

static PROBE_TEST_MUTEX: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

struct ProbeCooldownResetGuard;
impl Drop for ProbeCooldownResetGuard {
    fn drop(&mut self) {
        reset_probe_mitm_cooldowns_for_test();
    }
}

#[tokio::test]
async fn partial_and_full_tls_mitm_enforce_cooldown_and_prevent_false_offline() {
    let _lock = PROBE_TEST_MUTEX.lock().await;
    reset_probe_mitm_cooldowns_for_test();
    let _reset = ProbeCooldownResetGuard;

    let (ipify_mitm_url, ipify_hits) =
        spawn_untrusted_tls_stub("Kaspersky AV Root", "127.0.0.1").await;
    let ipify_cd_key = format!("standalone:{}", host_port_key(&ipify_mitm_url));

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let cf_port = listener.local_addr().unwrap().port();
    let cf_hits = Arc::new(AtomicUsize::new(0));
    let cf_hits_bg = Arc::clone(&cf_hits);
    let ipify_cd_key_bg = ipify_cd_key.clone();
    tokio::spawn(async move {
        while let Ok((mut s, _)) = listener.accept().await {
            let n = cf_hits_bg.fetch_add(1, Ordering::SeqCst);
            let cd_key = ipify_cd_key_bg.clone();
            tokio::spawn(async move {
                let mut buf = [0u8; 512];
                let _ = s.read(&mut buf).await;
                if n == 0 {
                    // Wait until the concurrent MITM leg records its cooldown before answering,
                    // eliminating tokio::select! cancellation races under parallel CPU load.
                    for _ in 0..100 {
                        if probe_cooldown().is_active(&cd_key, Instant::now()) {
                            break;
                        }
                        tokio::time::sleep(Duration::from_millis(5)).await;
                    }
                }
                let body = "fl=1\nip=198.51.100.55\nloc=DE\n";
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = s.write_all(resp.as_bytes()).await;
            });
        }
    });
    let cf_ok_url = format!("http://127.0.0.1:{cf_port}/cdn-cgi/trace");
    let client = build_probe_client(None).unwrap();

    // Partial MITM: ipify fails with UnknownIssuer, 1.1.1.1 succeeds; 2nd call skips ipify via 60s cooldown.
    let o1 = probe_ip_urls(&client, &cf_ok_url, &ipify_mitm_url).await;
    assert_eq!(o1.ip.as_deref(), Some("198.51.100.55"));
    assert!(!o1.network_error);

    let o2 = probe_ip_urls(&client, &cf_ok_url, &ipify_mitm_url).await;
    assert_eq!(o2.ip.as_deref(), Some("198.51.100.55"));
    assert!(
        ipify_hits.load(Ordering::SeqCst) <= 1,
        "MITM'd ipify host must be on 60s cooldown, hits={}",
        ipify_hits.load(Ordering::SeqCst)
    );
    assert_eq!(cf_hits.load(Ordering::SeqCst), 2);

    // Full MITM: both endpoints reject untrusted CA -> ProbeOutcome::is_tls_mitm_only() == true.
    let (cf_mitm_url, cf_mitm_hits) =
        spawn_untrusted_tls_stub("Kaspersky AV Root", "127.0.0.1").await;
    let (ipify2_mitm_url, ipify2_hits) =
        spawn_untrusted_tls_stub("Kaspersky AV Root", "127.0.0.1").await;

    let f1 = probe_ip_urls(&client, &cf_mitm_url, &ipify2_mitm_url).await;
    assert!(f1.is_tls_mitm_only(), "expected tls_mitm_only: {f1:?}");
    assert_eq!(f1.tls_mitm_hosts.len(), 2);

    let f2 = probe_ip_urls(&client, &cf_mitm_url, &ipify2_mitm_url).await;
    assert!(
        f2.is_tls_mitm_only(),
        "cooldown tick must stay tls_mitm_only: {f2:?}"
    );
    assert_eq!(cf_mitm_hits.load(Ordering::SeqCst), 1);
    assert_eq!(ipify2_hits.load(Ordering::SeqCst), 1);
}

#[tokio::test]
async fn guard_emits_throttled_tls_mitm_event_and_keeps_trusted_session_open() {
    let _lock = PROBE_TEST_MUTEX.lock().await;
    reset_probe_mitm_cooldowns_for_test();
    let _reset = ProbeCooldownResetGuard;
    let state = AppState::new_in_memory();
    state.allow_provider_for_session("anthropic").await.unwrap();
    let io = Arc::new(RecordingIo::default());
    let guard = Arc::new(NetworkGuard::new());
    let fp = "udp:10.0.0.2|dns:1.1.1.1|if:en0|upstream:none".to_string();
    let fp_clone = fp.clone();
    *guard.test_fp_fn.lock().unwrap() = Some(Arc::new(move |_| fp_clone.clone()));

    let audit: AuditFn = Arc::new(|p, _| {
        Box::pin(async move {
            let ok = crate::auditor::CheckResult::ok("T", "t");
            Ok(RiskReport {
                provider: p,
                overall_status: OverallStatus::Green,
                trust_score: 95,
                telemetry: NetworkTelemetry {
                    ip: "198.51.100.55".into(),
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
    let env = Env {
        auditor: Auditor::new().unwrap(),
        state: state.clone(),
        hold_queue: Arc::new(HoldQueue::new()),
        io: io.clone(),
        audit,
        probe: None,
        resolve: None,
        audit_timeout: Duration::from_secs(5),
    };
    let (cf_mitm_url, _) = spawn_untrusted_tls_stub("Kaspersky AV Root", "127.0.0.1").await;
    let (ipify_mitm_url, _) = spawn_untrusted_tls_stub("Kaspersky AV Root", "127.0.0.1").await;
    guard.set_probe_urls_for_test(cf_mitm_url, ipify_mitm_url);

    // 1) No trusted baseline yet -> full TLS-MITM holds Gate::Pending fail-closed without tunnel abort.
    let abort_rx = guard.subscribe_tunnel_abort();
    let outcome1 = guard.probe_ip_outcome_with_proxy(None).await;
    assert!(outcome1.is_tls_mitm_only());
    crate::proxy::guard::probe_mitm::record_last_probe_outcome(&guard, outcome1);
    guard
        .apply_regular_probe_unlocked(&env, None, &fp, false)
        .await;
    assert_eq!(
        guard.gate_for(crate::auditor::ProviderId::Anthropic),
        Gate::Pending
    );
    assert!(!abort_rx.has_changed().unwrap_or(false));
    assert_eq!(io.count("guard://tls-mitm-detected"), 1);
    let ev = io.first("guard://tls-mitm-detected").unwrap();
    assert!(
        ev["recommendation"]
            .as_str()
            .unwrap()
            .contains("Encrypted Connections")
    );

    // 2) Trusted baseline + Gate::Open -> 3 full-MITM ticks keep session open & throttle event to 1.
    guard.set_gate(Gate::Open);
    {
        let mut inner = guard.inner.lock().await;
        inner.baseline = Some(Baseline {
            ip: "198.51.100.55".into(),
            country: Some("DE".into()),
            trusted: true,
        });
    }
    for _ in 0..3 {
        let out = guard.probe_ip_outcome_with_proxy(None).await;
        crate::proxy::guard::probe_mitm::record_last_probe_outcome(&guard, out);
        guard
            .apply_regular_probe_unlocked(&env, None, &fp, false)
            .await;
    }
    assert_eq!(
        guard.gate_for(crate::auditor::ProviderId::Anthropic),
        Gate::Open
    );
    assert!(state.is_provider_session_allowed("anthropic").await);
    assert!(!abort_rx.has_changed().unwrap_or(false));
    assert_eq!(io.count("guard://tls-mitm-detected"), 1);
}

#[tokio::test]
async fn probe_ip_outcome_routes_through_active_mixed_port() {
    // Stub HTTP proxy pretending to be Core Tunnel's mixed_port.
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let proxy_port = listener.local_addr().unwrap().port();
    let hits = Arc::new(AtomicUsize::new(0));
    let hits_bg = Arc::clone(&hits);
    tokio::spawn(async move {
        while let Ok((mut s, _)) = listener.accept().await {
            hits_bg.fetch_add(1, Ordering::SeqCst);
            tokio::spawn(async move {
                let mut buf = [0u8; 1024];
                let _ = s.read(&mut buf).await;
                let body = "fl=1\nip=198.51.100.200\nloc=NL\n";
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = s.write_all(resp.as_bytes()).await;
            });
        }
    });

    let mixed_url = crate::auditor::network::NetworkResolver::effective_local_proxy_url_from(
        Some(std::net::SocketAddr::from(([127, 0, 0, 1], proxy_port))),
        Some("http://127.0.0.1:10808".to_string()),
    );
    assert_eq!(
        mixed_url.as_deref(),
        Some(format!("http://127.0.0.1:{proxy_port}").as_str())
    );

    let guard = Arc::new(NetworkGuard::new());
    guard.set_probe_urls_for_test(
        "http://192.0.2.1/cdn-cgi/trace".to_string(),
        "http://192.0.2.2/".to_string(),
    );

    let outcome = guard.probe_ip_outcome_with_proxy(mixed_url).await;
    assert_eq!(outcome.ip.as_deref(), Some("198.51.100.200"));
    assert!(
        hits.load(Ordering::SeqCst) >= 1,
        "probe_ip_outcome must route through active_mixed_port_addr()"
    );
}
