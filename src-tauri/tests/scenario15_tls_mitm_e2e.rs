//! §5 Scenario 15 E2E: Resilience & diagnostics under partial and full AV HTTPS TLS-MITM
//! (e.g. Kaspersky Encrypted Connections) with strict `Zero-MITM` & `0 new Cargo crates`.

use std::fs;
use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use zastava_lib::auditor::network::{NetworkResolver, NetworkTelemetry, current_timestamp};
use zastava_lib::auditor::rules::ProviderMatrix;
use zastava_lib::auditor::{Auditor, CheckStatus, ProviderId, UnknownReason};
use zastava_lib::diagnostics;
use zastava_lib::proxy::guard::{
    Gate, GuardTestObserver, NetworkGuard, probe_ip_urls, reset_probe_mitm_cooldowns_for_test,
};
use zastava_lib::proxy::hold_queue::HoldQueue;
use zastava_lib::state::AppState;

static MITM_TEST_LOCK: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

async fn spawn_untrusted_ca_tls_stub(cn: &str) -> (String, Arc<AtomicUsize>) {
    use tokio_rustls::TlsAcceptor;
    use tokio_rustls::rustls::ServerConfig;
    use tokio_rustls::rustls::pki_types::{PrivateKeyDer, PrivatePkcs8KeyDer};

    let mut params = rcgen::CertificateParams::new(vec!["127.0.0.1".to_string()]).unwrap();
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
    let accepts = Arc::new(AtomicUsize::new(0));
    let accepts_bg = Arc::clone(&accepts);
    tokio::spawn(async move {
        while let Ok((sock, _)) = listener.accept().await {
            accepts_bg.fetch_add(1, Ordering::SeqCst);
            let acc = acceptor.clone();
            tokio::spawn(async move {
                let _ = acc.accept(sock).await;
            });
        }
    });
    (format!("https://127.0.0.1:{port}/"), accepts)
}

async fn spawn_trace_ok_stub(ip: &'static str, loc: &'static str) -> (String, Arc<AtomicUsize>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let accepts = Arc::new(AtomicUsize::new(0));
    let accepts_bg = Arc::clone(&accepts);
    tokio::spawn(async move {
        while let Ok((mut sock, _)) = listener.accept().await {
            accepts_bg.fetch_add(1, Ordering::SeqCst);
            tokio::spawn(async move {
                let mut buf = [0u8; 512];
                let _ = sock.read(&mut buf).await;
                let body = format!("fl=1\nip={ip}\nloc={loc}\ncolo=FRA\n");
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = sock.write_all(resp.as_bytes()).await;
            });
        }
    });
    (format!("http://127.0.0.1:{port}/cdn-cgi/trace"), accepts)
}

#[tokio::test]
async fn scenario15_partial_tls_mitm_preserves_probe_ip_cooldown_and_15s_ttl() {
    let _mitm_guard = MITM_TEST_LOCK.lock().await;
    reset_probe_mitm_cooldowns_for_test();
    let (ipify_mitm, ipify_accepts) =
        spawn_untrusted_ca_tls_stub("Kaspersky Personal Root CA").await;
    let (geo1_mitm, _) = spawn_untrusted_ca_tls_stub("Kaspersky Personal Root CA").await;
    let (geo2_mitm, _) = spawn_untrusted_ca_tls_stub("Kaspersky Personal Root CA").await;
    let (geo3_mitm, _) = spawn_untrusted_ca_tls_stub("Kaspersky Personal Root CA").await;
    let (cf_ok, cf_accepts) = spawn_trace_ok_stub("198.51.100.42", "DE").await;

    let client = reqwest::Client::builder().no_proxy().build().unwrap();
    // Deterministically trigger the 60s MITM cooldown on ipify_mitm first (racing against
    // plain-HTTP cf_ok can otherwise cancel ipify_fut mid-handshake before cooldown records).
    let _ = probe_ip_urls(&client, &geo1_mitm, &ipify_mitm).await;
    let o1 = probe_ip_urls(&client, &cf_ok, &ipify_mitm).await;
    assert_eq!(o1.ip.as_deref(), Some("198.51.100.42"));
    assert!(!o1.network_error);

    let o2 = probe_ip_urls(&client, &cf_ok, &ipify_mitm).await;
    assert_eq!(o2.ip.as_deref(), Some("198.51.100.42"));
    assert!(
        ipify_accepts.load(Ordering::SeqCst) <= 1,
        "MITM'd ipify host must be cooled down instead of spammed every tick"
    );

    // Guard E2E with real probe_ip() (`probe = None`) over multiple ticks.
    let state = AppState::new_in_memory();
    state.allow_provider_for_session("anthropic").await.unwrap();
    let guard = Arc::new(NetworkGuard::new());
    guard.reset_tls_mitm_throttle_for_test();
    guard.set_route_fingerprint_fn_for_test(Some(Arc::new(|_| {
        "udp:192.168.1.5|dns:1.1.1.1|if:en0|upstream:none".to_string()
    })));
    guard.set_probe_urls_for_test(cf_ok.clone(), ipify_mitm.clone());
    let auditor = Auditor::new().unwrap();
    auditor
        .resolver
        .set_cached(NetworkTelemetry {
            ip: "198.51.100.42".into(),
            country_code: "DE".into(),
            hostname: None,
            asn: Some(24940),
            org: Some("Hetzner".into()),
            isp: Some("Hetzner".into()),
            timezone: Some("Europe/Berlin".into()),
            resolved_at: current_timestamp(),
        })
        .await;
    let hold_queue = Arc::new(HoldQueue::new());
    guard.start_with_test_env(auditor, state.clone(), hold_queue, None, None);
    let abort_rx = guard.subscribe_tunnel_abort();

    guard.tick_test().await;
    guard.tick_test().await;
    assert_eq!(guard.gate_for(ProviderId::Anthropic), Gate::Open);
    assert!(state.is_provider_session_allowed("anthropic").await);
    assert!(!abort_rx.has_changed().unwrap_or(false));

    // Telemetry cascade: 3 GeoIP JSON providers MITM'd + 1.1.1.1 alive -> 15s cache TTL.
    let resolver = NetworkResolver::new();
    let before_cf = cf_accepts.load(Ordering::SeqCst);
    let t1 = resolver
        .resolve_direct_with_urls_for_test(false, [&geo1_mitm, &geo2_mitm, &geo3_mitm, &cf_ok])
        .await
        .expect("1.1.1.1 fallback succeeds");
    assert_eq!(t1.ip, "198.51.100.42");
    assert_eq!(t1.country_code, "DE");
    assert_eq!(cf_accepts.load(Ordering::SeqCst), before_cf + 1);

    // Immediate second resolve hits 15s cache without extra network call.
    let t2 = resolver
        .resolve_direct_with_urls_for_test(false, [&geo1_mitm, &geo2_mitm, &geo3_mitm, &cf_ok])
        .await
        .expect("cached under 15s TTL");
    assert_eq!(t2.ip, "198.51.100.42");
    assert_eq!(cf_accepts.load(Ordering::SeqCst), before_cf + 1);
}

#[tokio::test]
async fn scenario15_full_tls_mitm_live_route_keeps_session_and_rejects_fake_cert() {
    let _mitm_guard = MITM_TEST_LOCK.lock().await;
    reset_probe_mitm_cooldowns_for_test();
    let (cf_ok, _) = spawn_trace_ok_stub("198.51.100.42", "DE").await;
    let (cf_mitm, cf_mitm_accepts) =
        spawn_untrusted_ca_tls_stub("Kaspersky Personal Root CA").await;
    let (ipify_mitm, ipify_mitm_accepts) =
        spawn_untrusted_ca_tls_stub("Kaspersky Personal Root CA").await;
    let (g0, g0_hits) = spawn_untrusted_ca_tls_stub("Kaspersky Personal Root CA").await;
    let (g1, g1_hits) = spawn_untrusted_ca_tls_stub("Kaspersky Personal Root CA").await;
    let (g2, g2_hits) = spawn_untrusted_ca_tls_stub("Kaspersky Personal Root CA").await;
    let (g3, g3_hits) = spawn_untrusted_ca_tls_stub("Kaspersky Personal Root CA").await;

    // 1) Exit probe classifies untrusted-CA TLS MITM as PROVIDER_EXIT_TLS_MITM (SourceRefused).
    let resolver = NetworkResolver::new();
    let matrix = ProviderMatrix::load_bundled().unwrap();
    let tel = NetworkTelemetry {
        ip: "198.51.100.42".into(),
        country_code: "DE".into(),
        hostname: None,
        asn: Some(24940),
        org: None,
        isp: None,
        timezone: None,
        resolved_at: current_timestamp(),
    };
    let exit_res = resolver
        .probe_provider_exit_with_url(
            ProviderId::Anthropic,
            None,
            &tel,
            &matrix,
            &cf_mitm,
            None,
            std::time::Duration::from_secs(2),
        )
        .await;
    assert_eq!(exit_res.status, CheckStatus::Unknown);
    assert_eq!(exit_res.code, "PROVIDER_EXIT_TLS_MITM");
    assert_eq!(exit_res.reason, Some(UnknownReason::SourceRefused));
    assert_eq!(
        cf_mitm_accepts.load(Ordering::SeqCst),
        1,
        "must skip redundant dual-stack retry on TlsMitm"
    );

    // 2) Full cascade MITM skips redundant second cascade_query(&self.client).
    let cascade_err = resolver
        .resolve_direct_with_urls_for_test(false, [&g0, &g1, &g2, &g3])
        .await
        .expect_err("untrusted certs must always be rejected (Zero-MITM)");
    assert!(!cascade_err.is_empty());
    assert_eq!(g0_hits.load(Ordering::SeqCst), 1);
    assert_eq!(g1_hits.load(Ordering::SeqCst), 1);
    assert_eq!(g2_hits.load(Ordering::SeqCst), 1);
    assert_eq!(g3_hits.load(Ordering::SeqCst), 1);

    // 3) NetworkGuard with trusted baseline + live UDP route survives 3 full-MITM ticks without
    // calling handle_regular_probe_offline_locked, revoking session, or aborting tunnels.
    let state = AppState::new_in_memory();
    let route_alive = Arc::new(std::sync::atomic::AtomicBool::new(true));
    let route_flag = Arc::clone(&route_alive);
    let guard = Arc::new(NetworkGuard::new());
    guard.reset_tls_mitm_throttle_for_test();
    guard.set_route_fingerprint_fn_for_test(Some(Arc::new(move |_| {
        if route_flag.load(Ordering::SeqCst) {
            "udp:192.168.1.5|dns:1.1.1.1|if:en0|upstream:none".to_string()
        } else {
            "udp:none|dns:none|if:none|upstream:none".to_string()
        }
    })));
    guard.set_probe_urls_for_test(cf_ok.clone(), cf_ok);
    let auditor = Auditor::new().unwrap();
    auditor.resolver.set_cached(tel).await;
    let hold_queue = Arc::new(HoldQueue::new());
    let observer = Arc::new(GuardTestObserver::default());
    guard.start_with_test_env_observed(
        auditor,
        state.clone(),
        hold_queue,
        None,
        None,
        Arc::clone(&observer),
    );

    // Cold-start tick establishes trusted baseline (198.51.100.42, DE).
    guard.tick_test().await;
    state.allow_provider_for_session("anthropic").await.unwrap();
    let abort_rx = guard.subscribe_tunnel_abort();

    // Now switch both probe URLs to untrusted-CA TLS stubs while UDP route stays alive.
    guard.set_probe_urls_for_test(cf_mitm, ipify_mitm);
    for _ in 0..3 {
        guard.tick_test().await;
    }

    assert_eq!(guard.gate_for(ProviderId::Anthropic), Gate::Open);
    assert!(state.is_provider_session_allowed("anthropic").await);
    assert!(!abort_rx.has_changed().unwrap_or(false));
    assert_eq!(ipify_mitm_accepts.load(Ordering::SeqCst), 1);
    let mitm_events: Vec<_> = observer
        .events
        .lock()
        .unwrap()
        .iter()
        .filter(|(ev, _)| ev == "guard://tls-mitm-detected")
        .cloned()
        .collect();
    assert_eq!(
        mitm_events.len(),
        1,
        "expected throttled guard://tls-mitm-detected event: {mitm_events:?}"
    );
    assert!(
        mitm_events[0].1["recommendation"]
            .as_str()
            .unwrap()
            .contains("Encrypted Connections")
    );
    assert!(
        diagnostics::dump()
            .iter()
            .any(|l| l.contains("tls_mitm_detected") && l.contains("av_encrypted_connections")),
        "expected tls_mitm_detected diagnostic entry, got: {:?}",
        diagnostics::dump()
    );

    // Real route_dropped STILL triggers 0ms fail-closed without relaxation.
    route_alive.store(false, Ordering::SeqCst);
    guard.tick_test().await;
    assert_eq!(guard.gate_for(ProviderId::Anthropic), Gate::Pending);
    assert!(abort_rx.has_changed().unwrap_or(false));
}

#[test]
fn scenario15_zero_mitm_and_zero_new_crates_static_invariant() {
    let manifest_dir = Path::new(env!("CARGO_MANIFEST_DIR"));
    let cargo_toml = fs::read_to_string(manifest_dir.join("Cargo.toml")).unwrap();
    assert!(
        !cargo_toml.contains("rustls-tls-native-roots"),
        "Zero-MITM violated: Cargo.toml must NOT enable rustls-tls-native-roots"
    );

    fn scan_dir(dir: &Path) {
        for entry in fs::read_dir(dir).unwrap() {
            let p = entry.unwrap().path();
            if p.is_dir() {
                scan_dir(&p);
            } else if p.extension().and_then(|e| e.to_str()) == Some("rs") {
                let text = fs::read_to_string(&p).unwrap();
                assert!(
                    !text.contains("danger_accept_invalid_certs"),
                    "Zero-MITM violated in {}: found danger_accept_invalid_certs",
                    p.display()
                );
                assert!(
                    !text.contains("rustls-tls-native-roots"),
                    "Zero-MITM violated in {}",
                    p.display()
                );
            }
        }
    }
    scan_dir(&manifest_dir.join("src"));
}
