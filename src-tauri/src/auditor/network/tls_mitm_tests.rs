use super::*;
use crate::auditor::network::current_timestamp;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

async fn spawn_untrusted_tls_server() -> (String, Arc<AtomicUsize>) {
    use tokio_rustls::TlsAcceptor;
    use tokio_rustls::rustls::ServerConfig;
    use tokio_rustls::rustls::pki_types::{PrivateKeyDer, PrivatePkcs8KeyDer};

    let mut params = rcgen::CertificateParams::new(vec!["127.0.0.1".to_string()]).unwrap();
    params.distinguished_name.push(
        rcgen::DnType::CommonName,
        "Kaspersky Anti-Virus Personal Root",
    );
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

async fn spawn_trace_server(body: &'static str) -> (String, Arc<AtomicUsize>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let hits = Arc::new(AtomicUsize::new(0));
    let hits_bg = Arc::clone(&hits);
    tokio::spawn(async move {
        while let Ok((mut sock, _)) = listener.accept().await {
            hits_bg.fetch_add(1, Ordering::SeqCst);
            tokio::spawn(async move {
                let mut buf = [0u8; 512];
                let _ = sock.read(&mut buf).await;
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = sock.write_all(resp.as_bytes()).await;
            });
        }
    });
    (format!("http://127.0.0.1:{port}/cdn-cgi/trace"), hits)
}

#[test]
fn classifier_separates_unknown_issuer_from_network_io_and_timeout() {
    let tls_err = std::io::Error::new(
        std::io::ErrorKind::InvalidData,
        RustlsError::InvalidCertificate(CertificateError::UnknownIssuer),
    );
    assert!(is_tls_untrusted_issuer_error(&tls_err));

    let conn_refused = std::io::Error::from(std::io::ErrorKind::ConnectionRefused);
    assert!(!is_tls_untrusted_issuer_error(&conn_refused));

    let timed_out = std::io::Error::from(std::io::ErrorKind::TimedOut);
    assert!(!is_tls_untrusted_issuer_error(&timed_out));
}

#[tokio::test]
async fn partial_mitm_1_1_1_1_fallback_keeps_15s_ttl_while_plain_no_meta_keeps_2s_ttl() {
    let resolver = NetworkResolver::new();
    let (u0, hits0) = spawn_untrusted_tls_server().await;
    let (u1, hits1) = spawn_untrusted_tls_server().await;
    let (u2, hits2) = spawn_untrusted_tls_server().await;
    let (cf_url, cf_hits) = spawn_trace_server("fl=1\nip=198.51.100.88\nloc=NL\n").await;

    let tel = resolver
        .resolve_direct_with_urls_for_test(false, [&u0, &u1, &u2, &cf_url])
        .await
        .expect("should fall back to 1.1.1.1 trace");
    assert_eq!(tel.ip, "198.51.100.88");
    assert_eq!(tel.country_code, "NL");
    assert!(!tel.has_provider_metadata());
    assert_eq!(cf_hits.load(Ordering::SeqCst), 1);

    // Second call within 15s hits cache (no extra 1.1.1.1 or GeoIP requests).
    let tel2 = resolver
        .resolve_direct_with_urls_for_test(false, [&u0, &u1, &u2, &cf_url])
        .await
        .expect("cached within 15s TTL");
    assert_eq!(tel2.ip, "198.51.100.88");
    assert_eq!(cf_hits.load(Ordering::SeqCst), 1);
    assert_eq!(hits0.load(Ordering::SeqCst), 1);
    assert_eq!(hits1.load(Ordering::SeqCst), 1);
    assert_eq!(hits2.load(Ordering::SeqCst), 1);

    // Compare against plain (non-MITM) no-metadata telemetry aged 5s: must expire at 2s TTL.
    let resolver_plain = NetworkResolver::new();
    resolver_plain
        .set_cached(NetworkTelemetry {
            ip: "198.51.100.88".into(),
            country_code: "NL".into(),
            hostname: None,
            asn: None,
            org: None,
            isp: None,
            timezone: None,
            resolved_at: current_timestamp().saturating_sub(5),
        })
        .await;
    assert!(
        resolver_plain
            .resolve_direct_with_urls_for_test(false, [&u0, &u1, &u2, &cf_url])
            .await
            .is_ok()
    );
    assert_eq!(
        cf_hits.load(Ordering::SeqCst),
        2,
        "plain no-metadata cache aged 5s must expire at 2s TTL"
    );
}

#[tokio::test]
async fn full_mitm_skips_redundant_dualstack_cascade_retry() {
    let resolver = NetworkResolver::new();
    let (u0, h0) = spawn_untrusted_tls_server().await;
    let (u1, h1) = spawn_untrusted_tls_server().await;
    let (u2, h2) = spawn_untrusted_tls_server().await;
    let (u3, h3) = spawn_untrusted_tls_server().await;

    let err = resolver
        .resolve_direct_with_urls_for_test(false, [&u0, &u1, &u2, &u3])
        .await
        .expect_err("untrusted certs must be rejected");
    assert!(!err.is_empty());
    // Each endpoint is contacted at most once (ipv4_client), NOT twice (&self.client fallback skipped).
    assert_eq!(h0.load(Ordering::SeqCst), 1);
    assert_eq!(h1.load(Ordering::SeqCst), 1);
    assert_eq!(h2.load(Ordering::SeqCst), 1);
    assert_eq!(h3.load(Ordering::SeqCst), 1);

    // Second call while on 60s cooldown skips all 4 stubs completely.
    assert!(
        resolver
            .resolve_direct_with_urls_for_test(false, [&u0, &u1, &u2, &u3])
            .await
            .is_err()
    );
    assert_eq!(h0.load(Ordering::SeqCst), 1);
    assert_eq!(h3.load(Ordering::SeqCst), 1);
}

async fn spawn_delayed_json_server(
    body: &'static str,
    delay: std::time::Duration,
) -> (String, Arc<AtomicUsize>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let hits = Arc::new(AtomicUsize::new(0));
    let hits_bg = Arc::clone(&hits);
    tokio::spawn(async move {
        while let Ok((mut sock, _)) = listener.accept().await {
            hits_bg.fetch_add(1, Ordering::SeqCst);
            tokio::spawn(async move {
                let mut buf = [0u8; 512];
                let _ = sock.read(&mut buf).await;
                if !delay.is_zero() {
                    tokio::time::sleep(delay).await;
                }
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = sock.write_all(resp.as_bytes()).await;
            });
        }
    });
    (format!("http://127.0.0.1:{port}/"), hits)
}

#[tokio::test]
async fn cascade_backfills_tz_when_freeipapi_returns_meta_without_tz_first() {
    let resolver = NetworkResolver::new();
    // 0: ipwho.is — arrives slightly later with US timezone
    let (u0, _h0) = spawn_delayed_json_server(
        r#"{"ip":"198.51.100.77","country_code":"US","connection":{"asn":396356,"org":"Latitude.sh"},"timezone":{"id":"America/New_York"}}"#,
        std::time::Duration::from_millis(1100),
    )
    .await;
    // 1: ipinfo.io — slow/error (empty 200 won't have meta/tz)
    let (u1, _h1) = spawn_delayed_json_server(r#"{}"#, std::time::Duration::from_millis(50)).await;
    // 2: freeipapi.com — fast, returns org Latitude.sh + multi-TZ list (pick_freeipapi_timezone -> None)
    let (u2, _h2) = spawn_delayed_json_server(
        r#"{"ipAddress":"198.51.100.77","countryCode":"US","asn":"396356","asnOrganization":"Latitude.sh","timeZones":["America/Adak","America/New_York"]}"#,
        std::time::Duration::from_millis(10),
    )
    .await;
    let (cf_url, _cf_h) = spawn_trace_server("fl=1\nip=198.51.100.77\nloc=US\n").await;

    let tel = resolver
        .resolve_direct_with_urls_for_test(false, [&u0, &u1, &u2, &cf_url])
        .await
        .expect("cascade should succeed");
    assert_eq!(tel.country_code, "US");
    assert_eq!(tel.org.as_deref(), Some("Latitude.sh"));
    assert_eq!(tel.timezone.as_deref(), Some("America/New_York"));
}
