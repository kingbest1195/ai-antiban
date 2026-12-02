use super::helpers::{default_exit_probe_url, default_exit_probe_urls, via_host_for_url};
use super::*;
use crate::auditor::network::current_timestamp;

async fn spawn_mock_response(
    status: &'static str,
    content_type: &'static str,
    body: &'static str,
) -> String {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        while let Ok((mut sock, _)) = listener.accept().await {
            tokio::spawn(async move {
                let mut buf = [0u8; 1024];
                let _ = sock.read(&mut buf).await;
                let resp = format!(
                    "HTTP/1.1 {status}\r\nContent-Type: {content_type}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = sock.write_all(resp.as_bytes()).await;
                let _ = sock.shutdown().await;
            });
        }
    });
    format!("http://127.0.0.1:{}/cdn-cgi/trace", addr.port())
}

fn test_route() -> Route {
    Route {
        id: "r1".to_string(),
        label: "DE VPS".to_string(),
        country: Some("DE".to_string()),
        exit_ip: None,
        expires_at: None,
        tier: None,
        quota_gb: None,
        issued_at: None,
        sub_url: None,
        grace_extended: false,
        entries: vec![],
        raw_key: String::new(),
        enabled: true,
        added_at: 0,
    }
}

fn test_telemetry(ip: &str, country_code: &str) -> NetworkTelemetry {
    NetworkTelemetry {
        ip: ip.to_string(),
        country_code: country_code.to_string(),
        hostname: None,
        asn: Some(24940),
        org: None,
        isp: None,
        timezone: None,
        resolved_at: current_timestamp(),
    }
}

#[test]
fn gemini_and_antigravity_use_cloudflare_trace_before_ipinfo_fallback() {
    for provider in [ProviderId::Gemini, ProviderId::Antigravity] {
        assert_eq!(
            default_exit_probe_url(provider, true),
            "https://cloudflare.com/cdn-cgi/trace"
        );
        let urls = default_exit_probe_urls(provider, true);
        assert_eq!(urls[0], "https://cloudflare.com/cdn-cgi/trace");
        assert_eq!(urls[1], "https://1.1.1.1/cdn-cgi/trace");
        assert_ne!(urls[0], "https://ipinfo.io/json");
    }
    assert_eq!(
        via_host_for_url(
            ProviderId::Gemini,
            true,
            "https://cloudflare.com/cdn-cgi/trace"
        ),
        "gemini (cloudflare.com)"
    );
    assert_eq!(
        via_host_for_url(
            ProviderId::Antigravity,
            true,
            "https://1.1.1.1/cdn-cgi/trace"
        ),
        "antigravity (1.1.1.1)"
    );
}

#[tokio::test]
async fn gemini_and_antigravity_fall_back_past_406_antibot_to_cloudflare_trace() {
    let url_406 = spawn_mock_response(
        "406 Not Acceptable",
        "text/html",
        "<!doctype html><html><body>406 anti-bot</body></html>",
    )
    .await;
    let url_html_200 = spawn_mock_response(
        "200 OK",
        "text/html",
        "<html><body>Just a moment...</body></html>",
    )
    .await;
    let url_trace_ok = spawn_mock_response(
        "200 OK",
        "text/plain",
        "fl=12f34\nip=185.55.66.77\nloc=DE\ncolo=FRA\n",
    )
    .await;

    let resolver = NetworkResolver::new();
    let matrix = ProviderMatrix::load_bundled().unwrap();
    let telemetry = test_telemetry("185.55.66.77", "DE");
    let route = test_route();
    let client = reqwest::Client::builder().no_proxy().build().unwrap();

    for provider in [ProviderId::Gemini, ProviderId::Antigravity] {
        let res = resolver
            .probe_provider_exit_with_urls(
                provider,
                Some(&route),
                &telemetry,
                &matrix,
                &[&url_406, &url_html_200, &url_trace_ok],
                Some(&client),
                Duration::from_secs(2),
            )
            .await;
        assert_eq!(res.status, CheckStatus::Ok, "unexpected result: {res:?}");
        assert_eq!(res.code, "PROVIDER_EXIT_VERIFIED");
        assert!(res.message.contains("185.55.66.77"));
        assert!(res.message.contains("FRA"));
    }
}

#[tokio::test]
async fn gemini_probe_falls_back_from_406_to_ipwhois_json() {
    let url_406 = spawn_mock_response("406 Not Acceptable", "text/plain", "Not Acceptable").await;
    let url_ipwhois = spawn_mock_response(
        "200 OK",
        "application/json",
        r#"{"ip":"185.55.66.77","country_code":"NL"}"#,
    )
    .await;

    let resolver = NetworkResolver::new();
    let matrix = ProviderMatrix::load_bundled().unwrap();
    let telemetry = test_telemetry("185.55.66.77", "NL");
    let route = test_route();
    let client = reqwest::Client::builder().no_proxy().build().unwrap();

    let res = resolver
        .probe_provider_exit_with_urls(
            ProviderId::Gemini,
            Some(&route),
            &telemetry,
            &matrix,
            &[&url_406, &url_ipwhois],
            Some(&client),
            Duration::from_secs(2),
        )
        .await;
    assert_eq!(res.status, CheckStatus::Ok);
    assert_eq!(res.code, "PROVIDER_EXIT_VERIFIED");
    assert!(res.message.contains("185.55.66.77"));
    assert!(res.message.contains("NL"));
}

#[tokio::test]
async fn gemini_probe_returns_source_refused_when_all_endpoints_return_406() {
    let url_406_a = spawn_mock_response("406 Not Acceptable", "text/plain", "refused A").await;
    let url_406_b = spawn_mock_response("406 Not Acceptable", "text/plain", "refused B").await;

    let resolver = NetworkResolver::new();
    let matrix = ProviderMatrix::load_bundled().unwrap();
    let telemetry = test_telemetry("185.55.66.77", "DE");
    let route = test_route();
    let client = reqwest::Client::builder().no_proxy().build().unwrap();

    let res = resolver
        .probe_provider_exit_with_urls(
            ProviderId::Gemini,
            Some(&route),
            &telemetry,
            &matrix,
            &[&url_406_a, &url_406_b],
            Some(&client),
            Duration::from_secs(2),
        )
        .await;
    assert_eq!(res.status, CheckStatus::Unknown);
    assert_eq!(res.reason, Some(UnknownReason::SourceRefused));
}

#[tokio::test]
async fn gemini_probe_short_circuits_on_unreachable_route_entry_without_repeating_all_urls() {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let dead_port = listener.local_addr().unwrap().port();
    drop(listener);

    let mut route = test_route();
    route.entries = vec![crate::routing::Entry {
        proto: crate::routing::EntryProto::Socks5,
        host: "127.0.0.1".to_string(),
        port: dead_port,
        username: None,
        password: None,
        sni: None,
    }];
    route.raw_key = format!("socks5://127.0.0.1:{dead_port}");
    assert!(route.allows_local_entries());

    let resolver = NetworkResolver::new();
    let matrix = ProviderMatrix::load_bundled().unwrap();
    let telemetry = test_telemetry("185.55.66.77", "DE");

    let res = resolver
        .probe_provider_exit(ProviderId::Gemini, Some(&route), &telemetry, &matrix)
        .await;
    assert_eq!(
        res.status,
        CheckStatus::Unknown,
        "unexpected result: {res:?}"
    );
    assert_eq!(res.code, "PROVIDER_EXIT_UNREACHABLE");
    assert_eq!(res.reason, Some(UnknownReason::NetworkError));
    assert_eq!(
        res.measured_via.as_deref(),
        Some("gemini (cloudflare.com) (маршрут ключа)")
    );
}

async fn spawn_blackhole_port(hold: Duration) -> u16 {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    tokio::spawn(async move {
        while let Ok((sock, _)) = listener.accept().await {
            tokio::spawn(async move {
                tokio::time::sleep(hold).await;
                drop(sock);
            });
        }
    });
    port
}

async fn spawn_ok_http_proxy(body: &'static str) -> u16 {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    tokio::spawn(async move {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        while let Ok((mut sock, _)) = listener.accept().await {
            tokio::spawn(async move {
                let mut buf = [0u8; 2048];
                let _ = sock.read(&mut buf).await;
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = sock.write_all(resp.as_bytes()).await;
                let _ = sock.shutdown().await;
            });
        }
    });
    port
}

#[tokio::test]
async fn gemini_probe_per_url_cap_recovers_from_blackholed_first_url_via_fallback() {
    let bh_port = spawn_blackhole_port(Duration::from_secs(5)).await;
    let url_blackhole = format!("http://127.0.0.1:{bh_port}/cdn-cgi/trace");
    let url_trace_ok = spawn_mock_response(
        "200 OK",
        "text/plain",
        "fl=12f34\nip=185.55.66.77\nloc=DE\ncolo=FRA\n",
    )
    .await;

    let resolver = NetworkResolver::new();
    let matrix = ProviderMatrix::load_bundled().unwrap();
    let telemetry = test_telemetry("185.55.66.77", "DE");
    let route = test_route();
    let client = reqwest::Client::builder().no_proxy().build().unwrap();

    let started = std::time::Instant::now();
    let res = resolver
        .probe_provider_exit_with_urls(
            ProviderId::Gemini,
            Some(&route),
            &telemetry,
            &matrix,
            &[&url_blackhole, &url_trace_ok],
            Some(&client),
            Duration::from_millis(800),
        )
        .await;
    let elapsed = started.elapsed();

    assert_eq!(res.status, CheckStatus::Ok, "unexpected result: {res:?}");
    assert_eq!(res.code, "PROVIDER_EXIT_VERIFIED");
    assert!(res.message.contains("185.55.66.77"));
    assert!(
        elapsed < Duration::from_millis(750),
        "per-URL cap should leave budget for fallback within deadline, elapsed={elapsed:?}"
    );
}

#[tokio::test]
async fn route_entries_share_url_timeout_budget_and_recover_on_second_entry() {
    let blackhole_port = spawn_blackhole_port(Duration::from_secs(5)).await;
    let ok_proxy_port = spawn_ok_http_proxy("fl=12f34\nip=185.55.66.77\nloc=DE\ncolo=FRA\n").await;

    let mut route = test_route();
    route.entries = vec![
        crate::routing::Entry {
            proto: crate::routing::EntryProto::Http,
            host: "127.0.0.1".to_string(),
            port: blackhole_port,
            username: None,
            password: None,
            sni: None,
        },
        crate::routing::Entry {
            proto: crate::routing::EntryProto::Http,
            host: "127.0.0.1".to_string(),
            port: ok_proxy_port,
            username: None,
            password: None,
            sni: None,
        },
    ];
    route.raw_key = format!("http://127.0.0.1:{blackhole_port}");
    assert!(route.allows_local_entries());

    let resolver = NetworkResolver::new();
    let matrix = ProviderMatrix::load_bundled().unwrap();
    let telemetry = test_telemetry("185.55.66.77", "DE");

    let started = std::time::Instant::now();
    let res = resolver
        .probe_provider_exit_with_url(
            ProviderId::Gemini,
            Some(&route),
            &telemetry,
            &matrix,
            "http://127.0.0.1:9/cdn-cgi/trace",
            None,
            Duration::from_millis(800),
        )
        .await;
    let elapsed = started.elapsed();

    assert_eq!(res.status, CheckStatus::Ok, "unexpected result: {res:?}");
    assert_eq!(res.code, "PROVIDER_EXIT_VERIFIED");
    assert!(
        elapsed < Duration::from_millis(750),
        "second route entry should finish within shared deadline, elapsed={elapsed:?}"
    );
}

#[tokio::test]
async fn dead_route_client_override_short_circuits_on_first_url() {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let dead_port = listener.local_addr().unwrap().port();
    drop(listener);

    let mut route = test_route();
    route.entries = vec![crate::routing::Entry {
        proto: crate::routing::EntryProto::Socks5,
        host: "127.0.0.1".to_string(),
        port: dead_port,
        username: None,
        password: None,
        sni: None,
    }];
    route.raw_key = format!("socks5://127.0.0.1:{dead_port}");
    assert!(route.allows_local_entries());

    let resolver = NetworkResolver::new();
    let route_client = resolver
        .client_for_route(&route)
        .await
        .expect("client_for_route should build lazy client for local route");
    let matrix = ProviderMatrix::load_bundled().unwrap();
    let telemetry = test_telemetry("185.55.66.77", "DE");

    let res = resolver
        .probe_provider_exit_with_client(
            ProviderId::Gemini,
            Some(&route),
            &telemetry,
            &matrix,
            None,
            Some(&route_client),
        )
        .await;
    assert_eq!(
        res.status,
        CheckStatus::Unknown,
        "unexpected result: {res:?}"
    );
    assert_eq!(res.code, "PROVIDER_EXIT_UNREACHABLE");
    assert_eq!(res.reason, Some(UnknownReason::NetworkError));
    assert_eq!(
        res.measured_via.as_deref(),
        Some("gemini (cloudflare.com) (маршрут ключа)")
    );
}

#[test]
fn split_timeout_budget_preserves_windows_connect_headroom_and_small_caps() {
    // Tight test budget (800ms across 2 URLs) keeps 400ms cap so fallback succeeds within deadline.
    assert_eq!(
        split_timeout_budget(Duration::from_millis(800), 2),
        Duration::from_millis(400)
    );
    // Standard 8s routed Gemini audit (4 URLs) reserves headroom for >= 3.2s first-URL connect.
    assert_eq!(
        split_timeout_budget(Duration::from_millis(8000), 4),
        Duration::from_millis(3200)
    );
    assert_eq!(
        split_timeout_budget(Duration::from_millis(4800), 3),
        Duration::from_millis(3200)
    );
    assert_eq!(
        split_timeout_budget(Duration::from_millis(1600), 2),
        Duration::from_millis(800)
    );
    assert_eq!(
        split_timeout_budget(Duration::from_millis(1), 4),
        Duration::from_millis(1)
    );
}
