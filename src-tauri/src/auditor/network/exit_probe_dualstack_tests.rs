use super::*;
use crate::auditor::network::current_timestamp;

async fn spawn_mock_on(
    bind_addr: &str,
    status: &'static str,
    content_type: &'static str,
    body: &'static str,
) -> String {
    let listener = tokio::net::TcpListener::bind(bind_addr).await.unwrap();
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
    match addr.ip() {
        std::net::IpAddr::V4(v4) => format!("http://{v4}:{}/cdn-cgi/trace", addr.port()),
        std::net::IpAddr::V6(v6) => format!("http://[{v6}]:{}/cdn-cgi/trace", addr.port()),
    }
}

fn tel(ip: &str, cc: &str) -> NetworkTelemetry {
    NetworkTelemetry {
        ip: ip.to_string(),
        country_code: cc.to_string(),
        hostname: None,
        asn: Some(24940),
        org: Some("Hetzner".to_string()),
        isp: None,
        timezone: None,
        resolved_at: current_timestamp(),
    }
}

#[tokio::test]
async fn direct_probe_cross_family_same_country_does_not_emit_split_mismatch() {
    let url_v4 = spawn_mock_on(
        "127.0.0.1:0",
        "200 OK",
        "text/plain",
        "ip=185.10.10.10\nloc=NL\ncolo=AMS\n",
    )
    .await;
    let resolver = NetworkResolver::new();
    let matrix = ProviderMatrix::load_bundled().unwrap();

    // Telemetry has IPv6 in NL; direct exit probe returns IPv4 in NL -> VERIFIED, not split mismatch.
    let res_ok = resolver
        .probe_provider_exit_with_url(
            ProviderId::Anthropic,
            None,
            &tel("2001:db8::1", "NL"),
            &matrix,
            &url_v4,
            None,
            Duration::from_secs(2),
        )
        .await;
    assert_eq!(res_ok.status, CheckStatus::Ok, "{res_ok:?}");
    assert_eq!(res_ok.code, "PROVIDER_EXIT_VERIFIED");

    // Different country across families MUST still warn as PROVIDER_EXIT_SPLIT_MISMATCH!
    let res_split = resolver
        .probe_provider_exit_with_url(
            ProviderId::Anthropic,
            None,
            &tel("2001:db8::1", "DE"),
            &matrix,
            &url_v4,
            None,
            Duration::from_secs(2),
        )
        .await;
    assert_eq!(res_split.code, "PROVIDER_EXIT_SPLIT_MISMATCH");

    // Normalized IPv6 comparison avoids false mismatch on equivalent formatting.
    let url_v6_unnorm = spawn_mock_on(
        "127.0.0.1:0",
        "200 OK",
        "text/plain",
        "ip=2001:0db8:0000:0000:0000:0000:0000:0001\nloc=NL\n",
    )
    .await;
    let res_norm = resolver
        .probe_provider_exit_with_url(
            ProviderId::Openai,
            None,
            &tel("2001:db8::1", "NL"),
            &matrix,
            &url_v6_unnorm,
            None,
            Duration::from_secs(2),
        )
        .await;
    assert_eq!(res_norm.code, "PROVIDER_EXIT_VERIFIED");
}

#[tokio::test]
async fn direct_probe_tries_ipv4_first_and_falls_back_to_client_on_ipv4_error() {
    let Ok(v6_listener) = tokio::net::TcpListener::bind("[::1]:0").await else {
        return;
    };
    let port = v6_listener.local_addr().unwrap().port();
    tokio::spawn(async move {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        if let Ok((mut sock, _)) = v6_listener.accept().await {
            let mut buf = [0u8; 1024];
            let _ = sock.read(&mut buf).await;
            let body = "ip=2001:db8::9\nloc=NL\n";
            let resp = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            );
            let _ = sock.write_all(resp.as_bytes()).await;
        }
    });

    let resolver = NetworkResolver::new();
    let matrix = ProviderMatrix::load_bundled().unwrap();
    let url = format!("http://[::1]:{port}/cdn-cgi/trace");
    let res = resolver
        .probe_provider_exit_with_url(
            ProviderId::Anthropic,
            None,
            &tel("2001:db8::9", "NL"),
            &matrix,
            &url,
            None,
            Duration::from_secs(2),
        )
        .await;
    assert_eq!(res.code, "PROVIDER_EXIT_VERIFIED", "{res:?}");
}

#[tokio::test]
async fn align_chained_ipv4_identity_aligns_ipv6_same_country_and_preserves_mismatch_or_v6_only() {
    let client = reqwest::Client::builder().no_proxy().build().unwrap();
    let trace_nl = spawn_mock_on(
        "127.0.0.1:0",
        "200 OK",
        "text/plain",
        "ip=185.10.10.10\nloc=NL\n",
    )
    .await;
    let trace_ru = spawn_mock_on(
        "127.0.0.1:0",
        "200 OK",
        "text/plain",
        "ip=95.10.10.10\nloc=RU\n",
    )
    .await;
    let trace_fail =
        spawn_mock_on("127.0.0.1:0", "503 Service Unavailable", "text/plain", "").await;
    let ipify_ok = spawn_mock_on("127.0.0.1:0", "200 OK", "text/plain", "185.10.10.10\n").await;
    let ipify_fail =
        spawn_mock_on("127.0.0.1:0", "503 Service Unavailable", "text/plain", "").await;

    let v6 = tel("2a01:4f8::1", "NL");
    let aligned =
        align_chained_ipv4_identity_with_urls(&client, v6.clone(), &trace_nl, &ipify_fail).await;
    assert_eq!(aligned.ip, "185.10.10.10");
    assert_eq!(aligned.asn, Some(24940));

    // Country contradiction keeps IPv6 so split mismatch stays visible.
    let split =
        align_chained_ipv4_identity_with_urls(&client, v6.clone(), &trace_ru, &ipify_ok).await;
    assert_eq!(split.ip, "2a01:4f8::1");

    // Trace fails -> falls back to ipify IPv4.
    let via_ipify =
        align_chained_ipv4_identity_with_urls(&client, v6.clone(), &trace_fail, &ipify_ok).await;
    assert_eq!(via_ipify.ip, "185.10.10.10");

    // IPv6-only (both fail) -> preserves IPv6.
    let v6_only =
        align_chained_ipv4_identity_with_urls(&client, v6, &trace_fail, &ipify_fail).await;
    assert_eq!(v6_only.ip, "2a01:4f8::1");
}
