use std::sync::Arc;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::time::Duration;

use super::f9_resilience_tests::spawn_key_proxy_env;
use crate::proxy::server::telemetry_shield::should_block_host;
use crate::state::{ClaudeTelemetryProfile, ClaudeTelemetryState};

#[test]
fn telemetry_shield_matrix_respects_safe_strict_and_never_blocks_anthropic_or_sentry_root() {
    for host in [
        "o123.ingest.us.sentry.io",
        "o456.ingest.sentry.io",
        "o789.ingest.de.sentry.io",
        "browser-intake-datadoghq.com",
        "browser-intake-us5-datadoghq.com",
        "http-intake.logs.datadoghq.com",
        "api.segment.io",
        "api.honeycomb.io",
    ] {
        assert!(
            !should_block_host(host, ClaudeTelemetryProfile::Off),
            "{host}"
        );
        assert!(
            should_block_host(host, ClaudeTelemetryProfile::Safe),
            "{host}"
        );
        assert!(
            should_block_host(host, ClaudeTelemetryProfile::Strict),
            "{host}"
        );
    }

    for strict_host in [
        "statsig.anthropic.com",
        "statsigapi.net",
        "api.statsig.com",
        "featuregates.org",
    ] {
        assert!(
            !should_block_host(strict_host, ClaudeTelemetryProfile::Off),
            "{strict_host}"
        );
        assert!(
            !should_block_host(strict_host, ClaudeTelemetryProfile::Safe),
            "{strict_host}"
        );
        assert!(
            should_block_host(strict_host, ClaudeTelemetryProfile::Strict),
            "{strict_host}"
        );
    }

    for allowed in [
        "api.anthropic.com",
        "sentry.io",
        "api.sentry.io",
        "claude.ai",
    ] {
        assert!(
            !should_block_host(allowed, ClaudeTelemetryProfile::Safe),
            "{allowed}"
        );
        assert!(
            !should_block_host(allowed, ClaudeTelemetryProfile::Strict),
            "{allowed}"
        );
    }
}

async fn send_connect_status(addr: std::net::SocketAddr, host: &str) -> String {
    let mut client = TcpStream::connect(addr).await.unwrap();
    let req = format!("CONNECT {host}:443 HTTP/1.1\r\nHost: {host}:443\r\n\r\n");
    client.write_all(req.as_bytes()).await.unwrap();
    let mut buf = [0u8; 1024];
    let n = tokio::time::timeout(Duration::from_secs(3), client.read(&mut buf))
        .await
        .unwrap()
        .unwrap();
    String::from_utf8_lossy(&buf[..n]).into_owned()
}

#[tokio::test]
async fn e2e_telemetry_shield_blocks_sentry_ingest_allows_anthropic_and_sentry_api_including_alias()
{
    let (state, server, route, _attempts, srv_task) = spawn_key_proxy_env("telemetry-shield").await;
    state.set_default_route(Some(&route.id)).await.unwrap();
    state
        .set_claude_telemetry_state(ClaudeTelemetryState {
            profile: ClaudeTelemetryProfile::Safe,
            applied_at_unix: Some(1_700_000_000),
            strict_mode: false,
            include_shell_env: true,
        })
        .await
        .unwrap();

    let alias = Arc::new(
        server
            .bind_alias_on(Some(route.id.clone()), None, None, None)
            .await
            .unwrap(),
    );
    let alias_addr = alias.bound_addr;
    let alias_task = tokio::spawn(async move { alias.run().await });

    // 1. Main proxy blocks o123.ingest.us.sentry.io with 403 without AlertWindow or ai_dna leak.
    let blocked_main = send_connect_status(server.bound_addr, "o123.ingest.us.sentry.io").await;
    assert!(
        blocked_main.starts_with("HTTP/1.1 403 Forbidden"),
        "{blocked_main}"
    );
    assert_eq!(server.telemetry_blocked_count(), 1);
    assert!(server.hold_queue.current_alert().is_none());
    assert_eq!(server.ai_dna.snapshot().total_intercepted_leaks, 0);

    // 2. Alias proxy also blocks o123.ingest.us.sentry.io with 403 and increments shared counter.
    let blocked_alias = send_connect_status(alias_addr, "o123.ingest.us.sentry.io").await;
    assert!(
        blocked_alias.starts_with("HTTP/1.1 403 Forbidden"),
        "{blocked_alias}"
    );
    assert_eq!(server.telemetry_blocked_count(), 2);

    // 2b. Safe mode also counts Datadog blocks (CONNECT & plain HTTP).
    let blocked_dd = send_connect_status(server.bound_addr, "browser-intake-datadoghq.com").await;
    assert!(
        blocked_dd.starts_with("HTTP/1.1 403 Forbidden"),
        "{blocked_dd}"
    );
    assert_eq!(server.telemetry_blocked_count(), 3);
    assert_eq!(state.stats().telemetry_blocked_count(), 3);

    // 3. api.anthropic.com and api.sentry.io pass through on both main and alias proxies.
    for allowed in ["api.anthropic.com", "api.sentry.io", "sentry.io"] {
        let resp_main = send_connect_status(server.bound_addr, allowed).await;
        assert!(
            resp_main.contains("200 Connection Established"),
            "main {allowed}: {resp_main}"
        );
        let resp_alias = send_connect_status(alias_addr, allowed).await;
        assert!(
            resp_alias.contains("200 Connection Established"),
            "alias {allowed}: {resp_alias}"
        );
    }
    assert_eq!(server.telemetry_blocked_count(), 3);

    // 4. statsig.anthropic.com is allowed in Safe, blocked in Strict.
    let safe_statsig = send_connect_status(server.bound_addr, "statsig.anthropic.com").await;
    assert!(
        safe_statsig.contains("200 Connection Established"),
        "{safe_statsig}"
    );

    state
        .set_claude_telemetry_state(ClaudeTelemetryState {
            profile: ClaudeTelemetryProfile::Strict,
            applied_at_unix: Some(1_700_000_000),
            strict_mode: true,
            include_shell_env: true,
        })
        .await
        .unwrap();
    let strict_statsig = send_connect_status(alias_addr, "statsig.anthropic.com").await;
    assert!(
        strict_statsig.starts_with("HTTP/1.1 403 Forbidden"),
        "{strict_statsig}"
    );
    assert_eq!(server.telemetry_blocked_count(), 4);

    alias_task.abort();
    srv_task.abort();
}
