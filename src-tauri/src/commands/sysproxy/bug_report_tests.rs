use super::*;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

async fn sample_payload(secret_desc: &str, secret_handle: &str) -> BugReportPayload {
    let state = state::AppState::new_in_memory();
    let data = state.get_data().await;
    let stats = state.get_gateway_stats().await;
    let bundle = diagnostics::build_sanitized_diagnostic_bundle(
        &data,
        &stats,
        &HashMap::new(),
        false,
        false,
        0,
        None,
        &[],
    );
    BugReportPayload {
        description: secret_desc.to_string(),
        telegram_handle: Some(secret_handle.to_string()),
        bundle,
    }
}

async fn spawn_http_status_server(
    status_code: u16,
    body: &'static str,
) -> (String, Arc<AtomicUsize>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let hits = Arc::new(AtomicUsize::new(0));
    let hits_bg = hits.clone();
    tokio::spawn(async move {
        while let Ok((mut sock, _)) = listener.accept().await {
            let hits_req = hits_bg.clone();
            tokio::spawn(async move {
                let mut buf = [0u8; 4096];
                let _ = sock.read(&mut buf).await;
                hits_req.fetch_add(1, Ordering::SeqCst);
                let resp = format!(
                    "HTTP/1.1 {status_code} Status\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = sock.write_all(resp.as_bytes()).await;
                let _ = sock.shutdown().await;
            });
        }
    });
    (format!("http://{addr}/bug-report"), hits)
}

async fn spawn_dead_port() -> u16 {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    drop(listener);
    port
}

#[test]
fn validation_errors_use_bug_report_validation_prefix() {
    let short = validate_bug_description("abc").unwrap_err();
    assert!(short.starts_with("[ERR:BUG_REPORT_VALIDATION] "), "{short}");
    let long = validate_bug_description(&"x".repeat(2001)).unwrap_err();
    assert!(long.starts_with("[ERR:BUG_REPORT_VALIDATION] "), "{long}");
    let bad_handle = normalize_telegram_handle(Some("bad handle!")).unwrap_err();
    assert!(
        bad_handle.starts_with("[ERR:BUG_REPORT_VALIDATION] "),
        "{bad_handle}"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn direct_ok_and_status_codes_return_prefixed_errors_with_sanitized_diagnostics() {
    let secret_desc = "SECRET_DESC_TOKEN_9f8e7d 203.0.113.77";
    let secret_handle = "@SECRET_HANDLE_ZZZ";
    let payload = sample_payload(secret_desc, secret_handle).await;

    let (url_200, hits_200) = spawn_http_status_server(200, r#"{"ok":true}"#).await;
    let client = reqwest::Client::builder()
        .timeout(Duration::from_secs(3))
        .no_proxy()
        .build()
        .unwrap();
    let ok = post_bug_report_with_client_attempts(&url_200, &payload, &[("direct", &client)])
        .await
        .unwrap();
    assert!(ok.ok);
    assert_eq!(hits_200.load(Ordering::SeqCst), 1);

    let cases = [
        (413u16, "[ERR:BUG_REPORT_TOO_LARGE] "),
        (429u16, "[ERR:BUG_REPORT_RATE_LIMIT] "),
        (422u16, "[ERR:BUG_REPORT_VALIDATION] "),
        (500u16, "[ERR:REMOTE_HTTP_ERROR] "),
    ];
    for (code, prefix) in cases {
        let (url, _) = spawn_http_status_server(code, r#"{"detail":"err"}"#).await;
        let err = post_bug_report_with_client_attempts(&url, &payload, &[("direct", &client)])
            .await
            .unwrap_err();
        assert!(
            err.starts_with(prefix),
            "expected status {code} error `{err}` to start with `{prefix}`"
        );
    }

    let dump = diagnostics::dump();
    for (code, _) in cases {
        let needle = format!("attempt=direct http_status={code}");
        assert!(
            dump.iter()
                .any(|l| l.contains("[bug_report]") && l.contains(&needle)),
            "missing `{needle}` in diagnostics dump: {dump:?}"
        );
    }
    for line in &dump {
        if line.contains("[bug_report]") {
            assert!(
                !line.contains("SECRET_DESC_TOKEN_9f8e7d"),
                "leaked desc: {line}"
            );
            assert!(!line.contains("SECRET_HANDLE_ZZZ"), "leaked handle: {line}");
            assert!(!line.contains("203.0.113.77"), "leaked ip: {line}");
        }
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn direct_and_system_fail_fall_back_to_route_proxy_and_record_sanitized_diag() {
    let secret_desc = "SECRET_ROUTE_DESC_4242";
    let secret_handle = "@SECRET_ROUTE_USER";
    let payload = sample_payload(secret_desc, secret_handle).await;

    let (route_url, route_hits) = spawn_http_status_server(200, r#"{"ok":true}"#).await;
    let dead_direct_port = spawn_dead_port().await;
    let dead_sys_port = spawn_dead_port().await;
    let unreachable_url = format!("http://127.0.0.1:{dead_direct_port}/bug-report");

    let dead_direct = reqwest::Client::builder()
        .timeout(Duration::from_secs(2))
        .no_proxy()
        .build()
        .unwrap();
    let dead_system = reqwest::Client::builder()
        .timeout(Duration::from_secs(2))
        .proxy(reqwest::Proxy::all(format!("http://127.0.0.1:{dead_sys_port}")).unwrap())
        .build()
        .unwrap();
    let route_proxy_addr = route_url
        .trim_start_matches("http://")
        .trim_end_matches("/bug-report");
    let working_route = reqwest::Client::builder()
        .timeout(Duration::from_secs(3))
        .proxy(reqwest::Proxy::all(format!("http://{route_proxy_addr}")).unwrap())
        .build()
        .unwrap();

    let res = post_bug_report_with_client_attempts(
        &unreachable_url,
        &payload,
        &[
            ("direct", &dead_direct),
            ("system", &dead_system),
            ("route_tunnel", &working_route),
        ],
    )
    .await
    .expect("3rd fallback via route_tunnel must succeed");
    assert!(res.ok);
    assert_eq!(route_hits.load(Ordering::SeqCst), 1);

    // When all 3 fail, returns [ERR:BUG_REPORT_NETWORK] and records sanitized attempt classes.
    let net_err = post_bug_report_with_client_attempts(
        &unreachable_url,
        &payload,
        &[("direct", &dead_direct), ("system", &dead_system)],
    )
    .await
    .unwrap_err();
    assert!(
        net_err.starts_with("[ERR:BUG_REPORT_NETWORK] "),
        "{net_err}"
    );

    let dump = diagnostics::dump();
    assert!(dump.iter().any(|l| {
        l.contains("[bug_report]")
            && (l.contains("attempt=direct failed error_class=connect")
                || l.contains("attempt=direct failed error_class=timeout"))
    }));
    assert!(dump.iter().any(|l| {
        l.contains("[bug_report]")
            && (l.contains("attempt=system failed error_class=connect")
                || l.contains("attempt=system failed error_class=timeout"))
    }));
    assert!(
        dump.iter()
            .any(|l| { l.contains("[bug_report]") && l.contains("attempt=route_tunnel ok") })
    );
    for line in &dump {
        if line.contains("[bug_report]") {
            assert!(!line.contains(secret_desc), "leaked desc: {line}");
            assert!(!line.contains("SECRET_ROUTE_USER"), "leaked handle: {line}");
            assert!(!line.contains("127.0.0.1"), "leaked ip: {line}");
        }
    }
}
