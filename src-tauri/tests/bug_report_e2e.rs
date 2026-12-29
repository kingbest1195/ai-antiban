//! End-to-end tests for diagnostic bundle save (`save_diagnostic_bundle_to_dir`)
//! and Telegram bug-report submission (`send_bug_report_to_url`).

use std::sync::Arc;
use std::sync::Mutex;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;
use tempfile::TempDir;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

use zastava_lib::commands::sysproxy::{
    BugReportPayload, SendBugReportResult, collect_diagnostic_bundle, post_bug_report_with_clients,
    save_diagnostic_bundle_to_dir, send_bug_report_to_url,
};
use zastava_lib::routing::{Entry, EntryProto, Route};
use zastava_lib::state::{AppState, IpHistoryEntry};

async fn make_state_with_secrets() -> AppState {
    zastava_lib::sysproxy::force_os_dry_run();
    let state = AppState::new_in_memory();
    state
        .upsert_route(Route {
            id: "route-secret-nl".to_string(),
            label: "NL Fast socks5://u:pw123@198.51.100.9:1080".to_string(),
            country: Some("NL".to_string()),
            exit_ip: Some("185.10.20.30".to_string()),
            expires_at: None,
            tier: None,
            quota_gb: None,
            issued_at: None,
            sub_url: None,
            grace_extended: false,
            entries: vec![Entry {
                proto: EntryProto::Socks5,
                host: "198.51.100.9".to_string(),
                port: 1080,
                username: Some("secretuser".to_string()),
                password: Some("verysecretpassword".to_string()),
                sni: None,
            }],
            raw_key: "zastava://top-secret-raw-key".to_string(),
            enabled: true,
            added_at: 1_700_000_000,
        })
        .await
        .unwrap();
    state
        .bind_provider_route("anthropic", Some("route-secret-nl"))
        .await
        .unwrap();
    state
        .record_ip_history(
            "anthropic",
            IpHistoryEntry::new(
                "203.0.113.55".to_string(),
                "NL".to_string(),
                Some(24940),
                1_700_000_000,
            ),
        )
        .await
        .unwrap();
    state
}

#[derive(Debug, Clone)]
struct CapturedHttpRequest {
    request_line: String,
    body: String,
}

async fn spawn_mock_bug_report_server(
    status_code: u16,
    resp_body: &'static str,
) -> (
    String,
    Arc<AtomicUsize>,
    Arc<Mutex<Vec<CapturedHttpRequest>>>,
) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let hits = Arc::new(AtomicUsize::new(0));
    let captured = Arc::new(Mutex::new(Vec::new()));

    let hits_bg = hits.clone();
    let captured_bg = captured.clone();

    tokio::spawn(async move {
        while let Ok((mut sock, _)) = listener.accept().await {
            let hits_req = hits_bg.clone();
            let cap_req = captured_bg.clone();
            tokio::spawn(async move {
                let mut buf = Vec::with_capacity(8192);
                let mut tmp = [0u8; 4096];
                let mut header_end = None;
                let mut content_length = 0usize;

                while let Ok(n) = sock.read(&mut tmp).await {
                    if n == 0 {
                        break;
                    }
                    buf.extend_from_slice(&tmp[..n]);
                    if header_end.is_none()
                        && let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n")
                    {
                        header_end = Some(pos + 4);
                        let headers_str = String::from_utf8_lossy(&buf[..pos]);
                        for line in headers_str.lines() {
                            if let Some((k, v)) = line.split_once(':')
                                && k.trim().eq_ignore_ascii_case("content-length")
                            {
                                content_length = v.trim().parse::<usize>().unwrap_or(0);
                            }
                        }
                    }
                    if let Some(end) = header_end
                        && buf.len() >= end + content_length
                    {
                        break;
                    }
                }

                if let Some(end) = header_end {
                    let head = String::from_utf8_lossy(&buf[..end]);
                    let request_line = head.lines().next().unwrap_or("").to_string();
                    let body_end = (end + content_length).min(buf.len());
                    let body = String::from_utf8_lossy(&buf[end..body_end]).to_string();
                    hits_req.fetch_add(1, Ordering::SeqCst);
                    cap_req
                        .lock()
                        .unwrap()
                        .push(CapturedHttpRequest { request_line, body });
                }

                let reason = match status_code {
                    200 => "OK",
                    413 => "Payload Too Large",
                    429 => "Too Many Requests",
                    _ => "Error",
                };
                let resp = format!(
                    "HTTP/1.1 {status_code} {reason}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                    resp_body.len(),
                    resp_body
                );
                let _ = sock.write_all(resp.as_bytes()).await;
                let _ = sock.shutdown().await;
            });
        }
    });

    (format!("http://{addr}/bug-report"), hits, captured)
}

#[tokio::test(flavor = "multi_thread")]
async fn save_diagnostic_bundle_to_dir_writes_redacted_valid_json() {
    let state = make_state_with_secrets().await;
    let dir = TempDir::new().unwrap();

    let saved = save_diagnostic_bundle_to_dir(
        dir.path(),
        &state,
        8899,
        Some("Не работает прокси socks5://u:p@1.2.3.4:1080 token=mysecret123".to_string()),
        Some("alice_dev".to_string()),
    )
    .await
    .expect("save_diagnostic_bundle_to_dir must succeed");

    assert!(saved.filename.starts_with("zastava-diag-"));
    assert!(saved.filename.ends_with(".json"));
    let saved_path = std::path::Path::new(&saved.path);
    assert!(saved_path.exists());
    assert_eq!(saved_path.parent().unwrap(), dir.path());

    let raw = std::fs::read_to_string(saved_path).unwrap();
    let parsed: serde_json::Value = serde_json::from_str(&raw).unwrap();

    assert!(parsed["saved_at"].as_str().is_some_and(|s| !s.is_empty()));
    assert_eq!(parsed["telegram_handle"], "@alice_dev");
    let desc = parsed["description"].as_str().unwrap();
    assert!(desc.contains("socks5://[REDACTED]"), "{desc}");
    assert!(!desc.contains("mysecret123"), "{desc}");
    assert!(!desc.contains("1.2.3.4"), "{desc}");

    assert_eq!(parsed["bundle"]["app_version"], env!("CARGO_PKG_VERSION"));
    assert_eq!(parsed["bundle"]["os"], std::env::consts::OS);
    assert_eq!(parsed["bundle"]["arch"], std::env::consts::ARCH);
    assert_eq!(parsed["bundle"]["gateway_port"], 8899);
    assert_eq!(
        parsed["bundle"]["provider_routes"]["anthropic"]["route_id"],
        "route-secret-nl"
    );

    for secret in [
        "185.10.20.30",
        "198.51.100.9",
        "203.0.113.55",
        "secretuser",
        "verysecretpassword",
        "top-secret-raw-key",
        "pw123",
    ] {
        assert!(!raw.contains(secret), "leaked `{secret}` in {raw}");
    }

    // Saving without optional metadata produces a clean JSON object without extra keys
    // and never overwrites a file written in the same second.
    let saved_empty = save_diagnostic_bundle_to_dir(dir.path(), &state, 8899, None, None)
        .await
        .unwrap();
    assert_ne!(saved_empty.path, saved.path);
    let raw_empty = std::fs::read_to_string(&saved_empty.path).unwrap();
    let parsed_empty: serde_json::Value = serde_json::from_str(&raw_empty).unwrap();
    assert!(parsed_empty.get("description").is_none());
    assert!(parsed_empty.get("telegram_handle").is_none());
    assert!(parsed_empty["bundle"]["app_version"].is_string());
}

#[tokio::test(flavor = "multi_thread")]
async fn send_bug_report_to_url_posts_zastava_bot_schema_and_handles_errors() {
    let state = make_state_with_secrets().await;
    let (url_ok, hits_ok, captured_ok) = spawn_mock_bug_report_server(200, r#"{"ok":true}"#).await;

    // 1. Validation errors happen locally before any HTTP request is made.
    let short_err = send_bug_report_to_url(
        &url_ok,
        &state,
        8899,
        "   abc ".to_string(),
        Some("@alice".to_string()),
    )
    .await
    .unwrap_err();
    assert!(short_err.contains("минимум 5"), "{short_err}");

    let long_err = send_bug_report_to_url(&url_ok, &state, 8899, "x".repeat(2001), None)
        .await
        .unwrap_err();
    assert!(long_err.contains("2000"), "{long_err}");

    for bad_handle in ["ab", "@@alice", "bad handle", &"x".repeat(33)] {
        let err = send_bug_report_to_url(
            &url_ok,
            &state,
            8899,
            "Валидное описание проблемы".to_string(),
            Some(bad_handle.to_string()),
        )
        .await
        .unwrap_err();
        assert!(
            err.contains("Telegram"),
            "expected handle error for {bad_handle}: {err}"
        );
    }
    assert_eq!(hits_ok.load(Ordering::SeqCst), 0);

    // 2. Happy path: exact JSON schema expected by zastava-bot (`extra="forbid"`).
    let ok = send_bug_report_to_url(
        &url_ok,
        &state,
        8899,
        "   Не открывается Claude после перезагрузки   ".to_string(),
        Some("  dev_tester  ".to_string()),
    )
    .await
    .expect("200 OK must succeed");
    assert_eq!(
        ok,
        SendBugReportResult {
            ok: true,
            message: "Отчёт отправлен разработчику в Telegram".to_string(),
        }
    );

    // Empty handle is sent as null.
    send_bug_report_to_url(
        &url_ok,
        &state,
        8899,
        "Второй отчёт без ника".to_string(),
        Some("   ".to_string()),
    )
    .await
    .unwrap();

    assert_eq!(hits_ok.load(Ordering::SeqCst), 2);
    let reqs = captured_ok.lock().unwrap().clone();
    assert!(reqs[0].request_line.starts_with("POST /bug-report "));

    let body0: serde_json::Value = serde_json::from_str(&reqs[0].body).unwrap();
    let mut keys: Vec<&String> = body0.as_object().unwrap().keys().collect();
    keys.sort();
    assert_eq!(keys, vec!["bundle", "description", "telegram_handle"]);
    assert_eq!(
        body0["description"],
        "Не открывается Claude после перезагрузки"
    );
    assert_eq!(body0["telegram_handle"], "@dev_tester");
    assert_eq!(body0["bundle"]["app_version"], env!("CARGO_PKG_VERSION"));
    assert_eq!(body0["bundle"]["os"], std::env::consts::OS);
    assert_eq!(body0["bundle"]["arch"], std::env::consts::ARCH);
    for secret in [
        "185.10.20.30",
        "198.51.100.9",
        "203.0.113.55",
        "secretuser",
        "verysecretpassword",
        "top-secret-raw-key",
        "pw123",
    ] {
        assert!(
            !reqs[0].body.contains(secret),
            "leaked `{secret}` in POST body"
        );
    }

    let body1: serde_json::Value = serde_json::from_str(&reqs[1].body).unwrap();
    assert!(body1["telegram_handle"].is_null());

    // 3. 429 rate-limit handling.
    let (url_429, hits_429, _) =
        spawn_mock_bug_report_server(429, r#"{"detail":"Too many bug reports"}"#).await;
    let err_429 = send_bug_report_to_url(
        &url_429,
        &state,
        8899,
        "Проверка лимита запросов".to_string(),
        None,
    )
    .await
    .unwrap_err();
    assert_eq!(hits_429.load(Ordering::SeqCst), 1);
    assert_eq!(
        err_429,
        "[ERR:BUG_REPORT_RATE_LIMIT] Слишком много отправок, подождите минуту и попробуйте снова"
    );

    // 4. 413 payload too large handling.
    let (url_413, _, _) =
        spawn_mock_bug_report_server(413, r#"{"detail":"Payload too large"}"#).await;
    let err_413 = send_bug_report_to_url(
        &url_413,
        &state,
        8899,
        "Проверка слишком большого отчёта".to_string(),
        None,
    )
    .await
    .unwrap_err();
    assert!(err_413.contains("слишком большой"), "{err_413}");
}

#[tokio::test(flavor = "multi_thread")]
async fn send_bug_report_falls_back_from_primary_transport_error_to_fallback_client() {
    let state = make_state_with_secrets().await;
    let bundle = collect_diagnostic_bundle(&state, 8899).await.unwrap();
    let payload = BugReportPayload {
        description: "Fallback transport check".to_string(),
        telegram_handle: None,
        bundle,
    };

    let (url_ok, hits_ok, _) = spawn_mock_bug_report_server(200, r#"{"ok":true}"#).await;

    // Closed local proxy port forces primary client transport failure.
    let dead_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let dead_port = dead_listener.local_addr().unwrap().port();
    drop(dead_listener);

    let broken_primary = reqwest::Client::builder()
        .timeout(Duration::from_secs(3))
        .proxy(reqwest::Proxy::all(format!("http://127.0.0.1:{dead_port}")).unwrap())
        .build()
        .unwrap();
    let working_fallback = reqwest::Client::builder()
        .timeout(Duration::from_secs(3))
        .no_proxy()
        .build()
        .unwrap();

    let res = post_bug_report_with_clients(&url_ok, &payload, &broken_primary, &working_fallback)
        .await
        .expect("fallback client must succeed when primary fails");
    assert!(res.ok);
    assert_eq!(hits_ok.load(Ordering::SeqCst), 1);
}

#[tokio::test(flavor = "multi_thread")]
async fn bug_report_bundle_includes_sanitized_windows_vpn_advisory() {
    use zastava_lib::commands::sysproxy::{
        append_sanitized_windows_vpn_advisory, format_sanitized_windows_vpn_advisory,
    };
    use zastava_lib::proxy::WindowsVpnAdvisory;

    let advisory = WindowsVpnAdvisory {
        adapters: vec![
            "Hiddify Next".to_string(),
            "Tunnel socks5://u:secretpass@203.0.113.99:1080".to_string(),
        ],
        outline_service_running: true,
        wininet_heal_suspended: true,
        summary: Some("Активный VPN (Hiddify Next) token=supersecret123 198.51.100.42".to_string()),
    };

    let formatted = format_sanitized_windows_vpn_advisory(&advisory);
    assert!(formatted.starts_with("windows_vpn_advisory:"));
    assert!(formatted.contains("Hiddify Next"));
    assert!(formatted.contains("outline_service_running=true"));
    assert!(formatted.contains("wininet_heal_suspended=true"));
    for secret in [
        "secretpass",
        "203.0.113.99",
        "supersecret123",
        "198.51.100.42",
    ] {
        assert!(
            !formatted.contains(secret),
            "leaked `{secret}` in `{formatted}`"
        );
    }

    let mut entries = Vec::new();
    append_sanitized_windows_vpn_advisory(&mut entries, Some(&advisory));
    append_sanitized_windows_vpn_advisory(&mut entries, None);
    assert_eq!(entries.len(), 1);

    let state = make_state_with_secrets().await;
    let data = state.get_data().await;
    let stats = state.get_gateway_stats().await;
    let bundle = zastava_lib::diagnostics::build_sanitized_diagnostic_bundle(
        &data,
        &stats,
        &std::collections::HashMap::new(),
        true,
        false,
        8899,
        None,
        &entries,
    );
    assert_eq!(bundle.recent_diagnostics.len(), 1);
    assert!(bundle.recent_diagnostics[0].contains("windows_vpn_advisory:"));
    assert!(bundle.recent_diagnostics[0].contains("Hiddify Next"));
}
