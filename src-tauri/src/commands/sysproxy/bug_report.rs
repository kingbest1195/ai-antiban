//! Diagnostic file save and Telegram bug-report submission commands.

use crate::auditor::network::{NEUTRAL_USER_AGENT, active_chained_proxy, build_route_client};
use crate::commands::error_fmt::cmd_err;
use crate::routing::{RouteSelection, select_any_active_route};
use crate::{diagnostics, proxy, state, sysproxy};
use std::collections::HashMap;
use std::path::Path;
use std::time::Duration;
use tauri::Manager;

pub const BUG_REPORT_URL: &str = "https://zastava.site/bug-report";
pub const BUG_REPORT_TIMEOUT: Duration = Duration::from_secs(15);
pub const BUG_REPORT_DIRECT_TIMEOUT: Duration = Duration::from_secs(8);
pub const BUG_REPORT_SYSTEM_TIMEOUT: Duration = Duration::from_secs(8);
pub const BUG_REPORT_ROUTE_TIMEOUT: Duration = Duration::from_secs(12);
const BUG_REPORT_MIN_LEN: usize = 5;
const BUG_REPORT_MAX_LEN: usize = 2000;

/// Result returned by `save_diagnostic_bundle_cmd`.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct SavedDiagnosticResult {
    pub path: String,
    pub filename: String,
}

/// Result returned by `send_bug_report_cmd`.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct SendBugReportResult {
    pub ok: bool,
    pub message: String,
}

#[derive(Debug, Clone, serde::Serialize)]
struct SavedDiagnosticDocument {
    saved_at: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    telegram_handle: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    description: Option<String>,
    bundle: diagnostics::DiagnosticBundle,
}

#[derive(Debug, Clone, serde::Serialize)]
pub struct BugReportPayload {
    pub description: String,
    pub telegram_handle: Option<String>,
    pub bundle: diagnostics::DiagnosticBundle,
}

/// Trims and validates user bug description (`5..=2000` characters).
pub fn validate_bug_description(raw: &str) -> Result<String, String> {
    let trimmed = raw.trim();
    let len = trimmed.chars().count();
    if len < BUG_REPORT_MIN_LEN {
        return Err(cmd_err(
            "BUG_REPORT_VALIDATION",
            "Опишите проблему чуть подробнее (минимум 5 символов).",
        ));
    }
    if len > BUG_REPORT_MAX_LEN {
        return Err(cmd_err(
            "BUG_REPORT_VALIDATION",
            "Описание проблемы слишком длинное (максимум 2000 символов).",
        ));
    }
    Ok(trimmed.to_string())
}

/// Validates and normalizes an optional Telegram handle (`@?[A-Za-z0-9_]{3,32}` -> `@handle`).
pub fn normalize_telegram_handle(raw: Option<&str>) -> Result<Option<String>, String> {
    let Some(trimmed) = raw.map(str::trim).filter(|s| !s.is_empty()) else {
        return Ok(None);
    };
    let without_at = trimmed.strip_prefix('@').unwrap_or(trimmed);
    let len = without_at.chars().count();
    let valid = (3..=32).contains(&len)
        && without_at
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_');
    if !valid {
        return Err(cmd_err(
            "BUG_REPORT_VALIDATION",
            "Некорректный Telegram-ник: укажите 3–32 латинские буквы, цифры или «_» (например, @username).",
        ));
    }
    Ok(Some(format!("@{without_at}")))
}

/// Formats a sanitized `windows_vpn_advisory` diagnostic line for inclusion in `DiagnosticBundle`.
pub fn format_sanitized_windows_vpn_advisory(
    advisory: &crate::proxy::coverage::WindowsVpnAdvisory,
) -> String {
    let adapters: Vec<String> = advisory
        .adapters
        .iter()
        .map(|a| diagnostics::sanitize_diagnostic_text(a.trim()))
        .filter(|a| !a.is_empty())
        .collect();
    let summary = advisory
        .summary
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(diagnostics::sanitize_diagnostic_text)
        .unwrap_or_else(|| "none".to_string());
    format!(
        "windows_vpn_advisory: adapters=[{}], outline_service_running={}, wininet_heal_suspended={}, summary={}",
        adapters.join(", "),
        advisory.outline_service_running,
        advisory.wininet_heal_suspended,
        summary
    )
}

/// Appends sanitized `windows_vpn_advisory` (if present) into diagnostic entries for bug reports.
pub fn append_sanitized_windows_vpn_advisory(
    diag_entries: &mut Vec<String>,
    advisory: Option<&crate::proxy::coverage::WindowsVpnAdvisory>,
) {
    if let Some(adv) = advisory {
        diag_entries.push(format_sanitized_windows_vpn_advisory(adv));
    }
}

/// Collects a sanitized `DiagnosticBundle` without blocking on live network audits.
pub async fn collect_diagnostic_bundle(
    state: &state::AppState,
    gateway_port: u16,
) -> Result<diagnostics::DiagnosticBundle, String> {
    collect_diagnostic_bundle_with_reports(state, gateway_port, &HashMap::new()).await
}

/// Collects a sanitized `DiagnosticBundle` including cached latest `provider_reports`.
pub async fn collect_diagnostic_bundle_with_reports(
    state: &state::AppState,
    gateway_port: u16,
    provider_reports: &HashMap<String, Result<crate::auditor::RiskReport, String>>,
) -> Result<diagnostics::DiagnosticBundle, String> {
    let data = state.get_data().await;
    let stats = state.get_gateway_stats().await;
    let sysproxy_enabled = sysproxy::is_sysproxy_active();
    let (cli_protection_enabled, os_lines, windows_vpn_advisory) =
        tokio::task::spawn_blocking(|| {
            (
                sysproxy::is_cli_protection_enabled(),
                sysproxy::platform::collect_os_diagnostic_snapshot(),
                crate::proxy::server::vpn_conflict::detect_windows_vpn_advisory(),
            )
        })
        .await
        .map_err(|e| format!("Не удалось собрать системную диагностику: {e}"))?;

    let os_version = diagnostics::extract_os_version_from_snapshot(&os_lines);
    let mut diag_entries = diagnostics::dump();
    append_sanitized_windows_vpn_advisory(&mut diag_entries, windows_vpn_advisory.as_ref());
    Ok(diagnostics::build_sanitized_diagnostic_bundle(
        &data,
        &stats,
        provider_reports,
        sysproxy_enabled,
        cli_protection_enabled,
        gateway_port,
        os_version,
        &diag_entries,
    ))
}

fn sanitize_optional_description(raw: Option<&str>) -> Option<String> {
    let trimmed = raw.map(str::trim).filter(|s| !s.is_empty())?;
    let clean = diagnostics::sanitize_diagnostic_text(trimmed);
    (!clean.trim().is_empty()).then_some(clean)
}

fn resolve_unique_diag_path(
    dir: &Path,
    stem: &str,
) -> Result<(std::path::PathBuf, String), String> {
    for suffix in 0u8..=99 {
        let filename = if suffix == 0 {
            format!("{stem}.json")
        } else {
            format!("{stem}-{suffix}.json")
        };
        let candidate = dir.join(&filename);
        if !candidate.exists() {
            return Ok((candidate, filename));
        }
    }
    Err("Не удалось подобрать уникальное имя для файла диагностики.".to_string())
}

/// Saves a sanitized diagnostic JSON file (`zastava-diag-YYYYMMDD-HHMMSS.json`) into `dir`.
pub async fn save_diagnostic_bundle_to_dir(
    dir: &Path,
    state: &state::AppState,
    gateway_port: u16,
    description: Option<String>,
    telegram_handle: Option<String>,
) -> Result<SavedDiagnosticResult, String> {
    save_diagnostic_bundle_to_dir_with_reports(
        dir,
        state,
        gateway_port,
        description,
        telegram_handle,
        &HashMap::new(),
    )
    .await
}

async fn save_diagnostic_bundle_to_dir_with_reports(
    dir: &Path,
    state: &state::AppState,
    gateway_port: u16,
    description: Option<String>,
    telegram_handle: Option<String>,
    provider_reports: &HashMap<String, Result<crate::auditor::RiskReport, String>>,
) -> Result<SavedDiagnosticResult, String> {
    let clean_handle = normalize_telegram_handle(telegram_handle.as_deref())?;
    let clean_desc = sanitize_optional_description(description.as_deref());
    let bundle =
        collect_diagnostic_bundle_with_reports(state, gateway_port, provider_reports).await?;

    let doc = SavedDiagnosticDocument {
        saved_at: chrono::Utc::now().to_rfc3339(),
        telegram_handle: clean_handle,
        description: clean_desc,
        bundle,
    };
    let json_bytes = serde_json::to_vec_pretty(&doc)
        .map_err(|e| format!("Не удалось сериализовать диагностику: {e}"))?;

    let dir_buf = dir.to_path_buf();
    let stem = chrono::Local::now()
        .format("zastava-diag-%Y%m%d-%H%M%S")
        .to_string();

    tokio::task::spawn_blocking(move || {
        std::fs::create_dir_all(&dir_buf)
            .map_err(|e| format!("Не удалось подготовить папку для сохранения: {e}"))?;
        let (target_path, filename) = resolve_unique_diag_path(&dir_buf, &stem)?;
        std::fs::write(&target_path, &json_bytes)
            .map_err(|e| format!("Не удалось сохранить файл диагностики: {e}"))?;
        Ok(SavedDiagnosticResult {
            path: target_path.to_string_lossy().into_owned(),
            filename,
        })
    })
    .await
    .map_err(|e| format!("Ошибка задачи сохранения диагностики: {e}"))?
}

/// Maps a `reqwest::Error` to a static sanitized error class suitable for `diagnostics::record`.
/// Never exposes URLs, IPs, tokens, descriptions, or Telegram handles.
fn classify_reqwest_error(err: &reqwest::Error) -> &'static str {
    if err.is_timeout() {
        return "timeout";
    }
    if err.is_redirect() {
        return "redirect";
    }
    let msg = err.to_string().to_ascii_lowercase();
    if msg.contains("tls")
        || msg.contains("ssl")
        || msg.contains("certificate")
        || msg.contains("handshake")
    {
        return "tls";
    }
    if err.is_connect() {
        return "connect";
    }
    if err.is_request() {
        return "request";
    }
    if err.is_body() {
        return "body";
    }
    if err.is_decode() {
        return "decode";
    }
    "network"
}

fn has_configured_system_proxy() -> bool {
    const PROXY_ENV_VARS: &[&str] = &[
        "HTTPS_PROXY",
        "https_proxy",
        "HTTP_PROXY",
        "http_proxy",
        "ALL_PROXY",
        "all_proxy",
    ];
    let has_env_proxy = PROXY_ENV_VARS
        .iter()
        .any(|key| std::env::var(key).is_ok_and(|v| !v.trim().is_empty()));
    has_env_proxy
        || crate::sysproxy::get_chained_proxy().is_some()
        || crate::sysproxy::is_sysproxy_active()
}

fn map_bug_report_response(status: reqwest::StatusCode) -> Result<SendBugReportResult, String> {
    if status.is_success() {
        return Ok(SendBugReportResult {
            ok: true,
            message: "Отчёт отправлен разработчику в Telegram".to_string(),
        });
    }
    match status.as_u16() {
        429 => Err(cmd_err(
            "BUG_REPORT_RATE_LIMIT",
            "Слишком много отправок, подождите минуту и попробуйте снова",
        )),
        413 => Err(cmd_err(
            "BUG_REPORT_TOO_LARGE",
            "Отчёт слишком большой для прямой отправки. Сохраните файл локально и отправьте его вручную.",
        )),
        400 | 422 => Err(cmd_err(
            "BUG_REPORT_VALIDATION",
            "Некорректные данные отчёта. Проверьте описание и Telegram-ник.",
        )),
        code if (500..=599).contains(&code) => Err(cmd_err(
            "REMOTE_HTTP_ERROR",
            format!(
                "Сервер приёма отчётов временно недоступен (HTTP {code}). Сохраните файл и отправьте его вручную."
            ),
        )),
        code => Err(cmd_err(
            "REMOTE_HTTP_ERROR",
            format!(
                "Не удалось отправить отчёт (HTTP {code}). Попробуйте сохранить файл и отправить его вручную."
            ),
        )),
    }
}

async fn try_post_bug_report_once(
    url: &str,
    payload: &BugReportPayload,
    stage: &str,
    client: &reqwest::Client,
) -> Option<Result<SendBugReportResult, String>> {
    match client
        .post(url)
        .header(reqwest::header::ACCEPT, "application/json")
        .json(payload)
        .send()
        .await
    {
        Ok(resp) => {
            let status = resp.status();
            if !status.is_success() {
                diagnostics::record(
                    "bug_report",
                    &format!("attempt={stage} http_status={}", status.as_u16()),
                );
            } else if stage != "direct" {
                diagnostics::record("bug_report", &format!("attempt={stage} ok"));
            }
            Some(map_bug_report_response(status))
        }
        Err(err) => {
            let class = classify_reqwest_error(&err);
            diagnostics::record(
                "bug_report",
                &format!("attempt={stage} failed error_class={class}"),
            );
            None
        }
    }
}

/// Sends `payload` through an ordered list of labeled `(stage, client)` attempts, falling back
/// on transport errors only and recording sanitized failure classes/statuses in `diagnostics`.
pub async fn post_bug_report_with_client_attempts(
    url: &str,
    payload: &BugReportPayload,
    clients: &[(&str, &reqwest::Client)],
) -> Result<SendBugReportResult, String> {
    for &(stage, client) in clients {
        if let Some(res) = try_post_bug_report_once(url, payload, stage, client).await {
            return res;
        }
    }
    Err(cmd_err(
        "BUG_REPORT_NETWORK",
        "Не удалось подключиться к серверу отчётов (zastava.site). Сохраните файл локально и отправьте его вручную.",
    ))
}

/// Sends `payload` via `primary_client` first, falling back to `fallback_client` on transport error.
pub async fn post_bug_report_with_clients(
    url: &str,
    payload: &BugReportPayload,
    primary_client: &reqwest::Client,
    fallback_client: &reqwest::Client,
) -> Result<SendBugReportResult, String> {
    post_bug_report_with_client_attempts(
        url,
        payload,
        &[("direct", primary_client), ("system", fallback_client)],
    )
    .await
}

async fn build_active_route_bug_report_client(
    state: &state::AppState,
    gateway_port: u16,
) -> Option<(&'static str, reqwest::Client)> {
    if let Some(mixed_addr) = crate::tunnel::active_mixed_port_addr() {
        let proxy_url = format!("http://{mixed_addr}");
        let client = reqwest::Proxy::all(&proxy_url).ok().and_then(|proxy| {
            reqwest::Client::builder()
                .timeout(BUG_REPORT_ROUTE_TIMEOUT)
                .user_agent(NEUTRAL_USER_AGENT)
                .proxy(proxy)
                .build()
                .ok()
        });
        if let Some(c) = client {
            return Some(("route_tunnel", c));
        }
        diagnostics::record(
            "bug_report",
            "attempt=route_tunnel failed error_class=client_build",
        );
    }

    let active_route = {
        let data = state.get_data().await;
        match select_any_active_route(&data) {
            RouteSelection::Route(r) => Some(r),
            _ => None,
        }
    };
    if let Some(route) = active_route {
        match build_route_client(&route, gateway_port, BUG_REPORT_ROUTE_TIMEOUT).await {
            Ok(client) => return Some(("route", client)),
            Err(_) => {
                diagnostics::record(
                    "bug_report",
                    "attempt=route failed error_class=client_build",
                );
            }
        }
    }

    if let Some(chained) = active_chained_proxy(gateway_port) {
        let client = reqwest::Proxy::all(&chained).ok().and_then(|proxy| {
            reqwest::Client::builder()
                .timeout(BUG_REPORT_ROUTE_TIMEOUT)
                .user_agent(NEUTRAL_USER_AGENT)
                .proxy(proxy)
                .build()
                .ok()
        });
        if let Some(c) = client {
            return Some(("route_chained", c));
        }
        diagnostics::record(
            "bug_report",
            "attempt=route_chained failed error_class=client_build",
        );
    }

    None
}

/// Validates input, builds a sanitized bundle, and POSTs a bug report to `url`
/// (trying `.no_proxy()` first, then system proxy if configured, then the active Zastava
/// tunnel/route/chained proxy on transport errors).
pub async fn send_bug_report_to_url(
    url: &str,
    state: &state::AppState,
    gateway_port: u16,
    description: String,
    telegram_handle: Option<String>,
) -> Result<SendBugReportResult, String> {
    send_bug_report_to_url_with_reports(
        url,
        state,
        gateway_port,
        description,
        telegram_handle,
        &HashMap::new(),
    )
    .await
}

async fn send_bug_report_to_url_with_reports(
    url: &str,
    state: &state::AppState,
    gateway_port: u16,
    description: String,
    telegram_handle: Option<String>,
    provider_reports: &HashMap<String, Result<crate::auditor::RiskReport, String>>,
) -> Result<SendBugReportResult, String> {
    let clean_desc = validate_bug_description(&description)?;
    let clean_handle = normalize_telegram_handle(telegram_handle.as_deref())?;
    let bundle =
        collect_diagnostic_bundle_with_reports(state, gateway_port, provider_reports).await?;

    let payload = BugReportPayload {
        description: clean_desc,
        telegram_handle: clean_handle,
        bundle,
    };

    let direct_client = reqwest::Client::builder()
        .timeout(BUG_REPORT_DIRECT_TIMEOUT)
        .user_agent(NEUTRAL_USER_AGENT)
        .no_proxy()
        .build()
        .map_err(|e| format!("Не удалось создать HTTP-клиент: {e}"))?;

    if let Some(res) = try_post_bug_report_once(url, &payload, "direct", &direct_client).await {
        return res;
    }

    if has_configured_system_proxy() {
        match reqwest::Client::builder()
            .timeout(BUG_REPORT_SYSTEM_TIMEOUT)
            .user_agent(NEUTRAL_USER_AGENT)
            .build()
        {
            Ok(system_client) => {
                if let Some(res) =
                    try_post_bug_report_once(url, &payload, "system", &system_client).await
                {
                    return res;
                }
            }
            Err(_) => {
                diagnostics::record(
                    "bug_report",
                    "attempt=system failed error_class=client_build",
                );
            }
        }
    }

    if let Some((stage, route_client)) =
        build_active_route_bug_report_client(state, gateway_port).await
        && let Some(res) = try_post_bug_report_once(url, &payload, stage, &route_client).await
    {
        return res;
    }

    Err(cmd_err(
        "BUG_REPORT_NETWORK",
        "Не удалось подключиться к серверу отчётов (zastava.site). Сохраните файл локально и отправьте его вручную.",
    ))
}

/// Saves a sanitized diagnostic JSON bundle directly to Downloads -> Desktop -> AppData.
#[tauri::command]
pub async fn save_diagnostic_bundle_cmd(
    app: tauri::AppHandle,
    state: tauri::State<'_, state::AppState>,
    description: Option<String>,
    telegram_handle: Option<String>,
) -> Result<SavedDiagnosticResult, String> {
    let target_dir = app
        .path()
        .download_dir()
        .or_else(|_| app.path().desktop_dir())
        .or_else(|_| app.path().app_data_dir())
        .map_err(|e| format!("Не удалось определить папку для сохранения диагностики: {e}"))?;

    let gateway_port = app
        .try_state::<proxy::ProxyManager>()
        .map(|pm| pm.server.bound_addr.port())
        .unwrap_or(0);
    let provider_reports = app
        .try_state::<crate::auditor::Auditor>()
        .map(|a| a.latest_reports_snapshot())
        .unwrap_or_default();

    save_diagnostic_bundle_to_dir_with_reports(
        &target_dir,
        &state,
        gateway_port,
        description,
        telegram_handle,
        &provider_reports,
    )
    .await
}

/// Validates and sends a sanitized bug report directly to `https://zastava.site/bug-report`.
#[tauri::command]
pub async fn send_bug_report_cmd(
    app: tauri::AppHandle,
    state: tauri::State<'_, state::AppState>,
    description: String,
    telegram_handle: Option<String>,
) -> Result<SendBugReportResult, String> {
    let gateway_port = app
        .try_state::<proxy::ProxyManager>()
        .map(|pm| pm.server.bound_addr.port())
        .unwrap_or(0);
    let provider_reports = app
        .try_state::<crate::auditor::Auditor>()
        .map(|a| a.latest_reports_snapshot())
        .unwrap_or_default();

    send_bug_report_to_url_with_reports(
        BUG_REPORT_URL,
        &state,
        gateway_port,
        description,
        telegram_handle,
        &provider_reports,
    )
    .await
}

#[cfg(test)]
mod tests {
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
            l.contains("[bug_report]") && l.contains("attempt=direct failed error_class=connect")
        }));
        assert!(dump.iter().any(|l| {
            l.contains("[bug_report]") && l.contains("attempt=system failed error_class=connect")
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
}
