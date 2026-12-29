use super::{
    BUG_REPORT_ROUTE_TIMEOUT, BugReportPayload, NEUTRAL_USER_AGENT, SendBugReportResult,
    active_chained_proxy, build_route_client, cmd_err,
};
use crate::routing::{RouteSelection, select_any_active_route};
use crate::{diagnostics, state};

/// Maps a `reqwest::Error` to a static sanitized error class suitable for `diagnostics::record`.
/// Never exposes URLs, IPs, tokens, descriptions, or Telegram handles.
pub(super) fn classify_reqwest_error(err: &reqwest::Error) -> &'static str {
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

pub(super) fn has_configured_system_proxy() -> bool {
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

pub(super) async fn try_post_bug_report_once(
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

pub(super) async fn build_active_route_bug_report_client(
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
