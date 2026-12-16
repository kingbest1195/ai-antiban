//! Outbound-only HTTPS transport (`GuardBridge`) with `.no_proxy()` direct-first + route cascade.

use std::time::Duration;

use crate::auditor::network::{NEUTRAL_USER_AGENT, build_route_client, current_timestamp};
use crate::proxy::NetworkGuard;
use crate::routing::{DIRECT_ROUTE_ID, Route};
use crate::state::{AppState, AppStateData};

use super::{
    GUARD_POLL_TIMEOUT, GUARD_SHORT_TIMEOUT, GuardAckPayload, GuardPolledCommand,
    GuardQuarantinePayload, build_heartbeat_payload, is_supported_event_type, parse_polled_command,
    resolve_guard_api_base, sanitize_event_payload, sanitize_safe_short_text,
};

pub(crate) fn direct_client(timeout: Duration) -> Result<reqwest::Client, String> {
    reqwest::Client::builder()
        .no_proxy()
        .timeout(timeout)
        .user_agent(NEUTRAL_USER_AGENT)
        .build()
        .map_err(|_| "Не удалось создать HTTP-клиент.".to_string())
}

pub(crate) fn ordered_enabled_routes(data: &AppStateData) -> Vec<Route> {
    let now = current_timestamp();
    let default_id = data
        .default_route_id
        .as_deref()
        .filter(|id| *id != DIRECT_ROUTE_ID);
    let mut routes = Vec::new();
    if let Some(def_id) = default_id
        && let Some(r) = data
            .routes
            .iter()
            .find(|r| r.id == def_id && r.check_usable(now).is_ok())
    {
        routes.push(r.clone());
    }
    for r in &data.routes {
        if default_id != Some(r.id.as_str()) && r.check_usable(now).is_ok() {
            routes.push(r.clone());
        }
    }
    routes
}

pub(crate) async fn active_creds_and_routes(
    state: &AppState,
) -> Option<(String, String, Vec<Route>)> {
    let data = state.get_data().await;
    if !data.v42.guard_bridge.enabled {
        return None;
    }
    let token = data
        .v42
        .guard_bridge
        .device_token_enc
        .as_deref()?
        .trim()
        .to_string();
    if token.is_empty() {
        return None;
    }
    let base = resolve_guard_api_base(Some(&data.v42.guard_bridge.endpoint_url));
    let routes = ordered_enabled_routes(&data);
    Some((base, token, routes))
}

pub(crate) async fn send_with_cascade<T, F, Fut, P>(
    routes: &[Route],
    gateway_port: u16,
    timeout: Duration,
    should_fallback: P,
    mut op: F,
) -> Result<T, String>
where
    F: FnMut(reqwest::Client) -> Fut,
    Fut: std::future::Future<Output = Result<T, String>>,
    P: Fn(&str) -> bool,
{
    let mut last_err = match op(direct_client(timeout)?).await {
        Ok(res) => return Ok(res),
        Err(err) => {
            if !should_fallback(&err) || routes.is_empty() {
                return Err(err);
            }
            err
        }
    };
    for route in routes {
        let client = match build_route_client(route, gateway_port, timeout).await {
            Ok(c) => c,
            Err(err) => {
                last_err = err;
                continue;
            }
        };
        match op(client).await {
            Ok(res) => return Ok(res),
            Err(err) => last_err = err,
        }
    }
    Err(last_err)
}

pub(crate) fn should_fallback_http(err: &str) -> bool {
    !matches!(
        err,
        "HTTP 400" | "HTTP 401" | "HTTP 403" | "HTTP 404" | "HTTP 422"
    )
}

pub(crate) fn is_permanent_client_error(err: &str) -> bool {
    matches!(err, "HTTP 400" | "HTTP 401" | "HTTP 403" | "HTTP 422")
}

fn extract_pro_token_from_json_bytes(bytes: &[u8]) -> Option<String> {
    if bytes.is_empty() || bytes.len() > 64 * 1024 {
        return None;
    }
    let val: serde_json::Value = serde_json::from_slice(bytes).ok()?;
    val.get("pro_token")
        .and_then(|v| v.as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
}

async fn post_authed(
    base: &str,
    path: &str,
    token: &str,
    body: &serde_json::Value,
    routes: &[Route],
    gateway_port: u16,
) -> Result<Vec<u8>, String> {
    let url = format!("{base}{path}");
    let send = |client: reqwest::Client| {
        let (url, token, body) = (url.clone(), token.to_string(), body.clone());
        async move {
            let resp = client
                .post(&url)
                .bearer_auth(token)
                .json(&body)
                .send()
                .await
                .map_err(|_| "Сетевая ошибка при обращении к Telegram-пульту.".to_string())?;
            if resp.status().is_success() {
                let bytes = resp.bytes().await.unwrap_or_default();
                Ok(bytes.to_vec())
            } else {
                Err(format!("HTTP {}", resp.status().as_u16()))
            }
        }
    };
    send_with_cascade(
        routes,
        gateway_port,
        GUARD_SHORT_TIMEOUT,
        should_fallback_http,
        send,
    )
    .await
}

pub async fn poll_once(
    state: &AppState,
    gateway_port: u16,
) -> Result<Option<GuardPolledCommand>, String> {
    let Some((base, token, routes)) = active_creds_and_routes(state).await else {
        return Ok(None);
    };
    let url = format!("{base}/guard/poll");
    let send = |client: reqwest::Client| {
        let (url, token) = (url.clone(), token.clone());
        async move {
            let resp = client
                .get(&url)
                .bearer_auth(token)
                .send()
                .await
                .map_err(|_| "Ошибка long-poll".to_string())?;
            if resp.status().as_u16() == 204 {
                return Ok((None, None));
            }
            if !resp.status().is_success() {
                return Err(format!("HTTP {}", resp.status().as_u16()));
            }
            let bytes = resp.bytes().await.map_err(|e| e.to_string())?;
            let pro_token = extract_pro_token_from_json_bytes(&bytes);
            let cmd = parse_polled_command(&bytes)?;
            Ok((cmd, pro_token))
        }
    };
    match send_with_cascade(
        &routes,
        gateway_port,
        GUARD_POLL_TIMEOUT,
        should_fallback_http,
        send,
    )
    .await
    {
        Ok((cmd, pro_token)) => {
            if let Some(ref pro_tok) = pro_token {
                crate::licensing::ingest_pro_token_into_state(state, pro_tok, "guard_poll").await;
            }
            Ok(cmd)
        }
        Err(err) => {
            if err == "HTTP 403" {
                crate::licensing::handle_guard_403_pro_downgrade(state).await;
            }
            Err(err)
        }
    }
}

pub async fn send_heartbeat(
    state: &AppState,
    guard: &NetworkGuard,
    gateway_port: u16,
) -> Result<bool, String> {
    send_heartbeat_with_uptime(state, guard, gateway_port, None).await
}

pub async fn send_heartbeat_with_uptime(
    state: &AppState,
    guard: &NetworkGuard,
    gateway_port: u16,
    uptime_seconds: Option<u64>,
) -> Result<bool, String> {
    let Some((base, token, routes)) = active_creds_and_routes(state).await else {
        return Ok(false);
    };
    let data = state.get_data().await;
    let payload = build_heartbeat_payload(&data, guard, state.route_health(), uptime_seconds);
    let body = serde_json::to_value(payload).map_err(|e| e.to_string())?;
    let bytes = match post_authed(
        &base,
        "/guard/heartbeat",
        &token,
        &body,
        &routes,
        gateway_port,
    )
    .await
    {
        Ok(b) => b,
        Err(err) => {
            if err == "HTTP 403" {
                crate::licensing::handle_guard_403_pro_downgrade(state).await;
            }
            return Err(err);
        }
    };
    if let Some(ref pro_tok) = extract_pro_token_from_json_bytes(&bytes) {
        crate::licensing::ingest_pro_token_into_state(state, pro_tok, "guard_heartbeat").await;
    }
    Ok(true)
}

pub async fn send_event(
    state: &AppState,
    _guard: &NetworkGuard,
    event_type: &str,
    detail: serde_json::Value,
    gateway_port: u16,
) -> Result<bool, String> {
    let Some((base, token, routes)) = active_creds_and_routes(state).await else {
        return Ok(false);
    };
    if !is_supported_event_type(event_type) {
        return Err(format!("Неподдерживаемый тип события Guard: {event_type}"));
    }
    let clean_payload = sanitize_event_payload(detail);
    let body = if clean_payload.is_empty() {
        serde_json::json!({ "event_type": event_type.trim() })
    } else {
        serde_json::json!({ "event_type": event_type.trim(), "payload": clean_payload })
    };
    if let Err(err) = post_authed(&base, "/guard/event", &token, &body, &routes, gateway_port).await
    {
        if err == "HTTP 403" {
            crate::licensing::handle_guard_403_pro_downgrade(state).await;
        }
        return Err(err);
    }
    Ok(true)
}

pub async fn send_ack(
    state: &AppState,
    ack: &GuardAckPayload,
    gateway_port: u16,
) -> Result<bool, String> {
    let Some((base, token, routes)) = active_creds_and_routes(state).await else {
        return Ok(false);
    };
    let body = serde_json::to_value(ack).map_err(|e| e.to_string())?;
    if let Err(err) = post_authed(&base, "/guard/ack", &token, &body, &routes, gateway_port).await {
        if err == "HTTP 403" {
            crate::licensing::handle_guard_403_pro_downgrade(state).await;
        }
        return Err(err);
    }
    {
        state.write().await.v42.guard_bridge.last_ack_at = Some(current_timestamp());
    }
    let _ = state.save_async().await;
    Ok(true)
}

/// Syncs Clean Room 72h post-payment quarantine start/stop with Telegram Guard (`POST /guard/quarantine`).
/// Strictly no-op (`Ok(false)`) when `v42.guard_bridge.enabled == false`.
pub async fn send_quarantine_sync(
    state: &AppState,
    action: &str,
    profile_label: &str,
    started_at_unix: Option<u64>,
    gateway_port: u16,
) -> Result<bool, String> {
    let Some((base, token, routes)) = active_creds_and_routes(state).await else {
        return Ok(false);
    };
    let clean_action = if action.trim().eq_ignore_ascii_case("stop") {
        "stop"
    } else {
        "start"
    };
    let clean_label =
        sanitize_safe_short_text(profile_label, 64).unwrap_or_else(|| "Чистая комната".to_string());
    let started_at = started_at_unix
        .and_then(|ts| chrono::DateTime::from_timestamp(ts as i64, 0).map(|dt| dt.to_rfc3339()));
    let payload = GuardQuarantinePayload {
        action: clean_action.to_string(),
        profile_label: clean_label,
        started_at,
    };
    let body = serde_json::to_value(payload).map_err(|e| e.to_string())?;
    if let Err(err) = post_authed(
        &base,
        "/guard/quarantine",
        &token,
        &body,
        &routes,
        gateway_port,
    )
    .await
    {
        if err == "HTTP 403" {
            crate::licensing::handle_guard_403_pro_downgrade(state).await;
        }
        return Err(err);
    }
    Ok(true)
}
