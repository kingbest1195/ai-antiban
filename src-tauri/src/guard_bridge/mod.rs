//! Opt-in outbound-only HTTPS client (`GuardBridge`) for Telegram notifications and remote control.
//! Strictly disabled by default (`v42.guard_bridge.enabled == false`): zero background tasks and zero HTTP calls.

pub mod commands;
mod commands_ops;
pub mod contract;
pub mod hygiene_alerts;
pub mod quota_alerts;
pub mod sanitize;
pub mod status;
#[cfg(test)]
#[path = "bridge_tests.rs"]
mod tests;
pub mod transport;
pub mod worker;
mod worker_events;

use std::time::Duration;

use serde::Deserialize;

use crate::auditor::network::current_timestamp;
use crate::proxy::NetworkGuard;
use crate::state::{AppState, AppStateData};

pub use commands::{
    GuardBoxFuture, GuardBridgeExecCtx, GuardBridgeHostOps, execute_command_with_ctx,
};
pub use contract::{
    GuardAckPayload, GuardAckResult, GuardBridgeStatus, GuardCommandKind, GuardHeartbeatPayload,
    GuardPolledCommand, GuardQuarantinePayload, GuardRouteSummary, GuardStatusSnapshot,
    parse_polled_command,
};
pub use hygiene_alerts::evaluate_hygiene_tamper_alert_with;
pub use quota_alerts::{QUOTA_ALERT_DEBOUNCE_SECS, evaluate_quota_alerts_with};
pub use sanitize::{
    ALLOWED_EVENT_PAYLOAD_KEYS, ALLOWED_EVENT_TYPES, compute_device_fingerprint_hash,
    is_supported_event_type, sanitize_event_payload, sanitize_route_id,
    sanitize_safe_multiline_text, sanitize_safe_short_text, scrub_to_safe_multiline_text,
};
pub use status::{
    SYSTEM_VPN_LABEL, build_ack_result, build_heartbeat_payload, build_status_snapshot,
    compute_guard_protection_score, count_active_quarantine_profiles, current_os_name,
    resolve_effective_guard_route, summarize_provider_routes,
};
pub(crate) use transport::{
    is_permanent_client_error, ordered_enabled_routes, send_heartbeat_with_uptime,
    send_with_cascade,
};
pub use transport::{poll_once, send_ack, send_event, send_heartbeat, send_quarantine_sync};
pub use worker::GuardBridgeRuntime;

pub const DEFAULT_GUARD_API_BASE: &str = "https://zastava.site";
pub const GUARD_SHORT_TIMEOUT: Duration = Duration::from_secs(8);
pub const GUARD_POLL_TIMEOUT: Duration = Duration::from_secs(30);

#[derive(Debug, Deserialize)]
struct PairResponse {
    device_token: Option<String>,
    device_label: Option<String>,
    #[serde(default)]
    pro_token: Option<String>,
}

pub fn default_device_label() -> String {
    if cfg!(target_os = "macos") {
        "macOS Desktop"
    } else if cfg!(target_os = "windows") {
        "Windows Desktop"
    } else {
        "Linux Desktop"
    }
    .to_string()
}

pub fn resolve_guard_api_base(override_base: Option<&str>) -> String {
    if let Some(b) = override_base.map(str::trim).filter(|s| !s.is_empty()) {
        return b.trim_end_matches('/').to_string();
    }
    for key in [
        "ZASTAVA_GUARD_API_BASE",
        "ZASTAVA_SETUP_BUNDLE_API_BASE",
        "ZASTAVA_BOT_API_URL",
    ] {
        if let Ok(val) = std::env::var(key)
            && !val.trim().is_empty()
        {
            return val.trim().trim_end_matches('/').to_string();
        }
    }
    DEFAULT_GUARD_API_BASE.to_string()
}

pub fn validate_pairing_code(raw: &str) -> Result<String, String> {
    let upper: String = raw
        .trim()
        .chars()
        .filter(|c| !c.is_ascii_whitespace() && *c != '-')
        .collect::<String>()
        .to_ascii_uppercase();
    if upper.len() != 6 || !upper.bytes().all(|b| b.is_ascii_alphanumeric()) {
        return Err("Введите 6-значный код подключения из Telegram-бота.".to_string());
    }
    Ok(upper)
}

pub fn status_from_state(data: &AppStateData) -> GuardBridgeStatus {
    let gb = &data.v42.guard_bridge;
    let has_token = gb
        .device_token_enc
        .as_deref()
        .is_some_and(|t| !t.trim().is_empty());
    GuardBridgeStatus {
        enabled: gb.enabled,
        connected: gb.enabled && has_token,
        device_label: if gb.device_label.trim().is_empty() {
            default_device_label()
        } else {
            gb.device_label.clone()
        },
        endpoint_url: gb.endpoint_url.clone(),
        last_ack_at: gb.last_ack_at,
    }
}

pub async fn pair_with_code(
    state: &AppState,
    code: &str,
    device_label: Option<&str>,
    api_base_override: Option<&str>,
    gateway_port: u16,
) -> Result<GuardBridgeStatus, String> {
    let clean_code = validate_pairing_code(code)?;
    let label = device_label
        .and_then(|s| sanitize_safe_short_text(s, 128))
        .unwrap_or_else(default_device_label);
    let base = resolve_guard_api_base(api_base_override);
    let url = format!("{base}/guard/pair");
    let fingerprint = compute_device_fingerprint_hash();
    let mut body = serde_json::json!({ "pairing_code": clean_code, "device_label": label });
    if let Some(fp) = fingerprint
        && let Some(obj) = body.as_object_mut()
    {
        obj.insert(
            "device_fingerprint_hash".to_string(),
            serde_json::Value::String(fp),
        );
    }
    let routes = ordered_enabled_routes(&state.get_data().await);
    let try_req = |client: reqwest::Client| {
        let (url, body) = (url.clone(), body.clone());
        async move {
            let resp =
                client.post(&url).json(&body).send().await.map_err(|_| {
                    "Не удалось подключиться к серверу Telegram-пульта.".to_string()
                })?;
            if !resp.status().is_success() {
                let c = resp.status().as_u16();
                return Err(if matches!(c, 400 | 404 | 410) {
                    "Код не найден или устарел. Выпустите новый код в Telegram-боте.".into()
                } else if c == 403 {
                    "Для подключения требуется активный доступ в Telegram-боте (или 3-дневный тест уже использован на этом ПК).".into()
                } else if c == 409 {
                    "Достигнут лимит устройств (максимум 3 ПК). Отвяжите лишнее устройство в Telegram-боте.".into()
                } else {
                    format!("Сервер Telegram-пульта временно недоступен (HTTP {c}).")
                });
            }
            let parsed: PairResponse = resp
                .json()
                .await
                .map_err(|_| "Некорректный ответ сервера.".to_string())?;
            let token = parsed
                .device_token
                .map(|t| t.trim().to_string())
                .filter(|t| !t.is_empty())
                .ok_or_else(|| "Сервер не выдал токен устройства.".to_string())?;
            Ok((token, parsed.device_label, parsed.pro_token))
        }
    };
    let (token, srv_label, pro_token) = send_with_cascade(
        &routes,
        gateway_port,
        GUARD_SHORT_TIMEOUT,
        |err| err.contains("Не удалось подключиться") || err.contains("HTTP 5"),
        try_req,
    )
    .await?;
    let mut w = state.write().await;
    w.v42.guard_bridge.enabled = true;
    w.v42.guard_bridge.endpoint_url = base;
    w.v42.guard_bridge.device_token_enc = Some(token);
    w.v42.guard_bridge.device_label = srv_label.filter(|s| !s.trim().is_empty()).unwrap_or(label);
    w.v42.guard_bridge.last_ack_at = Some(current_timestamp());
    if let Some(ref pro_tok) = pro_token {
        crate::licensing::apply_pro_token_to_data_with_lookup(
            &mut w,
            pro_tok,
            "guard_pair",
            current_timestamp(),
            crate::licensing::resolve_pro_pubkey,
        );
    }
    let status = status_from_state(&w);
    drop(w);
    state.save_async().await.map_err(|e| e.to_string())?;
    Ok(status)
}

pub async fn disconnect(state: &AppState) -> Result<GuardBridgeStatus, String> {
    let status = {
        let mut w = state.write().await;
        w.v42.guard_bridge.enabled = false;
        w.v42.guard_bridge.device_token_enc = None;
        w.v42.guard_bridge.last_ack_at = None;
        status_from_state(&w)
    };
    state.save_async().await.map_err(|e| e.to_string())?;
    Ok(status)
}

pub async fn execute_command(
    state: &AppState,
    guard: &NetworkGuard,
    cmd: &GuardPolledCommand,
) -> GuardAckPayload {
    execute_command_with_uptime(state, guard, cmd, None).await
}

pub async fn execute_command_with_uptime(
    state: &AppState,
    guard: &NetworkGuard,
    cmd: &GuardPolledCommand,
    uptime_seconds: Option<u64>,
) -> GuardAckPayload {
    let ctx = GuardBridgeExecCtx {
        state,
        guard,
        uptime_seconds,
        gateway_port: 0,
        data_dir: None,
        auditor: None,
        host_ops: None,
    };
    execute_command_with_ctx(cmd, &ctx).await
}
