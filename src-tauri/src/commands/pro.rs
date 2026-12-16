//! Layer 3 Tauri commands for `ProTokenV1` activation (`zastava://pro/...` and `ZSTV-PRO-XXXX-XXXX`)
//! and offline Pro status inspection.

use std::time::Duration;

use serde::{Deserialize, Serialize};
use tauri::{Emitter, Manager};

use super::AppContext;
use crate::auditor::network::{NEUTRAL_USER_AGENT, build_route_client};
use crate::core::deep_link::normalize_deep_link_url;
use crate::core::pro_token::{PRO_DEEP_LINK_PREFIX, ProAccessStatus, normalize_pro_code};
use crate::guard_bridge::compute_device_fingerprint_hash;
use crate::licensing::{
    ProTokenVerifyError, apply_verified_pro_payload, is_pro_pubkey_configured, now_unix_secs,
    resolve_pro_access_from_state, resolve_pro_pubkey, verify_pro_token_with_lookup,
};
use crate::routing::{Route, RouteSelection, select_any_active_route};
use crate::state::{AppState, ProEntitlementState, ProEntitlementStatus};

pub const DEFAULT_PRO_API_BASE: &str = "https://zastava.site";
const PRO_HTTP_TIMEOUT: Duration = Duration::from_secs(8);
const PRO_MAX_RESPONSE_BYTES: usize = 32 * 1024;

#[derive(Debug, Deserialize)]
struct ProCodeExchangeResponse {
    pro_token: String,
    #[serde(default)]
    devices_used: Option<u32>,
    #[serde(default)]
    max_devices: Option<u32>,
}

/// Summary returned by `activate_pro_token`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ProActivationResult {
    pub access: ProAccessStatus,
    pub is_pro_allowed: bool,
    pub plan: String,
    pub expires_at: u64,
    pub grace_hours: u64,
    pub activated_via: String,
    pub devices_used: Option<u32>,
    pub max_devices: Option<u32>,
}

/// Safe UI view of the current `ProEntitlementState` (contains no raw signed token).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ProStatusView {
    pub access: ProAccessStatus,
    pub is_pro_allowed: bool,
    pub pubkey_configured: bool,
    pub status: ProEntitlementStatus,
    pub plan: Option<String>,
    pub issued_at: Option<u64>,
    pub expires_at: Option<u64>,
    pub grace_hours: u64,
    pub last_verified_at: Option<u64>,
    pub activated_via: Option<String>,
    pub offline_grace_started_at: Option<u64>,
    pub last_error: Option<String>,
}

pub fn pro_status_view_from(ent: &ProEntitlementState, now_unix: u64) -> ProStatusView {
    let access = resolve_pro_access_from_state(ent, now_unix);
    ProStatusView {
        is_pro_allowed: access.is_pro_allowed(),
        access,
        pubkey_configured: is_pro_pubkey_configured(),
        status: ent.status,
        plan: ent.plan.clone(),
        issued_at: ent.issued_at,
        expires_at: ent.expires_at,
        grace_hours: ent.grace_hours,
        last_verified_at: ent.last_verified_at,
        activated_via: ent.activated_via.clone(),
        offline_grace_started_at: ent.offline_grace_started_at,
        last_error: ent.last_error.clone(),
    }
}

/// Resolves the `zastava-bot` API base URL for `/pro-token/{code}` exchange.
pub fn resolve_pro_api_base(override_base: Option<&str>) -> String {
    if let Some(base) = override_base.map(str::trim).filter(|s| !s.is_empty()) {
        return base.trim_end_matches('/').to_string();
    }
    for key in [
        "ZASTAVA_PRO_API_BASE",
        "ZASTAVA_SETUP_BUNDLE_API_BASE",
        "ZASTAVA_BOT_API_URL",
    ] {
        if let Ok(val) = std::env::var(key)
            && !val.trim().is_empty()
        {
            return val.trim().trim_end_matches('/').to_string();
        }
    }
    DEFAULT_PRO_API_BASE.to_string()
}

fn format_pro_verify_error(err: ProTokenVerifyError) -> String {
    match err {
        ProTokenVerifyError::PubkeyNotConfigured => {
            "PUBKEY_NOT_CONFIGURED: Ключ проверки Zastava Pro ещё не добавлен в эту сборку."
                .to_string()
        }
        ProTokenVerifyError::UnsupportedKeyId(kid) => {
            format!("Неизвестный идентификатор ключа подписи Pro: {kid}")
        }
        ProTokenVerifyError::InvalidSignature => {
            "Подпись токена Zastava Pro недействительна.".to_string()
        }
        ProTokenVerifyError::Parse(parse_err) => {
            format!("Некорректный формат токена Pro: {parse_err}")
        }
    }
}

fn map_pro_code_http_status(status: reqwest::StatusCode) -> String {
    match status.as_u16() {
        400 => "Некорректный формат кода активации Pro.".to_string(),
        403 => "Код Pro неактивен или достигнут лимит устройств (максимум 3).".to_string(),
        404 => "Код Pro не найден. Проверьте правильность символов.".to_string(),
        429 => "Слишком много запросов. Подождите минуту и попробуйте снова.".to_string(),
        503 => "Сервис выдачи Pro-токенов временно не настроен на сервере.".to_string(),
        code => format!("Сервер активации Pro временно недоступен (HTTP {code})."),
    }
}

async fn send_pro_code_request_once(
    client: &reqwest::Client,
    url: &str,
) -> Result<Result<ProCodeExchangeResponse, String>, reqwest::Error> {
    let resp = client
        .get(url)
        .header(reqwest::header::ACCEPT, "application/json")
        .send()
        .await?;
    let status = resp.status();
    if !status.is_success() {
        return Ok(Err(map_pro_code_http_status(status)));
    }
    let bytes = resp.bytes().await?;
    if bytes.len() > PRO_MAX_RESPONSE_BYTES {
        return Ok(Err("Ответ сервера превышает допустимый размер.".to_string()));
    }
    let parsed = serde_json::from_slice::<ProCodeExchangeResponse>(&bytes)
        .map_err(|_| "Сервер вернул некорректный формат ответа Pro.".to_string());
    Ok(parsed)
}

async fn fetch_pro_code_with_fallback(
    url: &str,
    route: Option<&Route>,
    gateway_port: u16,
) -> Result<ProCodeExchangeResponse, String> {
    let direct = reqwest::Client::builder()
        .timeout(PRO_HTTP_TIMEOUT)
        .user_agent(NEUTRAL_USER_AGENT)
        .build()
        .map_err(|_| "Не удалось создать HTTP-клиент.".to_string())?;
    let first_err = match send_pro_code_request_once(&direct, url).await {
        Ok(Ok(res)) => return Ok(res),
        Ok(Err(msg)) if !msg.contains("HTTP 5") => return Err(msg),
        Ok(Err(msg)) => msg,
        Err(_) => "Не удалось подключиться к серверу активации Pro.".to_string(),
    };
    let Some(active_route) = route else {
        return Err(first_err);
    };
    let route_client = build_route_client(active_route, gateway_port, PRO_HTTP_TIMEOUT).await?;
    send_pro_code_request_once(&route_client, url)
        .await
        .unwrap_or(Err(first_err))
}

fn unwrap_pro_input(raw: &str) -> String {
    let trimmed = raw.trim().trim_matches('"').trim_matches('\'').trim();
    if let Some(norm) = normalize_deep_link_url(trimmed) {
        return norm;
    }
    trimmed.to_string()
}

/// Verifies and activates either `zastava://pro/...` or `ZSTV-PRO-XXXX-XXXX` against `pubkey_lookup`.
pub async fn activate_pro_token_with_env<F>(
    state: &AppState,
    input: &str,
    api_base_override: Option<&str>,
    gateway_port: u16,
    pubkey_lookup: F,
) -> Result<ProActivationResult, String>
where
    F: Fn(&str) -> Option<[u8; 32]>,
{
    let cleaned = unwrap_pro_input(input);
    let is_deep_link = cleaned
        .get(..PRO_DEEP_LINK_PREFIX.len())
        .is_some_and(|p| p.eq_ignore_ascii_case(PRO_DEEP_LINK_PREFIX));

    let (raw_token, activated_via, devices_used, max_devices) = if is_deep_link {
        (cleaned, "deep_link", None, None)
    } else if let Some(code) = normalize_pro_code(&cleaned) {
        let api_base = resolve_pro_api_base(api_base_override);
        let mut url = format!("{api_base}/pro-token/{code}");
        if let Some(device_id) = compute_device_fingerprint_hash() {
            url.push_str("?device_id=");
            url.push_str(&device_id);
        }
        let active_route = match select_any_active_route(&state.get_data().await) {
            RouteSelection::Route(r) => Some(r),
            _ => None,
        };
        let resp = fetch_pro_code_with_fallback(&url, active_route.as_ref(), gateway_port).await?;
        (
            resp.pro_token,
            "pro_code",
            resp.devices_used,
            resp.max_devices,
        )
    } else {
        return Err(
            "Введите ссылку zastava://pro/... или код формата ZSTV-PRO-XXXX-XXXX.".to_string(),
        );
    };

    let payload =
        verify_pro_token_with_lookup(&raw_token, pubkey_lookup).map_err(format_pro_verify_error)?;
    let now = now_unix_secs();
    let access = {
        let mut w = state.write().await;
        apply_verified_pro_payload(
            &mut w.v43.pro_entitlement,
            &raw_token,
            &payload,
            activated_via,
            now,
        )
    };
    state.save_async().await.map_err(|e| e.to_string())?;

    Ok(ProActivationResult {
        is_pro_allowed: access.is_pro_allowed(),
        access,
        plan: payload.plan.as_str().to_string(),
        expires_at: payload.expires_at,
        grace_hours: payload.grace_hours,
        activated_via: activated_via.to_string(),
        devices_used,
        max_devices,
    })
}

/// Activates a `zastava://pro/...` deep link or `ZSTV-PRO-XXXX-XXXX` code.
#[tauri::command]
pub async fn activate_pro_token(
    input: String,
    app: tauri::AppHandle,
    state: tauri::State<'_, AppContext>,
) -> Result<ProActivationResult, String> {
    let gateway_port = app
        .try_state::<crate::proxy::ProxyManager>()
        .map(|pm| pm.server.bound_addr.port())
        .unwrap_or(0);
    let res =
        activate_pro_token_with_env(&state, &input, None, gateway_port, resolve_pro_pubkey).await?;
    let _ = app.emit("pro://changed", &res);
    let _ = app.emit("tray://state-changed", &());
    Ok(res)
}

/// Returns the current offline-resolved Pro status without exposing the raw signed token.
#[tauri::command]
pub async fn get_pro_status(state: tauri::State<'_, AppContext>) -> Result<ProStatusView, String> {
    let data = state.get_data().await;
    Ok(pro_status_view_from(
        &data.v43.pro_entitlement,
        now_unix_secs(),
    ))
}

/// Clears persisted Pro entitlement state and saves `state.json`.
#[tauri::command]
pub async fn clear_pro_token(
    app: tauri::AppHandle,
    state: tauri::State<'_, AppContext>,
) -> Result<(), String> {
    {
        let mut w = state.write().await;
        w.v43.pro_entitlement = ProEntitlementState::default();
    }
    state.save_async().await.map_err(|e| e.to_string())?;
    let _ = app.emit("pro://changed", &());
    let _ = app.emit("tray://state-changed", &());
    Ok(())
}
