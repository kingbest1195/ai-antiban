//! Layer 3 Tauri commands and HTTP client for `SetupBundleV1` (`ZSTV-XXXX-XXXX`).

use std::path::PathBuf;
use std::time::Duration;

use serde::Deserialize;
use tauri::{Emitter, Manager};

use super::AppContext;
use super::setup_bundle_merge::{
    SetupBundleApplyResult, SetupBundlePreview, SetupBundleRollbackResult,
    build_setup_bundle_preview, default_device_label, merge_setup_bundle_into_state,
    rollback_last_setup_bundle_in, save_setup_bundle_rollback,
};
use crate::auditor::Auditor;
use crate::auditor::network::{NEUTRAL_USER_AGENT, build_route_client, current_timestamp};
use crate::claude_telemetry::apply_claude_telemetry;
use crate::core::setup_bundle::{
    SetupBundleV1, SignedSetupBundleEnvelope, parse_setup_code_or_link,
    resolve_setup_bundle_pubkey, verify_and_parse_setup_bundle_with_lookup,
};
use crate::routing::{Route, RouteSelection, select_any_active_route};
use crate::state::AppState;

pub const DEFAULT_SETUP_BUNDLE_API_BASE: &str = "https://zastava.site";
const BUNDLE_HTTP_TIMEOUT: Duration = Duration::from_secs(8);
const BUNDLE_MAX_RESPONSE_BYTES: usize = 128 * 1024;

#[derive(Debug, Deserialize)]
struct GuardPairResponse {
    device_token: Option<String>,
}

#[derive(Debug, Deserialize)]
struct SetupBundleHttpResponse {
    payload_json: String,
    signature_b64: String,
    key_id: String,
    #[serde(default)]
    pro_token: Option<String>,
}

/// Resolves the `zastava-bot` API base URL (supports override/env for tests and custom deployments).
pub fn resolve_setup_bundle_api_base(override_base: Option<&str>) -> String {
    if let Some(base) = override_base.map(str::trim).filter(|s| !s.is_empty()) {
        return base.trim_end_matches('/').to_string();
    }
    for key in ["ZASTAVA_SETUP_BUNDLE_API_BASE", "ZASTAVA_BOT_API_URL"] {
        if let Ok(val) = std::env::var(key)
            && !val.trim().is_empty()
        {
            return val.trim().trim_end_matches('/').to_string();
        }
    }
    DEFAULT_SETUP_BUNDLE_API_BASE.to_string()
}

fn current_os_name() -> &'static str {
    if cfg!(target_os = "macos") {
        "macOS"
    } else if cfg!(target_os = "windows") {
        "Windows"
    } else {
        "Linux"
    }
}

fn map_bundle_http_status(status: reqwest::StatusCode) -> String {
    match status.as_u16() {
        400 => "Некорректный формат кода настройки.".to_string(),
        404 => "Код настройки не найден. Проверьте правильность символов.".to_string(),
        410 => "Срок действия кода истёк или код уже был использован.".to_string(),
        429 => "Слишком много запросов. Подождите минуту и попробуйте снова.".to_string(),
        code => format!("Сервер настроек временно недоступен (HTTP {code})."),
    }
}

async fn send_get_envelope_once(
    client: &reqwest::Client,
    url: &str,
) -> Result<Result<(SignedSetupBundleEnvelope, Option<String>), String>, reqwest::Error> {
    let resp = client
        .get(url)
        .header(reqwest::header::ACCEPT, "application/json")
        .send()
        .await?;
    let status = resp.status();
    if !status.is_success() {
        return Ok(Err(map_bundle_http_status(status)));
    }
    let bytes = resp.bytes().await?;
    if bytes.len() > BUNDLE_MAX_RESPONSE_BYTES {
        return Ok(Err("Ответ сервера превышает допустимый размер.".to_string()));
    }
    let parsed = serde_json::from_slice::<SetupBundleHttpResponse>(&bytes)
        .map(|raw| {
            let env = SignedSetupBundleEnvelope {
                payload_json: raw.payload_json,
                signature_b64: raw.signature_b64,
                key_id: raw.key_id,
            };
            let pro_token = raw
                .pro_token
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty());
            (env, pro_token)
        })
        .map_err(|_| "Сервер вернул некорректный формат ответа.".to_string());
    Ok(parsed)
}

async fn fetch_envelope_with_fallback(
    url: &str,
    route: Option<&Route>,
    gateway_port: u16,
) -> Result<(SignedSetupBundleEnvelope, Option<String>), String> {
    let direct = reqwest::Client::builder()
        .timeout(BUNDLE_HTTP_TIMEOUT)
        .user_agent(NEUTRAL_USER_AGENT)
        .build()
        .map_err(|_| "Не удалось создать HTTP-клиент.".to_string())?;
    let first_err = match send_get_envelope_once(&direct, url).await {
        Ok(Ok(env)) => return Ok(env),
        Ok(Err(msg)) if !msg.contains("HTTP 5") => return Err(msg),
        Ok(Err(msg)) => msg,
        Err(_) => "Не удалось подключиться к серверу настроек.".to_string(),
    };
    let Some(active_route) = route else {
        return Err(first_err);
    };
    let route_client = build_route_client(active_route, gateway_port, BUNDLE_HTTP_TIMEOUT).await?;
    send_get_envelope_once(&route_client, url)
        .await
        .unwrap_or(Err(first_err))
}

async fn post_json_with_fallback(
    url: &str,
    body: &serde_json::Value,
    route: Option<&Route>,
    gateway_port: u16,
) -> Option<reqwest::StatusCode> {
    let direct = reqwest::Client::builder()
        .timeout(BUNDLE_HTTP_TIMEOUT)
        .user_agent(NEUTRAL_USER_AGENT)
        .build()
        .ok()?;
    if let Ok(resp) = direct.post(url).json(body).send().await {
        if resp.status().is_success() {
            return Some(resp.status());
        }
        if !resp.status().is_server_error() {
            return None;
        }
    }
    let route_client = build_route_client(route?, gateway_port, BUNDLE_HTTP_TIMEOUT)
        .await
        .ok()?;
    let resp = route_client.post(url).json(body).send().await.ok()?;
    resp.status().is_success().then_some(resp.status())
}

async fn pair_guard_best_effort(
    api_base: &str,
    pairing_code: &str,
    route: Option<&Route>,
    gateway_port: u16,
) -> Option<String> {
    let url = format!("{api_base}/guard/pair");
    let body = serde_json::json!({
        "pairing_code": pairing_code,
        "device_label": default_device_label(),
    });
    let try_pair = |client: reqwest::Client| {
        let url = url.clone();
        let body = body.clone();
        async move {
            let resp = client.post(&url).json(&body).send().await.ok()?;
            if !resp.status().is_success() {
                return None;
            }
            let parsed: GuardPairResponse = resp.json().await.ok()?;
            parsed.device_token.filter(|t| !t.trim().is_empty())
        }
    };
    if let Ok(direct) = reqwest::Client::builder()
        .timeout(Duration::from_secs(5))
        .user_agent(NEUTRAL_USER_AGENT)
        .build()
        && let Some(tok) = try_pair(direct).await
    {
        return Some(tok);
    }
    let active_route = route?;
    let route_client = build_route_client(active_route, gateway_port, Duration::from_secs(5))
        .await
        .ok()?;
    try_pair(route_client).await
}

fn build_urls(code_or_link: &str, api_base: &str) -> Result<(String, String, String), String> {
    let src = parse_setup_code_or_link(code_or_link).map_err(|e| e.to_string())?;
    let fetch_url = src
        .explicit_fetch_url
        .clone()
        .unwrap_or_else(|| format!("{api_base}/setup-bundle/{}", src.code));
    let confirm_url = format!("{}/confirm", fetch_url.trim_end_matches('/'));
    Ok((src.code, fetch_url, confirm_url))
}
async fn active_route_from_state(state: &AppState) -> Option<Route> {
    match select_any_active_route(&state.get_data().await) {
        RouteSelection::Route(r) => Some(r),
        _ => None,
    }
}
/// Fetches, Ed25519-verifies, and builds a preview diff without modifying local state.
pub async fn preview_setup_bundle_with_env<F>(
    code_or_link: &str,
    state: &AppState,
    api_base_override: Option<&str>,
    gateway_port: u16,
    pubkey_lookup: F,
) -> Result<(SetupBundlePreview, SetupBundleV1), String>
where
    F: Fn(&str) -> Option<[u8; 32]>,
{
    let api_base = resolve_setup_bundle_api_base(api_base_override);
    let (code, fetch_url, _) = build_urls(code_or_link, &api_base)?;
    let active_route = active_route_from_state(state).await;
    let (env, _) =
        fetch_envelope_with_fallback(&fetch_url, active_route.as_ref(), gateway_port).await?;
    let now = current_timestamp();
    let bundle = verify_and_parse_setup_bundle_with_lookup(&env, now, pubkey_lookup)
        .map_err(|e| e.to_string())?;
    let data = state.get_data().await;
    Ok((
        build_setup_bundle_preview(&code, &bundle, &data, now),
        bundle,
    ))
}
/// Fetches, Ed25519-verifies, saves a rollback snapshot, merges into `AppState`, and confirms best-effort.
pub async fn apply_setup_bundle_with_env<F>(
    code_or_link: &str,
    pair_guard: bool,
    data_dir: Option<&PathBuf>,
    state: &AppState,
    api_base_override: Option<&str>,
    gateway_port: u16,
    pubkey_lookup: F,
) -> Result<SetupBundleApplyResult, String>
where
    F: Fn(&str) -> Option<[u8; 32]>,
{
    let api_base = resolve_setup_bundle_api_base(api_base_override);
    let (code, fetch_url, confirm_url) = build_urls(code_or_link, &api_base)?;
    let active_route = active_route_from_state(state).await;
    let (env, bundle_pro_token) =
        fetch_envelope_with_fallback(&fetch_url, active_route.as_ref(), gateway_port).await?;
    let now = current_timestamp();
    let bundle = verify_and_parse_setup_bundle_with_lookup(&env, now, pubkey_lookup)
        .map_err(|e| e.to_string())?;
    let guard_token = match (pair_guard, bundle.guard_pairing_code.as_deref()) {
        (true, Some(pc)) => {
            pair_guard_best_effort(&api_base, pc, active_route.as_ref(), gateway_port).await
        }
        _ => None,
    };
    let prev = state.get_data().await;
    let (mut next, added_routes, created_clean_room, guard_paired) =
        merge_setup_bundle_into_state(&prev, &bundle, &api_base, pair_guard, guard_token, now)?;
    if let Some(ref pro_tok) = bundle_pro_token {
        crate::licensing::apply_pro_token_to_data_with_lookup(
            &mut next,
            pro_tok,
            "setup_bundle",
            now,
            crate::licensing::resolve_pro_pubkey,
        );
    }
    let rollback_dir = data_dir.cloned().or_else(|| state.storage_dir());
    let can_rollback = if let Some(ref dir) = rollback_dir {
        save_setup_bundle_rollback(dir, &code, &bundle.bundle_id, &prev, now)?;
        true
    } else {
        false
    };
    state
        .replace_data_and_save(next.clone())
        .await
        .map_err(|e| e.to_string())?;
    if let Some(dir) = rollback_dir {
        let profile = next.v4.claude_telemetry.profile;
        let include_shell = next.v4.claude_telemetry.include_shell_env;
        let _ = tokio::task::spawn_blocking(move || {
            let _ = apply_claude_telemetry(&dir, profile, include_shell, now);
        })
        .await;
    }
    let confirm_body = serde_json::json!({ "os": current_os_name() });
    let confirm_sent = post_json_with_fallback(
        &confirm_url,
        &confirm_body,
        active_route.as_ref(),
        gateway_port,
    )
    .await
    .is_some();
    Ok(SetupBundleApplyResult {
        code,
        bundle_id: bundle.bundle_id,
        added_routes,
        created_clean_room,
        guard_paired,
        confirm_sent,
        can_rollback,
    })
}

#[tauri::command]
pub async fn preview_setup_bundle(
    code_or_link: String,
    app: tauri::AppHandle,
    state: tauri::State<'_, AppContext>,
) -> Result<SetupBundlePreview, String> {
    let gateway_port = app
        .try_state::<crate::proxy::ProxyManager>()
        .map(|pm| pm.server.bound_addr.port())
        .unwrap_or(0);
    let (preview, _) = preview_setup_bundle_with_env(
        &code_or_link,
        &state,
        None,
        gateway_port,
        resolve_setup_bundle_pubkey,
    )
    .await?;
    Ok(preview)
}

#[tauri::command]
pub async fn apply_setup_bundle(
    code_or_link: String,
    pair_guard: bool,
    app: tauri::AppHandle,
    state: tauri::State<'_, AppContext>,
    auditor: tauri::State<'_, Auditor>,
) -> Result<SetupBundleApplyResult, String> {
    let data_dir = app.path().app_data_dir().ok();
    let gateway_port = app
        .try_state::<crate::proxy::ProxyManager>()
        .map(|pm| pm.server.bound_addr.port())
        .unwrap_or(0);
    let res = apply_setup_bundle_with_env(
        &code_or_link,
        pair_guard,
        data_dir.as_ref(),
        &state,
        None,
        gateway_port,
        resolve_setup_bundle_pubkey,
    )
    .await?;
    for r in state.get_routes().await {
        auditor.resolver.invalidate_route(&r.id).await;
    }
    if let Some(gb) = app.try_state::<std::sync::Arc<crate::guard_bridge::GuardBridgeRuntime>>() {
        gb.sync_from_state().await;
    }
    let _ = app.emit("guard-bridge://changed", &());
    let _ = app.emit("routes://changed", &());
    let _ = app.emit("tray://state-changed", &());
    Ok(res)
}

#[tauri::command]
pub async fn rollback_last_setup_bundle(
    app: tauri::AppHandle,
    state: tauri::State<'_, AppContext>,
    auditor: tauri::State<'_, Auditor>,
) -> Result<SetupBundleRollbackResult, String> {
    let data_dir = app
        .path()
        .app_data_dir()
        .map_err(|e| format!("Не удалось открыть папку данных: {e}"))?;
    let res = rollback_last_setup_bundle_in(&data_dir, &state).await?;
    for r in state.get_routes().await {
        auditor.resolver.invalidate_route(&r.id).await;
    }
    if let Some(gb) = app.try_state::<std::sync::Arc<crate::guard_bridge::GuardBridgeRuntime>>() {
        gb.sync_from_state().await;
    }
    let _ = app.emit("guard-bridge://changed", &());
    let _ = app.emit("routes://changed", &());
    let _ = app.emit("tray://state-changed", &());
    Ok(res)
}
