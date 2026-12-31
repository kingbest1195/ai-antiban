//! Tauri commands for Clean Room audit, browser discovery, sandbox lifecycle, and tainted IP tracking.

pub mod profile_delete;
pub mod profiles;
#[cfg(test)]
mod profiles_tests;

pub use profile_delete::{delete_clean_profile, delete_clean_profile_in};
pub use profiles::{
    create_clean_profile, create_clean_profile_in, launch_clean_browser, list_clean_profiles,
    mark_clean_profile_tainted, prepare_clean_browser_launch_with_env, start_clean_profile_warmup,
    update_clean_profile_route, update_clean_profile_route_in,
    update_clean_profile_route_with_sandbox, update_clean_profile_step,
};

pub async fn select_clean_profile_in(profile_id: &str, state: &AppContext) -> Result<(), String> {
    let id = crate::clean_room::CleanProfileId::parse(profile_id)?;
    {
        let mut w = state.write().await;
        if !w.clean_room.profiles.iter().any(|p| p.id == id.as_str()) {
            return Err(format!(
                "Профиль «Чистой комнаты» не найден: {}",
                id.as_str()
            ));
        }
        w.clean_room.active_profile_id = Some(id.as_str().to_string());
    }
    state.save_async().await.map_err(|e| e.to_string())
}

#[tauri::command]
pub async fn select_clean_profile(
    profile_id: String,
    state: tauri::State<'_, AppContext>,
) -> Result<(), String> {
    select_clean_profile_in(&profile_id, &state).await
}

pub async fn resolve_quarantine_profile_label(
    state: &AppContext,
    profile_id: Option<&str>,
) -> String {
    let data = state.get_data().await;
    let target_id = profile_id
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .or(data.clean_room.active_profile_id.as_deref());
    target_id
        .and_then(|id| data.clean_room.profiles.iter().find(|p| p.id == id))
        .map(|p| p.label.clone())
        .unwrap_or_else(|| "Чистая комната".to_string())
}

pub async fn notify_guard_quarantine_async(
    app: &tauri::AppHandle,
    state: &AppContext,
    action: &'static str,
    profile_label: String,
    started_at: Option<u64>,
) {
    if !state.get_data().await.v42.guard_bridge.enabled {
        return;
    }
    let st = state.clone();
    let port = app
        .try_state::<crate::proxy::ProxyManager>()
        .map(|pm| pm.server.bound_addr.port())
        .unwrap_or(0);
    tauri::async_runtime::spawn(async move {
        let _ = crate::guard_bridge::send_quarantine_sync(
            &st,
            action,
            &profile_label,
            started_at,
            port,
        )
        .await;
    });
}

use std::path::{Path, PathBuf};

use tauri::Manager;

use super::AppContext;
use crate::auditor::Auditor;
use crate::auditor::geo_matrix::ProviderId;
use crate::auditor::network::current_timestamp;
use crate::auditor::profile_switcher::list_claude_profiles;
use crate::clean_room::browser_discovery::discover_clean_browsers as discover_browsers_impl;
use crate::clean_room::detector::{
    DetectorEnv, DetectorInput, RealDetectorEnv, run_clean_room_audit_with,
};
use crate::clean_room::route_preflight::{
    preflight_route_entry_for_audit, preflight_route_selection,
};
use crate::clean_room::{
    CleanProfileId, CleanProfileRoutePreflight, CleanRoomAuditReport, CleanRoomFinding,
    CleanRoomFixAction, CleanRoomProfile, CleanRoomState, DetectedBrowser, TraceSeverity,
};
use crate::routing::{DIRECT_ROUTE_ID, RouteSelection, select_route_id};
use crate::state::AppStateData;

pub(super) fn resolve_data_dir(app: &tauri::AppHandle) -> Result<PathBuf, String> {
    app.path()
        .app_data_dir()
        .map_err(|e| format!("Не удалось определить папку данных приложения: {e}"))
}

pub fn normalize_alias_route_id(bound_route_id: Option<&str>) -> Option<String> {
    let route_id = bound_route_id
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or(DIRECT_ROUTE_ID);
    Some(route_id.to_string())
}

pub fn resolve_audit_provider(provider: Option<&str>) -> ProviderId {
    provider
        .and_then(|raw| {
            let trimmed = raw.trim();
            if trimmed.eq_ignore_ascii_case("custom") {
                None
            } else {
                ProviderId::from_id(trimmed)
            }
        })
        .unwrap_or(ProviderId::Anthropic)
}

pub(super) fn route_selection_for_clean_profile(
    data: &AppStateData,
    bound_route_id: Option<&str>,
) -> RouteSelection {
    match bound_route_id {
        Some(id) if id == DIRECT_ROUTE_ID => RouteSelection::Direct,
        Some(id) => match data.routes.iter().find(|r| r.id == id) {
            Some(r) => RouteSelection::Route(r.clone()),
            None => RouteSelection::Missing(id.to_string()),
        },
        None => RouteSelection::Direct,
    }
}

pub(super) fn is_direct_route_arg(trimmed: &str) -> bool {
    trimmed.is_empty()
        || trimmed.eq_ignore_ascii_case("direct")
        || trimmed.eq_ignore_ascii_case(DIRECT_ROUTE_ID)
}

pub(super) fn resolve_clean_audit_route_selection(
    data: &AppStateData,
    provider: ProviderId,
    profile: Option<&CleanRoomProfile>,
    route_id: Option<&str>,
) -> RouteSelection {
    if let Some(explicit) = route_id {
        let trimmed = explicit.trim();
        if is_direct_route_arg(trimmed) {
            return RouteSelection::Direct;
        }
        return match data.routes.iter().find(|r| r.id == trimmed) {
            Some(r) => RouteSelection::Route(r.clone()),
            None => RouteSelection::Missing(trimmed.to_string()),
        };
    }

    if let Some(p) = profile {
        return route_selection_for_clean_profile(data, p.bound_route_id.as_deref());
    }

    if let Some(selected_id) = select_route_id(data, provider.as_str())
        && let Some(route) = data
            .routes
            .iter()
            .find(|r| r.id == selected_id && r.enabled)
    {
        return RouteSelection::Route(route.clone());
    }
    if let Some(default_id) = data.default_route_id.as_deref()
        && let Some(route) = data.routes.iter().find(|r| r.id == default_id && r.enabled)
    {
        return RouteSelection::Route(route.clone());
    }
    if let Some(first_enabled) = data.routes.iter().find(|r| r.enabled) {
        return RouteSelection::Route(first_enabled.clone());
    }
    RouteSelection::Direct
}

pub async fn run_clean_room_audit_with_env<E: DetectorEnv>(
    env: &E,
    data_dir: &Path,
    state: &AppContext,
    auditor: &Auditor,
    profile_id: Option<&str>,
) -> Result<CleanRoomAuditReport, String> {
    Box::pin(run_clean_room_audit_with_route_env(
        env, data_dir, state, auditor, profile_id, None,
    ))
    .await
}

pub async fn run_clean_room_audit_with_route_env<E: DetectorEnv>(
    env: &E,
    data_dir: &Path,
    state: &AppContext,
    auditor: &Auditor,
    profile_id: Option<&str>,
    route_id: Option<&str>,
) -> Result<CleanRoomAuditReport, String> {
    let data = state.get_data().await;
    let profile = profile_id.and_then(|pid| data.clean_room.profiles.iter().find(|p| p.id == pid));

    let provider = resolve_audit_provider(profile.map(|p| p.provider.as_str()));
    let selection = resolve_clean_audit_route_selection(&data, provider, profile, route_id);

    let protection = crate::commands::audit::read_runtime_protection_flags().await;
    let (risk_report, audit_error) = match Box::pin(
        auditor
            .evaluate_all_with_selection_protection(provider, state, &selection, false, protection),
    )
    .await
    {
        Ok(report) => (Some(report), None),
        Err(err) => (None, Some(err)),
    };

    let route_preflight = preflight_route_entry_for_audit(&selection, data.manual_killswitch).await;

    let os_tz = auditor.system_timezone().or_else(|| {
        crate::os_tz::get_os_timezone_sync_status(data_dir)
            .ok()
            .and_then(|s| s.current_os_tz)
    });
    let claude_profiles = list_claude_profiles(None)
        .map(|r| r.profiles)
        .unwrap_or_default();

    let mut report = run_clean_room_audit_with(
        env,
        &DetectorInput {
            target_provider: provider,
            target_profile_id: profile_id,
            risk_report: risk_report.as_ref(),
            audit_error: audit_error.as_deref(),
            state_data: &data,
            claude_profiles: &claude_profiles,
            os_tz: os_tz.as_deref(),
            now_secs: current_timestamp(),
        },
    );
    if !route_preflight.reachable {
        if risk_report.is_some() {
            let (title, fallback) = if route_preflight.route_disabled {
                (
                    "Маршрут профиля отключён",
                    "Маршрут профиля отключён — включите его",
                )
            } else if route_preflight.route_missing {
                (
                    "Маршрут профиля удалён",
                    "Привязанный маршрут был удалён — выберите новый маршрут",
                )
            } else {
                ("Маршрут профиля недоступен", "Маршрут профиля недоступен.")
            };
            let detail = route_preflight
                .error
                .clone()
                .unwrap_or_else(|| fallback.to_string());
            report.findings.push(CleanRoomFinding::simple(
                "profile_route_unreachable",
                "network_leak",
                title,
                detail,
                TraceSeverity::Critical,
                None,
                Some(CleanRoomFixAction::SwitchRouteOrVpn),
            ));
            report.critical_count = report
                .findings
                .iter()
                .filter(|f| f.severity == TraceSeverity::Critical)
                .count();
        }
        report.ready_to_launch = false;
    }
    report.route_reachable = Some(route_preflight.reachable);
    report.route_disabled = Some(route_preflight.route_disabled);
    report.route_missing = Some(route_preflight.route_missing);
    report.route_error = route_preflight.error;
    Ok(report)
}

pub async fn check_clean_profile_route_in(
    profile_id: &str,
    state: &AppContext,
) -> Result<CleanProfileRoutePreflight, String> {
    let id = CleanProfileId::parse(profile_id)?;
    let data = state.get_data().await;
    let profile = data
        .clean_room
        .profiles
        .iter()
        .find(|p| p.id == id.as_str())
        .ok_or_else(|| format!("Профиль «Чистой комнаты» не найден: {}", id.as_str()))?;
    let selection = route_selection_for_clean_profile(&data, profile.bound_route_id.as_deref());
    Ok(preflight_route_selection(&selection, data.manual_killswitch).await)
}

#[tauri::command]
pub async fn check_clean_profile_route(
    profile_id: String,
    state: tauri::State<'_, AppContext>,
) -> Result<CleanProfileRoutePreflight, String> {
    check_clean_profile_route_in(&profile_id, &state).await
}

#[tauri::command]
pub async fn get_clean_room_cdp_tz_fallback(
    state: tauri::State<'_, AppContext>,
) -> Result<bool, String> {
    Ok(state.get_data().await.v42.clean_room.use_cdp_tz_fallback)
}

#[tauri::command]
pub async fn set_clean_room_cdp_tz_fallback(
    enabled: bool,
    state: tauri::State<'_, AppContext>,
) -> Result<bool, String> {
    {
        let mut w = state.write().await;
        w.v42.clean_room.use_cdp_tz_fallback = enabled;
    }
    state.save_async().await.map_err(|e| e.to_string())?;
    Ok(enabled)
}

#[tauri::command]
pub async fn run_clean_room_audit(
    profile_id: Option<String>,
    route_id: Option<String>,
    app: tauri::AppHandle,
    state: tauri::State<'_, AppContext>,
    auditor: tauri::State<'_, Auditor>,
) -> Result<CleanRoomAuditReport, String> {
    let data_dir = resolve_data_dir(&app)?;
    Box::pin(run_clean_room_audit_with_route_env(
        &RealDetectorEnv,
        &data_dir,
        &state,
        &auditor,
        profile_id.as_deref(),
        route_id.as_deref(),
    ))
    .await
}

#[tauri::command]
pub async fn discover_clean_browsers() -> Result<Vec<DetectedBrowser>, String> {
    Ok(discover_browsers_impl())
}

#[tauri::command]
pub async fn mark_ip_tainted(
    ip: Option<String>,
    state: tauri::State<'_, AppContext>,
    auditor: tauri::State<'_, Auditor>,
) -> Result<CleanRoomState, String> {
    let target_ip = match ip.map(|s| s.trim().to_string()).filter(|s| !s.is_empty()) {
        Some(explicit) => explicit,
        None => {
            let telemetry = auditor.resolver.resolve(false).await?;
            telemetry.ip
        }
    };
    let now = current_timestamp();
    let new_state = {
        let mut w = state.write().await;
        w.clean_room.tainted_ips.insert(target_ip, now);
        w.clean_room.clone()
    };
    state.save_async().await.map_err(|e| e.to_string())?;
    Ok(new_state)
}

pub async fn untaint_clean_room_ip_in(
    ip: &str,
    state: &AppContext,
) -> Result<CleanRoomState, String> {
    let trimmed = ip.trim();
    if trimmed.is_empty() {
        return Err("Укажите IP-адрес для снятия отметки.".to_string());
    }
    let parsed_target = trimmed.parse::<std::net::IpAddr>().ok();
    let new_state = {
        let mut w = state.write().await;
        w.clean_room.tainted_ips.retain(|key, _| {
            let k_trimmed = key.trim();
            if k_trimmed == trimmed {
                return false;
            }
            if let Some(target_ip) = parsed_target
                && let Ok(key_ip) = k_trimmed.parse::<std::net::IpAddr>()
            {
                return key_ip != target_ip;
            }
            true
        });
        w.clean_room.clone()
    };
    state.save_async().await.map_err(|e| e.to_string())?;
    Ok(new_state)
}

#[tauri::command]
pub async fn untaint_clean_room_ip(
    ip: String,
    state: tauri::State<'_, AppContext>,
) -> Result<CleanRoomState, String> {
    untaint_clean_room_ip_in(&ip, &state).await
}
