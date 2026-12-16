//! Tray popover window controls, quit/shutdown IPC, and v4 preference accessors.

use crate::auditor::seams::{RealSystem, SystemInfo};
use crate::clean_room::browser_sandbox::SandboxProcessRegistry;
use crate::{auditor, os_tz, proxy, routing, state, sysproxy, tray};
use serde::{Deserialize, Serialize};
use std::sync::Arc;
use tauri::{Emitter, Manager};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TrayPopoverState {
    pub protection_active: bool,
    pub manual_killswitch: bool,
    pub paused: bool,
    pub gate: String,
    pub gate_reason: Option<String>,
    pub tz_synced: bool,
    pub home_tz: Option<String>,
    pub home_tz_label: Option<String>,
    pub synced_target_tz: Option<String>,
    #[serde(default)]
    pub current_os_tz: Option<String>,
    #[serde(default)]
    pub tz_matches_exit: bool,
    #[serde(default)]
    pub tz_exit_pending: bool,
    pub real_time: Option<String>,
    pub hour: Option<u8>,
    pub keep_system_tz_on_exit: bool,
    pub claude_telemetry_active: bool,
    pub protected_requests: u64,
    pub intercepted_leaks: u64,
    pub direct_bypassed_requests: u64,
    pub popover_visible: bool,
    pub checks_passed: Option<u16>,
    pub checks_total: Option<u16>,
    pub primary_provider: Option<String>,
    #[serde(default)]
    pub clean_room_profile_id: Option<String>,
    #[serde(default)]
    pub clean_room_profile_label: Option<String>,
    #[serde(default)]
    pub clean_room_route_label: Option<String>,
    #[serde(default)]
    pub clean_room_profile_status: Option<String>,
    #[serde(default)]
    pub clean_room_sandbox_running: bool,
    #[serde(default)]
    pub ai_exit_label: Option<String>,
    #[serde(default)]
    pub ai_exit_country: Option<String>,
    #[serde(default)]
    pub ai_exit_tz: Option<String>,
    #[serde(default)]
    pub direct_exit_label: Option<String>,
    #[serde(default)]
    pub direct_exit_tz: Option<String>,
    #[serde(default)]
    pub is_selective_ai_route: bool,
    #[serde(default)]
    pub third_party_vpn_conflict: Option<sysproxy::VpnConflictInfo>,
    #[serde(default)]
    pub quota_summary: Option<String>,
    #[serde(default)]
    pub vpn_connected: bool,
    #[serde(default)]
    pub default_route_is_direct: bool,
    #[serde(default)]
    pub key_routed_providers: Vec<String>,
}

#[path = "tray_window_helpers.rs"]
mod helpers;
pub(crate) use helpers::should_suppress_vpn_conflict;
#[cfg(any(test, feature = "test-support"))]
pub fn should_suppress_vpn_conflict_for_test(data: &state::AppStateData) -> bool {
    should_suppress_vpn_conflict(data)
}
#[cfg_attr(not(test), allow(unused_imports))]
pub(crate) use helpers::{
    TrayCleanRoomSummary, resolve_tray_clean_room_summary, resolve_tray_exit_status,
    resolve_tray_exit_status_with_vpn,
};

#[derive(Debug, Clone, Serialize)]
pub struct V4SettingsSnapshot {
    pub home_tz: Option<String>,
    pub bunker_disk_limit_mb: Option<u64>,
    pub editor_tz: bool,
    pub split_vpn: bool,
    pub keep_system_tz_on_exit: bool,
    pub popup_position: state::PopupPosition,
}

#[derive(Debug, Clone, Deserialize)]
pub struct V4SettingsPatch {
    pub home_tz: Option<Option<String>>,
    pub bunker_disk_limit_mb: Option<Option<u64>>,
    pub editor_tz: Option<bool>,
    pub split_vpn: Option<bool>,
    pub keep_system_tz_on_exit: Option<bool>,
    pub popup_position: Option<state::PopupPosition>,
}

#[tauri::command]
pub fn toggle_tray_popover(app: tauri::AppHandle) -> Result<bool, String> {
    tray::toggle_tray_popover_from_cmd(&app)
}

#[tauri::command]
pub fn hide_tray_popover(app: tauri::AppHandle) -> Result<(), String> {
    tray::hide_tray_popover_cmd(&app);
    Ok(())
}

#[tauri::command]
pub fn resize_tray_popover_cmd(app: tauri::AppHandle, height: f64) -> Result<(), String> {
    tray::resize_tray_popover_on_main(&app, height);
    Ok(())
}

#[tauri::command]
pub async fn get_tray_popover_state(
    app: tauri::AppHandle,
    state: tauri::State<'_, state::AppState>,
    guard: tauri::State<'_, Arc<proxy::NetworkGuard>>,
    auditor: tauri::State<'_, auditor::Auditor>,
    sandbox_registry: tauri::State<'_, SandboxProcessRegistry>,
) -> Result<TrayPopoverState, String> {
    let data = state.get_data().await;
    let stats = state.stats().snapshot_sync();
    let pause = guard.pause_status();
    let protection_active = tokio::task::spawn_blocking(sysproxy::is_sysproxy_active)
        .await
        .unwrap_or(false);

    let app_for_tz = app.clone();
    let cache_for_tray = data.v43.quota_cockpit_cache.clone();
    let buckets_for_tray = data.v43.claude_usage_buckets.clone();
    let (
        (tz_synced, baseline_home_tz, home_tz_label, synced_target_tz, real_time, hour),
        current_os_tz,
        quota_summary,
        vpn_connected,
    ) = tokio::task::spawn_blocking(move || {
        let snap = tray::read_tray_time_snapshot(&app_for_tz);
        let live_os_tz = RealSystem
            .system_timezone()
            .ok()
            .map(|tz| os_tz::canonicalize_iana_tz(&tz).to_string())
            .filter(|tz| !tz.is_empty());
        let q_sum = auditor::quota_cockpit::collect_tray_quota_summary(
            &cache_for_tray,
            &buckets_for_tray,
            auditor::network::current_timestamp(),
        );
        let vpn = proxy::coverage::is_vpn_connected();
        (snap, live_os_tz, q_sum, vpn)
    })
    .await
    .unwrap_or(((false, None, None, None, None, None), None, None, false));

    let primary_provider_id = crate::commands::audit::primary_tray_provider(&data);
    let primary_provider = primary_provider_id.map(|p| p.as_str().to_string());
    let direct_telemetry = auditor.resolver.last_known_direct_telemetry().await;
    let direct_tz_cached = auditor.resolver.cached_direct_timezone().await;
    let selected_route = match primary_provider_id.map(|p| routing::select_route(&data, p.as_str()))
    {
        Some(sel @ routing::RouteSelection::Route(_)) => sel,
        _ => routing::select_any_active_route(&data),
    };
    let route_telemetry = match selected_route {
        routing::RouteSelection::Route(ref route) => {
            auditor.resolver.last_known_telemetry_for_route(route).await
        }
        _ => None,
    };
    let exit_status = resolve_tray_exit_status_with_vpn(
        &data,
        primary_provider_id,
        direct_telemetry.as_ref(),
        direct_tz_cached.as_deref(),
        route_telemetry.as_ref(),
        tz_synced,
        synced_target_tz.as_deref(),
        current_os_tz.as_deref(),
        vpn_connected,
    );

    let home_tz = baseline_home_tz.or_else(|| data.home_tz().map(str::to_string));
    let (checks_passed, checks_total) = match tray::last_check_counts() {
        Some((passed, total)) => (Some(passed), Some(total)),
        None => (None, None),
    };
    let clean_room_summary = resolve_tray_clean_room_summary(
        &data,
        &sandbox_registry,
        crate::clean_room::sandbox_proc::is_sandbox_pid_alive,
    );
    let default_route_is_direct = routing::is_default_route_direct(&data);
    let key_routed_providers = routing::hybrid_key_routed_providers(&data);
    let third_party_vpn_conflict = if should_suppress_vpn_conflict(&data) {
        None
    } else {
        sysproxy::third_party_vpn_conflict()
    };

    Ok(TrayPopoverState {
        protection_active,
        manual_killswitch: pause.manual_killswitch,
        paused: pause.paused,
        gate: pause.gate,
        gate_reason: pause.gate_reason,
        tz_synced,
        home_tz,
        home_tz_label: if tz_synced { home_tz_label } else { None },
        synced_target_tz: exit_status.effective_target_tz,
        current_os_tz,
        tz_matches_exit: exit_status.tz_matches_exit,
        tz_exit_pending: exit_status.tz_exit_pending,
        real_time: if tz_synced { real_time } else { None },
        hour: if tz_synced { hour } else { None },
        keep_system_tz_on_exit: data.keep_system_tz_on_exit,
        claude_telemetry_active: data.claude_telemetry().profile.is_active(),
        protected_requests: stats.protected_ai_requests,
        intercepted_leaks: stats.intercepted_leaks,
        direct_bypassed_requests: stats.direct_bypassed_requests,
        popover_visible: tray::is_tray_popover_visible(&app),
        checks_passed,
        checks_total,
        primary_provider,
        clean_room_profile_id: clean_room_summary.profile_id,
        clean_room_profile_label: clean_room_summary.profile_label,
        clean_room_route_label: clean_room_summary.route_label,
        clean_room_profile_status: clean_room_summary.profile_status,
        clean_room_sandbox_running: clean_room_summary.sandbox_running,
        ai_exit_label: exit_status.ai_exit_label,
        ai_exit_country: exit_status.ai_exit_country,
        ai_exit_tz: exit_status.ai_exit_tz,
        direct_exit_label: exit_status.direct_exit_label,
        direct_exit_tz: exit_status.direct_exit_tz,
        is_selective_ai_route: exit_status.is_selective_ai_route,
        third_party_vpn_conflict,
        quota_summary,
        vpn_connected,
        default_route_is_direct,
        key_routed_providers,
    })
}

#[tauri::command]
pub fn show_main_window(app: tauri::AppHandle, section: Option<String>) -> Result<(), String> {
    tray::hide_tray_popover_cmd(&app);
    if let Some(win) = app.get_webview_window("main") {
        let _ = win.unminimize();
        let _ = win.show();
        let _ = win.set_focus();
    }
    if let Some(sec) = section
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
    {
        let _ = app.emit("tray://navigate-section", sec);
    }
    Ok(())
}

#[tauri::command]
pub fn hide_main_to_tray(app: tauri::AppHandle) -> Result<(), String> {
    tray::hide_tray_popover_cmd(&app);
    if let Some(win) = app.get_webview_window("main") {
        let _ = win.hide();
    }
    Ok(())
}

#[tauri::command]
pub fn confirm_app_shutdown(app: tauri::AppHandle) -> Result<(), String> {
    crate::app::lifecycle::confirm_app_shutdown_now(&app, "quit");
    Ok(())
}

#[tauri::command]
pub async fn get_v4_settings(
    state: tauri::State<'_, state::AppState>,
) -> Result<V4SettingsSnapshot, String> {
    let data = state.get_data().await;
    Ok(V4SettingsSnapshot {
        home_tz: data.home_tz().map(str::to_string),
        bunker_disk_limit_mb: data.bunker_disk_limit_mb(),
        editor_tz: data.editor_tz(),
        split_vpn: data.split_vpn(),
        keep_system_tz_on_exit: data.keep_system_tz_on_exit,
        popup_position: data.popup_position,
    })
}

#[tauri::command]
pub async fn set_v4_settings(
    patch: V4SettingsPatch,
    state: tauri::State<'_, state::AppState>,
) -> Result<V4SettingsSnapshot, String> {
    {
        let mut w = state.write().await;
        if let Some(home_tz) = patch.home_tz {
            w.v4.home_tz = home_tz;
        }
        if let Some(limit) = patch.bunker_disk_limit_mb {
            let normalized = limit.map(|mb| mb.max(50));
            w.v4.bunker_disk_limit_mb = normalized;
            if let Some(mb) = normalized {
                w.bunker.max_total_mb = mb;
            }
        }
        if let Some(editor_tz) = patch.editor_tz {
            w.v4.editor_tz = editor_tz;
        }
        if let Some(split_vpn) = patch.split_vpn {
            w.v4.split_vpn = split_vpn;
        }
        if let Some(keep) = patch.keep_system_tz_on_exit {
            w.keep_system_tz_on_exit = keep;
            os_tz::set_keep_system_tz_on_exit(keep);
        }
        if let Some(pos) = patch.popup_position {
            w.popup_position = pos;
        }
    }
    state.save_async().await.map_err(|e| e.to_string())?;
    get_v4_settings(state).await
}

#[cfg(test)]
#[path = "tray_window_tests.rs"]
mod tests;
