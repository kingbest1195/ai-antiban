//! Tray popover window controls, quit/shutdown IPC, and v4 preference accessors.

use crate::auditor::seams::{RealSystem, SystemInfo};
use crate::{auditor, os_tz, proxy, state, sysproxy, tray};
use serde::{Deserialize, Serialize};
use std::sync::Arc;
use tauri::Manager;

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
}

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
) -> Result<TrayPopoverState, String> {
    let data = state.get_data().await;
    let stats = state.stats().snapshot_sync();
    let pause = guard.pause_status();
    let protection_active = tokio::task::spawn_blocking(sysproxy::is_sysproxy_active)
        .await
        .unwrap_or(false);

    let app_for_tz = app.clone();
    let (
        (tz_synced, baseline_home_tz, home_tz_label, synced_target_tz, real_time, hour),
        current_os_tz,
    ) = tokio::task::spawn_blocking(move || {
        let snap = tray::read_tray_time_snapshot(&app_for_tz);
        let live_os_tz = RealSystem
            .system_timezone()
            .ok()
            .map(|tz| os_tz::canonicalize_iana_tz(&tz).to_string())
            .filter(|tz| !tz.is_empty());
        (snap, live_os_tz)
    })
    .await
    .unwrap_or(((false, None, None, None, None, None), None));

    let live_exit_tz = auditor
        .resolver
        .cached_direct_timezone()
        .await
        .map(|tz| os_tz::canonicalize_iana_tz(&tz).to_string());
    let exit_tz_for_match = live_exit_tz.as_deref().or(synced_target_tz.as_deref());
    let tz_matches_exit = match (current_os_tz.as_deref(), exit_tz_for_match) {
        (Some(cur), Some(exit)) => {
            os_tz::canonicalize_iana_tz(cur).eq_ignore_ascii_case(os_tz::canonicalize_iana_tz(exit))
        }
        _ => false,
    };
    let effective_target_tz = if tz_synced {
        synced_target_tz.or(live_exit_tz)
    } else {
        live_exit_tz.or(synced_target_tz)
    };

    let home_tz = baseline_home_tz.or_else(|| data.home_tz().map(str::to_string));
    let (checks_passed, checks_total) = match tray::last_check_counts() {
        Some((passed, total)) => (Some(passed), Some(total)),
        None => (None, None),
    };
    let primary_provider =
        crate::commands::audit::primary_tray_provider(&data).map(|p| p.as_str().to_string());

    Ok(TrayPopoverState {
        protection_active,
        manual_killswitch: pause.manual_killswitch,
        paused: pause.paused,
        gate: pause.gate,
        gate_reason: pause.gate_reason,
        tz_synced,
        home_tz,
        home_tz_label: if tz_synced { home_tz_label } else { None },
        synced_target_tz: effective_target_tz,
        current_os_tz,
        tz_matches_exit,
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
    })
}

#[tauri::command]
pub fn show_main_window(app: tauri::AppHandle) -> Result<(), String> {
    tray::hide_tray_popover_cmd(&app);
    if let Some(win) = app.get_webview_window("main") {
        let _ = win.unminimize();
        let _ = win.show();
        let _ = win.set_focus();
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
