//! Tauri commands for 1-click Claude Telemetry Privacy & Proof-of-Privacy (§9).

use std::path::PathBuf;

use tauri::{Emitter, Manager};

use super::AppContext;
use super::error_fmt::{cmd_err, cmd_task_err};
use crate::auditor::network::current_timestamp;
use crate::claude_telemetry::{
    ClaudeTelemetryStatus, apply_claude_telemetry, inspect_claude_telemetry_status,
};
use crate::claude_telemetry::hidden_radar::ClaudeHiddenRadarReport;
use crate::state::{ClaudeTelemetryProfile, ClaudeTelemetryState};

fn resolve_data_dir(app: &tauri::AppHandle) -> Result<PathBuf, String> {
    app.path().app_data_dir().map_err(|e| {
        cmd_err(
            "APP_DIR_NOT_FOUND",
            format!("Failed to resolve app data dir: {e}"),
        )
    })
}

fn gateway_shield_active_sync() -> bool {
    crate::sysproxy::is_sysproxy_active() || crate::sysproxy::is_cli_protection_enabled()
}

/// Returns Proof-of-Privacy status for Claude telemetry asynchronously (never blocks `Phase::Starting`).
#[tauri::command]
pub async fn get_claude_telemetry_status(
    app: tauri::AppHandle,
    state: tauri::State<'_, AppContext>,
) -> Result<ClaudeTelemetryStatus, String> {
    let data_dir = resolve_data_dir(&app)?;
    let cfg = state.claude_telemetry_state().await;
    let blocked_count = state.stats().telemetry_blocked_count();
    let now_unix = current_timestamp();
    tokio::task::spawn_blocking(move || {
        let gateway_active = gateway_shield_active_sync();
        inspect_claude_telemetry_status(&data_dir, &cfg, gateway_active, blocked_count, now_unix)
    })
    .await
    .map_err(|e| cmd_task_err("Claude telemetry status", e))
}

/// Applies `profile` (`off`, `safe`, or `strict`) and updates `state.v4.claude_telemetry`.
#[tauri::command]
pub async fn set_claude_telemetry_profile(
    profile: ClaudeTelemetryProfile,
    include_shell_env: Option<bool>,
    app: tauri::AppHandle,
    state: tauri::State<'_, AppContext>,
) -> Result<ClaudeTelemetryStatus, String> {
    let data_dir = resolve_data_dir(&app)?;
    let prev = state.claude_telemetry_state().await;
    let use_shell = include_shell_env.unwrap_or(prev.include_shell_env);
    let now_unix = current_timestamp();
    let dir_for_apply = data_dir.clone();
    let report = tokio::task::spawn_blocking(move || {
        apply_claude_telemetry(&dir_for_apply, profile, use_shell, now_unix)
    })
    .await
    .map_err(|e| cmd_task_err("Claude telemetry apply", e))?
    .map_err(|e| cmd_err("OS_PERMISSION_DENIED", e))?;

    let next_state = ClaudeTelemetryState {
        profile: report.profile,
        applied_at_unix: report.applied_at_unix,
        strict_mode: match report.profile {
            ClaudeTelemetryProfile::Strict => true,
            ClaudeTelemetryProfile::Safe => false,
            ClaudeTelemetryProfile::Off => prev.strict_mode,
        },
        include_shell_env: use_shell,
    };
    state
        .set_claude_telemetry_state(next_state.clone())
        .await
        .map_err(|e| cmd_err("BACKGROUND_TASK_FAILED", e))?;

    let blocked_count = state.stats().telemetry_blocked_count();
    let status_now = current_timestamp();
    let dir_for_status = data_dir.clone();
    let app_for_emit = app.clone();
    let status = tokio::task::spawn_blocking(move || {
        let gateway_active = gateway_shield_active_sync();
        inspect_claude_telemetry_status(
            &dir_for_status,
            &next_state,
            gateway_active,
            blocked_count,
            status_now,
        )
    })
    .await
    .map_err(|e| cmd_task_err("Claude telemetry status", e))?;
    let _ = app_for_emit.emit("tray://state-changed", ());
    Ok(status)
}

/// 1-click toggle: enables the user's preferred profile (`Safe` by default) or rolls back (`Off`).
#[tauri::command]
pub async fn toggle_claude_telemetry(
    enabled: bool,
    app: tauri::AppHandle,
    state: tauri::State<'_, AppContext>,
) -> Result<ClaudeTelemetryStatus, String> {
    let prev = state.claude_telemetry_state().await;
    let target = if enabled {
        if prev.strict_mode {
            ClaudeTelemetryProfile::Strict
        } else {
            ClaudeTelemetryProfile::Safe
        }
    } else {
        ClaudeTelemetryProfile::Off
    };
    set_claude_telemetry_profile(target, None, app, state).await
}

/// Gracefully restarts Claude Desktop via the native cross-platform restart pipeline.
#[tauri::command]
pub async fn restart_claude_desktop_cmd(
    proxy_manager: tauri::State<'_, crate::proxy::ProxyManager>,
) -> Result<(), String> {
    super::restart_ai_app::restart_ai_app("Claude".to_string(), proxy_manager).await
}

/// Runs the universal read-only Claude Hidden Module Radar asynchronously.
#[tauri::command]
pub async fn scan_claude_hidden_trackers(
    app: tauri::AppHandle,
) -> Result<ClaudeHiddenRadarReport, String> {
    let data_dir = resolve_data_dir(&app)?;
    tokio::task::spawn_blocking(move || {
        crate::claude_telemetry::hidden_radar::scan_claude_hidden_trackers(&data_dir)
    })
    .await
    .map_err(|e| cmd_task_err("Claude hidden tracker radar", e))
}
