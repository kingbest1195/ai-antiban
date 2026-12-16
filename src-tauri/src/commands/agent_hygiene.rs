//! Tauri IPC commands for Agent Environment Hygiene Shield (`F4`).

use std::path::{Path, PathBuf};
use std::sync::Arc;

use tauri::{Emitter, Manager};

use super::AppContext;
use super::error_fmt::{cmd_err, cmd_task_err};
use crate::auditor::agent_hygiene::{
    AgentHygieneReport, HookDisableResult, HygieneFixAllResult, HygieneFixResult,
    HygieneRestoreResult, PinEnvironmentResult, clean_unicode_file_in, disable_problematic_hook_in,
    fix_all_agent_hygiene_in, fix_enable_all_mcp_in, pin_agent_configs_in,
    resolve_hygiene_project_dirs, restore_agent_hygiene_backup_in, run_agent_hygiene_scan_in,
};
use crate::auditor::claude_exporter::get_home_dir;
use crate::auditor::network::current_timestamp;
use crate::guard_bridge::evaluate_hygiene_tamper_alert_with;
use crate::proxy;
use crate::state::AppState;

fn normalize_opt_dir(project_dir: Option<String>) -> Option<PathBuf> {
    project_dir
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .map(PathBuf::from)
}

fn resolve_backup_root(app: &tauri::AppHandle, state: &AppState, home_dir: &Path) -> PathBuf {
    app.path()
        .app_data_dir()
        .ok()
        .or_else(|| state.storage_dir())
        .map(|d| d.join("backups"))
        .unwrap_or_else(|| home_dir.join(".zastava/backups"))
}

/// Core Agent Hygiene scan orchestrator (shared by Tauri IPC and E2E tests).
pub async fn scan_agent_hygiene_with_env(
    state: &AppState,
    guard: Option<&proxy::NetworkGuard>,
    home_dir: &Path,
    project_dir: Option<&Path>,
    gateway_port: u16,
    now_secs: u64,
) -> Result<AgentHygieneReport, String> {
    let (mut report, tampered_count) =
        run_agent_hygiene_scan_in(state, home_dir, project_dir, now_secs).await?;

    if tampered_count > 0
        && let Some(g) = guard
    {
        report.alert_dispatched =
            evaluate_hygiene_tamper_alert_with(state, g, tampered_count, gateway_port, now_secs)
                .await;
    }

    Ok(report)
}

/// Core explicit hook-disable helper (shared by Tauri IPC and E2E tests).
pub fn disable_agent_hook_in(
    hook_path: &Path,
    backup_root: &Path,
) -> Result<HookDisableResult, String> {
    disable_problematic_hook_in(hook_path, backup_root)
}

/// Core SHA-256 environment pinning helper (shared by Tauri IPC and E2E tests).
pub async fn pin_agent_environment_in(
    state: &AppState,
    home_dir: &Path,
    project_dir: Option<&Path>,
    now_secs: u64,
) -> Result<PinEnvironmentResult, String> {
    let home = home_dir.to_path_buf();
    let explicit = project_dir.map(Path::to_path_buf);
    let proj_dirs = tokio::task::spawn_blocking(move || {
        resolve_hygiene_project_dirs(&home, explicit.as_deref())
    })
    .await
    .map_err(|e| cmd_task_err("Resolve hygiene projects", e))?;

    pin_agent_configs_in(state, home_dir, &proj_dirs, now_secs).await
}

/// Read-only scan of hooks, `.claude/settings*.json`, hidden Unicode in AI rules/md,
/// and Pro SHA-256 config pin verification (`MCPoison`).
#[tauri::command]
pub async fn scan_agent_hygiene(
    project_dir: Option<String>,
    app: tauri::AppHandle,
    state: tauri::State<'_, AppContext>,
    guard: tauri::State<'_, Arc<proxy::NetworkGuard>>,
) -> Result<AgentHygieneReport, String> {
    let home_dir =
        get_home_dir().ok_or_else(|| cmd_err("APP_DIR_NOT_FOUND", "Домашняя папка не найдена."))?;
    let proj = normalize_opt_dir(project_dir);
    let gateway_port = app
        .try_state::<proxy::ProxyManager>()
        .map(|pm| pm.server.bound_addr.port())
        .unwrap_or(0);
    scan_agent_hygiene_with_env(
        &state,
        Some(guard.inner()),
        &home_dir,
        proj.as_deref(),
        gateway_port,
        current_timestamp(),
    )
    .await
}

fn resolve_home_and_backup(
    app: &tauri::AppHandle,
    state: &AppState,
) -> Result<(PathBuf, PathBuf), String> {
    let home_dir =
        get_home_dir().ok_or_else(|| cmd_err("APP_DIR_NOT_FOUND", "Домашняя папка не найдена."))?;
    let backup_root = resolve_backup_root(app, state, &home_dir);
    Ok((home_dir, backup_root))
}

/// Explicitly backs up and renames a problematic hook script to `<name>.disabled`.
#[tauri::command]
pub async fn disable_agent_hook(
    hook_path: String,
    app: tauri::AppHandle,
    state: tauri::State<'_, AppContext>,
) -> Result<HookDisableResult, String> {
    let clean = hook_path.trim().to_string();
    if clean.is_empty() {
        return Err(cmd_err(
            "APP_DIR_NOT_FOUND",
            "Укажите путь к файлу скрипта для отключения.",
        ));
    }
    let (_, backup_root) = resolve_home_and_backup(&app, &state)?;
    let target = PathBuf::from(clean);
    let res = tokio::task::spawn_blocking(move || disable_agent_hook_in(&target, &backup_root))
        .await
        .map_err(|e| cmd_task_err("Disable agent hook", e))?
        .map_err(|e| cmd_err("OS_PERMISSION_DENIED", e))?;
    let _ = app.emit("agent-hygiene://changed", &());
    Ok(res)
}

/// Safely disables `enableAllProjectMcpServers` in `.claude/settings*.json` with a `0600` backup.
#[tauri::command]
pub async fn fix_enable_all_mcp(
    settings_path: String,
    app: tauri::AppHandle,
    state: tauri::State<'_, AppContext>,
) -> Result<HygieneFixResult, String> {
    let clean = settings_path.trim().to_string();
    if clean.is_empty() {
        return Err(cmd_err(
            "APP_DIR_NOT_FOUND",
            "Укажите путь к файлу настроек.",
        ));
    }
    let (_, backup_root) = resolve_home_and_backup(&app, &state)?;
    let target = PathBuf::from(clean);
    let res = tokio::task::spawn_blocking(move || fix_enable_all_mcp_in(&target, &backup_root))
        .await
        .map_err(|e| cmd_task_err("Fix enableAllProjectMcpServers", e))?
        .map_err(|e| cmd_err("OS_PERMISSION_DENIED", e))?;
    let _ = app.emit("agent-hygiene://changed", &());
    Ok(res)
}

/// Removes hidden dangerous Unicode characters from a rule/settings file after `0600` backup.
#[tauri::command]
pub async fn clean_unicode_file(
    file_path: String,
    app: tauri::AppHandle,
    state: tauri::State<'_, AppContext>,
) -> Result<HygieneFixResult, String> {
    let clean = file_path.trim().to_string();
    if clean.is_empty() {
        return Err(cmd_err(
            "APP_DIR_NOT_FOUND",
            "Укажите путь к файлу для очистки.",
        ));
    }
    let (_, backup_root) = resolve_home_and_backup(&app, &state)?;
    let target = PathBuf::from(clean);
    let res = tokio::task::spawn_blocking(move || clean_unicode_file_in(&target, &backup_root))
        .await
        .map_err(|e| cmd_task_err("Clean hidden Unicode", e))?
        .map_err(|e| cmd_err("OS_PERMISSION_DENIED", e))?;
    let _ = app.emit("agent-hygiene://changed", &());
    Ok(res)
}

/// Safely fixes all auto-remediable hygiene issues in one click with rollback backups.
#[tauri::command]
pub async fn fix_all_agent_hygiene(
    project_dir: Option<String>,
    app: tauri::AppHandle,
    state: tauri::State<'_, AppContext>,
) -> Result<HygieneFixAllResult, String> {
    let (home_dir, backup_root) = resolve_home_and_backup(&app, &state)?;
    let proj = normalize_opt_dir(project_dir);
    let res = tokio::task::spawn_blocking(move || {
        fix_all_agent_hygiene_in(&home_dir, proj.as_deref(), &backup_root)
    })
    .await
    .map_err(|e| cmd_task_err("Fix all agent hygiene", e))?
    .map_err(|e| cmd_err("OS_PERMISSION_DENIED", e))?;
    let _ = app.emit("agent-hygiene://changed", &());
    Ok(res)
}

/// Restores an exact byte-for-byte copy from a previous 1-click hygiene backup.
#[tauri::command]
pub async fn restore_agent_hygiene_backup(
    backup_id: String,
    app: tauri::AppHandle,
    state: tauri::State<'_, AppContext>,
) -> Result<HygieneRestoreResult, String> {
    let (_, backup_root) = resolve_home_and_backup(&app, &state)?;
    let res = tokio::task::spawn_blocking(move || {
        restore_agent_hygiene_backup_in(&backup_id, &backup_root)
    })
    .await
    .map_err(|e| cmd_task_err("Restore hygiene backup", e))?
    .map_err(|e| cmd_err("OS_PERMISSION_DENIED", e))?;
    let _ = app.emit("agent-hygiene://changed", &());
    Ok(res)
}

/// Pins SHA-256 hashes of `mcp.json`, `.mcp.json`, and `.claude/settings.json` (Pro-only).
#[tauri::command]
pub async fn pin_agent_environment(
    project_dir: Option<String>,
    app: tauri::AppHandle,
    state: tauri::State<'_, AppContext>,
) -> Result<PinEnvironmentResult, String> {
    let home_dir =
        get_home_dir().ok_or_else(|| cmd_err("APP_DIR_NOT_FOUND", "Домашняя папка не найдена."))?;
    let proj = normalize_opt_dir(project_dir);
    let res = pin_agent_environment_in(&state, &home_dir, proj.as_deref(), current_timestamp())
        .await
        .map_err(|e| {
            if e.starts_with("ZASTAVA_PRO_REQUIRED") {
                cmd_err("ZASTAVA_PRO_REQUIRED", e)
            } else {
                cmd_err("OS_PERMISSION_DENIED", e)
            }
        })?;
    let _ = app.emit("agent-hygiene://changed", &());
    Ok(res)
}
