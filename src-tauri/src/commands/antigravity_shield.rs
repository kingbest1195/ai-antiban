//! Tauri commands for Antigravity Shield & 1-click bidirectional context teleport (§10.1).

use std::path::PathBuf;
use std::sync::Arc;

use tauri::Manager;

use super::AppContext;
use super::error_fmt::{cmd_err, cmd_task_err};
use crate::auditor::antigravity_cleaner::{
    AntigravityReanimateResult, reanimate_antigravity_with_backup_root,
};
use crate::auditor::antigravity_shield::{
    AntigravityBillingDiagnosis, AntigravityReanimatorReport, AntigravityShieldReport,
    apply_antigravity_full_preset, diagnose_google_400, evaluate_antigravity_reanimator,
    evaluate_antigravity_shield,
};
use crate::auditor::claude_exporter::get_home_dir;
use crate::bunker::project_discover::{
    DiscoveredProject, discover_teleport_projects, pick_project_folder,
};
use crate::bunker::project_drop::{
    BidirectionalTeleportResult, ProjectRestoreBackupResult, restore_project_drop_backup,
};
use crate::bunker::teleport::run_bidirectional_context_teleport_in;
use crate::core::context_teleport_agents::ContextDirection;
use crate::{auditor, proxy};

fn resolve_data_dir(app: &tauri::AppHandle) -> Result<PathBuf, String> {
    app.path().app_data_dir().map_err(|e| {
        cmd_err(
            "APP_DIR_NOT_FOUND",
            format!("Failed to resolve app data dir: {e}"),
        )
    })
}

#[tauri::command]
pub async fn get_antigravity_shield_status(
    app: tauri::AppHandle,
    state: tauri::State<'_, AppContext>,
    auditor: tauri::State<'_, auditor::Auditor>,
) -> Result<AntigravityShieldReport, String> {
    let data_dir = resolve_data_dir(&app)?;
    let (mut report, reanimator) = tokio::join!(
        evaluate_antigravity_shield(&auditor, &state, &data_dir),
        evaluate_antigravity_reanimator(&auditor, &state),
    );
    report.reanimator = Some(reanimator);
    Ok(report)
}

#[tauri::command]
pub async fn get_antigravity_reanimator_status(
    state: tauri::State<'_, AppContext>,
    auditor: tauri::State<'_, auditor::Auditor>,
) -> Result<AntigravityReanimatorReport, String> {
    Ok(evaluate_antigravity_reanimator(&auditor, &state).await)
}

#[tauri::command]
pub async fn reanimate_antigravity(
    app: tauri::AppHandle,
) -> Result<AntigravityReanimateResult, String> {
    let backup_root = app.path().app_data_dir().ok().map(|d| d.join("backups"));
    tokio::task::spawn_blocking(move || {
        reanimate_antigravity_with_backup_root(backup_root.as_deref())
    })
    .await
    .map_err(|e| cmd_task_err("Reanimate Antigravity", e))
}

#[tauri::command]
pub async fn apply_antigravity_full_preset_cmd(
    route_id: Option<String>,
    app: tauri::AppHandle,
    state: tauri::State<'_, AppContext>,
    auditor: tauri::State<'_, auditor::Auditor>,
    guard: tauri::State<'_, Arc<proxy::NetworkGuard>>,
) -> Result<AntigravityShieldReport, String> {
    let data_dir = resolve_data_dir(&app)?;
    apply_antigravity_full_preset(&state, &auditor, route_id.as_deref())
        .await
        .map_err(|e| cmd_err("KEY_CONFIG_INVALID", e))?;
    if !guard.is_manual_killswitch() && !state.is_manual_killswitch_saved().await {
        for p in ["antigravity", "gemini"] {
            let _ = state.unblock_provider(p).await;
            guard.sync_provider_route_change(p, true);
        }
        guard.open_routed_providers(&["antigravity", "gemini"]);
    }
    Ok(evaluate_antigravity_shield(&auditor, &state, &data_dir).await)
}

#[tauri::command]
pub async fn diagnose_antigravity_400_cmd(
    http_status: Option<u16>,
    app: tauri::AppHandle,
    state: tauri::State<'_, AppContext>,
    auditor: tauri::State<'_, auditor::Auditor>,
) -> Result<AntigravityBillingDiagnosis, String> {
    let data_dir = resolve_data_dir(&app)?;
    let report = evaluate_antigravity_shield(&auditor, &state, &data_dir).await;
    let tz_ok = report
        .vectors
        .iter()
        .find(|v| v.id == "os_tz_locale")
        .is_some_and(|v| {
            v.status == crate::auditor::antigravity_shield::AntigravityVectorStatus::Ok
        });
    Ok(diagnose_google_400(
        report.overall_ok,
        http_status,
        report.exit_country.as_deref(),
        tz_ok,
    ))
}

#[tauri::command]
pub async fn teleport_project_context(
    direction: ContextDirection,
    project_dir: Option<String>,
    write_to_project: Option<bool>,
    copy_only: Option<bool>,
) -> Result<BidirectionalTeleportResult, String> {
    let home_dir =
        get_home_dir().ok_or_else(|| cmd_err("APP_DIR_NOT_FOUND", "Домашняя папка не найдена."))?;
    let proj = project_dir
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .map(PathBuf::from);
    let do_write = write_to_project.unwrap_or(false);
    tokio::task::spawn_blocking(move || {
        run_bidirectional_context_teleport_in(
            &home_dir,
            proj.as_deref(),
            direction,
            do_write,
            copy_only,
        )
    })
    .await
    .map_err(|e| cmd_task_err("Bidirectional context teleport", e))?
    .map_err(|e| cmd_err("OS_PERMISSION_DENIED", e))
}

#[tauri::command]
pub async fn restore_project_context_backup(
    project_dir: String,
) -> Result<ProjectRestoreBackupResult, String> {
    let clean = project_dir.trim().to_string();
    if clean.is_empty() {
        return Err(cmd_err(
            "APP_DIR_NOT_FOUND",
            "Укажите папку проекта для отката.",
        ));
    }
    tokio::task::spawn_blocking(move || {
        restore_project_drop_backup(PathBuf::from(&clean).as_path())
    })
    .await
    .map_err(|e| cmd_task_err("Restore project backup", e))?
    .map_err(|e| cmd_err("OS_PERMISSION_DENIED", e))
}

#[tauri::command]
pub async fn discover_teleport_projects_cmd() -> Result<Vec<DiscoveredProject>, String> {
    let home_dir =
        get_home_dir().ok_or_else(|| cmd_err("APP_DIR_NOT_FOUND", "Домашняя папка не найдена."))?;
    tokio::task::spawn_blocking(move || discover_teleport_projects(&home_dir))
        .await
        .map_err(|e| cmd_task_err("Discover teleport projects", e))
}

#[tauri::command]
pub async fn pick_project_folder_cmd() -> Result<Option<String>, String> {
    tokio::task::spawn_blocking(pick_project_folder)
        .await
        .map_err(|e| cmd_task_err("Pick project folder", e))?
        .map_err(|e| cmd_err("OS_PERMISSION_DENIED", e))
}
