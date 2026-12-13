//! Tauri commands for 1-Click Pre-Flight Guard & Auto-Fix (§10.2).

use std::path::PathBuf;

use tauri::Manager;

use super::AppContext;
use super::error_fmt::{cmd_err, cmd_task_err};
use crate::auditor::preflight::{
    has_preflight_rollback, rollback_last_preflight as run_rollback,
    run_preflight_guard as run_guard,
};
use crate::core::preflight::{PreflightReport, PreflightRollbackResult, PreflightTargetAi};
use crate::diagnostics::survival::{
    SurvivalSummary, collect_survival_summary, record_preflight_survival,
};
use crate::state::AiDnaStore;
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
#[allow(clippy::too_many_arguments)]
pub async fn run_preflight_guard(
    target: Option<PreflightTargetAi>,
    auto_fix: Option<bool>,
    sync_os_tz: Option<bool>,
    app: tauri::AppHandle,
    state: tauri::State<'_, AppContext>,
    auditor: tauri::State<'_, auditor::Auditor>,
    proxy_manager: tauri::State<'_, proxy::ProxyManager>,
    ai_dna: tauri::State<'_, AiDnaStore>,
) -> Result<PreflightReport, String> {
    let data_dir = resolve_data_dir(&app)?;
    let pac_url = format!("http://{}/proxy.pac", proxy_manager.server.bound_addr);
    let target_ai = target.unwrap_or_default();
    let do_fix = auto_fix.unwrap_or(false);
    let do_tz = sync_os_tz.unwrap_or(do_fix);
    let report = run_guard(
        target_ai,
        do_fix,
        do_tz,
        Some(&pac_url),
        &data_dir,
        &state,
        &auditor,
    )
    .await;
    if report.auto_fix_applied {
        auditor.set_protection_flags(super::audit::read_runtime_protection_flags().await);
    }
    let _ = record_preflight_survival(&state, &auditor, &ai_dna, &report).await;
    Ok(report)
}

#[tauri::command]
pub async fn rollback_last_preflight(
    app: tauri::AppHandle,
    state: tauri::State<'_, AppContext>,
    auditor: tauri::State<'_, auditor::Auditor>,
) -> Result<PreflightRollbackResult, String> {
    let data_dir = resolve_data_dir(&app)?;
    let res = run_rollback(&data_dir, &state, &auditor)
        .await
        .map_err(|e| cmd_err("BACKGROUND_TASK_FAILED", e))?;
    auditor.set_protection_flags(super::audit::read_runtime_protection_flags().await);
    Ok(res)
}

#[tauri::command]
pub async fn get_preflight_rollback_available(app: tauri::AppHandle) -> Result<bool, String> {
    let data_dir = resolve_data_dir(&app)?;
    tokio::task::spawn_blocking(move || has_preflight_rollback(&data_dir))
        .await
        .map_err(|e| cmd_task_err("Preflight rollback status", e))
}

#[tauri::command]
pub async fn get_survival_summary(
    state: tauri::State<'_, AppContext>,
    auditor: tauri::State<'_, auditor::Auditor>,
    ai_dna: tauri::State<'_, AiDnaStore>,
) -> Result<SurvivalSummary, String> {
    Ok(collect_survival_summary(&state, &auditor, &ai_dna).await)
}
