//! Tauri IPC commands for AI Quota & Account Cockpit (`F2`).

use std::path::{Path, PathBuf};
use std::sync::Arc;

use serde::{Deserialize, Serialize};
use tauri::{Emitter, Manager};

use super::AppContext;
use super::clean_room::select_clean_profile_in;
use super::error_fmt::{cmd_err, cmd_task_err};
use crate::auditor::network::current_timestamp;
use crate::auditor::quota_cockpit::secret_store::{
    load_quota_secret, mask_key_hint, remove_quota_secret, save_quota_secret,
};
pub use crate::auditor::quota_cockpit::snapshot::{
    QuotaCockpitEnv, collect_quota_cockpit_snapshot_with_env as get_quota_cockpit_snapshot_with_env,
};
use crate::auditor::quota_cockpit::{
    QuotaApiKeyStatusView, QuotaApiProvider, QuotaCockpitSnapshot, resolve_home_dir,
};
use crate::bunker::project_discover::discover_teleport_projects;
use crate::bunker::project_drop::BidirectionalTeleportResult;
use crate::bunker::teleport::run_bidirectional_context_teleport_in;
use crate::core::context_teleport_agents::ContextDirection;
use crate::licensing::resolve_pro_access_from_state;
use crate::proxy;
use crate::state::{AppState, CleanProfileStatus, OptInProviderKeyRef};

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct ReserveRunwayResult {
    pub switched_room_id: String,
    pub switched_room_label: String,
    pub teleport_result: Option<BidirectionalTeleportResult>,
}

fn resolve_secret_dir_opt(app: &tauri::AppHandle, state: &AppState) -> Option<PathBuf> {
    app.path()
        .app_data_dir()
        .ok()
        .or_else(|| state.storage_dir())
}

#[tauri::command]
pub async fn get_quota_cockpit_snapshot(
    include_network: bool,
    app: tauri::AppHandle,
    state: tauri::State<'_, AppContext>,
    guard: tauri::State<'_, Arc<proxy::NetworkGuard>>,
) -> Result<QuotaCockpitSnapshot, String> {
    let secret_dir = resolve_secret_dir_opt(&app, &state);
    let port = app
        .try_state::<proxy::ProxyManager>()
        .map(|pm| pm.server.bound_addr.port())
        .unwrap_or(0);
    let env = QuotaCockpitEnv::from_system(secret_dir, port)?;
    get_quota_cockpit_snapshot_with_env(&state, Some(guard.inner()), include_network, &env).await
}

pub async fn save_quota_api_key_in(
    state: &AppState,
    secret_dir: &Path,
    provider_raw: &str,
    api_key: &str,
    now_secs: u64,
) -> Result<QuotaApiKeyStatusView, String> {
    let provider = QuotaApiProvider::parse(provider_raw)?;
    let hint = mask_key_hint(api_key);
    let dir_owned = secret_dir.to_path_buf();
    let key_owned = api_key.to_string();
    tokio::task::spawn_blocking(move || save_quota_secret(&dir_owned, provider, &key_owned))
        .await
        .map_err(|e| cmd_task_err("Save quota secret", e))??;

    let ref_entry = OptInProviderKeyRef {
        enabled: true,
        secret_id: Some(provider.secret_id().to_string()),
        key_hint: Some(hint.clone()),
        updated_at: Some(now_secs),
    };
    {
        let mut w = state.write().await;
        match provider {
            QuotaApiProvider::Deepseek => w.v43.quota_api_keys.deepseek = ref_entry,
            QuotaApiProvider::Openrouter => w.v43.quota_api_keys.openrouter = ref_entry,
        }
    }
    state.save_async().await.map_err(|e| e.to_string())?;
    Ok(QuotaApiKeyStatusView {
        provider: provider.as_str().to_string(),
        configured: true,
        key_hint: Some(hint),
        updated_at: Some(now_secs),
    })
}

#[tauri::command]
pub async fn save_quota_api_key(
    provider: String,
    api_key: String,
    app: tauri::AppHandle,
    state: tauri::State<'_, AppContext>,
) -> Result<QuotaApiKeyStatusView, String> {
    let dir = resolve_secret_dir_opt(&app, &state)
        .ok_or_else(|| cmd_err("APP_DIR_NOT_FOUND", "Папка данных приложения недоступна."))?;
    let res = save_quota_api_key_in(&state, &dir, &provider, &api_key, current_timestamp()).await?;
    let _ = app.emit("quota-cockpit://changed", &());
    Ok(res)
}

pub async fn remove_quota_api_key_in(
    state: &AppState,
    secret_dir: &Path,
    provider_raw: &str,
) -> Result<QuotaApiKeyStatusView, String> {
    let provider = QuotaApiProvider::parse(provider_raw)?;
    let dir_owned = secret_dir.to_path_buf();
    tokio::task::spawn_blocking(move || remove_quota_secret(&dir_owned, provider))
        .await
        .map_err(|e| cmd_task_err("Remove quota secret", e))??;

    {
        let mut w = state.write().await;
        match provider {
            QuotaApiProvider::Deepseek => {
                w.v43.quota_api_keys.deepseek = OptInProviderKeyRef::default();
                w.v43.quota_cockpit_cache.deepseek = None;
            }
            QuotaApiProvider::Openrouter => {
                w.v43.quota_api_keys.openrouter = OptInProviderKeyRef::default();
                w.v43.quota_cockpit_cache.openrouter = None;
            }
        }
    }
    state.save_async().await.map_err(|e| e.to_string())?;
    Ok(QuotaApiKeyStatusView {
        provider: provider.as_str().to_string(),
        configured: false,
        key_hint: None,
        updated_at: None,
    })
}

#[tauri::command]
pub async fn remove_quota_api_key(
    provider: String,
    app: tauri::AppHandle,
    state: tauri::State<'_, AppContext>,
) -> Result<QuotaApiKeyStatusView, String> {
    let dir = resolve_secret_dir_opt(&app, &state)
        .ok_or_else(|| cmd_err("APP_DIR_NOT_FOUND", "Папка данных приложения недоступна."))?;
    let res = remove_quota_api_key_in(&state, &dir, &provider).await?;
    let _ = app.emit("quota-cockpit://changed", &());
    Ok(res)
}

pub async fn trigger_quota_reserve_runway_in(
    state: &AppState,
    home_dir: &Path,
    target_room_id: Option<&str>,
    run_teleport: bool,
    now_secs: u64,
) -> Result<ReserveRunwayResult, String> {
    let data = state.get_data().await;
    if !resolve_pro_access_from_state(&data.v43.pro_entitlement, now_secs).is_pro_allowed() {
        return Err(
            "ZASTAVA_PRO_REQUIRED: «Запасной аэродром» доступен только в Zastava Pro.".to_string(),
        );
    }

    let current_id = data.clean_room.active_profile_id.as_deref();
    let target = if let Some(explicit) = target_room_id.map(str::trim).filter(|s| !s.is_empty()) {
        data.clean_room
            .profiles
            .iter()
            .find(|p| p.id == explicit)
            .cloned()
            .ok_or_else(|| format!("Резервная чистая комната «{explicit}» не найдена."))?
    } else {
        data.clean_room
            .profiles
            .iter()
            .find(|p| {
                Some(p.id.as_str()) != current_id
                    && matches!(p.status, CleanProfileStatus::Ready)
            })
            .or_else(|| {
                data.clean_room.profiles.iter().find(|p| {
                    Some(p.id.as_str()) != current_id
                        && !matches!(p.status, CleanProfileStatus::Tainted)
                })
            })
            .cloned()
            .ok_or_else(|| {
                "Нет свободной резервной «Чистой комнаты». Создайте второй чистый профиль в разделе «Чистые комнаты».".to_string()
            })?
    };

    select_clean_profile_in(&target.id, state).await?;

    let teleport_result = if run_teleport {
        let home = home_dir.to_path_buf();
        tokio::task::spawn_blocking(move || {
            let discovered = discover_teleport_projects(&home);
            let proj_path = discovered.first().map(|p| PathBuf::from(&p.path));
            let res = run_bidirectional_context_teleport_in(
                &home,
                proj_path.as_deref(),
                ContextDirection::ClaudeToAgents,
                proj_path.is_some(),
                Some(proj_path.is_none()),
            );
            match res {
                Ok(ok) => Ok(Some(ok)),
                Err(_) => match run_bidirectional_context_teleport_in(
                    &home,
                    proj_path.as_deref(),
                    ContextDirection::AgentsToClaude,
                    proj_path.is_some(),
                    Some(proj_path.is_none()),
                ) {
                    Ok(ok) => Ok(Some(ok)),
                    Err(_) => Ok::<Option<BidirectionalTeleportResult>, String>(None),
                },
            }
        })
        .await
        .map_err(|e| cmd_task_err("Reserve runway teleport", e))??
    } else {
        None
    };

    Ok(ReserveRunwayResult {
        switched_room_id: target.id,
        switched_room_label: target.label,
        teleport_result,
    })
}

#[tauri::command]
pub async fn trigger_quota_reserve_runway(
    target_room_id: Option<String>,
    run_teleport: bool,
    app: tauri::AppHandle,
    state: tauri::State<'_, AppContext>,
) -> Result<ReserveRunwayResult, String> {
    let home_dir = resolve_home_dir()
        .ok_or_else(|| cmd_err("APP_DIR_NOT_FOUND", "Домашняя папка не найдена."))?;
    let res = trigger_quota_reserve_runway_in(
        &state,
        &home_dir,
        target_room_id.as_deref(),
        run_teleport,
        current_timestamp(),
    )
    .await?;
    let _ = app.emit("clean-room://changed", &());
    let _ = app.emit("tray://state-changed", &());
    Ok(res)
}

pub fn has_stored_quota_secret(secret_dir: &Path, provider: QuotaApiProvider) -> bool {
    load_quota_secret(secret_dir, provider).is_some()
}
