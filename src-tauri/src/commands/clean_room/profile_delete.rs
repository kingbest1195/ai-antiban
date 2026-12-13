//! Clean Room profile deletion command and state cleanup helper.

use std::path::Path;

use super::super::AppContext;
use super::resolve_data_dir;
use crate::auditor::network::current_timestamp;
use crate::clean_room::browser_sandbox::{
    SandboxProcessRegistry, clean_profile_dir, terminate_sandbox_for_profile,
};
use crate::clean_room::{CleanProfileId, CleanRoomState};
use crate::proxy::ProxyManager;

pub async fn delete_clean_profile_in(
    profile_id: &str,
    taint_exit_ip: Option<bool>,
    data_dir: Option<&Path>,
    state: &AppContext,
    proxy_mgr: &ProxyManager,
    sandbox_registry: &SandboxProcessRegistry,
) -> Result<CleanRoomState, String> {
    let id = CleanProfileId::parse(profile_id)?;
    let now = current_timestamp();
    let should_taint = taint_exit_ip == Some(true);
    let new_state = {
        let mut w = state.write().await;
        let Some(pos) = w
            .clean_room
            .profiles
            .iter()
            .position(|p| p.id == id.as_str())
        else {
            return Err(format!(
                "Профиль «Чистой комнаты» не найден: {}",
                id.as_str()
            ));
        };
        let removed = w.clean_room.profiles.remove(pos);
        if should_taint && let Some(ip) = removed.last_exit_ip {
            w.clean_room.tainted_ips.insert(ip, now);
        }
        if w.clean_room.active_profile_id.as_deref() == Some(id.as_str()) {
            w.clean_room.active_profile_id = None;
        }
        w.clean_room.clone()
    };

    proxy_mgr.stop_profile_alias(id.as_str()).await;
    if let Some(dir_root) = data_dir {
        let dir = clean_profile_dir(dir_root, &id);
        terminate_sandbox_for_profile(sandbox_registry, &dir, id.as_str());
        if dir.exists() {
            let _ = std::fs::remove_dir_all(&dir);
        }
    } else {
        terminate_sandbox_for_profile(sandbox_registry, Path::new(""), id.as_str());
    }
    state.save_async().await.map_err(|e| e.to_string())?;
    Ok(new_state)
}

#[tauri::command]
pub async fn delete_clean_profile(
    profile_id: String,
    taint_exit_ip: Option<bool>,
    app: tauri::AppHandle,
    state: tauri::State<'_, AppContext>,
    proxy_mgr: tauri::State<'_, ProxyManager>,
    sandbox_registry: tauri::State<'_, SandboxProcessRegistry>,
) -> Result<CleanRoomState, String> {
    let data_dir = resolve_data_dir(&app).ok();
    delete_clean_profile_in(
        &profile_id,
        taint_exit_ip,
        data_dir.as_deref(),
        &state,
        &proxy_mgr,
        &sandbox_registry,
    )
    .await
}
