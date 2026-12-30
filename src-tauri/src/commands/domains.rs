//! Custom AI domain list and optional GitHub / X OAuth PAC routing commands.

use crate::{proxy, state};
use tauri::{Emitter, Manager};

async fn apply_oauth_pac_toggle(app: &tauri::AppHandle) {
    if let Some(pm) = app.try_state::<proxy::ProxyManager>() {
        pm.coverage.invalidate_facts();
        let _ = pm.server.build_pac_script().await;
    }
    if crate::sysproxy::SysProxy::is_active() {
        tokio::task::spawn_blocking(|| {
            let _ = crate::sysproxy::refresh_if_services_changed();
            crate::sysproxy::reconcile_browser_pac_prefs(None);
        });
    }
    super::tunnel::reload_running_tunnel_if_active(app).await;
    let _ = app.emit("network://changed", &());
}

#[tauri::command]
pub async fn get_custom_ai_domains_cmd(
    state: tauri::State<'_, state::AppState>,
) -> Result<Vec<String>, String> {
    Ok(state.get_custom_ai_domains().await)
}

#[tauri::command]
pub async fn add_custom_ai_domain_cmd(
    domain: String,
    app: tauri::AppHandle,
    state: tauri::State<'_, state::AppState>,
) -> Result<Vec<String>, String> {
    let updated = state
        .add_custom_ai_domain(domain)
        .await
        .map_err(|e| e.to_string())?;
    apply_oauth_pac_toggle(&app).await;
    Ok(updated)
}

#[tauri::command]
pub async fn remove_custom_ai_domain_cmd(
    domain: String,
    app: tauri::AppHandle,
    state: tauri::State<'_, state::AppState>,
) -> Result<Vec<String>, String> {
    let updated = state
        .remove_custom_ai_domain(&domain)
        .await
        .map_err(|e| e.to_string())?;
    apply_oauth_pac_toggle(&app).await;
    Ok(updated)
}

#[tauri::command]
pub async fn get_proxy_github_oauth(
    state: tauri::State<'_, state::AppState>,
) -> Result<bool, String> {
    Ok(state.is_proxy_github_oauth().await)
}

#[tauri::command]
pub async fn set_proxy_github_oauth(
    enabled: bool,
    app: tauri::AppHandle,
    state: tauri::State<'_, state::AppState>,
) -> Result<bool, String> {
    state
        .set_proxy_github_oauth(enabled)
        .await
        .map_err(|e| e.to_string())?;
    apply_oauth_pac_toggle(&app).await;
    Ok(enabled)
}

#[tauri::command]
pub async fn get_proxy_x_oauth(state: tauri::State<'_, state::AppState>) -> Result<bool, String> {
    Ok(state.is_proxy_x_oauth().await)
}

#[tauri::command]
pub async fn set_proxy_x_oauth(
    enabled: bool,
    app: tauri::AppHandle,
    state: tauri::State<'_, state::AppState>,
) -> Result<bool, String> {
    state
        .set_proxy_x_oauth(enabled)
        .await
        .map_err(|e| e.to_string())?;
    apply_oauth_pac_toggle(&app).await;
    Ok(enabled)
}

#[tauri::command]
pub async fn get_proxy_perplexity(
    state: tauri::State<'_, state::AppState>,
) -> Result<bool, String> {
    Ok(state.is_proxy_perplexity().await)
}

#[tauri::command]
pub async fn set_proxy_perplexity(
    enabled: bool,
    app: tauri::AppHandle,
    state: tauri::State<'_, state::AppState>,
) -> Result<bool, String> {
    state
        .set_proxy_perplexity(enabled)
        .await
        .map_err(|e| e.to_string())?;
    apply_oauth_pac_toggle(&app).await;
    Ok(enabled)
}

#[tauri::command]
pub async fn get_creator_preset_enabled(
    state: tauri::State<'_, state::AppState>,
) -> Result<bool, String> {
    Ok(state.is_creator_preset_enabled().await)
}

#[tauri::command]
pub async fn set_creator_preset_enabled(
    enabled: bool,
    app: tauri::AppHandle,
    state: tauri::State<'_, state::AppState>,
) -> Result<bool, String> {
    state
        .set_creator_preset_enabled(enabled)
        .await
        .map_err(|e| e.to_string())?;
    apply_oauth_pac_toggle(&app).await;
    Ok(enabled)
}
