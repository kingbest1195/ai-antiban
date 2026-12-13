//! Layer 3 Tauri IPC commands for opt-in `GuardBridge` (Telegram notifications & remote control).

use std::sync::Arc;

use tauri::{Emitter, Manager};

use super::AppContext;
use crate::guard_bridge::{
    GuardBridgeRuntime, GuardBridgeStatus, disconnect, pair_with_code, status_from_state,
};

#[tauri::command]
pub async fn get_guard_bridge_status(
    state: tauri::State<'_, AppContext>,
) -> Result<GuardBridgeStatus, String> {
    let data = state.get_data().await;
    Ok(status_from_state(&data))
}

#[tauri::command]
pub async fn pair_guard_bridge(
    code: String,
    device_label: Option<String>,
    app: tauri::AppHandle,
    state: tauri::State<'_, AppContext>,
) -> Result<GuardBridgeStatus, String> {
    let gateway_port = app
        .try_state::<crate::proxy::ProxyManager>()
        .map(|pm| pm.server.bound_addr.port())
        .unwrap_or(0);
    let status = pair_with_code(&state, &code, device_label.as_deref(), None, gateway_port).await?;
    if let Some(rt) = app.try_state::<Arc<GuardBridgeRuntime>>() {
        rt.sync_from_state().await;
    }
    let _ = app.emit("guard-bridge://changed", &status);
    let _ = app.emit("tray://state-changed", &());
    Ok(status)
}

#[tauri::command]
pub async fn disconnect_guard_bridge(
    app: tauri::AppHandle,
    state: tauri::State<'_, AppContext>,
) -> Result<GuardBridgeStatus, String> {
    let status = disconnect(&state).await?;
    if let Some(rt) = app.try_state::<Arc<GuardBridgeRuntime>>() {
        rt.sync_from_state().await;
    }
    let _ = app.emit("guard-bridge://changed", &status);
    let _ = app.emit("tray://state-changed", &());
    Ok(status)
}
