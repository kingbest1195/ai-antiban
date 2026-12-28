//! Layer 3 Tauri commands for signed remote `client_signals_v1.json`.

use std::sync::atomic::{AtomicU64, Ordering};

use chrono::Utc;
use serde::{Deserialize, Serialize};
use tauri::{Emitter, Manager};

use super::AppContext;
use crate::auditor::client_signals::{
    apply_dev_overrides, is_ios_pair_forced, load_client_signals, refresh_client_signals_bg,
};
use crate::auditor::network::current_timestamp;
use crate::core::client_signals::{ClientSignalsV1, ResetWaveNotice};

/// Event emitted to the frontend whenever `client_signals_v1.json` is refreshed.
pub const CLIENT_SIGNALS_UPDATED_EVENT: &str = "signals://updated";
const REFRESH_RATE_LIMIT_SECS: u64 = 30;
static LAST_MANUAL_REFRESH_SECS: AtomicU64 = AtomicU64::new(0);

/// UI payload returned by `get_client_signals` and `refresh_client_signals`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ClientSignalsResponse {
    pub signals: ClientSignalsV1,
    pub ios_pair_forced: bool,
    pub ios_launch_notice_dismissed: bool,
    pub active_reset_waves: Vec<ResetWaveNotice>,
}

async fn build_response(
    state: &AppContext,
    mut signals: ClientSignalsV1,
) -> ClientSignalsResponse {
    let ios_pair_forced = is_ios_pair_forced();
    apply_dev_overrides(&mut signals);
    let active_reset_waves = signals.active_reset_waves(Utc::now());
    let ios_launch_notice_dismissed = state.is_ios_launch_notice_dismissed().await;
    ClientSignalsResponse {
        signals,
        ios_pair_forced,
        ios_launch_notice_dismissed,
        active_reset_waves,
    }
}

fn try_acquire_refresh_slot(now_secs: u64) -> bool {
    let last = LAST_MANUAL_REFRESH_SECS.load(Ordering::Relaxed);
    if last != 0 && now_secs.saturating_sub(last) < REFRESH_RATE_LIMIT_SECS {
        return false;
    }
    LAST_MANUAL_REFRESH_SECS
        .compare_exchange(last, now_secs, Ordering::SeqCst, Ordering::Relaxed)
        .is_ok()
}

/// Returns cached verified `ClientSignalsV1` (or offline fallback) with dev overrides applied.
#[tauri::command]
pub async fn get_client_signals(
    app: tauri::AppHandle,
    state: tauri::State<'_, AppContext>,
) -> Result<ClientSignalsResponse, String> {
    let data_dir = app.path().app_data_dir().ok();
    let signals = load_client_signals(data_dir.as_deref());
    Ok(build_response(&state, signals).await)
}

/// Rate-limited (30s) refresh of `client_signals_v1.json`; emits `signals://updated` when refreshed.
#[tauri::command]
pub async fn refresh_client_signals(
    app: tauri::AppHandle,
    state: tauri::State<'_, AppContext>,
) -> Result<ClientSignalsResponse, String> {
    let data_dir = app.path().app_data_dir().ok();
    let now_secs = current_timestamp();
    if try_acquire_refresh_slot(now_secs)
        && let Some(updated) = refresh_client_signals_bg(data_dir.as_deref()).await
    {
        let mut emit_payload = updated.clone();
        apply_dev_overrides(&mut emit_payload);
        let _ = app.emit(CLIENT_SIGNALS_UPDATED_EVENT, &emit_payload);
        return Ok(build_response(&state, updated).await);
    }
    let signals = load_client_signals(data_dir.as_deref());
    Ok(build_response(&state, signals).await)
}

/// Persists `v51.ios_launch_notice_dismissed = true`.
#[tauri::command]
pub async fn dismiss_ios_launch_notice(
    state: tauri::State<'_, AppContext>,
) -> Result<(), String> {
    state
        .set_ios_launch_notice_dismissed(true)
        .await
        .map_err(|e| e.to_string())
}
