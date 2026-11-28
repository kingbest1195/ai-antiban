//! Tauri commands for AI Rhythm (`ai_dna_stats.json`) and v3.3 state preferences.

use super::AppContext;
use crate::state::{AiDnaStore, AiRhythmSummary, V33State};

#[tauri::command]
pub async fn get_ai_rhythm_stats(
    window_days: Option<u32>,
    ai_dna: tauri::State<'_, AiDnaStore>,
) -> Result<AiRhythmSummary, String> {
    let days = window_days.unwrap_or(7).max(1);
    Ok(ai_dna.build_summary(days))
}

#[tauri::command]
pub async fn get_v33_state(state: tauri::State<'_, AppContext>) -> Result<V33State, String> {
    Ok(state.get_data().await.v33)
}

#[tauri::command]
pub async fn set_ai_dna_hide_vpn(
    hide: bool,
    state: tauri::State<'_, AppContext>,
) -> Result<V33State, String> {
    let updated = {
        let mut w = state.write().await;
        w.v33.ai_dna_hide_vpn = hide;
        w.v33.clone()
    };
    state.save_async().await.map_err(|e| e.to_string())?;
    Ok(updated)
}

#[tauri::command]
pub async fn dismiss_star_prompt(
    state: tauri::State<'_, AppContext>,
) -> Result<V33State, String> {
    let updated = {
        let mut w = state.write().await;
        w.v33.star_prompt_dismissed = true;
        w.v33.clone()
    };
    state.save_async().await.map_err(|e| e.to_string())?;
    Ok(updated)
}
