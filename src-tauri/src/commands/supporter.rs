//! Layer 3 Tauri commands for Supporter offline key activation, SafePresetV1 preview,
//! and v2 catalog manifest retrieval.

use super::AppContext;
use crate::auditor::catalog_manifest::load_catalog_manifest;
use crate::auditor::network::current_timestamp;
use crate::core::catalog_manifest::CatalogManifestV2;
use crate::core::preset::{SafePresetV1, parse_preset_deep_link};
use crate::licensing::{
    SUPPORTER_ED25519_PUBLIC_KEY, SupporterVerifyError, verify_supporter_deep_link_with_pubkey,
};
use crate::state::SupporterState;
use tauri::Manager;

fn format_supporter_verify_error(err: SupporterVerifyError) -> String {
    match err {
        SupporterVerifyError::PubkeyNotConfigured => {
            "PUBKEY_NOT_CONFIGURED: Ключ проверки «Стража Заставы» ещё не добавлен в эту сборку."
                .to_string()
        }
        SupporterVerifyError::InvalidSignature => {
            "Подпись ключа «Стража Заставы» недействительна.".to_string()
        }
        SupporterVerifyError::Parse(parse_err) => {
            format!("Некорректный формат ссылки Стража: {parse_err}")
        }
    }
}

/// Verifies an offline `zastava://supporter/...` URL against `pubkey`, persists `SupporterState`
/// in `state.v33.supporter`, and saves `state.json`.
pub async fn activate_supporter_key_with_pubkey(
    state: &AppContext,
    raw_url: &str,
    pubkey: &[u8; 32],
) -> Result<SupporterState, String> {
    let payload = verify_supporter_deep_link_with_pubkey(raw_url, pubkey)
        .map_err(format_supporter_verify_error)?;
    let now_unix = i64::try_from(current_timestamp()).unwrap_or(i64::MAX);
    let supporter = SupporterState {
        v: payload.v,
        kid: payload.kid,
        tier: payload.tier,
        goal_id: payload.goal_id,
        issued_at: payload.issued_at,
        activated_at: now_unix,
        nonce: payload.nonce,
        tg_hash: payload.tg_hash,
    };
    {
        let mut w = state.write().await;
        w.v33.supporter = Some(supporter.clone());
    }
    state.save_async().await.map_err(|e| e.to_string())?;
    Ok(supporter)
}

/// Clears `state.v33.supporter` and persists `state.json`.
pub async fn clear_supporter_key_in(state: &AppContext) -> Result<(), String> {
    {
        let mut w = state.write().await;
        w.v33.supporter = None;
    }
    state.save_async().await.map_err(|e| e.to_string())?;
    Ok(())
}

/// Activates an offline `zastava://supporter/...` key using the embedded production Ed25519 pubkey.
#[tauri::command]
pub async fn activate_supporter_key(
    app: tauri::AppHandle,
    raw_url: String,
) -> Result<SupporterState, String> {
    let state = app.state::<AppContext>();
    activate_supporter_key_with_pubkey(&state, &raw_url, &SUPPORTER_ED25519_PUBLIC_KEY).await
}

/// Removes the persisted Supporter status from `state.v33.supporter`.
#[tauri::command]
pub async fn clear_supporter_key(app: tauri::AppHandle) -> Result<(), String> {
    let state = app.state::<AppContext>();
    clear_supporter_key_in(&state).await
}

/// Parses and strictly validates a `zastava://preset/<base64url_json>` deep link for preview.
#[tauri::command]
pub async fn preview_preset_deep_link(raw_url: String) -> Result<SafePresetV1, String> {
    parse_preset_deep_link(&raw_url).map_err(|e| e.to_string())
}

/// Returns the current verified cached `CatalogManifestV2` or the embedded offline fallback.
#[tauri::command]
pub async fn get_catalog_manifest(app: tauri::AppHandle) -> Result<CatalogManifestV2, String> {
    let data_dir = app.path().app_data_dir().ok();
    Ok(load_catalog_manifest(data_dir.as_deref()))
}
