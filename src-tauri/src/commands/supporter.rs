//! Layer 3 Tauri commands for Supporter offline key activation, SafePresetV1 preview,
//! and v2 catalog manifest retrieval.

use super::AppContext;
use crate::auditor::Auditor;
use crate::auditor::catalog_manifest::load_catalog_manifest;
use crate::auditor::network::current_timestamp;
use crate::core::catalog_manifest::CatalogManifestV2;
use crate::core::preset::{SafePresetV1, parse_preset_deep_link};
use crate::licensing::{
    SUPPORTER_ED25519_PUBLIC_KEY, SupporterVerifyError, verify_supporter_deep_link_with_pubkey,
};
use crate::state::{ActivePresetState, CliMode, SupporterState};
use serde::{Deserialize, Serialize};
use tauri::{Emitter, Manager};

/// Summary returned after validating and applying a `SafePresetV1` deep link to `AppState`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct AppliedPresetSummary {
    pub name: String,
    pub preferred_country: Option<String>,
    pub ai_domains_only: Option<bool>,
    pub applied_fields: Vec<String>,
}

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

/// Validates a `zastava://preset/...` deep link via Layer 0 whitelist, persists supported
/// preset preferences in `AppState`, and returns an [`AppliedPresetSummary`].
pub async fn apply_preset_deep_link_in(
    state: &AppContext,
    raw_url: &str,
) -> Result<AppliedPresetSummary, String> {
    let preset = parse_preset_deep_link(raw_url).map_err(|e| e.to_string())?;
    let now_unix = i64::try_from(current_timestamp()).unwrap_or(i64::MAX);

    let mut applied_fields = vec!["name".to_string()];
    if preset.label.is_some() {
        applied_fields.push("label".to_string());
    }
    if preset.preferred_country.is_some() {
        applied_fields.push("preferred_country".to_string());
    }
    if preset.ai_domains_only.is_some() {
        applied_fields.push("ai_domains_only".to_string());
    }
    if preset.sandbox_profile_hint.is_some() {
        applied_fields.push("sandbox_profile_hint".to_string());
    }

    {
        let mut w = state.write().await;
        if let Some(ai_only) = preset.ai_domains_only {
            w.cli_mode = if ai_only {
                CliMode::AiOnly
            } else {
                CliMode::GlobalTerminal
            };
        }
        w.v33.active_preset = Some(ActivePresetState {
            name: preset.name.clone(),
            label: preset.label.clone(),
            preferred_country: preset.preferred_country.clone(),
            ai_domains_only: preset.ai_domains_only,
            sandbox_profile_hint: preset.sandbox_profile_hint.clone(),
            applied_at: now_unix,
        });
    }
    state.save_async().await.map_err(|e| e.to_string())?;

    Ok(AppliedPresetSummary {
        name: preset.name,
        preferred_country: preset.preferred_country,
        ai_domains_only: preset.ai_domains_only,
        applied_fields,
    })
}

/// Validates and applies a `zastava://preset/<base64url_json>` deep link to persistent state.
#[tauri::command]
pub async fn apply_preset_deep_link(
    app: tauri::AppHandle,
    raw_url: String,
) -> Result<AppliedPresetSummary, String> {
    let state = app.state::<AppContext>();
    let summary = apply_preset_deep_link_in(&state, &raw_url).await?;
    if let Some(ai_only) = summary.ai_domains_only {
        let mode = if ai_only {
            CliMode::AiOnly
        } else {
            CliMode::GlobalTerminal
        };
        let tz = state.effective_sync_tz().await;
        let _ = crate::sysproxy::apply_cli_settings(mode, tz.as_deref());
        if let Some(auditor) = app.try_state::<Auditor>() {
            auditor.resolver.check_cache().os.clear().await;
        }
    }
    let _ = app.emit("preset://applied", &summary);
    Ok(summary)
}

/// Returns the current verified cached `CatalogManifestV2` or the embedded offline fallback.
#[tauri::command]
pub async fn get_catalog_manifest(app: tauri::AppHandle) -> Result<CatalogManifestV2, String> {
    let data_dir = app.path().app_data_dir().ok();
    Ok(load_catalog_manifest(data_dir.as_deref()))
}
