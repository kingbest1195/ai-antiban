//! Layer 2 Ed25519 signature verification, anti-downgrade disk cache, dev overrides,
//! and 6-hour background sync for `client_signals_v1.json`.

#[cfg(test)]
#[path = "client_signals_tests.rs"]
mod tests;

use std::fs;
use std::path::{Path, PathBuf};
use std::time::Duration;

use base64::Engine as _;
use base64::engine::general_purpose::{STANDARD as B64_STD, URL_SAFE_NO_PAD as B64_URL};
use ring::signature::{ED25519, UnparsedPublicKey};

use crate::auditor::catalog_manifest::CATALOG_ED25519_PUBLIC_KEY;
use crate::core::client_signals::{
    ClientSignalsV1, ResetWaveNotice, SignedClientSignalsEnvelope, embedded_client_signals_v1,
    signing_payload_bytes, validate_signals_not_downgrade,
};
use crate::core::sanitize::write_private_file;

pub const CLIENT_SIGNALS_FILE_NAME: &str = "client_signals_v1.json";
pub const DEFAULT_CLIENT_SIGNALS_URL: &str = "https://zastava.site/rules/client_signals_v1.json";
pub const AI_SIGNALS_ENV_VAR: &str = "ZASTAVA_AI_SIGNALS_URL";
const CLIENT_SIGNALS_FETCH_TIMEOUT: Duration = Duration::from_secs(8);
const AI_SIGNALS_FETCH_TIMEOUT: Duration = Duration::from_secs(5);
const CLIENT_SIGNALS_MAX_BODY_BYTES: usize = 256 * 1024;
const AI_SIGNALS_MAX_BODY_BYTES: usize = 64 * 1024;
const CLIENT_SIGNALS_SYNC_INTERVAL: Duration = Duration::from_secs(6 * 3600);
const CLIENT_SIGNALS_INITIAL_DELAY: Duration = Duration::from_secs(30);
/// Default TTL for the optional unsigned `/api/ai-signals/v1` public status feed cache (30 minutes).
pub const AI_SIGNALS_CACHE_TTL: Duration = Duration::from_secs(30 * 60);

/// Returns `true` when the shared catalog Ed25519 public key is provisioned.
pub fn is_client_signals_pubkey_configured() -> bool {
    CATALOG_ED25519_PUBLIC_KEY != [0u8; 32]
}

/// Pure parser for `ZASTAVA_FORCE_IOS_PAIR` (`"1"` or `"true"`).
pub fn parse_force_ios_pair_value(val: Option<&str>) -> bool {
    val.map(str::trim)
        .is_some_and(|v| v == "1" || v.eq_ignore_ascii_case("true"))
}

/// Checks whether the dev/QA override `ZASTAVA_FORCE_IOS_PAIR` is enabled.
pub fn is_ios_pair_forced() -> bool {
    parse_force_ios_pair_value(std::env::var("ZASTAVA_FORCE_IOS_PAIR").ok().as_deref())
}

/// Applies the forced iOS pairing dev/QA override when `forced` is `true`.
pub fn apply_dev_overrides_with_flag(signals: &mut ClientSignalsV1, forced: bool) {
    if forced && !signals.ios_app.enabled {
        signals.ios_app.enabled = true;
        if signals.ios_app.bundle_id.trim().is_empty() {
            signals.ios_app.bundle_id = "io.zastava.ios".to_string();
        }
        if signals.ios_app.min_ios_version.trim().is_empty() {
            signals.ios_app.min_ios_version = "17.0".to_string();
        }
        if signals.ios_app.badge_ru.trim().is_empty() {
            signals.ios_app.badge_ru = "App Store".to_string();
        }
    }
}

/// Applies active environment dev/QA overrides to a loaded `ClientSignalsV1`.
pub fn apply_dev_overrides(signals: &mut ClientSignalsV1) {
    apply_dev_overrides_with_flag(signals, is_ios_pair_forced());
}

fn decode_ed25519_sig(sig_b64: &str) -> Result<[u8; 64], String> {
    let trimmed = sig_b64.trim();
    if trimmed.is_empty() {
        return Err("Отсутствует подпись Ed25519 сигналов v1.".to_string());
    }
    let bytes = B64_STD
        .decode(trimmed)
        .or_else(|_| B64_URL.decode(trimmed))
        .map_err(|_| "Некорректная подпись Ed25519 сигналов v1 (base64).".to_string())?;
    bytes
        .try_into()
        .map_err(|_| "Подпись Ed25519 сигналов v1 должна быть ровно 64 байта.".to_string())
}

/// Parses and verifies a raw `SignedClientSignalsEnvelope` JSON string against `pubkey`.
/// Verifies the Ed25519 signature over `b"zastava-signals-v1:" || payload_json.as_bytes()`
/// strictly BEFORE parsing `payload_json`. Fails closed on zero pubkey or bad signature.
pub fn verify_client_signals_envelope_with_key(
    raw: &str,
    pubkey: &[u8; 32],
) -> Result<ClientSignalsV1, String> {
    if *pubkey == [0u8; 32] {
        return Err("Публичный ключ сигналов v1 не настроен.".to_string());
    }
    if raw.len() > CLIENT_SIGNALS_MAX_BODY_BYTES {
        return Err(format!(
            "Пакет сигналов v1 превышает лимит ({} байт).",
            raw.len()
        ));
    }
    let envelope: SignedClientSignalsEnvelope =
        serde_json::from_str(raw).map_err(|e| format!("Некорректный конверт сигналов v1: {e}"))?;
    let sig = decode_ed25519_sig(&envelope.signature_ed25519_b64)?;
    let msg = signing_payload_bytes(&envelope.payload_json);
    UnparsedPublicKey::new(&ED25519, pubkey)
        .verify(&msg, &sig)
        .map_err(|_| "Подпись Ed25519 сигналов v1 не прошла проверку.".to_string())?;

    let signals: ClientSignalsV1 = serde_json::from_str(&envelope.payload_json)
        .map_err(|e| format!("Некорректный payload сигналов v1: {e}"))?;
    signals
        .validate_structure()
        .map_err(|e| format!("Некорректная структура сигналов v1: {e}"))?;
    Ok(signals)
}

/// Verifies a raw `SignedClientSignalsEnvelope` against [`CATALOG_ED25519_PUBLIC_KEY`].
pub fn verify_client_signals_envelope(raw: &str) -> Result<ClientSignalsV1, String> {
    verify_client_signals_envelope_with_key(raw, &CATALOG_ED25519_PUBLIC_KEY)
}

fn try_load_verified_signals(
    path: &Path,
    baseline: &ClientSignalsV1,
    pubkey: &[u8; 32],
) -> Option<ClientSignalsV1> {
    let raw = fs::read_to_string(path).ok()?;
    let verified = verify_client_signals_envelope_with_key(&raw, pubkey).ok()?;
    validate_signals_not_downgrade(&verified, baseline).ok()?;
    Some(verified)
}

/// Offline-first loader: verified `app_data_dir/client_signals_v1.json` -> embedded fallback.
pub fn load_client_signals_with_key(
    app_data_dir: Option<&Path>,
    pubkey: &[u8; 32],
) -> ClientSignalsV1 {
    let embedded = embedded_client_signals_v1();
    if *pubkey == [0u8; 32] {
        return embedded;
    }
    if let Some(dir) = app_data_dir
        && let Some(cached) =
            try_load_verified_signals(&dir.join(CLIENT_SIGNALS_FILE_NAME), &embedded, pubkey)
    {
        return cached;
    }
    embedded
}

/// Loads verified cached `ClientSignalsV1` or returns the embedded offline fallback.
pub fn load_client_signals(app_data_dir: Option<&Path>) -> ClientSignalsV1 {
    load_client_signals_with_key(app_data_dir, &CATALOG_ED25519_PUBLIC_KEY)
}

/// Verifies Ed25519 signature and anti-downgrade BEFORE writing `app_data_dir/client_signals_v1.json`.
pub fn save_verified_client_signals_with_key(
    app_data_dir: &Path,
    raw_json: &str,
    pubkey: &[u8; 32],
) -> Result<ClientSignalsV1, String> {
    let incoming = verify_client_signals_envelope_with_key(raw_json, pubkey)?;
    let current = load_client_signals_with_key(Some(app_data_dir), pubkey);
    validate_signals_not_downgrade(&incoming, &current)
        .map_err(|e| format!("Отклонён откат сигналов v1: {e}"))?;

    let path = app_data_dir.join(CLIENT_SIGNALS_FILE_NAME);
    write_private_file(&path, raw_json.as_bytes())?;
    Ok(incoming)
}

/// Fetches a signed `client_signals_v1.json` from `url` (no proxy), verifies signature & anti-downgrade,
/// and persists it to `app_data_dir/client_signals_v1.json`.
pub async fn refresh_client_signals_from_url_with_key(
    app_data_dir: Option<&Path>,
    url: &str,
    pubkey: &[u8; 32],
) -> Result<ClientSignalsV1, String> {
    if *pubkey == [0u8; 32] {
        return Err("Публичный ключ сигналов v1 не настроен.".to_string());
    }
    let client = reqwest::Client::builder()
        .no_proxy()
        .timeout(CLIENT_SIGNALS_FETCH_TIMEOUT)
        .build()
        .map_err(|e| format!("client signals http init failed: {e}"))?;
    let resp = client
        .get(url)
        .send()
        .await
        .map_err(|e| format!("client signals network error: {e}"))?;
    if !resp.status().is_success() {
        return Err(format!("client signals HTTP {}", resp.status()));
    }
    let bytes = resp
        .bytes()
        .await
        .map_err(|e| format!("client signals read failed: {e}"))?;
    if bytes.len() > CLIENT_SIGNALS_MAX_BODY_BYTES {
        return Err(format!(
            "client signals payload too large ({} bytes)",
            bytes.len()
        ));
    }
    let raw_json = String::from_utf8(bytes.to_vec())
        .map_err(|_| "client signals payload is not UTF-8".to_string())?;

    if let Some(dir) = app_data_dir {
        save_verified_client_signals_with_key(dir, &raw_json, pubkey)
    } else {
        let incoming = verify_client_signals_envelope_with_key(&raw_json, pubkey)?;
        validate_signals_not_downgrade(&incoming, &embedded_client_signals_v1())
            .map_err(|e| e.to_string())?;
        Ok(incoming)
    }
}

/// Non-blocking single refresh pass returning `Some(signals)` when a valid update is fetched.
pub async fn refresh_client_signals_bg(app_data_dir: Option<&Path>) -> Option<ClientSignalsV1> {
    if !is_client_signals_pubkey_configured() {
        return None;
    }
    let url = std::env::var("ZASTAVA_CLIENT_SIGNALS_URL")
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| DEFAULT_CLIENT_SIGNALS_URL.to_string());
    refresh_client_signals_from_url_with_key(app_data_dir, &url, &CATALOG_ED25519_PUBLIC_KEY)
        .await
        .ok()
}

/// Spawns the 6-hour background sync loop for `client_signals_v1.json`.
/// Calls `on_updated` whenever a valid signed update is fetched.
pub fn spawn_client_signals_sync<F>(app_data_dir: Option<PathBuf>, on_updated: F)
where
    F: Fn(ClientSignalsV1) + Send + Sync + 'static,
{
    if !is_client_signals_pubkey_configured() {
        return;
    }
    tauri::async_runtime::spawn(async move {
        tokio::time::sleep(CLIENT_SIGNALS_INITIAL_DELAY).await;
        loop {
            if let Some(updated) = refresh_client_signals_bg(app_data_dir.as_deref()).await {
                on_updated(updated);
            }
            tokio::time::sleep(CLIENT_SIGNALS_SYNC_INTERVAL).await;
        }
    });
}

#[derive(serde::Deserialize)]
struct OptionalAiSignalsFeed {
    #[serde(default)]
    reset_waves: Vec<ResetWaveNotice>,
}

/// Pure parser for the optional public `/api/ai-signals/v1` JSON feed (`reset_waves[]`).
/// Unknown future fields are ignored; invalid wave entries (empty `id`/`provider`/`title_ru`)
/// are dropped so a single malformed record cannot break the feed.
/// Never touches or weakens the Ed25519 verification of `client_signals_v1.json`.
pub fn parse_ai_signals_reset_waves(raw: &str) -> Result<Vec<ResetWaveNotice>, String> {
    if raw.len() > AI_SIGNALS_MAX_BODY_BYTES {
        return Err(format!(
            "ai-signals payload too large ({} bytes)",
            raw.len()
        ));
    }
    let parsed: OptionalAiSignalsFeed =
        serde_json::from_str(raw).map_err(|e| format!("invalid ai-signals JSON: {e}"))?;
    Ok(parsed
        .reset_waves
        .into_iter()
        .filter(|w| {
            !w.id.trim().is_empty()
                && !w.provider.trim().is_empty()
                && !w.title_ru.trim().is_empty()
        })
        .collect())
}

/// Merges signed `primary` reset waves with optional `secondary` feed waves,
/// deduplicating by `id` so signed waves always take precedence.
pub fn merge_reset_waves(
    primary: &[ResetWaveNotice],
    secondary: &[ResetWaveNotice],
) -> Vec<ResetWaveNotice> {
    let mut out = primary.to_vec();
    for wave in secondary {
        if !out.iter().any(|existing| existing.id == wave.id) {
            out.push(wave.clone());
        }
    }
    out
}

/// Best-effort, fail-safe non-blocking fetch of the optional public `/api/ai-signals/v1` feed.
/// Uses a strict 5s timeout, no proxy, and 64 KiB body cap; returns `None` on any error.
pub async fn fetch_optional_ai_signals_waves(url: &str) -> Option<Vec<ResetWaveNotice>> {
    let trimmed = url.trim();
    if trimmed.is_empty() {
        return None;
    }
    let client = reqwest::Client::builder()
        .no_proxy()
        .timeout(AI_SIGNALS_FETCH_TIMEOUT)
        .build()
        .ok()?;
    let resp = client.get(trimmed).send().await.ok()?;
    if !resp.status().is_success() {
        return None;
    }
    let bytes = resp.bytes().await.ok()?;
    if bytes.len() > AI_SIGNALS_MAX_BODY_BYTES {
        return None;
    }
    let raw = std::str::from_utf8(&bytes).ok()?;
    parse_ai_signals_reset_waves(raw).ok()
}
