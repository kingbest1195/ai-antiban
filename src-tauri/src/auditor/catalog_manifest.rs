//! Layer 2 Ed25519 signature verification, anti-downgrade disk cache,
//! and 6-hour background sync for `catalog_manifest.json` v2.

use std::fs;
use std::path::{Path, PathBuf};
use std::time::Duration;

use base64::Engine as _;
use base64::engine::general_purpose::{STANDARD as B64_STD, URL_SAFE_NO_PAD as B64_URL};
use ring::signature::{ED25519, UnparsedPublicKey};

use crate::core::catalog_manifest::{
    CatalogManifestV2, embedded_catalog_manifest_v2, validate_catalog_not_downgrade,
};
use crate::core::sanitize::write_private_file;

/// Production Ed25519 public key for `catalog_manifest.json` v2.
/// Strictly isolated from `PAYSHIELD_ED25519_PUBLIC_KEY` and `SUPPORTER_ED25519_PUBLIC_KEY`.
pub const CATALOG_ED25519_PUBLIC_KEY: [u8; 32] = [
    0x10, 0x0e, 0xeb, 0x36, 0x82, 0x2b, 0x58, 0x0e, 0xc6, 0x11, 0xfe, 0x68, 0xbd, 0xc0, 0xe9, 0x04,
    0xf0, 0x24, 0xe9, 0x65, 0x7e, 0x4b, 0x4b, 0xcf, 0x0b, 0x0e, 0x17, 0xf1, 0x4c, 0xd1, 0xa3, 0xae,
];

pub const CATALOG_MANIFEST_FILE_NAME: &str = "catalog_manifest_v2.json";
pub const DEFAULT_CATALOG_MANIFEST_URL: &str =
    "https://zastava.site/rules/catalog_manifest_v2.json";
const CATALOG_FETCH_TIMEOUT: Duration = Duration::from_secs(8);
const CATALOG_MAX_BODY_BYTES: usize = 512 * 1024;
const CATALOG_SYNC_INTERVAL: Duration = Duration::from_secs(6 * 3600);
const CATALOG_INITIAL_DELAY: Duration = Duration::from_secs(30);

/// Returns `true` when a non-zero Ed25519 public key for `catalog_manifest.json` v2 is provisioned.
pub fn is_catalog_pubkey_configured() -> bool {
    CATALOG_ED25519_PUBLIC_KEY != [0u8; 32]
}

fn decode_ed25519_sig(sig_b64: &str) -> Result<[u8; 64], String> {
    let trimmed = sig_b64.trim();
    if trimmed.is_empty() {
        return Err("Отсутствует подпись Ed25519 каталога v2.".to_string());
    }
    let bytes = B64_STD
        .decode(trimmed)
        .or_else(|_| B64_URL.decode(trimmed))
        .map_err(|_| "Некорректная подпись Ed25519 каталога v2 (base64).".to_string())?;
    bytes
        .try_into()
        .map_err(|_| "Подпись Ed25519 каталога v2 должна быть ровно 64 байта.".to_string())
}

/// Parses and verifies a signed `CatalogManifestV2` JSON string against an explicit 32-byte pubkey.
/// Fails closed if `pubkey` is all-zeroes, structure is invalid, or Ed25519 signature mismatches.
pub fn verify_catalog_manifest_json_with_key(
    raw: &str,
    pubkey: &[u8; 32],
) -> Result<CatalogManifestV2, String> {
    if *pubkey == [0u8; 32] {
        return Err("Публичный ключ каталога v2 не настроен.".to_string());
    }
    let manifest: CatalogManifestV2 =
        serde_json::from_str(raw).map_err(|e| format!("Некорректный JSON каталога v2: {e}"))?;
    manifest
        .validate_structure()
        .map_err(|e| format!("Некорректная структура каталога v2: {e}"))?;

    let sig = decode_ed25519_sig(&manifest.signature_ed25519_b64)?;
    let payload = manifest.canonical_payload_bytes()?;
    let verifier = UnparsedPublicKey::new(&ED25519, pubkey);
    verifier
        .verify(&payload, &sig)
        .map_err(|_| "Подпись Ed25519 каталога v2 не прошла проверку.".to_string())?;
    Ok(manifest)
}

/// Parses and verifies `CatalogManifestV2` against the embedded [`CATALOG_ED25519_PUBLIC_KEY`].
pub fn verify_catalog_manifest_json(raw: &str) -> Result<CatalogManifestV2, String> {
    verify_catalog_manifest_json_with_key(raw, &CATALOG_ED25519_PUBLIC_KEY)
}

fn try_load_verified_catalog(
    path: &Path,
    baseline: &CatalogManifestV2,
    pubkey: &[u8; 32],
) -> Option<CatalogManifestV2> {
    let raw = fs::read_to_string(path).ok()?;
    let verified = verify_catalog_manifest_json_with_key(&raw, pubkey).ok()?;
    validate_catalog_not_downgrade(&verified, baseline).ok()?;
    Some(verified)
}

/// Offline-first loader for `catalog_manifest_v2.json`:
/// verified `app_data_dir/catalog_manifest_v2.json` -> embedded offline fallback.
pub fn load_catalog_manifest_with_key(
    app_data_dir: Option<&Path>,
    pubkey: &[u8; 32],
) -> CatalogManifestV2 {
    let embedded = embedded_catalog_manifest_v2();
    if *pubkey == [0u8; 32] {
        return embedded;
    }
    if let Some(dir) = app_data_dir
        && let Some(cached) =
            try_load_verified_catalog(&dir.join(CATALOG_MANIFEST_FILE_NAME), &embedded, pubkey)
    {
        return cached;
    }
    embedded
}

/// Loads verified cached `CatalogManifestV2` or safely returns the embedded offline fallback.
pub fn load_catalog_manifest(app_data_dir: Option<&Path>) -> CatalogManifestV2 {
    load_catalog_manifest_with_key(app_data_dir, &CATALOG_ED25519_PUBLIC_KEY)
}

/// Verifies Ed25519 signature and anti-downgrade BEFORE writing `app_data_dir/catalog_manifest_v2.json`.
pub fn save_verified_catalog_manifest_with_key(
    app_data_dir: &Path,
    raw_json: &str,
    pubkey: &[u8; 32],
) -> Result<CatalogManifestV2, String> {
    let incoming = verify_catalog_manifest_json_with_key(raw_json, pubkey)?;
    let current = load_catalog_manifest_with_key(Some(app_data_dir), pubkey);
    validate_catalog_not_downgrade(&incoming, &current)
        .map_err(|e| format!("Отклонён откат каталога v2: {e}"))?;

    let path = app_data_dir.join(CATALOG_MANIFEST_FILE_NAME);
    write_private_file(&path, raw_json.as_bytes())?;
    Ok(incoming)
}

/// Fetches a signed `catalog_manifest_v2.json` from `url` (no proxy), verifies signature & anti-downgrade,
/// and persists it to `app_data_dir/catalog_manifest_v2.json`.
pub async fn refresh_catalog_manifest_from_url_with_key(
    app_data_dir: Option<&Path>,
    url: &str,
    pubkey: &[u8; 32],
) -> Result<CatalogManifestV2, String> {
    if *pubkey == [0u8; 32] {
        return Err("Публичный ключ каталога v2 не настроен.".to_string());
    }
    let client = reqwest::Client::builder()
        .no_proxy()
        .timeout(CATALOG_FETCH_TIMEOUT)
        .build()
        .map_err(|e| format!("catalog v2 client init failed: {e}"))?;
    let resp = client
        .get(url)
        .send()
        .await
        .map_err(|e| format!("catalog v2 network error: {e}"))?;
    if !resp.status().is_success() {
        return Err(format!("catalog v2 HTTP {}", resp.status()));
    }
    let bytes = resp
        .bytes()
        .await
        .map_err(|e| format!("catalog v2 read failed: {e}"))?;
    if bytes.len() > CATALOG_MAX_BODY_BYTES {
        return Err(format!(
            "catalog v2 payload too large ({} bytes)",
            bytes.len()
        ));
    }
    let raw_json = String::from_utf8(bytes.to_vec())
        .map_err(|_| "catalog v2 payload is not UTF-8".to_string())?;

    if let Some(dir) = app_data_dir {
        save_verified_catalog_manifest_with_key(dir, &raw_json, pubkey)
    } else {
        let incoming = verify_catalog_manifest_json_with_key(&raw_json, pubkey)?;
        validate_catalog_not_downgrade(&incoming, &embedded_catalog_manifest_v2())
            .map_err(|e| e.to_string())?;
        Ok(incoming)
    }
}

/// Non-blocking single refresh pass for `catalog_manifest_v2.json`.
pub async fn refresh_catalog_manifest_bg(app_data_dir: Option<&Path>) -> bool {
    if !is_catalog_pubkey_configured() {
        return false;
    }
    let url = std::env::var("ZASTAVA_CATALOG_UPDATE_URL")
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| DEFAULT_CATALOG_MANIFEST_URL.to_string());
    refresh_catalog_manifest_from_url_with_key(app_data_dir, &url, &CATALOG_ED25519_PUBLIC_KEY)
        .await
        .is_ok()
}

/// Spawns the 6-hour background sync loop for `catalog_manifest_v2.json`.
/// Exits immediately without network calls while `CATALOG_ED25519_PUBLIC_KEY` is unconfigured.
pub fn spawn_catalog_manifest_sync(app_data_dir: Option<PathBuf>) {
    if !is_catalog_pubkey_configured() {
        return;
    }
    tauri::async_runtime::spawn(async move {
        tokio::time::sleep(CATALOG_INITIAL_DELAY).await;
        loop {
            let _ = refresh_catalog_manifest_bg(app_data_dir.as_deref()).await;
            tokio::time::sleep(CATALOG_SYNC_INTERVAL).await;
        }
    });
}
