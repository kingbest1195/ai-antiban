//! Layer 3 Tauri IPC commands for device pairing (QR, one-time LAN HTTP, `.zstvbackup` v2).

use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use flate2::Crc;
use serde::{Deserialize, Serialize};
use tauri::Manager;
use zeroize::Zeroizing;

use super::AppContext;
use super::pair_builder::{PairExportOptions, build_pair_bundle_from_state};
use crate::core::pair_bundle::{PAIR_STATIC_QR_MAX_BYTES, encode_pair_bundle_zlib};
use crate::core::pair_crypto::{decrypt_zstvbackup, encrypt_zstvbackup};
use crate::core::sanitize::write_private_file;
use crate::pair::lan_server::{PairLanManager, PairLanStatusDto};
use crate::pair::qr::{
    DEFAULT_ZSTV2_CHUNK_CHARS, QrErrorLevel, ZSTV2_PREFIX, encode_qr_svg, encode_zstv2_frames,
};

const MAX_BACKUP_FILE_BYTES: u64 = 8 * 1024 * 1024;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct PairQrPayloadDto {
    pub mode: String,
    pub payload_bytes: usize,
    pub fits_static_qr: bool,
    pub uri: String,
    pub qr_svg: String,
    #[serde(default)]
    pub frames: Vec<String>,
    #[serde(default)]
    pub frame_svgs: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct PairLanSessionDto {
    pub uri: String,
    pub qr_svg: String,
    pub pin: String,
    pub lan_ip: String,
    pub port: u16,
    pub expires_at_utc: u64,
    pub ttl_seconds: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct PairBackupExportDto {
    pub path: String,
    pub bytes_written: usize,
    pub routes_count: usize,
    pub clean_room_count: usize,
    pub includes_api_keys: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct PairBackupPreviewDto {
    pub schema_version: u32,
    pub created_at_utc: String,
    pub routes_count: usize,
    pub route_names: Vec<String>,
    pub clean_room_count: usize,
    pub has_api_keys: bool,
    pub has_guard_pairing_code: bool,
    pub strict_pinning_enabled: bool,
}

fn resolve_secret_dir(app: &tauri::AppHandle, state: &AppContext) -> Option<PathBuf> {
    app.path()
        .app_data_dir()
        .ok()
        .or_else(|| state.storage_dir())
}

fn validate_backup_path(raw: &str) -> Result<PathBuf, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.chars().any(char::is_control) {
        return Err("Укажите корректный путь к файлу резервной копии.".into());
    }
    let path = PathBuf::from(trimmed);
    if !path.is_absolute() {
        return Err("Путь к файлу резервной копии должен быть абсолютным.".into());
    }
    Ok(path)
}

fn format_single_zstv2_frame(zlib_bytes: &[u8]) -> String {
    let mut crc = Crc::new();
    crc.update(zlib_bytes);
    format!(
        "{ZSTV2_PREFIX}1/1:{:08x}:{}",
        crc.sum(),
        URL_SAFE_NO_PAD.encode(zlib_bytes)
    )
}

fn reject_symlink(path: &Path) -> Result<(), String> {
    if let Ok(meta) = fs::symlink_metadata(path)
        && meta.file_type().is_symlink()
    {
        return Err("Путь не должен быть символической ссылкой.".into());
    }
    Ok(())
}

/// Builds a `PairBundleV2` and encodes it as a static QR (`<= 1536B`) or animated `ZSTV2:` frames.
#[tauri::command]
pub async fn prepare_pair_qr(
    options: Option<PairExportOptions>,
    app: tauri::AppHandle,
    state: tauri::State<'_, AppContext>,
) -> Result<PairQrPayloadDto, String> {
    let opts = options.unwrap_or_default();
    let data = state.get_data().await;
    let secret_dir = resolve_secret_dir(&app, &state);
    let bundle = build_pair_bundle_from_state(&data, secret_dir.as_deref(), &opts)?;
    let zlib = Zeroizing::new(encode_pair_bundle_zlib(&bundle).map_err(|e| e.to_string())?);
    let payload_bytes = zlib.len();
    let fits_static_qr = payload_bytes <= PAIR_STATIC_QR_MAX_BYTES;

    if fits_static_qr {
        let single_frame = format_single_zstv2_frame(&zlib);
        let qr_svg = encode_qr_svg(single_frame.as_bytes(), QrErrorLevel::Low)?;
        Ok(PairQrPayloadDto {
            mode: "static".into(),
            payload_bytes,
            fits_static_qr: true,
            uri: single_frame.clone(),
            qr_svg: qr_svg.clone(),
            frames: vec![single_frame],
            frame_svgs: vec![qr_svg],
        })
    } else {
        let frames =
            encode_zstv2_frames(&zlib, DEFAULT_ZSTV2_CHUNK_CHARS).map_err(|e| e.to_string())?;
        let mut frame_svgs = Vec::with_capacity(frames.len());
        for frame in &frames {
            frame_svgs.push(encode_qr_svg(frame.as_bytes(), QrErrorLevel::Low)?);
        }
        Ok(PairQrPayloadDto {
            mode: "animated".into(),
            payload_bytes,
            fits_static_qr: false,
            uri: frames.first().cloned().unwrap_or_default(),
            qr_svg: frame_svgs.first().cloned().unwrap_or_default(),
            frames,
            frame_svgs,
        })
    }
}

/// Starts a single-use 120s LAN pairing session (`POST /pair/v2`).
/// Returns the 6-digit PIN solely for display on the desktop screen; never logs it.
#[tauri::command]
pub async fn start_pair_lan_session(
    options: Option<PairExportOptions>,
    app: tauri::AppHandle,
    state: tauri::State<'_, AppContext>,
    lan_mgr: tauri::State<'_, Arc<PairLanManager>>,
) -> Result<PairLanSessionDto, String> {
    let opts = options.unwrap_or_default();
    let data = state.get_data().await;
    let secret_dir = resolve_secret_dir(&app, &state);
    let bundle = build_pair_bundle_from_state(&data, secret_dir.as_deref(), &opts)?;
    let info = lan_mgr.start_session(bundle).await?;
    let qr_svg = encode_qr_svg(info.uri.as_bytes(), QrErrorLevel::Medium)?;
    Ok(PairLanSessionDto {
        uri: info.uri,
        qr_svg,
        pin: info.pin,
        lan_ip: info.lan_ip,
        port: info.port,
        expires_at_utc: info.expires_at_utc,
        ttl_seconds: info.ttl_seconds,
    })
}

#[tauri::command]
pub async fn get_pair_lan_status(
    lan_mgr: tauri::State<'_, Arc<PairLanManager>>,
) -> Result<PairLanStatusDto, String> {
    Ok(lan_mgr.status())
}

#[tauri::command]
pub async fn stop_pair_lan_session(
    lan_mgr: tauri::State<'_, Arc<PairLanManager>>,
) -> Result<PairLanStatusDto, String> {
    Ok(lan_mgr.stop())
}

/// Encrypts `PairBundleV2` into a `.zstvbackup` v2 file with `0600` owner-only permissions.
#[tauri::command]
pub async fn export_pair_backup_file(
    path: String,
    passphrase: String,
    options: Option<PairExportOptions>,
    app: tauri::AppHandle,
    state: tauri::State<'_, AppContext>,
) -> Result<PairBackupExportDto, String> {
    let target = validate_backup_path(&path)?;
    reject_symlink(&target)?;
    let pass = Zeroizing::new(passphrase);
    let opts = options.unwrap_or_default();
    let data = state.get_data().await;
    let secret_dir = resolve_secret_dir(&app, &state);
    let bundle = build_pair_bundle_from_state(&data, secret_dir.as_deref(), &opts)?;
    let routes_count = bundle.routes.len();
    let clean_room_count = bundle.clean_room.len();
    let includes_api_keys = bundle.api_keys.is_some();

    let encrypted = tokio::task::spawn_blocking(move || encrypt_zstvbackup(&bundle, &pass, None))
        .await
        .map_err(|e| format!("Ошибка шифрования резервной копии: {e}"))?
        .map_err(|e| e.to_string())?;
    let bytes_written = encrypted.len();
    let target_for_write = target.clone();
    tokio::task::spawn_blocking(move || write_private_file(&target_for_write, &encrypted))
        .await
        .map_err(|e| format!("Ошибка записи резервной копии: {e}"))??;

    Ok(PairBackupExportDto {
        path: target.to_string_lossy().into_owned(),
        bytes_written,
        routes_count,
        clean_room_count,
        includes_api_keys,
    })
}

/// Decrypts a `.zstvbackup` v2 file and returns a secret-free summary preview.
#[tauri::command]
pub async fn preview_pair_backup_file(
    path: String,
    passphrase: String,
) -> Result<PairBackupPreviewDto, String> {
    let target = validate_backup_path(&path)?;
    reject_symlink(&target)?;
    let meta = fs::metadata(&target)
        .map_err(|_| "Не удалось открыть файл резервной копии.".to_string())?;
    if !meta.is_file() {
        return Err("Указанный путь не является файлом.".into());
    }
    if meta.len() > MAX_BACKUP_FILE_BYTES {
        return Err("Файл резервной копии превышает допустимый размер.".into());
    }
    let pass = Zeroizing::new(passphrase);
    let bundle = tokio::task::spawn_blocking(move || {
        let bytes = fs::read(&target).map_err(|_| "Не удалось прочитать файл.".to_string())?;
        decrypt_zstvbackup(&bytes, &pass).map_err(|e| e.to_string())
    })
    .await
    .map_err(|e| format!("Ошибка расшифровки резервной копии: {e}"))??;

    Ok(PairBackupPreviewDto {
        schema_version: bundle.schema_version,
        created_at_utc: bundle.created_at_utc,
        routes_count: bundle.routes.len(),
        route_names: bundle.routes.iter().map(|r| r.name.clone()).collect(),
        clean_room_count: bundle.clean_room.len(),
        has_api_keys: bundle.api_keys.is_some(),
        has_guard_pairing_code: bundle.guard_pairing_code.is_some(),
        strict_pinning_enabled: bundle.shields.strict_pinning_enabled,
    })
}
