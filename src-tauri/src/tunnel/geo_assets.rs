//! On-demand `geosite.dat` / `geoip.dat` asset manager (`Decision A1`, `Zero-LOLBin`).
//!
//! Stores geo databases directly inside `mihomo`'s `-d <runtime_dir>` directory with atomic
//! `.tmp` -> `rename` writes, strict size bounds (`10 KiB ..= 80 MiB`), selectable preset /
//! custom HTTPS sources, local `.dat` import, and automatic `active_mixed_port_addr()` proxy
//! fallback when direct GitHub access fails.

use std::fs;
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::time::{Duration, UNIX_EPOCH};

use serde::{Deserialize, Serialize};
use tokio::io::AsyncWriteExt;

use super::backend::TunnelError;
use super::profile_store::active_mixed_port_addr;
use crate::state::{GeoSourceConfig, GeoSourcePreset, validate_geo_source_config};

pub const GEOSITE_FILE_NAME: &str = "geosite.dat";
pub const GEOIP_FILE_NAME: &str = "geoip.dat";
pub const GEOSITE_DOWNLOAD_URL: &str =
    "https://github.com/MetaCubeX/meta-rules-dat/releases/latest/download/geosite.dat";
pub const GEOIP_DOWNLOAD_URL: &str =
    "https://github.com/MetaCubeX/meta-rules-dat/releases/latest/download/geoip.dat";
pub const V2FLY_GEOSITE_DOWNLOAD_URL: &str =
    "https://github.com/v2fly/domain-list-community/releases/latest/download/dlc.dat";
pub const V2FLY_GEOIP_DOWNLOAD_URL: &str =
    "https://github.com/v2fly/geoip/releases/latest/download/geoip.dat";
pub const LOYALSOLDIER_GEOSITE_DOWNLOAD_URL: &str =
    "https://github.com/Loyalsoldier/v2ray-rules-dat/releases/latest/download/geosite.dat";
pub const LOYALSOLDIER_GEOIP_DOWNLOAD_URL: &str =
    "https://github.com/Loyalsoldier/v2ray-rules-dat/releases/latest/download/geoip.dat";
pub const RUNETFREEDOM_GEOSITE_DOWNLOAD_URL: &str =
    "https://github.com/runetfreedom/russia-v2ray-rules-dat/releases/latest/download/geosite.dat";
pub const RUNETFREEDOM_GEOIP_DOWNLOAD_URL: &str =
    "https://github.com/runetfreedom/russia-v2ray-rules-dat/releases/latest/download/geoip.dat";
pub const IRAN_GEOSITE_DOWNLOAD_URL: &str =
    "https://github.com/Chocolate4U/Iran-v2ray-rules/releases/latest/download/geosite.dat";
pub const IRAN_GEOIP_DOWNLOAD_URL: &str =
    "https://github.com/Chocolate4U/Iran-v2ray-rules/releases/latest/download/geoip.dat";
pub const MIN_GEO_DB_BYTES: u64 = 10 * 1024;
pub const MAX_GEO_DB_BYTES: u64 = 80 * 1024 * 1024;
const GEO_DOWNLOAD_TIMEOUT: Duration = Duration::from_secs(60);

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct GeoAssetsAvailability {
    pub geosite_available: bool,
    pub geoip_available: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct GeoAssetsStatusDto {
    pub geosite_installed: bool,
    pub geoip_installed: bool,
    pub geosite_size_bytes: Option<u64>,
    pub geoip_size_bytes: Option<u64>,
    pub updated_at: Option<u64>,
    #[serde(default)]
    pub preset: GeoSourcePreset,
    #[serde(default)]
    pub custom_geosite_url: Option<String>,
    #[serde(default)]
    pub custom_geoip_url: Option<String>,
}

/// Returns `true` when `path` exists as a regular file within `[MIN_GEO_DB_BYTES, MAX_GEO_DB_BYTES]`.
pub fn is_valid_geo_dat(path: &Path) -> bool {
    valid_geo_meta(path).is_some()
}

fn valid_geo_meta(path: &Path) -> Option<(u64, Option<u64>)> {
    let meta = fs::metadata(path).ok()?;
    if !meta.is_file() {
        return None;
    }
    let len = meta.len();
    if !(MIN_GEO_DB_BYTES..=MAX_GEO_DB_BYTES).contains(&len) {
        return None;
    }
    let mtime = meta
        .modified()
        .ok()
        .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
        .map(|d| d.as_secs());
    Some((len, mtime))
}

/// Inspects an optional geo directory for valid `geosite.dat` and `geoip.dat` assets.
pub fn inspect_geo_dir(dir: Option<&Path>) -> GeoAssetsAvailability {
    let Some(base) = dir else {
        return GeoAssetsAvailability::default();
    };
    GeoAssetsAvailability {
        geosite_available: is_valid_geo_dat(&base.join(GEOSITE_FILE_NAME)),
        geoip_available: is_valid_geo_dat(&base.join(GEOIP_FILE_NAME)),
    }
}

/// Reads current installation status, byte sizes, latest modification timestamp, and
/// persisted Geo-DB source metadata.
pub fn geo_assets_status_with_source(
    runtime_dir: &Path,
    source: &GeoSourceConfig,
) -> GeoAssetsStatusDto {
    let geosite = valid_geo_meta(&runtime_dir.join(GEOSITE_FILE_NAME));
    let geoip = valid_geo_meta(&runtime_dir.join(GEOIP_FILE_NAME));
    let updated_at = [geosite.and_then(|m| m.1), geoip.and_then(|m| m.1)]
        .into_iter()
        .flatten()
        .max();
    GeoAssetsStatusDto {
        geosite_installed: geosite.is_some(),
        geoip_installed: geoip.is_some(),
        geosite_size_bytes: geosite.map(|m| m.0),
        geoip_size_bytes: geoip.map(|m| m.0),
        updated_at,
        preset: source.preset,
        custom_geosite_url: source.custom_geosite_url.clone(),
        custom_geoip_url: source.custom_geoip_url.clone(),
    }
}

/// Reads current installation status, byte sizes, and latest modification timestamp from `runtime_dir`.
pub fn geo_assets_status(runtime_dir: &Path) -> GeoAssetsStatusDto {
    geo_assets_status_with_source(runtime_dir, &GeoSourceConfig::default())
}

/// Resolves validated `(geosite_url, geoip_url)` for a `GeoSourceConfig`.
pub fn resolve_geo_source_urls(
    source: &GeoSourceConfig,
) -> Result<(Option<String>, Option<String>), String> {
    let mut validated = source.clone();
    validate_geo_source_config(&mut validated)?;
    let pair = match validated.preset {
        GeoSourcePreset::Metacubex => (
            Some(GEOSITE_DOWNLOAD_URL.to_string()),
            Some(GEOIP_DOWNLOAD_URL.to_string()),
        ),
        GeoSourcePreset::V2fly => (
            Some(V2FLY_GEOSITE_DOWNLOAD_URL.to_string()),
            Some(V2FLY_GEOIP_DOWNLOAD_URL.to_string()),
        ),
        GeoSourcePreset::Loyalsoldier => (
            Some(LOYALSOLDIER_GEOSITE_DOWNLOAD_URL.to_string()),
            Some(LOYALSOLDIER_GEOIP_DOWNLOAD_URL.to_string()),
        ),
        GeoSourcePreset::Runetfreedom => (
            Some(RUNETFREEDOM_GEOSITE_DOWNLOAD_URL.to_string()),
            Some(RUNETFREEDOM_GEOIP_DOWNLOAD_URL.to_string()),
        ),
        GeoSourcePreset::Iran => (
            Some(IRAN_GEOSITE_DOWNLOAD_URL.to_string()),
            Some(IRAN_GEOIP_DOWNLOAD_URL.to_string()),
        ),
        GeoSourcePreset::Custom => (validated.custom_geosite_url, validated.custom_geoip_url),
    };
    Ok(pair)
}

/// Ensures valid geo DB files from `geo_dir` exist in `runtime_dir` (mihomo's `-d` home dir).
/// No-op when `geo_dir` is `None` or already equals `runtime_dir`.
pub fn sync_geo_assets_into_runtime_dir(
    geo_dir: Option<&Path>,
    runtime_dir: &Path,
) -> Result<(), TunnelError> {
    let Some(src_dir) = geo_dir else {
        return Ok(());
    };
    if src_dir == runtime_dir {
        return Ok(());
    }
    for name in [GEOSITE_FILE_NAME, GEOIP_FILE_NAME] {
        let src = src_dir.join(name);
        let Some((src_len, _)) = valid_geo_meta(&src) else {
            continue;
        };
        let dst = runtime_dir.join(name);
        if valid_geo_meta(&dst).is_some_and(|(dst_len, _)| dst_len == src_len) {
            continue;
        }
        fs::create_dir_all(runtime_dir)?;
        let tmp = runtime_dir.join(format!(".{name}.sync.{}", uuid::Uuid::new_v4().simple()));
        if let Err(err) = fs::copy(&src, &tmp).and_then(|_| fs::rename(&tmp, &dst)) {
            let _ = fs::remove_file(&tmp);
            return Err(TunnelError::Io(err));
        }
    }
    Ok(())
}

fn validate_asset_url(url: &str) -> Result<(), String> {
    let parsed = url::Url::parse(url).map_err(|e| format!("Некорректный URL Geo-DB: {e}"))?;
    if parsed.scheme().eq_ignore_ascii_case("https") {
        return Ok(());
    }
    if parsed.scheme().eq_ignore_ascii_case("http")
        && parsed
            .host_str()
            .is_some_and(|h| h == "127.0.0.1" || h == "::1" || h == "[::1]")
    {
        return Ok(());
    }
    Err("URL Geo-DB должен использовать HTTPS".to_string())
}

async fn stream_asset_to_file(
    client: &reqwest::Client,
    url: &str,
    dest_dir: &Path,
    file_name: &str,
) -> Result<u64, String> {
    let mut resp = client
        .get(url)
        .header("User-Agent", "Zastava/5.0")
        .send()
        .await
        .map_err(|e| format!("Ошибка загрузки {file_name}: {e}"))?;

    if !resp.status().is_success() {
        return Err(format!(
            "Сервер вернул HTTP {} при загрузке {file_name}",
            resp.status().as_u16()
        ));
    }
    if let Some(len) = resp.content_length()
        && len > MAX_GEO_DB_BYTES
    {
        return Err(format!(
            "Размер {file_name} ({len} Б) превышает лимит {MAX_GEO_DB_BYTES} Б"
        ));
    }

    let tmp_name = format!(".{file_name}.tmp.{}", uuid::Uuid::new_v4().simple());
    let tmp_path: PathBuf = dest_dir.join(tmp_name);
    let final_path: PathBuf = dest_dir.join(file_name);

    let write_res: Result<u64, String> = async {
        let mut file = tokio::fs::File::create(&tmp_path)
            .await
            .map_err(|e| format!("Не удалось создать временный файл {file_name}: {e}"))?;
        let mut total: u64 = 0;
        while let Some(chunk) = resp
            .chunk()
            .await
            .map_err(|e| format!("Ошибка чтения потока {file_name}: {e}"))?
        {
            total = total.saturating_add(chunk.len() as u64);
            if total > MAX_GEO_DB_BYTES {
                return Err(format!(
                    "Размер {file_name} превысил лимит {MAX_GEO_DB_BYTES} Б"
                ));
            }
            file.write_all(&chunk)
                .await
                .map_err(|e| format!("Ошибка записи {file_name}: {e}"))?;
        }
        file.flush()
            .await
            .map_err(|e| format!("Ошибка сброса буфера {file_name}: {e}"))?;
        file.sync_all()
            .await
            .map_err(|e| format!("Ошибка синхронизации {file_name}: {e}"))?;
        drop(file);
        if total < MIN_GEO_DB_BYTES {
            return Err(format!(
                "Загруженный файл {file_name} слишком мал ({total} Б < {MIN_GEO_DB_BYTES} Б)"
            ));
        }
        tokio::fs::rename(&tmp_path, &final_path)
            .await
            .map_err(|e| format!("Не удалось сохранить {file_name}: {e}"))?;
        Ok(total)
    }
    .await;

    if write_res.is_err() {
        let _ = tokio::fs::remove_file(&tmp_path).await;
    }
    write_res
}

async fn download_single_asset(url: &str, dest_dir: &Path, file_name: &str) -> Result<u64, String> {
    validate_asset_url(url)?;
    let direct_client = reqwest::Client::builder()
        .no_proxy()
        .timeout(GEO_DOWNLOAD_TIMEOUT)
        .build()
        .map_err(|e| format!("Не удалось создать HTTP-клиент: {e}"))?;

    match stream_asset_to_file(&direct_client, url, dest_dir, file_name).await {
        Ok(bytes) => {
            crate::diagnostics::record(
                "tunnel:geo",
                &format!("downloaded {file_name} direct bytes={bytes}"),
            );
            Ok(bytes)
        }
        Err(direct_err) => {
            let Some(proxy_addr) = active_mixed_port_addr() else {
                crate::diagnostics::record(
                    "tunnel:geo",
                    &format!(
                        "download failed for {file_name} (no active tunnel proxy): {direct_err}"
                    ),
                );
                return Err(direct_err);
            };
            crate::diagnostics::record(
                "tunnel:geo",
                &format!(
                    "direct download failed for {file_name}, retrying via mixed-port {proxy_addr}: {direct_err}"
                ),
            );
            let proxy = reqwest::Proxy::all(format!("http://{proxy_addr}"))
                .map_err(|e| format!("Ошибка конфигурации прокси для {file_name}: {e}"))?;
            let proxied_client = reqwest::Client::builder()
                .proxy(proxy)
                .timeout(GEO_DOWNLOAD_TIMEOUT)
                .build()
                .map_err(|e| format!("Не удалось создать прокси-клиент: {e}"))?;
            let bytes = stream_asset_to_file(&proxied_client, url, dest_dir, file_name)
                .await
                .map_err(|proxy_err| {
                    crate::diagnostics::record(
                        "tunnel:geo",
                        &format!("proxy fallback failed for {file_name}: {proxy_err}"),
                    );
                    proxy_err
                })?;
            crate::diagnostics::record(
                "tunnel:geo",
                &format!("downloaded {file_name} via_tunnel bytes={bytes}"),
            );
            Ok(bytes)
        }
    }
}

/// Downloads official MetaCubeX `geosite.dat` and `geoip.dat` into `runtime_dir` atomically.
pub async fn download_geo_assets(runtime_dir: &Path) -> Result<GeoAssetsStatusDto, String> {
    download_geo_assets_from_urls(runtime_dir, GEOSITE_DOWNLOAD_URL, GEOIP_DOWNLOAD_URL).await
}

/// Downloads `geosite.dat` and `geoip.dat` from explicit URLs into `runtime_dir` atomically.
pub async fn download_geo_assets_from_urls(
    runtime_dir: &Path,
    geosite_url: &str,
    geoip_url: &str,
) -> Result<GeoAssetsStatusDto, String> {
    tokio::fs::create_dir_all(runtime_dir)
        .await
        .map_err(|e| format!("Не удалось создать каталог geo-баз: {e}"))?;
    let _ = download_single_asset(geosite_url, runtime_dir, GEOSITE_FILE_NAME).await?;
    let _ = download_single_asset(geoip_url, runtime_dir, GEOIP_FILE_NAME).await?;
    Ok(geo_assets_status(runtime_dir))
}

/// Downloads configured `geosite.dat` and/or `geoip.dat` for `source` into `runtime_dir`.
pub async fn download_geo_assets_for_source(
    runtime_dir: &Path,
    source: &GeoSourceConfig,
) -> Result<GeoAssetsStatusDto, String> {
    let mut validated = source.clone();
    validate_geo_source_config(&mut validated)?;
    let (geosite_url, geoip_url) = resolve_geo_source_urls(&validated)?;
    tokio::fs::create_dir_all(runtime_dir)
        .await
        .map_err(|e| format!("Не удалось создать каталог geo-баз: {e}"))?;
    if let Some(url) = geosite_url.as_deref() {
        let _ = download_single_asset(url, runtime_dir, GEOSITE_FILE_NAME).await?;
    }
    if let Some(url) = geoip_url.as_deref() {
        let _ = download_single_asset(url, runtime_dir, GEOIP_FILE_NAME).await?;
    }
    Ok(geo_assets_status_with_source(runtime_dir, &validated))
}

/// Imports a local `.dat` file (`kind` in `{"geosite", "geoip"}`) into `runtime_dir` atomically.
pub fn import_local_geo_asset(
    runtime_dir: &Path,
    kind: &str,
    file_path: &str,
    source: &GeoSourceConfig,
) -> Result<GeoAssetsStatusDto, String> {
    let file_name = match kind.trim().to_ascii_lowercase().as_str() {
        "geosite" => GEOSITE_FILE_NAME,
        "geoip" => GEOIP_FILE_NAME,
        other => {
            return Err(format!(
                "Неизвестный тип Geo-DB '{other}': ожидается 'geosite' или 'geoip'"
            ));
        }
    };
    if file_path.chars().any(|c| c.is_control()) || file_path.trim().is_empty() {
        return Err(
            "Путь к локальному файлу Geo-DB пуст или содержит недопустимые символы".to_string(),
        );
    }
    let src_path = Path::new(file_path.trim());
    let meta =
        fs::metadata(src_path).map_err(|e| format!("Не удалось открыть файл Geo-DB: {e}"))?;
    if !meta.is_file() {
        return Err("Указанный путь не является обычным файлом".to_string());
    }
    let len = meta.len();
    if len < MIN_GEO_DB_BYTES {
        return Err(format!(
            "Файл {file_name} слишком мал ({len} Б < {MIN_GEO_DB_BYTES} Б)"
        ));
    }
    if len > MAX_GEO_DB_BYTES {
        return Err(format!(
            "Размер {file_name} ({len} Б) превышает лимит {MAX_GEO_DB_BYTES} Б"
        ));
    }

    fs::create_dir_all(runtime_dir)
        .map_err(|e| format!("Не удалось создать каталог geo-баз: {e}"))?;
    let tmp_path = runtime_dir.join(format!(
        ".{file_name}.tmp.{}",
        uuid::Uuid::new_v4().simple()
    ));
    let final_path = runtime_dir.join(file_name);

    let copy_res: Result<u64, String> = (|| {
        let mut src = fs::File::open(src_path)
            .map_err(|e| format!("Не удалось прочитать файл {file_name}: {e}"))?;
        let mut dst = fs::File::create(&tmp_path)
            .map_err(|e| format!("Не удалось создать временный файл {file_name}: {e}"))?;
        let mut buf = [0u8; 64 * 1024];
        let mut total: u64 = 0;
        loop {
            let n = src
                .read(&mut buf)
                .map_err(|e| format!("Ошибка чтения {file_name}: {e}"))?;
            if n == 0 {
                break;
            }
            total = total.saturating_add(n as u64);
            if total > MAX_GEO_DB_BYTES {
                return Err(format!(
                    "Размер {file_name} превысил лимит {MAX_GEO_DB_BYTES} Б"
                ));
            }
            dst.write_all(&buf[..n])
                .map_err(|e| format!("Ошибка записи {file_name}: {e}"))?;
        }
        if total < MIN_GEO_DB_BYTES {
            return Err(format!(
                "Файл {file_name} слишком мал ({total} Б < {MIN_GEO_DB_BYTES} Б)"
            ));
        }
        dst.flush()
            .and_then(|_| dst.sync_all())
            .map_err(|e| format!("Ошибка синхронизации {file_name}: {e}"))?;
        drop(dst);
        fs::rename(&tmp_path, &final_path)
            .map_err(|e| format!("Не удалось сохранить {file_name}: {e}"))?;
        Ok(total)
    })();

    if copy_res.is_err() {
        let _ = fs::remove_file(&tmp_path);
    }
    let bytes = copy_res?;
    crate::diagnostics::record(
        "tunnel:geo",
        &format!("imported local {file_name} bytes={bytes}"),
    );
    Ok(geo_assets_status_with_source(runtime_dir, source))
}
