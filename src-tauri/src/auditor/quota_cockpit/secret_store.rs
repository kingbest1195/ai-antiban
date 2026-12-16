//! Local 0600 secret store for opt-in DeepSeek and OpenRouter API keys.
//! Raw keys NEVER enter `state.json` or UI payloads; only `OptInProviderKeyRef` lives in `V43State`.

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use crate::core::sanitize::{ensure_private_dir, restrict_file_to_owner, write_private_file};

const SECRET_STORE_FILE: &str = "quota_api_keys.secret.json";

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum QuotaApiProvider {
    Deepseek,
    Openrouter,
}

impl QuotaApiProvider {
    pub fn parse(raw: &str) -> Result<Self, String> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "deepseek" => Ok(Self::Deepseek),
            "openrouter" => Ok(Self::Openrouter),
            other => Err(format!("Неизвестный провайдер баланса API: {other}")),
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Deepseek => "deepseek",
            Self::Openrouter => "openrouter",
        }
    }

    pub fn secret_id(self) -> &'static str {
        match self {
            Self::Deepseek => "deepseek_api_key",
            Self::Openrouter => "openrouter_api_key",
        }
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct QuotaApiKeyStatusView {
    pub provider: String,
    pub configured: bool,
    pub key_hint: Option<String>,
    pub updated_at: Option<u64>,
}

pub fn mask_key_hint(raw_key: &str) -> String {
    let trimmed = raw_key.trim();
    let chars: Vec<char> = trimmed.chars().collect();
    if chars.len() <= 8 {
        return "***".to_string();
    }
    let head: String = chars[..chars.len().min(6)].iter().collect();
    let tail: String = chars[chars.len().saturating_sub(4)..].iter().collect();
    format!("{head}...{tail}")
}

pub fn validate_api_key_input(raw_key: &str) -> Result<String, String> {
    let trimmed = raw_key.trim();
    if trimmed.len() < 8 {
        return Err("API-ключ слишком короткий.".to_string());
    }
    if trimmed.chars().any(char::is_whitespace) {
        return Err("API-ключ не должен содержать пробелы или переводы строк.".to_string());
    }
    Ok(trimmed.to_string())
}

fn secret_store_path(secret_dir: &Path) -> PathBuf {
    secret_dir.join(SECRET_STORE_FILE)
}

fn read_secret_map(secret_dir: &Path) -> BTreeMap<String, String> {
    let path = secret_store_path(secret_dir);
    if !path.is_file() {
        return BTreeMap::new();
    }
    restrict_file_to_owner(&path);
    let Ok(raw) = fs::read_to_string(&path) else {
        return BTreeMap::new();
    };
    serde_json::from_str(&raw).unwrap_or_default()
}

fn write_secret_map(secret_dir: &Path, map: &BTreeMap<String, String>) -> Result<(), String> {
    ensure_private_dir(secret_dir)?;
    let path = secret_store_path(secret_dir);
    let bytes = serde_json::to_vec_pretty(map).map_err(|e| e.to_string())?;
    write_private_file(&path, &bytes)
}

/// Persists `api_key` into the local `0600` secret file under `secret_dir`.
pub fn save_quota_secret(
    secret_dir: &Path,
    provider: QuotaApiProvider,
    api_key: &str,
) -> Result<(), String> {
    let clean = validate_api_key_input(api_key)?;
    let mut map = read_secret_map(secret_dir);
    map.insert(provider.secret_id().to_string(), clean);
    write_secret_map(secret_dir, &map)
}

/// Reads the raw API key for `provider` from the local `0600` secret file.
pub fn load_quota_secret(secret_dir: &Path, provider: QuotaApiProvider) -> Option<String> {
    let map = read_secret_map(secret_dir);
    map.get(provider.secret_id())
        .map(String::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
}

/// Removes the stored API key for `provider` from the local `0600` secret file.
pub fn remove_quota_secret(secret_dir: &Path, provider: QuotaApiProvider) -> Result<(), String> {
    let path = secret_store_path(secret_dir);
    if !path.is_file() {
        return Ok(());
    }
    let mut map = read_secret_map(secret_dir);
    if map.remove(provider.secret_id()).is_some() {
        write_secret_map(secret_dir, &map)?;
    }
    Ok(())
}
