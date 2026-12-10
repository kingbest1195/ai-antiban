//! Layer 0 pure schema, canonical signing payload, anti-downgrade validator,
//! and embedded offline fallback for `catalog_manifest.json` v2.

use chrono::DateTime;
use serde::{Deserialize, Serialize};
use thiserror::Error;

/// Domain separation prefix prepended to canonical JSON bytes before Ed25519 signing/verifying.
pub const CATALOG_DOMAIN_PREFIX: &[u8] = b"zastava-catalog-v2:";
/// Minimum supported schema version for the v2 catalog manifest.
pub const CATALOG_SCHEMA_VERSION: u32 = 2;
/// Default background refresh TTL (6 hours).
pub const DEFAULT_CATALOG_TTL_SECONDS: u64 = 21_600;

fn default_true() -> bool {
    true
}

/// Catalog entry categories supported by v3.3.0 (`catalog_manifest.json` v2).
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum CatalogItemKind {
    Trial72h,
    ProxyIproyal,
    AntigravityUnlock,
    ConciergeSetup,
    Kupikod,
    #[serde(other)]
    Other,
}

/// Single catalog offer or action entry in `catalog_manifest.json` v2.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct CatalogItemV2 {
    pub id: String,
    pub kind: CatalogItemKind,
    pub title_ru: String,
    pub subtitle_ru: String,
    pub badge_ru: String,
    pub cta_label_ru: String,
    pub url: String,
    #[serde(default)]
    pub price_hint_ru: Option<String>,
    #[serde(default = "default_true")]
    pub enabled: bool,
    #[serde(default)]
    pub notes_ru: Vec<String>,
}

/// Signed v2 catalog manifest (isolated from v3.2.x `providers_manifest.json`).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct CatalogManifestV2 {
    pub schema_version: u32,
    pub generated_at_utc: String,
    pub ttl_seconds: u64,
    pub items: Vec<CatalogItemV2>,
    #[serde(default)]
    pub signature_ed25519_b64: String,
}

#[derive(Serialize)]
struct CanonicalCatalogPayload<'a> {
    schema_version: u32,
    generated_at_utc: &'a str,
    ttl_seconds: u64,
    items: &'a [CatalogItemV2],
}

/// Errors produced when validating or anti-downgrade checking a `CatalogManifestV2`.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum CatalogManifestError {
    #[error("Unsupported catalog schema_version: {0} (expected >= {CATALOG_SCHEMA_VERSION})")]
    UnsupportedSchemaVersion(u32),
    #[error("Invalid generated_at_utc timestamp: {0}")]
    InvalidTimestamp(String),
    #[error("Catalog ttl_seconds must be > 0")]
    InvalidTtl,
    #[error("Catalog manifest contains no items")]
    EmptyItems,
    #[error("Catalog item '{0}' failed validation: {1}")]
    InvalidItem(String, &'static str),
    #[error("Rejected catalog schema downgrade: incoming v{incoming} < current v{current}")]
    DowngradeVersion { incoming: u32, current: u32 },
    #[error("Rejected catalog timestamp downgrade: incoming {incoming} < current {current}")]
    DowngradeTimestamp { incoming: String, current: String },
}

fn is_allowed_catalog_url(url: &str) -> bool {
    let trimmed = url.trim();
    !trimmed.is_empty()
        && !trimmed.chars().any(char::is_control)
        && (trimmed.starts_with("https://") || trimmed.starts_with("zastava://"))
}

impl CatalogManifestV2 {
    /// Deterministic domain-separated canonical bytes covered by `signature_ed25519_b64`.
    pub fn canonical_payload_bytes(&self) -> Result<Vec<u8>, String> {
        let payload = CanonicalCatalogPayload {
            schema_version: self.schema_version,
            generated_at_utc: &self.generated_at_utc,
            ttl_seconds: self.ttl_seconds,
            items: &self.items,
        };
        let json = serde_json::to_vec(&payload)
            .map_err(|e| format!("Failed to serialize canonical catalog v2 payload: {e}"))?;
        let mut out = Vec::with_capacity(CATALOG_DOMAIN_PREFIX.len() + json.len());
        out.extend_from_slice(CATALOG_DOMAIN_PREFIX);
        out.extend_from_slice(&json);
        Ok(out)
    }

    /// Validates structural invariants of the v2 catalog manifest.
    pub fn validate_structure(&self) -> Result<(), CatalogManifestError> {
        if self.schema_version < CATALOG_SCHEMA_VERSION {
            return Err(CatalogManifestError::UnsupportedSchemaVersion(
                self.schema_version,
            ));
        }
        let ts = self.generated_at_utc.trim();
        if ts.is_empty() || DateTime::parse_from_rfc3339(ts).is_err() {
            return Err(CatalogManifestError::InvalidTimestamp(
                self.generated_at_utc.clone(),
            ));
        }
        if self.ttl_seconds == 0 {
            return Err(CatalogManifestError::InvalidTtl);
        }
        if self.items.is_empty() {
            return Err(CatalogManifestError::EmptyItems);
        }
        for item in &self.items {
            if item.id.trim().is_empty() {
                return Err(CatalogManifestError::InvalidItem(
                    item.id.clone(),
                    "empty id",
                ));
            }
            if item.title_ru.trim().is_empty() {
                return Err(CatalogManifestError::InvalidItem(
                    item.id.clone(),
                    "empty title_ru",
                ));
            }
            if !is_allowed_catalog_url(&item.url) {
                return Err(CatalogManifestError::InvalidItem(
                    item.id.clone(),
                    "url must start with https:// or zastava://",
                ));
            }
        }
        Ok(())
    }
}

/// Rejects `incoming` manifests whose `schema_version` or `generated_at_utc`
/// would downgrade `current`.
pub fn validate_catalog_not_downgrade(
    incoming: &CatalogManifestV2,
    current: &CatalogManifestV2,
) -> Result<(), CatalogManifestError> {
    if incoming.schema_version < CATALOG_SCHEMA_VERSION {
        return Err(CatalogManifestError::UnsupportedSchemaVersion(
            incoming.schema_version,
        ));
    }
    if incoming.schema_version < current.schema_version {
        return Err(CatalogManifestError::DowngradeVersion {
            incoming: incoming.schema_version,
            current: current.schema_version,
        });
    }

    let incoming_ts = DateTime::parse_from_rfc3339(incoming.generated_at_utc.trim())
        .map_err(|_| CatalogManifestError::InvalidTimestamp(incoming.generated_at_utc.clone()))?;
    let current_ts = DateTime::parse_from_rfc3339(current.generated_at_utc.trim())
        .map_err(|_| CatalogManifestError::InvalidTimestamp(current.generated_at_utc.clone()))?;

    if incoming.schema_version == current.schema_version && incoming_ts < current_ts {
        return Err(CatalogManifestError::DowngradeTimestamp {
            incoming: incoming.generated_at_utc.clone(),
            current: current.generated_at_utc.clone(),
        });
    }

    Ok(())
}

/// Embedded offline fallback catalog v2 used when offline, uncached, or unconfigured.
pub fn embedded_catalog_manifest_v2() -> CatalogManifestV2 {
    CatalogManifestV2 {
        schema_version: CATALOG_SCHEMA_VERSION,
        generated_at_utc: "2026-11-28T00:00:00Z".to_string(),
        ttl_seconds: DEFAULT_CATALOG_TTL_SECONDS,
        items: vec![
            CatalogItemV2 {
                id: "trial_72h".to_string(),
                kind: CatalogItemKind::Trial72h,
                title_ru: "Прокси для ИИ — 5 дней бесплатно".to_string(),
                subtitle_ru: "Готовый 5-дневный пропуск Прокси для ИИ для нейросетей в 1 клик (сама Застава всегда бесплатна)".to_string(),
                badge_ru: "Прокси для ИИ".to_string(),
                cta_label_ru: "Получить 5 дней Прокси для ИИ".to_string(),
                url: "https://t.me/zastava_app_bot?start=trial_72h".to_string(),
                price_hint_ru: Some("0 ₽ на 5 дней".to_string()),
                enabled: true,
                notes_ru: vec![
                    "Готовый пропуск Прокси для ИИ для спокойной проверки нейросетей — не платный триал бесплатной Заставы.".to_string(),
                ],
            },
            CatalogItemV2 {
                id: "proxy_iproyal".to_string(),
                kind: CatalogItemKind::ProxyIproyal,
                title_ru: "Чистый домашний маршрут (IPRoyal)".to_string(),
                subtitle_ru: "Точечный шлюз только на ИИ-домены — 2 ГБ хватает на месяцы".to_string(),
                badge_ru: "Точечный AI-шлюз".to_string(),
                cta_label_ru: "Выбрать пакет в боте".to_string(),
                url: "https://t.me/zastava_app_bot?start=proxy_iproyal".to_string(),
                price_hint_ru: Some("от 790 ₽ за 2 ГБ".to_string()),
                enabled: true,
                notes_ru: vec![
                    "Видео, обновления ОС и обычные сайты идут мимо пакета, чтобы трафик не сгорал.".to_string(),
                ],
            },
            CatalogItemV2 {
                id: "antigravity_unlock".to_string(),
                kind: CatalogItemKind::AntigravityUnlock,
                title_ru: "Разблокировать Gemini / Antigravity за 3 шага".to_string(),
                subtitle_ru: "Пошаговая инструкция: регион Google, стабильный IP и защита от обрывов".to_string(),
                badge_ru: "3 шага".to_string(),
                cta_label_ru: "Открыть сценарий".to_string(),
                url: "https://t.me/zastava_app_bot?start=antigravity_unlock".to_string(),
                price_hint_ru: None,
                enabled: true,
                notes_ru: vec![
                    "Без сомнительных патчеров и модификации программ на компьютере.".to_string(),
                ],
            },
            CatalogItemV2 {
                id: "concierge_setup".to_string(),
                kind: CatalogItemKind::ConciergeSetup,
                title_ru: "Настройка под ключ".to_string(),
                subtitle_ru: "Поможем подключить готовый маршрут и всё проверить без сложных терминов".to_string(),
                badge_ru: "Помощь 1-на-1".to_string(),
                cta_label_ru: "Оставить заявку".to_string(),
                url: "https://t.me/zastava_app_bot?start=concierge_setup".to_string(),
                price_hint_ru: None,
                enabled: true,
                notes_ru: vec![
                    "Удобно, если не хочется разбираться с серверами и настройками вручную.".to_string(),
                ],
            },
            CatalogItemV2 {
                id: "kupikod".to_string(),
                kind: CatalogItemKind::Kupikod,
                title_ru: "Kupikod — подарочные карты США".to_string(),
                subtitle_ru: "Пополнение отдельного US Apple ID для оплаты подписок через App Store".to_string(),
                badge_ru: "Через App Store".to_string(),
                cta_label_ru: "Перейти в Kupikod".to_string(),
                url: "https://kupikod.com/".to_string(),
                price_hint_ru: Some("от $2".to_string()),
                enabled: true,
                notes_ru: vec![
                    "Начинайте с тестового номинала $2 или $5 и снимите галочку лишней подписки перед оплатой.".to_string(),
                ],
            },
        ],
        signature_ed25519_b64: String::new(),
    }
}
