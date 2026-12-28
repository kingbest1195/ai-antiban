//! Layer 0 schema, RFC 1950 `zlib` framing, and URI parser for `PairBundleV2` (`zastava://pair`).

#[cfg(test)]
#[path = "pair_bundle_tests.rs"]
mod tests;

use std::collections::{BTreeMap, HashSet};
use std::io::{Read, Write};
use std::net::IpAddr;

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use flate2::Compression;
use flate2::read::ZlibDecoder;
use flate2::write::ZlibEncoder;
use serde::{Deserialize, Serialize};
use thiserror::Error;
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use super::setup_bundle::SetupBundleError;
use super::setup_bundle_validate::{
    normalize_route_scheme, validate_https_public_url, validate_route_key_security,
};

/// Current `PairBundle` schema and URI version.
pub const PAIR_BUNDLE_VERSION: u32 = 2;
/// Maximum compressed payload size allowed inside a single static QR code.
pub const PAIR_STATIC_QR_MAX_BYTES: usize = 1536;
/// Maximum decompressed JSON size allowed when inflating a `PairBundleV2` (zip-bomb protection).
pub const PAIR_MAX_DECOMPRESSED_BYTES: usize = 2 * 1024 * 1024;

#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum PairBundleError {
    #[error("Неподдерживаемая версия PairBundle: {0} (ожидается 2)")]
    InvalidVersion(u32),
    #[error("Некорректное поле PairBundle: {0}")]
    InvalidField(&'static str),
    #[error("{0}")]
    SecurityViolation(#[from] SetupBundleError),
    #[error("Ошибка сериализации PairBundle: {0}")]
    Serialization(String),
    #[error("Ошибка сжатия/распаковки zlib: {0}")]
    Compression(String),
    #[error("Размер распакованного PairBundle превышает допустимый лимит")]
    PayloadTooLarge,
    #[error("Некорректный URI сопряжения: {0}")]
    InvalidUri(&'static str),
    #[error("PIN запрещён в URI/QR-коде сопряжения")]
    PinNotAllowedInUri,
    #[error("Некорректное base64url значение для поля {0}")]
    InvalidBase64(&'static str),
    #[error("Некорректная длина поля {field}: получено {actual}, ожидается {expected}")]
    InvalidLength {
        field: &'static str,
        expected: usize,
        actual: usize,
    },
    #[error("Некорректный 6-значный PIN")]
    InvalidPin,
    #[error("Неверный PIN или повреждённый HMAC")]
    PinVerificationFailed,
    #[error("Парольная фраза должна содержать не менее 8 символов")]
    InvalidPassphrase,
    #[error("Недопустимое число итераций KDF: {0}")]
    InvalidKdfIters(u32),
    #[error("Некорректный заголовок резервной копии: {0}")]
    InvalidBackupHeader(&'static str),
    #[error("Криптографическая ошибка: {0}")]
    CryptoError(&'static str),
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct PairBundleRoute {
    pub name: String,
    pub raw_key: String,
    #[serde(default)]
    pub sub_url: Option<String>,
    #[serde(default)]
    pub is_default: bool,
    pub scheme: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct PairBundleNetwork {
    #[serde(default = "default_true")]
    pub hide_ip_mode: bool,
    #[serde(default = "default_true")]
    pub split_tunnel_mode: bool,
    #[serde(default)]
    pub proxy_github_oauth: bool,
    #[serde(default)]
    pub proxy_x_oauth: bool,
    #[serde(default)]
    pub proxy_perplexity: bool,
    #[serde(default = "default_true")]
    pub sync_ai_tz_enabled: bool,
    #[serde(default = "default_true")]
    pub ru_direct: bool,
    #[serde(default)]
    pub social_proxy: bool,
    #[serde(default)]
    pub ads_reject: bool,
    #[serde(default)]
    pub custom_ai_domains: Vec<String>,
}

impl Default for PairBundleNetwork {
    fn default() -> Self {
        Self {
            hide_ip_mode: true,
            split_tunnel_mode: true,
            proxy_github_oauth: false,
            proxy_x_oauth: false,
            proxy_perplexity: false,
            sync_ai_tz_enabled: true,
            ru_direct: true,
            social_proxy: false,
            ads_reject: false,
            custom_ai_domains: Vec::new(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct PairBundleShields {
    #[serde(default)]
    pub strict_pinning_enabled: bool,
    #[serde(default = "default_true")]
    pub fail_closed: bool,
    #[serde(default)]
    pub pinned_ips: Vec<String>,
}

impl Default for PairBundleShields {
    fn default() -> Self {
        Self {
            strict_pinning_enabled: false,
            fail_closed: true,
            pinned_ips: Vec::new(),
        }
    }
}

/// Clean Room profile metadata only — strictly NO cookies, passwords, or session tokens.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct PairBundleCleanRoomProfile {
    pub id: String,
    pub label: String,
    pub provider: String,
    pub country: String,
    pub timezone: String,
    pub lang: String,
}

/// Optional user API keys (unchecked by default during export; redacted in `Debug`, zeroized on drop).
#[derive(Clone, Default, Serialize, Deserialize, PartialEq, Eq, Zeroize, ZeroizeOnDrop)]
#[serde(deny_unknown_fields)]
pub struct PairBundleApiKeys {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub deepseek: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub openrouter: Option<String>,
}

impl std::fmt::Debug for PairBundleApiKeys {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PairBundleApiKeys")
            .field("deepseek", &self.deepseek.as_ref().map(|_| "<redacted>"))
            .field(
                "openrouter",
                &self.openrouter.as_ref().map(|_| "<redacted>"),
            )
            .finish()
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct PairBundleV2 {
    pub schema_version: u32,
    pub created_at_utc: String,
    #[serde(default)]
    pub routes: Vec<PairBundleRoute>,
    #[serde(default)]
    pub provider_routes: BTreeMap<String, String>,
    #[serde(default)]
    pub network: PairBundleNetwork,
    #[serde(default)]
    pub shields: PairBundleShields,
    #[serde(default)]
    pub clean_room: Vec<PairBundleCleanRoomProfile>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub api_keys: Option<PairBundleApiKeys>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub guard_pairing_code: Option<String>,
}

/// Parameters encoded in `zastava://pair?v=2&...` (never contains the 6-digit PIN).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PairUriParams {
    pub version: u32,
    pub ip: IpAddr,
    pub port: u16,
    pub pk: [u8; 32],
    pub nonce: [u8; 16],
    pub exp_unix: u64,
}

fn default_true() -> bool {
    true
}
fn has_control(s: &str) -> bool {
    s.chars().any(char::is_control)
}

fn validate_label(raw: &str, field: &'static str, max_chars: usize) -> Result<(), PairBundleError> {
    let t = raw.trim();
    if t.is_empty() || t.chars().count() > max_chars || has_control(t) {
        return Err(PairBundleError::InvalidField(field));
    }
    Ok(())
}

impl PairBundleV2 {
    /// Validates schema version, route schemes/keys, HTTPS subscription URLs, and profile metadata.
    pub fn validate(&self) -> Result<(), PairBundleError> {
        if self.schema_version != PAIR_BUNDLE_VERSION {
            return Err(PairBundleError::InvalidVersion(self.schema_version));
        }
        chrono::DateTime::parse_from_rfc3339(self.created_at_utc.trim())
            .map_err(|_| PairBundleError::InvalidField("created_at_utc"))?;

        let (mut seen, mut defaults) = (HashSet::new(), 0usize);
        for route in &self.routes {
            validate_label(&route.name, "routes[].name", 64)?;
            if !seen.insert(route.name.trim().to_ascii_lowercase()) {
                return Err(PairBundleError::InvalidField("duplicate route name"));
            }
            let validated_key = validate_route_key_security(&route.raw_key)?;
            let raw_scheme = validated_key
                .split_once("://")
                .map(|(s, _)| s)
                .ok_or(PairBundleError::InvalidField("routes[].raw_key scheme"))?;
            let canonical = normalize_route_scheme(raw_scheme)
                .ok_or(PairBundleError::InvalidField("routes[].scheme"))?;
            if route.scheme != canonical {
                return Err(PairBundleError::InvalidField(
                    "routes[].scheme must be canonical",
                ));
            }
            if let Some(ref sub) = route.sub_url
                && !sub.trim().is_empty()
            {
                validate_https_public_url(sub)?;
            }
            defaults += usize::from(route.is_default);
        }
        if defaults > 1 {
            return Err(PairBundleError::InvalidField("multiple default routes"));
        }
        for (k, v) in &self.provider_routes {
            validate_label(k, "provider_routes key", 64)?;
            validate_label(v, "provider_routes value", 64)?;
        }
        for d in &self.network.custom_ai_domains {
            validate_label(d, "network.custom_ai_domains", 253)?;
            if d.chars().any(char::is_whitespace) {
                return Err(PairBundleError::InvalidField("network.custom_ai_domains"));
            }
        }
        for ip in &self.shields.pinned_ips {
            ip.trim()
                .parse::<IpAddr>()
                .map_err(|_| PairBundleError::InvalidField("shields.pinned_ips"))?;
        }
        for p in &self.clean_room {
            validate_label(&p.id, "clean_room[].id", 64)?;
            validate_label(&p.label, "clean_room[].label", 64)?;
            validate_label(&p.provider, "clean_room[].provider", 64)?;
            validate_label(&p.country, "clean_room[].country", 16)?;
            validate_label(&p.timezone, "clean_room[].timezone", 64)?;
            validate_label(&p.lang, "clean_room[].lang", 32)?;
            if p.id.contains(['/', '\\']) || p.id.contains("..") {
                return Err(PairBundleError::InvalidField("clean_room[].id"));
            }
        }
        if let Some(ref code) = self.guard_pairing_code {
            let t = code.trim();
            if t.len() != 6 || !t.bytes().all(|b| b.is_ascii_alphanumeric()) {
                return Err(PairBundleError::InvalidField("guard_pairing_code"));
            }
        }
        Ok(())
    }
}

/// Validates, JSON-serializes, and compresses a `PairBundleV2` using RFC 1950 `zlib`.
pub fn encode_pair_bundle_zlib(bundle: &PairBundleV2) -> Result<Vec<u8>, PairBundleError> {
    bundle.validate()?;
    let json = Zeroizing::new(
        serde_json::to_vec(bundle).map_err(|e| PairBundleError::Serialization(e.to_string()))?,
    );
    let mut enc = ZlibEncoder::new(Vec::new(), Compression::default());
    enc.write_all(&json)
        .map_err(|e| PairBundleError::Compression(e.to_string()))?;
    enc.finish()
        .map_err(|e| PairBundleError::Compression(e.to_string()))
}

/// Decompresses an RFC 1950 `zlib` payload with a strict zip-bomb limit, parses, and validates `PairBundleV2`.
pub fn decode_pair_bundle_zlib(compressed: &[u8]) -> Result<PairBundleV2, PairBundleError> {
    if compressed.is_empty() {
        return Err(PairBundleError::Compression("empty zlib payload".into()));
    }
    let mut raw = Zeroizing::new(Vec::new());
    ZlibDecoder::new(compressed)
        .take((PAIR_MAX_DECOMPRESSED_BYTES + 1) as u64)
        .read_to_end(&mut raw)
        .map_err(|e| PairBundleError::Compression(e.to_string()))?;
    if raw.len() > PAIR_MAX_DECOMPRESSED_BYTES {
        return Err(PairBundleError::PayloadTooLarge);
    }
    let bundle: PairBundleV2 =
        serde_json::from_slice(&raw).map_err(|e| PairBundleError::Serialization(e.to_string()))?;
    bundle.validate()?;
    Ok(bundle)
}

/// Formats `zastava://pair?v=2&ip=<lan_ip>&port=<port>&pk=<b64u>&nonce=<b64u>&exp=<unix_ts>`.
pub fn format_pair_uri(params: &PairUriParams) -> String {
    format!(
        "zastava://pair?v={}&ip={}&port={}&pk={}&nonce={}&exp={}",
        params.version,
        params.ip,
        params.port,
        URL_SAFE_NO_PAD.encode(params.pk),
        URL_SAFE_NO_PAD.encode(params.nonce),
        params.exp_unix
    )
}

pub(crate) fn decode_b64u_fixed<const N: usize>(
    raw: &str,
    field: &'static str,
) -> Result<[u8; N], PairBundleError> {
    let bytes = URL_SAFE_NO_PAD
        .decode(raw)
        .map_err(|_| PairBundleError::InvalidBase64(field))?;
    let actual = bytes.len();
    bytes
        .try_into()
        .map_err(|_| PairBundleError::InvalidLength {
            field,
            expected: N,
            actual,
        })
}

/// Parses and strictly validates a `zastava://pair?v=2&...` URI, rejecting any `pin=` parameter.
pub fn parse_pair_uri(raw: &str) -> Result<PairUriParams, PairBundleError> {
    let clean = raw.trim();
    if clean.is_empty() || has_control(clean) || clean.chars().any(char::is_whitespace) {
        return Err(PairBundleError::InvalidUri("empty or contains whitespace"));
    }
    let parsed =
        url::Url::parse(clean).map_err(|_| PairBundleError::InvalidUri("malformed URL"))?;
    if !parsed.scheme().eq_ignore_ascii_case("zastava")
        || !parsed
            .host_str()
            .is_some_and(|h| h.eq_ignore_ascii_case("pair"))
        || !matches!(parsed.path(), "" | "/")
        || parsed.fragment().is_some()
    {
        return Err(PairBundleError::InvalidUri("expected zastava://pair"));
    }
    let (mut version, mut ip, mut port, mut pk, mut nonce, mut exp_unix) =
        (None, None, None, None, None, None);
    for (k, v) in parsed.query_pairs() {
        if k.eq_ignore_ascii_case("pin") {
            return Err(PairBundleError::PinNotAllowedInUri);
        }
        match k.as_ref() {
            "v" if version.is_none() => {
                let pv = v
                    .parse::<u32>()
                    .map_err(|_| PairBundleError::InvalidUri("invalid v"))?;
                if pv != PAIR_BUNDLE_VERSION {
                    return Err(PairBundleError::InvalidVersion(pv));
                }
                version = Some(pv);
            }
            "ip" if ip.is_none() => {
                ip = Some(
                    v.parse::<IpAddr>()
                        .map_err(|_| PairBundleError::InvalidUri("invalid ip"))?,
                )
            }
            "port" if port.is_none() => {
                let p = v
                    .parse::<u16>()
                    .map_err(|_| PairBundleError::InvalidUri("invalid port"))?;
                if p == 0 {
                    return Err(PairBundleError::InvalidUri("port must be > 0"));
                }
                port = Some(p);
            }
            "pk" if pk.is_none() => pk = Some(decode_b64u_fixed::<32>(&v, "pk")?),
            "nonce" if nonce.is_none() => nonce = Some(decode_b64u_fixed::<16>(&v, "nonce")?),
            "exp" if exp_unix.is_none() => {
                let e = v
                    .parse::<u64>()
                    .map_err(|_| PairBundleError::InvalidUri("invalid exp"))?;
                if e == 0 {
                    return Err(PairBundleError::InvalidUri("exp must be > 0"));
                }
                exp_unix = Some(e);
            }
            _ => {
                return Err(PairBundleError::InvalidUri(
                    "unexpected or duplicate query parameter",
                ));
            }
        }
    }
    Ok(PairUriParams {
        version: version.ok_or(PairBundleError::InvalidUri("missing v"))?,
        ip: ip.ok_or(PairBundleError::InvalidUri("missing ip"))?,
        port: port.ok_or(PairBundleError::InvalidUri("missing port"))?,
        pk: pk.ok_or(PairBundleError::InvalidUri("missing pk"))?,
        nonce: nonce.ok_or(PairBundleError::InvalidUri("missing nonce"))?,
        exp_unix: exp_unix.ok_or(PairBundleError::InvalidUri("missing exp"))?,
    })
}
