//! Schema v5.0.0 state structs: core tunnel mode, transport mode, failover policy, and
//! sidecar verification metadata (Layer 1 — strictly independent of `crate::tunnel`).

use std::collections::BTreeMap;
use std::net::IpAddr;

use serde::{Deserialize, Serialize};

fn default_true() -> bool {
    true
}

/// Built-in v2box/Happ-style routing presets stored in `V50State`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct RoutingPresets {
    #[serde(default = "default_true")]
    pub ru_direct: bool,
    #[serde(default)]
    pub social_proxy: bool,
    #[serde(default)]
    pub ads_reject: bool,
    #[serde(default = "default_true")]
    pub lan_direct: bool,
}

impl Default for RoutingPresets {
    fn default() -> Self {
        Self {
            ru_direct: true,
            social_proxy: false,
            ads_reject: false,
            lan_direct: true,
        }
    }
}

/// Supported selectable Geo-DB upstream presets stored in `V50State`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum GeoSourcePreset {
    #[default]
    Metacubex,
    V2fly,
    Loyalsoldier,
    Runetfreedom,
    Iran,
    Custom,
}

/// Persistent Geo-DB source configuration (`preset` + optional custom HTTPS URLs).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(default)]
pub struct GeoSourceConfig {
    #[serde(default)]
    pub preset: GeoSourcePreset,
    #[serde(default)]
    pub custom_geosite_url: Option<String>,
    #[serde(default)]
    pub custom_geoip_url: Option<String>,
}

/// Supported custom rule match types compiled to `mihomo` rules.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RoutingRuleType {
    DomainSuffix,
    Domain,
    DomainKeyword,
    DomainRegex,
    IpCidr,
    NetworkPort,
    #[serde(alias = "geosite")]
    GeoSite,
    #[serde(alias = "geoip")]
    GeoIp,
    ProcessName,
}

/// Target routing action for a custom rule.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RoutingRuleAction {
    Direct,
    Proxy,
    Reject,
}

/// User-defined routing rule with strict validation against Clash/YAML injection.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct CustomRoutingRule {
    pub id: String,
    #[serde(default = "default_true")]
    pub enabled: bool,
    pub rule_type: RoutingRuleType,
    pub pattern: String,
    pub action: RoutingRuleAction,
    #[serde(default)]
    pub remark: Option<String>,
}

impl Default for CustomRoutingRule {
    fn default() -> Self {
        Self {
            id: String::new(),
            enabled: true,
            rule_type: RoutingRuleType::DomainSuffix,
            pattern: String::new(),
            action: RoutingRuleAction::Proxy,
            remark: None,
        }
    }
}

/// Persistent routing presets, Geo-DB source, and custom rules configuration in `V50State`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(default)]
pub struct TunnelRoutingConfig {
    #[serde(default)]
    pub presets: RoutingPresets,
    #[serde(default)]
    pub custom_rules: Vec<CustomRoutingRule>,
    #[serde(default)]
    pub geo_source: GeoSourceConfig,
}

pub const MAX_GEO_SOURCE_URL_LEN: usize = 1024;
pub const MAX_RULE_REMARK_CHARS: usize = 80;

fn normalize_https_geo_url(raw: Option<String>, label: &str) -> Result<Option<String>, String> {
    let Some(value) = raw else {
        return Ok(None);
    };
    if value.chars().any(|c| c.is_control()) {
        return Err(format!(
            "URL {label} содержит недопустимые управляющие символы"
        ));
    }
    let trimmed = value.trim();
    if trimmed.is_empty() {
        return Ok(None);
    }
    if trimmed.len() > MAX_GEO_SOURCE_URL_LEN {
        return Err(format!(
            "URL {label} слишком длинный (максимум {MAX_GEO_SOURCE_URL_LEN} символов)"
        ));
    }
    if trimmed.chars().any(|c| c.is_whitespace()) {
        return Err(format!("URL {label} не должен содержать пробелы"));
    }
    let parsed = url::Url::parse(trimmed).map_err(|e| format!("Некорректный URL {label}: {e}"))?;
    if !parsed.scheme().eq_ignore_ascii_case("https") || parsed.host_str().is_none_or(str::is_empty)
    {
        return Err(format!("URL {label} должен начинаться с https://"));
    }
    Ok(Some(trimmed.to_string()))
}

/// Validates and normalizes `GeoSourceConfig` (`https://` only, no control/whitespace, <= 1024 chars).
pub fn validate_geo_source_config(cfg: &mut GeoSourceConfig) -> Result<(), String> {
    cfg.custom_geosite_url = normalize_https_geo_url(cfg.custom_geosite_url.take(), "geosite.dat")?;
    cfg.custom_geoip_url = normalize_https_geo_url(cfg.custom_geoip_url.take(), "geoip.dat")?;
    if cfg.preset == GeoSourcePreset::Custom
        && cfg.custom_geosite_url.is_none()
        && cfg.custom_geoip_url.is_none()
    {
        return Err(
            "Для собственного источника Geo-DB укажите HTTPS-ссылку на geosite.dat и/или geoip.dat"
                .to_string(),
        );
    }
    Ok(())
}

/// Strips control chars, trims, and truncates rule remarks to 80 characters.
pub fn sanitize_rule_remark(raw: Option<&str>) -> Option<String> {
    let cleaned: String = raw?.chars().filter(|c| !c.is_control()).collect();
    let truncated: String = cleaned.trim().chars().take(MAX_RULE_REMARK_CHARS).collect();
    let final_str = truncated.trim().to_string();
    if final_str.is_empty() {
        None
    } else {
        Some(final_str)
    }
}

/// Parses and validates `<udp|tcp|any>:<port[-port]>` patterns for `NetworkPort` rules.
pub fn parse_network_port_pattern(pattern: &str) -> Result<(&'static str, String), String> {
    let trimmed = pattern.trim();
    if trimmed.is_empty() || trimmed.chars().any(|c| c.is_control()) {
        return Err("Шаблон протокола/порта не может быть пустым".to_string());
    }
    let Some((raw_proto, raw_ports)) = trimmed.split_once(':') else {
        return Err(format!(
            "Ожидается формат <udp|tcp|any>:<port[-port]>: '{trimmed}'"
        ));
    };
    let proto = match raw_proto.trim().to_ascii_lowercase().as_str() {
        "udp" => "udp",
        "tcp" => "tcp",
        "any" => "any",
        _ => {
            return Err(format!(
                "Протокол должен быть udp, tcp или any: '{trimmed}'"
            ));
        }
    };
    let port_spec = raw_ports.trim();
    let parse_port = |s: &str| -> Result<u16, String> {
        if s.is_empty() || !s.bytes().all(|b| b.is_ascii_digit()) {
            return Err(format!("Некорректный номер порта: '{trimmed}'"));
        }
        let port: u16 = s
            .parse()
            .map_err(|_| format!("Порт вне диапазона 1..=65535: '{trimmed}'"))?;
        if port == 0 {
            return Err(format!(
                "Порт должен быть в диапазоне 1..=65535: '{trimmed}'"
            ));
        }
        Ok(port)
    };
    let normalized_ports = if let Some((start_s, end_s)) = port_spec.split_once('-') {
        let start = parse_port(start_s.trim())?;
        let end = parse_port(end_s.trim())?;
        if start > end {
            return Err(format!("Начальный порт больше конечного: '{trimmed}'"));
        }
        format!("{start}-{end}")
    } else {
        let port = parse_port(port_spec)?;
        format!("{port}")
    };
    Ok((proto, normalized_ports))
}

fn has_forbidden_injection_chars(s: &str, allow_colon_slash: bool) -> bool {
    s.chars().any(|c| {
        if c.is_control() {
            return true;
        }
        if matches!(
            c,
            ',' | '\''
                | '"'
                | '{'
                | '}'
                | '['
                | ']'
                | '#'
                | '&'
                | '*'
                | '?'
                | '|'
                | '>'
                | '<'
                | '%'
                | '@'
                | '`'
                | '\\'
                | ';'
                | '='
                | '!'
                | '$'
                | '~'
                | '^'
                | '('
                | ')'
                | '+'
        ) {
            return true;
        }
        !allow_colon_slash && matches!(c, ':' | '/')
    })
}

fn is_valid_domain_pattern(pattern: &str) -> bool {
    if pattern.is_empty()
        || pattern.len() > 253
        || pattern.starts_with('.')
        || pattern.ends_with('.')
    {
        return false;
    }
    pattern.split('.').all(|label| {
        !label.is_empty()
            && label.len() <= 63
            && !label.starts_with('-')
            && !label.ends_with('-')
            && label.chars().all(|c| c.is_ascii_alphanumeric() || c == '-')
    })
}

/// Validates a custom routing rule, rejecting empty patterns, control/YAML/Clash injection
/// characters, invalid regex/network-port specs, invalid CIDRs, and invalid domain/geo/process patterns.
pub fn validate_custom_rule(rule: &CustomRoutingRule) -> Result<(), String> {
    if rule.id.chars().any(|c| c.is_control() || c == ',') {
        return Err("Идентификатор правила содержит недопустимые символы".to_string());
    }
    if let Some(remark) = &rule.remark
        && (remark.chars().any(|c| c.is_control())
            || remark.chars().count() > MAX_RULE_REMARK_CHARS)
    {
        return Err(
            "Комментарий правила содержит управляющие символы или длиннее 80 символов".to_string(),
        );
    }
    if rule.rule_type == RoutingRuleType::DomainRegex {
        if rule.pattern.chars().any(|c| c.is_control()) || rule.pattern.contains(',') {
            return Err(
                "Регулярное выражение содержит управляющие символы или запятую".to_string(),
            );
        }
    } else if has_forbidden_injection_chars(
        &rule.pattern,
        matches!(
            rule.rule_type,
            RoutingRuleType::IpCidr | RoutingRuleType::NetworkPort
        ),
    ) {
        return Err("Шаблон правила содержит недопустимые или управляющие символы".to_string());
    }
    let pattern = rule.pattern.trim();
    if pattern.is_empty() {
        return Err("Шаблон правила не может быть пустым".to_string());
    }
    if pattern.len() > 256 {
        return Err("Шаблон правила слишком длинный (максимум 256 символов)".to_string());
    }
    match rule.rule_type {
        RoutingRuleType::DomainSuffix | RoutingRuleType::Domain => {
            if !is_valid_domain_pattern(pattern) {
                return Err(format!("Некорректный домен в правиле: '{pattern}'"));
            }
        }
        RoutingRuleType::DomainKeyword => {
            if !pattern
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_'))
            {
                return Err(format!("Некорректное ключевое слово домена: '{pattern}'"));
            }
        }
        RoutingRuleType::DomainRegex => {
            regex::Regex::new(pattern)
                .map_err(|e| format!("Некорректное регулярное выражение: {e}"))?;
        }
        RoutingRuleType::NetworkPort => {
            parse_network_port_pattern(pattern)?;
        }
        RoutingRuleType::IpCidr => {
            let Some((ip_str, prefix_str)) = pattern.split_once('/') else {
                return Err(format!(
                    "CIDR должен содержать префикс маски (например 1.2.3.0/24): '{pattern}'"
                ));
            };
            if prefix_str.is_empty() || !prefix_str.bytes().all(|b| b.is_ascii_digit()) {
                return Err(format!("Некорректная длина префикса CIDR: '{pattern}'"));
            }
            let ip: IpAddr = ip_str
                .parse()
                .map_err(|_| format!("Некорректный IP-адрес в CIDR: '{pattern}'"))?;
            let prefix: u8 = prefix_str
                .parse()
                .map_err(|_| format!("Некорректная маска CIDR: '{pattern}'"))?;
            let max_prefix = if ip.is_ipv4() { 32 } else { 128 };
            if prefix > max_prefix {
                return Err(format!(
                    "Маска CIDR выходит за пределы /{max_prefix}: '{pattern}'"
                ));
            }
        }
        RoutingRuleType::GeoSite => {
            if pattern.len() > 64
                || !pattern
                    .chars()
                    .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
            {
                return Err(format!("Некорректная категория GeoSite: '{pattern}'"));
            }
        }
        RoutingRuleType::GeoIp => {
            if pattern.len() < 2
                || pattern.len() > 32
                || !pattern
                    .chars()
                    .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
            {
                return Err(format!("Некорректный код GeoIP: '{pattern}'"));
            }
        }
        RoutingRuleType::ProcessName => {
            if pattern.len() > 128
                || !pattern
                    .chars()
                    .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_' | ' '))
            {
                return Err(format!("Некорректное имя процесса: '{pattern}'"));
            }
        }
    }
    Ok(())
}

/// Primary routing strategy for the v5.0 core tunnel engine.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum CoreTunnelMode {
    /// Route only AI providers and configured AI/OAuth endpoints through the tunnel (default).
    #[default]
    SmartAiTunnel,
    /// Route all non-Russian traffic through the tunnel while keeping `.ru`/`.su`/RF local direct.
    FullVpnExceptRu,
}

/// Local interception / transport mechanism for the v5.0 core tunnel.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum CoreTunnelTransportMode {
    /// Automatically choose TUN / mixed-port / PAC based on platform privileges and availability.
    #[default]
    Auto,
    /// Force legacy PAC + HTTP/SOCKS5 local gateway compatibility mode.
    PacCompat,
}

/// Upstream recovery policy when the active tunnel node fails health checks.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum FailoverPolicy {
    /// Automatically fail over to the next healthy node in the active profile.
    AutoFallback,
    /// Keep the selected node pinned until the user switches manually (fail-closed, default).
    #[default]
    Manual,
}

/// Persistent v5.0.0 core-tunnel configuration embedded in `AppStateData`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(default)]
pub struct V50State {
    pub tunnel_mode: CoreTunnelMode,
    pub transport_mode: CoreTunnelTransportMode,
    pub failover_policy: FailoverPolicy,
    pub tunnel_profile_id: Option<String>,
    pub last_sidecar_sha256: Option<String>,
    pub xray_fallback_enabled: bool,
    #[serde(default)]
    pub selected_tunnel_node: Option<String>,
    #[serde(default)]
    pub provider_tunnel_nodes: BTreeMap<String, String>,
    /// True while the v5.0 Core Tunnel Engine is actively running as primary egress.
    #[serde(default)]
    pub tunnel_active_primary: bool,
    /// Last user-confirmed / pinned tunnel node name under `strict_pinning_enabled`.
    #[serde(default)]
    pub pinned_tunnel_node: Option<String>,
    /// Last user-confirmed / pinned tunnel node `host:port` so reconnecting the same server
    /// after its resolved exit IP is pinned does not re-trigger A2 repin prompts.
    #[serde(default)]
    pub pinned_tunnel_server: Option<String>,
    /// v2box/Happ-style routing presets and validated custom rules for `compile_mihomo`.
    #[serde(default)]
    pub routing_rules: TunnelRoutingConfig,
}

impl V50State {
    /// Redacts any sensitive fields before exposing `AppStateData` to the UI.
    /// Raw tunnel credentials and subscription URLs live in `routes`/secret storage, not `V50State`.
    pub fn redact_for_ui(&mut self) {}
}

#[cfg(test)]
#[path = "schema_v50_tests.rs"]
mod tests;
