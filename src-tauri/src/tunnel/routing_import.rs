//! Importer for Happ / Xray / V2RayN JSON routing rules and `v2box://routes?multi=...` URIs.

use std::collections::HashSet;
use std::net::IpAddr;

use base64::Engine;
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};

use crate::state::{
    CustomRoutingRule, RoutingRuleAction, RoutingRuleType, TunnelRoutingConfig,
    sanitize_rule_remark, validate_custom_rule,
};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ImportRoutingResultDto {
    pub added: usize,
    pub skipped_duplicates: usize,
    pub skipped_unsupported: usize,
    pub warnings: Vec<String>,
    pub config: TunnelRoutingConfig,
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct ParsedExternalRouting {
    pub rules: Vec<CustomRoutingRule>,
    pub skipped_unsupported: usize,
    pub warnings: Vec<String>,
}

fn json_str<'a>(obj: &'a Map<String, Value>, keys: &[&str]) -> Option<&'a str> {
    keys.iter().find_map(|k| obj.get(*k)?.as_str())
}

fn json_str_list(obj: &Map<String, Value>, keys: &[&str]) -> Vec<String> {
    let mut out = Vec::new();
    for k in keys {
        match obj.get(*k) {
            Some(Value::String(s)) => out.push(s.clone()),
            Some(Value::Array(arr)) => {
                out.extend(
                    arr.iter()
                        .filter_map(|v| v.as_str().map(ToString::to_string)),
                );
            }
            _ => {}
        }
    }
    out
}

fn json_port_str(obj: &Map<String, Value>) -> String {
    match obj.get("port") {
        Some(Value::String(s)) => s.trim().to_string(),
        Some(Value::Number(n)) => n.to_string(),
        _ => String::new(),
    }
}

pub fn normalize_geoip_tag(tag: &str) -> String {
    let t = tag.trim();
    if t.eq_ignore_ascii_case("private") {
        "private".to_string()
    } else if t.len() == 2 && t.bytes().all(|b| b.is_ascii_alphabetic()) {
        t.to_ascii_uppercase()
    } else {
        t.to_ascii_lowercase()
    }
}

pub fn normalize_rule_dedup_pattern(rule_type: RoutingRuleType, pattern: &str) -> String {
    use RoutingRuleType as R;
    let t = pattern.trim();
    match rule_type {
        R::DomainSuffix
        | R::Domain
        | R::DomainKeyword
        | R::GeoSite
        | R::NetworkPort
        | R::IpCidr => t.to_ascii_lowercase(),
        R::GeoIp => normalize_geoip_tag(t),
        R::DomainRegex | R::ProcessName => t.to_string(),
    }
}

fn push_warn(warnings: &mut Vec<String>, msg: impl Into<String>) {
    let m = msg.into();
    if !warnings.contains(&m) {
        warnings.push(m);
    }
}

type EntryMapper = fn(&str, &mut Vec<String>) -> Result<(RoutingRuleType, String), String>;

fn push_mapped_entries(
    entries: impl Iterator<Item = String>,
    out: &mut ParsedExternalRouting,
    enabled: bool,
    action: RoutingRuleAction,
    remark: Option<&String>,
    mapper: EntryMapper,
) -> bool {
    let mut had_any = false;
    for raw_entry in entries {
        let entry = raw_entry.trim();
        if entry.is_empty() {
            continue;
        }
        had_any = true;
        match mapper(entry, &mut out.warnings) {
            Ok((rt, pat)) => push_validated(out, enabled, rt, pat, action, remark.cloned()),
            Err(msg) => {
                out.skipped_unsupported += 1;
                push_warn(&mut out.warnings, msg);
            }
        }
    }
    had_any
}

fn percent_decode_preserve_plus(input: &str) -> Result<String, String> {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' {
            let hex = bytes
                .get(i + 1..i + 3)
                .and_then(|s| std::str::from_utf8(s).ok())
                .ok_or_else(|| "Некорректное URL-кодирование в ссылке v2box://".to_string())?;
            let val = u8::from_str_radix(hex, 16)
                .map_err(|_| "Некорректный percent-escape в ссылке v2box://".to_string())?;
            out.push(val);
            i += 3;
        } else {
            out.push(bytes[i]);
            i += 1;
        }
    }
    String::from_utf8(out).map_err(|_| "Содержимое v2box:// не является UTF-8".to_string())
}

fn decode_v2box_multi_uri(raw: &str) -> Result<String, String> {
    let trimmed = raw.trim();
    let after = trimmed
        .strip_prefix("v2box://")
        .or_else(|| trimmed.strip_prefix("V2BOX://"))
        .ok_or_else(|| "Ожидается ссылка формата v2box://routes?multi=...".to_string())?;
    let (_, query_frag) = after
        .split_once('?')
        .ok_or_else(|| "В ссылке v2box:// отсутствует параметр ?multi=".to_string())?;
    let query = query_frag.split('#').next().unwrap_or("");
    let multi = query
        .split('&')
        .filter_map(|p| p.split_once('='))
        .find(|(k, _)| k.eq_ignore_ascii_case("multi"))
        .map(|(_, v)| v)
        .ok_or_else(|| "В ссылке v2box:// отсутствует параметр multi=".to_string())?;
    let decoded = percent_decode_preserve_plus(multi)?;
    let b64: String = decoded
        .chars()
        .filter(|c| !c.is_whitespace())
        .map(|c| match c {
            '-' => '+',
            '_' => '/',
            other => other,
        })
        .collect();
    let unpadded = b64.trim_end_matches('=');
    if unpadded.is_empty() {
        return Err("Параметр multi в ссылке v2box:// пуст".to_string());
    }
    let bytes = base64::engine::general_purpose::STANDARD_NO_PAD
        .decode(unpadded)
        .map_err(|e| format!("Не удалось декодировать base64 в v2box://: {e}"))?;
    String::from_utf8(bytes).map_err(|_| "JSON в v2box:// содержит некорректный UTF-8".to_string())
}

fn extract_raw_rule_values(json_str: &str) -> Result<Vec<Value>, String> {
    let val: Value = serde_json::from_str(json_str)
        .map_err(|e| format!("Некорректный JSON правил маршрутизации: {e}"))?;
    match val {
        Value::Array(arr) => Ok(arr),
        Value::Object(mut obj) => {
            if let Some(Value::Array(arr)) = obj.remove("rules") {
                return Ok(arr);
            }
            if let Some(Value::Object(mut routing)) = obj.remove("routing")
                && let Some(Value::Array(arr)) = routing.remove("rules")
            {
                return Ok(arr);
            }
            Ok(vec![Value::Object(obj)])
        }
        _ => Err("Ожидается JSON-массив правил маршрутизации".to_string()),
    }
}

fn parse_action(raw: Option<&str>) -> Option<RoutingRuleAction> {
    match raw?.trim().to_ascii_lowercase().as_str() {
        "direct" => Some(RoutingRuleAction::Direct),
        "proxy" => Some(RoutingRuleAction::Proxy),
        "block" | "reject" => Some(RoutingRuleAction::Reject),
        _ => None,
    }
}

fn warn_custom_geodb(warnings: &mut Vec<String>, entry: &str, kind: &str, tag: &str) {
    let msg = format!(
        "Категория '{entry}' преобразована в {kind}:{tag} — может потребоваться выбор источника Geo-DB (Iran / Loyalsoldier / Runetfreedom)."
    );
    push_warn(warnings, msg);
}

fn map_domain_entry(
    raw_entry: &str,
    warnings: &mut Vec<String>,
) -> Result<(RoutingRuleType, String), String> {
    let entry = raw_entry.trim();
    let Some((prefix, rest)) = entry.split_once(':') else {
        let lower = entry.trim_start_matches('.').to_ascii_lowercase();
        let rt = if entry.contains('.') {
            RoutingRuleType::DomainSuffix
        } else {
            RoutingRuleType::DomainKeyword
        };
        return Ok((rt, lower));
    };
    let lp = prefix.trim().to_ascii_lowercase();
    let target = rest.trim();
    match lp.as_str() {
        "domain" => Ok((
            RoutingRuleType::DomainSuffix,
            target.trim_start_matches('.').to_ascii_lowercase(),
        )),
        "full" => Ok((
            RoutingRuleType::Domain,
            target.trim_start_matches('.').to_ascii_lowercase(),
        )),
        "keyword" => Ok((RoutingRuleType::DomainKeyword, target.to_ascii_lowercase())),
        "regexp" | "regex" => Ok((RoutingRuleType::DomainRegex, target.to_string())),
        "geosite" => Ok((RoutingRuleType::GeoSite, target.to_ascii_lowercase())),
        "ext" => {
            let (file, tag) = target
                .split_once(':')
                .ok_or_else(|| format!("Неподдерживаемый ext-шаблон '{entry}'"))?;
            let (rt, kind, norm) = if file.to_ascii_lowercase().contains("geoip") {
                (RoutingRuleType::GeoIp, "geoip", normalize_geoip_tag(tag))
            } else {
                (
                    RoutingRuleType::GeoSite,
                    "geosite",
                    tag.trim().to_ascii_lowercase(),
                )
            };
            warn_custom_geodb(warnings, entry, kind, &norm);
            Ok((rt, norm))
        }
        p if p.starts_with("geosite") && p.len() > "geosite".len() => {
            let norm = target.to_ascii_lowercase();
            warn_custom_geodb(warnings, entry, "geosite", &norm);
            Ok((RoutingRuleType::GeoSite, norm))
        }
        _ => Err(format!("Неподдерживаемый префикс домена '{entry}'")),
    }
}

fn map_ip_entry(
    raw_entry: &str,
    warnings: &mut Vec<String>,
) -> Result<(RoutingRuleType, String), String> {
    let entry = raw_entry.trim();
    if let Some((prefix, rest)) = entry.split_once(':') {
        let lp = prefix.to_ascii_lowercase();
        if lp == "geoip" {
            return Ok((RoutingRuleType::GeoIp, normalize_geoip_tag(rest)));
        }
        let tag_opt = if lp == "ext" {
            Some(
                rest.split_once(':')
                    .ok_or_else(|| format!("Неподдерживаемый ext-шаблон '{entry}'"))?
                    .1,
            )
        } else if lp.starts_with("geoip") && lp.len() > 5 {
            Some(rest)
        } else {
            None
        };
        if let Some(tag) = tag_opt {
            let norm = normalize_geoip_tag(tag);
            warn_custom_geodb(warnings, entry, "geoip", &norm);
            return Ok((RoutingRuleType::GeoIp, norm));
        }
    }
    if let Ok(ip) = entry.parse::<IpAddr>() {
        let cidr = if let IpAddr::V4(v4) = ip {
            format!("{v4}/32")
        } else {
            format!("{ip}/128")
        };
        return Ok((RoutingRuleType::IpCidr, cidr));
    }
    if entry.contains('/') {
        return Ok((RoutingRuleType::IpCidr, entry.to_ascii_lowercase()));
    }
    Err(format!("Некорректный IP/CIDR или GeoIP '{entry}'"))
}

fn push_validated(
    out: &mut ParsedExternalRouting,
    enabled: bool,
    rule_type: RoutingRuleType,
    pattern: String,
    action: RoutingRuleAction,
    remark: Option<String>,
) {
    let c = CustomRoutingRule {
        id: String::new(),
        enabled,
        rule_type,
        pattern,
        action,
        remark,
    };
    if let Err(err) = validate_custom_rule(&c) {
        out.skipped_unsupported += 1;
        push_warn(&mut out.warnings, format!("Пропущено правило: {err}"));
    } else {
        out.rules.push(c);
    }
}

fn process_external_item(obj: &Map<String, Value>, out: &mut ParsedExternalRouting) {
    let enabled = obj
        .get("enabled")
        .or_else(|| obj.get("isEnable"))
        .and_then(Value::as_bool)
        .unwrap_or(true);
    let remark = sanitize_rule_remark(json_str(obj, &["remarks", "remark"]));
    let action_raw = json_str(obj, &["outboundTag", "tag"]);
    let Some(action) = parse_action(action_raw) else {
        out.skipped_unsupported += 1;
        let label = remark.as_deref().unwrap_or("без имени");
        push_warn(
            &mut out.warnings,
            format!(
                "Правило '{label}' пропущено: неподдерживаемое действие '{}'",
                action_raw.unwrap_or("")
            ),
        );
        return;
    };

    let domains = json_str_list(obj, &["domain", "list"]).into_iter();
    let mut had_any = push_mapped_entries(
        domains,
        out,
        enabled,
        action,
        remark.as_ref(),
        map_domain_entry,
    );
    let ips = json_str_list(obj, &["ip", "listIP"]).into_iter();
    had_any |= push_mapped_entries(ips, out, enabled, action, remark.as_ref(), map_ip_entry);

    let port_str = json_port_str(obj);
    let net_str = json_str(obj, &["network"])
        .unwrap_or("")
        .trim()
        .to_ascii_lowercase();
    if !port_str.is_empty() {
        let proto = match net_str.as_str() {
            "" | "any" | "tcp,udp" | "udp,tcp" => Some("any"),
            "udp" => Some("udp"),
            "tcp" => Some("tcp"),
            other => {
                out.skipped_unsupported += 1;
                push_warn(
                    &mut out.warnings,
                    format!("Неподдерживаемая сеть '{other}' для порта '{port_str}'"),
                );
                None
            }
        };
        if let Some(proto) = proto {
            for p in port_str.split(',').map(str::trim).filter(|s| !s.is_empty()) {
                push_validated(
                    out,
                    enabled,
                    RoutingRuleType::NetworkPort,
                    format!("{proto}:{p}"),
                    action,
                    remark.clone(),
                );
            }
        }
    } else if !had_any && !net_str.is_empty() {
        out.skipped_unsupported += 1;
        push_warn(
            &mut out.warnings,
            format!("Правило с сетью '{net_str}' без порта пропущено"),
        );
    }
}

/// Parses Happ/Xray/V2RayN JSON rules or `v2box://routes?multi=...` into validated `CustomRoutingRule`s.
pub fn parse_external_routing_rules(raw: &str) -> Result<ParsedExternalRouting, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(
            "Вставьте JSON правил (Happ/Xray) или ссылку v2box://routes?multi=...".to_string(),
        );
    }
    let json_payload = if trimmed.len() >= 8 && trimmed[..8].eq_ignore_ascii_case("v2box://") {
        decode_v2box_multi_uri(trimmed)?
    } else {
        trimmed.to_string()
    };

    let raw_items = extract_raw_rule_values(&json_payload)?;
    let mut out = ParsedExternalRouting::default();
    for (idx, val) in raw_items.into_iter().enumerate() {
        if let Some(obj) = val.as_object() {
            process_external_item(obj, &mut out);
        } else {
            out.skipped_unsupported += 1;
            push_warn(
                &mut out.warnings,
                format!("Элемент #{idx} пропущен: ожидался объект правила"),
            );
        }
    }
    Ok(out)
}

fn rule_dedup_key(r: &CustomRoutingRule) -> (RoutingRuleType, String, RoutingRuleAction) {
    (
        r.rule_type,
        normalize_rule_dedup_pattern(r.rule_type, &r.pattern),
        r.action,
    )
}

/// Deduplicates and merges parsed external rules into `existing` while enforcing `max_rules`.
pub fn merge_imported_routing_rules(
    existing: &mut TunnelRoutingConfig,
    parsed: ParsedExternalRouting,
    max_rules: usize,
) -> Result<ImportRoutingResultDto, String> {
    let mut seen: HashSet<_> = existing.custom_rules.iter().map(rule_dedup_key).collect();
    let mut to_add = Vec::new();
    let mut skipped_duplicates = 0usize;

    for mut rule in parsed.rules {
        if !seen.insert(rule_dedup_key(&rule)) {
            skipped_duplicates += 1;
            continue;
        }
        rule.id = format!("rule-{}", uuid::Uuid::new_v4().simple());
        rule.remark = sanitize_rule_remark(rule.remark.as_deref());
        to_add.push(rule);
    }

    let total_after = existing.custom_rules.len() + to_add.len();
    if total_after > max_rules {
        return Err(format!(
            "Импорт превысит лимит пользовательских правил ({total_after} > {max_rules})."
        ));
    }

    let added = to_add.len();
    existing.custom_rules.extend(to_add);
    Ok(ImportRoutingResultDto {
        added,
        skipped_duplicates,
        skipped_unsupported: parsed.skipped_unsupported,
        warnings: parsed.warnings,
        config: existing.clone(),
    })
}
