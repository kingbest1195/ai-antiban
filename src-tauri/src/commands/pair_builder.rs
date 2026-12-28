//! Layer 3 builder converting `AppStateData` (plus optional opt-in secrets) into `PairBundleV2`.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::net::IpAddr;
use std::path::Path;

use chrono::{SecondsFormat, Utc};
use serde::{Deserialize, Serialize};

use crate::auditor::quota_cockpit::secret_store::{QuotaApiProvider, load_quota_secret};
use crate::clean_room::sandbox_prefs::accept_languages_for_country;
use crate::core::country::normalize_country_code;
use crate::core::pair_bundle::{
    PAIR_BUNDLE_VERSION, PairBundleApiKeys, PairBundleCleanRoomProfile, PairBundleNetwork,
    PairBundleRoute, PairBundleShields, PairBundleV2,
};
use crate::core::setup_bundle::{
    normalize_route_scheme, validate_https_public_url, validate_route_key_security,
};
use crate::state::AppStateData;

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct PairExportOptions {
    #[serde(default)]
    pub include_api_keys: bool,
    #[serde(default)]
    pub include_guard_pairing_code: bool,
}

fn sanitize_label(raw: &str, max_chars: usize) -> Option<String> {
    let clean: String = raw
        .chars()
        .filter(|c| !c.is_control())
        .collect::<String>()
        .trim()
        .chars()
        .take(max_chars)
        .collect();
    let trimmed = clean.trim();
    (!trimmed.is_empty()).then(|| trimmed.to_string())
}

fn timezone_for_country(country: &str) -> &'static str {
    match country {
        "US" => "America/New_York",
        "GB" => "Europe/London",
        "DE" => "Europe/Berlin",
        "NL" => "Europe/Amsterdam",
        "FR" => "Europe/Paris",
        "FI" => "Europe/Helsinki",
        "SE" => "Europe/Stockholm",
        "PL" => "Europe/Warsaw",
        "CH" => "Europe/Zurich",
        "AT" => "Europe/Vienna",
        "TR" => "Europe/Istanbul",
        "SG" => "Asia/Singapore",
        "JP" => "Asia/Tokyo",
        "KR" => "Asia/Seoul",
        "CA" => "America/Toronto",
        "AU" => "Australia/Sydney",
        "KZ" => "Asia/Almaty",
        "AM" => "Asia/Yerevan",
        "GE" => "Asia/Tbilisi",
        _ => "America/New_York",
    }
}

fn primary_lang_for_country(country: &str) -> String {
    let header = accept_languages_for_country(Some(country));
    header
        .split(',')
        .next()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or("en-US")
        .to_string()
}

fn collect_pinned_ips(data: &AppStateData) -> Vec<String> {
    let mut ips = BTreeSet::new();
    let mut push = |raw: &str| {
        let t = raw.trim();
        if t.parse::<IpAddr>().is_ok() {
            ips.insert(t.to_string());
        }
    };
    if let Some(ref ip) = data.pinned_ip {
        push(ip);
    }
    for ip in data.pinned_ips.values() {
        push(ip);
    }
    for list in data.pinned_ips_multi.values() {
        for ip in list {
            push(ip);
        }
    }
    ips.into_iter().collect()
}

fn collect_routes(data: &AppStateData) -> (Vec<PairBundleRoute>, HashMap<String, String>) {
    let mut routes = Vec::new();
    let mut route_id_to_name = HashMap::new();
    let mut seen_names = HashSet::new();
    let mut has_default = false;

    for r in &data.routes {
        let Ok(validated_key) = validate_route_key_security(&r.raw_key) else {
            continue;
        };
        let Some((raw_scheme, _)) = validated_key.split_once("://") else {
            continue;
        };
        let Some(scheme) = normalize_route_scheme(raw_scheme) else {
            continue;
        };
        let Some(name) = sanitize_label(&r.label, 64).or_else(|| sanitize_label(&r.id, 64)) else {
            continue;
        };
        if !seen_names.insert(name.to_ascii_lowercase()) {
            continue;
        }
        let sub_url = r
            .sub_url
            .as_deref()
            .filter(|s| !s.trim().is_empty())
            .and_then(|s| validate_https_public_url(s).ok());
        let is_default = !has_default && data.default_route_id.as_deref() == Some(r.id.as_str());
        if is_default {
            has_default = true;
        }
        route_id_to_name.insert(r.id.clone(), name.clone());
        routes.push(PairBundleRoute {
            name,
            raw_key: validated_key,
            sub_url,
            is_default,
            scheme: scheme.to_string(),
        });
    }
    (routes, route_id_to_name)
}

fn collect_clean_room_metadata(data: &AppStateData) -> Vec<PairBundleCleanRoomProfile> {
    let mut out = Vec::new();
    for p in &data.clean_room.profiles {
        let Some(id) = sanitize_label(&p.id, 64) else {
            continue;
        };
        if id.contains(['/', '\\']) || id.contains("..") {
            continue;
        }
        let Some(label) = sanitize_label(&p.label, 64) else {
            continue;
        };
        let Some(provider) = sanitize_label(&p.provider, 64) else {
            continue;
        };
        let normalized_cc = p
            .last_exit_country
            .as_deref()
            .map(normalize_country_code)
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| "US".to_string());
        let timezone = timezone_for_country(&normalized_cc).to_string();
        let lang = primary_lang_for_country(&normalized_cc);
        // Strictly metadata only: zero cookies, passwords, browser paths, or session tokens.
        out.push(PairBundleCleanRoomProfile {
            id,
            label,
            provider,
            country: normalized_cc,
            timezone,
            lang,
        });
    }
    out
}

fn load_opt_in_api_keys(
    secret_dir: Option<&Path>,
    opts: &PairExportOptions,
) -> Option<PairBundleApiKeys> {
    if !opts.include_api_keys {
        return None;
    }
    let dir = secret_dir?;
    let deepseek = load_quota_secret(dir, QuotaApiProvider::Deepseek);
    let openrouter = load_quota_secret(dir, QuotaApiProvider::Openrouter);
    if deepseek.is_none() && openrouter.is_none() {
        return None;
    }
    Some(PairBundleApiKeys {
        deepseek,
        openrouter,
    })
}

/// Builds a validated `PairBundleV2` from `AppStateData`.
/// Note: `V50State` stores only active tunnel metadata (`tunnel_profile_id`, node names), not raw
/// credentials, so raw route keys come exclusively from `data.routes`.
pub fn build_pair_bundle_from_state(
    data: &AppStateData,
    secret_dir: Option<&Path>,
    opts: &PairExportOptions,
) -> Result<PairBundleV2, String> {
    let (routes, route_id_to_name) = collect_routes(data);
    let mut provider_routes = BTreeMap::new();
    for (provider, route_id) in &data.provider_routes {
        let Some(p_key) = sanitize_label(provider, 64) else {
            continue;
        };
        if let Some(route_name) = route_id_to_name.get(route_id) {
            provider_routes.insert(p_key, route_name.clone());
        }
    }
    let custom_ai_domains: Vec<String> = data
        .custom_ai_domains
        .iter()
        .filter_map(|d| sanitize_label(d, 253))
        .filter(|d| !d.chars().any(char::is_whitespace))
        .collect();
    let presets = &data.v50.routing_rules.presets;
    let bundle = PairBundleV2 {
        schema_version: PAIR_BUNDLE_VERSION,
        created_at_utc: Utc::now().to_rfc3339_opts(SecondsFormat::Secs, true),
        routes,
        provider_routes,
        network: PairBundleNetwork {
            hide_ip_mode: data.hide_ip_mode,
            split_tunnel_mode: data.split_tunnel_mode,
            proxy_github_oauth: data.proxy_github_oauth,
            proxy_x_oauth: data.proxy_x_oauth,
            proxy_perplexity: data.v4.proxy_perplexity,
            sync_ai_tz_enabled: data.sync_ai_tz_enabled,
            ru_direct: presets.ru_direct,
            social_proxy: presets.social_proxy,
            ads_reject: presets.ads_reject,
            custom_ai_domains,
        },
        shields: PairBundleShields {
            strict_pinning_enabled: data.strict_pinning_enabled,
            fail_closed: true,
            pinned_ips: collect_pinned_ips(data),
        },
        clean_room: collect_clean_room_metadata(data),
        api_keys: load_opt_in_api_keys(secret_dir, opts),
        // `GuardBridgeState` persists only a device token, never the 6-char pairing code.
        guard_pairing_code: None,
    };
    bundle.validate().map_err(|e| e.to_string())?;
    Ok(bundle)
}
