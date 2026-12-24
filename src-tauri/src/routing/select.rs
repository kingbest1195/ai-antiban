//! Route selection, fingerprinting, raw-key masking, and profile route binding.

use std::hash::{Hash, Hasher};

use super::key::parse_route_key;
use super::{DIRECT_ROUTE_ID, INVALID_PROFILE_ROUTE_ID, Route, key};
use crate::state::{AppState, AppStateData, KNOWN_PROVIDERS, PROVIDER_ANTHROPIC};

/// The route id that should carry `provider` traffic, `None` = direct. While the profile key is
/// invalid, [`INVALID_PROFILE_ROUTE_ID`] is returned wherever the profile route would apply.
///
/// When the built-in `v50` Core Tunnel is active (`active_mixed_port_addr().is_some()`), providers
/// bound in `v50.provider_tunnel_nodes` or using the default connection (`provider_routes[provider]`
/// unset) route through `None` (`RouteSelection::Direct` -> `active_mixed_port_addr()`), never
/// falling back to legacy `default_route_id`. When `active_mixed_port_addr().is_none()`, behavior
/// is 100% identical to `v4.3.0`.
pub fn select_route_id(data: &AppStateData, provider: &str) -> Option<String> {
    select_route_id_with_tunnel(
        data,
        provider,
        crate::tunnel::active_mixed_port_addr().is_some(),
    )
}

pub(crate) fn select_route_id_with_tunnel(
    data: &AppStateData,
    provider: &str,
    tunnel_active: bool,
) -> Option<String> {
    let profile: Option<String> = if data.profile_route_invalid.is_some() {
        Some(INVALID_PROFILE_ROUTE_ID.to_string())
    } else {
        data.profile_route_id.clone()
    };
    let is_claude = provider == PROVIDER_ANTHROPIC;
    if is_claude && let Some(id) = profile.as_ref() {
        return Some(id.clone());
    }
    if tunnel_active
        && data
            .v50
            .provider_tunnel_nodes
            .get(provider)
            .is_some_and(|node| !node.trim().is_empty())
    {
        return None;
    }
    if let Some(id) = data.provider_routes.get(provider) {
        if id == DIRECT_ROUTE_ID {
            return None;
        }
        return Some(id.clone());
    }
    if tunnel_active {
        return None;
    }
    if let Some(id) = data.default_route_id.as_ref()
        && id != DIRECT_ROUTE_ID
    {
        return Some(id.clone());
    }
    None
}

/// Effective routing decision for a provider.
#[derive(Debug, Clone, PartialEq)]
#[allow(clippy::large_enum_variant)]
pub enum RouteSelection {
    Direct,
    Route(Route),
    /// Bound to an id that does not exist (treated as down, never as direct).
    Missing(String),
    /// The key of the active Claude profile failed validation (treated as down, never as direct).
    Invalid(String),
}

pub fn select_route(data: &AppStateData, provider: &str) -> RouteSelection {
    select_route_with_tunnel(
        data,
        provider,
        crate::tunnel::active_mixed_port_addr().is_some(),
    )
}

pub(crate) fn select_route_with_tunnel(
    data: &AppStateData,
    provider: &str,
    tunnel_active: bool,
) -> RouteSelection {
    match select_route_id_with_tunnel(data, provider, tunnel_active) {
        None => RouteSelection::Direct,
        Some(id) if id == INVALID_PROFILE_ROUTE_ID => {
            RouteSelection::Invalid(data.profile_route_invalid.clone().unwrap_or_default())
        }
        Some(id) => match data.routes.iter().find(|r| r.id == id) {
            Some(r) => RouteSelection::Route(r.clone()),
            None => RouteSelection::Missing(id),
        },
    }
}

/// Selects an active route from enabled providers (preferring `default_route_id` when an enabled
/// provider selects it), or from a usable `default_route_id` only when all built-in providers are
/// disabled; falls back to [`RouteSelection::Direct`].
pub fn select_any_active_route(data: &AppStateData) -> RouteSelection {
    select_any_active_route_with_tunnel(data, crate::tunnel::active_mixed_port_addr().is_some())
}

pub(crate) fn select_any_active_route_with_tunnel(
    data: &AppStateData,
    tunnel_active: bool,
) -> RouteSelection {
    let now = crate::auditor::network::current_timestamp();
    let any_enabled = KNOWN_PROVIDERS
        .iter()
        .any(|p| !data.is_provider_disabled(p));
    let default_id = data
        .default_route_id
        .as_deref()
        .filter(|id| *id != DIRECT_ROUTE_ID);

    if !any_enabled {
        if tunnel_active {
            return RouteSelection::Direct;
        }
        return default_id
            .and_then(|id| data.routes.iter().find(|r| r.id == id))
            .filter(|r| r.check_usable(now).is_ok())
            .cloned()
            .map_or(RouteSelection::Direct, RouteSelection::Route);
    }

    let mut first_usable: Option<Route> = None;
    for provider in KNOWN_PROVIDERS {
        if data.is_provider_disabled(provider) {
            continue;
        }
        if let RouteSelection::Route(r) = select_route_with_tunnel(data, provider, tunnel_active)
            && r.check_usable(now).is_ok()
        {
            if default_id == Some(r.id.as_str()) {
                return RouteSelection::Route(r);
            }
            if first_usable.is_none() {
                first_usable = Some(r);
            }
        }
    }
    first_usable.map_or(RouteSelection::Direct, RouteSelection::Route)
}

/// Returns `true` when the user's default route is "Через текущий VPN" (`None` or `DIRECT_ROUTE_ID`).
pub fn is_default_route_direct(data: &AppStateData) -> bool {
    data.default_route_id
        .as_deref()
        .is_none_or(|id| id == DIRECT_ROUTE_ID)
}

fn tray_provider_short_name(provider: &str) -> &'static str {
    match provider {
        "anthropic" => "Claude",
        "openai" => "ChatGPT",
        "gemini" => "Gemini",
        "antigravity" => "Antigravity",
        _ => "AI",
    }
}

/// In hybrid mode (some enabled providers on a Zastava key and at least one on Direct/VPN),
/// returns the short display names of key-routed providers. Empty when all enabled providers share
/// one mode.
pub fn hybrid_key_routed_providers(data: &AppStateData) -> Vec<String> {
    let mut routed = Vec::new();
    let mut direct_count = 0usize;
    for provider in KNOWN_PROVIDERS {
        if data.is_provider_disabled(provider) {
            continue;
        }
        match select_route(data, provider) {
            RouteSelection::Route(_) => routed.push(tray_provider_short_name(provider).to_string()),
            RouteSelection::Direct => direct_count += 1,
            RouteSelection::Missing(_) | RouteSelection::Invalid(_) => {}
        }
    }
    if !routed.is_empty() && direct_count > 0 {
        routed
    } else {
        Vec::new()
    }
}

/// Fingerprint of the nodes (and credentials) of a route: a route re-imported under the same id
/// with different nodes must not reuse the telemetry cached for the old ones.
pub fn route_fingerprint(route: &Route) -> u64 {
    let mut h = std::collections::hash_map::DefaultHasher::new();
    for e in &route.entries {
        e.proto.as_str().hash(&mut h);
        e.host.hash(&mut h);
        e.port.hash(&mut h);
        e.username.hash(&mut h);
        e.password.hash(&mut h);
        e.sni.hash(&mut h);
    }
    h.finish()
}

/// Display-safe form of a raw key: no credentials, no label (`socks5://host:port`).
pub fn mask_raw_key(raw: &str) -> String {
    let t = raw.trim();
    if t.to_ascii_lowercase().starts_with(key::ZASTAVA_SCHEME) {
        return "zastava://***".to_string();
    }
    let base = t.split('#').next().unwrap_or("");
    match url::Url::parse(base) {
        Ok(u) => match (u.host_str(), u.port()) {
            (Some(h), Some(p)) => format!("{}://{h}:{p}", u.scheme()),
            (Some(h), None) => format!("{}://{h}", u.scheme()),
            _ => "***".to_string(),
        },
        Err(_) => "***".to_string(),
    }
}

/// Applies the `bound_upstream_key` of the active Claude profile: the key becomes a route and the
/// highest-priority route for `anthropic`. `None` removes the override.
///
/// Fail-closed: when the key does not pass validation the previous profile's route is NOT kept
/// (that would send this account's traffic through another account's IP). The profile route is
/// marked invalid instead, Claude is blocked with that reason, and the error is returned.
pub async fn apply_profile_key(state: &AppState, key: Option<&str>) -> Result<(), String> {
    match key.map(str::trim).filter(|k| !k.is_empty()) {
        Some(k) => match parse_route_key(k, crate::auditor::network::current_timestamp()) {
            Ok(route) => state
                .apply_profile_route(route)
                .await
                .map_err(|e| e.to_string()),
            Err(msg) => {
                state
                    .invalidate_profile_route(msg.clone())
                    .await
                    .map_err(|e| e.to_string())?;
                Err(msg)
            }
        },
        None => state
            .set_profile_route(None)
            .await
            .map_err(|e| e.to_string()),
    }
}

/// Applies the active Claude profile's route binding: if `key` is `Some(...)`, delegates to
/// [`apply_profile_key`]; if `key` is `None` while `expected_route_id` is `Some(rid)` (a route
/// that was removed while bound to this profile), retains `profile_route_id = Some(rid)` so
/// `anthropic` stays fail-closed as `RouteSelection::Missing` / `DanglingBinding`.
pub async fn apply_profile_binding(
    state: &AppState,
    key: Option<&str>,
    expected_route_id: Option<&str>,
) -> Result<(), String> {
    if key.map(str::trim).filter(|k| !k.is_empty()).is_some() {
        return apply_profile_key(state, key).await;
    }
    if let Some(rid) = expected_route_id.map(str::trim).filter(|s| !s.is_empty()) {
        return state
            .set_profile_route_dangling(rid.to_string())
            .await
            .map_err(|e| e.to_string());
    }
    state
        .set_profile_route(None)
        .await
        .map_err(|e| e.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::routing::{Entry, EntryProto};

    fn test_route(id: &str, country: &str) -> Route {
        Route {
            id: id.to_string(),
            label: format!("Zastava · {country}"),
            country: Some(country.to_string()),
            exit_ip: Some("70.34.208.239".to_string()),
            expires_at: None,
            tier: None,
            quota_gb: None,
            issued_at: None,
            sub_url: None,
            grace_extended: false,
            entries: vec![Entry {
                proto: EntryProto::Socks5,
                host: "70.34.208.239".to_string(),
                port: 1080,
                username: None,
                password: None,
                sni: None,
            }],
            raw_key: "socks5://70.34.208.239:1080".to_string(),
            enabled: true,
            added_at: 1,
        }
    }

    #[test]
    fn active_v50_tunnel_prevents_sweden_default_route_fallback_and_preserves_v430() {
        let mut data = AppStateData {
            routes: vec![test_route("se-route", "SE"), test_route("nl-route", "NL")],
            default_route_id: Some("se-route".to_string()),
            ..Default::default()
        };
        data.v50
            .provider_tunnel_nodes
            .insert("anthropic".to_string(), "🇺🇸 USA".to_string());
        data.provider_routes
            .insert("openai".to_string(), "nl-route".to_string());

        // Active built-in v50 tunnel: provider_tunnel_nodes AND unset providers -> Direct (mixed_port),
        // never stale Sweden default_route_id; explicit provider_routes override still respected.
        assert_eq!(select_route_id_with_tunnel(&data, "anthropic", true), None);
        assert_eq!(
            select_route_with_tunnel(&data, "anthropic", true),
            RouteSelection::Direct
        );
        assert_eq!(select_route_id_with_tunnel(&data, "gemini", true), None);
        assert_eq!(
            select_route_id_with_tunnel(&data, "antigravity", true),
            None
        );
        assert_eq!(
            select_route_id_with_tunnel(&data, "openai", true).as_deref(),
            Some("nl-route")
        );

        // Tunnel stopped / v4.3.0 user (`tunnel_active = false`): 100% identical to v4.3.0.
        assert_eq!(
            select_route_id_with_tunnel(&data, "anthropic", false).as_deref(),
            Some("se-route")
        );
        assert_eq!(
            select_route_id_with_tunnel(&data, "gemini", false).as_deref(),
            Some("se-route")
        );
        assert_eq!(
            select_route_id_with_tunnel(&data, "openai", false).as_deref(),
            Some("nl-route")
        );

        // All providers disabled + tunnel active -> Direct, never default_route_id.
        for p in KNOWN_PROVIDERS {
            data.disabled_providers.insert(p.to_string());
        }
        assert_eq!(
            select_any_active_route_with_tunnel(&data, true),
            RouteSelection::Direct
        );
        assert!(matches!(
            select_any_active_route_with_tunnel(&data, false),
            RouteSelection::Route(ref r) if r.id == "se-route"
        ));
    }

    #[test]
    fn select_route_respects_profile_and_explicit_direct_with_tunnel() {
        let mut data = AppStateData {
            routes: vec![test_route("se-route", "SE"), test_route("prof-r", "US")],
            default_route_id: Some("se-route".to_string()),
            profile_route_id: Some("prof-r".to_string()),
            ..Default::default()
        };
        data.provider_routes
            .insert("gemini".to_string(), DIRECT_ROUTE_ID.to_string());

        // Claude Clean Room profile key isolation remains highest priority.
        assert_eq!(
            select_route_id_with_tunnel(&data, "anthropic", true).as_deref(),
            Some("prof-r")
        );
        // Explicit DIRECT_ROUTE_ID stays Direct regardless of tunnel state.
        assert_eq!(
            select_route_with_tunnel(&data, "gemini", true),
            RouteSelection::Direct
        );
        assert_eq!(
            select_route_with_tunnel(&data, "gemini", false),
            RouteSelection::Direct
        );
        // Unbound OpenAI falls back to Direct when tunnel is active, or se-route when stopped.
        assert_eq!(
            select_route_with_tunnel(&data, "openai", true),
            RouteSelection::Direct
        );
        assert!(matches!(
            select_route_with_tunnel(&data, "openai", false),
            RouteSelection::Route(ref r) if r.id == "se-route"
        ));
    }
}
