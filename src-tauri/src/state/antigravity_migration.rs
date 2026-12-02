//! One-time `v3.3.1 -> v3.4.0` migration inheriting `gemini` settings for `antigravity`.
//! Kept separate from `state/routes.rs` to respect the strict 500L module budget.

use super::schema::{AppStateData, PROVIDER_ANTIGRAVITY, PROVIDER_GEMINI};

fn has_explicit_provider_route(data: &AppStateData, provider: &str) -> bool {
    data.provider_routes
        .keys()
        .any(|k| k.trim().eq_ignore_ascii_case(provider))
}

fn find_provider_route_value(data: &AppStateData, provider: &str) -> Option<String> {
    data.provider_routes
        .iter()
        .find(|(k, _)| k.trim().eq_ignore_ascii_case(provider))
        .map(|(_, v)| v.clone())
}

/// Inherits `gemini`'s route binding and disabled flag for `antigravity` once during upgrade
/// when `antigravity` has no explicit entry yet. Subsequent user edits to `antigravity` are preserved.
pub(super) fn migrate_antigravity_from_gemini(data: &mut AppStateData) -> bool {
    if data.antigravity_migrated {
        return false;
    }
    data.antigravity_migrated = true;

    if !has_explicit_provider_route(data, PROVIDER_ANTIGRAVITY)
        && let Some(gemini_route) = find_provider_route_value(data, PROVIDER_GEMINI)
    {
        data.provider_routes
            .insert(PROVIDER_ANTIGRAVITY.to_string(), gemini_route);
    }

    if data.is_provider_disabled(PROVIDER_GEMINI)
        && !data.is_provider_disabled(PROVIDER_ANTIGRAVITY)
    {
        data.disabled_providers
            .insert(PROVIDER_ANTIGRAVITY.to_string());
    }

    true
}
