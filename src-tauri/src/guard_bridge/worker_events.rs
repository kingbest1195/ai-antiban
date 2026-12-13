//! Event payload builders and critical retry helpers for `GuardBridgeRuntime`.

use std::time::Duration;

use crate::routing::DIRECT_ROUTE_ID;
use crate::state::AppState;

use super::{compute_guard_protection_score, sanitize_route_id, sanitize_safe_short_text};

pub(super) const MAX_CRITICAL_QUEUE: usize = 8;
pub(super) const MAX_CRITICAL_ATTEMPTS: usize = 20;
const CRITICAL_RETRY_DELAYS: [Duration; 3] = [
    Duration::from_secs(2),
    Duration::from_secs(5),
    Duration::from_secs(10),
];

pub(super) struct PendingCriticalEvent {
    pub event_type: &'static str,
    pub detail: serde_json::Value,
    pub attempts: usize,
}

pub(super) fn critical_retry_delay(attempts: usize) -> Duration {
    CRITICAL_RETRY_DELAYS[attempts
        .saturating_sub(1)
        .min(CRITICAL_RETRY_DELAYS.len() - 1)]
}

pub(super) async fn build_killswitch_event_payload(
    state: &AppState,
    reason: &'static str,
) -> serde_json::Value {
    let data = state.get_data().await;
    let mut map = serde_json::Map::new();
    map.insert(
        "reason".to_string(),
        serde_json::Value::String(reason.to_string()),
    );
    map.insert(
        "score".to_string(),
        serde_json::Value::from(compute_guard_protection_score(&data)),
    );
    map.insert(
        "blocked_leaks".to_string(),
        serde_json::Value::from(data.v42.survival.blocked_leaks_count),
    );
    if let Some(raw_id) = data
        .default_route_id
        .as_deref()
        .map(str::trim)
        .filter(|id| !id.is_empty() && *id != DIRECT_ROUTE_ID)
    {
        if let Some(id) = sanitize_route_id(raw_id) {
            map.insert("route_id".to_string(), serde_json::Value::String(id));
        }
        if let Some(label) = data
            .routes
            .iter()
            .find(|r| r.id == raw_id)
            .and_then(|r| sanitize_safe_short_text(&r.label, 128))
        {
            map.insert("route_label".to_string(), serde_json::Value::String(label));
        }
    }
    serde_json::Value::Object(map)
}

pub(super) async fn build_route_degraded_event_payload(
    state: &AppState,
    route_id: &str,
) -> serde_json::Value {
    let data = state.get_data().await;
    let mut map = serde_json::Map::new();
    if let Some(clean_id) = sanitize_route_id(route_id) {
        map.insert("route_id".to_string(), serde_json::Value::String(clean_id));
    }
    if let Some(route) = data.routes.iter().find(|r| r.id == route_id) {
        if let Some(label) = sanitize_safe_short_text(&route.label, 128) {
            map.insert("route_label".to_string(), serde_json::Value::String(label));
        }
        if let Some(country) = route
            .country
            .as_deref()
            .and_then(|c| sanitize_safe_short_text(c, 16))
        {
            map.insert("country".to_string(), serde_json::Value::String(country));
        }
    }
    map.insert(
        "reason".to_string(),
        serde_json::Value::String("route_unreachable".to_string()),
    );
    serde_json::Value::Object(map)
}
