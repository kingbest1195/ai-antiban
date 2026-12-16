//! Pro-only debounced GuardBridge alert for Agent Hygiene SHA-256 tamper detection (`MCPoison`).
//! Strictly no-op (0 HTTP calls) when `!is_pro_allowed()` or `guard_bridge.enabled == false`.

use crate::auditor::agent_hygiene::verify_agent_pins;
use crate::auditor::network::current_timestamp;
use crate::licensing::resolve_pro_access_from_state;
use crate::proxy::NetworkGuard;
use crate::state::AppState;

use super::quota_alerts::QUOTA_ALERT_DEBOUNCE_SECS;
use super::send_event;

fn is_debounced(last_sent: Option<u64>, now_secs: u64) -> bool {
    last_sent.is_some_and(|prev| now_secs.saturating_sub(prev) < QUOTA_ALERT_DEBOUNCE_SECS)
}

/// Sends a debounced Zero-PII `"quota_low"` GuardBridge alert (`reason: "hygiene_tamper"`)
/// when `tampered_count > 0`, Pro is active, and GuardBridge is paired.
pub async fn evaluate_hygiene_tamper_alert_with(
    state: &AppState,
    guard: &NetworkGuard,
    tampered_count: usize,
    gateway_port: u16,
    now_secs: u64,
) -> bool {
    if tampered_count == 0 {
        return false;
    }
    let data = state.get_data().await;
    if !resolve_pro_access_from_state(&data.v43.pro_entitlement, now_secs).is_pro_allowed() {
        return false;
    }
    let has_token = data.v42.guard_bridge.enabled
        && data
            .v42
            .guard_bridge
            .device_token_enc
            .as_deref()
            .is_some_and(|t| !t.trim().is_empty());
    if !has_token || is_debounced(data.v43.last_quota_alerts.hygiene_tamper, now_secs) {
        return false;
    }

    let payload = serde_json::json!({
        "reason": "hygiene_tamper",
        "route_label": "Agent Hygiene (MCPoison)",
        "blocked_leaks": tampered_count as u64,
    });
    if matches!(
        send_event(state, guard, "quota_low", payload, gateway_port).await,
        Ok(true)
    ) {
        {
            let mut w = state.write().await;
            w.v43.last_quota_alerts.hygiene_tamper = Some(now_secs);
        }
        let _ = state.save_async().await;
        return true;
    }
    false
}

/// Periodic background integrity check used by `GuardBridgeRuntime::event_loop`.
pub(super) async fn check_periodic_hygiene_alerts(
    state: &AppState,
    guard: &NetworkGuard,
    gateway_port: u16,
) {
    let now_secs = current_timestamp();
    let data = state.get_data().await;
    if !data.v42.guard_bridge.enabled
        || !resolve_pro_access_from_state(&data.v43.pro_entitlement, now_secs).is_pro_allowed()
        || data.v43.agent_hygiene_pins.is_empty()
        || is_debounced(data.v43.last_quota_alerts.hygiene_tamper, now_secs)
    {
        return;
    }
    let pins = data.v43.agent_hygiene_pins.clone();
    let Ok(summary) = tokio::task::spawn_blocking(move || verify_agent_pins(&pins)).await else {
        return;
    };
    if summary.tamper_detected {
        evaluate_hygiene_tamper_alert_with(
            state,
            guard,
            summary.tampered_count,
            gateway_port,
            now_secs,
        )
        .await;
    }
}
