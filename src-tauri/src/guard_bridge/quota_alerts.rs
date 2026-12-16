//! Pro-only debounced GuardBridge quota alerts (`codex_low`, `codex_reset`, `ag_429`).
//! Strictly no-op (0 HTTP calls) when `!is_pro_allowed()` or `guard_bridge.enabled == false`.

use crate::auditor::network::current_timestamp;
use crate::auditor::quota_cockpit::{
    AntigravityQuotaStatus, CodexQuotaStatus, resolve_codex_home, resolve_home_dir,
    scan_antigravity_quota_in, scan_codex_quota_in,
};
use crate::licensing::resolve_pro_access_from_state;
use crate::proxy::NetworkGuard;
use crate::state::{AppState, ProviderQuotaSnapshot};

use super::send_event;

pub const QUOTA_ALERT_DEBOUNCE_SECS: u64 = 4 * 3600;

fn is_debounced(last_sent: Option<u64>, now_secs: u64) -> bool {
    last_sent.is_some_and(|prev| now_secs.saturating_sub(prev) < QUOTA_ALERT_DEBOUNCE_SECS)
}

/// Evaluates `codex_low`, `codex_reset`, and `ag_429` against `state.v43.last_quota_alerts`,
/// sending `"quota_low"` events via `GuardBridge` only when Pro is active and GuardBridge is paired.
/// Returns the list of alert reasons successfully dispatched.
pub async fn evaluate_quota_alerts_with(
    state: &AppState,
    guard: &NetworkGuard,
    codex: &CodexQuotaStatus,
    ag: &AntigravityQuotaStatus,
    prev_codex_remaining: Option<f64>,
    gateway_port: u16,
    now_secs: u64,
) -> Vec<&'static str> {
    let data = state.get_data().await;
    if guard.is_manual_killswitch() || guard.is_paused() || data.manual_killswitch {
        return Vec::new();
    }
    if !resolve_pro_access_from_state(&data.v43.pro_entitlement, now_secs).is_pro_allowed() {
        return Vec::new();
    }
    let has_token = data.v42.guard_bridge.enabled
        && data
            .v42
            .guard_bridge
            .device_token_enc
            .as_deref()
            .is_some_and(|t| !t.trim().is_empty());
    if !has_token {
        return Vec::new();
    }

    let alerts_state = data.v43.last_quota_alerts.clone();
    let mut pending: Vec<(&'static str, serde_json::Value)> = Vec::new();

    if codex.installed_or_seen
        && let Some(rem) = codex.primary_remaining_pct
    {
        if rem < 15.0 && !is_debounced(alerts_state.codex_low, now_secs) {
            pending.push((
                "codex_low",
                serde_json::json!({
                    "reason": "codex_low",
                    "route_label": "Codex",
                    "score": rem.round().clamp(0.0, 100.0) as u64,
                }),
            ));
        } else if rem >= 99.99
            && (prev_codex_remaining.is_some_and(|p| p < 99.5) || alerts_state.codex_low.is_some())
            && !is_debounced(alerts_state.codex_reset, now_secs)
        {
            pending.push((
                "codex_reset",
                serde_json::json!({
                    "reason": "codex_reset",
                    "route_label": "Codex",
                    "score": 100,
                }),
            ));
        }
    }

    if ag.installed_or_seen && ag.rate_limited && !is_debounced(alerts_state.ag_429, now_secs) {
        pending.push((
            "ag_429",
            serde_json::json!({
                "reason": "ag_429",
                "route_label": "Antigravity",
            }),
        ));
    }

    if pending.is_empty() {
        return Vec::new();
    }

    let mut sent = Vec::new();
    for (reason, payload) in pending {
        if matches!(
            send_event(state, guard, "quota_low", payload, gateway_port).await,
            Ok(true)
        ) {
            sent.push(reason);
        }
    }

    if !sent.is_empty() {
        {
            let mut w = state.write().await;
            for reason in &sent {
                match *reason {
                    "codex_low" => w.v43.last_quota_alerts.codex_low = Some(now_secs),
                    "codex_reset" => {
                        w.v43.last_quota_alerts.codex_reset = Some(now_secs);
                        w.v43.last_quota_alerts.codex_low = None;
                    }
                    "ag_429" => w.v43.last_quota_alerts.ag_429 = Some(now_secs),
                    _ => {}
                }
            }
        }
        let _ = state.save_async().await;
    }

    sent
}

/// Periodic background scan used by `GuardBridgeRuntime::event_loop` (every 5 minutes).
pub(super) async fn check_periodic_quota_alerts(
    state: &AppState,
    guard: &NetworkGuard,
    gateway_port: u16,
) {
    let now_secs = current_timestamp();
    let data = state.get_data().await;
    if guard.is_manual_killswitch()
        || guard.is_paused()
        || data.manual_killswitch
        || !data.v42.guard_bridge.enabled
        || !resolve_pro_access_from_state(&data.v43.pro_entitlement, now_secs).is_pro_allowed()
    {
        return;
    }
    let prev_codex_remaining = data
        .v43
        .quota_cockpit_cache
        .codex
        .as_ref()
        .and_then(|c| c.remaining_pct);

    let Ok((codex, ag)) = tokio::task::spawn_blocking(move || {
        let Some(home) = resolve_home_dir() else {
            return (CodexQuotaStatus::default(), AntigravityQuotaStatus::default());
        };
        let codex_home = resolve_codex_home(&home);
        (
            scan_codex_quota_in(&codex_home, now_secs),
            scan_antigravity_quota_in(&home, now_secs),
        )
    })
    .await
    else {
        return;
    };

    if guard.is_manual_killswitch() || guard.is_paused() {
        return;
    }

    evaluate_quota_alerts_with(
        state,
        guard,
        &codex,
        &ag,
        prev_codex_remaining,
        gateway_port,
        now_secs,
    )
    .await;

    if codex.installed_or_seen && codex.primary_remaining_pct.is_some() {
        let snap = ProviderQuotaSnapshot {
            provider: "codex".to_string(),
            fetched_at: now_secs,
            remaining_pct: codex.primary_remaining_pct,
            balance_usd: codex.credits_balance,
            reset_at: codex.primary_resets_at,
            plan_label: codex.plan_type.clone(),
            status: "ok".to_string(),
            ..Default::default()
        };
        let changed = {
            let mut w = state.write().await;
            let same = w
                .v43
                .quota_cockpit_cache
                .codex
                .as_ref()
                .is_some_and(|p| p.remaining_pct == snap.remaining_pct && p.reset_at == snap.reset_at);
            if !same {
                w.v43.quota_cockpit_cache.codex = Some(snap);
                w.v43.quota_cockpit_cache.updated_at = Some(now_secs);
            }
            !same
        };
        if changed {
            let _ = state.save_async().await;
        }
    }
}
