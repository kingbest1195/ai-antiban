//! Pro-only debounced GuardBridge quota alerts (`codex_low`, `codex_reset`, `ag_429`).
//! Strictly no-op (0 HTTP calls) when `!is_pro_allowed()` or `guard_bridge.enabled == false`.

use std::path::PathBuf;
use std::sync::OnceLock;

use crate::auditor::network::current_timestamp;
use crate::auditor::quota_cockpit::{
    AntigravityQuotaStatus, CodexQuotaStatus, orca_cache, reset_radar_tracker, resolve_codex_home,
    resolve_home_dir, scan_antigravity_quota_in, scan_claude_quota_in, scan_codex_quota_in,
};
use crate::licensing::resolve_pro_access_from_state;
use crate::proxy::NetworkGuard;
use crate::state::{AppState, ProviderQuotaSnapshot};

use super::send_event;

pub const QUOTA_ALERT_DEBOUNCE_SECS: u64 = 4 * 3600;
/// Strictly greater than Antigravity's 5h (`18_000s`) 429 recovery window so a single 429 episode
/// never re-alerts before clearing.
pub const AG_429_ALERT_DEBOUNCE_SECS: u64 = 6 * 3600;

static ALERT_SEND_LOCK: OnceLock<tokio::sync::Mutex<()>> = OnceLock::new();

fn alert_send_lock() -> &'static tokio::sync::Mutex<()> {
    ALERT_SEND_LOCK.get_or_init(|| tokio::sync::Mutex::new(()))
}

fn is_debounced(last_sent: Option<u64>, now_secs: u64, window_secs: u64) -> bool {
    last_sent.is_some_and(|prev| now_secs.saturating_sub(prev) < window_secs)
}

/// Evaluates `codex_low`, `codex_reset`, and `ag_429` against `state.v43.last_quota_alerts`,
/// sending `"quota_low"` events via `GuardBridge` only when Pro is active and GuardBridge is paired.
/// Returns the list of alert reasons successfully dispatched.
pub async fn evaluate_quota_alerts_with(
    state: &AppState,
    guard: &NetworkGuard,
    codex: &CodexQuotaStatus,
    ag: &AntigravityQuotaStatus,
    _prev_codex_remaining: Option<f64>,
    gateway_port: u16,
    now_secs: u64,
) -> Vec<&'static str> {
    if guard.is_manual_killswitch() || guard.is_paused() {
        return Vec::new();
    }

    let _send_guard = alert_send_lock().lock().await;

    let (prev_alerts, pending) = {
        let mut w = state.write().await;
        if guard.is_manual_killswitch() || guard.is_paused() || w.manual_killswitch {
            return Vec::new();
        }
        if !resolve_pro_access_from_state(&w.v43.pro_entitlement, now_secs).is_pro_allowed() {
            return Vec::new();
        }
        let has_token = w.v42.guard_bridge.enabled
            && w.v42
                .guard_bridge
                .device_token_enc
                .as_deref()
                .is_some_and(|t| !t.trim().is_empty());
        if !has_token {
            return Vec::new();
        }

        let prev_alerts = w.v43.last_quota_alerts.clone();
        let mut pending: Vec<(&'static str, serde_json::Value)> = Vec::new();

        if codex.installed_or_seen
            && let Some(rem) = codex.primary_remaining_pct
        {
            if rem < 15.0
                && !is_debounced(prev_alerts.codex_low, now_secs, QUOTA_ALERT_DEBOUNCE_SECS)
            {
                w.v43.last_quota_alerts.codex_low = Some(now_secs);
                pending.push((
                    "codex_low",
                    serde_json::json!({
                        "reason": "codex_low",
                        "route_label": "Codex",
                        "score": rem.round().clamp(0.0, 100.0) as u64,
                    }),
                ));
            } else if rem >= 99.99
                && prev_alerts.codex_low.is_some()
                && !is_debounced(prev_alerts.codex_reset, now_secs, QUOTA_ALERT_DEBOUNCE_SECS)
            {
                w.v43.last_quota_alerts.codex_reset = Some(now_secs);
                w.v43.last_quota_alerts.codex_low = None;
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

        if ag.installed_or_seen
            && ag.rate_limited
            && !is_debounced(prev_alerts.ag_429, now_secs, AG_429_ALERT_DEBOUNCE_SECS)
        {
            w.v43.last_quota_alerts.ag_429 = Some(now_secs);
            pending.push((
                "ag_429",
                serde_json::json!({
                    "reason": "ag_429",
                    "route_label": "Antigravity",
                }),
            ));
        }

        (prev_alerts, pending)
    };

    if pending.is_empty() {
        return Vec::new();
    }

    let mut sent = Vec::new();
    let mut failed = Vec::new();
    for (reason, payload) in pending {
        if matches!(
            send_event(state, guard, "quota_low", payload, gateway_port).await,
            Ok(true)
        ) {
            sent.push(reason);
        } else {
            failed.push(reason);
        }
    }

    if !failed.is_empty() {
        let mut w = state.write().await;
        for reason in &failed {
            match *reason {
                "codex_low" => w.v43.last_quota_alerts.codex_low = prev_alerts.codex_low,
                "codex_reset" => {
                    w.v43.last_quota_alerts.codex_reset = prev_alerts.codex_reset;
                    w.v43.last_quota_alerts.codex_low = prev_alerts.codex_low;
                }
                "ag_429" => w.v43.last_quota_alerts.ag_429 = prev_alerts.ag_429,
                _ => {}
            }
        }
    }

    if !sent.is_empty() {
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
    let Some(home) = resolve_home_dir() else {
        return;
    };
    let codex_home = resolve_codex_home(&home);
    check_periodic_quota_alerts_in(
        state,
        guard,
        home,
        codex_home,
        gateway_port,
        current_timestamp(),
    )
    .await;
}

/// Testable implementation of [`check_periodic_quota_alerts`] with explicit directories and clock.
pub async fn check_periodic_quota_alerts_in(
    state: &AppState,
    guard: &NetworkGuard,
    home: PathBuf,
    codex_home: PathBuf,
    gateway_port: u16,
    now_secs: u64,
) {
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
    let mut cache = data.v43.quota_cockpit_cache.clone();
    let mut buckets = data.v43.claude_usage_buckets.clone();
    let home_scan = home.clone();
    let codex_home_scan = codex_home.clone();

    let Ok((codex, claude, ag, claude_changed, cache, buckets)) =
        tokio::task::spawn_blocking(move || {
            let orca_usage = orca_cache::read_orca_usage_in_home(&home_scan, now_secs);
            let mut codex = scan_codex_quota_in(&codex_home_scan, now_secs);
            if let Some(ref orca_codex) = orca_usage.as_ref().and_then(|r| r.codex.clone()) {
                orca_cache::apply_orca_codex(&mut codex, orca_codex, now_secs);
            }
            let (mut claude, claude_changed) =
                scan_claude_quota_in(&home_scan, &mut cache, &mut buckets, now_secs);
            if let Some(ref orca_claude) = orca_usage.as_ref().and_then(|r| r.claude.clone()) {
                orca_cache::apply_orca_claude(&mut claude, orca_claude, now_secs);
            }
            let mut ag = scan_antigravity_quota_in(&home_scan, now_secs);
            if let Some(ref orca_ag) = orca_usage.as_ref().and_then(|r| r.antigravity.clone()) {
                orca_cache::apply_orca_antigravity(&mut ag, orca_ag);
            }
            (codex, claude, ag, claude_changed, cache, buckets)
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

    let tracker_outcome = reset_radar_tracker::process_quota_readings_in(
        state,
        state.storage_dir().as_deref(),
        &home,
        &codex_home,
        &codex,
        &claude,
        &ag,
        false,
        now_secs,
    )
    .await;

    if !tracker_outcome.fired_events.is_empty() {
        let _send_guard = alert_send_lock().lock().await;
        let can_send = {
            let r = state.read().await;
            !guard.is_manual_killswitch()
                && !guard.is_paused()
                && !r.manual_killswitch
                && resolve_pro_access_from_state(&r.v43.pro_entitlement, now_secs).is_pro_allowed()
                && r.v42.guard_bridge.enabled
                && r.v42
                    .guard_bridge
                    .device_token_enc
                    .as_deref()
                    .is_some_and(|t| !t.trim().is_empty())
        };
        if can_send {
            for ev in &tracker_outcome.fired_events {
                let provider_label = match ev.provider.as_str() {
                    "codex" => "Codex",
                    "claude" => "Claude",
                    "antigravity" => "Antigravity",
                    other => other,
                };
                let payload = serde_json::json!({
                    "reason": "unexpected_reset",
                    "route_label": provider_label,
                    "score": 100,
                });
                if !matches!(
                    send_event(state, guard, "quota_low", payload, gateway_port).await,
                    Ok(true)
                ) {
                    state.rollback_reset_radar_fired_key(&ev.id).await;
                }
            }
        }
    }

    let mut codex_changed = false;
    let codex_snap =
        (codex.installed_or_seen && codex.primary_remaining_pct.is_some()).then(|| {
            ProviderQuotaSnapshot {
                provider: "codex".to_string(),
                fetched_at: now_secs,
                remaining_pct: codex.primary_remaining_pct,
                balance_usd: codex.credits_balance,
                reset_at: codex.primary_resets_at,
                plan_label: codex.plan_type.clone(),
                status: "ok".to_string(),
                ..Default::default()
            }
        });
    if claude_changed || codex_snap.is_some() {
        let mut w = state.write().await;
        if claude_changed {
            w.v43.quota_cockpit_cache.claude_jsonl = cache.claude_jsonl;
            w.v43.claude_usage_buckets = buckets;
        }
        if let Some(snap) = codex_snap {
            let same = w.v43.quota_cockpit_cache.codex.as_ref().is_some_and(|p| {
                p.remaining_pct == snap.remaining_pct && p.reset_at == snap.reset_at
            });
            if !same {
                w.v43.quota_cockpit_cache.codex = Some(snap);
                codex_changed = true;
            }
        }
        if claude_changed || codex_changed {
            w.v43.quota_cockpit_cache.updated_at = Some(now_secs);
        }
    }
    if claude_changed || codex_changed {
        let _ = state.save_async().await;
    }
}
