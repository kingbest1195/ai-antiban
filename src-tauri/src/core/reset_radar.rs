//! Layer 0 pure primitives for Reset Radar (unexpected early quota resets).
//! Zero dependencies on `tauri`, `state`, `auditor`, `proxy`, or network/filesystem I/O.

use ring::digest::{Context, SHA256};
use serde::{Deserialize, Serialize};

/// Minimum prior usage percent required before a drop can be treated as a reset candidate.
pub const RESET_RADAR_PREV_MIN_PCT: f64 = 35.0;
/// Maximum current usage percent considered "near zero" after a reset.
pub const RESET_RADAR_CURR_MAX_PCT: f64 = 5.0;
/// Minimum seconds before the scheduled reset time for a drop to count as early/unexpected.
pub const RESET_RADAR_EARLY_MARGIN_SECS: u64 = 1800;
/// Minimum confirmation gap between the first low reading and the confirming reading.
pub const RESET_RADAR_CONFIRM_GAP_SECS: u64 = 30;
/// Maximum lifetime of an unconfirmed pending reset entry.
pub const RESET_RADAR_PENDING_MAX_AGE_SECS: u64 = 45 * 60;

/// Single normalized quota window observation for Reset Radar evaluation.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct ResetRadarObservation {
    pub provider: String,
    pub window_kind: String,
    pub source_hash: String,
    pub used_pct: f64,
    pub scheduled_reset_at_utc: u64,
    pub window_expired: bool,
    pub measured_at_utc: u64,
    pub parse_ok: bool,
    pub network_paused: bool,
}

/// First-stage low-usage observation waiting for a confirming second reading.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct ResetRadarPending {
    pub provider: String,
    pub window_kind: String,
    pub source_hash: String,
    pub prev_used_pct: f64,
    pub scheduled_reset_at_utc: u64,
    pub first_confirm_at_utc: u64,
    pub first_confirm_used_pct: f64,
}

/// Confirmed unexpected early quota reset event.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct ResetRadarEvent {
    pub id: String,
    pub provider: String,
    pub window_kind: String,
    pub source_hash: String,
    pub prev_used_pct: f64,
    pub curr_used_pct: f64,
    pub scheduled_reset_at_utc: u64,
    pub detected_at_utc: u64,
}

/// Result of a single pure Reset Radar state-machine step.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct ResetRadarStepOutcome {
    pub next_pending: Option<ResetRadarPending>,
    pub event: Option<ResetRadarEvent>,
    pub new_fired_key: Option<String>,
}

/// Computes an anonymous SHA-256 hex fingerprint from source parts so no paths or emails are stored.
pub fn compute_anonymous_source_hash(parts: &[&str]) -> String {
    let mut ctx = Context::new(&SHA256);
    for (idx, part) in parts.iter().enumerate() {
        if idx > 0 {
            ctx.update(&[0u8]);
        }
        ctx.update(part.as_bytes());
    }
    let digest = ctx.finish();
    let bytes = digest.as_ref();
    let mut hex = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        use std::fmt::Write;
        let _ = write!(&mut hex, "{b:02x}");
    }
    hex
}

/// Builds a deterministic deduplication key for a reset event cycle.
pub fn dedup_key(
    provider: &str,
    window_kind: &str,
    source_hash: &str,
    scheduled_reset_at_utc: u64,
) -> String {
    format!("{provider}:{window_kind}:{source_hash}:{scheduled_reset_at_utc}")
}

/// Builds the map slot key for a `(provider, window_kind)` pair.
pub fn window_slot_key(provider: &str, window_kind: &str) -> String {
    format!("{provider}:{window_kind}")
}

/// Evaluates one Reset Radar step without I/O or global state.
///
/// Rules:
/// - `window_expired` clears any existing pending confirmation and never fires.
/// - `!parse_ok` or `network_paused` (or non-finite `used_pct`) never fires and keeps pending intact.
/// - `scheduled_reset_at_utc <= measured_at_utc` clears pending and never fires.
/// - Changing `source_hash` on an existing pending confirmation drops it immediately without firing.
/// - Pending older than [`RESET_RADAR_PENDING_MAX_AGE_SECS`] is dropped silently.
/// - Rebound above [`RESET_RADAR_CURR_MAX_PCT`] drops pending (filters `60 -> 0 -> 58%` glitches).
/// - Two low readings (`<= 5%`) separated by `>= 30s`, `>= 1800s` before scheduled reset, not in
///   `fired_keys`, emit a confirmed [`ResetRadarEvent`].
pub fn evaluate_reset_radar_step(
    obs: &ResetRadarObservation,
    prev_used_pct: Option<f64>,
    existing_pending: Option<&ResetRadarPending>,
    fired_keys: &[String],
) -> ResetRadarStepOutcome {
    if obs.window_expired {
        return ResetRadarStepOutcome::default();
    }
    if !obs.parse_ok || obs.network_paused || !obs.used_pct.is_finite() {
        return ResetRadarStepOutcome {
            next_pending: existing_pending.cloned(),
            event: None,
            new_fired_key: None,
        };
    }
    if obs.scheduled_reset_at_utc <= obs.measured_at_utc {
        return ResetRadarStepOutcome::default();
    }

    let used_pct = obs.used_pct.clamp(0.0, 100.0);
    let early_margin = obs
        .scheduled_reset_at_utc
        .saturating_sub(obs.measured_at_utc);
    let is_early = early_margin >= RESET_RADAR_EARLY_MARGIN_SECS;

    if let Some(pending) = existing_pending {
        if pending.source_hash != obs.source_hash {
            return ResetRadarStepOutcome::default();
        }
        if obs
            .measured_at_utc
            .saturating_sub(pending.first_confirm_at_utc)
            > RESET_RADAR_PENDING_MAX_AGE_SECS
        {
            return ResetRadarStepOutcome::default();
        }
        if used_pct > RESET_RADAR_CURR_MAX_PCT {
            return ResetRadarStepOutcome::default();
        }
        if !is_early {
            return ResetRadarStepOutcome::default();
        }
        let gap = obs
            .measured_at_utc
            .saturating_sub(pending.first_confirm_at_utc);
        if gap < RESET_RADAR_CONFIRM_GAP_SECS {
            return ResetRadarStepOutcome {
                next_pending: Some(pending.clone()),
                event: None,
                new_fired_key: None,
            };
        }
        let key = dedup_key(
            &obs.provider,
            &obs.window_kind,
            &obs.source_hash,
            pending.scheduled_reset_at_utc,
        );
        if fired_keys.iter().any(|k| k == &key) {
            return ResetRadarStepOutcome::default();
        }
        let event = ResetRadarEvent {
            id: key.clone(),
            provider: obs.provider.clone(),
            window_kind: obs.window_kind.clone(),
            source_hash: obs.source_hash.clone(),
            prev_used_pct: pending.prev_used_pct,
            curr_used_pct: used_pct,
            scheduled_reset_at_utc: pending.scheduled_reset_at_utc,
            detected_at_utc: obs.measured_at_utc,
        };
        return ResetRadarStepOutcome {
            next_pending: None,
            event: Some(event),
            new_fired_key: Some(key),
        };
    }

    let prev_high =
        prev_used_pct.is_some_and(|p| p.is_finite() && p >= RESET_RADAR_PREV_MIN_PCT);
    if prev_high && used_pct <= RESET_RADAR_CURR_MAX_PCT && is_early {
        let key = dedup_key(
            &obs.provider,
            &obs.window_kind,
            &obs.source_hash,
            obs.scheduled_reset_at_utc,
        );
        if fired_keys.iter().any(|k| k == &key) {
            return ResetRadarStepOutcome::default();
        }
        let prev = prev_used_pct.unwrap_or(0.0).clamp(0.0, 100.0);
        return ResetRadarStepOutcome {
            next_pending: Some(ResetRadarPending {
                provider: obs.provider.clone(),
                window_kind: obs.window_kind.clone(),
                source_hash: obs.source_hash.clone(),
                prev_used_pct: prev,
                scheduled_reset_at_utc: obs.scheduled_reset_at_utc,
                first_confirm_at_utc: obs.measured_at_utc,
                first_confirm_used_pct: used_pct,
            }),
            event: None,
            new_fired_key: None,
        };
    }

    ResetRadarStepOutcome::default()
}
