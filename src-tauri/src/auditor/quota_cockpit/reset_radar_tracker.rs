//! Layer 2 Reset Radar & Plan ROI tracker with private `quota_history_v1.json` persistence
//! and self-healing recovery on corrupt history files.

use std::collections::BTreeMap;
use std::fs;
use std::path::Path;
use std::sync::OnceLock;

use serde::{Deserialize, Serialize};

use crate::core::plan_roi::{
    PlanRoiSummary, QuotaHistorySample, append_history_sample, compute_plan_roi,
};
use crate::core::reset_radar::{
    ResetRadarEvent, ResetRadarObservation, ResetRadarPending, compute_anonymous_source_hash,
    evaluate_reset_radar_step, window_slot_key,
};
use crate::core::sanitize::write_private_file;
use crate::state::{AppState, ResetRadarPendingEntry};

use super::{AntigravityQuotaStatus, ClaudeQuotaStatus, CodexQuotaStatus};

pub const QUOTA_HISTORY_FILE_NAME: &str = "quota_history_v1.json";
pub const QUOTA_HISTORY_CORRUPT_FILE_NAME: &str = "quota_history_v1.json.corrupt";
const QUOTA_HISTORY_SCHEMA_VERSION: u32 = 1;

static TRACKER_LOCK: OnceLock<tokio::sync::Mutex<()>> = OnceLock::new();

fn tracker_lock() -> &'static tokio::sync::Mutex<()> {
    TRACKER_LOCK.get_or_init(|| tokio::sync::Mutex::new(()))
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct QuotaHistoryFile {
    #[serde(default)]
    version: u32,
    #[serde(default)]
    samples: Vec<QuotaHistorySample>,
}

/// Result of running Reset Radar + Plan ROI evaluation over current quota readings.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct TrackerOutcome {
    pub fired_events: Vec<ResetRadarEvent>,
    pub plan_roi: Vec<PlanRoiSummary>,
}

/// Loads `quota_history_v1.json` from `app_data_dir`.
/// Corrupt or unreadable files are moved aside to `quota_history_v1.json.corrupt`, logged via
/// `diagnostics::record`, and replaced cleanly with an empty history.
pub fn load_history_in(app_data_dir: &Path) -> Vec<QuotaHistorySample> {
    let path = app_data_dir.join(QUOTA_HISTORY_FILE_NAME);
    if !path.exists() {
        return Vec::new();
    }
    let bytes = match fs::read(&path) {
        Ok(b) => b,
        Err(err) => {
            quarantine_corrupt_history(&path, &format!("read error: {err}"));
            return Vec::new();
        }
    };
    match serde_json::from_slice::<QuotaHistoryFile>(&bytes) {
        Ok(file) => file.samples,
        Err(err) => {
            quarantine_corrupt_history(&path, &format!("parse error: {err}"));
            Vec::new()
        }
    }
}

fn quarantine_corrupt_history(path: &Path, reason: &str) {
    if let Some(parent) = path.parent() {
        let corrupt = parent.join(QUOTA_HISTORY_CORRUPT_FILE_NAME);
        let _ = fs::remove_file(&corrupt);
        if let Err(rename_err) = fs::rename(path, &corrupt) {
            crate::diagnostics::record(
                "quota_history",
                &format!("Failed to quarantine corrupt history ({reason}): {rename_err}"),
            );
            return;
        }
    }
    crate::diagnostics::record(
        "quota_history",
        &format!(
            "Quarantined corrupt {QUOTA_HISTORY_FILE_NAME} to {QUOTA_HISTORY_CORRUPT_FILE_NAME}: {reason}"
        ),
    );
}

/// Atomically persists quota history with `0600` permissions on Unix.
pub fn save_history_in(app_data_dir: &Path, samples: &[QuotaHistorySample]) -> Result<(), String> {
    let payload = QuotaHistoryFile {
        version: QUOTA_HISTORY_SCHEMA_VERSION,
        samples: samples.to_vec(),
    };
    let bytes = serde_json::to_vec(&payload)
        .map_err(|e| format!("Failed to serialize quota history: {e}"))?;
    let path = app_data_dir.join(QUOTA_HISTORY_FILE_NAME);
    write_private_file(&path, &bytes)
}

fn pending_from_entry(e: &ResetRadarPendingEntry) -> ResetRadarPending {
    ResetRadarPending {
        provider: e.provider.clone(),
        window_kind: e.window_kind.clone(),
        source_hash: e.source_hash.clone(),
        prev_used_pct: e.prev_used_pct,
        scheduled_reset_at_utc: e.scheduled_reset_at_utc,
        first_confirm_at_utc: e.first_confirm_at_utc,
        first_confirm_used_pct: e.first_confirm_used_pct,
    }
}

fn entry_from_pending(p: &ResetRadarPending) -> ResetRadarPendingEntry {
    ResetRadarPendingEntry {
        provider: p.provider.clone(),
        window_kind: p.window_kind.clone(),
        source_hash: p.source_hash.clone(),
        prev_used_pct: p.prev_used_pct,
        scheduled_reset_at_utc: p.scheduled_reset_at_utc,
        first_confirm_at_utc: p.first_confirm_at_utc,
        first_confirm_used_pct: p.first_confirm_used_pct,
    }
}

#[allow(clippy::too_many_arguments)]
fn push_obs(
    out: &mut Vec<ResetRadarObservation>,
    provider: &str,
    window_kind: &str,
    source_hash: &str,
    used_pct: f64,
    scheduled_reset_at_utc: u64,
    window_expired: bool,
    measured_at_utc: u64,
    network_paused: bool,
) {
    out.push(ResetRadarObservation {
        provider: provider.to_string(),
        window_kind: window_kind.to_string(),
        source_hash: source_hash.to_string(),
        used_pct,
        scheduled_reset_at_utc,
        window_expired,
        measured_at_utc,
        parse_ok: true,
        network_paused,
    });
}

fn collect_observations(
    home_dir: &Path,
    codex_home: &Path,
    codex: &CodexQuotaStatus,
    claude: &ClaudeQuotaStatus,
    ag: &AntigravityQuotaStatus,
    network_paused: bool,
    now_secs: u64,
) -> Vec<ResetRadarObservation> {
    let mut out = Vec::new();
    let home_str = home_dir.to_string_lossy();
    let codex_home_str = codex_home.to_string_lossy();

    let codex_hash = compute_anonymous_source_hash(&[
        "codex",
        codex_home_str.as_ref(),
        codex.plan_type.as_deref().unwrap_or(""),
    ]);
    if codex.installed_or_seen {
        let pri_exp = codex.window_expired
            || (codex.primary_window_expired
                && codex.primary_resets_at.is_none_or(|r| r <= now_secs));
        if let Some(u) = codex.primary_used_percent
            && (codex.primary_resets_at.is_some() || pri_exp)
        {
            push_obs(
                &mut out,
                "codex",
                "5h",
                &codex_hash,
                u,
                codex.primary_resets_at.unwrap_or(0),
                pri_exp,
                now_secs,
                network_paused,
            );
        }
        let sec_exp = codex.secondary_window_expired
            && codex.secondary_resets_at.is_none_or(|r| r <= now_secs);
        if let Some(u) = codex.secondary_used_percent
            && (codex.secondary_resets_at.is_some() || sec_exp)
        {
            push_obs(
                &mut out,
                "codex",
                "7d",
                &codex_hash,
                u,
                codex.secondary_resets_at.unwrap_or(0),
                sec_exp,
                now_secs,
                network_paused,
            );
        }
    }

    let claude_hash = compute_anonymous_source_hash(&[
        "claude",
        home_str.as_ref(),
        claude.orca_source.as_deref().unwrap_or(""),
    ]);
    if claude.installed_or_seen {
        if let (Some(u), Some(r)) = (claude.orca_5h_used_pct, claude.orca_5h_resets_at) {
            push_obs(
                &mut out,
                "claude",
                "5h",
                &claude_hash,
                u,
                r,
                r <= now_secs,
                now_secs,
                network_paused,
            );
        }
        if let (Some(u), Some(r)) = (claude.orca_7d_used_pct, claude.orca_7d_resets_at) {
            push_obs(
                &mut out,
                "claude",
                "7d",
                &claude_hash,
                u,
                r,
                r <= now_secs,
                now_secs,
                network_paused,
            );
        }
    }

    let ag_hash = compute_anonymous_source_hash(&[
        "antigravity",
        home_str.as_ref(),
        ag.auth_method.as_deref().unwrap_or(""),
    ]);
    if ag.installed_or_seen {
        if let Some(ref w) = ag.orca_gemini_5h
            && let Some(r) = w.resets_at
        {
            push_obs(
                &mut out,
                "antigravity",
                "5h",
                &ag_hash,
                w.used_pct,
                r,
                r <= now_secs,
                now_secs,
                network_paused,
            );
        }
        if let Some(ref w) = ag.orca_gemini_7d
            && let Some(r) = w.resets_at
        {
            push_obs(
                &mut out,
                "antigravity",
                "7d",
                &ag_hash,
                w.used_pct,
                r,
                r <= now_secs,
                now_secs,
                network_paused,
            );
        }
    }

    out
}

fn find_prev_used_pct(samples: &[QuotaHistorySample], obs: &ResetRadarObservation) -> Option<f64> {
    samples
        .iter()
        .rev()
        .find(|s| {
            s.provider == obs.provider
                && s.window_kind == obs.window_kind
                && s.source_hash == obs.source_hash
                && s.ts_utc <= obs.measured_at_utc
        })
        .map(|s| s.used_pct)
}

/// Evaluates Reset Radar and Plan ROI for current quota readings, persisting
/// `state.v51.reset_radar_pending`, `reset_radar_fired_keys`, and `quota_history_v1.json`.
#[allow(clippy::too_many_arguments)]
pub async fn process_quota_readings_in(
    state: &AppState,
    app_data_dir: Option<&Path>,
    home_dir: &Path,
    codex_home: &Path,
    codex: &CodexQuotaStatus,
    claude: &ClaudeQuotaStatus,
    ag: &AntigravityQuotaStatus,
    network_paused: bool,
    now_secs: u64,
) -> TrackerOutcome {
    let _guard = tracker_lock().lock().await;
    let observations = collect_observations(
        home_dir,
        codex_home,
        codex,
        claude,
        ag,
        network_paused,
        now_secs,
    );

    let mut samples = app_data_dir.map(load_history_in).unwrap_or_default();
    let (pending_entries, mut fired_keys) = state.reset_radar_snapshot().await;
    let mut next_pending: BTreeMap<String, ResetRadarPendingEntry> = pending_entries;
    let mut new_fired_keys: Vec<String> = Vec::new();
    let mut fired_events: Vec<ResetRadarEvent> = Vec::new();
    let mut history_dirty = false;

    for obs in &observations {
        let slot = window_slot_key(&obs.provider, &obs.window_kind);
        let existing = next_pending.get(&slot).map(pending_from_entry);
        let prev_used = find_prev_used_pct(&samples, obs);
        let step = evaluate_reset_radar_step(obs, prev_used, existing.as_ref(), &fired_keys);

        match step.next_pending {
            Some(p) => {
                next_pending.insert(slot, entry_from_pending(&p));
            }
            None => {
                next_pending.remove(&slot);
            }
        }

        if let Some(key) = step.new_fired_key {
            if !fired_keys.iter().any(|k| k == &key) {
                fired_keys.push(key.clone());
            }
            new_fired_keys.push(key);
        }

        let is_confirmed_reset = step.event.is_some();
        if let Some(ev) = step.event {
            fired_events.push(ev);
        }

        if is_confirmed_reset || (obs.parse_ok && !obs.network_paused && !obs.window_expired) {
            let sample = QuotaHistorySample {
                ts_utc: obs.measured_at_utc,
                provider: obs.provider.clone(),
                window_kind: obs.window_kind.clone(),
                source_hash: obs.source_hash.clone(),
                used_pct: obs.used_pct,
                scheduled_reset_at_utc: (obs.scheduled_reset_at_utc > 0)
                    .then_some(obs.scheduled_reset_at_utc),
            };
            if append_history_sample(&mut samples, sample, is_confirmed_reset, now_secs) {
                history_dirty = true;
            }
        }
    }

    if let Err(err) = state
        .update_reset_radar_state(next_pending, &new_fired_keys)
        .await
    {
        crate::diagnostics::record("reset_radar", &format!("Failed to persist state: {err}"));
    }

    if history_dirty
        && let Some(dir) = app_data_dir
        && let Err(err) = save_history_in(dir, &samples)
    {
        crate::diagnostics::record("quota_history", &format!("Failed to save history: {err}"));
    }

    let mut plan_roi = Vec::new();
    for provider in ["codex", "claude", "antigravity"] {
        let seen = observations.iter().any(|o| o.provider == provider)
            || samples.iter().any(|s| s.provider == provider);
        if seen {
            plan_roi.push(compute_plan_roi(provider, &samples, now_secs));
        }
    }

    TrackerOutcome {
        fired_events,
        plan_roi,
    }
}
