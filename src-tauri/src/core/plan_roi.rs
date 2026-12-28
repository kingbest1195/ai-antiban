//! Layer 0 pure primitives for Plan ROI quota utilization history and verdicts.
//! Zero dependencies on `tauri`, `state`, `auditor`, `proxy`, or network/filesystem I/O.

use std::collections::{BTreeMap, BTreeSet};

use serde::{Deserialize, Serialize};

/// Rolling retention window for quota history (30 days).
pub const QUOTA_HISTORY_WINDOW_SECS: u64 = 30 * 86_400;
/// Minimum interval between non-forced samples for the same `(provider, window_kind, source_hash)`.
pub const QUOTA_HISTORY_THROTTLE_SECS: u64 = 15 * 60;
/// Hard cap on stored history samples across all providers.
pub const QUOTA_HISTORY_MAX_ENTRIES: usize = 3_000;

const FIVE_HOUR_WINDOW_SECS: u64 = 5 * 3600;
const CEILING_HIT_PCT: f64 = 90.0;
const IDLE_WINDOW_MAX_PCT: f64 = 25.0;

/// Single anonymized quota history point stored in `quota_history_v1.json`.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct QuotaHistorySample {
    pub ts_utc: u64,
    pub provider: String,
    pub window_kind: String,
    pub source_hash: String,
    pub used_pct: f64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub scheduled_reset_at_utc: Option<u64>,
}

/// Plan ROI verdict for a provider based on 30-day 5h window history.
#[derive(Debug, Clone, Copy, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum PlanRoiVerdict {
    #[default]
    CollectingData,
    HittingCeiling,
    OverpayingReserve,
    Optimal,
}

/// Aggregated Plan ROI recommendation for one provider.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct PlanRoiSummary {
    pub provider: String,
    pub verdict: PlanRoiVerdict,
    pub label: String,
    pub observed_days: u32,
    pub completed_windows: u32,
    pub ceiling_hits: u32,
    pub avg_peak_used_pct: f64,
    pub avg_unused_pct: f64,
    pub idle_share_pct: f64,
    pub sample_count: usize,
}

/// Prunes stale entries (> 30d), throttles duplicate stream entries (1 per 15 min unless
/// `force_record`), appends `sample`, and caps total length at [`QUOTA_HISTORY_MAX_ENTRIES`].
/// Returns `true` if `samples` was mutated.
pub fn append_history_sample(
    samples: &mut Vec<QuotaHistorySample>,
    mut sample: QuotaHistorySample,
    force_record: bool,
    now_utc: u64,
) -> bool {
    let before_len = samples.len();
    let cutoff = now_utc.saturating_sub(QUOTA_HISTORY_WINDOW_SECS);
    samples.retain(|s| s.ts_utc >= cutoff);
    let mut changed = samples.len() != before_len;

    if !sample.used_pct.is_finite() || sample.ts_utc < cutoff {
        return changed;
    }
    sample.used_pct = sample.used_pct.clamp(0.0, 100.0);

    if !force_record {
        let throttled = samples
            .iter()
            .rev()
            .find(|s| {
                s.provider == sample.provider
                    && s.window_kind == sample.window_kind
                    && s.source_hash == sample.source_hash
            })
            .is_some_and(|last| {
                sample.ts_utc >= last.ts_utc
                    && sample.ts_utc.saturating_sub(last.ts_utc) < QUOTA_HISTORY_THROTTLE_SECS
            });
        if throttled {
            return changed;
        }
    }

    samples.push(sample);
    changed = true;
    if samples.len() > QUOTA_HISTORY_MAX_ENTRIES {
        let overflow = samples.len() - QUOTA_HISTORY_MAX_ENTRIES;
        samples.drain(0..overflow);
    }
    changed
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum WindowBucketKey {
    Reset(u64),
    Slot(u64),
}

#[derive(Debug, Default)]
struct WindowStats {
    max_used_pct: f64,
    max_ts_utc: u64,
    scheduled_reset_at_utc: Option<u64>,
}

impl WindowStats {
    fn is_completed(&self, now_utc: u64) -> bool {
        if let Some(reset_at) = self.scheduled_reset_at_utc
            && reset_at > 0
        {
            return reset_at <= now_utc;
        }
        now_utc.saturating_sub(self.max_ts_utc) >= FIVE_HOUR_WINDOW_SECS
    }
}

fn round1(v: f64) -> f64 {
    (v * 10.0).round() / 10.0
}

/// Computes a 30-day Plan ROI summary for `provider` from anonymized `5h` quota history samples.
pub fn compute_plan_roi(
    provider: &str,
    samples: &[QuotaHistorySample],
    now_utc: u64,
) -> PlanRoiSummary {
    let cutoff = now_utc.saturating_sub(QUOTA_HISTORY_WINDOW_SECS);
    let mut days: BTreeSet<u64> = BTreeSet::new();
    let mut windows: BTreeMap<WindowBucketKey, WindowStats> = BTreeMap::new();
    let mut sample_count = 0usize;

    for s in samples {
        if s.provider != provider || s.ts_utc < cutoff || !s.used_pct.is_finite() {
            continue;
        }
        days.insert(s.ts_utc / 86_400);
        if s.window_kind != "5h" {
            continue;
        }
        sample_count += 1;
        let used = s.used_pct.clamp(0.0, 100.0);
        let key = match s.scheduled_reset_at_utc.filter(|&r| r > 0) {
            Some(r) => WindowBucketKey::Reset((r / 300) * 300),
            None => WindowBucketKey::Slot(s.ts_utc / FIVE_HOUR_WINDOW_SECS),
        };
        let entry = windows.entry(key).or_default();
        if used > entry.max_used_pct {
            entry.max_used_pct = used;
        }
        if s.ts_utc > entry.max_ts_utc {
            entry.max_ts_utc = s.ts_utc;
        }
        if let Some(r) = s.scheduled_reset_at_utc.filter(|&r| r > 0) {
            entry.scheduled_reset_at_utc =
                Some(entry.scheduled_reset_at_utc.map_or(r, |prev| prev.max(r)));
        }
    }

    let observed_days = u32::try_from(days.len()).unwrap_or(u32::MAX);
    let completed: Vec<&WindowStats> = windows
        .values()
        .filter(|w| w.is_completed(now_utc))
        .collect();
    let completed_windows = u32::try_from(completed.len()).unwrap_or(u32::MAX);

    let (ceiling_hits, avg_peak, avg_unused, idle_share) = if completed.is_empty() {
        (0u32, 0.0, 0.0, 0.0)
    } else {
        let count = completed.len() as f64;
        let mut sum_peak = 0.0;
        let mut hits = 0u32;
        let mut idle = 0u32;
        for w in &completed {
            sum_peak += w.max_used_pct;
            if w.max_used_pct >= CEILING_HIT_PCT {
                hits += 1;
            }
            if w.max_used_pct < IDLE_WINDOW_MAX_PCT {
                idle += 1;
            }
        }
        let peak = sum_peak / count;
        let unused = (100.0 - peak).clamp(0.0, 100.0);
        let idle_pct = (idle as f64 / count) * 100.0;
        (hits, peak, unused, idle_pct)
    };

    let (verdict, label) = if completed.is_empty() || (completed_windows < 3 && observed_days < 5) {
        (
            PlanRoiVerdict::CollectingData,
            format!("Копим данные: {observed_days}/5 дней"),
        )
    } else if ceiling_hits >= 3 || (ceiling_hits as f64 / completed.len() as f64) >= 0.35 {
        (
            PlanRoiVerdict::HittingCeiling,
            "Часто упираетесь в 5ч-потолок".to_string(),
        )
    } else if idle_share >= 60.0 && avg_unused >= 55.0 {
        (
            PlanRoiVerdict::OverpayingReserve,
            "Есть запас — возможно хватит более простого тарифа".to_string(),
        )
    } else {
        (PlanRoiVerdict::Optimal, "Тариф оптимален".to_string())
    };

    PlanRoiSummary {
        provider: provider.to_string(),
        verdict,
        label,
        observed_days,
        completed_windows,
        ceiling_hits,
        avg_peak_used_pct: round1(avg_peak),
        avg_unused_pct: round1(avg_unused),
        idle_share_pct: round1(idle_share),
        sample_count,
    }
}
