//! Claude Code 5h-block & 7d-window bucket aggregation and USD estimation.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

use crate::state::QuotaCockpitCacheState;
use crate::state::schema_v43::{ClaudeFileBuckets, ClaudeUsageBucket};

use super::claude_pricing::estimate_claude_usd;
use super::{FIVE_HOURS_SECS, SEVEN_DAYS_SECS};

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct ClaudeTokenTotals {
    pub input_tokens: u64,
    pub output_tokens: u64,
    pub cache_creation_input_tokens: u64,
    pub cache_read_input_tokens: u64,
}

impl ClaudeTokenTotals {
    /// Active conversation tokens (`input + output`), excluding cache creation/read.
    pub fn active_tokens(&self) -> u64 {
        self.input_tokens.saturating_add(self.output_tokens)
    }

    pub fn total_tokens(&self) -> u64 {
        self.input_tokens
            .saturating_add(self.output_tokens)
            .saturating_add(self.cache_creation_input_tokens)
            .saturating_add(self.cache_read_input_tokens)
    }

    pub(crate) fn add_bucket(&mut self, b: &ClaudeUsageBucket) {
        self.input_tokens = self.input_tokens.saturating_add(b.input_tokens);
        self.output_tokens = self.output_tokens.saturating_add(b.output_tokens);
        self.cache_creation_input_tokens = self
            .cache_creation_input_tokens
            .saturating_add(b.cache_creation_tokens);
        self.cache_read_input_tokens = self
            .cache_read_input_tokens
            .saturating_add(b.cache_read_tokens);
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct ClaudeQuotaStatus {
    pub installed_or_seen: bool,
    pub active_model: Option<String>,
    pub window_5h_active: bool,
    pub window_5h_start: Option<u64>,
    pub window_5h_resets_at: Option<u64>,
    pub window_5h_reset_in_secs: Option<u64>,
    pub tokens_5h: ClaudeTokenTotals,
    pub tokens_7d: ClaudeTokenTotals,
    #[serde(default)]
    pub active_tokens_5h: u64,
    #[serde(default)]
    pub active_tokens_7d: u64,
    #[serde(default)]
    pub orca_5h_used_pct: Option<f64>,
    #[serde(default)]
    pub orca_5h_resets_at: Option<u64>,
    #[serde(default)]
    pub orca_7d_used_pct: Option<f64>,
    #[serde(default)]
    pub orca_7d_resets_at: Option<u64>,
    #[serde(default)]
    pub orca_source: Option<String>,
    pub usd_5h: f64,
    pub usd_7d: f64,
    pub sessions_count: usize,
    pub files_scanned: usize,
    pub files_cached: usize,
    pub files_parsed: usize,
}

pub(crate) fn aggregate_buckets(
    all_buckets: &[&ClaudeUsageBucket],
    active_model: Option<String>,
    sessions_count: usize,
    files_scanned: usize,
    files_cached: usize,
    files_parsed: usize,
    now_secs: u64,
) -> ClaudeQuotaStatus {
    let cutoff_7d = now_secs.saturating_sub(SEVEN_DAYS_SECS);
    let max_ts = now_secs.saturating_add(300);

    let mut recent: Vec<&ClaudeUsageBucket> = all_buckets
        .iter()
        .copied()
        .filter(|b| b.bucket_ts >= cutoff_7d && b.bucket_ts <= max_ts)
        .collect();
    recent.sort_by_key(|b| b.bucket_ts);

    let mut tokens_7d = ClaudeTokenTotals::default();
    let mut usd_7d = 0.0_f64;
    let mut block_start: Option<u64> = None;

    for b in &recent {
        tokens_7d.add_bucket(b);
        usd_7d += estimate_claude_usd(
            b.model.as_deref(),
            b.input_tokens,
            b.output_tokens,
            b.cache_creation_tokens,
            b.cache_read_tokens,
            b.cache_creation_1h_tokens,
        );
        if block_start.is_none_or(|start| b.bucket_ts >= start.saturating_add(FIVE_HOURS_SECS)) {
            block_start = Some(b.bucket_ts);
        }
    }

    let (window_5h_active, window_5h_start, window_5h_resets_at, window_5h_reset_in_secs) =
        match block_start {
            Some(start) if now_secs < start.saturating_add(FIVE_HOURS_SECS) => {
                let resets = start.saturating_add(FIVE_HOURS_SECS);
                (true, Some(start), Some(resets), Some(resets - now_secs))
            }
            _ => (false, None, None, None),
        };

    let mut tokens_5h = ClaudeTokenTotals::default();
    let mut usd_5h = 0.0_f64;
    if let Some(start) = window_5h_start {
        for b in recent.iter().filter(|b| b.bucket_ts >= start) {
            tokens_5h.add_bucket(b);
            usd_5h += estimate_claude_usd(
                b.model.as_deref(),
                b.input_tokens,
                b.output_tokens,
                b.cache_creation_tokens,
                b.cache_read_tokens,
                b.cache_creation_1h_tokens,
            );
        }
    }

    let active_tokens_5h = tokens_5h.active_tokens();
    let active_tokens_7d = tokens_7d.active_tokens();

    ClaudeQuotaStatus {
        installed_or_seen: files_scanned > 0,
        active_model,
        window_5h_active,
        window_5h_start,
        window_5h_resets_at,
        window_5h_reset_in_secs,
        tokens_5h,
        tokens_7d,
        active_tokens_5h,
        active_tokens_7d,
        usd_5h: (usd_5h * 100.0).round() / 100.0,
        usd_7d: (usd_7d * 100.0).round() / 100.0,
        sessions_count,
        files_scanned,
        files_cached,
        files_parsed,
        ..Default::default()
    }
}

/// Computes a zero-I/O Claude summary purely from persisted `AppState` caches (for tray).
pub fn summarize_claude_from_cache(
    cache: &QuotaCockpitCacheState,
    buckets_cache: &BTreeMap<String, ClaudeFileBuckets>,
    now_secs: u64,
) -> ClaudeQuotaStatus {
    if cache.claude_jsonl.is_empty() && buckets_cache.is_empty() {
        return ClaudeQuotaStatus::default();
    }
    let mut latest_model: Option<(u64, String)> = None;
    for entry in cache.claude_jsonl.values() {
        if let Some(ts) = entry.usage_summary.last_event_at
            && let Some(m) = entry.usage_summary.model.as_ref()
            && latest_model.as_ref().is_none_or(|(p, _)| ts >= *p)
        {
            latest_model = Some((ts, m.clone()));
        }
    }
    let all_buckets: Vec<&ClaudeUsageBucket> = buckets_cache
        .values()
        .flat_map(|fb| fb.buckets.iter())
        .collect();
    let files_scanned = cache.claude_jsonl.len().max(buckets_cache.len());
    aggregate_buckets(
        &all_buckets,
        latest_model.map(|(_, m)| m),
        files_scanned,
        files_scanned,
        files_scanned,
        0,
        now_secs,
    )
}
