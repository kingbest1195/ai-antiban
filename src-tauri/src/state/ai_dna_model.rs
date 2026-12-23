//! Persistent schema and trailing-window aggregation for AI Rhythm (`ai_dna_stats.json`).

use chrono::{Datelike, Duration as ChronoDuration, Local, NaiveDate};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

pub const AI_DNA_SCHEMA_VERSION: u32 = 1;

fn default_schema_version() -> u32 {
    AI_DNA_SCHEMA_VERSION
}

fn default_hours_local() -> [u32; 24] {
    [0; 24]
}

/// Daily AI product usage, local hour distribution, longest session, and intercepted leaks.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct AiRhythmDay {
    #[serde(default)]
    pub products: BTreeMap<String, u32>,
    #[serde(default = "default_hours_local")]
    pub hours_local: [u32; 24],
    #[serde(default)]
    pub intercepted_leaks: u32,
    #[serde(default)]
    pub longest_session_mins: u32,
}

/// Persistent local statistics written to `ai_dna_stats.json`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct AiRhythmStats {
    #[serde(default = "default_schema_version")]
    pub schema_version: u32,
    #[serde(default)]
    pub days: BTreeMap<String, AiRhythmDay>,
    #[serde(default)]
    pub total_intercepted_leaks: u32,
    #[serde(default)]
    pub leak_free_streak_days: u32,
    #[serde(default)]
    pub payments_without_kyc: u32,
}

impl Default for AiRhythmStats {
    fn default() -> Self {
        Self {
            schema_version: AI_DNA_SCHEMA_VERSION,
            days: BTreeMap::new(),
            total_intercepted_leaks: 0,
            leak_free_streak_days: 0,
            payments_without_kyc: 0,
        }
    }
}

/// Aggregated usage item for a single AI product bucket.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ProductUsageItem {
    pub product: String,
    pub hits: u32,
    pub share_pct: u8,
}

/// Summary view computed for the AI Rhythm UI card and Share Card.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct AiRhythmSummary {
    pub window_days: u32,
    pub product_totals: Vec<ProductUsageItem>,
    pub top_product: Option<String>,
    pub top_stack: Vec<String>,
    pub peak_local_hour: Option<u8>,
    pub hours_local: [u32; 24],
    #[serde(default)]
    pub weekday_hits: [u32; 7],
    pub total_ai_hits: u32,
    #[serde(default)]
    pub active_days: u32,
    pub estimated_ai_hours: f32,
    #[serde(default)]
    pub longest_session_mins: u32,
    #[serde(default)]
    pub night_hours_count: u32,
    pub total_intercepted_leaks: u32,
    pub window_intercepted_leaks: u32,
    pub leak_free_streak_days: u32,
    pub payments_without_kyc: u32,
    pub is_first_session: bool,
}

pub(super) fn compute_streak(days: &BTreeMap<String, AiRhythmDay>) -> u32 {
    let parsed: Vec<NaiveDate> = days
        .keys()
        .filter_map(|k| NaiveDate::parse_from_str(k, "%Y-%m-%d").ok())
        .collect();
    let Some(&latest) = parsed.last() else {
        return 0;
    };
    let (mut streak, mut cursor) = (1u32, latest);
    for &prev in parsed.iter().rev().skip(1) {
        if cursor - ChronoDuration::days(1) == prev {
            streak = streak.saturating_add(1);
            cursor = prev;
        } else if prev < cursor {
            break;
        }
    }
    streak
}

impl AiRhythmStats {
    /// Aggregates statistics over the trailing `window_days` ending on `today` (local date).
    pub fn build_summary_at(&self, window_days: u32, today: NaiveDate) -> AiRhythmSummary {
        let win = window_days.max(1);
        let start = today - ChronoDuration::days((win - 1) as i64);
        let mut by_product: BTreeMap<String, u32> = BTreeMap::new();
        let (
            mut hours_local,
            mut weekday_hits,
            mut active_days,
            mut active_hour_slots,
            mut window_leaks,
            mut longest_session_mins,
            mut night_hours_count,
        ) = ([0u32; 24], [0u32; 7], 0u32, 0u32, 0u32, 0u32, 0u32);

        for (date_str, day) in &self.days {
            let Ok(d) = NaiveDate::parse_from_str(date_str, "%Y-%m-%d") else {
                continue;
            };
            if d < start || d > today {
                continue;
            }
            let day_prod_hits: u32 = day.products.values().sum();
            let day_hour_hits: u32 = day.hours_local.iter().sum();
            if day_prod_hits > 0
                || day_hour_hits > 0
                || day.intercepted_leaks > 0
                || day.longest_session_mins > 0
            {
                active_days = active_days.saturating_add(1);
            }
            let day_hits = if day_prod_hits > 0 {
                day_prod_hits
            } else {
                day_hour_hits
            };
            if day_hits > 0 {
                let wd_idx = d.weekday().num_days_from_monday() as usize;
                weekday_hits[wd_idx] = weekday_hits[wd_idx].saturating_add(day_hits);
            }
            longest_session_mins = longest_session_mins.max(day.longest_session_mins);
            night_hours_count = night_hours_count
                .saturating_add(day.hours_local[..5].iter().filter(|&&c| c > 0).count() as u32);
            window_leaks = window_leaks.saturating_add(day.intercepted_leaks);
            for (product, &count) in &day.products {
                *by_product.entry(product.clone()).or_insert(0) += count;
            }
            for (h, &count) in day.hours_local.iter().enumerate() {
                hours_local[h] = hours_local[h].saturating_add(count);
                if count > 0 {
                    active_hour_slots = active_hour_slots.saturating_add(1);
                }
            }
        }

        let total_ai_hits: u32 = by_product.values().copied().sum();
        let mut sorted: Vec<(String, u32)> = by_product.into_iter().collect();
        sorted.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));

        let product_totals: Vec<ProductUsageItem> = sorted
            .into_iter()
            .map(|(product, hits)| ProductUsageItem {
                share_pct: if total_ai_hits > 0 {
                    ((hits as f64 / total_ai_hits as f64) * 100.0).round() as u8
                } else {
                    0
                },
                product,
                hits,
            })
            .collect();

        let top_product = product_totals.first().map(|p| p.product.clone());
        let top_stack = product_totals
            .iter()
            .take(3)
            .map(|p| p.product.clone())
            .collect();
        let peak_local_hour = hours_local
            .iter()
            .enumerate()
            .filter(|(_, c)| **c > 0)
            .max_by(|(hi, ca), (hj, cb)| ca.cmp(cb).then_with(|| hj.cmp(hi)))
            .map(|(h, _)| h as u8);

        AiRhythmSummary {
            window_days: win,
            product_totals,
            top_product,
            top_stack,
            peak_local_hour,
            hours_local,
            weekday_hits,
            total_ai_hits,
            active_days,
            estimated_ai_hours: active_hour_slots as f32,
            longest_session_mins,
            night_hours_count,
            total_intercepted_leaks: self.total_intercepted_leaks,
            window_intercepted_leaks: window_leaks,
            leak_free_streak_days: self.leak_free_streak_days.max(compute_streak(&self.days)),
            payments_without_kyc: self.payments_without_kyc,
            is_first_session: active_days < 7,
        }
    }

    /// Aggregates statistics over the trailing `window_days` relative to the local calendar date.
    pub fn build_summary(&self, window_days: u32) -> AiRhythmSummary {
        self.build_summary_at(window_days, Local::now().date_naive())
    }
}
