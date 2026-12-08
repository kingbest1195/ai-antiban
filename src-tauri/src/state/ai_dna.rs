//! Local Zero-MITM / Zero-Telemetry AI Rhythm (`ai_dna_stats.json`) persistence and aggregation.

use super::schema::StateError;
use chrono::{Duration as ChronoDuration, Local, NaiveDate, Timelike};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashMap};
use std::net::IpAddr;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

#[path = "ai_dna_io.rs"]
mod io;

pub const AI_DNA_STATS_FILE_NAME: &str = "ai_dna_stats.json";
pub const AI_DNA_SCHEMA_VERSION: u32 = 1;
pub const DEFAULT_FLUSH_INTERVAL_SECS: u64 = 45;
pub const PRODUCT_HIT_DEBOUNCE_SECS: u64 = 30;

const IGNORED_TELEMETRY_HOSTS: &[&str] = &[
    "ab.chatgpt.com",
    "oaistatic.com",
    "oaiusercontent.com",
    "statsig.anthropic.com",
];

#[rustfmt::skip]
const PRODUCT_BUCKETS: [(&str, &[&str]); 6] = [
    ("antigravity", &["antigravity.google", "antigravity.google.com", "daily-antigravity.sandbox.googleapis.com", "antigravity-unleash.goog", "cloudcode-pa.googleapis.com", "daily-cloudcode-pa.googleapis.com", "daily-cloudcode-pa.sandbox.googleapis.com", "autopush-cloudcode-pa.sandbox.googleapis.com", "preprod-daily-cloudcode-pa.sandbox.googleapis.com", "autopush-cloudcode-pa.googleapis.com", "aicode.googleapis.com", "autopush-aicode.sandbox.googleapis.com", "preprod-aicode.sandbox.googleapis.com", "antigravity.googleapis.com"]),
    ("cursor", &["cursor.sh", "api2.cursor.sh", "api3.cursor.sh", "cursor.com", "cursor-cdn.com", "cursorapi.com"]),
    ("codex", &["codex.openai.com", "codex.chatgpt.com", "codex.com"]),
    ("claude", &["claude.ai", "claude.com", "anthropic.com", "claudeusercontent.com", "console.anthropic.com", "clau.de"]),
    ("chatgpt", &["chatgpt.com", "openai.com", "auth0.openai.com", "platform.openai.com", "chat.openai.com", "sora.com"]),
    ("gemini", &["gemini.google.com", "gemini.google", "clients6.google.com", "aistudio.google.com", "makersuite.google.com", "generativelanguage.googleapis.com", "aisandbox-pa.googleapis.com", "aiplatform.googleapis.com", "cloudaicompanion.googleapis.com", "alkalimakersuite-pa.clients6.google.com", "ai.google.dev", "bard.google.com", "deepmind.google", "jules.google.com", "share.gemini.google", "notebooklm.google", "notebooklm.google.com", "idx.google.com", "opal.google.com", "labs.google", "alkalimakersuiteapplets.pa.googleapis.com", "stitch.withgoogle.com", "firebase.studio"]),
];

fn default_schema_version() -> u32 {
    AI_DNA_SCHEMA_VERSION
}
fn default_hours_local() -> [u32; 24] {
    [0; 24]
}

/// Daily AI product usage, local hour distribution, and intercepted leaks.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct AiRhythmDay {
    #[serde(default)]
    pub products: BTreeMap<String, u32>,
    #[serde(default = "default_hours_local")]
    pub hours_local: [u32; 24],
    #[serde(default)]
    pub intercepted_leaks: u32,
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
    pub total_ai_hits: u32,
    pub active_days: u32,
    pub estimated_ai_hours: f32,
    pub total_intercepted_leaks: u32,
    pub window_intercepted_leaks: u32,
    pub leak_free_streak_days: u32,
    pub payments_without_kyc: u32,
    pub is_first_session: bool,
}

/// Normalizes a `host[:port]` string by stripping ports, brackets, and trailing dots.
pub fn normalize_host(raw_host: &str) -> String {
    let without_port = if let Some(b) = raw_host.strip_prefix('[') {
        b.split(']').next().unwrap_or(raw_host)
    } else {
        raw_host.split(':').next().unwrap_or(raw_host)
    };
    without_port
        .trim()
        .trim_matches(|c| c == '[' || c == ']')
        .trim_end_matches('.')
        .to_ascii_lowercase()
}

/// Returns `true` for crash-test canaries, internal probes, localhost, and raw IP targets.
pub fn is_synthetic_probe(normalized_host: &str) -> bool {
    normalized_host.is_empty()
        || normalized_host.starts_with("canary-test.")
        || normalized_host.contains("canary-test.")
        || normalized_host == "zastava.local"
        || normalized_host.ends_with(".zastava.local")
        || normalized_host == "localhost"
        || normalized_host.parse::<IpAddr>().is_ok()
}

fn matches_domain(host: &str, domain: &str) -> bool {
    host == domain
        || (host.len() > domain.len()
            && host.ends_with(domain)
            && host.as_bytes()[host.len() - domain.len() - 1] == b'.')
}

/// Maps a target host into one of the 6 AI product buckets (`claude`, `antigravity`,
/// `chatgpt`, `gemini`, `cursor`, `codex`), ignoring canary/synthetic probes.
pub fn classify_ai_product(raw_host: &str) -> Option<&'static str> {
    let host = normalize_host(raw_host);
    if is_synthetic_probe(&host)
        || IGNORED_TELEMETRY_HOSTS
            .iter()
            .any(|h| matches_domain(&host, h))
    {
        return None;
    }
    PRODUCT_BUCKETS.iter().find_map(|(bucket, domains)| {
        domains
            .iter()
            .any(|d| matches_domain(&host, d))
            .then_some(*bucket)
    })
}

fn compute_streak(days: &BTreeMap<String, AiRhythmDay>) -> u32 {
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
        let (mut hours_local, mut active_days, mut active_hour_slots, mut window_leaks) =
            ([0u32; 24], 0u32, 0u32, 0u32);

        for (date_str, day) in &self.days {
            let Ok(d) = NaiveDate::parse_from_str(date_str, "%Y-%m-%d") else {
                continue;
            };
            if d < start || d > today {
                continue;
            }
            if day.products.values().sum::<u32>() > 0
                || day.hours_local.iter().sum::<u32>() > 0
                || day.intercepted_leaks > 0
            {
                active_days = active_days.saturating_add(1);
            }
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
            total_ai_hits,
            active_days,
            estimated_ai_hours: active_hour_slots as f32,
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

struct AiDnaInner {
    stats: AiRhythmStats,
    dirty: bool,
    last_flush: Instant,
    last_product_hit: HashMap<&'static str, Instant>,
}

/// Thread-safe, debounced, atomic store for `ai_dna_stats.json`.
#[derive(Clone)]
pub struct AiDnaStore {
    inner: Arc<Mutex<AiDnaInner>>,
    storage_path: Option<PathBuf>,
    save_lock: Arc<Mutex<()>>,
    flush_interval: Duration,
}

impl AiDnaStore {
    pub fn new(storage_path: Option<PathBuf>) -> Self {
        Self::from_stats(AiRhythmStats::default(), storage_path)
    }
    pub fn new_in_memory() -> Self {
        Self::new(None)
    }

    pub fn from_stats(stats: AiRhythmStats, storage_path: Option<PathBuf>) -> Self {
        Self {
            inner: Arc::new(Mutex::new(AiDnaInner {
                stats,
                dirty: false,
                last_flush: Instant::now(),
                last_product_hit: HashMap::new(),
            })),
            storage_path,
            save_lock: Arc::new(Mutex::new(())),
            flush_interval: Duration::from_secs(DEFAULT_FLUSH_INTERVAL_SECS),
        }
    }

    pub fn with_flush_interval(mut self, interval: Duration) -> Self {
        self.flush_interval = interval;
        self
    }

    pub fn load_or_default(storage_path: PathBuf) -> Self {
        let stats = if storage_path.exists() {
            std::fs::read_to_string(&storage_path)
                .ok()
                .and_then(|raw| serde_json::from_str::<AiRhythmStats>(&raw).ok())
                .map(|mut loaded| {
                    if loaded.schema_version == 0 {
                        loaded.schema_version = AI_DNA_SCHEMA_VERSION;
                    }
                    loaded
                })
                .unwrap_or_default()
        } else {
            AiRhythmStats::default()
        };
        Self::from_stats(stats, Some(storage_path))
    }

    /// Hot-path in-memory counter for allowed AI domain hits (30s per-product debounce). Never performs disk I/O.
    pub fn record_domain_hit(&self, host: &str) {
        let now = Local::now();
        self.record_domain_hit_debounced(host, Instant::now(), now.date_naive(), now.hour() as u8);
    }

    pub fn record_domain_hit_debounced(
        &self,
        host: &str,
        now_instant: Instant,
        date: NaiveDate,
        hour: u8,
    ) {
        let Some(product) = classify_ai_product(host) else {
            return;
        };
        if let Ok(mut guard) = self.inner.lock() {
            if let Some(&prev) = guard.last_product_hit.get(product)
                && now_instant.saturating_duration_since(prev)
                    < Duration::from_secs(PRODUCT_HIT_DEBOUNCE_SECS)
            {
                return;
            }
            guard.last_product_hit.insert(product, now_instant);
        }
        self.record_domain_hit_at(host, date, hour);
    }

    pub fn record_domain_hit_at(&self, host: &str, date: NaiveDate, hour: u8) {
        let Some(product) = classify_ai_product(host) else {
            return;
        };
        let date_key = date.format("%Y-%m-%d").to_string();
        let hour_idx = usize::from(hour.min(23));
        if let Ok(mut guard) = self.inner.lock() {
            let is_new_day = !guard.stats.days.contains_key(&date_key);
            let prev_streak = guard.stats.leak_free_streak_days;
            let day = guard.stats.days.entry(date_key).or_default();
            *day.products.entry(product.to_string()).or_insert(0) += 1;
            day.hours_local[hour_idx] = day.hours_local[hour_idx].saturating_add(1);
            let computed = compute_streak(&guard.stats.days);
            guard.stats.leak_free_streak_days = if is_new_day {
                let yday = (date - ChronoDuration::days(1))
                    .format("%Y-%m-%d")
                    .to_string();
                if guard.stats.days.contains_key(&yday) {
                    prev_streak.saturating_add(1).max(computed)
                } else {
                    computed.max(1)
                }
            } else {
                prev_streak.max(computed)
            };
            guard.dirty = true;
        }
    }

    /// Hot-path in-memory counter for intercepted/blocked leak attempts. Never resets streak.
    pub fn record_intercepted_leak(&self, host: &str) {
        self.record_intercepted_leak_at(host, Local::now().date_naive());
    }

    pub fn record_intercepted_leak_at(&self, host: &str, date: NaiveDate) {
        if is_synthetic_probe(&normalize_host(host)) {
            return;
        }
        let date_key = date.format("%Y-%m-%d").to_string();
        if let Ok(mut guard) = self.inner.lock() {
            let prev_streak = guard.stats.leak_free_streak_days;
            let day = guard.stats.days.entry(date_key).or_default();
            day.intercepted_leaks = day.intercepted_leaks.saturating_add(1);
            guard.stats.total_intercepted_leaks =
                guard.stats.total_intercepted_leaks.saturating_add(1);
            guard.stats.leak_free_streak_days = prev_streak.max(compute_streak(&guard.stats.days));
            guard.dirty = true;
        }
    }

    pub fn record_payment_without_kyc(&self) {
        if let Ok(mut guard) = self.inner.lock() {
            guard.stats.payments_without_kyc = guard.stats.payments_without_kyc.saturating_add(1);
            guard.dirty = true;
        }
    }

    pub fn snapshot(&self) -> AiRhythmStats {
        self.inner
            .lock()
            .map(|g| g.stats.clone())
            .unwrap_or_default()
    }
    pub fn build_summary(&self, window_days: u32) -> AiRhythmSummary {
        self.snapshot().build_summary(window_days)
    }
    pub fn build_summary_at(&self, window_days: u32, today: NaiveDate) -> AiRhythmSummary {
        self.snapshot().build_summary_at(window_days, today)
    }
    pub fn is_dirty(&self) -> bool {
        self.inner.lock().map(|g| g.dirty).unwrap_or(false)
    }

    fn should_debounced_flush(&self) -> bool {
        self.inner
            .lock()
            .map(|g| g.dirty && g.last_flush.elapsed() >= self.flush_interval)
            .unwrap_or(false)
    }

    pub fn maybe_flush(&self) -> Result<bool, StateError> {
        if !self.should_debounced_flush() {
            return Ok(false);
        }
        self.flush_now()?;
        Ok(true)
    }

    pub async fn maybe_flush_async(&self) -> Result<bool, StateError> {
        if !self.should_debounced_flush() {
            return Ok(false);
        }
        let store = self.clone();
        tokio::task::spawn_blocking(move || store.flush_now())
            .await
            .map_err(|e| StateError::PathError(e.to_string()))??;
        Ok(true)
    }

    /// Atomically flushes current stats to `ai_dna_stats.json` (temp file + rename).
    pub fn flush_now(&self) -> Result<(), StateError> {
        let Some(path) = &self.storage_path else {
            if let Ok(mut guard) = self.inner.lock() {
                guard.dirty = false;
                guard.last_flush = Instant::now();
            }
            return Ok(());
        };
        let _save_guard = self.save_lock.lock().unwrap_or_else(|e| e.into_inner());
        let snapshot = {
            let mut guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
            if !guard.dirty && path.exists() {
                return Ok(());
            }
            guard.dirty = false;
            guard.last_flush = Instant::now();
            guard.stats.clone()
        };
        if let Err(err) = io::write_stats_atomic(&snapshot, path) {
            if let Ok(mut guard) = self.inner.lock() {
                guard.dirty = true;
            }
            return Err(err);
        }
        Ok(())
    }
}
