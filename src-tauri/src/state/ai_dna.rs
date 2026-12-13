//! Local Zero-MITM / Zero-Telemetry AI Rhythm (`ai_dna_stats.json`) persistence and store.

#[path = "ai_dna_classify.rs"]
mod classify;
#[path = "ai_dna_io.rs"]
mod io;
#[path = "ai_dna_model.rs"]
mod model;

pub use classify::{
    classify_ai_product, classify_ai_product_with_hint, is_synthetic_probe, normalize_host,
};
pub use model::{
    AI_DNA_SCHEMA_VERSION, AiRhythmDay, AiRhythmStats, AiRhythmSummary, ProductUsageItem,
};

use super::schema::StateError;
use chrono::{Duration as ChronoDuration, Local, NaiveDate, Timelike};
use model::compute_streak;
use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

pub const AI_DNA_STATS_FILE_NAME: &str = "ai_dna_stats.json";
pub const DEFAULT_FLUSH_INTERVAL_SECS: u64 = 45;
pub const PRODUCT_HIT_DEBOUNCE_SECS: u64 = 30;
/// Maximum inactivity gap (15 minutes) inside one continuous AI work session.
pub const SESSION_GAP_SECS: u64 = 15 * 60;

struct AiDnaInner {
    stats: AiRhythmStats,
    dirty: bool,
    last_flush: Instant,
    last_product_hit: HashMap<&'static str, Instant>,
    active_session_start_ts: Option<u64>,
    active_session_last_ts: Option<u64>,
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
                active_session_start_ts: None,
                active_session_last_ts: None,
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
        self.record_domain_hit_with_hint(host, None, None);
    }

    /// Hot-path counter with optional Zero-MITM `User-Agent` and `TrafficTracker` app hint.
    pub fn record_domain_hit_with_hint(
        &self,
        host: &str,
        user_agent: Option<&str>,
        app_hint: Option<&str>,
    ) {
        let now = Local::now();
        let unix_ts = now.timestamp().max(0) as u64;
        self.record_domain_hit_with_ts(
            host,
            user_agent,
            app_hint,
            Instant::now(),
            now.date_naive(),
            now.hour() as u8,
            unix_ts,
        );
    }

    /// Records a domain hit with explicit timestamp `unix_ts` for continuous session tracking
    /// (`<= 15m` gap threshold) and per-product 30s debounce.
    #[allow(clippy::too_many_arguments)]
    pub fn record_domain_hit_with_ts(
        &self,
        host: &str,
        user_agent: Option<&str>,
        app_hint: Option<&str>,
        now_instant: Instant,
        date: NaiveDate,
        hour: u8,
        unix_ts: u64,
    ) {
        let Some(product) = classify_ai_product_with_hint(host, user_agent, app_hint) else {
            return;
        };
        let Ok(mut guard) = self.inner.lock() else {
            return;
        };
        let session_mins = match (guard.active_session_start_ts, guard.active_session_last_ts) {
            (Some(start), Some(last)) if unix_ts >= last && unix_ts - last <= SESSION_GAP_SECS => {
                guard.active_session_last_ts = Some(unix_ts);
                ((unix_ts - start) / 60).max(1) as u32
            }
            _ => {
                guard.active_session_start_ts = Some(unix_ts);
                guard.active_session_last_ts = Some(unix_ts);
                1
            }
        };
        let date_key = date.format("%Y-%m-%d").to_string();
        let prev_longest = guard
            .stats
            .days
            .get(&date_key)
            .map_or(0, |d| d.longest_session_mins);
        if session_mins > prev_longest {
            guard
                .stats
                .days
                .entry(date_key)
                .or_default()
                .longest_session_mins = session_mins;
            guard.dirty = true;
        }
        if let Some(&prev) = guard.last_product_hit.get(product)
            && now_instant.saturating_duration_since(prev)
                < Duration::from_secs(PRODUCT_HIT_DEBOUNCE_SECS)
        {
            return;
        }
        guard.last_product_hit.insert(product, now_instant);
        Self::apply_product_hit_locked(&mut guard, product, date, hour);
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
            Self::apply_product_hit_locked(&mut guard, product, date, hour);
        }
    }

    pub fn record_domain_hit_at(&self, host: &str, date: NaiveDate, hour: u8) {
        let Some(product) = classify_ai_product(host) else {
            return;
        };
        if let Ok(mut guard) = self.inner.lock() {
            Self::apply_product_hit_locked(&mut guard, product, date, hour);
        }
    }

    fn apply_product_hit_locked(
        guard: &mut AiDnaInner,
        product: &'static str,
        date: NaiveDate,
        hour: u8,
    ) {
        let date_key = date.format("%Y-%m-%d").to_string();
        let hour_idx = usize::from(hour.min(23));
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
