//! In-memory "Startup Proof" timeline: when the Zastava process really started, when the local
//! proxy was bound and when protection (system proxy) became active. All values are epoch
//! milliseconds so they can be compared with AI-app process start times (`cowork_guard::proc_start`).
//!
//! The same events are mirrored into the persistent startup log with `t+<ms>` offsets relative to
//! the real process start, so a user can verify the ordering from the log file alone.

use std::sync::Mutex;
use std::time::{SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct StartupTimeline {
    /// Epoch ms of the real OS start of the Zastava process (0 until initialised).
    pub process_started_ms: u64,
    pub proxy_bound_ms: Option<u64>,
    pub protection_on_ms: Option<u64>,
}

impl StartupTimeline {
    /// `protection_on_ms - process_started_ms` (relative ms), when protection is on.
    pub fn protection_delay_ms(&self) -> Option<u64> {
        self.protection_on_ms
            .map(|on| on.saturating_sub(self.process_started_ms))
    }
}

static TIMELINE: Mutex<StartupTimeline> = Mutex::new(StartupTimeline {
    process_started_ms: 0,
    proxy_bound_ms: None,
    protection_on_ms: None,
});

/// Current wall-clock time as epoch milliseconds.
pub fn now_epoch_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

/// Pins the real process start (epoch ms). The first non-zero value wins.
pub fn init_timeline(process_started_ms: u64) {
    if let Ok(mut t) = TIMELINE.lock()
        && t.process_started_ms == 0
    {
        t.process_started_ms = process_started_ms;
    }
}

/// Returns a copy of the current timeline.
pub fn timeline_snapshot() -> StartupTimeline {
    TIMELINE.lock().map(|t| *t).unwrap_or_default()
}

fn offset_ms(t: &StartupTimeline, at_ms: u64) -> u64 {
    at_ms.saturating_sub(t.process_started_ms)
}

fn log_event(stage: &str, detail: &str, at_ms: u64) {
    let t = timeline_snapshot();
    let line = format!("{detail} t+{}ms epoch_ms={at_ms}", offset_ms(&t, at_ms));
    super::record_startup(stage, line.trim());
}

/// Local proxy listener is bound on `port` (first call wins).
pub fn mark_proxy_bound(port: u16) {
    let now = now_epoch_ms();
    let first = TIMELINE.lock().is_ok_and(|mut t| {
        let first = t.proxy_bound_ms.is_none();
        if first {
            t.proxy_bound_ms = Some(now);
        }
        first
    });
    if first {
        log_event("proxy_bound", &format!("port={port}"), now);
    }
}

/// Protection became active after a successful `enable_sysproxy` (first call wins).
pub fn mark_protection_on() {
    let now = now_epoch_ms();
    let first = TIMELINE.lock().is_ok_and(|mut t| {
        let first = t.protection_on_ms.is_none();
        if first {
            t.protection_on_ms = Some(now);
        }
        first
    });
    if first {
        log_event("protection_on", "sysproxy=ok", now);
    }
}

/// Network guard thread was started (log-only event).
pub fn mark_guard_started() {
    log_event("guard_started", "guard=ok", now_epoch_ms());
}

#[cfg(test)]
pub(crate) fn reset_for_test() {
    if let Ok(mut t) = TIMELINE.lock() {
        *t = StartupTimeline::default();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    static TEST_LOCK: Mutex<()> = Mutex::new(());

    #[test]
    fn timeline_records_first_events_and_delay() {
        let _guard = TEST_LOCK.lock().unwrap();
        reset_for_test();
        let t0 = now_epoch_ms().saturating_sub(500);
        init_timeline(t0);
        init_timeline(t0 + 99_999); // second init ignored
        mark_proxy_bound(8899);
        mark_protection_on();
        let first = timeline_snapshot();
        assert_eq!(first.process_started_ms, t0);
        let bound = first.proxy_bound_ms.expect("bound");
        let on = first.protection_on_ms.expect("on");
        assert!(bound >= t0 && on >= bound);
        assert_eq!(first.protection_delay_ms(), Some(on - t0));

        mark_proxy_bound(1);
        mark_protection_on();
        assert_eq!(
            timeline_snapshot(),
            first,
            "later calls must not move timestamps"
        );
        reset_for_test();
    }

    #[test]
    fn late_mark_protection_on_fills_none_and_is_idempotent() {
        let _guard = TEST_LOCK.lock().unwrap();
        reset_for_test();
        let t0 = now_epoch_ms().saturating_sub(500);
        init_timeline(t0);
        mark_proxy_bound(8899);
        // Simulate startup failure (e.g. ADMIN_AUTH_REQUIRED): protection_on_ms remains None.
        assert_eq!(timeline_snapshot().protection_on_ms, None);
        assert_eq!(timeline_snapshot().protection_delay_ms(), None);

        // User later enables protection via password prompt or manual toggle -> fills None.
        mark_protection_on();
        let filled = timeline_snapshot();
        let on = filled
            .protection_on_ms
            .expect("protection_on_ms must be filled");
        assert!(on >= t0);
        assert_eq!(filled.protection_delay_ms(), Some(on - t0));

        // Subsequent mark_protection_on() calls must remain idempotent.
        std::thread::sleep(std::time::Duration::from_millis(2));
        mark_protection_on();
        assert_eq!(timeline_snapshot(), filled);
        reset_for_test();
    }

    #[test]
    fn delay_is_none_until_protection_on_and_never_underflows() {
        let mut t = StartupTimeline {
            process_started_ms: 1_000,
            ..Default::default()
        };
        assert_eq!(t.protection_delay_ms(), None);
        t.protection_on_ms = Some(400);
        assert_eq!(t.protection_delay_ms(), Some(0));
        t.protection_on_ms = Some(1_850);
        assert_eq!(t.protection_delay_ms(), Some(850));
        assert_eq!(offset_ms(&t, 900), 0);
    }
}
