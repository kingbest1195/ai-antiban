//! Wall-clock vs monotonic sleep/wake drift detector and wake-event deduplicator.

use std::time::{Duration, Instant, SystemTime};

/// Wall-clock vs monotonic drift threshold that triggers fallback `on_os_wake()`.
pub const CLOCK_JUMP_THRESHOLD_SECS: u64 = 15;
/// Deduplication window for paired OS resume events (e.g. Windows
/// `PBT_APMRESUMEAUTOMATIC` + `PBT_APMRESUMESUSPEND`).
pub const WAKE_EVENT_DEDUP_WINDOW_SECS: u64 = 3;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ClockJumpKind {
    Forward,
    Backward,
}

#[derive(Debug, Clone, Copy, PartialEq)]
pub struct ClockJumpEvent {
    pub kind: ClockJumpKind,
    pub delta_secs: f64,
}

/// Detects OS sleep or NTP clock jumps by comparing `SystemTime` and `Instant` deltas.
/// Critical on macOS where `Instant` (`mach_absolute_time`) freezes during sleep.
#[derive(Debug, Clone)]
pub struct ClockJumpDetector {
    last_instant: Instant,
    last_system: SystemTime,
}

impl Default for ClockJumpDetector {
    fn default() -> Self {
        Self::new()
    }
}

impl ClockJumpDetector {
    pub fn new() -> Self {
        Self::with_clocks(Instant::now(), SystemTime::now())
    }

    pub fn with_clocks(instant: Instant, system: SystemTime) -> Self {
        Self {
            last_instant: instant,
            last_system: system,
        }
    }

    pub fn check(&mut self) -> Option<ClockJumpEvent> {
        self.check_at(Instant::now(), SystemTime::now())
    }

    pub fn check_at(&mut self, now_inst: Instant, now_sys: SystemTime) -> Option<ClockJumpEvent> {
        let inst_secs = now_inst
            .saturating_duration_since(self.last_instant)
            .as_secs_f64();
        let sys_secs = match now_sys.duration_since(self.last_system) {
            Ok(d) => d.as_secs_f64(),
            Err(e) => -e.duration().as_secs_f64(),
        };
        self.last_instant = now_inst;
        self.last_system = now_sys;

        let drift = sys_secs - inst_secs;
        if drift.abs() > CLOCK_JUMP_THRESHOLD_SECS as f64 {
            Some(ClockJumpEvent {
                kind: if drift >= 0.0 {
                    ClockJumpKind::Forward
                } else {
                    ClockJumpKind::Backward
                },
                delta_secs: drift.abs(),
            })
        } else {
            None
        }
    }
}

/// Deduplicates duplicate OS resume notifications within [`WAKE_EVENT_DEDUP_WINDOW_SECS`].
#[derive(Debug, Default)]
pub struct WakeEventDeduplicator {
    last_wake: Option<Instant>,
}

impl WakeEventDeduplicator {
    pub fn new() -> Self {
        Self::default()
    }

    /// Resets deduplication on actual sleep so rapid sleep->wake cycles are never dropped.
    pub fn record_sleep(&mut self) {
        self.last_wake = None;
    }

    /// Returns `true` when this wake event should be processed (not a duplicate within 3s).
    pub fn should_accept_wake(&mut self, now: Instant) -> bool {
        let window = Duration::from_secs(WAKE_EVENT_DEDUP_WINDOW_SECS);
        if self
            .last_wake
            .is_some_and(|prev| now.saturating_duration_since(prev) < window)
        {
            return false;
        }
        self.last_wake = Some(now);
        true
    }
}
