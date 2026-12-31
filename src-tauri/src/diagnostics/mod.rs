//! Bounded in-memory diagnostic ring buffer and sanitized diagnostic report/bundle builders.
//!
//! Records never store proxy URLs with credentials, passwords, or full home paths: callers pass
//! only operation names, service identifiers, exit codes, and short OS error lines.

pub mod bundle;
pub mod ipconfig;
pub mod preview;
pub mod startup_log;
pub mod startup_timeline;
pub mod survival;

pub use bundle::{
    DiagnosticBundle, DiagnosticCheckSummary, DiagnosticGatewayStats, DiagnosticProviderAudit,
    DiagnosticProviderRoute, MIHOMO_WINTUN_LOG_HEAD_BYTES, MIHOMO_WINTUN_LOG_TAIL_BYTES,
    build_error_diagnostics_report, build_sanitized_diagnostic_bundle,
    extract_os_version_from_snapshot, format_windows_os_version, mask_ip_address,
    sanitize_diagnostic_text, sanitize_mihomo_wintun_log_tail,
};
pub use ipconfig::{collect_unproxied_os_network_snapshot, parse_windows_ipconfig_snapshot};
pub use preview::{ProtectionChangePreviewItem, build_protection_changes_preview};
pub use startup_log::{init_startup_log, record_startup, startup_log_path};
pub use startup_timeline::{
    StartupTimeline, init_timeline, mark_guard_started, mark_protection_on, mark_proxy_bound,
    now_epoch_ms, timeline_snapshot,
};

use std::collections::VecDeque;
use std::sync::{Mutex, OnceLock};
use std::time::Instant;

const MAX_ENTRIES: usize = 120;
const MAX_LINE_LEN: usize = 420;

struct RingBuffer {
    entries: VecDeque<String>,
    max_entries: usize,
}

impl RingBuffer {
    const fn new(max_entries: usize) -> Self {
        Self {
            entries: VecDeque::new(),
            max_entries,
        }
    }

    fn push(&mut self, component: &str, message: &str, secs: u64) -> Option<String> {
        let clean = sanitize_single_line(message);
        if clean.is_empty() {
            return None;
        }
        let line = format!("[+{secs}s] [{component}] {clean}");
        if self.entries.len() >= self.max_entries {
            self.entries.pop_front();
        }
        self.entries.push_back(line.clone());
        Some(line)
    }

    fn dump(&self) -> Vec<String> {
        self.entries.iter().cloned().collect()
    }

    #[cfg(test)]
    fn clear(&mut self) {
        self.entries.clear();
    }
}

static STARTED_AT: OnceLock<Instant> = OnceLock::new();
static RING: Mutex<RingBuffer> = Mutex::new(RingBuffer::new(MAX_ENTRIES));

fn uptime_secs() -> u64 {
    STARTED_AT.get_or_init(Instant::now).elapsed().as_secs()
}

fn sanitize_single_line(raw: &str) -> String {
    let collapsed = raw
        .chars()
        .map(|c| {
            if c == '\n' || c == '\r' || c == '\t' {
                ' '
            } else {
                c
            }
        })
        .filter(|c| !c.is_control())
        .collect::<String>();
    let trimmed = collapsed.split_whitespace().collect::<Vec<_>>().join(" ");
    if trimmed.chars().count() > MAX_LINE_LEN {
        let mut out: String = trimmed.chars().take(MAX_LINE_LEN - 3).collect();
        out.push_str("...");
        out
    } else {
        trimmed
    }
}

/// Appends one sanitized entry to the ring buffer and mirrors it to `stderr`.
pub fn record(component: &str, message: &str) {
    let secs = uptime_secs();
    let pushed = {
        let mut ring = RING.lock().unwrap_or_else(|e| e.into_inner());
        ring.push(component, message, secs)
    };
    if let Some(line) = pushed {
        eprintln!("Застава diag {line}");
    }
}

/// Returns a chronological snapshot of recent diagnostic lines.
pub fn dump() -> Vec<String> {
    let ring = RING.lock().unwrap_or_else(|e| e.into_inner());
    ring.dump()
}

#[cfg(test)]
pub(crate) fn clear_for_test() {
    let mut ring = RING.lock().unwrap_or_else(|e| e.into_inner());
    ring.clear();
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn record_sanitizes_multiline_and_caps_buffer() {
        let mut ring = RingBuffer::new(MAX_ENTRIES);
        for i in 0..(MAX_ENTRIES + 15) {
            ring.push("test", &format!("line\n\t#{i}\r"), 0);
        }
        let entries = ring.dump();
        assert_eq!(entries.len(), MAX_ENTRIES);
        assert!(entries.first().unwrap().contains("line #15"));
        assert!(
            entries
                .last()
                .unwrap()
                .contains(&format!("line #{}", MAX_ENTRIES + 14))
        );
        assert!(!entries.last().unwrap().contains('\n'));
    }
}
