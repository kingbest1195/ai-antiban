//! Network guard: detects sudden egress-IP changes (VPN switch, reconnect, roaming),
//! freezes ALL AI traffic (new and already established tunnels) and asks the user
//! to confirm the new network before anything is forwarded again.
//!
//! Providers whose traffic goes through a route (see `crate::routing`) have a fixed exit IP, so
//! local network / VPN changes do not apply to them: the automatic `Pending` / `Blocked` gate
//! states, popups and provider blocks only concern unrouted providers. The manual kill-switch
//! ("СТОП СЕТИ") is an explicit, separate flag that stops everything, routed traffic included.
//!
//! Alert window: for the `AskPopup` behavior the gate is `Pending` from the moment of detection and
//! the window is shown at once with a minimal payload (`phase: "detecting"`); the audit runs in the
//! background and is delivered with `interceptor://enriched` (followed by `network://changed`).
//! Nothing in that background work can open the gate: an audit error, a timeout or a stale audit
//! (another change, accept or restore happened meanwhile, see `Inner::epoch`) leaves the traffic
//! blocked until the user decides or the hold expires.

mod alerts;
mod alerts_enrich;
mod audit_outcome;
mod audit_outcome_fallback;
mod audit_outcome_helpers;
mod audit_outcome_silent;
mod audit_reconfirm;
mod audit_summary;
mod baseline_restore;
mod baseline_verify;
mod decisions;
mod diag;
mod fingerprint;
mod fingerprint_os;
mod fingerprint_win;
mod gates;
mod handover;
mod killswitch;
mod orchestrator;
mod orchestrator_audit;
mod policy;
mod probe_apply;
mod probe_changed;
mod probe_changed_helpers;
mod probe_http;
mod probe_loop;
mod probe_mitm;
mod probe_offline;
mod routes_sync;
mod session_confirm;
mod types;
mod waiter;
mod wake_grace;

pub(crate) use audit_summary::maybe_auto_arm_anthropic_ip_cooldown;
pub use decisions::try_auto_unblock_pinned_providers;
pub use fingerprint::compute_local_route_fingerprint;
#[cfg(any(test, feature = "test-support"))]
pub use fingerprint::{
    format_windows_interfaces_signature, os_caches_populated_for_test, seed_os_caches_for_test,
};
pub use fingerprint_os::invalidate_os_caches;
#[cfg(any(test, feature = "test-support"))]
pub use fingerprint_os::{UtunDebounceState, stabilize_non_default_utun_for_test};
#[cfg(any(test, feature = "test-support"))]
pub use fingerprint_win::{WinIfaceDebounceState, stabilize_windows_interfaces_for_test};
pub use killswitch::{gate_closed, shutdown_aborted, wait_open};
pub use orchestrator::resolve_effective_upstream_key;
pub(crate) use policy::{
    effective_tray_report, is_ip_pinned_for_state, is_report_pinned_travel_only,
    report_allowed_for_state, report_no_critical_and_geo_ok, should_hold_ai_studio_session,
};
#[cfg(any(test, feature = "test-support"))]
pub use probe_http::{probe_ip_urls, reset_probe_mitm_cooldowns_for_test};
#[cfg(any(test, feature = "test-support"))]
pub use probe_mitm::ProbeOutcome;
#[cfg(any(test, feature = "test-support"))]
pub use routes_sync::GuardTestObserver;
pub use types::{
    ALL_PROVIDERS, AUDIT_TIMEOUT_SECS, AuditFn, AuditResults, Gate, GuardCtx, GuardPauseStatus,
    MAX_STALL_SECS, NetworkGuard, PROBE_INTERVAL_MS, PROBE_MIN_GAP_MS, PauseMode, ProbeFn,
    ROUTE_CHECK_INTERVAL_MS, ResolveFn,
};
pub use wake_grace::{
    CLOCK_JUMP_THRESHOLD_SECS, ClockJumpDetector, ClockJumpEvent, ClockJumpKind,
    WAKE_EVENT_DEDUP_WINDOW_SECS, WAKE_RECOVERY_GRACE_SECS, WakeEventDeduplicator,
};

#[cfg(test)]
use crate::auditor::geo_matrix::ProviderId;
#[cfg(test)]
use crate::auditor::{Auditor, NetworkTelemetry, OverallStatus, RiskReport};
#[cfg(test)]
use crate::proxy::allow_error::AllowErrorCode;
#[cfg(test)]
use crate::proxy::hold_queue::{
    DEFAULT_HOLD_TTL_SECS, HoldQueue, HoldResolution, PHASE_DETECTING, PHASE_FAILED, PHASE_READY,
    RiskInterceptPayload,
};
#[cfg(test)]
use crate::state::{AppState, IpHistoryEntry, KNOWN_PROVIDERS};
#[cfg(test)]
use audit_summary::audit_all;
#[cfg(test)]
use std::sync::Arc;
#[cfg(test)]
use std::time::{Duration, Instant};
#[cfg(test)]
use types::{Baseline, Env, GuardIo, Pending};

#[cfg(test)]
#[path = "../guard_tests/mod.rs"]
mod tests;
