//! Periodic sysproxy refresh and runtime protection-flag sync helpers for `probe_loop`.

use std::sync::atomic::{AtomicBool, Ordering};

#[cfg(not(test))]
use std::sync::Arc;

#[cfg(not(test))]
use super::super::types::{Env, NetworkGuard};

/// Decision produced for one `probe_loop` periodic sysproxy sync tick.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(in crate::proxy::guard) enum PeriodicSyncAction {
    /// Another sysproxy sync (or wake refresh) is already in flight; skip completely.
    SkipBusy,
    /// Acquired `sysproxy_sync_in_flight`; spawn the blocking refresh/reconcile task.
    SpawnSync {
        needs_refresh: bool,
        should_reconcile_prefs: bool,
    },
    /// No blocking work needed, and `n.is_multiple_of(40)` while idle; sync flags from `SysState`.
    SyncFlagsFromState,
    Noop,
}

/// Reads the current runtime protection flags directly from in-memory `sysproxy::state()`
/// without spawning subprocesses (`temp_dns_overrides`) or reading shell files on disk.
pub(in crate::proxy::guard) fn runtime_protection_flags_from_state()
-> crate::auditor::AuditProtectionFlags {
    let st = crate::sysproxy::state();
    crate::auditor::AuditProtectionFlags {
        sysproxy_active: st.sys_proxy_active(),
        cli_or_sandbox_protection_active: st.cli_protection_active()
            || st.browser_pac_policy_active(),
        os_pac_deferred: st.os_pac_deferred(),
    }
}

/// Decides whether the current tick should spawn a blocking sysproxy refresh/reconcile,
/// refresh protection flags from `sysproxy::state()`, or skip while `sync_in_flight` or
/// `configd` backoff is active (before mutating `sync_tracker`).
pub(in crate::proxy::guard) fn plan_periodic_sysproxy_sync_with(
    sync_in_flight: &AtomicBool,
    configd_backoff_active: bool,
    sync_tracker: &mut super::super::fingerprint::PeriodicSysproxySync,
    current_fp: &str,
    n: u64,
    is_windows: bool,
) -> PeriodicSyncAction {
    if sync_in_flight.load(Ordering::SeqCst) || configd_backoff_active {
        return PeriodicSyncAction::SkipBusy;
    }
    let st = crate::sysproxy::state();
    let needs_refresh =
        sync_tracker.should_refresh(current_fp, st.sys_proxy_active(), st.os_pac_deferred());
    let should_reconcile_prefs = !is_windows && n.is_multiple_of(40);
    if needs_refresh || should_reconcile_prefs {
        if !sync_in_flight.swap(true, Ordering::SeqCst) {
            PeriodicSyncAction::SpawnSync {
                needs_refresh,
                should_reconcile_prefs,
            }
        } else {
            PeriodicSyncAction::SkipBusy
        }
    } else if n.is_multiple_of(40) {
        PeriodicSyncAction::SyncFlagsFromState
    } else {
        PeriodicSyncAction::Noop
    }
}

/// Decides whether the current tick should spawn a blocking sysproxy refresh/reconcile,
/// refresh protection flags from `sysproxy::state()`, or skip while `sync_in_flight` or
/// `is_configd_backoff_active()` is set.
pub(in crate::proxy::guard) fn plan_periodic_sysproxy_sync(
    sync_in_flight: &AtomicBool,
    sync_tracker: &mut super::super::fingerprint::PeriodicSysproxySync,
    current_fp: &str,
    n: u64,
    is_windows: bool,
) -> PeriodicSyncAction {
    plan_periodic_sysproxy_sync_with(
        sync_in_flight,
        crate::sysproxy::is_configd_backoff_active(),
        sync_tracker,
        current_fp,
        n,
        is_windows,
    )
}

#[cfg(not(test))]
pub(super) fn tick_periodic_sysproxy_sync(
    guard: &Arc<NetworkGuard>,
    env: &Env,
    sync_tracker: &mut super::super::fingerprint::PeriodicSysproxySync,
    current_fp: &str,
    n: u64,
) {
    match plan_periodic_sysproxy_sync(
        &guard.sysproxy_sync_in_flight,
        sync_tracker,
        current_fp,
        n,
        cfg!(target_os = "windows"),
    ) {
        PeriodicSyncAction::SkipBusy | PeriodicSyncAction::Noop => {}
        PeriodicSyncAction::SyncFlagsFromState => {
            env.auditor
                .set_protection_flags(runtime_protection_flags_from_state());
        }
        PeriodicSyncAction::SpawnSync {
            needs_refresh,
            should_reconcile_prefs,
        } => {
            let guard_sync = Arc::clone(guard);
            let env_sync = env.clone();
            tauri::async_runtime::spawn(async move {
                struct ResetFlag<'a>(&'a AtomicBool);
                impl Drop for ResetFlag<'_> {
                    fn drop(&mut self) {
                        self.0.store(false, Ordering::SeqCst);
                    }
                }
                let _reset = ResetFlag(&guard_sync.sysproxy_sync_in_flight);
                let _ = tokio::task::spawn_blocking(move || {
                    if needs_refresh {
                        crate::sysproxy::refresh_if_services_changed();
                    }
                    if should_reconcile_prefs {
                        crate::sysproxy::reconcile_browser_pac_prefs(None);
                    }
                })
                .await;
                env_sync
                    .auditor
                    .set_protection_flags(runtime_protection_flags_from_state());
            });
        }
    }
}
