//! Lazy protection-flag evaluation for background tray status watchers (F3).

use crate::{auditor, proxy, state};

/// Cheap pre-check before spawning `read_runtime_protection_flags().await` on paused/pending ticks.
/// Mirrors `try_silent_paused_recovery` preconditions so `read_runtime_protection_flags()` is only
/// invoked when a pinned blocked unrouted provider can actually be evaluated.
pub(super) async fn can_attempt_silent_paused_recovery(
    app_state: &state::AppState,
    guard: &proxy::NetworkGuard,
) -> bool {
    if guard.pause_mode() != proxy::PauseMode::UntilNetworkChange
        || guard.is_manual_killswitch()
        || guard.any_provider_gate_pending()
    {
        return false;
    }
    let st = app_state.get_data().await;
    if st.blocked_providers.is_empty() {
        return false;
    }
    st.enabled_unrouted_providers()
        .into_iter()
        .any(|p| st.blocked_providers.contains(p) && st.pinned_ip_for_provider(p, false).is_some())
}

/// Evaluates `fetch_flags` lazily only when [`can_attempt_silent_paused_recovery`] is `true`.
pub(super) async fn lazy_paused_protection_flags<F, Fut>(
    app_state: &state::AppState,
    guard: &proxy::NetworkGuard,
    fetch_flags: F,
) -> Option<auditor::AuditProtectionFlags>
where
    F: FnOnce() -> Fut,
    Fut: std::future::Future<Output = auditor::AuditProtectionFlags>,
{
    if !can_attempt_silent_paused_recovery(app_state, guard).await {
        return None;
    }
    Some(fetch_flags().await)
}

/// Selects the primary provider to audit for tray status:
/// when any provider is blocked, prioritizes a blocked/enabled unrouted provider over routed
/// providers on Zastava keys so hybrid-mode tray status never flips falsely to Green.
pub(super) fn select_tray_watch_provider(st: &state::AppStateData) -> Option<auditor::ProviderId> {
    if !st.blocked_providers.is_empty() {
        let unrouted = st.enabled_unrouted_providers();
        if let Some(pid) = unrouted
            .iter()
            .copied()
            .filter(|p| st.blocked_providers.contains(*p))
            .find_map(auditor::ProviderId::from_id)
        {
            return Some(pid);
        }
        if let Some(pid) = unrouted.into_iter().find_map(auditor::ProviderId::from_id) {
            return Some(pid);
        }
    }
    st.enabled_providers()
        .into_iter()
        .find_map(auditor::ProviderId::from_id)
}
