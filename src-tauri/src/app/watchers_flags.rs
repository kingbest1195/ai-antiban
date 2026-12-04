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
