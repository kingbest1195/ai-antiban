use crate::{proxy, state};

pub(crate) async fn toggle_or_clear_stop_core(
    freeze: Option<bool>,
    guard: &std::sync::Arc<proxy::NetworkGuard>,
    state: &state::AppState,
) -> (bool, bool) {
    let is_manual = guard.is_manual_killswitch();
    match freeze {
        Some(true) => (guard.set_manual_killswitch(true, state).await, false),
        Some(false) => {
            if is_manual {
                let frozen = guard.set_manual_killswitch(false, state).await;
                guard.kick_reaudit();
                (frozen, true)
            } else {
                guard.clear_stop_and_reaudit(state).await;
                (false, true)
            }
        }
        None => {
            let st = state.get_data().await;
            let has_any_stop =
                is_manual || guard.any_provider_gate_closed() || !st.blocked_providers.is_empty();
            if has_any_stop {
                if is_manual {
                    let frozen = guard.set_manual_killswitch(false, state).await;
                    guard.kick_reaudit();
                    (frozen, true)
                } else {
                    guard.clear_stop_and_reaudit(state).await;
                    (false, true)
                }
            } else {
                (guard.set_manual_killswitch(true, state).await, false)
            }
        }
    }
}
