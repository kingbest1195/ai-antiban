use crate::{auditor, commands, state};
use std::time::Duration;
use tauri::{Emitter, Manager};

/// Non-blocking startup refresh for routes that carry a `sub_url` subscription metadata link.
pub(super) fn spawn_route_subscription_refresher(
    app: &tauri::App,
    risk_auditor: &auditor::Auditor,
    app_state: &state::AppState,
) {
    let handle = app.handle().clone();
    let auditor = risk_auditor.clone();
    let state = app_state.clone();
    tauri::async_runtime::spawn(async move {
        tokio::time::sleep(Duration::from_secs(2)).await;
        if commands::routes_sub::refresh_all_route_subscriptions_bg(&state, &auditor).await {
            let _ = handle.emit_to("main", "routes://updated", ());
        }
    });
}

/// Non-blocking background refresh for `provider_matrix.json` (25s post-startup, then every 6h).
pub(super) fn spawn_provider_matrix_refresher(app: &tauri::App, risk_auditor: &auditor::Auditor) {
    let handle = app.handle().clone();
    let rules = risk_auditor.rules.clone();
    tauri::async_runtime::spawn(async move {
        tokio::time::sleep(Duration::from_secs(25)).await;
        loop {
            if !crate::startup::is_shutting_down_global() {
                let data_dir = handle.path().app_data_dir().ok();
                let _ =
                    auditor::matrix_sync::refresh_provider_matrix_bg(data_dir.as_deref(), &rules)
                        .await;
            }
            tokio::time::sleep(Duration::from_secs(6 * 3600)).await;
        }
    });
}
