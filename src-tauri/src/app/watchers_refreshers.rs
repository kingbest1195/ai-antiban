use crate::{auditor, commands, proxy, state};
use std::sync::Mutex;
use std::time::{Duration, Instant};
use tauri::{Emitter, Manager};

pub(super) const FOCUS_SUB_REFRESH_DEBOUNCE: Duration = Duration::from_secs(20);

static FOCUS_SUB_REFRESH_GATE: FocusSubRefreshGate = FocusSubRefreshGate::new();

pub(super) struct FocusSubRefreshGate {
    last_trigger: Mutex<Option<Instant>>,
}

impl FocusSubRefreshGate {
    pub(super) const fn new() -> Self {
        Self {
            last_trigger: Mutex::new(None),
        }
    }

    pub(super) fn try_claim_at(&self, now: Instant, debounce: Duration) -> bool {
        let Ok(mut guard) = self.last_trigger.lock() else {
            return false;
        };
        if let Some(prev) = *guard
            && now.saturating_duration_since(prev) < debounce
        {
            return false;
        }
        *guard = Some(now);
        true
    }
}

fn route_is_expired_with_sub_url(route: &crate::routing::Route, now: u64) -> bool {
    route
        .sub_url
        .as_deref()
        .is_some_and(|u| !u.trim().is_empty())
        && (route.is_expired_at(now) || route.is_raw_expired_at(now))
}

/// Returns `true` when at least one route has a non-empty `sub_url` and is expired at `now`.
pub(super) fn has_expired_route_with_sub_url(routes: &[crate::routing::Route], now: u64) -> bool {
    routes.iter().any(|r| route_is_expired_with_sub_url(r, now))
}

/// Triggers `refresh_fn` only when an expired route carries `sub_url` and the debounce window elapsed.
pub(super) async fn maybe_refresh_expired_subscriptions_on_focus_with<F, Fut>(
    state: &state::AppState,
    gate: &FocusSubRefreshGate,
    now_ts: u64,
    now_instant: Instant,
    debounce: Duration,
    refresh_fn: F,
) -> bool
where
    F: FnOnce() -> Fut,
    Fut: std::future::Future<Output = bool>,
{
    let routes = state.get_routes().await;
    if !has_expired_route_with_sub_url(&routes, now_ts) {
        return false;
    }
    if !gate.try_claim_at(now_instant, debounce) {
        return false;
    }
    refresh_fn().await
}

/// Non-blocking focus refresh for expired routes with `sub_url` (debounced to 20s).
pub(crate) fn trigger_focus_route_subscription_refresh(app: &tauri::AppHandle) {
    if crate::startup::is_shutting_down_global() {
        return;
    }
    let Some(app_state) = app.try_state::<state::AppState>() else {
        return;
    };
    let Some(risk_auditor) = app.try_state::<auditor::Auditor>() else {
        return;
    };
    let handle = app.clone();
    let state = app_state.inner().clone();
    let auditor = risk_auditor.inner().clone();

    tauri::async_runtime::spawn(async move {
        let now_ts = auditor::network::current_timestamp();
        let expired_sub_ids: Vec<String> = state
            .get_routes()
            .await
            .into_iter()
            .filter(|r| route_is_expired_with_sub_url(r, now_ts))
            .map(|r| r.id)
            .collect();
        if expired_sub_ids.is_empty() {
            return;
        }
        let changed = maybe_refresh_expired_subscriptions_on_focus_with(
            &state,
            &FOCUS_SUB_REFRESH_GATE,
            now_ts,
            Instant::now(),
            FOCUS_SUB_REFRESH_DEBOUNCE,
            || commands::routes_sub::refresh_all_route_subscriptions_bg(&state, &auditor),
        )
        .await;
        if !changed {
            return;
        }
        let after_ts = auditor::network::current_timestamp();
        let updated_routes = state.get_routes().await;
        for route_id in expired_sub_ids {
            if let Some(updated) = updated_routes.iter().find(|r| r.id == route_id)
                && !updated.is_expired_at(after_ts)
            {
                state.route_health().mark_reachable(&route_id);
                if let Some(guard) = handle.try_state::<std::sync::Arc<proxy::NetworkGuard>>()
                    && let Ok(Some(active_key)) =
                        auditor::profile_switcher::sync_profiles_for_route_update(
                            &route_id,
                            Some(&updated.raw_key),
                        )
                {
                    let _ = commands::claude::sync_active_profile_route_to_runtime(
                        &state,
                        guard.inner(),
                        active_key.as_deref(),
                    )
                    .await;
                    crate::tray::menu::refresh_profiles_submenu(&handle);
                }
                let _ = handle.emit(
                    "route://recovered",
                    &proxy::server::RouteRecoveredPayload { route_id },
                );
            }
        }
        let _ = handle.emit_to("main", "routes://updated", ());
    });
}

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

/// Non-blocking macOS Time Machine exclusion for `app_data_dir` and `ownership`, synced with
/// `state.v43.tmutil_excluded` so subsequent launches skip spawning `tmutil`.
pub(super) fn spawn_tmutil_exclusion_sync(app: &tauri::App, app_state: &state::AppState) {
    if !cfg!(target_os = "macos") {
        return;
    }
    let Ok(data_dir) = app.path().app_data_dir() else {
        return;
    };
    let state = app_state.clone();
    tauri::async_runtime::spawn(async move {
        if state.is_tmutil_excluded().await {
            crate::sysproxy::platform::mark_tmutil_excluded(&data_dir);
            return;
        }
        let dir_for_task = data_dir.clone();
        let excluded_ok = tokio::task::spawn_blocking(move || {
            let root_ok = crate::sysproxy::platform::run_tmutil_exclusion_blocking(&dir_for_task);
            let own_ok = crate::sysproxy::platform::run_tmutil_exclusion_blocking(
                &dir_for_task.join("ownership"),
            );
            root_ok && own_ok
        })
        .await
        .unwrap_or(false);
        if excluded_ok {
            let _ = state.set_tmutil_excluded(true).await;
        }
    });
}
