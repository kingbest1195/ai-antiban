//! Window close interception, `app://quit-requested` flow, and graceful shutdown execution.

use crate::{os_tz, proxy, sysproxy};
use serde::Serialize;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};
use tauri::{Emitter, Manager};

pub const QUIT_REQUESTED_EVENT: &str = "app://quit-requested";

static LAST_POPOVER_SHOWN_AT: AtomicU64 = AtomicU64::new(0);
static LAST_POPOVER_RESIZED_AT: AtomicU64 = AtomicU64::new(0);

pub(crate) fn popover_now_epoch_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX))
}

pub(crate) fn stamp_popover_shown() {
    LAST_POPOVER_SHOWN_AT.store(popover_now_epoch_ms(), Ordering::Release);
}

pub(crate) fn stamp_popover_resized() {
    LAST_POPOVER_RESIZED_AT.store(popover_now_epoch_ms(), Ordering::Release);
}

pub(crate) fn popover_timing_snapshot() -> (u64, u64) {
    (
        LAST_POPOVER_SHOWN_AT.load(Ordering::Acquire),
        LAST_POPOVER_RESIZED_AT.load(Ordering::Acquire),
    )
}

/// Returns `true` when a `tray-popover` blur event arrived within 500 ms of show or
/// 300 ms of resize/reposition, so transient macOS focus dips never collapse the popover.
pub fn should_ignore_popover_blur(now_ms: u64, last_shown_ms: u64, last_resized_ms: u64) -> bool {
    let recent_show = last_shown_ms > 0 && now_ms.saturating_sub(last_shown_ms) < 500;
    let recent_resize = last_resized_ms > 0 && now_ms.saturating_sub(last_resized_ms) < 300;
    recent_show || recent_resize
}

#[derive(Debug, Clone, Serialize)]
pub struct QuitRequestedPayload {
    pub source: String,
    pub tz_synced: bool,
    pub home_tz: Option<String>,
    pub home_tz_label: Option<String>,
    pub keep_system_tz_on_exit: bool,
}

pub fn build_quit_requested_payload(app: &tauri::AppHandle, source: &str) -> QuitRequestedPayload {
    let (tz_synced, home_tz, home_tz_label, _, _, _) = crate::tray::read_tray_time_snapshot(app);
    QuitRequestedPayload {
        source: source.to_string(),
        tz_synced,
        home_tz,
        home_tz_label,
        keep_system_tz_on_exit: os_tz::keep_system_tz_on_exit(),
    }
}

/// Shows the main window and emits `app://quit-requested` so the UI presents the `quit`
/// confirmation ("Свернуть в трей" / "Выйти и отключить"). Falls back to immediate shutdown
/// cleanup if the main window is unavailable.
pub fn request_app_quit(app: &tauri::AppHandle, source: &str) {
    if crate::startup::is_shutting_down_global() {
        return;
    }
    crate::tray::hide_tray_popover_cmd(app);
    let payload = build_quit_requested_payload(app, source);
    if let Some(win) = app.get_webview_window("main") {
        let _ = win.unminimize();
        let _ = win.show();
        let _ = win.set_focus();
        let _ = app.emit_to("main", QUIT_REQUESTED_EVENT, &payload);
        let _ = app.emit(QUIT_REQUESTED_EVENT, payload);
    } else {
        confirm_app_shutdown_now(app, "quit");
    }
}

/// Runs the deduplicated 4-step shutdown rollback (proxy/guard, sysproxy/browsers, CLI/IDE, OS TZ)
/// with live `app://shutdown-progress` events, then exits the application (`app.exit(0)`).
pub fn confirm_app_shutdown_now(app: &tauri::AppHandle, mode: &str) {
    crate::startup::note_shutdown(app);
    crate::tunnel::set_active_mixed_port(None);
    crate::tray::hide_tray_popover_cmd(app);
    if let Some(win) = app.get_webview_window("main") {
        let _ = win.unminimize();
        let _ = win.show();
        let _ = win.set_focus();
    }
    if !sysproxy::try_claim_async_shutdown() {
        return;
    }
    let keep_tz = os_tz::keep_system_tz_on_exit();
    let _ = app.emit(
        sysproxy::SHUTDOWN_PROGRESS_EVENT,
        sysproxy::ShutdownProgressPayload::step_with_keep_tz(mode, 1, keep_tz),
    );
    let app_handle = app.clone();
    let mode_owned = mode.to_string();
    tauri::async_runtime::spawn_blocking(move || {
        if let Some(report) =
            sysproxy::cleanup_on_shutdown_after_step1(Some(&app_handle), &mode_owned)
        {
            if report.has_failures() {
                eprintln!("Застава: часть настроек будет восстановлена при следующем запуске");
            }
            if report.restore_deferred_by_vpn_dns() {
                sysproxy::notify_restore_deferred();
            } else {
                sysproxy::notify_amnezia_exit_warning_if_needed(false);
            }
        }
        app_handle.exit(0);
    });
}

/// Action taken when the user clicks the main window close button (`✕`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MainCloseAction {
    HideToTray,
}

/// Closing the main window via `✕` always minimizes to the tray; full exit lives exclusively
/// on the explicit tray action ("Выйти и отключить защиту").
pub fn resolve_main_close_action() -> MainCloseAction {
    MainCloseAction::HideToTray
}

/// Centralized Tauri `on_window_event` handler for `main`, `alert-popup`, and `tray-popover`.
pub fn handle_window_event(window: &tauri::Window, event: &tauri::WindowEvent) {
    match event {
        tauri::WindowEvent::CloseRequested { api, .. } => match window.label() {
            "main" => match resolve_main_close_action() {
                MainCloseAction::HideToTray => {
                    api.prevent_close();
                    crate::tray::hide_tray_popover_cmd(window.app_handle());
                    let _ = window.hide();
                }
            },
            "alert-popup" => {
                let _ = window.set_ignore_cursor_events(true);
                let _ = window.hide();
                api.prevent_close();
                let app = window.app_handle().clone();
                tauri::async_runtime::spawn(async move {
                    if let Some(pm) = app.try_state::<proxy::ProxyManager>()
                        && pm.hold_queue.block_all_checkout_holds().await > 0
                    {
                        let _ = app.emit("interceptor://resolved", "");
                    }
                });
            }
            "tray-popover" => {
                let _ = window.hide();
                api.prevent_close();
            }
            _ => {}
        },
        tauri::WindowEvent::Focused(true) if window.label() == "main" => {
            super::watchers::trigger_focus_route_subscription_refresh(window.app_handle());
        }
        tauri::WindowEvent::Focused(false) if window.label() == "tray-popover" => {
            crate::tray::hide_tray_popover_on_blur(window.app_handle());
        }
        _ => {}
    }
}

#[cfg(test)]
mod tests {
    use super::should_ignore_popover_blur;

    #[test]
    fn should_ignore_popover_blur_respects_show_and_resize_windows() {
        assert!(!should_ignore_popover_blur(1_000, 0, 0));
        assert!(!should_ignore_popover_blur(100, 0, 0));
        assert!(should_ignore_popover_blur(1_499, 1_000, 0));
        assert!(!should_ignore_popover_blur(1_500, 1_000, 0));
        assert!(should_ignore_popover_blur(2_299, 1_000, 2_000));
        assert!(!should_ignore_popover_blur(2_300, 1_000, 2_000));
        // Clock skew / concurrent stamp where now < stamp still safely ignores.
        assert!(should_ignore_popover_blur(999, 1_000, 0));
    }
}
