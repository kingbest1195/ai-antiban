//! Tray menu click handlers and tray icon click handler.

use super::update_tray_status;
use crate::{auditor, proxy, state, sysproxy};
use std::sync::Mutex;
use std::time::Instant;
use tauri::{
    Emitter, Manager,
    menu::IconMenuItem,
    tray::{MouseButton, MouseButtonState, TrayIconEvent},
};
use tauri_plugin_opener::OpenerExt;

static LAST_POPOVER_BLUR_HIDE_AT: Mutex<Option<Instant>> = Mutex::new(None);

/// Dispatches a tray menu item click by its id.
pub fn handle_menu_event(
    app: &tauri::AppHandle,
    id: &str,
    _killswitch_i_for_event: &IconMenuItem<tauri::Wry>,
) {
    match id {
        "quit" => {
            // Show the main window with the `quit` confirmation dialog ("Свернуть в трей" /
            // "Выйти и отключить"). Falls back to immediate shutdown if `main` is unavailable.
            crate::app::lifecycle::request_app_quit(app, "tray_quit");
        }
        "show" => {
            if let Some(win) = app.get_webview_window("main") {
                let _ = win.unminimize();
                let _ = win.show();
                let _ = win.set_focus();
            }
        }
        "toggle_killswitch_tray" => {
            let app_handle = app.clone();
            tauri::async_runtime::spawn(async move {
                if let (Some(guard), Some(st)) = (
                    app_handle.try_state::<std::sync::Arc<proxy::NetworkGuard>>(),
                    app_handle.try_state::<state::AppState>(),
                ) {
                    crate::commands::interception::toggle_killswitch_shared(
                        None,
                        &guard,
                        &st,
                        &app_handle,
                    )
                    .await;
                }
            });
        }
        "manage_profiles_tray" => {
            if let Some(win) = app.get_webview_window("main") {
                let _ = win.show();
                let _ = win.set_focus();
            }
            let _ = app.emit("tray://open-profiles", ());
        }
        id if id.starts_with("switch_profile:") => {
            let profile_id = id.trim_start_matches("switch_profile:").to_string();
            let app_handle = app.clone();
            tauri::async_runtime::spawn(async move {
                let _runtime_lock = crate::commands::claude::lock_profile_runtime().await;
                match auditor::profile_switcher::switch_claude_profile(&profile_id) {
                    Ok(res) => {
                        super::menu::refresh_profiles_submenu(&app_handle);
                        let runtime_res = match (
                            app_handle.try_state::<state::AppState>(),
                            app_handle.try_state::<std::sync::Arc<proxy::NetworkGuard>>(),
                        ) {
                            (Some(st), Some(guard)) => {
                                let rk = crate::commands::claude::resolve_profile_route_key(
                                    &st,
                                    res.bound_upstream_key_updated.as_deref(),
                                    res.active_profile.bound_route_id.as_deref(),
                                )
                                .await;
                                crate::commands::claude::sync_active_profile_binding_to_runtime(
                                    &st,
                                    &guard,
                                    res.pinned_ip_updated.clone(),
                                    rk.as_deref(),
                                    res.active_profile.bound_route_id.as_deref(),
                                )
                                .await
                            }
                            (Some(st), None) => {
                                if let Err(e) = st
                                    .set_pinned_ip_for(
                                        state::PROVIDER_ANTHROPIC,
                                        res.pinned_ip_updated.clone(),
                                    )
                                    .await
                                {
                                    Err(e.to_string())
                                } else {
                                    let rk = crate::commands::claude::resolve_profile_route_key(
                                        &st,
                                        res.bound_upstream_key_updated.as_deref(),
                                        res.active_profile.bound_route_id.as_deref(),
                                    )
                                    .await;
                                    crate::routing::apply_profile_binding(
                                        &st,
                                        rk.as_deref(),
                                        res.active_profile.bound_route_id.as_deref(),
                                    )
                                    .await
                                }
                            }
                            _ => Ok(()),
                        };
                        match runtime_res {
                            Ok(()) => {
                                let has_blocks = app_handle
                                    .try_state::<std::sync::Arc<proxy::NetworkGuard>>()
                                    .is_some_and(|g| g.any_provider_gate_blocked());
                                let color = if has_blocks { "yellow" } else { "green" };
                                update_tray_status(
                                    &app_handle,
                                    color,
                                    Some(&format!("Профиль: {}", res.active_profile.name)),
                                );
                                let _ = app_handle.emit("tray://profile-switched", &res);
                            }
                            Err(err) => {
                                eprintln!(
                                    "Failed to apply runtime state for profile {profile_id}: {err}"
                                );
                                crate::diagnostics::record("tray_profile", &err);
                                update_tray_status(
                                    &app_handle,
                                    "red",
                                    Some(&format!("Ошибка профиля: {}", res.active_profile.name)),
                                );
                            }
                        }
                    }
                    Err(e) => {
                        eprintln!("Failed to switch profile {profile_id}: {e}");
                        crate::diagnostics::record("tray_profile", &e);
                    }
                }
            });
        }
        "toggle_sysproxy_tray" => {
            let app_handle = app.clone();
            tauri::async_runtime::spawn(async move {
                let target_enable = !sysproxy::is_sysproxy_active();
                if let (Some(st), Some(aud), Some(proxy_mgr)) = (
                    app_handle.try_state::<state::AppState>(),
                    app_handle.try_state::<auditor::Auditor>(),
                    app_handle.try_state::<proxy::ProxyManager>(),
                ) && let Err(err) = crate::commands::sysproxy::toggle_sysproxy_shared(
                    target_enable,
                    &st,
                    &aud,
                    &proxy_mgr,
                    &app_handle,
                )
                .await
                {
                    crate::diagnostics::record("tray:toggle_sysproxy", &err);
                    if err.starts_with("ADMIN_AUTH_REQUIRED:") {
                        let _ = app_handle.emit("sysproxy://admin-auth-required", &err);
                    }
                }
                // Emit ONLY the actual post-operation state, never optimistic `!active`.
                let actual_sysproxy = sysproxy::is_sysproxy_active();
                let actual_cli = tokio::task::spawn_blocking(sysproxy::is_cli_protection_enabled)
                    .await
                    .unwrap_or(false);
                if !actual_sysproxy {
                    if sysproxy::is_os_pac_retained_by_vpn_dns() {
                        super::update_tray_os_pac_deferred(&app_handle);
                    } else {
                        super::update_tray_protection_off(&app_handle);
                    }
                }
                let _ = app_handle.emit("tray://sysproxy-toggled", actual_sysproxy);
                let _ = app_handle.emit("tray://cli-toggled", actual_cli);
                let _ = app_handle.emit("tray://state-changed", ());
            });
        }
        "toggle_cli_tray" => {
            let app_handle = app.clone();
            tauri::async_runtime::spawn(async move {
                let active = tokio::task::spawn_blocking(sysproxy::is_cli_protection_enabled)
                    .await
                    .unwrap_or(false);
                // Whether the switch really changed: a refused journal leaves everything as it was.
                let mut now_active = active;
                if active {
                    let report = tokio::task::spawn_blocking(sysproxy::disable_cli_protection)
                        .await
                        .ok();
                    if let Some(rep) = report {
                        now_active = rep.has_failures();
                    }
                } else if let Some(proxy_mgr) = app_handle.try_state::<proxy::ProxyManager>() {
                    let addr = proxy_mgr.server.bound_addr.to_string();
                    let (mode, tz) = match app_handle.try_state::<state::AppState>() {
                        Some(s) => {
                            let data = s.get_data().await;
                            (data.cli_mode, data.effective_sync_tz())
                        }
                        None => (state::CliMode::default(), None),
                    };
                    now_active = tokio::task::spawn_blocking(move || {
                        sysproxy::enable_cli_and_ide_protection_with(&addr, mode, tz.as_deref())
                            .enabled
                    })
                    .await
                    .unwrap_or(false);
                }
                if let Some(proxy_mgr) = app_handle.try_state::<proxy::ProxyManager>() {
                    proxy_mgr.coverage.sync_cli_protection_enabled(now_active);
                    proxy_mgr.coverage.invalidate_facts();
                }
                let _ = app_handle.emit("tray://cli-toggled", now_active);
            });
        }
        "sync_tz_tray" => {
            if let Some(win) = app.get_webview_window("main") {
                let _ = win.show();
                let _ = win.set_focus();
            }
            let _ = app.emit("tray://sync-tz", ());
            let _ = app.emit("tray://sync-timezone", ());
        }
        "pin_ip" => {
            let _ = app.emit("tray://pin-current-ip", ());
            if let Some(win) = app.get_webview_window("main") {
                let _ = win.show();
                let _ = win.set_focus();
            }
        }
        "force_clean_proxy_tray" => {
            let app_handle = app.clone();
            tauri::async_runtime::spawn(async move {
                let _ = sysproxy::force_clean_all_os_proxy_traces();
                update_tray_status(&app_handle, "green", Some("Прокси и хвосты в ОС очищены"));
                let _ = app_handle.emit("tray://state-changed", ());
            });
        }
        "behavior_ask_popup" => {
            let app_handle = app.clone();
            tauri::async_runtime::spawn(async move {
                if let Some(st) = app_handle.try_state::<state::AppState>() {
                    let _ = st
                        .set_interception_behavior(state::InterceptionBehavior::AskPopup)
                        .await;
                }
                update_tray_status(
                    &app_handle,
                    "green",
                    Some("Режим: Уведомление в правом верхнем углу"),
                );
                let _ = app_handle.emit("tray://state-changed", ());
            });
        }
        "behavior_auto_lock" => {
            let app_handle = app.clone();
            tauri::async_runtime::spawn(async move {
                if let Some(st) = app_handle.try_state::<state::AppState>() {
                    let _ = st
                        .set_interception_behavior(state::InterceptionBehavior::AutoLockSilent)
                        .await;
                }
                update_tray_status(&app_handle, "red", Some("Режим: Держать на паузе"));
                let _ = app_handle.emit("tray://state-changed", ());
            });
        }
        "behavior_auto_allow" => {
            let app_handle = app.clone();
            tauri::async_runtime::spawn(async move {
                if let Some(st) = app_handle.try_state::<state::AppState>() {
                    let _ = st
                        .set_interception_behavior(state::InterceptionBehavior::AutoAllowTrusted)
                        .await;
                }
                update_tray_status(&app_handle, "green", Some("Режим: Решать по стране"));
                let _ = app_handle.emit("tray://state-changed", ());
            });
        }
        "crash_test_tray" => {
            if let Some(win) = app.get_webview_window("main") {
                let _ = win.show();
                let _ = win.set_focus();
            }
            let _ = app.emit("tray://open-crash-test", ());
        }
        "backup_claude_tray" => {
            let app_clone = app.clone();
            tauri::async_runtime::spawn(async move {
                let res =
                    tokio::task::spawn_blocking(auditor::claude_exporter::export_claude_local_data)
                        .await;
                if let Ok(Ok(export_res)) = res {
                    let _ = app_clone.emit("claude://backup-finished", &export_res);
                }
            });
        }
        "rescan" => {
            let _ = app.emit("tray://rescan", ());
            if let Some(win) = app.get_webview_window("main") {
                let _ = win.show();
                let _ = win.set_focus();
            }
        }
        "open_guide" => {
            if let Some(win) = app.get_webview_window("main") {
                let _ = win.show();
                let _ = win.set_focus();
                let _ = app.emit("interceptor://open-guide", "01-personal-vpn-15min");
            }
        }
        "support" => {
            let _ = app
                .opener()
                .open_url("https://t.me/nomadnocode", None::<&str>);
        }
        "check_updates" => {
            if let Some(win) = app.get_webview_window("main") {
                let _ = win.show();
                let _ = win.set_focus();
            }
            let _ = app.emit("tray://check-updates", ());
        }
        _ => {}
    }
}

fn focus_main_window_fallback(app: &tauri::AppHandle) {
    if let Some(win) = app.get_webview_window("main") {
        let _ = win.unminimize();
        let _ = win.show();
        let _ = win.set_focus();
    }
}

fn toggle_tray_popover_on_main(
    app: &tauri::AppHandle,
    click: Option<(tauri::PhysicalPosition<f64>, tauri::Rect)>,
) -> bool {
    let Some(win) = app.get_webview_window("tray-popover") else {
        crate::diagnostics::record(
            "tray:popover",
            "tray-popover window missing; fallback to main",
        );
        focus_main_window_fallback(app);
        return false;
    };

    if let Ok(mut guard) = LAST_POPOVER_BLUR_HIDE_AT.lock()
        && let Some(ts) = *guard
    {
        *guard = None;
        if ts.elapsed() < std::time::Duration::from_millis(250) {
            return false;
        }
    }

    if win.is_visible().unwrap_or(false) {
        let _ = win.hide();
        return false;
    }

    super::time_badge::position_tray_popover_on_click(&win, click);

    let _ = win.unminimize();
    let _ = win.set_always_on_top(true);
    #[cfg(target_os = "macos")]
    let _ = win.set_visible_on_all_workspaces(true);
    let _ = win.set_background_color(Some(tauri::window::Color(0, 0, 0, 0)));
    crate::app::lifecycle::stamp_popover_shown();
    if let Err(err) = win.show() {
        crate::diagnostics::record(
            "tray:popover_show_fallback",
            &format!("show tray-popover failed: {err}"),
        );
        focus_main_window_fallback(app);
        return false;
    }
    let _ = win.set_focus();
    crate::app::lifecycle::stamp_popover_shown();
    let _ = app.emit("tray://popover-opened", ());
    true
}

/// Toggles `tray-popover` on the main thread (IPC command entry point).
pub fn toggle_tray_popover_from_cmd(app: &tauri::AppHandle) -> Result<bool, String> {
    let (tx, rx) = std::sync::mpsc::sync_channel(1);
    super::with_tray_on_main(app, move |handle| {
        let visible = toggle_tray_popover_on_main(handle, None);
        let _ = tx.send(visible);
    });
    rx.recv()
        .map_err(|e| format!("Failed to toggle tray popover on main thread: {e}"))
}

/// Hides `tray-popover` on blur unless within the show/resize grace window; verifies after
/// 80 ms on the main thread that the popover is still unfocused before hiding.
pub fn hide_tray_popover_on_blur(app: &tauri::AppHandle) {
    let (shown_at, resized_at) = crate::app::lifecycle::popover_timing_snapshot();
    if crate::app::lifecycle::should_ignore_popover_blur(
        crate::app::lifecycle::popover_now_epoch_ms(),
        shown_at,
        resized_at,
    ) {
        return;
    }
    let handle = app.clone();
    tauri::async_runtime::spawn(async move {
        tokio::time::sleep(std::time::Duration::from_millis(80)).await;
        super::with_tray_on_main(&handle, |app_on_main| {
            let (shown_at, resized_at) = crate::app::lifecycle::popover_timing_snapshot();
            if crate::app::lifecycle::should_ignore_popover_blur(
                crate::app::lifecycle::popover_now_epoch_ms(),
                shown_at,
                resized_at,
            ) {
                return;
            }
            if let Some(win) = app_on_main.get_webview_window("tray-popover")
                && win.is_visible().unwrap_or(false)
                && !win.is_focused().unwrap_or(false)
            {
                if let Ok(mut guard) = LAST_POPOVER_BLUR_HIDE_AT.lock() {
                    *guard = Some(Instant::now());
                }
                let _ = win.hide();
            }
        });
    });
}

/// Hides `tray-popover` on the main thread.
pub fn hide_tray_popover_cmd(app: &tauri::AppHandle) {
    super::with_tray_on_main(app, |handle| {
        if let Some(win) = handle.get_webview_window("tray-popover")
            && win.is_visible().unwrap_or(false)
        {
            let _ = win.hide();
        }
    });
}

pub(crate) const POPOVER_MAX_HEIGHT: f64 = 580.0;

/// Clamps requested `tray-popover` logical height to `[240.0, 580.0]`.
pub fn clamp_tray_popover_height(height: f64) -> f64 {
    if height.is_finite() {
        height.clamp(240.0, POPOVER_MAX_HEIGHT)
    } else {
        super::time_badge::POPOVER_HEIGHT
    }
}

/// Returns whether `tray-popover` should be resized/repositioned (only while visible).
pub(crate) fn should_resize_tray_popover(visible: Result<bool, tauri::Error>) -> bool {
    visible.unwrap_or(false)
}

/// Resizes `tray-popover` on the main thread to `(POPOVER_WIDTH, clamp(height, 240..=580))`.
pub fn resize_tray_popover_on_main(app: &tauri::AppHandle, height: f64) {
    let clamped = clamp_tray_popover_height(height);
    super::with_tray_on_main(app, move |handle| {
        if let Some(win) = handle.get_webview_window("tray-popover")
            && should_resize_tray_popover(win.is_visible())
        {
            super::time_badge::resize_tray_popover_window(&win, clamped);
        }
    });
}

/// Returns whether `tray-popover` is currently visible.
pub fn is_tray_popover_visible(app: &tauri::AppHandle) -> bool {
    app.get_webview_window("tray-popover")
        .and_then(|w| w.is_visible().ok())
        .unwrap_or(false)
}

/// Left click on the tray icon opens/closes `tray-popover` near the tray icon (with safe fallback).
pub fn handle_tray_icon_event(tray: &tauri::tray::TrayIcon, event: TrayIconEvent) {
    if let TrayIconEvent::Click {
        button: MouseButton::Left,
        button_state: MouseButtonState::Up,
        position,
        rect,
        ..
    } = event
    {
        let app = tray.app_handle().clone();
        super::with_tray_on_main(&app, move |handle| {
            toggle_tray_popover_on_main(handle, Some((position, rect)));
        });
    }
}
