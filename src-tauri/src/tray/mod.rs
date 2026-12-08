//! System tray: managed menu-item handles, icon/title/tooltip updates.
//! `menu` builds the tray and its menu, `events` handles menu clicks and tray icon clicks.

mod events;
pub mod menu;
mod time_badge;
#[cfg(test)]
mod time_badge_tests;
mod view;
mod win_icons;

pub use events::{
    clamp_tray_popover_height, hide_tray_popover_cmd, hide_tray_popover_on_blur,
    is_tray_popover_visible, resize_tray_popover_on_main, toggle_tray_popover_from_cmd,
};
pub use menu::{build_tray, refresh_profiles_submenu};
pub(crate) use view::*;

#[cfg(all(feature = "tray-stress", debug_assertions))]
mod stress;

use crate::proxy::guard::GuardPauseStatus;
use crate::{auditor, proxy, state, sysproxy};
use std::sync::{
    Arc, Mutex,
    atomic::{AtomicBool, Ordering},
};
use tauri::{
    Manager,
    menu::{IconMenuItem, MenuItem, Submenu},
    tray::TrayIcon,
};

/// Keeps a clone of the platform tray icon alive for the whole app lifetime.
/// Created on the main thread (in `build_tray`) so that the last reference to the
/// native status item is never dropped on a worker thread (AppKit asserts on that).
pub struct TrayHolder(pub TrayIcon<tauri::Wry>);

pub const MAIN_TRAY_ID: &str = "main-tray";

#[derive(Clone)]
pub struct TrayStatsMenuItem(pub MenuItem<tauri::Wry>);

#[derive(Clone)]
pub struct TrayKillswitchMenuItem(pub IconMenuItem<tauri::Wry>);

#[derive(Clone)]
pub struct TrayStatusMenuItem(pub IconMenuItem<tauri::Wry>);

#[derive(Clone)]
pub struct TrayProfilesSubmenu(pub Submenu<tauri::Wry>);

/// Single entry point for any work with `TrayIcon` / `MenuItem` (including dropping clones).
/// Always dispatches through `run_on_main_thread` (non-blocking; tauri runs it inline on main).
pub fn with_tray_on_main(
    app: &tauri::AppHandle,
    f: impl FnOnce(&tauri::AppHandle) + Send + 'static,
) {
    let handle = app.clone();
    let _ = app.run_on_main_thread(move || f(&handle));
}

static PENDING: Mutex<Option<TrayView>> = Mutex::new(None);
static LAST_APPLIED: Mutex<Option<TrayView>> = Mutex::new(None);
static SCHEDULED: AtomicBool = AtomicBool::new(false);
static LAST_CHECK_COUNTS: Mutex<Option<(u16, u16)>> = Mutex::new(None);

/// Returns `(checks_passed, checks_total)` from the latest primary audit report, if any.
pub fn last_check_counts() -> Option<(u16, u16)> {
    *LAST_CHECK_COUNTS.lock().unwrap_or_else(|e| e.into_inner())
}

/// Stores the newest state (merging with a not-yet-applied one) and schedules at most
/// one pending main-thread task, so frequent updates never pile up in the event queue.
fn submit(app: &tauri::AppHandle, view: TrayView) {
    {
        let mut slot = PENDING.lock().unwrap_or_else(|e| e.into_inner());
        *slot = Some(match slot.take() {
            Some(old) => old.merged_with(view),
            None => view,
        });
    }
    if !SCHEDULED.swap(true, Ordering::AcqRel) {
        with_tray_on_main(app, apply_pending);
    }
}

/// Runs on the main thread only.
fn apply_pending(app: &tauri::AppHandle) {
    SCHEDULED.store(false, Ordering::Release);
    let view = PENDING.lock().unwrap_or_else(|e| e.into_inner()).take();
    if let Some(view) = view {
        apply_view(app, &view);
    }
}

/// Runs on the main thread only: the only place that touches `TrayIcon` / `MenuItem`.
fn apply_view(app: &tauri::AppHandle, view: &TrayView) {
    let prev = LAST_APPLIED
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .clone()
        .unwrap_or_default();
    let merged = prev.clone().merged_with(view.clone());

    if let Some(tray) = app.tray_by_id(MAIN_TRAY_ID) {
        #[cfg(target_os = "macos")]
        {
            let prev_title = prev.effective_macos_title();
            let next_title = merged.effective_macos_title();
            if prev_title != next_title {
                let _ = tray.set_title(next_title.as_deref());
            }
        }
        let prev_tip = prev.effective_tooltip();
        let next_tip = merged.effective_tooltip();
        if prev_tip != next_tip
            && let Some(tooltip) = next_tip.as_deref()
        {
            let _ = tray.set_tooltip(Some(tooltip));
        }
        #[cfg(target_os = "windows")]
        {
            let prev_key = prev.effective_win_icon_key();
            let next_key = merged.effective_win_icon_key();
            if prev_key != next_key
                && let Some((color, synced, hour)) = next_key
                && let Some(img) = win_icons::select_win_icon(color, synced, hour)
            {
                let _ = tray.set_icon(Some(img));
            }
        }
        #[cfg(not(target_os = "windows"))]
        if let Some(color) = view.icon
            && prev.icon != Some(color)
            && let Some(img) = color.image()
        {
            let _ = tray.set_icon(Some(img));
        }
    }
    if let (Some(text), Some(item)) = (&view.stats_text, app.try_state::<TrayStatsMenuItem>())
        && prev.stats_text.as_ref() != Some(text)
    {
        let _ = item.0.set_text(text);
    }
    if let (Some((text, color)), Some(item)) = (&view.header, app.try_state::<TrayStatusMenuItem>())
        && prev.header.as_ref() != Some(&(text.clone(), *color))
    {
        let _ = item.0.set_text(text);
        if let Some(img) = color.image() {
            let _ = item.0.set_icon(Some(img));
        }
    }
    if let (Some((text, color)), Some(item)) =
        (&view.killswitch, app.try_state::<TrayKillswitchMenuItem>())
        && prev.killswitch.as_ref() != Some(&(*text, *color))
    {
        let _ = item.0.set_text(*text);
        if let Some(img) = color.image() {
            let _ = item.0.set_icon(Some(img));
        }
    }

    let mut slot = LAST_APPLIED.lock().unwrap_or_else(|e| e.into_inner());
    *slot = Some(merged);
}

fn has_active_report_view() -> bool {
    let pending_report = PENDING
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .as_ref()
        .and_then(|v| v.report_backed);
    let last_report = LAST_APPLIED
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .as_ref()
        .and_then(|v| v.report_backed);
    pending_report.or(last_report) == Some(true)
}

fn guard_priority_view_for_app(app: &tauri::AppHandle, has_blocked: bool) -> Option<TrayView> {
    let startup_ready = app
        .try_state::<Arc<crate::startup::StartupState>>()
        .is_none_or(|s| s.is_ready());
    let sysproxy_active = sysproxy::is_sysproxy_active();
    let os_pac_retained = sysproxy::is_os_pac_retained_by_vpn_dns();
    let status = app
        .try_state::<Arc<proxy::NetworkGuard>>()
        .map(|g| g.pause_status());
    match status {
        Some(ref st) => TrayView::resolve_guard_priority_with_deferred(
            st,
            has_blocked,
            sysproxy_active,
            startup_ready,
            os_pac_retained,
        ),
        None if has_blocked => Some(TrayView::from_status("red", None)),
        None if startup_ready && !sysproxy_active => Some(
            (if os_pac_retained {
                TrayView::os_pac_deferred()
            } else {
                TrayView::protection_off()
            })
            .merged_with(TrayView::from_killswitch(false)),
        ),
        None => None,
    }
}

/// Updates the system tray icon, menu bar title (macOS), tooltip, and live menu stats based on current audit report.
/// Safe to call from any thread: the UI work is coalesced and executed on the main thread.
pub fn update_tray_from_report(
    app: &tauri::AppHandle,
    report: &auditor::RiskReport,
    is_pinned: bool,
    has_blocked: bool,
) {
    if !report.checks.is_empty() {
        let passed = report
            .checks
            .iter()
            .filter(|c| c.status == auditor::CheckStatus::Ok)
            .count() as u16;
        let (_, applicable) = auditor::count_checks(&report.checks);
        let total = u16::from(applicable.max(report.applicable_count));
        *LAST_CHECK_COUNTS.lock().unwrap_or_else(|e| e.into_inner()) = Some((passed, total));
    }
    if let Some(priority_view) = guard_priority_view_for_app(app, has_blocked) {
        submit(app, priority_view);
        return;
    }
    if report.incomplete
        && app
            .try_state::<Arc<proxy::NetworkGuard>>()
            .is_some_and(|g| g.is_network_transition_active())
    {
        return;
    }
    let stats = app
        .try_state::<state::AppState>()
        .map(|s| s.stats().snapshot_sync())
        .unwrap_or_default();
    submit(
        app,
        TrayView::from_report(
            report.overall_status,
            &report.telemetry.country_code,
            &report.telemetry.ip,
            is_pinned,
            false,
            stats.protected_ai_requests,
            stats.intercepted_leaks,
            report.incomplete,
            report.unknown_count,
        ),
    );
}

/// Immediately updates the tray icon, title, header, and killswitch directly from a
/// `NetworkGuard` state transition without waiting for the periodic audit watcher.
pub fn update_tray_from_guard_status(app: &tauri::AppHandle, status: &GuardPauseStatus) {
    let startup_ready = app
        .try_state::<Arc<crate::startup::StartupState>>()
        .is_none_or(|s| s.is_ready());
    let view = TrayView::resolve_guard_priority_with_deferred(
        status,
        false,
        sysproxy::is_sysproxy_active(),
        startup_ready,
        sysproxy::is_os_pac_retained_by_vpn_dns(),
    )
    .unwrap_or_else(|| TrayView::from_guard_status(status, true, has_active_report_view()));
    submit(app, view);
}

/// The audit could not be completed: yellow icon and "Нет данных, проверено <время>".
/// `last_checked` = local time of the last successful audit. Safe to call from any thread.
pub fn update_tray_no_data(app: &tauri::AppHandle, last_checked: Option<&str>) {
    if let Some(priority_view) = guard_priority_view_for_app(app, false) {
        submit(app, priority_view);
        return;
    }
    submit(app, TrayView::from_audit_error(last_checked));
}

/// "Проверяем…": the first audit is still running. Safe to call from any thread.
pub fn update_tray_checking(app: &tauri::AppHandle) {
    if let Some(priority_view) = guard_priority_view_for_app(app, false) {
        submit(app, priority_view);
        return;
    }
    submit(app, TrayView::checking());
}

/// Updates the system tray icon, menu bar title (macOS), and tooltip with a simple color and status title.
/// Unknown color names degrade to yellow, never green.
pub fn update_tray_status(app: &tauri::AppHandle, color: &str, title_override: Option<&str>) {
    if let Some(priority_view) = guard_priority_view_for_app(app, false) {
        submit(app, priority_view);
        return;
    }
    submit(app, TrayView::from_status(color, title_override));
}

/// Protection was turned off by the user (`!sysproxy_active`): shows the 4th gray tray icon.
pub fn update_tray_protection_off(app: &tauri::AppHandle) {
    if let Some(priority_view) = guard_priority_view_for_app(app, false) {
        submit(app, priority_view);
        return;
    }
    submit(app, TrayView::protection_off());
}

/// Protection was turned off, but OS PAC stayed active due to VPN temporary DNS (`TEMP_DNS_DEFERRED`).
pub fn update_tray_os_pac_deferred(app: &tauri::AppHandle) {
    if let Some(priority_view) = guard_priority_view_for_app(app, false) {
        submit(app, priority_view);
        return;
    }
    submit(app, TrayView::os_pac_deferred());
}

/// Updates the killswitch menu item text/icon. Safe to call from any thread.
pub fn update_tray_killswitch(app: &tauri::AppHandle, frozen: bool) {
    submit(app, TrayView::from_killswitch(frozen));
}

/// Updates only the tray tooltip. Safe to call from any thread.
pub fn update_tray_tooltip(app: &tauri::AppHandle, tooltip: String) {
    submit(app, TrayView::from_tooltip(tooltip));
}

/// Computes current home-timezone clock state off the main thread and updates the tray via `apply_view`.
pub fn refresh_tray_time(app: &tauri::AppHandle) {
    let handle = app.clone();
    tauri::async_runtime::spawn(async move {
        let view = tokio::task::spawn_blocking({
            let h = handle.clone();
            move || time_badge::compute_tray_time_view(&h)
        })
        .await
        .ok();
        if let Some(v) = view {
            submit(&handle, v);
        }
    });
}

/// Returns `(tz_synced, home_tz, home_tz_label, synced_target_tz, hh_mm, hour)`.
pub fn read_tray_time_snapshot(
    app: &tauri::AppHandle,
) -> (
    bool,
    Option<String>,
    Option<String>,
    Option<String>,
    Option<String>,
    Option<u8>,
) {
    time_badge::read_home_time_parts(app)
}

/// Spawns a minute-boundary `tokio::time::interval_at` loop that keeps the home-timezone
/// tray clock (`macOS set_title` / `Windows hour badge + 2-line tooltip`) up to date.
pub fn spawn_tray_time_ticker(app: &tauri::AppHandle) {
    let handle = app.clone();
    tauri::async_runtime::spawn(async move {
        let initial = tokio::task::spawn_blocking({
            let h = handle.clone();
            move || time_badge::compute_tray_time_view(&h)
        })
        .await
        .ok();
        if let Some(v) = initial {
            submit(&handle, v);
        }

        let now = chrono::Utc::now();
        let secs_past = u64::try_from(now.timestamp().rem_euclid(60)).unwrap_or(0);
        let nanos_past = u64::from(now.timestamp_subsec_nanos());
        let delay = std::time::Duration::from_secs(60u64.saturating_sub(secs_past))
            .saturating_sub(std::time::Duration::from_nanos(nanos_past))
            + std::time::Duration::from_millis(50);

        let mut interval = tokio::time::interval_at(
            tokio::time::Instant::now() + delay,
            std::time::Duration::from_secs(60),
        );
        interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);

        loop {
            interval.tick().await;
            if crate::startup::is_shutting_down_global() {
                break;
            }
            let next = tokio::task::spawn_blocking({
                let h = handle.clone();
                move || time_badge::compute_tray_time_view(&h)
            })
            .await
            .ok();
            if let Some(v) = next {
                submit(&handle, v);
            }
        }
    });
}

#[cfg(any(test, feature = "test-support"))]
pub fn inspect_tray_state_transition(
    has_blocked: bool,
    sysproxy_active: bool,
    status: auditor::OverallStatus,
) -> (&'static str, String, &'static [u8]) {
    let view = if !has_blocked && !sysproxy_active {
        TrayView::protection_off()
    } else {
        TrayView::from_report(
            status,
            "US",
            "198.51.100.1",
            true,
            has_blocked,
            1,
            0,
            false,
            0,
        )
    };
    let color_name = match view.icon {
        Some(TrayColor::Green) => "green",
        Some(TrayColor::Yellow) => "yellow",
        Some(TrayColor::Red) => "red",
        Some(TrayColor::Gray) => "gray",
        None => "none",
    };
    let bytes = view.icon.map_or(&[][..], |c| c.bytes());
    (color_name, view.title.unwrap_or_default(), bytes)
}

#[cfg(any(test, feature = "test-support"))]
pub fn resolve_tray_transition_for_test(
    status: &GuardPauseStatus,
    blocked_in_state: bool,
    sysproxy_active: bool,
    report: Option<&auditor::RiskReport>,
    is_pinned: bool,
) -> (&'static str, String) {
    let view = TrayView::resolve_guard_priority(status, blocked_in_state, sysproxy_active, true)
        .unwrap_or_else(|| match report {
            Some(r) => TrayView::from_report(
                r.overall_status,
                &r.telemetry.country_code,
                &r.telemetry.ip,
                is_pinned,
                false,
                0,
                0,
                r.incomplete,
                r.unknown_count,
            ),
            None => TrayView::from_guard_status(status, sysproxy_active, false),
        });
    let color_name = match view.icon {
        Some(TrayColor::Green) => "green",
        Some(TrayColor::Yellow) => "yellow",
        Some(TrayColor::Red) => "red",
        Some(TrayColor::Gray) => "gray",
        None => "none",
    };
    (color_name, view.title.unwrap_or_default())
}

#[cfg(test)]
mod tests;
