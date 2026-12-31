//! Alert popup window positioning.

use crate::state;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use tauri::{Emitter, Manager};

pub use crate::core::timing::{log_timing, timing_enabled};

static POPUP_GENERATION: AtomicU64 = AtomicU64::new(0);
static POPUP_RATE_LIMITER: Mutex<PopupRateLimiter> = Mutex::new(PopupRateLimiter::new());

/// Anti-flap cooldown for re-showing the same popup key (e.g. repeated route/probe flaps).
pub(crate) const POPUP_DEDUP_COOLDOWN: Duration = Duration::from_secs(10);
/// Anti-flap cooldown for unkeyed fallback popup show requests.
pub(crate) const POPUP_UNKEYED_COOLDOWN: Duration = Duration::from_secs(5);

#[derive(Debug, Default)]
pub(crate) struct PopupRateLimiter {
    visible: bool,
    last_shown_key: Option<String>,
    last_shown_at: Option<Instant>,
}

impl PopupRateLimiter {
    pub(crate) const fn new() -> Self {
        Self {
            visible: false,
            last_shown_key: None,
            last_shown_at: None,
        }
    }

    pub(crate) fn should_allow_show(
        &mut self,
        key: Option<&str>,
        now: Instant,
        startup_ready: bool,
        wake_grace_active: bool,
    ) -> bool {
        if !startup_ready {
            return false;
        }
        if wake_grace_active && key.is_none() {
            return false;
        }
        match key {
            Some(k) => {
                if self.visible && self.last_shown_key.as_deref() == Some(k) {
                    return false;
                }
                if self.last_shown_key.as_deref() == Some(k)
                    && self
                        .last_shown_at
                        .is_some_and(|t| now.saturating_duration_since(t) < POPUP_DEDUP_COOLDOWN)
                {
                    return false;
                }
                self.last_shown_key = Some(k.to_string());
            }
            None => {
                if self.visible {
                    return false;
                }
                if self
                    .last_shown_at
                    .is_some_and(|t| now.saturating_duration_since(t) < POPUP_UNKEYED_COOLDOWN)
                {
                    return false;
                }
                self.last_shown_key = None;
            }
        }
        self.last_shown_at = Some(now);
        self.visible = true;
        true
    }

    pub(crate) fn mark_hidden(&mut self) {
        self.visible = false;
    }

    #[cfg(test)]
    pub(crate) fn is_visible(&self) -> bool {
        self.visible
    }
}

fn should_show_for_generation(expected_gen: u64, current_gen: u64) -> bool {
    expected_gen == current_gen
}

/// Must match the alert-popup dimensions in tauri.conf.json (500x620).
const POPUP_WIDTH: f64 = 500.0;
const POPUP_HEIGHT: f64 = 620.0;
const POPUP_MARGIN: f64 = 24.0;

/// Logical `(origin_x, origin_y, width, height)` of the primary monitor work area (falling back
/// to the popup's current monitor). Read on every show (inline on the main thread, so it is cheap)
/// and never cached: a display change must move the window on-screen at once.
fn monitor_bounds(popup: &tauri::WebviewWindow) -> Option<(f64, f64, f64, f64)> {
    let monitor = popup
        .primary_monitor()
        .ok()
        .flatten()
        .or_else(|| popup.current_monitor().ok().flatten())?;
    let scale = monitor.scale_factor();
    let wa = monitor.work_area();
    let origin_x = wa.position.x as f64 / scale;
    let origin_y = wa.position.y as f64 / scale;
    let width = wa.size.width as f64 / scale;
    let height = wa.size.height as f64 / scale;
    Some((origin_x, origin_y, width, height))
}

trait AlertPopupOps {
    fn set_shadow(&self, enable: bool) -> tauri::Result<()>;
    fn set_decorations(&self, decorations: bool) -> tauri::Result<()>;
    fn set_always_on_top(&self, always_on_top: bool) -> tauri::Result<()>;
    #[cfg(target_os = "macos")]
    fn set_visible_on_all_workspaces(&self, visible: bool) -> tauri::Result<()>;
    #[cfg(target_os = "windows")]
    fn set_skip_taskbar(&self, skip: bool) -> tauri::Result<()>;
    fn set_ignore_cursor_events(&self, ignore: bool) -> tauri::Result<()>;
    fn set_background_color(&self, color: Option<tauri::window::Color>) -> tauri::Result<()>;
    fn unminimize(&self) -> tauri::Result<()>;
    fn show(&self) -> tauri::Result<()>;
    fn hide(&self) -> tauri::Result<()>;
}

impl AlertPopupOps for tauri::WebviewWindow {
    fn set_shadow(&self, enable: bool) -> tauri::Result<()> {
        tauri::WebviewWindow::set_shadow(self, enable)
    }

    fn set_decorations(&self, decorations: bool) -> tauri::Result<()> {
        tauri::WebviewWindow::set_decorations(self, decorations)
    }

    fn set_always_on_top(&self, always_on_top: bool) -> tauri::Result<()> {
        tauri::WebviewWindow::set_always_on_top(self, always_on_top)
    }

    #[cfg(target_os = "macos")]
    fn set_visible_on_all_workspaces(&self, visible: bool) -> tauri::Result<()> {
        tauri::WebviewWindow::set_visible_on_all_workspaces(self, visible)
    }

    #[cfg(target_os = "windows")]
    fn set_skip_taskbar(&self, skip: bool) -> tauri::Result<()> {
        tauri::WebviewWindow::set_skip_taskbar(self, skip)
    }

    fn set_ignore_cursor_events(&self, ignore: bool) -> tauri::Result<()> {
        tauri::WebviewWindow::set_ignore_cursor_events(self, ignore)
    }

    fn set_background_color(&self, color: Option<tauri::window::Color>) -> tauri::Result<()> {
        tauri::WebviewWindow::set_background_color(self, color)
    }

    fn unminimize(&self) -> tauri::Result<()> {
        tauri::WebviewWindow::unminimize(self)
    }

    fn show(&self) -> tauri::Result<()> {
        tauri::WebviewWindow::show(self)
    }

    fn hide(&self) -> tauri::Result<()> {
        tauri::WebviewWindow::hide(self)
    }
}

fn configure_alert_popup_init<W: AlertPopupOps>(popup: &W) {
    let _ = popup.set_shadow(false);
    let _ = popup.set_decorations(false);
    let _ = popup.set_always_on_top(true);
    #[cfg(target_os = "macos")]
    let _ = popup.set_visible_on_all_workspaces(true);
    #[cfg(target_os = "windows")]
    let _ = popup.set_skip_taskbar(true);
    let _ = popup.set_ignore_cursor_events(true);
    let _ = popup.hide();
}

fn present_alert_popup<W: AlertPopupOps>(popup: &W) {
    let _ = popup.unminimize();
    let _ = popup.set_always_on_top(true);
    #[cfg(target_os = "macos")]
    let _ = popup.set_visible_on_all_workspaces(true);
    let _ = popup.set_ignore_cursor_events(false);
    let _ = popup.set_background_color(Some(tauri::window::Color(0, 0, 0, 0)));
    let _ = popup.show();
}

fn dismiss_alert_popup<W: AlertPopupOps>(popup: &W) {
    let _ = popup.set_ignore_cursor_events(true);
    let _ = popup.hide();
}

/// Ensures `alert-popup` starts borderless, shadowless, always-on-top, click-through, and hidden.
pub fn init_alert_popup(app: &tauri::App) {
    if let Some(popup) = app.get_webview_window("alert-popup") {
        configure_alert_popup_init(&popup);
    }
}

/// Positions the alert-popup window directly under the notch or top-right of the screen
/// without stealing foreground focus from the user's active application.
pub fn show_and_position_alert_popup(app: &tauri::AppHandle) {
    show_and_position_alert_popup_timed(app, None);
}

/// Same as [`show_and_position_alert_popup`]; `timing` = `(alert id, detection instant)` adds the
/// `popup_shown` line to the `ZASTAVA_TIMING` log. Position and show run in ONE main-thread
/// closure; the caller does not wait for it. Enforces startup-ready gating and anti-flap dedup.
pub fn show_and_position_alert_popup_timed(
    app: &tauri::AppHandle,
    timing: Option<(String, Instant)>,
) {
    let startup_ready = app
        .try_state::<Arc<crate::startup::StartupState>>()
        .is_none_or(|s| s.is_ready());
    let wake_grace_active = app
        .try_state::<Arc<crate::proxy::NetworkGuard>>()
        .is_some_and(|g| g.is_wake_grace_active());
    let key = timing.as_ref().map(|(id, _)| id.as_str());
    let allowed = POPUP_RATE_LIMITER
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .should_allow_show(key, Instant::now(), startup_ready, wake_grace_active);
    if !allowed {
        return;
    }
    let expected_gen = POPUP_GENERATION.load(Ordering::SeqCst);
    let handle = app.clone();
    let _ = app.run_on_main_thread(move || {
        if !should_show_for_generation(expected_gen, POPUP_GENERATION.load(Ordering::SeqCst)) {
            return;
        }
        show_on_main(&handle);
        if let Some((id, t0)) = timing {
            log_timing(&id, "popup_shown", t0);
        }
    });
}

fn show_on_main(app: &tauri::AppHandle) {
    if let Some(popup) = app.get_webview_window("alert-popup") {
        let pos_setting = app
            .try_state::<state::AppState>()
            .map(|s| s.get_popup_position_sync())
            .unwrap_or(state::PopupPosition::TopRight);

        if let Some((origin_x, origin_y, mon_width, mon_height)) = monitor_bounds(&popup) {
            let (x, y) = match pos_setting {
                state::PopupPosition::TopRight => {
                    let right_x = origin_x + (mon_width - POPUP_WIDTH - POPUP_MARGIN).max(0.0);
                    (right_x, origin_y + POPUP_MARGIN)
                }
                state::PopupPosition::TopLeft => (origin_x + POPUP_MARGIN, origin_y + POPUP_MARGIN),
                state::PopupPosition::BottomRight => {
                    let right_x = origin_x + (mon_width - POPUP_WIDTH - POPUP_MARGIN).max(0.0);
                    let bottom_y = origin_y + (mon_height - POPUP_HEIGHT - POPUP_MARGIN).max(0.0);
                    (right_x, bottom_y)
                }
                state::PopupPosition::BottomLeft => {
                    let bottom_y = origin_y + (mon_height - POPUP_HEIGHT - POPUP_MARGIN).max(0.0);
                    (origin_x + POPUP_MARGIN, bottom_y)
                }
                state::PopupPosition::TopCenter => {
                    let center_x = origin_x + ((mon_width - POPUP_WIDTH) / 2.0).max(0.0);
                    (center_x, origin_y)
                }
            };
            let _ = popup.set_position(tauri::Position::Logical(tauri::LogicalPosition::new(x, y)));
        }
        present_alert_popup(&popup);
        let _ = app.emit_to("alert-popup", "popup://shown", ());
    } else if let Some(main_win) = app.get_webview_window("main") {
        let _ = main_win.unminimize();
        let _ = main_win.show();
        let _ = main_win.set_focus();
    }
}

/// Marks the alert popup hidden in the rate limiter (e.g. when dismissed from UI)
/// so a subsequent phase transition (e.g. `detecting:{id}` -> `ready:{id}`) can show immediately.
pub(crate) fn mark_popup_hidden() {
    POPUP_RATE_LIMITER
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .mark_hidden();
}

/// Hides the alert popup unconditionally and enables click-through (main thread; caller does not wait).
pub fn hide_alert_popup(app: &tauri::AppHandle) {
    POPUP_GENERATION.fetch_add(1, Ordering::SeqCst);
    mark_popup_hidden();
    let handle = app.clone();
    let _ = app.run_on_main_thread(move || {
        if let Some(popup) = handle.get_webview_window("alert-popup") {
            dismiss_alert_popup(&popup);
        }
    });
}

#[cfg(test)]
#[path = "popup_tests.rs"]
mod tests;
