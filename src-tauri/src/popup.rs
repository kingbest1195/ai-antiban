//! Alert popup window positioning.

use crate::state;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Instant;
use tauri::{Emitter, Manager};

pub use crate::core::timing::{log_timing, timing_enabled};

static POPUP_GENERATION: AtomicU64 = AtomicU64::new(0);

fn should_show_for_generation(expected_gen: u64, current_gen: u64) -> bool {
    expected_gen == current_gen
}

/// Must match the alert-popup dimensions in tauri.conf.json (500x520).
const POPUP_WIDTH: f64 = 500.0;
const POPUP_HEIGHT: f64 = 520.0;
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

/// Ensures `alert-popup` starts borderless, shadowless, always-on-top, and visible across Spaces.
pub fn init_alert_popup(app: &tauri::App) {
    if let Some(popup) = app.get_webview_window("alert-popup") {
        let _ = popup.set_shadow(false);
        let _ = popup.set_decorations(false);
        let _ = popup.set_always_on_top(true);
        #[cfg(target_os = "macos")]
        let _ = popup.set_visible_on_all_workspaces(true);
        #[cfg(target_os = "windows")]
        let _ = popup.set_skip_taskbar(true);
    }
}

/// Positions the alert-popup window directly under the notch or top-right of the screen
/// without stealing foreground focus from the user's active application.
pub fn show_and_position_alert_popup(app: &tauri::AppHandle) {
    show_and_position_alert_popup_timed(app, None);
}

/// Same as [`show_and_position_alert_popup`]; `timing` = `(alert id, detection instant)` adds the
/// `popup_shown` line to the `ZASTAVA_TIMING` log. Position and show run in ONE main-thread
/// closure; the caller does not wait for it.
pub fn show_and_position_alert_popup_timed(
    app: &tauri::AppHandle,
    timing: Option<(String, Instant)>,
) {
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
        let _ = popup.unminimize();
        let _ = popup.set_always_on_top(true);
        #[cfg(target_os = "macos")]
        let _ = popup.set_visible_on_all_workspaces(true);
        let _ = popup.show();
        let _ = app.emit("popup://shown", ());
    } else if let Some(main_win) = app.get_webview_window("main") {
        let _ = main_win.unminimize();
        let _ = main_win.show();
        let _ = main_win.set_focus();
    }
}

fn should_hide_when_visible(visible: Result<bool, tauri::Error>) -> bool {
    visible.unwrap_or(true)
}

/// Hides the alert popup (main thread; the caller does not wait).
pub fn hide_alert_popup(app: &tauri::AppHandle) {
    POPUP_GENERATION.fetch_add(1, Ordering::SeqCst);
    let handle = app.clone();
    let _ = app.run_on_main_thread(move || {
        if let Some(popup) = handle.get_webview_window("alert-popup")
            && should_hide_when_visible(popup.is_visible())
        {
            let _ = popup.hide();
        }
    });
}

#[cfg(test)]
mod tests {
    use super::{POPUP_GENERATION, should_hide_when_visible, should_show_for_generation};
    use std::sync::atomic::Ordering;

    #[test]
    fn hide_skips_when_already_hidden_and_hides_on_visible_or_err() {
        assert!(!should_hide_when_visible(Ok(false)));
        assert!(should_hide_when_visible(Ok(true)));
        assert!(should_hide_when_visible(Err(tauri::Error::WindowNotFound)));
    }

    #[test]
    fn popup_generation_blocks_stale_show_queued_before_hide() {
        let gen_before = POPUP_GENERATION.load(Ordering::SeqCst);
        assert!(should_show_for_generation(
            gen_before,
            POPUP_GENERATION.load(Ordering::SeqCst)
        ));
        let gen_after_hide = POPUP_GENERATION.fetch_add(1, Ordering::SeqCst) + 1;
        assert!(!should_show_for_generation(gen_before, gen_after_hide));
        assert!(should_show_for_generation(
            gen_after_hide,
            POPUP_GENERATION.load(Ordering::SeqCst)
        ));
    }
}
