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
        present_alert_popup(&popup);
        let _ = app.emit("popup://shown", ());
    } else if let Some(main_win) = app.get_webview_window("main") {
        let _ = main_win.unminimize();
        let _ = main_win.show();
        let _ = main_win.set_focus();
    }
}

/// Hides the alert popup unconditionally and enables click-through (main thread; caller does not wait).
pub fn hide_alert_popup(app: &tauri::AppHandle) {
    POPUP_GENERATION.fetch_add(1, Ordering::SeqCst);
    let handle = app.clone();
    let _ = app.run_on_main_thread(move || {
        if let Some(popup) = handle.get_webview_window("alert-popup") {
            dismiss_alert_popup(&popup);
        }
    });
}

#[cfg(test)]
mod tests {
    use super::{
        AlertPopupOps, POPUP_GENERATION, configure_alert_popup_init, dismiss_alert_popup,
        present_alert_popup, should_show_for_generation,
    };
    use std::cell::RefCell;
    use std::sync::atomic::Ordering;

    #[derive(Default)]
    struct MockPopupWindow {
        ops: RefCell<Vec<String>>,
    }

    impl MockPopupWindow {
        fn record(&self, op: impl Into<String>) {
            self.ops.borrow_mut().push(op.into());
        }
    }

    impl AlertPopupOps for MockPopupWindow {
        fn set_shadow(&self, enable: bool) -> tauri::Result<()> {
            self.record(format!("set_shadow({enable})"));
            Ok(())
        }
        fn set_decorations(&self, decorations: bool) -> tauri::Result<()> {
            self.record(format!("set_decorations({decorations})"));
            Ok(())
        }
        fn set_always_on_top(&self, always_on_top: bool) -> tauri::Result<()> {
            self.record(format!("set_always_on_top({always_on_top})"));
            Ok(())
        }
        #[cfg(target_os = "macos")]
        fn set_visible_on_all_workspaces(&self, visible: bool) -> tauri::Result<()> {
            self.record(format!("set_visible_on_all_workspaces({visible})"));
            Ok(())
        }
        #[cfg(target_os = "windows")]
        fn set_skip_taskbar(&self, skip: bool) -> tauri::Result<()> {
            self.record(format!("set_skip_taskbar({skip})"));
            Ok(())
        }
        fn set_ignore_cursor_events(&self, ignore: bool) -> tauri::Result<()> {
            self.record(format!("set_ignore_cursor_events({ignore})"));
            Ok(())
        }
        fn set_background_color(&self, color: Option<tauri::window::Color>) -> tauri::Result<()> {
            self.record(format!(
                "set_background_color({:?})",
                color.map(|c| (c.0, c.1, c.2, c.3))
            ));
            Ok(())
        }
        fn unminimize(&self) -> tauri::Result<()> {
            self.record("unminimize");
            Ok(())
        }
        fn show(&self) -> tauri::Result<()> {
            self.record("show");
            Ok(())
        }
        fn hide(&self) -> tauri::Result<()> {
            self.record("hide");
            Ok(())
        }
    }

    #[test]
    fn init_and_hide_always_enable_cursor_pass_through_and_hide() {
        let win_init = MockPopupWindow::default();
        configure_alert_popup_init(&win_init);
        let init_ops = win_init.ops.borrow();
        let ign_idx = init_ops
            .iter()
            .position(|op| op == "set_ignore_cursor_events(true)")
            .expect("init must enable cursor pass-through");
        let hide_idx = init_ops
            .iter()
            .position(|op| op == "hide")
            .expect("init must hide alert popup");
        assert!(ign_idx < hide_idx);

        let win_hide = MockPopupWindow::default();
        dismiss_alert_popup(&win_hide);
        assert_eq!(
            win_hide.ops.borrow().as_slice(),
            ["set_ignore_cursor_events(true)", "hide"]
        );
    }

    #[test]
    fn show_disables_cursor_ignore_and_sets_transparent_bg_before_show() {
        let win = MockPopupWindow::default();
        present_alert_popup(&win);
        let ops = win.ops.borrow();
        let ign_idx = ops
            .iter()
            .position(|op| op == "set_ignore_cursor_events(false)")
            .expect("show must re-enable cursor events");
        let bg_idx = ops
            .iter()
            .position(|op| op == "set_background_color(Some((0, 0, 0, 0)))")
            .expect("show must set transparent background");
        let show_idx = ops.iter().position(|op| op == "show").expect("show");
        assert!(ign_idx < show_idx);
        assert!(bg_idx < show_idx);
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
