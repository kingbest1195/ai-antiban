use super::{
    AlertPopupOps, POPUP_DEDUP_COOLDOWN, POPUP_GENERATION, POPUP_UNKEYED_COOLDOWN,
    PopupRateLimiter, configure_alert_popup_init, dismiss_alert_popup, present_alert_popup,
    should_show_for_generation,
};
use std::cell::RefCell;
use std::sync::atomic::Ordering;
use std::time::{Duration, Instant};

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

#[test]
fn rate_limiter_suppresses_during_startup_and_dedups_same_key() {
    let mut lim = PopupRateLimiter::new();
    let t0 = Instant::now();

    assert!(!lim.should_allow_show(Some("a1"), t0, false, false));
    assert!(!lim.should_allow_show(None, t0, true, true));

    // First keyed alert passes once startup is ready.
    assert!(lim.should_allow_show(Some("a1"), t0, true, false));
    assert!(lim.is_visible());

    // Same key while visible or right after hide is throttled inside cooldown.
    assert!(!lim.should_allow_show(Some("a1"), t0 + Duration::from_secs(1), true, false));
    lim.mark_hidden();
    assert!(!lim.is_visible());
    assert!(!lim.should_allow_show(Some("a1"), t0 + Duration::from_secs(2), true, false));

    // Distinct real alert key shows immediately.
    assert!(lim.should_allow_show(Some("a2"), t0 + Duration::from_secs(2), true, false));

    // Same key after cooldown passes again.
    lim.mark_hidden();
    assert!(lim.should_allow_show(
        Some("a2"),
        t0 + Duration::from_secs(2) + POPUP_DEDUP_COOLDOWN,
        true,
        false
    ));

    // Unkeyed fallback respects POPUP_UNKEYED_COOLDOWN.
    lim.mark_hidden();
    let t_u = t0 + Duration::from_secs(30);
    assert!(lim.should_allow_show(None, t_u, true, false));
    lim.mark_hidden();
    assert!(!lim.should_allow_show(None, t_u + Duration::from_secs(1), true, false));
    assert!(lim.should_allow_show(None, t_u + POPUP_UNKEYED_COOLDOWN, true, false));
}

#[test]
fn rate_limiter_allows_detecting_hidden_to_ready_within_cooldown() {
    let mut lim = PopupRateLimiter::new();
    let t0 = Instant::now();
    assert!(lim.should_allow_show(Some("detecting:alert-1"), t0, true, false));
    lim.mark_hidden();
    assert!(lim.should_allow_show(
        Some("ready:alert-1"),
        t0 + Duration::from_secs(2),
        true,
        false
    ));
}
