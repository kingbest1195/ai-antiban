use super::clamp_tray_popover_height;
use super::time_badge;

#[test]
fn popup_position_four_corners_and_popover_placement_fallback() {
    use crate::state::PopupPosition;

    for (raw, expected) in [
        ("\"top_right\"", PopupPosition::TopRight),
        ("\"topRight\"", PopupPosition::TopRight),
        ("\"top_left\"", PopupPosition::TopLeft),
        ("\"topLeft\"", PopupPosition::TopLeft),
        ("\"bottom_right\"", PopupPosition::BottomRight),
        ("\"bottomRight\"", PopupPosition::BottomRight),
        ("\"bottom_left\"", PopupPosition::BottomLeft),
        ("\"bottomLeft\"", PopupPosition::BottomLeft),
        ("\"top_center\"", PopupPosition::TopCenter),
        ("\"topCenter\"", PopupPosition::TopCenter),
    ] {
        let parsed: PopupPosition = serde_json::from_str(raw).expect(raw);
        assert_eq!(parsed, expected);
    }
    assert_eq!(PopupPosition::from_corner_index(0), PopupPosition::TopRight);
    assert_eq!(PopupPosition::from_corner_index(1), PopupPosition::TopLeft);
    assert_eq!(
        PopupPosition::from_corner_index(2),
        PopupPosition::BottomRight
    );
    assert_eq!(
        PopupPosition::from_corner_index(3),
        PopupPosition::BottomLeft
    );

    // Popover anchored near tray icon on macOS menu bar vs Windows bottom taskbar fallback.
    let (mx, my) = time_badge::popover_position_for_click(
        0.0,
        25.0,
        1440.0,
        875.0,
        Some((1200.0, 0.0, 24.0, 24.0)),
        None,
        true,
    );
    assert!((8.0..=1440.0 - 352.0 - 8.0).contains(&mx));
    assert!((my - 31.0).abs() < 1.0);

    let (fx_win, fy_win) =
        time_badge::popover_position_for_click(0.0, 0.0, 1920.0, 1032.0, None, None, false);
    assert_eq!(fx_win, 1920.0 - 352.0 - 12.0);
    assert_eq!(fy_win, 1032.0 - 580.0 - 8.0);
}

#[test]
fn clamp_tray_popover_height_enforces_bounds_and_finite_fallback() {
    assert_eq!(clamp_tray_popover_height(120.0), 240.0);
    assert_eq!(clamp_tray_popover_height(240.0), 240.0);
    assert_eq!(clamp_tray_popover_height(354.0), 354.0);
    assert_eq!(clamp_tray_popover_height(496.0), 496.0);
    assert_eq!(clamp_tray_popover_height(560.0), 560.0);
    assert_eq!(clamp_tray_popover_height(580.0), 580.0);
    assert_eq!(clamp_tray_popover_height(640.0), 580.0);
    assert_eq!(clamp_tray_popover_height(f64::NAN), 580.0);
    assert_eq!(clamp_tray_popover_height(f64::INFINITY), 580.0);
}

#[test]
fn reposition_after_resize_keeps_windows_bottom_anchor_and_clamps_work_area() {
    // Windows bottom taskbar: work_area = (0, 0, 1920, 1032). Initial 580px popover at y=444 (bottom=1024).
    let (x_shrink, y_shrink) =
        time_badge::reposition_after_resize(0.0, 0.0, 1920.0, 1032.0, 1556.0, 444.0, 580.0, 280.0);
    assert_eq!(x_shrink, 1556.0);
    assert_eq!(y_shrink, 744.0);

    // Growing from 280px to 580px pushes top edge up, never overlapping taskbar below 1032.
    let (x_grow, y_grow) =
        time_badge::reposition_after_resize(0.0, 0.0, 1920.0, 1032.0, 1556.0, 744.0, 280.0, 580.0);
    assert_eq!(x_grow, 1556.0);
    assert_eq!(y_grow, 444.0);

    // macOS top menu bar: work_area = (0, 25, 1440, 875). Top-anchored at y=31 stays at y=31.
    let (_, y_mac) =
        time_badge::reposition_after_resize(0.0, 25.0, 1440.0, 875.0, 1020.0, 31.0, 580.0, 320.0);
    assert_eq!(y_mac, 31.0);
}
