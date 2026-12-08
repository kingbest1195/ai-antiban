//! Pre-rendered Windows tray icon hour badges (`00..23` × `active`/`paused`/`blocked`).
//!
//! Uses `include_bytes!` over static 44×44 RGBA PNG assets in `src-tauri/icons/tray_hours/`
//! with zero extra Cargo dependencies.

use super::TrayColor;
use std::sync::OnceLock;
use tauri::image::Image;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum HourBadgeState {
    Active,
    Paused,
    Blocked,
}

impl HourBadgeState {
    pub(crate) fn from_tray_color(color: TrayColor) -> Self {
        match color {
            TrayColor::Green => Self::Active,
            TrayColor::Yellow | TrayColor::Gray => Self::Paused,
            TrayColor::Red => Self::Blocked,
        }
    }
}

macro_rules! hour_png_table {
    ($prefix:literal) => {
        [
            include_bytes!(concat!("../../icons/tray_hours/", $prefix, "_00.png")),
            include_bytes!(concat!("../../icons/tray_hours/", $prefix, "_01.png")),
            include_bytes!(concat!("../../icons/tray_hours/", $prefix, "_02.png")),
            include_bytes!(concat!("../../icons/tray_hours/", $prefix, "_03.png")),
            include_bytes!(concat!("../../icons/tray_hours/", $prefix, "_04.png")),
            include_bytes!(concat!("../../icons/tray_hours/", $prefix, "_05.png")),
            include_bytes!(concat!("../../icons/tray_hours/", $prefix, "_06.png")),
            include_bytes!(concat!("../../icons/tray_hours/", $prefix, "_07.png")),
            include_bytes!(concat!("../../icons/tray_hours/", $prefix, "_08.png")),
            include_bytes!(concat!("../../icons/tray_hours/", $prefix, "_09.png")),
            include_bytes!(concat!("../../icons/tray_hours/", $prefix, "_10.png")),
            include_bytes!(concat!("../../icons/tray_hours/", $prefix, "_11.png")),
            include_bytes!(concat!("../../icons/tray_hours/", $prefix, "_12.png")),
            include_bytes!(concat!("../../icons/tray_hours/", $prefix, "_13.png")),
            include_bytes!(concat!("../../icons/tray_hours/", $prefix, "_14.png")),
            include_bytes!(concat!("../../icons/tray_hours/", $prefix, "_15.png")),
            include_bytes!(concat!("../../icons/tray_hours/", $prefix, "_16.png")),
            include_bytes!(concat!("../../icons/tray_hours/", $prefix, "_17.png")),
            include_bytes!(concat!("../../icons/tray_hours/", $prefix, "_18.png")),
            include_bytes!(concat!("../../icons/tray_hours/", $prefix, "_19.png")),
            include_bytes!(concat!("../../icons/tray_hours/", $prefix, "_20.png")),
            include_bytes!(concat!("../../icons/tray_hours/", $prefix, "_21.png")),
            include_bytes!(concat!("../../icons/tray_hours/", $prefix, "_22.png")),
            include_bytes!(concat!("../../icons/tray_hours/", $prefix, "_23.png")),
        ]
    };
}

const ACTIVE_HOURS: [&[u8]; 24] = hour_png_table!("active");
const PAUSED_HOURS: [&[u8]; 24] = hour_png_table!("paused");
const BLOCKED_HOURS: [&[u8]; 24] = hour_png_table!("blocked");

static CACHE_ACTIVE: [OnceLock<Option<Image<'static>>>; 24] = [const { OnceLock::new() }; 24];
static CACHE_PAUSED: [OnceLock<Option<Image<'static>>>; 24] = [const { OnceLock::new() }; 24];
static CACHE_BLOCKED: [OnceLock<Option<Image<'static>>>; 24] = [const { OnceLock::new() }; 24];

/// Returns the pre-rendered PNG bytes for `(color, hour)` when `tz_synced == true` and
/// `hour` is `Some(0..=23)`. Otherwise falls back to the standard unbadged tray icon bytes.
#[cfg_attr(not(test), allow(dead_code))]
pub(crate) fn select_icon_bytes(
    color: TrayColor,
    tz_synced: bool,
    hour: Option<u8>,
) -> &'static [u8] {
    if !tz_synced {
        return color.bytes();
    }
    let Some(h) = hour.filter(|&h| h < 24) else {
        return color.bytes();
    };
    let idx = usize::from(h);
    match HourBadgeState::from_tray_color(color) {
        HourBadgeState::Active => ACTIVE_HOURS[idx],
        HourBadgeState::Paused => PAUSED_HOURS[idx],
        HourBadgeState::Blocked => BLOCKED_HOURS[idx],
    }
}

/// Decodes (and caches) the Windows tray icon image for `(color, tz_synced, hour)`.
#[cfg_attr(not(target_os = "windows"), allow(dead_code))]
pub(crate) fn select_win_icon(
    color: TrayColor,
    tz_synced: bool,
    hour: Option<u8>,
) -> Option<Image<'static>> {
    if !tz_synced {
        return color.image();
    }
    let Some(h) = hour.filter(|&h| h < 24) else {
        return color.image();
    };
    let idx = usize::from(h);
    let (cache, bytes) = match HourBadgeState::from_tray_color(color) {
        HourBadgeState::Active => (&CACHE_ACTIVE[idx], ACTIVE_HOURS[idx]),
        HourBadgeState::Paused => (&CACHE_PAUSED[idx], PAUSED_HOURS[idx]),
        HourBadgeState::Blocked => (&CACHE_BLOCKED[idx], BLOCKED_HOURS[idx]),
    };
    cache.get_or_init(|| Image::from_bytes(bytes).ok()).clone()
}
