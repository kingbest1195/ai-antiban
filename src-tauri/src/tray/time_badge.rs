//! Home-timezone clock calculation, Russian city labels, and `tray-popover` placement math.

use super::TrayView;
use crate::auditor::seams::{RealSystem, SystemInfo};
use crate::os_tz;
use chrono::{FixedOffset, Timelike, Utc};
use std::sync::Mutex;

pub(crate) const POPOVER_WIDTH: f64 = 352.0;
pub(crate) const POPOVER_HEIGHT: f64 = 496.0;
const POPOVER_MARGIN_X: f64 = 8.0;
const POPOVER_CORNER_X: f64 = 12.0;
const POPOVER_GAP_Y: f64 = 6.0;

static ZONE_OFFSET_CACHE: Mutex<Option<(String, i64, i32)>> = Mutex::new(None);

/// Maps common IANA timezone IDs to Russian city names for the tray tooltip and popover.
pub(crate) fn tz_city_label(iana: &str) -> String {
    let canonical = os_tz::canonicalize_iana_tz(iana.trim());
    match canonical {
        "Europe/Moscow" => "Москва".to_string(),
        "Europe/Kaliningrad" => "Калининград".to_string(),
        "Europe/Samara" => "Самара".to_string(),
        "Europe/Volgograd" => "Волгоград".to_string(),
        "Europe/Saratov" => "Саратов".to_string(),
        "Europe/Astrakhan" => "Астрахань".to_string(),
        "Europe/Ulyanovsk" => "Ульяновск".to_string(),
        "Europe/Kirov" => "Киров".to_string(),
        "Asia/Yekaterinburg" => "Екатеринбург".to_string(),
        "Asia/Omsk" => "Омск".to_string(),
        "Asia/Novosibirsk" => "Новосибирск".to_string(),
        "Asia/Barnaul" => "Барнаул".to_string(),
        "Asia/Tomsk" => "Томск".to_string(),
        "Asia/Krasnoyarsk" => "Красноярск".to_string(),
        "Asia/Irkutsk" => "Иркутск".to_string(),
        "Asia/Yakutsk" => "Якутск".to_string(),
        "Asia/Chita" => "Чита".to_string(),
        "Asia/Vladivostok" => "Владивосток".to_string(),
        "Asia/Magadan" => "Магадан".to_string(),
        "Asia/Sakhalin" => "Южно-Сахалинск".to_string(),
        "Asia/Kamchatka" => "Камчатка".to_string(),
        "Europe/Minsk" => "Минск".to_string(),
        "Asia/Almaty" => "Алматы".to_string(),
        "Asia/Tbilisi" => "Тбилиси".to_string(),
        "Asia/Yerevan" => "Ереван".to_string(),
        "Asia/Baku" => "Баку".to_string(),
        "Asia/Tashkent" => "Ташкент".to_string(),
        "Asia/Bishkek" => "Бишкек".to_string(),
        "Asia/Dubai" => "Дубай".to_string(),
        "Europe/Istanbul" => "Стамбул".to_string(),
        "Europe/Amsterdam" => "Амстердам".to_string(),
        "Europe/Berlin" => "Берлин".to_string(),
        "Europe/London" => "Лондон".to_string(),
        "Europe/Paris" => "Париж".to_string(),
        "Europe/Stockholm" => "Стокгольм".to_string(),
        "Europe/Warsaw" => "Варшава".to_string(),
        "Europe/Helsinki" => "Хельсинки".to_string(),
        "Europe/Kyiv" => "Киев".to_string(),
        "America/New_York" => "Нью-Йорк".to_string(),
        "America/Chicago" => "Чикаго".to_string(),
        "America/Los_Angeles" => "Лос-Анджелес".to_string(),
        "Asia/Tokyo" => "Токио".to_string(),
        "Asia/Singapore" => "Сингапур".to_string(),
        other => other.rsplit('/').next().unwrap_or(other).replace('_', " "),
    }
}

/// Formats `now_utc` into `(HH:MM, hour)` for a given east-of-UTC offset in seconds.
pub(crate) fn format_home_time_from_offset(
    now_utc: chrono::DateTime<Utc>,
    offset_secs: i32,
) -> Option<(String, u8)> {
    let offset = FixedOffset::east_opt(offset_secs)?;
    let local = now_utc.with_timezone(&offset);
    let hour = u8::try_from(local.hour()).ok()?;
    let minute = local.minute();
    Some((format!("{hour:02}:{minute:02}"), hour))
}

/// Resolves the current UTC offset (seconds east) for `iana`, cached per 15-minute UTC bucket
/// so DST / half-hour transitions stay accurate without spawning lookups every minute.
pub(crate) fn resolve_zone_offset_secs(iana: &str) -> Option<i32> {
    let clean = os_tz::canonicalize_iana_tz(iana.trim());
    if clean.is_empty() {
        return None;
    }
    let bucket = Utc::now().timestamp().div_euclid(900);
    {
        let cache = ZONE_OFFSET_CACHE.lock().unwrap_or_else(|e| e.into_inner());
        if let Some((ref z, b, secs)) = *cache
            && z == clean
            && b == bucket
        {
            return Some(secs);
        }
    }
    let secs = RealSystem.zone_utc_offset_secs(clean)?;
    let mut cache = ZONE_OFFSET_CACHE.lock().unwrap_or_else(|e| e.into_inner());
    *cache = Some((clean.to_string(), bucket, secs));
    Some(secs)
}

/// `(tz_synced, home_tz, home_tz_label, synced_target_tz, hh_mm, hour)`.
pub type HomeTimeParts = (
    bool,
    Option<String>,
    Option<String>,
    Option<String>,
    Option<String>,
    Option<u8>,
);

/// Computes `(tz_synced, home_tz, home_tz_label, synced_target_tz, hh_mm, hour)` from
/// `os_tz_baseline.json` (falling back to `state` only for displaying non-synced `home_tz` hint).
pub(crate) fn read_home_time_parts(app: &tauri::AppHandle) -> HomeTimeParts {
    let Some(data_dir) = os_tz::resolve_app_data_dir(Some(app)) else {
        return (false, None, None, None, None, None);
    };
    let info = os_tz::read_tray_tz_info(&data_dir);
    if !info.tz_synced {
        return (false, info.home_tz, None, info.synced_target_tz, None, None);
    }
    let Some(home_tz) = info.home_tz else {
        return (false, None, None, info.synced_target_tz, None, None);
    };
    let label = tz_city_label(&home_tz);
    let Some(offset_secs) = resolve_zone_offset_secs(&home_tz) else {
        return (
            false,
            Some(home_tz),
            Some(label),
            info.synced_target_tz,
            None,
            None,
        );
    };
    let Some((hh_mm, hour)) = format_home_time_from_offset(Utc::now(), offset_secs) else {
        return (
            false,
            Some(home_tz),
            Some(label),
            info.synced_target_tz,
            None,
            None,
        );
    };
    (
        true,
        Some(home_tz),
        Some(label),
        info.synced_target_tz,
        Some(hh_mm),
        Some(hour),
    )
}

/// Builds a pure `TrayView` time delta for `apply_view`. Strictly emits `None` when `!tz_synced`.
pub(crate) fn compute_tray_time_view(app: &tauri::AppHandle) -> TrayView {
    let (tz_synced, _home_tz, label, _target, hh_mm, hour) = read_home_time_parts(app);
    TrayView::from_time(tz_synced, hh_mm, label, hour)
}

/// Formats the 2-line Windows/hover tray tooltip when `tz_synced == true`:
/// line 1 = status phrase (`Застава — защита активна`), line 2 = `Ваше время 17:19 · Москва`.
pub(crate) fn format_synced_tooltip(
    icon: Option<super::TrayColor>,
    title: Option<&str>,
    hh_mm: &str,
    city: Option<&str>,
) -> String {
    let status_phrase = match icon {
        Some(super::TrayColor::Green) | None => "защита активна",
        Some(super::TrayColor::Red) => "трафик к ИИ остановлен",
        Some(super::TrayColor::Gray) => {
            if title.is_some_and(|t| t.contains("выключена")) {
                "защита выключена"
            } else {
                "защита на паузе"
            }
        }
        Some(super::TrayColor::Yellow) => {
            if title.is_some_and(|t| t.contains("Проверяем")) {
                "проверяем сеть"
            } else {
                "требуется внимание"
            }
        }
    };
    match city.map(str::trim).filter(|s| !s.is_empty()) {
        Some(c) => format!("Застава — {status_phrase}\nВаше время {hh_mm} · {c}"),
        None => format!("Застава — {status_phrase}\nВаше время {hh_mm}"),
    }
}

/// Computes logical `(x, y)` for `tray-popover` (`352×440`) relative to monitor work area
/// `(wa_x, wa_y, wa_w, wa_h)`. Falls back to the system corner when tray coordinates are absent.
#[cfg(test)]
pub(crate) fn popover_position_for_click(
    wa_x: f64,
    wa_y: f64,
    wa_w: f64,
    wa_h: f64,
    icon_rect: Option<(f64, f64, f64, f64)>,
    click_pos: Option<(f64, f64)>,
    is_macos: bool,
) -> (f64, f64) {
    popover_position_for_click_with_height(
        wa_x,
        wa_y,
        wa_w,
        wa_h,
        icon_rect,
        click_pos,
        is_macos,
        POPOVER_HEIGHT,
    )
}

/// Computes logical `(x, y)` for `tray-popover` (`352 × popover_h`) relative to monitor work area
/// `(wa_x, wa_y, wa_w, wa_h)`.
#[allow(clippy::too_many_arguments)]
pub(crate) fn popover_position_for_click_with_height(
    wa_x: f64,
    wa_y: f64,
    wa_w: f64,
    wa_h: f64,
    icon_rect: Option<(f64, f64, f64, f64)>,
    click_pos: Option<(f64, f64)>,
    is_macos: bool,
    popover_h: f64,
) -> (f64, f64) {
    let min_x = wa_x + POPOVER_MARGIN_X;
    let max_x = (wa_x + wa_w - POPOVER_WIDTH - POPOVER_MARGIN_X).max(min_x);
    let min_y = wa_y + POPOVER_GAP_Y;
    let max_y = (wa_y + wa_h - popover_h - POPOVER_MARGIN_X).max(min_y);

    if let Some((ix, iy, iw, ih)) = icon_rect.filter(|(_, _, w, h)| *w > 0.0 && *h > 0.0) {
        let centered_x = (ix + iw / 2.0 - POPOVER_WIDTH / 2.0).clamp(min_x, max_x);
        let top_half = iy < wa_y + wa_h / 2.0;
        let y = if top_half {
            (iy + ih + POPOVER_GAP_Y).clamp(min_y, max_y)
        } else {
            (iy - popover_h - POPOVER_GAP_Y).clamp(min_y, max_y)
        };
        return (centered_x, y);
    }

    if let Some((cx, cy)) = click_pos.filter(|(x, y)| *x > 0.0 || *y > 0.0) {
        let in_horiz = cx >= wa_x - 32.0 && cx <= wa_x + wa_w + 32.0;
        let in_vert = cy >= wa_y - 80.0 && cy <= wa_y + wa_h + 80.0;
        if in_horiz && in_vert {
            let centered_x = (cx - POPOVER_WIDTH / 2.0).clamp(min_x, max_x);
            let top_half = cy < wa_y + wa_h / 2.0;
            let y = if top_half { min_y } else { max_y };
            return (centered_x, y);
        }
    }

    // Fallback: system corner of the work area (top-right on macOS, bottom-right above taskbar on Windows).
    let corner_x = (wa_x + wa_w - POPOVER_WIDTH - POPOVER_CORNER_X).max(min_x);
    let corner_y = if is_macos { min_y } else { max_y };
    (corner_x, corner_y)
}

/// Recomputes logical `(x, y)` after `tray-popover` changes height from `cur_h` to `new_h`.
/// When anchored in the bottom half of the work area (Windows bottom taskbar), preserves the
/// bottom edge so shrinking never leaves a floating gap and growing never overlaps the taskbar.
#[allow(clippy::too_many_arguments)]
pub(crate) fn reposition_after_resize(
    wa_x: f64,
    wa_y: f64,
    wa_w: f64,
    wa_h: f64,
    cur_x: f64,
    cur_y: f64,
    cur_h: f64,
    new_h: f64,
) -> (f64, f64) {
    let min_x = wa_x + POPOVER_MARGIN_X;
    let max_x = (wa_x + wa_w - POPOVER_WIDTH - POPOVER_MARGIN_X).max(min_x);
    let min_y = wa_y + POPOVER_GAP_Y;
    let max_y = (wa_y + wa_h - new_h - POPOVER_MARGIN_X).max(min_y);

    let x = cur_x.clamp(min_x, max_x);
    let bottom_anchored = cur_y + cur_h / 2.0 > wa_y + wa_h / 2.0;
    let y = if bottom_anchored {
        (cur_y + cur_h - new_h).clamp(min_y, max_y)
    } else {
        cur_y.clamp(min_y, max_y)
    };
    (x, y)
}

/// Picks the monitor containing `click`, falling back to primary/current monitor.
fn monitor_for_tray_click(
    win: &tauri::WebviewWindow,
    click: Option<(tauri::PhysicalPosition<f64>, tauri::Rect)>,
) -> Option<tauri::Monitor> {
    if let Some((pos, _)) = click
        && let Ok(monitors) = win.available_monitors()
    {
        for m in monitors {
            let p = m.position();
            let s = m.size();
            let x0 = f64::from(p.x);
            let y0 = f64::from(p.y);
            if pos.x >= x0
                && pos.x <= x0 + f64::from(s.width)
                && pos.y >= y0
                && pos.y <= y0 + f64::from(s.height)
            {
                return Some(m);
            }
        }
    }
    win.primary_monitor()
        .ok()
        .flatten()
        .or_else(|| win.current_monitor().ok().flatten())
}

/// Positions `tray-popover` on the monitor work area near `click` using its current logical height.
pub(crate) fn position_tray_popover_on_click(
    win: &tauri::WebviewWindow,
    click: Option<(tauri::PhysicalPosition<f64>, tauri::Rect)>,
) {
    let Some(monitor) = monitor_for_tray_click(win, click) else {
        return;
    };
    let scale = monitor.scale_factor();
    let wa = monitor.work_area();
    let icon_rect = click.map(|(_, r)| {
        let rp = r.position.to_logical::<f64>(scale);
        let rs = r.size.to_logical::<f64>(scale);
        (rp.x, rp.y, rs.width, rs.height)
    });
    let click_pos = click.map(|(p, _)| {
        let lp = p.to_logical::<f64>(scale);
        (lp.x, lp.y)
    });
    let h = win
        .outer_size()
        .ok()
        .map(|s| s.to_logical::<f64>(scale).height)
        .filter(|h| h.is_finite() && *h >= 240.0)
        .unwrap_or(POPOVER_HEIGHT);
    let (x, y) = popover_position_for_click_with_height(
        wa.position.x as f64 / scale,
        wa.position.y as f64 / scale,
        wa.size.width as f64 / scale,
        wa.size.height as f64 / scale,
        icon_rect,
        click_pos,
        cfg!(target_os = "macos"),
        h,
    );
    let _ = win.set_position(tauri::Position::Logical(tauri::LogicalPosition::new(x, y)));
}

/// Resizes `tray-popover` to `(POPOVER_WIDTH, new_h)` and re-clamps its position inside the
/// current monitor's work area (preserving the bottom edge above the Windows taskbar).
pub(crate) fn resize_tray_popover_window(win: &tauri::WebviewWindow, new_h: f64) {
    let monitor = win
        .current_monitor()
        .ok()
        .flatten()
        .or_else(|| win.primary_monitor().ok().flatten());
    let prev_pos = win.outer_position().ok();
    let prev_size = win.outer_size().ok();

    crate::app::lifecycle::stamp_popover_resized();
    let _ = win.set_size(tauri::Size::Logical(tauri::LogicalSize::new(
        POPOVER_WIDTH,
        new_h,
    )));

    if let (Some(monitor), Some(pos), Some(size)) = (monitor, prev_pos, prev_size) {
        let scale = monitor.scale_factor();
        let wa = monitor.work_area();
        let lp = pos.to_logical::<f64>(scale);
        let ls = size.to_logical::<f64>(scale);
        let (nx, ny) = reposition_after_resize(
            wa.position.x as f64 / scale,
            wa.position.y as f64 / scale,
            wa.size.width as f64 / scale,
            wa.size.height as f64 / scale,
            lp.x,
            lp.y,
            ls.height,
            new_h,
        );
        let _ = win.set_position(tauri::Position::Logical(tauri::LogicalPosition::new(
            nx, ny,
        )));
    }
    crate::app::lifecycle::stamp_popover_resized();
}

impl TrayView {
    /// Creates a time-only delta. Strictly suppresses time fields when `tz_synced == false`.
    pub(crate) fn from_time(
        tz_synced: bool,
        time_title: Option<String>,
        home_tz_label: Option<String>,
        hour: Option<u8>,
    ) -> Self {
        if !tz_synced {
            return TrayView {
                tz_synced: false,
                time_update: true,
                ..Default::default()
            };
        }
        TrayView {
            tz_synced: true,
            time_title,
            home_tz_label,
            hour: hour.filter(|&h| h < 24),
            time_update: true,
            ..Default::default()
        }
    }

    /// Effective macOS menu bar title (`17:19` only when `tz_synced == true`, else `None`).
    #[cfg_attr(not(any(target_os = "macos", test)), allow(dead_code))]
    pub(crate) fn effective_macos_title(&self) -> Option<String> {
        if self.tz_synced {
            self.time_title.clone()
        } else {
            None
        }
    }

    /// Effective tray hover tooltip (2-line with home time when `tz_synced == true`).
    pub(crate) fn effective_tooltip(&self) -> Option<String> {
        if self.tz_synced
            && let Some(hhmm) = self.time_title.as_deref()
        {
            return Some(format_synced_tooltip(
                self.icon,
                self.title.as_deref(),
                hhmm,
                self.home_tz_label.as_deref(),
            ));
        }
        self.tooltip.clone()
    }

    /// Effective Windows tray icon key `(color, tz_synced, hour)` for change-only redraws.
    #[cfg_attr(not(any(target_os = "windows", test)), allow(dead_code))]
    pub(crate) fn effective_win_icon_key(&self) -> Option<(super::TrayColor, bool, Option<u8>)> {
        self.icon.map(|c| {
            let h = if self.tz_synced {
                self.hour.filter(|&h| h < 24)
            } else {
                None
            };
            (c, self.tz_synced, h)
        })
    }
}
