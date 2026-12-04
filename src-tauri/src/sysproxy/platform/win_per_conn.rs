//! Native Windows WinINet per-connection container (`INTERNET_OPTION_PER_CONNECTION_OPTION = 75`).
//!
//! Keeps `Connections\DefaultConnectionSettings` (and active/stored RAS entries on cleanup) in sync
//! with the flat `Internet Settings` keys (`AutoConfigURL`, `ProxyEnable`) via `wininet.dll` FFI
//! only (Zero-LOLBin, 0 new Cargo crates). Foreign/corporate PAC URLs and third-party `ProxyServer`
//! settings (e.g. `Happ`) are preserved unless explicitly owned by Zastava.

#![cfg_attr(not(target_os = "windows"), allow(dead_code))]

use super::{RegKind, RegValue};
use crate::sysproxy::browser_policies::is_zastava_loopback_pac_url;
use std::sync::OnceLock;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

pub const INTERNET_OPTION_REFRESH: u32 = 37;
pub const INTERNET_OPTION_SETTINGS_CHANGED: u32 = 39;
pub const INTERNET_OPTION_PER_CONNECTION_OPTION: u32 = 75;

pub const INTERNET_PER_CONN_FLAGS: u32 = 1;
pub const INTERNET_PER_CONN_AUTOCONFIG_URL: u32 = 4;

pub const PROXY_TYPE_DIRECT: u32 = 0x0000_0001;
pub const PROXY_TYPE_PROXY: u32 = 0x0000_0002;
pub const PROXY_TYPE_AUTO_PROXY_URL: u32 = 0x0000_0004;
#[allow(dead_code)]
pub const PROXY_TYPE_AUTO_DETECT: u32 = 0x0000_0008;

/// Window during which self-triggered `RegNotifyChangeKeyValue` wakeups on `Internet Settings`
/// are suppressed after Zastava's own WinINet writes.
pub const WININET_SELF_WRITE_SUPPRESS_WINDOW: Duration = Duration::from_millis(1500);

static MONO_EPOCH: OnceLock<Instant> = OnceLock::new();
static LAST_SELF_WRITE_MS: AtomicU64 = AtomicU64::new(0);

fn monotonic_ms_nonzero() -> u64 {
    let epoch = MONO_EPOCH.get_or_init(Instant::now);
    let ms = u64::try_from(epoch.elapsed().as_millis()).unwrap_or(u64::MAX - 1);
    ms.saturating_add(1)
}

/// Pure check for whether a `SysproxyChanged` wakeup falls within the post-write suppression window.
pub(crate) fn should_suppress_sysproxy_changed(
    last_write_ms: u64,
    now_ms: u64,
    window_ms: u64,
) -> bool {
    last_write_ms != 0 && now_ms.saturating_sub(last_write_ms) <= window_ms
}

/// Records that Zastava is performing (or just completed) a WinINet registry/option write.
pub(crate) fn note_wininet_self_write() {
    LAST_SELF_WRITE_MS.store(monotonic_ms_nonzero(), Ordering::Release);
}

/// Returns `true` if a WinINet `RegNotifyChangeKeyValue` wakeup happened shortly after Zastava's
/// own write and should be suppressed to prevent `SysproxyChanged` -> `WIN_HEAL` feedback loops.
pub(crate) fn is_wininet_self_write_recent() -> bool {
    let last = LAST_SELF_WRITE_MS.load(Ordering::Acquire);
    let now = monotonic_ms_nonzero();
    let window = u64::try_from(WININET_SELF_WRITE_SUPPRESS_WINDOW.as_millis()).unwrap_or(1500);
    should_suppress_sysproxy_changed(last, now, window)
}

#[cfg(test)]
pub(crate) fn reset_wininet_self_write_for_test() {
    LAST_SELF_WRITE_MS.store(0, Ordering::Release);
}

/// Snapshot of a single WinINet connection profile's flags and PAC URL.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct PerConnSnapshot {
    pub flags: u32,
    pub autoconfig_url: Option<String>,
}

/// Atomic update to apply via `INTERNET_OPTION_PER_CONNECTION_OPTION (75)`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PerConnUpdate {
    pub flags: u32,
    /// `Some(url)` writes `INTERNET_PER_CONN_AUTOCONFIG_URL` (`""` clears it); `None` leaves it alone.
    pub autoconfig_url: Option<String>,
}

fn is_foreign_nonempty_pac(url: Option<&str>) -> bool {
    url.is_some_and(|u| {
        let trimmed = u.trim();
        !trimmed.is_empty() && !is_zastava_loopback_pac_url(trimmed)
    })
}

/// Computes the `INTERNET_OPTION_PER_CONNECTION_OPTION` update matching a `set_inet` call.
pub fn plan_per_conn_update_for_inet_set(
    name: &str,
    value: &RegValue,
    cur: &PerConnSnapshot,
) -> Option<PerConnUpdate> {
    match name {
        "AutoConfigURL" => {
            if !matches!(value.kind, RegKind::Sz | RegKind::ExpandSz) {
                return None;
            }
            let url = value.data.trim();
            if !url.is_empty() {
                let flags = cur.flags | PROXY_TYPE_DIRECT | PROXY_TYPE_AUTO_PROXY_URL;
                if flags == cur.flags && cur.autoconfig_url.as_deref() == Some(url) {
                    return None;
                }
                Some(PerConnUpdate {
                    flags,
                    autoconfig_url: Some(url.to_string()),
                })
            } else {
                // Restoring a baseline `AutoConfigURL = ""` must never clobber a foreign PAC.
                if is_foreign_nonempty_pac(cur.autoconfig_url.as_deref()) {
                    return None;
                }
                let flags = (cur.flags & !PROXY_TYPE_AUTO_PROXY_URL) | PROXY_TYPE_DIRECT;
                if flags == cur.flags
                    && cur
                        .autoconfig_url
                        .as_deref()
                        .is_none_or(|u| u.trim().is_empty())
                {
                    return None;
                }
                Some(PerConnUpdate {
                    flags,
                    autoconfig_url: Some(String::new()),
                })
            }
        }
        "ProxyEnable" => {
            if value.kind != RegKind::Dword {
                return None;
            }
            let enabled = value.data.trim() != "0";
            let flags = if enabled {
                cur.flags | PROXY_TYPE_DIRECT | PROXY_TYPE_PROXY
            } else {
                (cur.flags & !PROXY_TYPE_PROXY) | PROXY_TYPE_DIRECT
            };
            if flags == cur.flags {
                return None;
            }
            Some(PerConnUpdate {
                flags,
                autoconfig_url: None,
            })
        }
        _ => None,
    }
}

/// Computes the `INTERNET_OPTION_PER_CONNECTION_OPTION` update matching a `delete_inet` call.
/// Foreign/corporate `AutoConfigURL` values are strictly preserved.
pub fn plan_per_conn_update_for_inet_delete(
    name: &str,
    cur: &PerConnSnapshot,
) -> Option<PerConnUpdate> {
    match name {
        "AutoConfigURL" => {
            if is_foreign_nonempty_pac(cur.autoconfig_url.as_deref()) {
                return None;
            }
            let url_empty = cur
                .autoconfig_url
                .as_deref()
                .is_none_or(|u| u.trim().is_empty());
            if (cur.flags & PROXY_TYPE_AUTO_PROXY_URL) == 0 && url_empty {
                return None;
            }
            Some(PerConnUpdate {
                flags: (cur.flags & !PROXY_TYPE_AUTO_PROXY_URL) | PROXY_TYPE_DIRECT,
                autoconfig_url: Some(String::new()),
            })
        }
        "ProxyEnable" => {
            if (cur.flags & PROXY_TYPE_PROXY) == 0 {
                return None;
            }
            Some(PerConnUpdate {
                flags: (cur.flags & !PROXY_TYPE_PROXY) | PROXY_TYPE_DIRECT,
                autoconfig_url: None,
            })
        }
        _ => None,
    }
}

/// Signature-safe sweep plan for `DefaultConnectionSettings` / RAS entries on cleanup:
/// clears `PROXY_TYPE_AUTO_PROXY_URL` and the URL ONLY when Zastava's loopback `/proxy.pac` is set.
pub fn plan_per_conn_sweep_orphaned(cur: &PerConnSnapshot) -> Option<PerConnUpdate> {
    let url = cur.autoconfig_url.as_deref()?;
    if !is_zastava_loopback_pac_url(url) {
        return None;
    }
    Some(PerConnUpdate {
        flags: (cur.flags & !PROXY_TYPE_AUTO_PROXY_URL) | PROXY_TYPE_DIRECT,
        autoconfig_url: Some(String::new()),
    })
}

/// Filters `Internet Settings\Connections` value names down to RAS/dial-up connection names.
pub fn filter_ras_connection_names(names: Vec<String>) -> Vec<String> {
    let mut out = Vec::new();
    for name in names {
        let trimmed = name.trim();
        if trimmed.is_empty()
            || trimmed.eq_ignore_ascii_case("DefaultConnectionSettings")
            || trimmed.eq_ignore_ascii_case("SavedLegacySettings")
            || trimmed.eq_ignore_ascii_case("WinHttpSettings")
        {
            continue;
        }
        if !out
            .iter()
            .any(|existing: &String| existing.eq_ignore_ascii_case(trimmed))
        {
            out.push(trimmed.to_string());
        }
    }
    out
}

/// Sweeps orphaned Zastava `/proxy.pac` entries across LAN (`None`) and named connections (`Some`).
pub fn sweep_orphaned_per_conn_with<FList, FQuery, FSet, FNotify>(
    mut list_ras: FList,
    mut query_conn: FQuery,
    mut set_conn: FSet,
    mut notify_refresh: FNotify,
) -> usize
where
    FList: FnMut() -> Vec<String>,
    FQuery: FnMut(Option<&str>) -> Option<PerConnSnapshot>,
    FSet: FnMut(Option<&str>, &PerConnUpdate) -> bool,
    FNotify: FnMut(),
{
    let mut targets: Vec<Option<String>> = vec![None];
    for name in filter_ras_connection_names(list_ras()) {
        targets.push(Some(name));
    }
    let mut cleaned = 0usize;
    for target in &targets {
        let conn = target.as_deref();
        let Some(snap) = query_conn(conn) else {
            continue;
        };
        let Some(update) = plan_per_conn_sweep_orphaned(&snap) else {
            continue;
        };
        if set_conn(conn, &update) {
            cleaned += 1;
        }
    }
    if cleaned > 0 {
        notify_refresh();
    }
    cleaned
}

#[cfg(test)]
#[path = "win_per_conn_tests.rs"]
mod tests;
