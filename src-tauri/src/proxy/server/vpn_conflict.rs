//! Fast read-only detection of active 3rd-party system VPNs when a Zastava route is unreachable.

use crate::routing::{Route, RouteDownReason};
use crate::win_native::network::AdapterInfo;
use serde::{Deserialize, Serialize};

const POST_AUTH_CONNECT_MARKERS: &[&str] = &[
    "SOCKS5 connect failed:",
    "SOCKS5 authentication failed",
    "SOCKS5: No acceptable authentication methods",
    "Unsupported SOCKS5 auth method",
    "SOCKS5 username or password exceeds",
    "Target domain exceeds 255 bytes",
    "Invalid SOCKS version:",
    "Invalid SOCKS response version:",
    "Unsupported address type in SOCKS response:",
    "proxy authentication required (407)",
    "proxy refused the tunnel (403)",
    "HTTP CONNECT proxy returned status",
    "HTTP proxy response headers too large",
    "HTTP proxy closed connection prematurely",
    "socks5 direct entry handshake timed out",
    "http direct entry handshake timed out",
    "route has no entry nodes",
];

fn is_entry_connect_phase_failure(detail: Option<&str>) -> bool {
    let Some(raw) = detail.map(str::trim).filter(|s| !s.is_empty()) else {
        return true;
    };
    let is_post_auth = |s: &str| POST_AUTH_CONNECT_MARKERS.iter().any(|m| s.contains(m));
    if let Some(inner) = raw
        .strip_prefix("all entry nodes failed (")
        .and_then(|s| s.strip_suffix(')'))
    {
        let mut parts = inner
            .split("; ")
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .peekable();
        return parts.peek().is_none() || !parts.all(is_post_auth);
    }
    !is_post_auth(raw)
}

/// Only Zastava Keys (`!route.allows_local_entries()`) failing while connecting to the entry
/// node itself (`Dns` / `TcpDirect` / `Tls`) may trigger a third-party VPN conflict warning.
pub(super) fn should_check_vpn_conflict(
    route: Option<&Route>,
    reason: RouteDownReason,
    detail: Option<&str>,
) -> bool {
    reason == RouteDownReason::Unreachable
        && route.is_some_and(|r| !r.allows_local_entries())
        && is_entry_connect_phase_failure(detail)
}

/// Diagnostic advisory for Windows third-party VPN clients (`Zero-LOLBin` native probe).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WindowsVpnAdvisory {
    #[serde(default)]
    pub adapters: Vec<String>,
    #[serde(default)]
    pub outline_service_running: bool,
    #[serde(default)]
    pub wininet_heal_suspended: bool,
    #[serde(default)]
    pub summary: Option<String>,
}

#[cfg_attr(not(target_os = "windows"), allow(dead_code))]
pub const IF_TYPE_TUNNEL: u32 = 131;
#[cfg_attr(not(target_os = "windows"), allow(dead_code))]
const IF_TYPE_SOFTWARE_LOOPBACK: u32 = 24;

#[cfg_attr(not(target_os = "windows"), allow(dead_code))]
const WINDOWS_VPN_MARKERS: &[&str] = &[
    "wintun",
    "wireguard",
    "tap-windows",
    "openvpn",
    "amnezia",
    "happ",
    "hiddify",
    "sing-box",
    "singbox",
    "clash",
    "xray",
    "v2ray",
    "v2rayn",
    "nord",
    "proton",
    "mullvad",
    "expressvpn",
    "outline",
];

#[cfg_attr(not(target_os = "windows"), allow(dead_code))]
const WINDOWS_NOISY_ADAPTER_MARKERS: &[&str] = &[
    "vethernet",
    "hyper-v",
    "wsl",
    "default switch",
    "teredo",
    "isatap",
    "6to4",
    "iphttps",
    "ip-https",
    "kernel debug",
    "wi-fi direct virtual",
    "bluetooth device",
    "npcap loopback",
    "wan miniport",
];

/// Classifies macOS VPN state returned by [`crate::proxy::coverage::detect_macos_vpn_state`].
#[cfg(any(target_os = "macos", test))]
pub(crate) fn classify_macos_vpn_conflict(names: &[String], temp_dns: bool) -> Option<String> {
    let clean: Vec<&str> = names
        .iter()
        .map(|s| s.trim())
        .filter(|s| !s.is_empty())
        .collect();
    if !clean.is_empty() {
        return Some(clean.join(", ").chars().take(120).collect());
    }
    if temp_dns {
        return Some("активный туннель (временные DNS)".to_string());
    }
    None
}

#[cfg_attr(not(target_os = "windows"), allow(dead_code))]
fn is_noisy_windows_adapter(adapter: &AdapterInfo) -> bool {
    let fields = [
        adapter.friendly_name.to_ascii_lowercase(),
        adapter.description.to_ascii_lowercase(),
        adapter.adapter_name.to_ascii_lowercase(),
    ];
    fields
        .iter()
        .any(|f| WINDOWS_NOISY_ADAPTER_MARKERS.iter().any(|m| f.contains(m)))
}

#[cfg_attr(not(target_os = "windows"), allow(dead_code))]
fn is_zastava_wintun_adapter(fields: &[String; 3]) -> bool {
    const OWN_MARKERS: &[&str] = &["zastava", "mihomo"];
    if fields
        .iter()
        .any(|f| OWN_MARKERS.iter().any(|m| f.contains(m)))
    {
        return true;
    }
    // `mihomo` defaults its Windows WinTun friendly_name to "Meta" when `device` is unset.
    // Never match bare "wintun" so generic third-party "Wintun Userspace Tunnel" VPNs are not masked.
    fields[0] == "meta"
        && (fields[1].is_empty() || fields[1].contains("wintun") || fields[1].contains("meta"))
}

#[cfg_attr(not(target_os = "windows"), allow(dead_code))]
fn collect_windows_vpn_adapter_labels(
    adapters: &[AdapterInfo],
    exclude_zastava_wintun: bool,
) -> Vec<String> {
    let mut labels = Vec::new();
    for adapter in adapters {
        if !adapter.is_up
            || adapter.if_type == IF_TYPE_SOFTWARE_LOOPBACK
            || is_noisy_windows_adapter(adapter)
        {
            continue;
        }
        let friendly = adapter.friendly_name.trim();
        let desc = adapter.description.trim();
        let raw_name = adapter.adapter_name.trim();
        let fields = [
            friendly.to_ascii_lowercase(),
            desc.to_ascii_lowercase(),
            raw_name.to_ascii_lowercase(),
        ];
        if exclude_zastava_wintun && is_zastava_wintun_adapter(&fields) {
            continue;
        }
        let is_vpn = adapter.if_type == IF_TYPE_TUNNEL
            || fields
                .iter()
                .any(|f| WINDOWS_VPN_MARKERS.iter().any(|m| f.contains(m)));
        if is_vpn {
            let raw_label = if !friendly.is_empty() {
                friendly
            } else if !desc.is_empty() {
                desc
            } else if !raw_name.is_empty() {
                raw_name
            } else {
                "VPN adapter"
            };
            let label: String = raw_label.chars().take(120).collect();
            if !labels
                .iter()
                .any(|existing: &String| existing.eq_ignore_ascii_case(&label))
            {
                labels.push(label);
            }
        }
    }
    labels
}

/// Pure classifier over Windows `GetAdaptersAddresses` output, optionally excluding Zastava's
/// own WinTun adapter when `tun_elevated == true`.
#[cfg_attr(not(target_os = "windows"), allow(dead_code))]
pub fn detect_windows_vpn_conflict_for_tunnel(
    adapters: &[AdapterInfo],
    exclude_zastava_wintun: bool,
) -> Option<String> {
    collect_windows_vpn_adapter_labels(adapters, exclude_zastava_wintun)
        .into_iter()
        .next()
}

/// Pure classifier over Windows `GetAdaptersAddresses` output so unit tests run on any OS.
#[cfg(any(target_os = "windows", test))]
pub(crate) fn detect_windows_vpn_conflict(adapters: &[AdapterInfo]) -> Option<String> {
    detect_windows_vpn_conflict_for_tunnel(adapters, false)
}

/// Pure classifier building [`WindowsVpnAdvisory`] from active Windows adapters, `OutlineService`
/// SCM state, and WinINet self-heal suspension status (testable on any OS).
#[cfg_attr(not(target_os = "windows"), allow(dead_code))]
pub fn classify_windows_vpn_advisory(
    adapters: &[AdapterInfo],
    outline_service_running: bool,
    wininet_heal_suspended: bool,
) -> Option<WindowsVpnAdvisory> {
    let vpn_adapters = collect_windows_vpn_adapter_labels(adapters, false);
    if vpn_adapters.is_empty() && !outline_service_running && !wininet_heal_suspended {
        return None;
    }
    let who = if !vpn_adapters.is_empty() {
        vpn_adapters.join(", ")
    } else if outline_service_running {
        "Outline".to_string()
    } else {
        "сторонний VPN".to_string()
    };
    let summary = if wininet_heal_suspended {
        format!(
            "Активный VPN ({who}) управляет системным прокси — автовосстановление временно приостановлено; надёжнее «Через ваш VPN» или встроенный туннель («Покрыть весь интернет»)."
        )
    } else if outline_service_running {
        format!(
            "Запущена служба Outline ({who}) — она может перехватывать системный прокси; при сбоях выберите «Через ваш VPN» или встроенный туннель («Покрыть весь интернет»)."
        )
    } else {
        format!(
            "Активный адаптер VPN ({who}) может перебивать системный прокси — надёжнее «Через ваш VPN» или встроенный туннель («Покрыть весь интернет»)."
        )
    };
    Some(WindowsVpnAdvisory {
        adapters: vpn_adapters,
        outline_service_running,
        wininet_heal_suspended,
        summary: Some(summary),
    })
}

/// Converts a detected [`WindowsVpnAdvisory`] into a [`crate::sysproxy::VpnConflictInfo`] so
/// `third_party_vpn_conflict` stays consistent across coverage snapshots and diagnostic bundles.
pub(crate) fn vpn_conflict_info_from_windows_advisory(
    advisory: Option<&WindowsVpnAdvisory>,
    browser_pac_policy_active: bool,
) -> Option<crate::sysproxy::VpnConflictInfo> {
    let adv = advisory?;
    if adv.adapters.is_empty() && !adv.outline_service_running && !adv.wininet_heal_suspended {
        return None;
    }
    let vpn_names = if !adv.adapters.is_empty() {
        adv.adapters.clone()
    } else if adv.outline_service_running {
        vec!["Outline".to_string()]
    } else {
        vec!["сторонний VPN".to_string()]
    };
    let vpn_name = vpn_names.join(", ").chars().take(120).collect();
    let summary = adv.summary.clone().unwrap_or_else(|| {
        format!(
            "Активный адаптер VPN ({vpn_name}) может перебивать системный прокси — надёжнее «Через ваш VPN» или встроенный туннель («Покрыть весь интернет»)."
        )
    });
    Some(crate::sysproxy::VpnConflictInfo {
        vpn_name,
        vpn_names,
        summary,
        effective_pac_enabled: None,
        effective_url_matches: false,
        browser_pac_policy_active,
    })
}

/// Read-only `Zero-LOLBin` native Win32 detector for active Windows VPN adapters, `OutlineService`,
/// and suspended WinINet self-heal. Returns `None` on non-Windows platforms.
pub(crate) fn detect_windows_vpn_advisory() -> Option<WindowsVpnAdvisory> {
    #[cfg(target_os = "windows")]
    {
        if !crate::sysproxy::os_effects_enabled() {
            return None;
        }
        let adapters = crate::win_native::network::get_adapters_addresses().unwrap_or_default();
        let outline_service_running =
            crate::win_native::service::query_service_status("OutlineService")
                .is_ok_and(|s| s.exists && s.running);
        let wininet_heal_suspended = crate::sysproxy::is_wininet_heal_suspended();
        classify_windows_vpn_advisory(&adapters, outline_service_running, wininet_heal_suspended)
    }
    #[cfg(not(target_os = "windows"))]
    {
        None
    }
}

/// Performs a fast read-only check for an active 3rd-party system VPN on the current OS.
pub(super) fn detect_active_third_party_vpn() -> Option<String> {
    #[cfg(target_os = "macos")]
    {
        let (names, temp_dns) = crate::proxy::coverage::detect_macos_vpn_state(
            &crate::sysproxy::platform::RealPlatform,
        );
        classify_macos_vpn_conflict(&names, temp_dns)
    }
    #[cfg(target_os = "windows")]
    {
        let adapters = crate::win_native::network::get_adapters_addresses().ok()?;
        detect_windows_vpn_conflict(&adapters)
    }
    #[cfg(not(any(target_os = "macos", target_os = "windows")))]
    {
        None
    }
}
