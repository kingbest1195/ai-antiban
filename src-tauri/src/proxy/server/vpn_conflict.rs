//! Fast read-only detection of active 3rd-party system VPNs when a Zastava route is unreachable.

use crate::routing::{Route, RouteDownReason};

#[cfg(any(target_os = "windows", test))]
use crate::win_native::network::AdapterInfo;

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

#[cfg(any(target_os = "windows", test))]
pub(crate) const IF_TYPE_TUNNEL: u32 = 131;
#[cfg(any(target_os = "windows", test))]
const IF_TYPE_SOFTWARE_LOOPBACK: u32 = 24;

#[cfg(any(target_os = "windows", test))]
const WINDOWS_VPN_MARKERS: &[&str] = &[
    "wintun",
    "wireguard",
    "tap-windows",
    "openvpn",
    "amnezia",
    "happ",
    "sing-box",
    "clash",
    "xray",
    "v2ray",
    "nord",
    "proton",
    "mullvad",
    "expressvpn",
    "outline",
];

#[cfg(any(target_os = "windows", test))]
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

#[cfg(any(target_os = "windows", test))]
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

/// Pure classifier over Windows `GetAdaptersAddresses` output so unit tests run on any OS.
#[cfg(any(target_os = "windows", test))]
pub(crate) fn detect_windows_vpn_conflict(adapters: &[AdapterInfo]) -> Option<String> {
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
        let is_vpn = adapter.if_type == IF_TYPE_TUNNEL
            || fields
                .iter()
                .any(|f| WINDOWS_VPN_MARKERS.iter().any(|m| f.contains(m)));
        if is_vpn {
            let label = if !friendly.is_empty() {
                friendly
            } else if !desc.is_empty() {
                desc
            } else if !raw_name.is_empty() {
                raw_name
            } else {
                "VPN adapter"
            };
            return Some(label.chars().take(120).collect());
        }
    }
    None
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
