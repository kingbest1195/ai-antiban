//! Fast read-only detection of active 3rd-party system VPNs when a Zastava route is unreachable.

#[cfg(any(target_os = "windows", test))]
use crate::win_native::network::AdapterInfo;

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
