//! Windows-native adapter signature formatting and asymmetric `WIN_IFACE_DEBOUNCE`.
//! Uses `win_native::network::AdapterInfo` (`GetAdaptersAddresses`) — strictly Zero-LOLBin.

#[cfg(any(target_os = "windows", test, feature = "test-support"))]
use std::net::IpAddr;
#[cfg(target_os = "windows")]
use std::sync::{Mutex, OnceLock};
#[cfg(any(target_os = "windows", test, feature = "test-support"))]
use std::time::{Duration, Instant};

#[cfg(any(target_os = "windows", test, feature = "test-support"))]
use super::fingerprint_os::{format_stable_ip_for_fp, sort_dedup_join};
#[cfg(any(target_os = "windows", test, feature = "test-support"))]
use crate::win_native::network::AdapterInfo;

#[cfg(any(target_os = "windows", test, feature = "test-support"))]
const IF_TYPE_SOFTWARE_LOOPBACK: u32 = 24;
#[cfg(any(target_os = "windows", test, feature = "test-support"))]
const WIN_IFACE_DEBOUNCE_WINDOW: Duration = Duration::from_millis(2000);

#[cfg(any(target_os = "windows", test, feature = "test-support"))]
#[derive(Default)]
pub struct WinIfaceDebounceState {
    last_udp_key: String,
    stable_non_default: String,
    candidate_non_default: Option<(String, Instant)>,
}

#[cfg(target_os = "windows")]
static WIN_IFACE_DEBOUNCE: OnceLock<Mutex<WinIfaceDebounceState>> = OnceLock::new();

pub(super) fn reset_win_iface_debounce() {
    #[cfg(target_os = "windows")]
    if let Some(lock) = WIN_IFACE_DEBOUNCE.get() {
        *lock.lock().unwrap_or_else(|p| p.into_inner()) = WinIfaceDebounceState::default();
    }
}

#[cfg(any(target_os = "windows", test, feature = "test-support"))]
pub(super) fn is_tunnel_interface_name(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    lower.starts_with("utun")
        || lower.starts_with("tun")
        || lower.starts_with("tap")
        || lower.starts_with("wg")
        || lower.starts_with("ppp")
        || lower.starts_with("ipsec")
        || lower.contains("wintun")
        || lower.contains("wireguard")
        || lower.contains("openvpn")
        || lower.contains("sing-box")
        || lower.contains("singbox")
        || lower.contains("tailscale")
        || lower.contains("amnezia")
        || lower.contains("warp")
        || lower.contains("mullvad")
        || lower.contains("proton")
        || lower.contains("nordlynx")
        || lower.contains("zerotier")
        || lower.contains("happ")
        || lower.contains("clash")
        || lower.contains("mihomo")
        || lower.contains("xray")
        || lower.contains("v2ray")
}

#[cfg(any(target_os = "windows", test, feature = "test-support"))]
fn is_noisy_windows_adapter(adapter: &AdapterInfo) -> bool {
    let fields = [
        adapter.friendly_name.to_ascii_lowercase(),
        adapter.description.to_ascii_lowercase(),
        adapter.adapter_name.to_ascii_lowercase(),
    ];
    let noisy_markers = [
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
    ];
    fields
        .iter()
        .any(|f| noisy_markers.iter().any(|m| f.contains(m)))
}

#[cfg(any(target_os = "windows", test, feature = "test-support"))]
fn adapter_sig_name(adapter: &AdapterInfo) -> &str {
    let trimmed = adapter.adapter_name.trim();
    if trimmed.is_empty() {
        adapter.friendly_name.trim()
    } else {
        trimmed
    }
}

#[cfg(any(target_os = "windows", test, feature = "test-support"))]
fn is_adapter_tunnel(adapter: &AdapterInfo, name: &str) -> bool {
    is_tunnel_interface_name(name)
        || is_tunnel_interface_name(&adapter.friendly_name)
        || is_tunnel_interface_name(&adapter.description)
        || adapter.if_type == 53
        || adapter.if_type == 131
}

#[cfg(any(target_os = "windows", test, feature = "test-support"))]
fn valid_adapter_ip(raw: &str) -> Option<IpAddr> {
    let ip = raw.trim().parse::<IpAddr>().ok()?;
    if ip.is_loopback()
        || ip.is_unspecified()
        || matches!(ip, IpAddr::V4(v4) if v4.is_link_local())
        || matches!(ip, IpAddr::V6(v6) if v6.is_unicast_link_local())
    {
        return None;
    }
    Some(ip)
}

/// Formats Windows adapter signatures, masking IPv6 to `/64` for ALL adapters including tunnels
/// (`happ`, `wintun`, `sing-box`, `if_type == 131`) so `/128` SLAAC/privacy rotation inside one
/// `/64` never causes false route flaps.
#[cfg(any(test, feature = "test-support"))]
pub fn format_windows_interfaces_signature(adapters: &[AdapterInfo]) -> String {
    let mut entries: Vec<String> = Vec::new();
    for adapter in adapters {
        if !adapter.is_up
            || adapter.if_type == IF_TYPE_SOFTWARE_LOOPBACK
            || is_noisy_windows_adapter(adapter)
        {
            continue;
        }
        let name = adapter_sig_name(adapter);
        if name.is_empty() {
            continue;
        }
        for raw in adapter.ipv4_addrs.iter().chain(adapter.ipv6_addrs.iter()) {
            let Some(ip) = valid_adapter_ip(raw) else {
                continue;
            };
            let stable_ip = format_stable_ip_for_fp(ip, true);
            entries.push(format!("{name}={stable_ip}"));
        }
    }
    sort_dedup_join(entries)
}

#[cfg(any(target_os = "windows", test, feature = "test-support"))]
fn udp_flush_key(udp_sig: &str) -> String {
    let mut parts = udp_sig.split('|');
    if let (Some(cf), Some(dns), Some(_v6), None) =
        (parts.next(), parts.next(), parts.next(), parts.next())
        && cf != "none"
        && dns != "none"
    {
        return format!("{cf}|{dns}");
    }
    udp_sig.to_string()
}

#[cfg(any(target_os = "windows", test, feature = "test-support"))]
fn win_iface_or_v4_dropped(prev_str: &str, cur_entries: &[String]) -> bool {
    if prev_str.is_empty() {
        return false;
    }
    let cur_ifaces: std::collections::HashSet<&str> = cur_entries
        .iter()
        .filter_map(|e| e.split_once('=').map(|(name, _)| name))
        .collect();
    for prev_entry in prev_str.split(',').filter(|s| !s.is_empty()) {
        let Some((name, ip)) = prev_entry.split_once('=') else {
            continue;
        };
        if !cur_ifaces.contains(name) {
            return true;
        }
        if !ip.contains(':') && !cur_entries.iter().any(|c| c == prev_entry) {
            return true;
        }
    }
    false
}

/// Asymmetric Windows interface debounce:
/// - **0ms fail-closed** when default IPv4 changes/drops, an interface disappears, or a tunnel IPv4 drops.
/// - **2000ms debounce** on non-default / IPv6-only tunnel additions or flips while IPv4 stays up.
#[cfg(any(target_os = "windows", test, feature = "test-support"))]
pub(super) fn stabilize_windows_interfaces_in(
    st: &mut WinIfaceDebounceState,
    adapters: &[AdapterInfo],
    udp_ips: &[&str],
    udp_sig: &str,
    now: Instant,
) -> String {
    let mut default_entries: Vec<String> = Vec::new();
    let mut non_default_entries: Vec<String> = Vec::new();

    for adapter in adapters {
        if !adapter.is_up
            || adapter.if_type == IF_TYPE_SOFTWARE_LOOPBACK
            || is_noisy_windows_adapter(adapter)
        {
            continue;
        }
        let name = adapter_sig_name(adapter);
        if name.is_empty() {
            continue;
        }
        let is_tunnel = is_adapter_tunnel(adapter, name);
        for raw in adapter.ipv4_addrs.iter().chain(adapter.ipv6_addrs.iter()) {
            let Some(ip) = valid_adapter_ip(raw) else {
                continue;
            };
            let stable_ip = format_stable_ip_for_fp(ip, true);
            let raw_ip = ip.to_string();
            let is_default_ip = udp_ips
                .iter()
                .any(|u| *u != "none" && (*u == raw_ip || *u == stable_ip));
            let entry = format!("{name}={stable_ip}");
            if !is_default_ip && (is_tunnel || ip.is_ipv6()) {
                non_default_entries.push(entry);
            } else {
                default_entries.push(entry);
            }
        }
    }

    non_default_entries.sort();
    non_default_entries.dedup();

    let udp_key = udp_flush_key(udp_sig);
    let non_default_str = non_default_entries.join(",");
    let accepted = if st.last_udp_key != udp_key {
        st.last_udp_key = udp_key;
        st.stable_non_default = non_default_str;
        st.candidate_non_default = None;
        st.stable_non_default.clone()
    } else if non_default_str == st.stable_non_default {
        st.candidate_non_default = None;
        st.stable_non_default.clone()
    } else if win_iface_or_v4_dropped(&st.stable_non_default, &non_default_entries) {
        st.stable_non_default = non_default_str;
        st.candidate_non_default = None;
        st.stable_non_default.clone()
    } else {
        match &st.candidate_non_default {
            Some((cand, since)) if *cand == non_default_str => {
                if now.saturating_duration_since(*since) >= WIN_IFACE_DEBOUNCE_WINDOW {
                    st.stable_non_default = non_default_str;
                    st.candidate_non_default = None;
                }
            }
            _ => {
                st.candidate_non_default = Some((non_default_str, now));
            }
        }
        st.stable_non_default.clone()
    };

    if !accepted.is_empty() {
        default_entries.extend(accepted.split(',').map(str::to_string));
    }
    sort_dedup_join(default_entries)
}

#[cfg(any(test, feature = "test-support"))]
pub fn stabilize_windows_interfaces_for_test(
    st: &mut WinIfaceDebounceState,
    adapters: &[AdapterInfo],
    udp_ips: &[&str],
    udp_sig: &str,
    now: Instant,
) -> String {
    stabilize_windows_interfaces_in(st, adapters, udp_ips, udp_sig, now)
}

#[cfg(target_os = "windows")]
pub(super) fn query_windows_interfaces_signature(
    adapters: &[AdapterInfo],
    udp_ips: &[&str],
    udp_sig: &str,
) -> String {
    let lock = WIN_IFACE_DEBOUNCE.get_or_init(|| Mutex::new(WinIfaceDebounceState::default()));
    let mut st = lock.lock().unwrap_or_else(|p| p.into_inner());
    stabilize_windows_interfaces_in(&mut st, adapters, udp_ips, udp_sig, Instant::now())
}

#[cfg(target_os = "windows")]
pub(super) fn format_windows_dns_signature(adapters: &[AdapterInfo]) -> String {
    let mut ips: Vec<String> = Vec::new();
    for adapter in adapters {
        if !adapter.is_up
            || adapter.if_type == IF_TYPE_SOFTWARE_LOOPBACK
            || is_noisy_windows_adapter(adapter)
        {
            continue;
        }
        for raw in &adapter.dns_servers {
            let Ok(ip) = raw.trim().parse::<IpAddr>() else {
                continue;
            };
            if !ip.is_unspecified() {
                ips.push(ip.to_string());
            }
        }
    }
    sort_dedup_join(ips)
}
