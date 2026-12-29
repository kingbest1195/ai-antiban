use std::collections::BTreeSet;
use std::net::IpAddr;
use std::sync::atomic::{AtomicBool, AtomicUsize};
use std::sync::{LazyLock, Mutex, RwLock};

use super::TunnelConfig;

/// Win32 `MIB_IF_TYPE` / IANA interface type constants used for physical adapter filtering.
#[cfg_attr(not(any(target_os = "windows", test)), allow(dead_code))]
pub(super) const IF_TYPE_ETHERNET_CSMACD: u32 = 6;
#[cfg_attr(not(any(target_os = "windows", test)), allow(dead_code))]
pub(super) const IF_TYPE_SOFTWARE_LOOPBACK: u32 = 24;
#[cfg_attr(not(any(target_os = "windows", test)), allow(dead_code))]
pub(super) const IF_TYPE_IEEE80211: u32 = 71;
#[cfg_attr(not(any(target_os = "windows", test)), allow(dead_code))]
pub(super) const IF_TYPE_TUNNEL: u32 = 131;

/// Substrings that unambiguously identify virtual, container, packet-capture, or VPN adapters.
const VIRTUAL_ADAPTER_SUBSTRINGS: &[&str] = &[
    "vethernet",
    "wsl",
    "hyper-v",
    "docker",
    "wintun",
    "tailscale",
    "wireguard",
    "loopback",
    "vmware",
    "virtualbox",
    "npcap",
    "zastava tunnel",
    "zastava",
];

pub(super) static OS_SLEEP_ACTIVE: AtomicBool = AtomicBool::new(false);
pub(super) static TUNNEL_SLEEPING: AtomicBool = AtomicBool::new(false);
pub(super) static WAKE_REBIND_DEPTH: AtomicUsize = AtomicUsize::new(0);
pub(super) static LAST_TUNNEL_CONFIG: LazyLock<RwLock<Option<TunnelConfig>>> =
    LazyLock::new(|| RwLock::new(None));
pub(super) type RouteSnapshot = (Option<String>, BTreeSet<IpAddr>);

pub(super) static LAST_ROUTE_SNAPSHOT: LazyLock<Mutex<Option<RouteSnapshot>>> =
    LazyLock::new(|| Mutex::new(None));
pub(super) static REFRESH_MUTEX: LazyLock<tokio::sync::Mutex<()>> =
    LazyLock::new(|| tokio::sync::Mutex::new(()));

/// Action chosen when waking from OS sleep based on live backend state.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WakeAction {
    /// Sidecar / NE / WinTun helper survived sleep: rebind in place without restart/UAC.
    RebindOnly,
    /// Sidecar / NE genuinely died during sleep: full restart fallback required.
    RestartRequired,
    /// Integrity failure / quarantined state: do not auto-restart.
    Noop,
}

/// Outcome returned by [`handle_wake_or_network_change`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum NetworkRefreshAction {
    Noop,
    Rebound {
        reloaded: bool,
        primary_interface: Option<String>,
        resolved_ip_count: usize,
        connections_closed: bool,
        dns_flushed: bool,
    },
    RestartRequired,
}

fn contains_tap_token(lower: &str) -> bool {
    lower
        .split(|c: char| !c.is_ascii_alphanumeric())
        .any(|tok| {
            tok == "tap" || (tok.starts_with("tap") && tok[3..].bytes().all(|b| b.is_ascii_digit()))
        })
}

/// Pure filter identifying virtual/tunnel/container/loopback Windows adapter names or descriptions.
pub fn is_virtual_adapter_name(name: &str, desc: &str) -> bool {
    let name_l = name.trim().to_ascii_lowercase();
    let desc_l = desc.trim().to_ascii_lowercase();
    VIRTUAL_ADAPTER_SUBSTRINGS
        .iter()
        .any(|pat| name_l.contains(pat) || desc_l.contains(pat))
        || contains_tap_token(&name_l)
        || contains_tap_token(&desc_l)
}

/// Pure filter determining whether a Windows `AdapterInfo` row is a valid physical uplink.
pub fn is_physical_adapter_candidate(
    if_type: u32,
    is_up: bool,
    friendly_name: &str,
    desc: &str,
    has_ip: bool,
) -> bool {
    is_up
        && has_ip
        && if_type != IF_TYPE_SOFTWARE_LOOPBACK
        && if_type != IF_TYPE_TUNNEL
        && !is_virtual_adapter_name(friendly_name, desc)
}

#[cfg(target_os = "windows")]
pub fn detect_windows_physical_adapter() -> Option<String> {
    let adapters = crate::win_native::network::get_adapters_addresses().ok()?;
    let mut best: Option<(u8, String)> = None;
    for a in adapters {
        let has_v4 = !a.ipv4_addrs.is_empty();
        let has_ip = has_v4 || !a.ipv6_addrs.is_empty();
        if !is_physical_adapter_candidate(
            a.if_type,
            a.is_up,
            &a.friendly_name,
            &a.description,
            has_ip,
        ) {
            continue;
        }
        let name = a.friendly_name.trim();
        if name.is_empty() {
            continue;
        }
        let is_std_phy = a.if_type == IF_TYPE_IEEE80211 || a.if_type == IF_TYPE_ETHERNET_CSMACD;
        let score = (u8::from(is_std_phy) << 1) | u8::from(has_v4);
        if best.as_ref().is_none_or(|(prev, _)| score > *prev) {
            best = Some((score, name.to_string()));
        }
    }
    best.map(|(_, name)| name)
}

#[cfg(not(target_os = "windows"))]
pub fn detect_windows_physical_adapter() -> Option<String> {
    None
}

/// Cross-platform primary physical non-virtual interface detector.
pub fn detect_primary_physical_interface() -> Option<String> {
    #[cfg(target_os = "windows")]
    {
        detect_windows_physical_adapter()
    }
    #[cfg(not(target_os = "windows"))]
    {
        crate::sysproxy::platform::detect_primary_physical_interface()
    }
}
