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

/// Candidate row describing a Windows network adapter for gateway-aware physical uplink selection.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WindowsAdapterCandidate {
    pub if_index: u32,
    pub if_type: u32,
    pub is_up: bool,
    pub friendly_name: String,
    pub description: String,
    pub has_ipv4: bool,
    pub has_ipv6: bool,
    pub has_ipv4_gateway: bool,
    pub has_ipv6_gateway: bool,
    pub ipv4_metric: u32,
}

/// Pure selector preferring a physical adapter with a real IPv4 default gateway (and matching
/// Win32 `GetBestInterface` when that index refers to a physical uplink). Returns `None` when
/// no physical candidate has a gateway so `mihomo` falls back to `auto-detect-interface: true`
/// instead of binding to a LAN-only or dead interface.
type AdapterScore = (u8, u8, std::cmp::Reverse<u32>);

pub fn select_windows_physical_adapter(
    candidates: &[WindowsAdapterCandidate],
    best_if_index: Option<u32>,
) -> Option<String> {
    let mut best: Option<(AdapterScore, String)> = None;
    for a in candidates {
        let has_ip = a.has_ipv4 || a.has_ipv6;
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
        let tier = if a.has_ipv4 && a.has_ipv4_gateway {
            if best_if_index.is_some_and(|idx| idx != 0 && idx == a.if_index) {
                3
            } else {
                2
            }
        } else if a.has_ipv6 && a.has_ipv6_gateway {
            1
        } else {
            // Never pick an adapter with no default gateway.
            continue;
        };
        let is_std_phy =
            u8::from(a.if_type == IF_TYPE_IEEE80211 || a.if_type == IF_TYPE_ETHERNET_CSMACD);
        let key = (tier, is_std_phy, std::cmp::Reverse(a.ipv4_metric));
        if best.as_ref().is_none_or(|(prev, _)| key > *prev) {
            best = Some((key, name.to_string()));
        }
    }
    best.map(|(_, name)| name)
}

#[cfg(target_os = "windows")]
pub fn detect_windows_physical_adapter() -> Option<String> {
    use windows::Win32::Foundation::{ERROR_BUFFER_OVERFLOW, ERROR_SUCCESS};
    use windows::Win32::NetworkManagement::IpHelper::{
        GAA_FLAG_INCLUDE_GATEWAYS, GAA_FLAG_INCLUDE_PREFIX, GET_ADAPTERS_ADDRESSES_FLAGS,
        GetAdaptersAddresses, GetBestInterface, IP_ADAPTER_ADDRESSES_LH,
        IP_ADAPTER_GATEWAY_ADDRESS_LH, IP_ADAPTER_UNICAST_ADDRESS_LH,
    };
    use windows::Win32::NetworkManagement::Ndis::IfOperStatusUp;
    use windows::Win32::Networking::WinSock::{
        AF_INET, AF_INET6, AF_UNSPEC, SOCKADDR, SOCKADDR_IN, SOCKADDR_IN6,
    };

    unsafe fn gateway_flags(first: *const IP_ADAPTER_GATEWAY_ADDRESS_LH) -> (bool, bool) {
        let mut has_v4 = false;
        let mut has_v6 = false;
        let mut cur = first;
        while !cur.is_null() {
            // SAFETY: Linked list node resides inside the Win32-populated buffer.
            let g = unsafe { &*cur };
            let sa: *const SOCKADDR = g.Address.lpSockaddr;
            let len = g.Address.iSockaddrLength;
            if !sa.is_null() && len >= core::mem::size_of::<u16>() as i32 {
                // SAFETY: Length verified for `sa_family`.
                let family = unsafe { (*sa).sa_family };
                if family == AF_INET && len >= core::mem::size_of::<SOCKADDR_IN>() as i32 {
                    let sin = unsafe { &*(sa.cast::<SOCKADDR_IN>()) };
                    if unsafe { sin.sin_addr.S_un.S_addr } != 0 {
                        has_v4 = true;
                    }
                } else if family == AF_INET6 && len >= core::mem::size_of::<SOCKADDR_IN6>() as i32 {
                    let sin6 = unsafe { &*(sa.cast::<SOCKADDR_IN6>()) };
                    if unsafe { sin6.sin6_addr.u.Byte }.iter().any(|&b| b != 0) {
                        has_v6 = true;
                    }
                }
            }
            cur = g.Next;
        }
        (has_v4, has_v6)
    }

    let mut best_if_index = 0u32;
    // 8.8.8.8 in network byte order (`IPAddr`).
    let best_if = unsafe { GetBestInterface(u32::from_ne_bytes([8, 8, 8, 8]), &mut best_if_index) };
    let best_if_opt = (best_if == ERROR_SUCCESS.0 && best_if_index != 0).then_some(best_if_index);

    let flags =
        GET_ADAPTERS_ADDRESSES_FLAGS(GAA_FLAG_INCLUDE_PREFIX.0 | GAA_FLAG_INCLUDE_GATEWAYS.0);
    let mut size: u32 = 16 * 1024;
    for _ in 0..4 {
        let word_count = (size as usize).div_ceil(core::mem::size_of::<u64>());
        let mut buf = vec![0u64; word_count];
        let ptr = buf.as_mut_ptr().cast::<IP_ADAPTER_ADDRESSES_LH>();
        // SAFETY: `ptr` points to `size` writable bytes aligned to `u64`.
        let rc =
            unsafe { GetAdaptersAddresses(AF_UNSPEC.0 as u32, flags, None, Some(ptr), &mut size) };
        if rc == ERROR_BUFFER_OVERFLOW.0 {
            continue;
        }
        if rc != ERROR_SUCCESS.0 {
            return None;
        }
        let mut candidates = Vec::new();
        let mut cur = ptr as *const IP_ADAPTER_ADDRESSES_LH;
        while !cur.is_null() {
            // SAFETY: `cur` walks a valid Win32-populated linked list inside `buf`.
            let item = unsafe { &*cur };
            let mut has_ipv4 = false;
            let mut has_ipv6 = false;
            let mut ua: *const IP_ADAPTER_UNICAST_ADDRESS_LH =
                item.FirstUnicastAddress.cast_const();
            while !ua.is_null() {
                let u = unsafe { &*ua };
                if !u.Address.lpSockaddr.is_null()
                    && u.Address.iSockaddrLength >= core::mem::size_of::<u16>() as i32
                {
                    let family = unsafe { (*u.Address.lpSockaddr).sa_family };
                    if family == AF_INET {
                        has_ipv4 = true;
                    } else if family == AF_INET6 {
                        has_ipv6 = true;
                    }
                }
                ua = u.Next;
            }
            let (has_ipv4_gateway, has_ipv6_gateway) =
                unsafe { gateway_flags(item.FirstGatewayAddress.cast_const()) };
            let friendly_name = if item.FriendlyName.0.is_null() {
                String::new()
            } else {
                unsafe { item.FriendlyName.to_string().unwrap_or_default() }
            };
            let description = if item.Description.0.is_null() {
                String::new()
            } else {
                unsafe { item.Description.to_string().unwrap_or_default() }
            };
            candidates.push(WindowsAdapterCandidate {
                if_index: unsafe { item.Anonymous1.Anonymous.IfIndex },
                if_type: item.IfType,
                is_up: item.OperStatus.0 == IfOperStatusUp.0,
                friendly_name,
                description,
                has_ipv4,
                has_ipv6,
                has_ipv4_gateway,
                has_ipv6_gateway,
                ipv4_metric: item.Ipv4Metric,
            });
            cur = item.Next;
        }
        return select_windows_physical_adapter(&candidates, best_if_opt);
    }
    None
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
