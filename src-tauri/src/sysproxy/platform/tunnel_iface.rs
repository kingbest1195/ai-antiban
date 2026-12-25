//! macOS kernel/userspace tunnel interface detection (`utun`/`tun`/`ppp`) via `libc::getifaddrs`
//! and default UDP route check.

#[cfg(any(target_os = "macos", test, feature = "test-support"))]
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UtunIfaceAddr {
    pub name: String,
    pub is_up_running: bool,
    pub is_loopback: bool,
    pub is_point_to_point: bool,
    pub ip: std::net::IpAddr,
}

#[cfg(any(target_os = "macos", test, feature = "test-support"))]
fn is_zastava_ipv6_ula(v6: std::net::Ipv6Addr) -> bool {
    let segs = v6.segments();
    segs[0..6] == [0xfd00, 0x0198, 0x0019, 0, 0, 0] && segs[6] == 0 && (segs[7] & !0x3) == 0
}

#[cfg(any(target_os = "macos", test, feature = "test-support"))]
fn is_zastava_utun_primary_addr(ip: std::net::IpAddr) -> bool {
    match ip {
        std::net::IpAddr::V4(v4) => v4.octets() == [198, 19, 0, 1],
        std::net::IpAddr::V6(v6) => v6.segments() == [0xfd00, 0x0198, 0x0019, 0, 0, 0, 0, 1],
    }
}

#[cfg(any(target_os = "macos", test, feature = "test-support"))]
pub fn is_active_kernel_tunnel_candidate(
    name: &str,
    is_up_running: bool,
    is_loopback: bool,
    is_point_to_point: bool,
    ip: std::net::IpAddr,
    default_v6: Option<std::net::Ipv6Addr>,
) -> bool {
    if !is_up_running || is_loopback || !super::is_virtual_tunnel_device(name) {
        return false;
    }
    let lower = name.trim().to_ascii_lowercase();
    let needs_p2p =
        lower.starts_with("utun") || lower.starts_with("tun") || lower.starts_with("ppp");
    if needs_p2p && !is_point_to_point {
        return false;
    }
    match ip {
        std::net::IpAddr::V4(v4) => {
            !v4.is_link_local()
                && !v4.is_loopback()
                && !v4.is_unspecified()
                && !v4.is_multicast()
                && !v4.is_broadcast()
        }
        std::net::IpAddr::V6(v6) => {
            !v6.is_unicast_link_local()
                && !v6.is_loopback()
                && !v6.is_unspecified()
                && !v6.is_multicast()
                && default_v6 == Some(v6)
        }
    }
}

#[cfg(any(target_os = "macos", test, feature = "test-support"))]
pub fn is_third_party_utun_candidate(
    name: &str,
    is_up_running: bool,
    is_loopback: bool,
    is_point_to_point: bool,
    ip: std::net::IpAddr,
    default_route_ip: Option<std::net::IpAddr>,
    exclude_iface: Option<&str>,
) -> bool {
    if !is_up_running || is_loopback || !is_point_to_point {
        return false;
    }
    let lower = name.trim().to_ascii_lowercase();
    if !lower.starts_with("utun") {
        return false;
    }
    if exclude_iface.is_some_and(|ex| !ex.trim().is_empty() && ex.trim().eq_ignore_ascii_case(name))
    {
        return false;
    }
    match ip {
        std::net::IpAddr::V4(v4) => {
            let octets = v4.octets();
            if octets == [198, 19, 0, 1] || octets == [198, 18, 0, 1] || octets == [172, 19, 0, 1] {
                return false;
            }
            default_route_ip == Some(std::net::IpAddr::V4(v4))
                && !v4.is_link_local()
                && !v4.is_loopback()
                && !v4.is_unspecified()
                && !v4.is_multicast()
                && !v4.is_broadcast()
        }
        std::net::IpAddr::V6(v6) => {
            if is_zastava_ipv6_ula(v6) {
                return false;
            }
            default_route_ip == Some(std::net::IpAddr::V6(v6))
                && !v6.is_unicast_link_local()
                && !v6.is_loopback()
                && !v6.is_unspecified()
                && !v6.is_multicast()
        }
    }
}

/// Scans collected interface addresses for any active `utun*` carrying Zastava's own
/// L3 tunnel IP (`198.19.0.1` or `fd00:198:19::1`).
#[cfg(any(target_os = "macos", test, feature = "test-support"))]
pub fn detect_zastava_utun_in_entries(entries: &[UtunIfaceAddr]) -> Option<String> {
    entries
        .iter()
        .find(|e| {
            e.is_up_running
                && !e.is_loopback
                && e.name.trim().to_ascii_lowercase().starts_with("utun")
                && is_zastava_utun_primary_addr(e.ip)
        })
        .map(|e| e.name.clone())
}

/// Pure classifier finding a competing third-party `utun*` default route while automatically
/// excluding any `utun*` interface that carries Zastava's own `198.19.0.1` or `fd00:198:19::1`
/// even when `exclude_iface` is `None` or `"utun-ne"`.
#[cfg(any(target_os = "macos", test, feature = "test-support"))]
pub fn detect_non_zastava_utun_in_entries(
    entries: &[UtunIfaceAddr],
    default_v4: Option<std::net::Ipv4Addr>,
    default_v6: Option<std::net::Ipv6Addr>,
    exclude_iface: Option<&str>,
) -> Option<String> {
    let zastava_ifaces: Vec<&str> = entries
        .iter()
        .filter(|e| {
            e.is_up_running
                && !e.is_loopback
                && e.name.trim().to_ascii_lowercase().starts_with("utun")
                && is_zastava_utun_primary_addr(e.ip)
        })
        .map(|e| e.name.as_str())
        .collect();

    for entry in entries {
        if zastava_ifaces
            .iter()
            .any(|z| z.eq_ignore_ascii_case(&entry.name))
        {
            continue;
        }
        let default_route_ip = match entry.ip {
            std::net::IpAddr::V4(_) => default_v4.map(std::net::IpAddr::V4),
            std::net::IpAddr::V6(_) => default_v6.map(std::net::IpAddr::V6),
        };
        if is_third_party_utun_candidate(
            &entry.name,
            entry.is_up_running,
            entry.is_loopback,
            entry.is_point_to_point,
            entry.ip,
            default_route_ip,
            exclude_iface,
        ) {
            return Some(entry.name.clone());
        }
    }
    None
}

/// Pure classifier combining macOS `detect_macos_vpn_state` and non-Zastava `utun*` default route,
/// excluding Zastava's own service name.
pub fn classify_full_vpn_third_party_conflict(
    names: &[String],
    temp_dns: bool,
    non_zastava_utun: Option<&str>,
) -> Option<String> {
    let filtered: Vec<&str> = names
        .iter()
        .map(|s| s.trim())
        .filter(|s| {
            !s.is_empty()
                && !s.eq_ignore_ascii_case("zastava")
                && !s.to_ascii_lowercase().starts_with("zastava ")
                && !s.to_ascii_lowercase().starts_with("io.zastava.")
                && *s != "активный туннель (временные DNS)"
        })
        .collect();
    let utun = non_zastava_utun.map(str::trim).filter(|s| !s.is_empty());
    if !filtered.is_empty() {
        let joined = filtered.join(", ");
        let msg = match utun {
            Some(u) => format!("{joined} ({u})"),
            None => joined,
        };
        return Some(msg.chars().take(120).collect());
    }
    if let Some(u) = utun {
        return Some(format!("сторонний VPN ({u})"));
    }
    if temp_dns {
        return Some("активный туннель (временные DNS)".to_string());
    }
    None
}

#[cfg(target_os = "macos")]
fn collect_macos_ifaddrs() -> Option<Vec<UtunIfaceAddr>> {
    use std::ffi::CStr;
    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

    struct IfAddrsGuard(*mut libc::ifaddrs);
    impl Drop for IfAddrsGuard {
        fn drop(&mut self) {
            if !self.0.is_null() {
                unsafe { libc::freeifaddrs(self.0) };
            }
        }
    }

    let mut ifap: *mut libc::ifaddrs = std::ptr::null_mut();
    if unsafe { libc::getifaddrs(&mut ifap) } != 0 || ifap.is_null() {
        return None;
    }
    let _guard = IfAddrsGuard(ifap);
    let mut out = Vec::new();
    let mut cur = ifap;
    while !cur.is_null() {
        let ifa = unsafe { &*cur };
        cur = ifa.ifa_next;
        if ifa.ifa_addr.is_null() || ifa.ifa_name.is_null() {
            continue;
        }
        let flags = ifa.ifa_flags;
        let is_up_running =
            (flags & (libc::IFF_UP as u32)) != 0 && (flags & (libc::IFF_RUNNING as u32)) != 0;
        let is_loopback = (flags & (libc::IFF_LOOPBACK as u32)) != 0;
        let is_point_to_point = (flags & (libc::IFF_POINTOPOINT as u32)) != 0;
        let name = unsafe { CStr::from_ptr(ifa.ifa_name) }
            .to_string_lossy()
            .into_owned();
        let family = unsafe { (*ifa.ifa_addr).sa_family } as i32;
        let ip = match family {
            libc::AF_INET => {
                let sin = unsafe { &*(ifa.ifa_addr as *const libc::sockaddr_in) };
                Some(IpAddr::V4(Ipv4Addr::from(u32::from_be(
                    sin.sin_addr.s_addr,
                ))))
            }
            libc::AF_INET6 => {
                let sin6 = unsafe { &*(ifa.ifa_addr as *const libc::sockaddr_in6) };
                Some(IpAddr::V6(Ipv6Addr::from(sin6.sin6_addr.s6_addr)))
            }
            _ => None,
        };
        if let Some(ip) = ip {
            out.push(UtunIfaceAddr {
                name,
                is_up_running,
                is_loopback,
                is_point_to_point,
                ip,
            });
        }
    }
    Some(out)
}

#[cfg(target_os = "macos")]
fn udp_default_route_v4() -> Option<std::net::Ipv4Addr> {
    let sock = std::net::UdpSocket::bind("0.0.0.0:0").ok()?;
    sock.connect("1.1.1.1:53").ok()?;
    match sock.local_addr().ok()?.ip() {
        std::net::IpAddr::V4(v4) => Some(v4),
        std::net::IpAddr::V6(_) => None,
    }
}

#[cfg(target_os = "macos")]
fn udp_default_route_v6() -> Option<std::net::Ipv6Addr> {
    let sock = std::net::UdpSocket::bind("[::]:0").ok()?;
    sock.connect("[2606:4700:4700::1111]:80").ok()?;
    match sock.local_addr().ok()?.ip() {
        std::net::IpAddr::V6(v6) => Some(v6),
        std::net::IpAddr::V4(_) => None,
    }
}

#[cfg(target_os = "macos")]
pub fn detect_zastava_utun_interface_by_addr() -> Option<String> {
    if !crate::sysproxy::os_effects_enabled() {
        return None;
    }
    let entries = collect_macos_ifaddrs()?;
    detect_zastava_utun_in_entries(&entries)
}

#[cfg(target_os = "macos")]
pub fn detect_non_zastava_utun_default_route(exclude_iface: Option<&str>) -> Option<String> {
    if !crate::sysproxy::os_effects_enabled() {
        return None;
    }
    let entries = collect_macos_ifaddrs()?;
    let default_v4 = udp_default_route_v4();
    let default_v6 = udp_default_route_v6();
    detect_non_zastava_utun_in_entries(&entries, default_v4, default_v6, exclude_iface)
}

#[cfg(target_os = "macos")]
pub(super) fn macos_has_active_kernel_tunnel_interface() -> bool {
    let Some(entries) = collect_macos_ifaddrs() else {
        return false;
    };
    let default_v6 = udp_default_route_v6();
    entries.iter().any(|e| {
        is_active_kernel_tunnel_candidate(
            &e.name,
            e.is_up_running,
            e.is_loopback,
            e.is_point_to_point,
            e.ip,
            default_v6,
        )
    })
}

/// Pure predicate deciding whether an interface address proves an active physical link
/// (`IFF_UP && IFF_RUNNING && !IFF_LOOPBACK`, non-virtual, and non-link-local IP).
#[cfg(any(target_os = "macos", test, feature = "test-support"))]
pub fn is_active_physical_interface_addr(
    name: &str,
    is_up_running: bool,
    is_loopback: bool,
    ip: std::net::IpAddr,
) -> bool {
    if !is_up_running || is_loopback {
        return false;
    }
    let lower = name.trim().to_ascii_lowercase();
    if lower.is_empty()
        || super::is_virtual_tunnel_device(&lower)
        || [
            "bridge", "awdl", "llw", "ap", "feth", "vmnet", "gif", "stf", "anpi", "lo",
        ]
        .iter()
        .any(|p| lower.starts_with(p))
    {
        return false;
    }
    match ip {
        std::net::IpAddr::V4(v4) => {
            !v4.is_link_local()
                && !v4.is_loopback()
                && !v4.is_unspecified()
                && !v4.is_multicast()
                && !v4.is_broadcast()
        }
        std::net::IpAddr::V6(v6) => {
            !v6.is_unicast_link_local()
                && !v6.is_loopback()
                && !v6.is_unspecified()
                && !v6.is_multicast()
        }
    }
}

#[cfg(target_os = "macos")]
pub(super) fn macos_active_physical_devices() -> Option<std::collections::HashSet<String>> {
    let entries = collect_macos_ifaddrs()?;
    let active = entries
        .into_iter()
        .filter(|e| {
            is_active_physical_interface_addr(&e.name, e.is_up_running, e.is_loopback, e.ip)
        })
        .map(|e| e.name)
        .collect();
    Some(active)
}

#[cfg(test)]
#[path = "tunnel_iface_tests.rs"]
mod tests;
