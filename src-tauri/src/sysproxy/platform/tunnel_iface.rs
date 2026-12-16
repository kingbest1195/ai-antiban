//! macOS kernel/userspace tunnel interface detection (`utun`/`tun`/`ppp`) via `libc::getifaddrs`
//! and default UDP route check.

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
pub(super) fn macos_has_active_kernel_tunnel_interface() -> bool {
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
        return false;
    }
    let _guard = IfAddrsGuard(ifap);
    let default_v6 = udp_default_route_v6();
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
        let is_p2p = (flags & (libc::IFF_POINTOPOINT as u32)) != 0;
        let name = unsafe { CStr::from_ptr(ifa.ifa_name) }.to_string_lossy();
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
        if let Some(ip) = ip
            && is_active_kernel_tunnel_candidate(
                &name,
                is_up_running,
                is_loopback,
                is_p2p,
                ip,
                default_v6,
            )
        {
            return true;
        }
    }
    false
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
    let mut active = std::collections::HashSet::new();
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
        let name = unsafe { CStr::from_ptr(ifa.ifa_name) }.to_string_lossy();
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
        if let Some(ip) = ip
            && is_active_physical_interface_addr(&name, is_up_running, is_loopback, ip)
        {
            active.insert(name.into_owned());
        }
    }
    Some(active)
}
