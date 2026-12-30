#[cfg(unix)]
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

#[cfg(unix)]
pub(super) fn is_physical_non_tunnel_name(name: &str) -> bool {
    let lower = name.trim().to_ascii_lowercase();
    !lower.is_empty()
        && !lower.starts_with("utun")
        && !lower.starts_with("tun")
        && !lower.starts_with("ppp")
        && !lower.starts_with("ipsec")
        && !lower.starts_with("lo")
}

#[cfg(unix)]
pub(super) fn is_routable_physical_ipv4(ip: Ipv4Addr) -> bool {
    let o = ip.octets();
    let is_fake_ip = o[0] == 198 && (o[1] == 18 || o[1] == 19);
    !ip.is_loopback()
        && !ip.is_unspecified()
        && o[0] != 0
        && !ip.is_link_local()
        && !ip.is_multicast()
        && !ip.is_broadcast()
        && !is_fake_ip
        && o[0] < 240
}

#[cfg(unix)]
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct ServiceIpv4Candidate {
    pub service_id: String,
    pub interface_name: String,
    pub has_router: bool,
}

#[cfg(unix)]
fn iface_preference_rank(name: &str) -> u8 {
    let lower = name.trim().to_ascii_lowercase();
    if lower == "en0" {
        0
    } else if lower.starts_with("en") {
        1
    } else {
        2
    }
}

/// Ranks candidate physical interfaces from `SCDynamicStore`:
/// 1. Accepts `primary_global` directly when it is a physical non-tunnel interface.
/// 2. Otherwise ranks `State:/Network/Service/<id>/IPv4` entries that have a `Router` and a
///    physical non-tunnel `InterfaceName`, preferring `Setup:/Network/Global/IPv4` `ServiceOrder`,
///    then `en0`, then other `en*` interfaces.
#[cfg(unix)]
pub(super) fn rank_service_ipv4_interface(
    primary_global: Option<&str>,
    candidates: &[ServiceIpv4Candidate],
    service_order: &[String],
) -> Option<String> {
    if let Some(iface) = primary_global
        .map(str::trim)
        .filter(|n| is_physical_non_tunnel_name(n))
    {
        return Some(iface.to_string());
    }
    candidates
        .iter()
        .filter(|c| c.has_router && is_physical_non_tunnel_name(&c.interface_name))
        .min_by_key(|c| {
            let order_rank = service_order
                .iter()
                .position(|id| id == &c.service_id)
                .unwrap_or(usize::MAX);
            (
                order_rank,
                iface_preference_rank(&c.interface_name),
                c.interface_name.to_ascii_lowercase(),
            )
        })
        .map(|c| c.interface_name.trim().to_string())
}

/// Ranks `IFF_UP | IFF_RUNNING` non-tunnel interfaces with routable IPv4 addresses, preferring
/// `en0`, then other `en*` interfaces, then remaining physical names.
#[cfg(unix)]
pub(super) fn rank_getifaddrs_ipv4_interface(candidates: &[(String, Ipv4Addr)]) -> Option<String> {
    candidates
        .iter()
        .filter(|(name, ip)| is_physical_non_tunnel_name(name) && is_routable_physical_ipv4(*ip))
        .min_by_key(|(name, _)| (iface_preference_rank(name), name.to_ascii_lowercase()))
        .map(|(name, _)| name.trim().to_string())
}

#[cfg(target_os = "macos")]
fn sc_dynamic_store_primary_interface() -> Option<String> {
    use std::ffi::{CStr, CString, c_char, c_long, c_ulong, c_void};
    use std::ptr;

    const K_CF_STRING_ENCODING_UTF8: u32 = 0x0800_0100;
    type ScDynamicStoreCallBack = unsafe extern "C" fn(*const c_void, *const c_void, *mut c_void);

    #[link(name = "CoreFoundation", kind = "framework")]
    unsafe extern "C" {
        fn CFStringCreateWithCString(
            alloc: *const c_void,
            c_str: *const c_char,
            encoding: u32,
        ) -> *const c_void;
        fn CFStringGetCString(
            the_string: *const c_void,
            buffer: *mut c_char,
            buffer_size: c_long,
            encoding: u32,
        ) -> u8;
        fn CFDictionaryGetValue(the_dict: *const c_void, key: *const c_void) -> *const c_void;
        fn CFArrayGetCount(the_array: *const c_void) -> c_long;
        fn CFArrayGetValueAtIndex(the_array: *const c_void, idx: c_long) -> *const c_void;
        fn CFGetTypeID(cf: *const c_void) -> c_ulong;
        fn CFDictionaryGetTypeID() -> c_ulong;
        fn CFArrayGetTypeID() -> c_ulong;
        fn CFStringGetTypeID() -> c_ulong;
        fn CFRelease(cf: *const c_void);
    }

    #[link(name = "SystemConfiguration", kind = "framework")]
    unsafe extern "C" {
        fn SCDynamicStoreCreate(
            allocator: *const c_void,
            name: *const c_void,
            callout: Option<ScDynamicStoreCallBack>,
            context: *mut c_void,
        ) -> *const c_void;
        fn SCDynamicStoreCopyValue(store: *const c_void, key: *const c_void) -> *const c_void;
        fn SCDynamicStoreCopyKeyList(store: *const c_void, pattern: *const c_void)
        -> *const c_void;
    }

    struct CfGuard(*const c_void);
    impl Drop for CfGuard {
        fn drop(&mut self) {
            if !self.0.is_null() {
                unsafe { CFRelease(self.0) };
            }
        }
    }

    let cf_str = |s: &str| -> Option<CfGuard> {
        let c = CString::new(s).ok()?;
        let p = unsafe {
            CFStringCreateWithCString(ptr::null(), c.as_ptr(), K_CF_STRING_ENCODING_UTF8)
        };
        (!p.is_null()).then_some(CfGuard(p))
    };

    let read_cf_string = |cf_ref: *const c_void| -> Option<String> {
        if cf_ref.is_null() || unsafe { CFGetTypeID(cf_ref) != CFStringGetTypeID() } {
            return None;
        }
        let mut buf = [0 as c_char; 256];
        let ok = unsafe {
            CFStringGetCString(
                cf_ref,
                buf.as_mut_ptr(),
                buf.len() as c_long,
                K_CF_STRING_ENCODING_UTF8,
            )
        };
        if ok == 0 {
            return None;
        }
        let s = unsafe { CStr::from_ptr(buf.as_ptr()) }
            .to_string_lossy()
            .trim()
            .to_string();
        (!s.is_empty()).then_some(s)
    };

    let store_name = cf_str("io.zastava.desktop.primary_iface")?;
    let store = unsafe { SCDynamicStoreCreate(ptr::null(), store_name.0, None, ptr::null_mut()) };
    if store.is_null() {
        return None;
    }
    let _store_guard = CfGuard(store);

    let iface_key = cf_str("PrimaryInterface")?;
    let read_primary = |state_key_name: &str| -> Option<String> {
        let state_key = cf_str(state_key_name)?;
        let val = unsafe { SCDynamicStoreCopyValue(store, state_key.0) };
        if val.is_null() {
            return None;
        }
        let _val_guard = CfGuard(val);
        if unsafe { CFGetTypeID(val) != CFDictionaryGetTypeID() } {
            return None;
        }
        let iface_ref = unsafe { CFDictionaryGetValue(val, iface_key.0) };
        let iface = read_cf_string(iface_ref)?;
        is_physical_non_tunnel_name(&iface).then_some(iface)
    };

    if let Some(primary) = read_primary("State:/Network/Global/IPv4")
        .or_else(|| read_primary("State:/Network/Global/IPv6"))
    {
        return Some(primary);
    }

    // Fallback when Global PrimaryInterface is `utun*` (active VPN / Zastava NE) or missing:
    // inspect `State:/Network/Service/[^/]+/IPv4` entries that carry a `Router` and a physical
    // `InterfaceName`, ordered by `Setup:/Network/Global/IPv4` `ServiceOrder` (then `en0`, `en*`).
    let mut service_order: Vec<String> = Vec::new();
    if let (Some(setup_key), Some(order_key)) =
        (cf_str("Setup:/Network/Global/IPv4"), cf_str("ServiceOrder"))
    {
        let setup_val = unsafe { SCDynamicStoreCopyValue(store, setup_key.0) };
        if !setup_val.is_null() {
            let _setup_guard = CfGuard(setup_val);
            if unsafe { CFGetTypeID(setup_val) == CFDictionaryGetTypeID() } {
                let arr = unsafe { CFDictionaryGetValue(setup_val, order_key.0) };
                if !arr.is_null() && unsafe { CFGetTypeID(arr) == CFArrayGetTypeID() } {
                    let count = unsafe { CFArrayGetCount(arr) };
                    for idx in 0..count {
                        let elem = unsafe { CFArrayGetValueAtIndex(arr, idx) };
                        if let Some(id) = read_cf_string(elem) {
                            service_order.push(id);
                        }
                    }
                }
            }
        }
    }

    let pattern = cf_str("State:/Network/Service/[^/]+/IPv4")?;
    let keys = unsafe { SCDynamicStoreCopyKeyList(store, pattern.0) };
    if keys.is_null() {
        return None;
    }
    let _keys_guard = CfGuard(keys);
    if unsafe { CFGetTypeID(keys) != CFArrayGetTypeID() } {
        return None;
    }

    let svc_iface_key = cf_str("InterfaceName")?;
    let svc_router_key = cf_str("Router")?;
    let mut candidates: Vec<ServiceIpv4Candidate> = Vec::new();
    let count = unsafe { CFArrayGetCount(keys) };
    for idx in 0..count {
        let key_ref = unsafe { CFArrayGetValueAtIndex(keys, idx) };
        let Some(full_key) = read_cf_string(key_ref) else {
            continue;
        };
        let Some(service_id) = full_key
            .strip_prefix("State:/Network/Service/")
            .and_then(|rest| rest.strip_suffix("/IPv4"))
        else {
            continue;
        };
        let val = unsafe { SCDynamicStoreCopyValue(store, key_ref) };
        if val.is_null() {
            continue;
        }
        let _val_guard = CfGuard(val);
        if unsafe { CFGetTypeID(val) != CFDictionaryGetTypeID() } {
            continue;
        }
        let Some(iface_name) =
            read_cf_string(unsafe { CFDictionaryGetValue(val, svc_iface_key.0) })
        else {
            continue;
        };
        let has_router =
            read_cf_string(unsafe { CFDictionaryGetValue(val, svc_router_key.0) }).is_some();
        candidates.push(ServiceIpv4Candidate {
            service_id: service_id.to_string(),
            interface_name: iface_name,
            has_router,
        });
    }

    rank_service_ipv4_interface(None, &candidates, &service_order)
}

/// Detects the primary physical non-tunnel interface (`en0`, etc.).
/// On macOS, queries `SCDynamicStore` `State:/Network/Global/IPv4` `PrimaryInterface` first,
/// falls back to `State:/Network/Global/IPv6`, then `State:/Network/Service/*/IPv4` entries
/// with a `Router` (ordered by `ServiceOrder`), then UDP `connect("1.1.1.1:53")` + `getifaddrs`,
/// and finally scans `IFF_UP | IFF_RUNNING` non-tunnel interfaces with routable IPv4 addresses.
pub fn detect_primary_physical_interface() -> Option<String> {
    #[cfg(target_os = "macos")]
    if let Some(iface) = sc_dynamic_store_primary_interface() {
        return Some(iface);
    }
    #[cfg(not(unix))]
    {
        None
    }
    #[cfg(unix)]
    {
        let local_ip: Option<IpAddr> =
            std::net::UdpSocket::bind("0.0.0.0:0")
                .ok()
                .and_then(|sock| {
                    sock.connect("1.1.1.1:53").ok()?;
                    sock.local_addr().ok().map(|a| a.ip())
                });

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
        let mut v4_candidates: Vec<(String, Ipv4Addr)> = Vec::new();
        let mut cur = ifap;
        while !cur.is_null() {
            let ifa = unsafe { &*cur };
            cur = ifa.ifa_next;
            if ifa.ifa_addr.is_null() || ifa.ifa_name.is_null() {
                continue;
            }
            let flags = ifa.ifa_flags;
            let up_running =
                (flags & (libc::IFF_UP as u32)) != 0 && (flags & (libc::IFF_RUNNING as u32)) != 0;
            let loopback = (flags & (libc::IFF_LOOPBACK as u32)) != 0;
            if !up_running || loopback {
                continue;
            }
            let name = unsafe { std::ffi::CStr::from_ptr(ifa.ifa_name) }
                .to_string_lossy()
                .into_owned();
            if !is_physical_non_tunnel_name(&name) {
                continue;
            }
            let family = unsafe { (*ifa.ifa_addr).sa_family } as i32;
            let addr_ip = match family {
                libc::AF_INET => {
                    let sin = unsafe { &*(ifa.ifa_addr as *const libc::sockaddr_in) };
                    let v4 = Ipv4Addr::from(u32::from_be(sin.sin_addr.s_addr));
                    v4_candidates.push((name.clone(), v4));
                    Some(IpAddr::V4(v4))
                }
                libc::AF_INET6 => {
                    let sin6 = unsafe { &*(ifa.ifa_addr as *const libc::sockaddr_in6) };
                    Some(IpAddr::V6(Ipv6Addr::from(sin6.sin6_addr.s6_addr)))
                }
                _ => None,
            };
            if local_ip.is_some() && addr_ip == local_ip {
                return Some(name);
            }
        }
        rank_getifaddrs_ipv4_interface(&v4_candidates)
    }
}

#[cfg(all(test, unix))]
#[path = "primary_iface_tests.rs"]
mod tests;
