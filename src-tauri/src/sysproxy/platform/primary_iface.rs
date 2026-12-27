#[cfg(unix)]
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

#[cfg(unix)]
fn is_physical_non_tunnel_name(name: &str) -> bool {
    let lower = name.trim().to_ascii_lowercase();
    !lower.is_empty()
        && !lower.starts_with("utun")
        && !lower.starts_with("tun")
        && !lower.starts_with("ppp")
        && !lower.starts_with("ipsec")
        && !lower.starts_with("lo")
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
        fn CFGetTypeID(cf: *const c_void) -> c_ulong;
        fn CFDictionaryGetTypeID() -> c_ulong;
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
        if iface_ref.is_null() || unsafe { CFGetTypeID(iface_ref) != CFStringGetTypeID() } {
            return None;
        }
        let mut buf = [0 as c_char; 128];
        let ok = unsafe {
            CFStringGetCString(
                iface_ref,
                buf.as_mut_ptr(),
                buf.len() as c_long,
                K_CF_STRING_ENCODING_UTF8,
            )
        };
        if ok == 0 {
            return None;
        }
        let iface = unsafe { CStr::from_ptr(buf.as_ptr()) }
            .to_string_lossy()
            .trim()
            .to_string();
        is_physical_non_tunnel_name(&iface).then_some(iface)
    };

    read_primary("State:/Network/Global/IPv4")
        .or_else(|| read_primary("State:/Network/Global/IPv6"))
}

/// Detects the primary physical non-tunnel interface (`en0`, etc.).
/// On macOS, queries `SCDynamicStore` `State:/Network/Global/IPv4` `PrimaryInterface` first,
/// falls back to `State:/Network/Global/IPv6` (for IPv6-only cellular/hotspot networks),
/// and finally falls back to UDP `connect("1.1.1.1:53")` + `getifaddrs`.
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
        let sock = std::net::UdpSocket::bind("0.0.0.0:0").ok()?;
        sock.connect("1.1.1.1:53").ok()?;
        let local_ip = sock.local_addr().ok()?.ip();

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
            if addr_ip == Some(local_ip) {
                return Some(name);
            }
        }
        None
    }
}
