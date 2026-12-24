//! Watchdog, status decoration, and CIDR exclusion helpers for [`super::macos_ne_backend`].

use std::net::IpAddr;
#[cfg(unix)]
use std::net::{Ipv4Addr, Ipv6Addr};
use std::sync::Mutex;
use std::time::{Duration, Instant};

use super::backend::{
    TunnelActiveBackend, TunnelBackend, TunnelConfig, TunnelError, TunnelLifecycleState,
    TunnelStatus, TunnelStatusCallback,
};
use super::macos_ne_ipc::{MacOsNeController, NeControlResponse};
use super::sidecar::MihomoSidecarManager;

const DNS_LOOKUP_TIMEOUT: Duration = Duration::from_secs(2);

#[derive(Debug, Default, Clone)]
pub(super) struct NeActiveState {
    pub active: bool,
    pub utun_interface: Option<String>,
    pub fallback_notice: Option<String>,
    pub last_watchdog_check: Option<Instant>,
}

pub(super) fn set_ne_fallback(ne_state: &Mutex<NeActiveState>, reason: impl Into<String>) {
    let mut g = ne_state.lock().unwrap_or_else(|e| e.into_inner());
    g.active = false;
    g.utun_interface = None;
    g.fallback_notice = Some(reason.into());
    g.last_watchdog_check = None;
}

pub(super) fn decorate_status_with(
    ne_state: &Mutex<NeActiveState>,
    mut st: TunnelStatus,
) -> TunnelStatus {
    let mut g = ne_state.lock().unwrap_or_else(|e| e.into_inner());
    if st.state != TunnelLifecycleState::Running {
        g.active = false;
        g.utun_interface = None;
        if st.state == TunnelLifecycleState::Stopped {
            g.fallback_notice = None;
        }
        return st;
    }
    if g.active {
        st.active_backend = TunnelActiveBackend::TunGated;
        st.tun_elevated = true;
    } else {
        st.active_backend = TunnelActiveBackend::MixedPortSidecar;
        st.tun_elevated = false;
        if st.last_error.is_none() {
            st.last_error = g.fallback_notice.clone();
        }
    }
    st
}

pub(super) async fn check_ne_watchdog_healthy(
    inner: &MihomoSidecarManager,
    controller: &dyn MacOsNeController,
    ne_state: &Mutex<NeActiveState>,
    status_callback: &Mutex<Option<TunnelStatusCallback>>,
) -> Result<TunnelStatus, TunnelError> {
    let st = inner.status().await?;
    if st.state != TunnelLifecycleState::Running {
        let was_active = {
            let mut g = ne_state.lock().unwrap_or_else(|e| e.into_inner());
            let prev = g.active;
            g.active = false;
            g.utun_interface = None;
            g.fallback_notice = None;
            g.last_watchdog_check = None;
            prev
        };
        if was_active {
            let _ = controller.stop_ne().await;
        }
        return Ok(decorate_status_with(ne_state, st));
    }
    if !ne_state.lock().unwrap_or_else(|e| e.into_inner()).active {
        return Ok(decorate_status_with(ne_state, st));
    }
    let ne_ok = match controller.status_ne().await {
        Ok(NeControlResponse::Status {
            running: true,
            utun_interface,
            ..
        }) => {
            if let Some(iface) = utun_interface {
                ne_state
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .utun_interface = Some(iface);
            }
            true
        }
        Ok(NeControlResponse::Status {
            approval_required: true,
            ..
        })
        | Ok(NeControlResponse::ApprovalRequired { .. }) => {
            set_ne_fallback(
                ne_state,
                "Системное расширение macOS требует одобрения в System Settings -> Privacy & Security; активен локальный шлюз",
            );
            false
        }
        Ok(_) | Err(_) => {
            set_ne_fallback(
                ne_state,
                "Системное расширение macOS остановлено; туннель продолжает работу через локальный шлюз",
            );
            false
        }
    };
    let decorated = decorate_status_with(ne_state, st);
    if !ne_ok
        && let Some(cb) = status_callback
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .as_ref()
            .cloned()
    {
        cb(decorated.clone());
    }
    Ok(decorated)
}

/// Builds non-looping excluded CIDRs for macOS `NEPacketTunnelProvider` (loopback, RFC1918,
/// link-local, CGNAT, explicit bypass/upstream proxy IPs, and resolved node IPs).
pub fn build_ne_excluded_cidrs(cfg: &TunnelConfig) -> Vec<String> {
    build_ne_excluded_cidrs_with_resolved(cfg, &[])
}

/// Extends [`build_ne_excluded_cidrs`] with asynchronously resolved proxy server IPs.
pub fn build_ne_excluded_cidrs_with_resolved(
    cfg: &TunnelConfig,
    resolved_ips: &[IpAddr],
) -> Vec<String> {
    let mut cidrs = vec![
        "127.0.0.0/8".into(),
        "10.0.0.0/8".into(),
        "172.16.0.0/12".into(),
        "192.168.0.0/16".into(),
        "169.254.0.0/16".into(),
        "100.64.0.0/10".into(),
        "::1/128".into(),
        "fc00::/7".into(),
        "fe80::/10".into(),
    ];
    let push_ip = |cidrs: &mut Vec<String>, ip: IpAddr| {
        if !ip.is_loopback() && !ip.is_unspecified() {
            let cidr = match ip {
                IpAddr::V4(v4) => format!("{v4}/32"),
                IpAddr::V6(v6) => format!("{v6}/128"),
            };
            if !cidrs.contains(&cidr) {
                cidrs.push(cidr);
            }
        }
    };
    let extra_ips = cfg
        .nodes
        .iter()
        .map(|n| n.server.as_str())
        .chain(cfg.bypass_ips.iter().map(String::as_str));
    for raw_host in extra_ips {
        let raw = raw_host
            .trim()
            .trim_start_matches('[')
            .trim_end_matches(']');
        if let Ok(ip) = raw.parse::<IpAddr>() {
            push_ip(&mut cidrs, ip);
        }
    }
    for &ip in resolved_ips {
        push_ip(&mut cidrs, ip);
    }
    cidrs
}

/// Resolves domain-based `cfg.nodes[i].server` hostnames via `tokio::net::lookup_host` within
/// a tight 2s budget (non-fatal fallback if offline).
pub(super) async fn resolve_node_server_ips(cfg: &TunnelConfig) -> Vec<IpAddr> {
    let mut targets: Vec<(String, u16)> = Vec::new();
    for node in &cfg.nodes {
        let host = node
            .server
            .trim()
            .trim_start_matches('[')
            .trim_end_matches(']');
        if host.is_empty() || host.parse::<IpAddr>().is_ok() {
            continue;
        }
        let port = if node.port == 0 { 443 } else { node.port };
        if !targets
            .iter()
            .any(|(h, p)| h.eq_ignore_ascii_case(host) && *p == port)
        {
            targets.push((host.to_string(), port));
        }
    }
    if targets.is_empty() {
        return Vec::new();
    }
    let mut join_set = tokio::task::JoinSet::new();
    for (host, port) in targets {
        join_set.spawn(async move {
            tokio::time::timeout(DNS_LOOKUP_TIMEOUT, tokio::net::lookup_host((host, port)))
                .await
                .ok()
                .and_then(Result::ok)
                .map(|addrs| addrs.map(|a| a.ip()).collect::<Vec<_>>())
                .unwrap_or_default()
        });
    }
    let mut out = Vec::new();
    let deadline = tokio::time::sleep(DNS_LOOKUP_TIMEOUT);
    tokio::pin!(deadline);
    loop {
        tokio::select! {
            _ = &mut deadline => break,
            res = join_set.join_next() => {
                let Some(joined) = res else { break; };
                if let Ok(ips) = joined {
                    for ip in ips {
                        if !ip.is_loopback() && !ip.is_unspecified() && !out.contains(&ip) {
                            out.push(ip);
                        }
                    }
                }
            }
        }
    }
    out
}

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

    let state_key = cf_str("State:/Network/Global/IPv4")?;
    let val = unsafe { SCDynamicStoreCopyValue(store, state_key.0) };
    if val.is_null() {
        return None;
    }
    let _val_guard = CfGuard(val);
    if unsafe { CFGetTypeID(val) != CFDictionaryGetTypeID() } {
        return None;
    }

    let iface_key = cf_str("PrimaryInterface")?;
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
}

/// Detects the primary physical non-tunnel interface (`en0`, etc.).
/// On macOS, queries `SCDynamicStore` `State:/Network/Global/IPv4` `PrimaryInterface` first
/// (immune to NetworkExtension `utun` default routes) and falls back to UDP `connect("1.1.1.1:53")`
/// + `getifaddrs`.
pub(super) fn detect_primary_physical_interface() -> Option<String> {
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

pub(super) fn sanitize_ne_fallback_message(raw: &str) -> String {
    let lower = raw.to_ascii_lowercase();
    if lower.contains("privacy & security") || lower.contains("system settings") {
        if raw.contains("SIGKILL")
            || raw.contains("zastava-ne-host")
            || lower.contains("dlopen")
            || lower.contains("exit signal")
        {
            return "Системное расширение macOS требует одобрения в System Settings -> Privacy & Security; используется локальный шлюз".to_string();
        }
        return raw.trim().to_string();
    }
    if lower.contains("approval") || lower.contains("authorization") || lower.contains("permission")
    {
        return "Системное расширение macOS требует одобрения в System Settings -> Privacy & Security; используется локальный шлюз".to_string();
    }
    if lower.contains("sigkill")
        || lower.contains("exit signal")
        || lower.contains("zastava-ne-host")
        || lower.contains("dlopen")
        || lower.contains("dlsym")
        || lower.contains("library not loaded")
        || lower.contains("not found")
        || lower.contains("unavailable")
    {
        return "Системное расширение macOS временно недоступно; используется локальный шлюз"
            .to_string();
    }
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        "Системное расширение macOS не активировалось; используется локальный шлюз".to_string()
    } else {
        trimmed.to_string()
    }
}
