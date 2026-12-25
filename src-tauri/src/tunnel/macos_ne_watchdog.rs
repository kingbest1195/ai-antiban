//! Watchdog, status decoration, and CIDR exclusion helpers for [`super::macos_ne_backend`].

use std::net::IpAddr;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use tokio::task::JoinHandle;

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

/// Detects the primary physical non-tunnel interface (`en0`, etc.).
pub(super) fn detect_primary_physical_interface() -> Option<String> {
    crate::sysproxy::platform::detect_primary_physical_interface()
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

pub(super) fn detect_competing_third_party_vpn() -> Option<String> {
    #[cfg(target_os = "macos")]
    {
        if !crate::sysproxy::os_effects_enabled() {
            return None;
        }
        let (names, temp_dns) = crate::proxy::coverage::detect_macos_vpn_state(
            &crate::sysproxy::platform::RealPlatform,
        );
        let non_zastava_utun =
            crate::sysproxy::platform::detect_non_zastava_utun_default_route(None);
        crate::sysproxy::platform::classify_full_vpn_third_party_conflict(
            &names,
            temp_dns,
            non_zastava_utun.as_deref(),
        )
    }
    #[cfg(not(target_os = "macos"))]
    {
        None
    }
}

pub(super) async fn format_ne_error_fallback(
    code: &str,
    message: &str,
    probe: &Arc<dyn Fn() -> Option<String> + Send + Sync>,
) -> String {
    if code == "tunnel_start_failed" {
        let probe_fn = Arc::clone(probe);
        let active_vpn = tokio::time::timeout(
            Duration::from_millis(800),
            tokio::task::spawn_blocking(move || probe_fn()),
        )
        .await
        .ok()
        .and_then(Result::ok)
        .flatten()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty());
        if let Some(vpn_name) = active_vpn {
            return format!("THIRD_PARTY_VPN_BLOCKING:{vpn_name}");
        }
    }
    sanitize_ne_fallback_message(message)
}

pub(super) fn spawn_ne_watchdog_task(
    inner: Arc<MihomoSidecarManager>,
    controller: Arc<dyn MacOsNeController>,
    ne_state: Arc<Mutex<NeActiveState>>,
    status_callback: Arc<Mutex<Option<TunnelStatusCallback>>>,
    interval: Duration,
) -> JoinHandle<()> {
    tokio::spawn(async move {
        loop {
            tokio::time::sleep(interval).await;
            if !ne_state.lock().unwrap_or_else(|e| e.into_inner()).active {
                break;
            }
            let Ok(st) =
                check_ne_watchdog_healthy(&inner, controller.as_ref(), &ne_state, &status_callback)
                    .await
            else {
                break;
            };
            if st.state != TunnelLifecycleState::Running || !st.tun_elevated {
                break;
            }
        }
    })
}
