//! Watchdog, status decoration, and CIDR exclusion helpers for [`super::macos_ne_backend`].

use std::sync::Mutex;
use std::time::Instant;

use super::backend::{
    TunnelActiveBackend, TunnelBackend, TunnelConfig, TunnelError, TunnelLifecycleState,
    TunnelStatus, TunnelStatusCallback,
};
use super::macos_ne_ipc::{MacOsNeController, NeControlResponse};
use super::sidecar::MihomoSidecarManager;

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
/// link-local, CGNAT, and explicit non-loopback upstream proxy server IP literals).
pub fn build_ne_excluded_cidrs(cfg: &TunnelConfig) -> Vec<String> {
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
        if let Ok(ip) = raw.parse::<std::net::IpAddr>()
            && !ip.is_loopback()
            && !ip.is_unspecified()
        {
            let cidr = match ip {
                std::net::IpAddr::V4(v4) => format!("{v4}/32"),
                std::net::IpAddr::V6(v6) => format!("{v6}/128"),
            };
            if !cidrs.contains(&cidr) {
                cidrs.push(cidr);
            }
        }
    }
    cidrs
}
