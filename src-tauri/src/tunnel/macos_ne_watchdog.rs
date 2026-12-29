//! Watchdog, status decoration, and CIDR exclusion helpers for [`super::macos_ne_backend`].

use std::net::IpAddr;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use tokio::task::JoinHandle;

use super::backend::{
    TunnelActiveBackend, TunnelBackend, TunnelConfig, TunnelError, TunnelLifecycleState,
    TunnelStatus, TunnelStatusCallback,
};
use super::macos_ne_ipc::{MacOsNeController, NeControlResponse};
use super::os_bypass_presets::OS_DIRECT_CIDRS;
use super::sidecar::MihomoSidecarManager;

const DNS_LOOKUP_TIMEOUT: Duration = Duration::from_secs(2);
static THIRD_PARTY_VPN_CACHE_EPOCH: AtomicU64 = AtomicU64::new(0);

pub fn third_party_vpn_conflict_cache_epoch() -> u64 {
    THIRD_PARTY_VPN_CACHE_EPOCH.load(Ordering::Acquire)
}

pub fn invalidate_third_party_vpn_conflict_cache() {
    THIRD_PARTY_VPN_CACHE_EPOCH.fetch_add(1, Ordering::AcqRel);
}

#[derive(Debug, Default, Clone)]
pub(super) struct NeActiveState {
    pub active: bool,
    pub utun_interface: Option<String>,
    pub fallback_notice: Option<String>,
    pub last_watchdog_check: Option<Instant>,
    pub last_excluded_cidrs: Vec<String>,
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
    let mut cidrs: Vec<String> = OS_DIRECT_CIDRS.iter().map(|&s| s.to_string()).collect();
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
    if lower.contains("code signature") || lower.contains("signature invalid") {
        return "Системное расширение macOS не прошло проверку подписи — используется локальный шлюз для ИИ. Переустановите приложение из официального релиза или перезагрузите Mac.".to_string();
    }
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

/// Detects a competing macOS VPN that is actually active (`Connected` in `scutil --nc list` or
/// owning a non-Zastava `utun*` default route). Never reports phantom `networksetup` services
/// whose device is empty and absent from `scutil --nc list`.
pub fn detect_active_competing_macos_vpn(_exclude_utun: Option<&str>) -> Option<String> {
    #[cfg(target_os = "macos")]
    {
        use crate::sysproxy::platform::Platform;

        if !crate::sysproxy::os_effects_enabled() {
            return None;
        }
        let non_zastava_utun =
            crate::sysproxy::platform::detect_non_zastava_utun_default_route(_exclude_utun);
        let nc_res = crate::sysproxy::platform::RealPlatform.vpn_connections();
        let connected_names: Vec<String> = match nc_res {
            Ok(conns) => conns
                .into_iter()
                .filter(|c| c.connected)
                .map(|c| c.name)
                .collect(),
            Err(_) => {
                return non_zastava_utun.map(|u| format!("сторонний VPN ({u})"));
            }
        };
        crate::sysproxy::platform::classify_full_vpn_third_party_conflict(
            &connected_names,
            false,
            non_zastava_utun.as_deref(),
        )
    }
    #[cfg(not(target_os = "macos"))]
    {
        None
    }
}

pub(super) fn detect_competing_third_party_vpn() -> Option<String> {
    detect_active_competing_macos_vpn(None)
}

fn is_real_non_vpn_ne_error(message: &str) -> bool {
    let lower = message.to_ascii_lowercase();
    lower.contains("code signature")
        || lower.contains("signature invalid")
        || lower.contains("approval")
        || lower.contains("authorization")
        || lower.contains("permission")
        || lower.contains("privacy & security")
        || lower.contains("503")
}

pub(super) fn is_code_signature_or_approval_ne_error(code: &str, message: &str) -> bool {
    code == "sysext_activation_failed" || is_real_non_vpn_ne_error(message)
}

pub(super) fn format_unstopped_vpn_ondemand_notice(unstopped_vpns: &[String]) -> Option<String> {
    let name = unstopped_vpns
        .iter()
        .map(|s| s.trim())
        .find(|s| !s.is_empty())?;
    Some(format!(
        "Активен {name} с автозапуском (On-Demand) — отключите «Подключаться по требованию» в Настройках macOS → VPN."
    ))
}

pub(super) async fn format_ne_error_fallback(
    code: &str,
    message: &str,
    probe: &Arc<dyn Fn() -> Option<String> + Send + Sync>,
) -> String {
    if code == "tunnel_start_failed" && !is_real_non_vpn_ne_error(message) {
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
    if code == "sysext_activation_failed" {
        let lower = message.to_ascii_lowercase();
        let is_approval = lower.contains("approval")
            || lower.contains("authorization")
            || lower.contains("permission")
            || lower.contains("privacy & security");
        if !is_approval {
            return "Системное расширение macOS не прошло проверку подписи — используется локальный шлюз для ИИ. Переустановите приложение из официального релиза или перезагрузите Mac.".to_string();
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

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn sysext_activation_and_code_signature_errors_localize_to_russian() {
        let expected = "Системное расширение macOS не прошло проверку подписи — используется локальный шлюз для ИИ. Переустановите приложение из официального релиза или перезагрузите Mac.";
        assert_eq!(
            sanitize_ne_fallback_message(
                "The operation couldn't be completed. code signature invalid"
            ),
            expected
        );
        let probe: Arc<dyn Fn() -> Option<String> + Send + Sync> = Arc::new(|| None);
        assert_eq!(
            format_ne_error_fallback(
                "sysext_activation_failed",
                "Unknown activation error",
                &probe
            )
            .await,
            expected
        );
        assert_eq!(
            format_ne_error_fallback("other_code", "Signature invalid in bundle", &probe).await,
            expected
        );
        let approval = format_ne_error_fallback(
            "sysext_activation_failed",
            "User approval required in Privacy & Security",
            &probe,
        )
        .await;
        assert!(approval.contains("Privacy & Security"), "got: {approval}");
    }

    #[tokio::test]
    async fn format_ne_error_fallback_never_masks_code_signature_approval_or_503() {
        let vpn_probe: Arc<dyn Fn() -> Option<String> + Send + Sync> =
            Arc::new(|| Some("V2BOX Pro".to_string()));
        for msg in [
            "The operation couldn't be completed. code signature invalid",
            "User approval required in System Settings -> Privacy & Security",
            "Upstream returned HTTP 503 Service Unavailable",
        ] {
            let out = format_ne_error_fallback("tunnel_start_failed", msg, &vpn_probe).await;
            assert!(
                !out.starts_with("THIRD_PARTY_VPN_BLOCKING:"),
                "must not mask real error {msg:?} with competing VPN banner, got {out:?}"
            );
        }
    }

    #[test]
    fn unstopped_vpn_ondemand_notice_and_error_masking_guard() {
        assert_eq!(format_unstopped_vpn_ondemand_notice(&[]), None);
        assert_eq!(
            format_unstopped_vpn_ondemand_notice(&["V2BOX Pro".to_string()]).as_deref(),
            Some(
                "Активен V2BOX Pro с автозапуском (On-Demand) — отключите «Подключаться по требованию» в Настройках macOS → VPN."
            )
        );
        assert!(is_code_signature_or_approval_ne_error(
            "sysext_activation_failed",
            "Activation failed"
        ));
        assert!(is_code_signature_or_approval_ne_error(
            "tunnel_start_failed",
            "code signature invalid"
        ));
        assert!(is_code_signature_or_approval_ne_error(
            "tunnel_start_failed",
            "User approval required"
        ));
        assert!(!is_code_signature_or_approval_ne_error(
            "tunnel_start_failed",
            "NEPacketTunnelProvider timed out"
        ));
    }
}
