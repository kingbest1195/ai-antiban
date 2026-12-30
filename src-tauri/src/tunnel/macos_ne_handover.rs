#[cfg(target_os = "macos")]
use std::time::{Duration, Instant};

use super::super::backend::{
    TunnelBackend, TunnelCapabilities, TunnelConfig, TunnelError, TunnelFuture, TunnelStatus,
    TunnelStatusCallback,
};
#[cfg(target_os = "macos")]
use super::super::macos_ne_watchdog::invalidate_third_party_vpn_conflict_cache;
use super::AppleNeTunnelBackend;

/// Pure filter returning connected third-party macOS VPN names from `scutil --nc list`,
/// excluding Zastava's own service names (case-insensitive) and deduplicating in order.
pub fn select_competing_connected_vpns(
    conns: &[crate::sysproxy::platform::VpnConnection],
) -> Vec<String> {
    let mut out = Vec::new();
    for conn in conns {
        if !conn.connected {
            continue;
        }
        let name = conn.name.trim();
        let lower = name.to_ascii_lowercase();
        if name.is_empty()
            || lower == "zastava"
            || lower.starts_with("zastava ")
            || lower.starts_with("io.zastava.")
        {
            continue;
        }
        if !out
            .iter()
            .any(|existing: &String| existing.eq_ignore_ascii_case(name))
        {
            out.push(name.to_string());
        }
    }
    out
}

pub(super) async fn disconnect_competing_vpns_if_needed(should_disconnect: bool) -> Vec<String> {
    if !should_disconnect {
        return Vec::new();
    }
    #[cfg(target_os = "macos")]
    {
        disconnect_competing_macos_vpns().await
    }
    #[cfg(not(target_os = "macos"))]
    {
        Vec::new()
    }
}

#[cfg(target_os = "macos")]
pub(super) async fn disconnect_competing_macos_vpns() -> Vec<String> {
    use crate::sysproxy::platform::{Platform, RealPlatform, invalidate_temp_dns_cache};

    if !crate::sysproxy::os_effects_enabled() {
        return Vec::new();
    }
    tokio::task::spawn_blocking(|| {
        invalidate_temp_dns_cache();
        let Ok(conns) = RealPlatform.vpn_connections() else {
            return Vec::new();
        };
        let targets = select_competing_connected_vpns(&conns);
        if targets.is_empty() {
            return Vec::new();
        }
        for name in &targets {
            crate::diagnostics::record(
                "tunnel:ne",
                &format!("Auto-disconnecting competing macOS VPN before FullVpnExceptRu start: {name}"),
            );
            let status = crate::sysproxy::platform::run_command_with_timeout(
                "scutil",
                &["--nc", "stop", name],
                None,
                Duration::from_secs(3),
                "scutil_nc_stop",
            );
            match status {
                Ok((true, _, _, _)) => {}
                Ok((false, code, _, stderr)) => {
                    crate::diagnostics::record(
                        "tunnel:ne",
                        &format!(
                            "scutil --nc stop {name} returned non-zero (code={code:?}): {}",
                            stderr.trim()
                        ),
                    );
                }
                Err(err) => {
                    crate::diagnostics::record(
                        "tunnel:ne",
                        &format!("scutil --nc stop {name} failed: {err:?}"),
                    );
                }
            }
        }
        let poll_deadline = Instant::now() + Duration::from_millis(800);
        let mut all_stopped = false;
        let mut unstopped = targets.clone();
        loop {
            let rem = poll_deadline.saturating_duration_since(Instant::now());
            if rem.is_zero() {
                break;
            }
            std::thread::sleep(rem.min(Duration::from_millis(100)));
            invalidate_temp_dns_cache();
            match RealPlatform.vpn_connections() {
                Ok(fresh) => {
                    let remaining = select_competing_connected_vpns(&fresh);
                    unstopped = targets
                        .iter()
                        .filter(|t| remaining.iter().any(|r| r.eq_ignore_ascii_case(t)))
                        .cloned()
                        .collect();
                    if unstopped.is_empty() {
                        all_stopped = true;
                        break;
                    }
                }
                Err(_) => break,
            }
        }
        invalidate_third_party_vpn_conflict_cache();
        crate::diagnostics::record(
            "tunnel:ne",
            &format!(
                "Competing macOS VPN auto-disconnect finished: targets={:?} all_stopped={all_stopped} unstopped={:?}",
                targets, unstopped
            ),
        );
        if all_stopped {
            Vec::new()
        } else {
            unstopped
        }
    })
    .await
    .unwrap_or_default()
}

impl TunnelBackend for AppleNeTunnelBackend {
    fn capabilities(&self) -> TunnelCapabilities {
        (self.gate_probe)()
    }
    fn start<'a>(&'a self, cfg: &'a TunnelConfig) -> TunnelFuture<'a, Result<(), TunnelError>> {
        Box::pin(self.start_impl(cfg))
    }
    fn reload<'a>(&'a self, cfg: &'a TunnelConfig) -> TunnelFuture<'a, Result<(), TunnelError>> {
        Box::pin(self.reload_impl(cfg))
    }
    fn reset_connections<'a>(
        &'a self,
        hosts: &'a [String],
    ) -> TunnelFuture<'a, Result<usize, TunnelError>> {
        Box::pin(self.inner.reset_connections(hosts))
    }
    fn stop<'a>(&'a self) -> TunnelFuture<'a, Result<(), TunnelError>> {
        Box::pin(self.stop_impl())
    }
    fn stop_keeping_fail_closed<'a>(
        &'a self,
        reason: &'a str,
    ) -> TunnelFuture<'a, Result<(), TunnelError>> {
        Box::pin(self.stop_keeping_fail_closed_impl(reason))
    }
    fn status<'a>(&'a self) -> TunnelFuture<'a, Result<TunnelStatus, TunnelError>> {
        Box::pin(self.status_impl())
    }
    fn select_node<'a>(
        &'a self,
        group: &'a str,
        node: &'a str,
    ) -> TunnelFuture<'a, Result<(), TunnelError>> {
        Box::pin(async move {
            self.inner.select_node(group, node).await?;
            if self.is_ne_active() {
                let _ = self.ensure_watchdog_healthy().await;
            }
            Ok(())
        })
    }
    fn test_node_delay<'a>(
        &'a self,
        node: &'a str,
        timeout_ms: u32,
    ) -> TunnelFuture<'a, Result<u32, TunnelError>> {
        Box::pin(self.inner.test_node_delay(node, timeout_ms))
    }
    fn active_utun_interface(&self) -> Option<String> {
        self.ne_utun_interface()
    }
    fn set_status_callback(&self, callback: TunnelStatusCallback) {
        AppleNeTunnelBackend::set_status_callback(self, callback);
    }
}

impl Drop for AppleNeTunnelBackend {
    fn drop(&mut self) {
        self.abort_ne_watchdog();
    }
}

impl AppleNeTunnelBackend {
    pub(super) fn emit_status(&self, status: TunnelStatus) {
        if let Some(cb) = self
            .status_callback
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .as_ref()
            .cloned()
        {
            cb(status);
        }
    }

    pub(super) fn resolve_primary_interface(
        &self,
        explicit: Option<String>,
        fallback_cache: bool,
    ) -> Option<String> {
        let live = explicit.or_else(|| (self.primary_iface_probe)());
        let mut cache = self
            .primary_iface_cache
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        if let Some(iface) = live {
            *cache = Some(iface.clone());
            return Some(iface);
        }
        if fallback_cache { cache.clone() } else { None }
    }

    pub(super) async fn ensure_primary_interface_before_ne_start(
        &self,
        sidecar_cfg: &mut TunnelConfig,
    ) {
        if cfg!(target_os = "macos")
            && sidecar_cfg.primary_interface.is_none()
            && let Some(iface) = self.resolve_primary_interface(None, false)
        {
            crate::diagnostics::record(
                "tunnel:ne",
                &format!("Re-resolved primary interface {iface} after handover; reloading mihomo"),
            );
            sidecar_cfg.primary_interface = Some(iface);
            let _ = self.inner.reload(sidecar_cfg).await;
        }
    }
}
