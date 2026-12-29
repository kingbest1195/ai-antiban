//! `AppleNeTunnelBackend`: Stage 3 macOS NetworkExtension (`NEPacketTunnelProvider`)
//! backend implementing [`TunnelBackend`] with strict MIT/GPLv3 process isolation:
//! `mihomo` runs exclusively as an unprivileged loopback sidecar (`127.0.0.1:<mixed_port>`)
//! verified by uncached SHA-256, while packet routing is delegated to the signed Swift
//! System Extension over authenticated Unix-socket IPC (`macos_ne_ipc`), with graceful
//! fallback to `MixedPortSidecar` / `PacCompat` before Apple Developer ID approval.

use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use tokio::task::JoinHandle;

use super::backend::{
    TunnelBackend, TunnelCapabilities, TunnelConfig, TunnelDnsJournalPort, TunnelError,
    TunnelFuture, TunnelLifecycleState, TunnelStatus, TunnelStatusCallback,
};
use super::integrity::EMBEDDED_MIHOMO_SHA256;
use super::macos_ne_ipc::{
    InProcessNeHostController, MacOsNeController, NeControlResponse, resolve_ne_host_dylib_path,
};
use super::macos_ne_routes::{
    build_ne_start_params, sync_ne_routes_on_reload, tunnel_mode_wire_name,
};
use super::macos_ne_watchdog::{
    NeActiveState, check_ne_watchdog_healthy, decorate_status_with,
    detect_competing_third_party_vpn, detect_primary_physical_interface, format_ne_error_fallback,
    format_unstopped_vpn_ondemand_notice, is_code_signature_or_approval_ne_error,
    resolve_node_server_ips, sanitize_ne_fallback_message, set_ne_fallback, spawn_ne_watchdog_task,
};
pub use super::macos_ne_watchdog::{
    build_ne_excluded_cidrs, build_ne_excluded_cidrs_with_resolved,
    detect_active_competing_macos_vpn, invalidate_third_party_vpn_conflict_cache,
    third_party_vpn_conflict_cache_epoch,
};
use super::macos_signing_gate::{macos_tun_capabilities_in_dir, resolve_macos_sidecar_path};
use super::sidecar::MihomoSidecarManager;
use crate::state::{CoreTunnelMode, CoreTunnelTransportMode};

const DEFAULT_READINESS_TIMEOUT: Duration = Duration::from_secs(5);
const DEFAULT_WATCHDOG_POLL_INTERVAL: Duration = Duration::from_secs(5);
const DEFAULT_NE_BG_WATCHDOG_INTERVAL: Duration = Duration::from_secs(3);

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

#[cfg(target_os = "macos")]
async fn disconnect_competing_macos_vpns() -> Vec<String> {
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

struct SuppressInnerStatusGuard<'a>(&'a AtomicBool);
impl<'a> SuppressInnerStatusGuard<'a> {
    fn arm(flag: &'a AtomicBool) -> Self {
        flag.store(true, Ordering::Release);
        Self(flag)
    }
}
impl Drop for SuppressInnerStatusGuard<'_> {
    fn drop(&mut self) {
        self.0.store(false, Ordering::Release);
    }
}

/// Stage 3 macOS [`TunnelBackend`] wrapping [`MihomoSidecarManager`] + [`MacOsNeController`].
pub struct AppleNeTunnelBackend {
    inner: Arc<MihomoSidecarManager>,
    controller: Arc<dyn MacOsNeController>,
    ne_host_dylib_path: Option<PathBuf>,
    gate_probe: Arc<dyn Fn() -> TunnelCapabilities + Send + Sync>,
    primary_iface_probe: Arc<dyn Fn() -> Option<String> + Send + Sync>,
    third_party_vpn_probe: Arc<dyn Fn() -> Option<String> + Send + Sync>,
    primary_iface_cache: Mutex<Option<String>>,
    ne_state: Arc<Mutex<NeActiveState>>,
    readiness_timeout: Duration,
    bg_watchdog_interval: Duration,
    watchdog_task: Mutex<Option<JoinHandle<()>>>,
    status_callback: Arc<Mutex<Option<TunnelStatusCallback>>>,
    suppress_inner_status: Arc<AtomicBool>,
}

impl AppleNeTunnelBackend {
    pub fn new(sidecar_dir: PathBuf, data_dir: PathBuf) -> Self {
        let binary_path = resolve_macos_sidecar_path(&sidecar_dir);
        let mut inner = MihomoSidecarManager::new(binary_path, data_dir);
        if let Some(sha) = EMBEDDED_MIHOMO_SHA256 {
            inner = inner.with_expected_sha256(sha);
        }
        let ne_host_dylib_path = Some(resolve_ne_host_dylib_path(&sidecar_dir));
        let controller = Arc::new(InProcessNeHostController::for_exe_dir(&sidecar_dir));
        let gate_dir = sidecar_dir;
        Self {
            inner: Arc::new(inner),
            controller,
            ne_host_dylib_path,
            gate_probe: Arc::new(move || macos_tun_capabilities_in_dir(&gate_dir)),
            primary_iface_probe: Arc::new(detect_primary_physical_interface),
            third_party_vpn_probe: Arc::new(detect_competing_third_party_vpn),
            primary_iface_cache: Mutex::new(None),
            ne_state: Arc::new(Mutex::new(NeActiveState::default())),
            readiness_timeout: DEFAULT_READINESS_TIMEOUT,
            bg_watchdog_interval: DEFAULT_NE_BG_WATCHDOG_INTERVAL,
            watchdog_task: Mutex::new(None),
            status_callback: Arc::new(Mutex::new(None)),
            suppress_inner_status: Arc::new(AtomicBool::new(false)),
        }
    }

    pub fn with_expected_sha256(mut self, sha256: impl Into<String>) -> Self {
        if let Some(inner) = Arc::get_mut(&mut self.inner) {
            inner.set_expected_sha256(sha256);
        }
        self
    }
    pub fn with_dns_journal(mut self, journal: Arc<dyn TunnelDnsJournalPort>) -> Self {
        if let Some(inner) = Arc::get_mut(&mut self.inner) {
            inner.set_dns_journal(journal);
        }
        self
    }
    pub fn with_poll_interval(mut self, interval: Duration) -> Self {
        if let Some(inner) = Arc::get_mut(&mut self.inner) {
            inner.set_poll_interval(interval);
        }
        self
    }
    pub fn with_watchdog_interval(mut self, interval: Duration) -> Self {
        self.bg_watchdog_interval = interval.max(Duration::from_millis(10));
        self
    }
    pub fn with_controller(mut self, controller: Arc<dyn MacOsNeController>) -> Self {
        self.controller = controller;
        self.ne_host_dylib_path = None;
        self
    }
    pub fn with_gate_probe(
        mut self,
        gate_probe: Arc<dyn Fn() -> TunnelCapabilities + Send + Sync>,
    ) -> Self {
        self.gate_probe = gate_probe;
        self
    }
    pub fn with_primary_interface_probe(
        mut self,
        probe: Arc<dyn Fn() -> Option<String> + Send + Sync>,
    ) -> Self {
        self.primary_iface_probe = probe;
        self
    }
    pub fn with_third_party_vpn_probe(
        mut self,
        probe: Arc<dyn Fn() -> Option<String> + Send + Sync>,
    ) -> Self {
        self.third_party_vpn_probe = probe;
        self
    }
    pub fn with_readiness_timeout(mut self, timeout: Duration) -> Self {
        self.readiness_timeout = timeout;
        if let Some(inner) = Arc::get_mut(&mut self.inner) {
            inner.set_readiness_timeout(timeout);
        }
        self
    }
    pub fn with_status_callback(self, callback: TunnelStatusCallback) -> Self {
        self.set_status_callback(callback);
        self
    }

    pub fn set_status_callback(&self, callback: TunnelStatusCallback) {
        *self
            .status_callback
            .lock()
            .unwrap_or_else(|e| e.into_inner()) = Some(Arc::clone(&callback));
        let ne_state = Arc::clone(&self.ne_state);
        let suppress = Arc::clone(&self.suppress_inner_status);
        self.inner.set_status_callback(Arc::new(move |st| {
            if suppress.load(Ordering::Acquire) && st.state == TunnelLifecycleState::Running {
                return;
            }
            callback(decorate_status_with(&ne_state, st))
        }));
    }

    pub fn ne_utun_interface(&self) -> Option<String> {
        self.ne_state
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .utun_interface
            .clone()
    }

    pub async fn reload_config(&self, cfg: &TunnelConfig) -> Result<(), TunnelError> {
        self.reload_impl(cfg).await
    }
    pub async fn reset_ai_connections(&self, hosts: &[String]) -> Result<usize, TunnelError> {
        self.inner.reset_connections(hosts).await
    }

    /// Verifies both the `mihomo` sidecar and the active macOS NetworkExtension. If the
    /// System Extension dropped unexpectedly while `mihomo` is still up, safely rolls back
    /// `tun_elevated` to `MixedPortSidecar` and notifies listeners without breaking connectivity.
    pub async fn ensure_watchdog_healthy(&self) -> Result<TunnelStatus, TunnelError> {
        check_ne_watchdog_healthy(
            &self.inner,
            self.controller.as_ref(),
            &self.ne_state,
            &self.status_callback,
        )
        .await
    }

    fn is_ne_active(&self) -> bool {
        self.ne_state
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .active
    }

    fn should_poll_ne_watchdog(&self) -> bool {
        let mut g = self.ne_state.lock().unwrap_or_else(|e| e.into_inner());
        if !g.active {
            return false;
        }
        let due = g
            .last_watchdog_check
            .is_none_or(|t| t.elapsed() >= DEFAULT_WATCHDOG_POLL_INTERVAL);
        if due {
            g.last_watchdog_check = Some(Instant::now());
        }
        due
    }

    fn abort_ne_watchdog(&self) {
        if let Some(handle) = self
            .watchdog_task
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .take()
        {
            handle.abort();
        }
    }

    fn spawn_ne_watchdog(&self) {
        self.abort_ne_watchdog();
        let handle = spawn_ne_watchdog_task(
            Arc::clone(&self.inner),
            Arc::clone(&self.controller),
            Arc::clone(&self.ne_state),
            Arc::clone(&self.status_callback),
            self.bg_watchdog_interval,
        );
        *self.watchdog_task.lock().unwrap_or_else(|e| e.into_inner()) = Some(handle);
    }

    fn clear_ne_state(&self) -> bool {
        self.abort_ne_watchdog();
        let mut g = self.ne_state.lock().unwrap_or_else(|e| e.into_inner());
        let was_active = g.active;
        g.active = false;
        g.utun_interface = None;
        g.fallback_notice = None;
        g.last_watchdog_check = None;
        g.last_excluded_cidrs.clear();
        was_active
    }

    fn mark_ne_active(&self, utun_interface: String, excluded_cidrs: Vec<String>) {
        {
            let mut g = self.ne_state.lock().unwrap_or_else(|e| e.into_inner());
            g.active = true;
            g.utun_interface = Some(utun_interface);
            g.fallback_notice = None;
            g.last_watchdog_check = Some(Instant::now());
            g.last_excluded_cidrs = excluded_cidrs;
        }
        self.spawn_ne_watchdog();
    }

    fn emit_status(&self, status: TunnelStatus) {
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

    fn resolve_primary_interface(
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

    async fn emit_current_status(&self) {
        if let Ok(st) = self.inner.status().await {
            self.emit_status(decorate_status_with(&self.ne_state, st));
        }
    }

    async fn start_ne_for_config(&self, cfg: &TunnelConfig) {
        #[cfg(target_os = "macos")]
        let unstopped_vpns: Vec<String> =
            if cfg.mode == CoreTunnelMode::FullVpnExceptRu && cfg.tun_enabled {
                disconnect_competing_macos_vpns().await
            } else {
                Vec::new()
            };
        #[cfg(not(target_os = "macos"))]
        let unstopped_vpns: Vec<String> = Vec::new();
        let resolved_ips = if cfg.mode == CoreTunnelMode::FullVpnExceptRu {
            resolve_node_server_ips(cfg).await
        } else {
            Vec::new()
        };
        let params = build_ne_start_params(cfg, &resolved_ips);
        let cidrs = params.excluded_cidrs.clone();
        match self.controller.start_ne(params).await {
            Ok(NeControlResponse::Started { utun_interface }) => {
                crate::diagnostics::record(
                    "tunnel:ne",
                    &format!(
                        "NE started on {utun_interface} (mode={})",
                        tunnel_mode_wire_name(cfg.mode)
                    ),
                );
                self.mark_ne_active(utun_interface, cidrs);
            }
            Ok(NeControlResponse::Status {
                running: true,
                utun_interface,
                ..
            }) => {
                let iface = utun_interface.unwrap_or_else(|| "utun".to_string());
                crate::diagnostics::record("tunnel:ne", &format!("NE already active on {iface}"));
                self.mark_ne_active(iface, cidrs);
            }
            Ok(NeControlResponse::ApprovalRequired { message }) => {
                crate::diagnostics::record(
                    "tunnel:ne",
                    &format!("NE approval required; fallback to MixedPortSidecar: {message}"),
                );
                set_ne_fallback(&self.ne_state, sanitize_ne_fallback_message(&message));
            }
            Ok(NeControlResponse::Error { code, message }) => {
                crate::diagnostics::record(
                    "tunnel:ne",
                    &format!("NE error ({code}); fallback to MixedPortSidecar: {message}"),
                );
                let fallback = if !is_code_signature_or_approval_ne_error(&code, &message)
                    && let Some(notice) = format_unstopped_vpn_ondemand_notice(&unstopped_vpns)
                {
                    crate::diagnostics::record("tunnel:ne", &notice);
                    notice
                } else {
                    format_ne_error_fallback(&code, &message, &self.third_party_vpn_probe).await
                };
                set_ne_fallback(&self.ne_state, fallback);
            }
            Ok(_) => {
                let fallback =
                    if let Some(notice) = format_unstopped_vpn_ondemand_notice(&unstopped_vpns) {
                        crate::diagnostics::record("tunnel:ne", &notice);
                        notice
                    } else {
                        crate::diagnostics::record(
                            "tunnel:ne",
                            "NE did not activate; fallback to MixedPortSidecar",
                        );
                        "Системное расширение macOS не активировалось; используется локальный шлюз"
                            .to_string()
                    };
                set_ne_fallback(&self.ne_state, fallback);
            }
            Err(err) => {
                let raw = err.to_string();
                crate::diagnostics::record(
                    "tunnel:ne",
                    &format!("NE start IPC error; fallback to MixedPortSidecar: {raw}"),
                );
                let fallback = if !is_code_signature_or_approval_ne_error("", &raw)
                    && let Some(notice) = format_unstopped_vpn_ondemand_notice(&unstopped_vpns)
                {
                    crate::diagnostics::record("tunnel:ne", &notice);
                    notice
                } else {
                    sanitize_ne_fallback_message(&raw)
                };
                set_ne_fallback(&self.ne_state, fallback);
            }
        }
    }

    async fn start_impl(&self, cfg: &TunnelConfig) -> Result<(), TunnelError> {
        let mut sidecar_cfg = cfg.clone();
        sidecar_cfg.tun_enabled = false;
        if cfg.transport == CoreTunnelTransportMode::PacCompat {
            self.clear_ne_state();
            let _ = self.controller.stop_ne().await;
            return self.inner.start(&sidecar_cfg).await;
        }
        let wants_ne = cfg.mode == CoreTunnelMode::FullVpnExceptRu && cfg.tun_enabled;
        if cfg!(target_os = "macos") && cfg.mode == CoreTunnelMode::FullVpnExceptRu {
            sidecar_cfg.primary_interface =
                self.resolve_primary_interface(sidecar_cfg.primary_interface.take(), true);
        }
        let caps = self.capabilities();
        self.clear_ne_state();
        if !wants_ne {
            let _ = self.controller.stop_ne().await;
            return self.inner.start(&sidecar_cfg).await;
        }
        let suppress = (wants_ne && caps.supports_tun)
            .then(|| SuppressInnerStatusGuard::arm(&self.suppress_inner_status));
        self.inner.start(&sidecar_cfg).await?;
        if !caps.supports_tun {
            crate::diagnostics::record(
                "tunnel:ne",
                "NE unavailable on signing gate; fallback to MixedPortSidecar",
            );
            return Ok(());
        }
        self.start_ne_for_config(cfg).await;
        drop(suppress);
        self.emit_current_status().await;
        Ok(())
    }

    async fn reload_impl(&self, cfg: &TunnelConfig) -> Result<(), TunnelError> {
        let mut sidecar_cfg = cfg.clone();
        sidecar_cfg.tun_enabled = false;
        let is_full_vpn = cfg.mode == CoreTunnelMode::FullVpnExceptRu
            && cfg.transport != CoreTunnelTransportMode::PacCompat;
        if cfg!(target_os = "macos") && is_full_vpn {
            sidecar_cfg.primary_interface =
                self.resolve_primary_interface(sidecar_cfg.primary_interface.take(), true);
        }
        let ne_active = self.is_ne_active();
        let need_start =
            is_full_vpn && cfg.tun_enabled && !ne_active && self.capabilities().supports_tun;
        let need_stop = !is_full_vpn && ne_active;
        let suppress = (need_start || need_stop)
            .then(|| SuppressInnerStatusGuard::arm(&self.suppress_inner_status));
        let res = self.inner.reload(&sidecar_cfg).await;
        if res.is_err()
            && self.inner.status().await?.state != TunnelLifecycleState::Running
            && self.clear_ne_state()
        {
            let _ = self.controller.stop_ne().await;
            return res;
        }
        if res.is_ok() {
            if need_start {
                self.start_ne_for_config(cfg).await;
                drop(suppress);
                self.emit_current_status().await;
            } else if need_stop {
                self.clear_ne_state();
                let _ = self.controller.stop_ne().await;
                drop(suppress);
                self.emit_current_status().await;
            } else if self.is_ne_active() {
                let _ = self.ensure_watchdog_healthy().await;
                sync_ne_routes_on_reload(cfg, &self.ne_state, self.ne_host_dylib_path.as_deref())
                    .await;
            }
        }
        res
    }

    async fn stop_impl(&self) -> Result<(), TunnelError> {
        self.abort_ne_watchdog();
        let _ = self.controller.stop_ne().await;
        self.clear_ne_state();
        *self
            .primary_iface_cache
            .lock()
            .unwrap_or_else(|e| e.into_inner()) = None;
        self.inner.stop().await
    }

    async fn stop_keeping_fail_closed_impl(&self, reason: &str) -> Result<(), TunnelError> {
        self.abort_ne_watchdog();
        let _ = self.controller.stop_ne().await;
        self.clear_ne_state();
        self.inner.stop_keeping_fail_closed(reason).await
    }

    async fn status_impl(&self) -> Result<TunnelStatus, TunnelError> {
        if self.should_poll_ne_watchdog() {
            return self.ensure_watchdog_healthy().await;
        }
        Ok(decorate_status_with(
            &self.ne_state,
            self.inner.status().await?,
        ))
    }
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

#[cfg(test)]
mod wave2a_tests {
    use super::*;
    use crate::tunnel::fakes::FakeMacOsNeController;
    use crate::tunnel::integrity::sha256_file_hex;
    use crate::tunnel::{ParsedProxyNode, ProxyProtocol, TunnelActiveBackend};
    use std::io::{ErrorKind, Read, Write};

    struct MockClash(
        Arc<AtomicBool>,
        Option<std::thread::JoinHandle<()>>,
        u16,
        u16,
    );
    impl Drop for MockClash {
        fn drop(&mut self) {
            self.0.store(true, Ordering::SeqCst);
            if let Some(h) = self.1.take() {
                let _ = h.join();
            }
        }
    }

    fn spawn_mock_clash() -> MockClash {
        let stop = Arc::new(AtomicBool::new(false));
        let stop_c = Arc::clone(&stop);
        let listener = std::net::TcpListener::bind(("127.0.0.1", 0)).unwrap();
        let ctrl_port = listener.local_addr().unwrap().port();
        listener.set_nonblocking(true).unwrap();
        let mixed = std::net::TcpListener::bind(("127.0.0.1", 0)).unwrap();
        let mixed_port = mixed.local_addr().unwrap().port();
        mixed.set_nonblocking(true).unwrap();
        let thread = std::thread::spawn(move || {
            while !stop_c.load(Ordering::SeqCst) {
                let _ = mixed.accept();
                match listener.accept() {
                    Ok((mut s, _)) => {
                        let _ = s.set_nonblocking(false);
                        let _ = s.set_read_timeout(Some(Duration::from_millis(200)));
                        let mut raw = Vec::with_capacity(2048);
                        let mut buf = [0u8; 1024];
                        let mut header_end: Option<usize> = None;
                        let mut content_len: usize = 0;
                        loop {
                            let n = s.read(&mut buf).unwrap_or(0);
                            if n == 0 {
                                break;
                            }
                            raw.extend_from_slice(&buf[..n]);
                            if header_end.is_none()
                                && let Some(pos) = raw.windows(4).position(|w| w == b"\r\n\r\n")
                            {
                                let end = pos + 4;
                                header_end = Some(end);
                                let hdr = String::from_utf8_lossy(&raw[..end]);
                                for line in hdr.lines() {
                                    if let Some((k, v)) = line.split_once(':')
                                        && k.trim().eq_ignore_ascii_case("content-length")
                                    {
                                        content_len = v.trim().parse().unwrap_or(0);
                                    }
                                }
                            }
                            if let Some(end) = header_end
                                && raw.len() >= end + content_len
                            {
                                break;
                            }
                        }
                        let req = String::from_utf8_lossy(&raw);
                        let resp: &[u8] = if req.starts_with("PUT /configs") {
                            b"HTTP/1.1 204 No Content\r\nContent-Length: 0\r\n\r\n"
                        } else {
                            b"HTTP/1.1 200 OK\r\nContent-Length: 18\r\n\r\n{\"version\":\"1.19\"}"
                        };
                        let _ = s.write_all(resp);
                    }
                    Err(e) if e.kind() == ErrorKind::WouldBlock => {
                        std::thread::sleep(Duration::from_millis(5));
                    }
                    Err(_) => break,
                }
            }
        });
        MockClash(stop, Some(thread), ctrl_port, mixed_port)
    }

    fn make_backend(
        dir: &std::path::Path,
        ne_ctrl: Arc<FakeMacOsNeController>,
    ) -> (AppleNeTunnelBackend, MockClash, TunnelConfig) {
        let bin = dir.join("mihomo");
        std::fs::write(&bin, "#!/bin/sh\nsleep 30\n").unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&bin, std::fs::Permissions::from_mode(0o755)).unwrap();
        }
        let sha = sha256_file_hex(&bin).unwrap();
        let mock = spawn_mock_clash();
        let backend = AppleNeTunnelBackend::new(dir.to_path_buf(), dir.join("rt"))
            .with_expected_sha256(sha)
            .with_gate_probe(Arc::new(|| TunnelCapabilities {
                supports_tun: true,
                supports_mixed_port: true,
                signing_gate_reason: None,
            }))
            .with_controller(ne_ctrl)
            .with_readiness_timeout(Duration::from_secs(2));
        let cfg = TunnelConfig {
            nodes: vec![ParsedProxyNode::new(
                "NL-1",
                ProxyProtocol::Vless,
                "185.10.10.1",
                443,
            )],
            mode: CoreTunnelMode::FullVpnExceptRu,
            transport: CoreTunnelTransportMode::Auto,
            mixed_port: mock.3,
            controller_port: mock.2,
            controller_secret: "wave2a-secret".to_string(),
            tun_enabled: true,
            ..TunnelConfig::default()
        };
        (backend, mock, cfg)
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn full_vpn_start_suppresses_premature_non_elevated_running_status() {
        let dir = tempfile::tempdir().unwrap();
        let ne_ctrl = Arc::new(FakeMacOsNeController::new().with_start_response(
            NeControlResponse::Started {
                utun_interface: "utun9".to_string(),
            },
        ));
        let (backend, _mock, cfg) = make_backend(dir.path(), ne_ctrl);
        let emitted = Arc::new(Mutex::new(Vec::<TunnelStatus>::new()));
        let emitted_c = Arc::clone(&emitted);
        backend.set_status_callback(Arc::new(move |st| {
            emitted_c.lock().unwrap().push(st);
        }));

        backend.start(&cfg).await.unwrap();
        let events = emitted.lock().unwrap().clone();
        assert_eq!(
            events.len(),
            1,
            "expected exactly 1 settled status, got {events:?}"
        );
        assert_eq!(events[0].state, TunnelLifecycleState::Running);
        assert_eq!(events[0].active_backend, TunnelActiveBackend::TunGated);
        assert!(events[0].tun_elevated);
        backend.stop().await.unwrap();
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn reload_switches_smart_to_full_vpn_starts_ne_and_back_stops_ne() {
        let dir = tempfile::tempdir().unwrap();
        let ne_ctrl = Arc::new(FakeMacOsNeController::new().with_start_response(
            NeControlResponse::Error {
                code: "init_failed".to_string(),
                message: "temporary failure".to_string(),
            },
        ));
        let (backend, _mock, mut cfg) = make_backend(dir.path(), Arc::clone(&ne_ctrl));
        cfg.mode = CoreTunnelMode::SmartAiTunnel;

        // Start in SmartAiTunnel -> NE must NOT be invoked, fallback_notice stays None.
        backend.start(&cfg).await.unwrap();
        assert!(!backend.is_ne_active());
        assert_eq!(ne_ctrl.start_calls().len(), 0);
        assert_eq!(backend.status().await.unwrap().last_error, None);

        // Switching to FullVpnExceptRu via reload starts NE and clears fallback_notice.
        ne_ctrl.set_start_response(NeControlResponse::Started {
            utun_interface: "utun10".to_string(),
        });
        let emitted = Arc::new(Mutex::new(Vec::<TunnelStatus>::new()));
        let emitted_c = Arc::clone(&emitted);
        backend.set_status_callback(Arc::new(move |st| {
            emitted_c.lock().unwrap().push(st);
        }));
        cfg.mode = CoreTunnelMode::FullVpnExceptRu;
        backend.reload(&cfg).await.unwrap();

        assert_eq!(ne_ctrl.start_calls().len(), 1);
        assert_eq!(ne_ctrl.start_calls()[0].tunnel_mode, "full_vpn_except_ru");
        let st_full = backend.status().await.unwrap();
        assert!(st_full.tun_elevated);
        assert_eq!(st_full.active_backend, TunnelActiveBackend::TunGated);
        assert_eq!(st_full.last_error, None);
        assert_eq!(backend.ne_utun_interface().as_deref(), Some("utun10"));
        assert_eq!(emitted.lock().unwrap().len(), 1);

        // Switching back to SmartAiTunnel stops NE cleanly without emitting stale tun_elevated=true.
        emitted.lock().unwrap().clear();
        let stops_before = ne_ctrl.stop_count();
        cfg.mode = CoreTunnelMode::SmartAiTunnel;
        backend.reload(&cfg).await.unwrap();

        assert_eq!(ne_ctrl.stop_count(), stops_before + 1);
        assert!(!backend.is_ne_active());
        let st_smart = backend.status().await.unwrap();
        assert!(!st_smart.tun_elevated);
        assert_eq!(
            st_smart.active_backend,
            TunnelActiveBackend::MixedPortSidecar
        );
        {
            let events = emitted.lock().unwrap();
            assert_eq!(events.len(), 1);
            assert!(!events[0].tun_elevated);
        }
        backend.stop().await.unwrap();
    }

    #[test]
    fn select_competing_connected_vpns_excludes_zastava_and_disconnected_entries() {
        use crate::sysproxy::platform::VpnConnection;
        let list = vec![
            VpnConnection {
                name: "Zastava".to_string(),
                connected: true,
            },
            VpnConnection {
                name: "zastava".to_string(),
                connected: true,
            },
            VpnConnection {
                name: "Zastava Packet Tunnel".to_string(),
                connected: true,
            },
            VpnConnection {
                name: "io.zastava.desktop.packet-tunnel".to_string(),
                connected: true,
            },
            VpnConnection {
                name: "Happ".to_string(),
                connected: false,
            },
            VpnConnection {
                name: "V2Box".to_string(),
                connected: true,
            },
            VpnConnection {
                name: "v2box".to_string(),
                connected: true,
            },
            VpnConnection {
                name: "WireGuard Work".to_string(),
                connected: true,
            },
            VpnConnection {
                name: "  ".to_string(),
                connected: true,
            },
        ];
        assert_eq!(
            select_competing_connected_vpns(&list),
            vec!["V2Box".to_string(), "WireGuard Work".to_string()]
        );
    }
}
