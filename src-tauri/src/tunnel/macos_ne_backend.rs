//! `AppleNeTunnelBackend`: Stage 3 macOS NetworkExtension (`NEPacketTunnelProvider`)
//! backend implementing [`TunnelBackend`] with strict MIT/GPLv3 process isolation:
//! `mihomo` runs exclusively as an unprivileged loopback sidecar (`127.0.0.1:<mixed_port>`)
//! verified by uncached SHA-256, while packet routing is delegated to the signed Swift
//! System Extension over authenticated Unix-socket IPC (`macos_ne_ipc`), with graceful
//! fallback to `MixedPortSidecar` / `PacCompat` before Apple Developer ID approval.

use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use tokio::task::JoinHandle;

use super::backend::{
    TunnelBackend, TunnelCapabilities, TunnelConfig, TunnelDnsJournalPort, TunnelError,
    TunnelFuture, TunnelLifecycleState, TunnelStatus, TunnelStatusCallback,
};
use super::integrity::EMBEDDED_MIHOMO_SHA256;
use super::macos_ne_ipc::{
    InProcessNeHostController, MacOsNeController, NeControlResponse, NeStartParams,
};
use super::macos_ne_watchdog::{
    NeActiveState, check_ne_watchdog_healthy, decorate_status_with,
    detect_primary_physical_interface, resolve_node_server_ips, sanitize_ne_fallback_message,
    set_ne_fallback,
};
pub use super::macos_ne_watchdog::{
    build_ne_excluded_cidrs, build_ne_excluded_cidrs_with_resolved,
};
use super::macos_signing_gate::{macos_tun_capabilities_in_dir, resolve_macos_sidecar_path};
use super::sidecar::MihomoSidecarManager;
use crate::state::{CoreTunnelMode, CoreTunnelTransportMode};

const DEFAULT_NE_MTU: u16 = 1500;
const DEFAULT_READINESS_TIMEOUT: Duration = Duration::from_secs(5);
const DEFAULT_WATCHDOG_POLL_INTERVAL: Duration = Duration::from_secs(5);
const DEFAULT_NE_BG_WATCHDOG_INTERVAL: Duration = Duration::from_secs(3);

/// Stage 3 macOS [`TunnelBackend`] wrapping [`MihomoSidecarManager`] + [`MacOsNeController`].
pub struct AppleNeTunnelBackend {
    inner: Arc<MihomoSidecarManager>,
    controller: Arc<dyn MacOsNeController>,
    gate_probe: Arc<dyn Fn() -> TunnelCapabilities + Send + Sync>,
    primary_iface_probe: Arc<dyn Fn() -> Option<String> + Send + Sync>,
    primary_iface_cache: Mutex<Option<String>>,
    ne_state: Arc<Mutex<NeActiveState>>,
    readiness_timeout: Duration,
    bg_watchdog_interval: Duration,
    watchdog_task: Mutex<Option<JoinHandle<()>>>,
    status_callback: Arc<Mutex<Option<TunnelStatusCallback>>>,
}

impl AppleNeTunnelBackend {
    pub fn new(sidecar_dir: PathBuf, data_dir: PathBuf) -> Self {
        let binary_path = resolve_macos_sidecar_path(&sidecar_dir);
        let mut inner = MihomoSidecarManager::new(binary_path, data_dir);
        if let Some(sha) = EMBEDDED_MIHOMO_SHA256 {
            inner = inner.with_expected_sha256(sha);
        }
        let controller = Arc::new(InProcessNeHostController::for_exe_dir(&sidecar_dir));
        let gate_dir = sidecar_dir;
        Self {
            inner: Arc::new(inner),
            controller,
            gate_probe: Arc::new(move || macos_tun_capabilities_in_dir(&gate_dir)),
            primary_iface_probe: Arc::new(detect_primary_physical_interface),
            primary_iface_cache: Mutex::new(None),
            ne_state: Arc::new(Mutex::new(NeActiveState::default())),
            readiness_timeout: DEFAULT_READINESS_TIMEOUT,
            bg_watchdog_interval: DEFAULT_NE_BG_WATCHDOG_INTERVAL,
            watchdog_task: Mutex::new(None),
            status_callback: Arc::new(Mutex::new(None)),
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
        self.inner.set_status_callback(Arc::new(move |st| {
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
        let inner = Arc::clone(&self.inner);
        let controller = Arc::clone(&self.controller);
        let ne_state = Arc::clone(&self.ne_state);
        let status_callback = Arc::clone(&self.status_callback);
        let interval = self.bg_watchdog_interval;
        let handle = tokio::spawn(async move {
            loop {
                tokio::time::sleep(interval).await;
                if !ne_state.lock().unwrap_or_else(|e| e.into_inner()).active {
                    break;
                }
                let Ok(st) = check_ne_watchdog_healthy(
                    &inner,
                    controller.as_ref(),
                    &ne_state,
                    &status_callback,
                )
                .await
                else {
                    break;
                };
                if st.state != TunnelLifecycleState::Running || !st.tun_elevated {
                    break;
                }
            }
        });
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
        was_active
    }

    fn mark_ne_active(&self, utun_interface: String) {
        {
            let mut g = self.ne_state.lock().unwrap_or_else(|e| e.into_inner());
            g.active = true;
            g.utun_interface = Some(utun_interface);
            g.fallback_notice = None;
            g.last_watchdog_check = Some(Instant::now());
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

    async fn start_impl(&self, cfg: &TunnelConfig) -> Result<(), TunnelError> {
        let mut sidecar_cfg = cfg.clone();
        sidecar_cfg.tun_enabled = false;
        if cfg.transport == CoreTunnelTransportMode::PacCompat {
            self.clear_ne_state();
            let _ = self.controller.stop_ne().await;
            return self.inner.start(&sidecar_cfg).await;
        }
        if cfg!(target_os = "macos") && cfg.mode == CoreTunnelMode::FullVpnExceptRu {
            sidecar_cfg.primary_interface =
                self.resolve_primary_interface(sidecar_cfg.primary_interface.take(), true);
        }
        let caps = self.capabilities();
        self.clear_ne_state();
        self.inner.start(&sidecar_cfg).await?;
        if !caps.supports_tun {
            crate::diagnostics::record(
                "tunnel:ne",
                "NE unavailable on signing gate; fallback to MixedPortSidecar",
            );
            return Ok(());
        }
        let resolved_ips = if cfg.mode == CoreTunnelMode::FullVpnExceptRu {
            resolve_node_server_ips(cfg).await
        } else {
            Vec::new()
        };
        let params = NeStartParams {
            mixed_port: cfg.mixed_port,
            dns_port: cfg.dns_port,
            tunnel_mode: tunnel_mode_wire_name(cfg.mode).to_string(),
            excluded_cidrs: build_ne_excluded_cidrs_with_resolved(cfg, &resolved_ips),
            dns_servers: vec!["1.1.1.1".to_string(), "8.8.8.8".to_string()],
            mtu: DEFAULT_NE_MTU,
        };
        match self.controller.start_ne(params).await {
            Ok(NeControlResponse::Started { utun_interface }) => {
                crate::diagnostics::record(
                    "tunnel:ne",
                    &format!(
                        "NE started on {utun_interface} (mode={})",
                        tunnel_mode_wire_name(cfg.mode)
                    ),
                );
                self.mark_ne_active(utun_interface);
            }
            Ok(NeControlResponse::Status {
                running: true,
                utun_interface,
                ..
            }) => {
                let iface = utun_interface.unwrap_or_else(|| "utun".to_string());
                crate::diagnostics::record("tunnel:ne", &format!("NE already active on {iface}"));
                self.mark_ne_active(iface);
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
                set_ne_fallback(&self.ne_state, sanitize_ne_fallback_message(&message));
            }
            Ok(_) => {
                crate::diagnostics::record(
                    "tunnel:ne",
                    "NE did not activate; fallback to MixedPortSidecar",
                );
                set_ne_fallback(
                    &self.ne_state,
                    "Системное расширение macOS не активировалось; используется локальный шлюз",
                );
            }
            Err(err) => {
                let raw = err.to_string();
                crate::diagnostics::record(
                    "tunnel:ne",
                    &format!("NE start IPC error; fallback to MixedPortSidecar: {raw}"),
                );
                set_ne_fallback(&self.ne_state, sanitize_ne_fallback_message(&raw));
            }
        }
        if let Ok(st) = self.inner.status().await {
            self.emit_status(decorate_status_with(&self.ne_state, st));
        }
        Ok(())
    }

    async fn reload_impl(&self, cfg: &TunnelConfig) -> Result<(), TunnelError> {
        let mut sidecar_cfg = cfg.clone();
        sidecar_cfg.tun_enabled = false;
        if cfg!(target_os = "macos")
            && cfg.mode == CoreTunnelMode::FullVpnExceptRu
            && cfg.transport != CoreTunnelTransportMode::PacCompat
        {
            sidecar_cfg.primary_interface =
                self.resolve_primary_interface(sidecar_cfg.primary_interface.take(), true);
        }
        let res = self.inner.reload(&sidecar_cfg).await;
        if res.is_err()
            && self.inner.status().await?.state != TunnelLifecycleState::Running
            && self.clear_ne_state()
        {
            let _ = self.controller.stop_ne().await;
            return res;
        }
        if res.is_ok() && self.is_ne_active() {
            let _ = self.ensure_watchdog_healthy().await;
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

fn tunnel_mode_wire_name(mode: CoreTunnelMode) -> &'static str {
    match mode {
        CoreTunnelMode::SmartAiTunnel => "smart_ai_tunnel",
        CoreTunnelMode::FullVpnExceptRu => "full_vpn_except_ru",
    }
}

impl Drop for AppleNeTunnelBackend {
    fn drop(&mut self) {
        self.abort_ne_watchdog();
    }
}
