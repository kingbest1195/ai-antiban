//! `AppleNeTunnelBackend`: Stage 3 macOS NetworkExtension (`NEPacketTunnelProvider`)
//! backend implementing [`TunnelBackend`] with strict MIT/GPLv3 process isolation:
//! `mihomo` runs exclusively as an unprivileged loopback sidecar (`127.0.0.1:<mixed_port>`)
//! verified by uncached SHA-256, while packet routing is delegated to the signed Swift
//! System Extension over authenticated Unix-socket IPC (`macos_ne_ipc`), with graceful
//! fallback to `MixedPortSidecar` / `PacCompat` before Apple Developer ID approval.

use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use super::backend::{
    TunnelActiveBackend, TunnelBackend, TunnelCapabilities, TunnelConfig, TunnelDnsJournalPort,
    TunnelError, TunnelFuture, TunnelLifecycleState, TunnelStatus, TunnelStatusCallback,
};
use super::integrity::EMBEDDED_MIHOMO_SHA256;
use super::macos_ne_ipc::{
    MacOsNeController, NeControlResponse, NeStartParams, ZastavaNeHostController,
};
use super::macos_signing_gate::{macos_tun_capabilities_in_dir, resolve_macos_sidecar_path};
use super::sidecar::MihomoSidecarManager;
use super::sidecar_core::{build_probe_client, probe_controller_version};
use crate::state::{CoreTunnelMode, CoreTunnelTransportMode};

const DEFAULT_NE_MTU: u16 = 1500;
const DEFAULT_READINESS_TIMEOUT: Duration = Duration::from_secs(5);
const DEFAULT_WATCHDOG_POLL_INTERVAL: Duration = Duration::from_secs(5);

#[derive(Debug, Default, Clone)]
struct NeActiveState {
    active: bool,
    utun_interface: Option<String>,
    fallback_notice: Option<String>,
    last_watchdog_check: Option<Instant>,
}

/// Stage 3 macOS [`TunnelBackend`] wrapping [`MihomoSidecarManager`] + [`MacOsNeController`].
pub struct AppleNeTunnelBackend {
    inner: MihomoSidecarManager,
    controller: Arc<dyn MacOsNeController>,
    gate_probe: Arc<dyn Fn() -> TunnelCapabilities + Send + Sync>,
    ne_state: Arc<Mutex<NeActiveState>>,
    readiness_timeout: Duration,
    status_callback: Arc<Mutex<Option<TunnelStatusCallback>>>,
}

impl AppleNeTunnelBackend {
    pub fn new(sidecar_dir: PathBuf, data_dir: PathBuf) -> Self {
        let binary_path = resolve_macos_sidecar_path(&sidecar_dir);
        let mut inner = MihomoSidecarManager::new(binary_path, data_dir);
        if let Some(sha) = EMBEDDED_MIHOMO_SHA256 {
            inner = inner.with_expected_sha256(sha);
        }
        let controller = Arc::new(ZastavaNeHostController::for_exe_dir(&sidecar_dir));
        let gate_dir = sidecar_dir;
        Self {
            inner,
            controller,
            gate_probe: Arc::new(move || macos_tun_capabilities_in_dir(&gate_dir)),
            ne_state: Arc::new(Mutex::new(NeActiveState::default())),
            readiness_timeout: DEFAULT_READINESS_TIMEOUT,
            status_callback: Arc::new(Mutex::new(None)),
        }
    }

    pub fn with_expected_sha256(mut self, sha256: impl Into<String>) -> Self {
        self.inner = self.inner.with_expected_sha256(sha256);
        self
    }
    pub fn with_dns_journal(mut self, journal: Arc<dyn TunnelDnsJournalPort>) -> Self {
        self.inner = self.inner.with_dns_journal(journal);
        self
    }
    pub fn with_poll_interval(mut self, interval: Duration) -> Self {
        self.inner = self.inner.with_poll_interval(interval);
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
    pub fn with_readiness_timeout(mut self, timeout: Duration) -> Self {
        self.readiness_timeout = timeout;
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
        let st = self.inner.status().await?;
        if st.state != TunnelLifecycleState::Running {
            if self.clear_ne_state() {
                let _ = self.controller.stop_ne().await;
            }
            return Ok(decorate_status_with(&self.ne_state, st));
        }
        if !self.is_ne_active() {
            return Ok(decorate_status_with(&self.ne_state, st));
        }
        let ne_ok = match self.controller.status_ne().await {
            Ok(NeControlResponse::Status {
                running: true,
                utun_interface,
                ..
            }) => {
                if let Some(iface) = utun_interface {
                    self.ne_state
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
                self.mark_ne_fallback("Системное расширение macOS требует одобрения в System Settings -> Privacy & Security; активен локальный шлюз");
                false
            }
            Ok(_) | Err(_) => {
                self.mark_ne_fallback("Системное расширение macOS остановлено; туннель продолжает работу через локальный шлюз");
                false
            }
        };
        let decorated = decorate_status_with(&self.ne_state, st);
        if !ne_ok {
            self.emit_status(decorated.clone());
        }
        Ok(decorated)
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

    fn clear_ne_state(&self) -> bool {
        let mut g = self.ne_state.lock().unwrap_or_else(|e| e.into_inner());
        let was_active = g.active;
        g.active = false;
        g.utun_interface = None;
        g.fallback_notice = None;
        g.last_watchdog_check = None;
        was_active
    }

    fn mark_ne_active(&self, utun_interface: String) {
        let mut g = self.ne_state.lock().unwrap_or_else(|e| e.into_inner());
        g.active = true;
        g.utun_interface = Some(utun_interface);
        g.fallback_notice = None;
        g.last_watchdog_check = Some(Instant::now());
    }

    fn mark_ne_fallback(&self, reason: impl Into<String>) {
        let mut g = self.ne_state.lock().unwrap_or_else(|e| e.into_inner());
        g.active = false;
        g.utun_interface = None;
        g.fallback_notice = Some(reason.into());
        g.last_watchdog_check = None;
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

    async fn wait_for_sidecar_readiness(&self, cfg: &TunnelConfig) -> Result<(), TunnelError> {
        let client = build_probe_client(Duration::from_millis(400)).ok_or_else(|| {
            TunnelError::ClashApiError("failed to initialize readiness probe client".to_string())
        })?;
        let deadline = Instant::now() + self.readiness_timeout;
        loop {
            let st = self.inner.status().await?;
            if st.state != TunnelLifecycleState::Running {
                return Err(TunnelError::ProcessExited(st.last_error.unwrap_or_else(
                    || "mihomo sidecar exited before controller ready".to_string(),
                )));
            }
            if probe_controller_version(&client, cfg.controller_port, &cfg.controller_secret).await
            {
                return Ok(());
            }
            if Instant::now() >= deadline {
                let _ = self.inner.stop().await;
                return Err(TunnelError::ClashApiError(format!(
                    "mihomo controller on 127.0.0.1:{} did not become ready in time",
                    cfg.controller_port
                )));
            }
            tokio::time::sleep(Duration::from_millis(25)).await;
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
        let caps = self.capabilities();
        self.clear_ne_state();
        self.inner.start(&sidecar_cfg).await?;
        if !caps.supports_tun {
            return Ok(());
        }
        if self.readiness_timeout > Duration::ZERO {
            self.wait_for_sidecar_readiness(cfg).await?;
        }
        let params = NeStartParams {
            mixed_port: cfg.mixed_port,
            tunnel_mode: tunnel_mode_wire_name(cfg.mode).to_string(),
            excluded_cidrs: build_ne_excluded_cidrs(cfg),
            dns_servers: vec!["1.1.1.1".to_string(), "8.8.8.8".to_string()],
            mtu: DEFAULT_NE_MTU,
        };
        match self.controller.start_ne(params).await {
            Ok(NeControlResponse::Started { utun_interface }) => self.mark_ne_active(utun_interface),
            Ok(NeControlResponse::Status { running: true, utun_interface, .. }) => {
                self.mark_ne_active(utun_interface.unwrap_or_else(|| "utun".to_string()));
            }
            Ok(NeControlResponse::ApprovalRequired { message } | NeControlResponse::Error { message, .. }) => {
                self.mark_ne_fallback(message);
            }
            Ok(_) => self.mark_ne_fallback("Системное расширение macOS не активировалось; используется локальный шлюз"),
            Err(err) => self.mark_ne_fallback(format!("Системное расширение macOS временно недоступно ({err}); используется локальный шлюз")),
        }
        if let Ok(st) = self.inner.status().await {
            self.emit_status(decorate_status_with(&self.ne_state, st));
        }
        Ok(())
    }

    async fn reload_impl(&self, cfg: &TunnelConfig) -> Result<(), TunnelError> {
        let mut sidecar_cfg = cfg.clone();
        sidecar_cfg.tun_enabled = false;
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
        let _ = self.controller.stop_ne().await;
        self.clear_ne_state();
        self.inner.stop().await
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
    fn set_status_callback(&self, callback: TunnelStatusCallback) {
        AppleNeTunnelBackend::set_status_callback(self, callback);
    }
}

fn decorate_status_with(ne_state: &Mutex<NeActiveState>, mut st: TunnelStatus) -> TunnelStatus {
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

fn tunnel_mode_wire_name(mode: CoreTunnelMode) -> &'static str {
    match mode {
        CoreTunnelMode::SmartAiTunnel => "smart_ai_tunnel",
        CoreTunnelMode::FullVpnExceptRu => "full_vpn_except_ru",
    }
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
    for node in &cfg.nodes {
        let raw = node
            .server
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
