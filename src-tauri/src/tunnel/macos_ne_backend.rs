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
    TunnelLifecycleState, TunnelStatus, TunnelStatusCallback,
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

#[path = "macos_ne_handover.rs"]
mod handover;
use handover::disconnect_competing_vpns_if_needed;
pub use handover::select_competing_connected_vpns;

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
    pub(super) inner: Arc<MihomoSidecarManager>,
    pub(super) controller: Arc<dyn MacOsNeController>,
    pub(super) ne_host_dylib_path: Option<PathBuf>,
    pub(super) gate_probe: Arc<dyn Fn() -> TunnelCapabilities + Send + Sync>,
    pub(super) primary_iface_probe: Arc<dyn Fn() -> Option<String> + Send + Sync>,
    third_party_vpn_probe: Arc<dyn Fn() -> Option<String> + Send + Sync>,
    pub(super) primary_iface_cache: Mutex<Option<String>>,
    ne_op_lock: tokio::sync::Mutex<()>,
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
            ne_op_lock: tokio::sync::Mutex::new(()),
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

    pub(super) fn abort_ne_watchdog(&self) {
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

    pub(super) fn clear_ne_state(&self) -> bool {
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

    pub(super) async fn emit_current_status(&self) {
        if let Ok(st) = self.inner.status().await {
            self.emit_status(decorate_status_with(&self.ne_state, st));
        }
    }

    async fn start_ne_for_config(&self, cfg: &TunnelConfig, unstopped_vpns: Vec<String>) {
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

    pub(super) async fn start_impl(&self, cfg: &TunnelConfig) -> Result<(), TunnelError> {
        let _op_guard = self.ne_op_lock.lock().await;
        let mut sidecar_cfg = cfg.clone();
        sidecar_cfg.tun_enabled = false;
        if cfg.transport == CoreTunnelTransportMode::PacCompat {
            self.clear_ne_state();
            let _ = self.controller.stop_ne().await;
            return self.inner.start(&sidecar_cfg).await;
        }
        let wants_ne = cfg.mode == CoreTunnelMode::FullVpnExceptRu && cfg.tun_enabled;
        let caps = self.capabilities();
        let unstopped_vpns =
            disconnect_competing_vpns_if_needed(wants_ne && caps.supports_tun).await;
        if cfg!(target_os = "macos") && cfg.mode == CoreTunnelMode::FullVpnExceptRu {
            sidecar_cfg.primary_interface =
                self.resolve_primary_interface(sidecar_cfg.primary_interface.take(), true);
        }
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
        self.ensure_primary_interface_before_ne_start(&mut sidecar_cfg)
            .await;
        self.start_ne_for_config(cfg, unstopped_vpns).await;
        drop(suppress);
        self.emit_current_status().await;
        Ok(())
    }

    pub(super) async fn reload_impl(&self, cfg: &TunnelConfig) -> Result<(), TunnelError> {
        let _op_guard = self.ne_op_lock.lock().await;
        let mut sidecar_cfg = cfg.clone();
        sidecar_cfg.tun_enabled = false;
        let is_full_vpn = cfg.mode == CoreTunnelMode::FullVpnExceptRu
            && cfg.transport != CoreTunnelTransportMode::PacCompat;
        let ne_active = self.is_ne_active();
        let need_start =
            is_full_vpn && cfg.tun_enabled && !ne_active && self.capabilities().supports_tun;
        let need_stop = !is_full_vpn && ne_active;
        let unstopped_vpns = disconnect_competing_vpns_if_needed(need_start).await;
        if cfg!(target_os = "macos") && is_full_vpn {
            sidecar_cfg.primary_interface =
                self.resolve_primary_interface(sidecar_cfg.primary_interface.take(), true);
        }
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
                self.ensure_primary_interface_before_ne_start(&mut sidecar_cfg)
                    .await;
                self.start_ne_for_config(cfg, unstopped_vpns).await;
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

    pub(super) async fn stop_impl(&self) -> Result<(), TunnelError> {
        let _op_guard = self.ne_op_lock.lock().await;
        self.abort_ne_watchdog();
        let _ = self.controller.stop_ne().await;
        self.clear_ne_state();
        *self
            .primary_iface_cache
            .lock()
            .unwrap_or_else(|e| e.into_inner()) = None;
        self.inner.stop().await
    }

    pub(super) async fn stop_keeping_fail_closed_impl(
        &self,
        reason: &str,
    ) -> Result<(), TunnelError> {
        let _op_guard = self.ne_op_lock.lock().await;
        self.abort_ne_watchdog();
        let _ = self.controller.stop_ne().await;
        self.clear_ne_state();
        self.inner.stop_keeping_fail_closed(reason).await
    }

    pub(super) async fn status_impl(&self) -> Result<TunnelStatus, TunnelError> {
        if self.should_poll_ne_watchdog() {
            return self.ensure_watchdog_healthy().await;
        }
        Ok(decorate_status_with(
            &self.ne_state,
            self.inner.status().await?,
        ))
    }
}

#[cfg(test)]
#[path = "macos_ne_backend_tests.rs"]
mod wave2a_tests;
