//! `WinTunBackend`: Stage 2 Windows TUN backend with `mihomo.exe` + `wintun.dll` SHA-256
//! verification, native Win32 token elevation check (`OpenProcessToken` + `TokenElevation`),
//! UAC elevation (`ShellExecuteExW` `"runas"` + `SW_SHOWNOACTIVATE`), graceful fallback on
//! `ERROR_CANCELLED` (`1223`), and crash-safe `WindowsDnsJournal` integration.

use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use super::backend::{
    TunnelBackend, TunnelCapabilities, TunnelConfig, TunnelDnsJournalPort, TunnelError,
    TunnelFuture, TunnelStatus, TunnelStatusCallback, write_private_config,
};
use super::clash_api::ClashApiClient;
use super::failover::prepare_sidecar_setup_with_tun;
use super::integrity::{
    EMBEDDED_MIHOMO_SHA256, EMBEDDED_WINTUN_SHA256, SidecarManifestEntry, sha256_file_hex,
    verify_sidecar_integrity,
};
use super::sidecar::windows_tun_capabilities_in_dir_with_hashes;
use super::sidecar_core::{SidecarCore, SidecarProcessHandle};
use super::win_dns_journal::WindowsDnsJournal;
pub use super::wintun_elevation::{
    DefaultSidecarLauncher, ElevationAdapter, ElevationOutcome, HelperExitProbe,
    TunnelProcessLauncher, Win32ElevationAdapter, WinTunStartOutcome,
};
pub use super::wintun_helper_cli::{
    TunnelHelperArgs, TunnelHelperPidMetadata, build_tunnel_helper_params,
    build_tunnel_helper_params_with_parent, parse_tunnel_helper_cli_args, read_helper_pid_metadata,
    run_tunnel_helper_cli, run_tunnel_helper_with_hashes, stop_flag_path_from_pid_file,
};
use super::wintun_helper_cli::{spawn_or_elevate_tun_helper, wait_for_controller_readiness_loop};
use crate::state::CoreTunnelTransportMode;

const RUNTIME_CONFIG_FILE: &str = "mihomo-runtime.json";

/// Stage 2 Windows TUN backend managing `mihomo.exe` + `wintun.dll` integrity verification,
/// UAC elevation/fallback, and crash-safe DNS rollback via [`WindowsDnsJournal`].
pub struct WinTunBackend {
    binary_path: PathBuf,
    wintun_path: PathBuf,
    expected_mihomo_sha256: Option<String>,
    expected_wintun_sha256: Option<String>,
    elevation: Arc<dyn ElevationAdapter>,
    launcher: Arc<dyn TunnelProcessLauncher>,
    readiness_timeout: Duration,
    helper_exe_path: Option<PathBuf>,
    pid_liveness_check: Option<Arc<dyn Fn(u32) -> bool + Send + Sync>>,
    core: SidecarCore,
}

impl WinTunBackend {
    pub fn new(binary_path: PathBuf, wintun_path: PathBuf, runtime_dir: PathBuf) -> Self {
        let dns_journal = Arc::new(WindowsDnsJournal::new(runtime_dir.clone()));
        Self {
            binary_path,
            wintun_path,
            expected_mihomo_sha256: EMBEDDED_MIHOMO_SHA256.map(ToString::to_string),
            expected_wintun_sha256: EMBEDDED_WINTUN_SHA256.map(ToString::to_string),
            elevation: Arc::new(Win32ElevationAdapter),
            launcher: Arc::new(DefaultSidecarLauncher),
            readiness_timeout: Duration::from_secs(10),
            helper_exe_path: None,
            pid_liveness_check: None,
            core: SidecarCore::new(runtime_dir, dns_journal),
        }
    }

    pub fn with_expected_hashes(
        mut self,
        mihomo_sha256: impl Into<String>,
        wintun_sha256: impl Into<String>,
    ) -> Self {
        self.expected_mihomo_sha256 = Some(mihomo_sha256.into());
        self.expected_wintun_sha256 = Some(wintun_sha256.into());
        self
    }
    pub fn with_dns_journal(mut self, journal: Arc<dyn TunnelDnsJournalPort>) -> Self {
        self.core.dns_journal = journal;
        self
    }
    pub fn with_elevation_adapter(mut self, elevation: Arc<dyn ElevationAdapter>) -> Self {
        self.elevation = elevation;
        self
    }
    pub fn with_process_launcher(mut self, launcher: Arc<dyn TunnelProcessLauncher>) -> Self {
        self.launcher = launcher;
        self
    }
    pub fn with_readiness_timeout(mut self, timeout: Duration) -> Self {
        self.readiness_timeout = timeout.max(Duration::from_millis(20));
        self
    }
    pub fn with_helper_exe_path(mut self, path: PathBuf) -> Self {
        self.helper_exe_path = Some(path);
        self
    }
    pub fn with_pid_liveness_check(
        mut self,
        check: Arc<dyn Fn(u32) -> bool + Send + Sync>,
    ) -> Self {
        self.pid_liveness_check = Some(check);
        self
    }
    pub fn with_poll_interval(mut self, interval: Duration) -> Self {
        self.core.poll_interval = interval.max(Duration::from_millis(1));
        self
    }
    pub fn with_status_callback(self, callback: TunnelStatusCallback) -> Self {
        self.set_status_callback(callback);
        self
    }
    pub fn set_status_callback(&self, callback: TunnelStatusCallback) {
        self.core.set_status_callback(callback);
    }
    pub async fn last_compiled_config(&self) -> Option<String> {
        self.core.last_compiled_yaml().await
    }
    pub async fn handle_unexpected_exit(&self, reason: &str) -> Result<(), TunnelError> {
        self.core.handle_unexpected_exit(reason).await
    }

    async fn verify_sidecars(&self, require_wintun: bool) -> Result<(), TunnelError> {
        let res = match (&self.expected_mihomo_sha256, &self.expected_wintun_sha256) {
            (Some(m), Some(w)) if require_wintun || self.wintun_path.exists() => {
                verify_sidecar_integrity(&SidecarManifestEntry {
                    binary_path: self.binary_path.clone(),
                    expected_sha256: m.clone(),
                    optional_wintun: Some((self.wintun_path.clone(), w.clone())),
                })
                .map(|_| ())
            }
            (Some(m), _) if !require_wintun => verify_sidecar_integrity(&SidecarManifestEntry {
                binary_path: self.binary_path.clone(),
                expected_sha256: m.clone(),
                optional_wintun: None,
            })
            .map(|_| ()),
            (None, _) | (_, None) if require_wintun => {
                let reason = self.capabilities().signing_gate_reason.unwrap_or_else(|| {
                    "Windows TUN requires pinned mihomo.exe and wintun.dll SHA-256 hashes"
                        .to_string()
                });
                return Err(TunnelError::SigningGateBlocked(reason));
            }
            _ => sha256_file_hex(&self.binary_path).map(|_| ()),
        };
        if let Err(err) = res {
            return Err(self.core.record_integrity_error(err).await);
        }
        Ok(())
    }

    async fn validate_ports(&self, cfg: &TunnelConfig) -> Result<(), TunnelError> {
        self.core.check_fail_closed(cfg).await?;
        if cfg.transport != CoreTunnelTransportMode::PacCompat
            && (cfg.controller_port == 0
                || cfg.mixed_port == 0
                || cfg.controller_secret.trim().is_empty())
        {
            return Err(TunnelError::InvalidConfig(
                "mixed_port, controller_port, and controller_secret must be valid".to_string(),
            ));
        }
        Ok(())
    }

    async fn start_impl(&self, cfg: &TunnelConfig) -> Result<(), TunnelError> {
        self.validate_ports(cfg).await?;
        if cfg.transport == CoreTunnelTransportMode::PacCompat {
            self.core.stop().await?;
            self.core.set_pac_compat_stopped().await;
            return Ok(());
        }
        self.verify_sidecars(cfg.tun_enabled).await?;
        if cfg.tun_enabled && !self.capabilities().supports_tun {
            let reason = self
                .capabilities()
                .signing_gate_reason
                .unwrap_or_else(|| "Windows TUN is unavailable".to_string());
            return Err(TunnelError::SigningGateBlocked(reason));
        }
        self.core.stop().await?;
        super::geo_assets::sync_geo_assets_into_runtime_dir(
            cfg.geo_dir.as_deref(),
            &self.core.runtime_dir,
        )?;
        let clash_api =
            ClashApiClient::from_loopback_port(cfg.controller_port, cfg.controller_secret.clone())?;
        let setup = prepare_sidecar_setup_with_tun(cfg, cfg.tun_enabled).await?;
        tokio::fs::create_dir_all(&self.core.runtime_dir).await?;
        let config_path = self.core.runtime_dir.join(RUNTIME_CONFIG_FILE);
        write_private_config(&config_path, setup.yaml.as_bytes()).await?;

        let (mut child, helper_session, helper_probe) = if cfg.tun_enabled {
            spawn_or_elevate_tun_helper(
                &self.core,
                self.elevation.as_ref(),
                self.launcher.as_ref(),
                &self.binary_path,
                self.helper_exe_path.as_ref(),
                self.pid_liveness_check.as_ref(),
                cfg,
                &config_path,
            )
            .await?
        } else {
            (
                self.launcher.spawn_sidecar(
                    &self.binary_path,
                    &self.core.runtime_dir,
                    &config_path,
                )?,
                None,
                None,
            )
        };
        wait_for_controller_readiness_loop(
            &self.core,
            self.readiness_timeout,
            cfg,
            &mut child,
            &helper_session,
            &helper_probe,
            &config_path,
        )
        .await?;
        let handle = match helper_session {
            Some(s) => SidecarProcessHandle::ElevatedHelper(s),
            None => SidecarProcessHandle::Direct(child),
        };
        self.core
            .activate_running(cfg, setup, handle, clash_api, config_path, cfg.tun_enabled)
            .await;
        Ok(())
    }

    /// Starts TUN when elevated/granted, or falls back gracefully to `MixedPortSidecar` / `PacCompat`
    /// when the user declines UAC (`ElevationDeclined`).
    pub async fn start_with_fallback(
        &self,
        cfg: &TunnelConfig,
    ) -> Result<WinTunStartOutcome, TunnelError> {
        match self.start_impl(cfg).await {
            Ok(()) if cfg.transport == CoreTunnelTransportMode::PacCompat => {
                Ok(WinTunStartOutcome::PacCompatFallback {
                    elevation_declined: false,
                })
            }
            Ok(()) if cfg.tun_enabled => Ok(WinTunStartOutcome::TunElevated),
            Ok(()) => Ok(WinTunStartOutcome::MixedPortFallback {
                elevation_declined: false,
            }),
            Err(TunnelError::ElevationDeclined(_)) => {
                if !cfg.nodes.is_empty() && cfg.mixed_port != 0 {
                    let mut mixed = cfg.clone();
                    (mixed.tun_enabled, mixed.transport) = (false, CoreTunnelTransportMode::Auto);
                    if self.start_impl(&mixed).await.is_ok() {
                        return Ok(WinTunStartOutcome::MixedPortFallback {
                            elevation_declined: true,
                        });
                    }
                }
                let mut pac = cfg.clone();
                (pac.tun_enabled, pac.transport) = (false, CoreTunnelTransportMode::PacCompat);
                self.start_impl(&pac).await?;
                Ok(WinTunStartOutcome::PacCompatFallback {
                    elevation_declined: true,
                })
            }
            Err(other) => Err(other),
        }
    }

    async fn reload_impl(&self, cfg: &TunnelConfig) -> Result<(), TunnelError> {
        self.validate_ports(cfg).await?;
        let (_, currently_elevated) = self.core.running_clash_api().await?;
        if cfg.tun_enabled != currently_elevated {
            self.core.stop().await?;
            return match self.start_impl(cfg).await {
                Ok(()) => Ok(()),
                Err(TunnelError::ElevationDeclined(_)) => {
                    let mut mixed = cfg.clone();
                    mixed.tun_enabled = false;
                    mixed.transport = CoreTunnelTransportMode::Auto;
                    self.start_impl(&mixed).await
                }
                Err(err) => Err(err),
            };
        }
        super::geo_assets::sync_geo_assets_into_runtime_dir(
            cfg.geo_dir.as_deref(),
            &self.core.runtime_dir,
        )?;
        self.core.reload_with_tun(cfg, currently_elevated).await
    }
}

impl TunnelBackend for WinTunBackend {
    fn capabilities(&self) -> TunnelCapabilities {
        let dir = self.binary_path.parent().unwrap_or_else(|| Path::new(""));
        windows_tun_capabilities_in_dir_with_hashes(
            dir,
            self.expected_mihomo_sha256.as_deref(),
            self.expected_wintun_sha256.as_deref(),
        )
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
        Box::pin(self.core.reset_connections(hosts))
    }
    fn stop<'a>(&'a self) -> TunnelFuture<'a, Result<(), TunnelError>> {
        Box::pin(self.core.stop())
    }
    fn stop_keeping_fail_closed<'a>(
        &'a self,
        reason: &'a str,
    ) -> TunnelFuture<'a, Result<(), TunnelError>> {
        Box::pin(self.core.stop_keeping_fail_closed(reason))
    }
    fn status<'a>(&'a self) -> TunnelFuture<'a, Result<TunnelStatus, TunnelError>> {
        Box::pin(self.core.status())
    }
    fn select_node<'a>(
        &'a self,
        group: &'a str,
        node: &'a str,
    ) -> TunnelFuture<'a, Result<(), TunnelError>> {
        Box::pin(self.core.select_node(group, node))
    }
    fn test_node_delay<'a>(
        &'a self,
        node: &'a str,
        timeout_ms: u32,
    ) -> TunnelFuture<'a, Result<u32, TunnelError>> {
        Box::pin(self.core.test_node_delay(node, timeout_ms))
    }
    fn set_status_callback(&self, callback: TunnelStatusCallback) {
        WinTunBackend::set_status_callback(self, callback);
    }
}
