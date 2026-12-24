//! `MihomoSidecarManager`: Layer 2 external child-process lifecycle manager (`Zero-LOLBin`,
//! zero FFI/GPLv3 linking) implementing [`TunnelBackend`], plus dynamic [`platform_tun_capabilities`].

use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::Arc;
use std::time::{Duration, Instant};

use tokio::net::TcpStream;
use tokio::process::{Child, Command};

pub use super::backend::fail_closed_snapshot_from;
use super::backend::{
    TunnelBackend, TunnelCapabilities, TunnelConfig, TunnelDnsJournalPort, TunnelError,
    TunnelFuture, TunnelStatus, TunnelStatusCallback, write_private_config,
};
use super::clash_api::ClashApiClient;
use super::failover::prepare_sidecar_setup;
use super::integrity::{SidecarManifestEntry, sha256_file_hex, verify_sidecar_integrity};
use super::sidecar_core::{
    SidecarCore, SidecarProcessHandle, build_probe_client, probe_controller_version,
};
#[cfg(any(test, feature = "test-support"))]
pub use super::sidecar_ops::capabilities_hash_compute_count;
pub(super) use super::sidecar_ops::verify_file_sha256_cached;
pub use super::sidecar_ops::{
    platform_tun_capabilities, platform_tun_capabilities_in_dir,
    windows_tun_capabilities_in_dir_with_hashes,
};
use super::win_dns_journal::WindowsDnsJournal;
pub use super::wintun_helper_cli::{
    TunnelHelperArgs, TunnelHelperPidMetadata, build_tunnel_helper_params,
    parse_tunnel_helper_cli_args, read_helper_pid_metadata, run_tunnel_helper_cli,
    run_tunnel_helper_with_hashes, stop_flag_path_from_pid_file,
};
use crate::state::CoreTunnelTransportMode;

const DEFAULT_SIDECAR_READINESS_TIMEOUT: Duration = Duration::from_secs(10);

/// Manages an isolated external `mihomo` child process via direct `tokio::process::Command`,
/// SHA-256 verification, loopback Clash REST API control, and live failover polling.
pub struct MihomoSidecarManager {
    binary_path: PathBuf,
    expected_sha256: Option<String>,
    optional_wintun: Option<(PathBuf, String)>,
    readiness_timeout: Duration,
    core: SidecarCore,
}

impl MihomoSidecarManager {
    pub fn new(binary_path: PathBuf, runtime_dir: PathBuf) -> Self {
        let dns_journal = Arc::new(WindowsDnsJournal::new(runtime_dir.clone()));
        Self {
            binary_path,
            expected_sha256: None,
            optional_wintun: None,
            readiness_timeout: DEFAULT_SIDECAR_READINESS_TIMEOUT,
            core: SidecarCore::new(runtime_dir, dns_journal),
        }
    }

    pub fn set_readiness_timeout(&mut self, timeout: Duration) {
        self.readiness_timeout = timeout;
    }

    pub fn with_readiness_timeout(mut self, timeout: Duration) -> Self {
        self.readiness_timeout = timeout;
        self
    }

    #[cfg(any(test, feature = "test-support"))]
    pub fn with_readiness_check_for_test(mut self, enabled: bool) -> Self {
        self.readiness_timeout = if enabled {
            DEFAULT_SIDECAR_READINESS_TIMEOUT
        } else {
            Duration::ZERO
        };
        self
    }

    pub fn set_expected_sha256(&mut self, sha256: impl Into<String>) {
        self.expected_sha256 = Some(sha256.into());
    }

    pub fn with_expected_sha256(mut self, sha256: impl Into<String>) -> Self {
        self.expected_sha256 = Some(sha256.into());
        self
    }

    pub fn with_wintun_manifest(mut self, path: PathBuf, sha256: impl Into<String>) -> Self {
        self.optional_wintun = Some((path, sha256.into()));
        self
    }

    pub fn set_dns_journal(&mut self, journal: Arc<dyn TunnelDnsJournalPort>) {
        self.core.dns_journal = journal;
    }

    pub fn with_dns_journal(mut self, journal: Arc<dyn TunnelDnsJournalPort>) -> Self {
        self.core.dns_journal = journal;
        self
    }

    pub fn set_poll_interval(&mut self, interval: Duration) {
        self.core.poll_interval = interval.max(Duration::from_millis(1));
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

    async fn verify_integrity_or_record(&self) -> Result<(), TunnelError> {
        let res = match &self.expected_sha256 {
            Some(expected) => verify_sidecar_integrity(&SidecarManifestEntry {
                binary_path: self.binary_path.clone(),
                expected_sha256: expected.clone(),
                optional_wintun: self.optional_wintun.clone(),
            })
            .map(|_| ()),
            None => sha256_file_hex(&self.binary_path).map(|_| ()),
        };
        if let Err(err) = res {
            return Err(self.core.record_integrity_error(err).await);
        }
        Ok(())
    }

    async fn validate_start_or_reload(&self, cfg: &TunnelConfig) -> Result<(), TunnelError> {
        let caps = self.capabilities();
        if cfg.tun_enabled && !caps.supports_tun {
            return Err(TunnelError::SigningGateBlocked(
                caps.signing_gate_reason
                    .unwrap_or_else(|| "TUN backend blocked by signing gate".to_string()),
            ));
        }
        self.core.check_fail_closed(cfg).await?;
        if cfg.controller_port == 0 || cfg.mixed_port == 0 {
            return Err(TunnelError::InvalidConfig(
                "mixed_port and controller_port must be non-zero".to_string(),
            ));
        }
        Ok(())
    }

    async fn start_impl(&self, cfg: &TunnelConfig) -> Result<(), TunnelError> {
        if cfg.transport == CoreTunnelTransportMode::PacCompat {
            self.core.check_fail_closed(cfg).await?;
            self.core.stop().await?;
            self.core.set_pac_compat_stopped().await;
            return Ok(());
        }
        self.validate_start_or_reload(cfg).await?;
        self.verify_integrity_or_record().await?;
        self.core.stop().await?;
        if cfg.controller_secret.trim().is_empty() {
            return Err(TunnelError::InvalidConfig(
                "controller_secret must be non-empty".to_string(),
            ));
        }
        let clash_api =
            ClashApiClient::from_loopback_port(cfg.controller_port, cfg.controller_secret.clone())?;
        super::geo_assets::sync_geo_assets_into_runtime_dir(
            cfg.geo_dir.as_deref(),
            &self.core.runtime_dir,
        )?;
        let setup = prepare_sidecar_setup(cfg).await?;
        tokio::fs::create_dir_all(&self.core.runtime_dir).await?;
        let config_path = self.core.runtime_dir.join("mihomo-runtime.json");
        write_private_config(&config_path, setup.yaml.as_bytes()).await?;

        let mut cmd = Command::new(&self.binary_path);
        cmd.args([
            "-d",
            &self.core.runtime_dir.to_string_lossy(),
            "-f",
            &config_path.to_string_lossy(),
        ])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .kill_on_drop(true);
        #[cfg(target_os = "windows")]
        cmd.creation_flags(0x0800_0000);
        let mut child = cmd.spawn()?;
        if self.readiness_timeout > Duration::ZERO
            && let Err(err) = Self::wait_for_sidecar_ready(
                &mut child,
                cfg.controller_port,
                &cfg.controller_secret,
                cfg.mixed_port,
                self.readiness_timeout,
            )
            .await
        {
            let _ = child.kill().await;
            let _ = child.wait().await;
            for fwd in setup.forwarders {
                fwd.shutdown().await;
            }
            let _ = tokio::fs::remove_file(&config_path).await;
            return Err(err);
        }
        self.core
            .activate_running(
                cfg,
                setup,
                SidecarProcessHandle::Direct(Some(child)),
                clash_api,
                config_path,
                false,
            )
            .await;
        Ok(())
    }

    async fn wait_for_sidecar_ready(
        child: &mut Child,
        controller_port: u16,
        controller_secret: &str,
        mixed_port: u16,
        timeout: Duration,
    ) -> Result<(), TunnelError> {
        let client = build_probe_client(Duration::from_millis(400)).ok_or_else(|| {
            TunnelError::ClashApiError("failed to initialize readiness probe client".to_string())
        })?;
        let deadline = Instant::now() + timeout;
        loop {
            match child.try_wait() {
                Ok(Some(status)) => {
                    return Err(TunnelError::ProcessExited(format!(
                        "mihomo sidecar exited before listeners became ready ({status})"
                    )));
                }
                Ok(None) => {}
                Err(err) => {
                    return Err(TunnelError::ProcessExited(format!(
                        "mihomo sidecar status check failed: {err}"
                    )));
                }
            }
            let ctrl_ready =
                probe_controller_version(&client, controller_port, controller_secret).await;
            let mixed_ready = ctrl_ready
                && tokio::time::timeout(
                    Duration::from_millis(250),
                    TcpStream::connect(("127.0.0.1", mixed_port)),
                )
                .await
                .is_ok_and(|res| res.is_ok());
            if ctrl_ready && mixed_ready {
                return Ok(());
            }
            if Instant::now() >= deadline {
                return Err(TunnelError::ClashApiError(format!(
                    "mihomo controller/mixed listeners on 127.0.0.1:{controller_port}/{mixed_port} did not become ready in time"
                )));
            }
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
    }

    async fn reload_impl(&self, cfg: &TunnelConfig) -> Result<(), TunnelError> {
        if let Err(err) = self.validate_start_or_reload(cfg).await {
            return Err(self.core.abort_if_fail_closed(err).await);
        }
        if cfg.controller_secret.trim().is_empty() {
            return Err(TunnelError::InvalidConfig(
                "controller_secret must be non-empty".to_string(),
            ));
        }
        super::geo_assets::sync_geo_assets_into_runtime_dir(
            cfg.geo_dir.as_deref(),
            &self.core.runtime_dir,
        )?;
        self.core.reload_with_tun(cfg, false).await
    }
}

impl TunnelBackend for MihomoSidecarManager {
    fn capabilities(&self) -> TunnelCapabilities {
        let dir = self.binary_path.parent().unwrap_or_else(|| Path::new(""));
        if dir.as_os_str().is_empty() {
            platform_tun_capabilities()
        } else {
            platform_tun_capabilities_in_dir(dir)
        }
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
        MihomoSidecarManager::set_status_callback(self, callback);
    }
}
