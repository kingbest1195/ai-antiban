//! Shared Layer 2 sidecar lifecycle runtime used by both [`MihomoSidecarManager`] and
//! [`WinTunBackend`], eliminating duplicated watchdog, failover poller, and stop logic.

use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use tokio::sync::Mutex;
use tokio::task::JoinHandle;

use super::backend::{
    TunnelActiveBackend, TunnelConfig, TunnelDnsJournalPort, TunnelError, TunnelLifecycleState,
    TunnelStatus, TunnelStatusCallback,
};
use super::clash_api::ClashApiClient;
use super::failover::{CompiledSidecarSetup, prepare_sidecar_setup_with_tun};
pub(super) use super::sidecar_core_helpers::{
    ElevatedHelperSession, SidecarProcessHandle, build_probe_client, is_helper_pid_alive,
    probe_controller_version, stop_elevated_helper_session,
};
use super::sidecar_core_helpers::{
    PollerHandle, SidecarInner, abort_poller, emit_callback, spawn_failover_poller_task,
    spawn_watchdog_task,
};

pub(super) struct SidecarCore {
    pub runtime_dir: PathBuf,
    pub dns_journal: Arc<dyn TunnelDnsJournalPort>,
    pub poll_interval: Duration,
    pub status_callback: Arc<std::sync::Mutex<Option<TunnelStatusCallback>>>,
    pub inner: Arc<Mutex<SidecarInner>>,
    pub watchdog: std::sync::Mutex<Option<JoinHandle<()>>>,
    pub poller: Arc<std::sync::Mutex<Option<PollerHandle>>>,
}

impl SidecarCore {
    pub fn new(runtime_dir: PathBuf, dns_journal: Arc<dyn TunnelDnsJournalPort>) -> Self {
        Self {
            runtime_dir,
            dns_journal,
            poll_interval: Duration::from_secs(5),
            status_callback: Arc::new(std::sync::Mutex::new(None)),
            inner: Arc::new(Mutex::new(SidecarInner::default())),
            watchdog: std::sync::Mutex::new(None),
            poller: Arc::new(std::sync::Mutex::new(None)),
        }
    }
    pub fn set_status_callback(&self, callback: TunnelStatusCallback) {
        *self
            .status_callback
            .lock()
            .unwrap_or_else(|e| e.into_inner()) = Some(callback);
    }
    pub fn emit(&self, status: Option<TunnelStatus>) {
        emit_callback(&self.status_callback, status);
    }
    pub async fn status(&self) -> Result<TunnelStatus, TunnelError> {
        Ok(self.inner.lock().await.status.clone())
    }
    pub async fn last_compiled_yaml(&self) -> Option<String> {
        self.inner.lock().await.last_compiled_yaml.clone()
    }

    pub async fn record_integrity_error(&self, err: TunnelError) -> TunnelError {
        let changed = {
            let mut g = self.inner.lock().await;
            g.status.fail_closed_active = true;
            g.status.integrity_error = Some(err.to_string());
            g.status.last_error = Some(err.to_string());
            g.clear_runtime();
            g.status.state = match &err {
                TunnelError::SidecarQuarantined(_) => TunnelLifecycleState::Quarantined,
                _ => TunnelLifecycleState::Error,
            };
            g.take_changed()
        };
        self.emit(changed);
        err
    }

    pub async fn check_fail_closed(&self, cfg: &TunnelConfig) -> Result<(), TunnelError> {
        if cfg.fail_closed_guard.is_blocked() {
            let reason = cfg
                .fail_closed_guard
                .block_reason()
                .unwrap_or("fail-closed guard active")
                .to_string();
            let reason_ru = super::backend::localize_fail_closed_reason_ru(&reason);
            let changed = {
                let mut g = self.inner.lock().await;
                g.status.fail_closed_active = true;
                g.status.last_error = Some(reason_ru);
                g.take_changed()
            };
            self.emit(changed);
            return Err(TunnelError::FailClosedActive(reason));
        }
        Ok(())
    }

    pub async fn set_pac_compat_stopped(&self) {
        let changed = {
            let mut g = self.inner.lock().await;
            g.status.state = TunnelLifecycleState::Stopped;
            g.status.active_backend = TunnelActiveBackend::PacCompat;
            g.clear_runtime();
            g.status.fail_closed_active = false;
            g.status.integrity_error = None;
            g.status.last_error = None;
            g.take_changed()
        };
        self.emit(changed);
    }

    pub async fn running_clash_api(&self) -> Result<(ClashApiClient, bool), TunnelError> {
        let guard = self.inner.lock().await;
        if guard.status.state != TunnelLifecycleState::Running {
            return Err(TunnelError::NotRunning);
        }
        Ok((
            guard.clash_api.clone().ok_or(TunnelError::NotRunning)?,
            guard.status.tun_elevated,
        ))
    }

    pub async fn activate_running(
        &self,
        cfg: &TunnelConfig,
        setup: CompiledSidecarSetup,
        process: SidecarProcessHandle,
        clash_api: ClashApiClient,
        config_path: PathBuf,
        tun_elevated: bool,
    ) {
        let (child, helper_session) = match process {
            SidecarProcessHandle::Direct(c) => (c, None),
            SidecarProcessHandle::ElevatedHelper(s) => (None, Some(s)),
        };
        let needs_watchdog = child.is_some() || helper_session.is_some();
        if let Some(pid) = child.as_ref().and_then(|c| c.id()) {
            super::unix_orphan::write_sidecar_pid_file(&self.runtime_dir, pid);
        }
        let changed = {
            let mut g = self.inner.lock().await;
            g.status.state = TunnelLifecycleState::Running;
            g.status.active_backend = if tun_elevated {
                TunnelActiveBackend::TunGated
            } else {
                TunnelActiveBackend::MixedPortSidecar
            };
            g.status.mixed_port = Some(cfg.mixed_port);
            g.status.controller_addr = Some(format!("127.0.0.1:{}", cfg.controller_port));
            g.status.integrity_error = None;
            g.child = child;
            g.helper_session = helper_session;
            g.clash_api = Some(clash_api.clone());
            g.runtime_config_path = Some(config_path);
            g.intentional_stop = false;
            g.apply_setup(setup, cfg, tun_elevated);
            g.take_changed()
        };
        self.emit(changed);
        super::win_dns_recovery::flush_dns_resolver_cache_best_effort();
        if needs_watchdog {
            self.spawn_watchdog();
        }
        self.spawn_failover_poller(clash_api);
    }

    pub async fn handle_unexpected_exit(&self, reason: &str) -> Result<(), TunnelError> {
        abort_poller(&self.poller, false).await;
        super::unix_orphan::remove_sidecar_pid_file(&self.runtime_dir);
        let changed = self.inner.lock().await.apply_unexpected_exit(reason);
        self.emit(changed);
        self.dns_journal.rollback()
    }

    pub fn spawn_watchdog(&self) {
        let handle = spawn_watchdog_task(
            self.runtime_dir.clone(),
            Arc::clone(&self.inner),
            Arc::clone(&self.dns_journal),
            Arc::clone(&self.poller),
            Arc::clone(&self.status_callback),
        );
        *self.watchdog.lock().unwrap_or_else(|e| e.into_inner()) = Some(handle);
    }

    pub fn spawn_failover_poller(&self, clash_api: ClashApiClient) {
        let handle = spawn_failover_poller_task(
            clash_api,
            Arc::clone(&self.inner),
            Arc::clone(&self.status_callback),
            self.poll_interval,
        );
        if let Some(prev) = self
            .poller
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .replace(handle)
        {
            let _ = prev.cancel_tx.send(true);
            prev.task.abort();
        }
    }

    pub async fn abort_if_fail_closed(&self, err: TunnelError) -> TunnelError {
        if let TunnelError::FailClosedActive(ref reason) = err {
            let _ = self.stop_keeping_fail_closed(reason).await;
        }
        err
    }

    pub async fn reload_with_tun(
        &self,
        cfg: &TunnelConfig,
        tun_enabled: bool,
    ) -> Result<(), TunnelError> {
        let (clash_api, _) = self.running_clash_api().await?;
        let setup = match prepare_sidecar_setup_with_tun(cfg, tun_enabled).await {
            Ok(res) => res,
            Err(err) => return Err(self.abort_if_fail_closed(err).await),
        };
        clash_api.put_config_force(&setup.yaml).await?;
        self.persist_reloaded_config_best_effort(&setup.yaml).await;
        super::win_dns_recovery::flush_dns_resolver_cache_best_effort();
        let changed = {
            let mut g = self.inner.lock().await;
            for fwd in g.forwarders.drain(..) {
                fwd.shutdown().await;
            }
            g.status.active_backend = if tun_enabled {
                TunnelActiveBackend::TunGated
            } else {
                TunnelActiveBackend::MixedPortSidecar
            };
            g.apply_setup(setup, cfg, tun_enabled);
            g.take_changed()
        };
        self.emit(changed);
        Ok(())
    }

    async fn persist_reloaded_config_best_effort(&self, yaml: &str) {
        let config_path = self
            .inner
            .lock()
            .await
            .runtime_config_path
            .clone()
            .unwrap_or_else(|| {
                self.runtime_dir
                    .join(super::profile_store::RUNTIME_CONFIG_FILE_NAME)
            });
        if let Some(parent) = config_path.parent() {
            let _ = tokio::fs::create_dir_all(parent).await;
        }
        let tmp_path = config_path.with_extension("json.tmp");
        if super::backend::write_private_config(&tmp_path, yaml.as_bytes())
            .await
            .is_ok()
        {
            if let Err(err) = tokio::fs::rename(&tmp_path, &config_path).await {
                let _ = tokio::fs::remove_file(&tmp_path).await;
                eprintln!(
                    "[zastava] warning: failed to persist reloaded mihomo-runtime.json: {err}"
                );
            }
        } else {
            let _ = tokio::fs::remove_file(&tmp_path).await;
        }
    }

    pub async fn select_node(&self, group: &str, node: &str) -> Result<(), TunnelError> {
        let (clash_api, _) = self.running_clash_api().await?;
        clash_api.select_proxy_node(group, node).await?;
        if group.trim() != "ZASTAVA_PROXY" {
            return Ok(());
        }
        let trimmed = node.trim().to_string();
        let changed = {
            let mut g = self.inner.lock().await;
            if g.status.state != TunnelLifecycleState::Running {
                None
            } else {
                g.status.active_node = Some(trimmed.clone());
                if !g.status.available_nodes.contains(&trimmed) {
                    g.status.available_nodes.push(trimmed);
                }
                g.recompute_live_channel();
                g.take_changed()
            }
        };
        self.emit(changed);
        Ok(())
    }

    pub async fn test_node_delay(&self, node: &str, timeout_ms: u32) -> Result<u32, TunnelError> {
        let (clash_api, _) = self.running_clash_api().await?;
        clash_api.test_proxy_delay(node, timeout_ms).await
    }

    pub async fn reset_connections(&self, hosts: &[String]) -> Result<usize, TunnelError> {
        match self.running_clash_api().await {
            Ok((api, _)) => api.reset_connections_for_hosts(hosts).await,
            Err(TunnelError::NotRunning) => Ok(0),
            Err(e) => Err(e),
        }
    }

    pub async fn stop(&self) -> Result<(), TunnelError> {
        self.stop_with_fail_closed(None).await
    }

    pub async fn stop_keeping_fail_closed(&self, reason: &str) -> Result<(), TunnelError> {
        let reason_ru = super::backend::localize_fail_closed_reason_ru(reason);
        self.stop_with_fail_closed(Some(reason_ru)).await
    }

    async fn stop_with_fail_closed(
        &self,
        fail_closed_reason: Option<String>,
    ) -> Result<(), TunnelError> {
        abort_poller(&self.poller, true).await;
        if let Some(h) = self
            .watchdog
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .take()
        {
            h.abort();
        }
        let (mut child, helper_session, clash_api, was_tun_elevated, forwarders, cfg_path, changed) = {
            let mut g = self.inner.lock().await;
            let was_tun_elevated = g.status.tun_elevated;
            let clash_api = g.clash_api.clone();
            g.intentional_stop = true;
            g.status.state = TunnelLifecycleState::Stopped;
            g.clear_runtime();
            match fail_closed_reason {
                Some(reason) => {
                    g.status.fail_closed_active = true;
                    g.status.integrity_error = None;
                    g.status.last_error = Some(reason);
                }
                None => {
                    g.status.fail_closed_active = false;
                    g.status.integrity_error = None;
                    g.status.last_error = None;
                }
            }
            let changed = g.take_changed();
            (
                g.child.take(),
                g.helper_session.take(),
                clash_api,
                was_tun_elevated,
                std::mem::take(&mut g.forwarders),
                g.runtime_config_path.take(),
                changed,
            )
        };
        self.emit(changed);
        if was_tun_elevated
            && child.is_some()
            && let Some(api) = clash_api.as_ref()
            && api.patch_tun_enabled(false).await.is_ok()
        {
            tokio::time::sleep(super::wintun_helper_ops::TUN_DISABLE_SETTLE_DELAY).await;
        }
        if let Some(ref mut proc_handle) = child {
            let _ = proc_handle.kill().await;
            let _ = proc_handle.wait().await;
        }
        let helper_exited = if let Some(session) = helper_session {
            stop_elevated_helper_session(&session).await
        } else {
            true
        };
        for fwd in forwarders {
            fwd.shutdown().await;
        }
        if let Some(path) = cfg_path {
            let _ = tokio::fs::remove_file(path).await;
        }
        super::wintun_helper_ops::remove_cache_db_best_effort(&self.runtime_dir);
        super::unix_orphan::remove_sidecar_pid_file(&self.runtime_dir);
        if !helper_exited {
            eprintln!(
                "[zastava] warning: elevated tunnel helper did not exit within timeout; forcing DNS journal rollback"
            );
        }
        self.dns_journal.rollback()?;
        Ok(())
    }
}

impl Drop for SidecarCore {
    fn drop(&mut self) {
        if let Some(p) = self.poller.lock().unwrap_or_else(|e| e.into_inner()).take() {
            let _ = p.cancel_tx.send(true);
            p.task.abort();
        }
        if let Some(h) = self
            .watchdog
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .take()
        {
            h.abort();
        }
    }
}
