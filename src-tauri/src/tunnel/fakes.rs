#![cfg(any(test, feature = "test-support"))]
//! In-memory test doubles for Layer 2 `TunnelBackend` and `TunnelDnsJournalPort`.

use std::collections::BTreeMap;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

use tokio::sync::Mutex;

use super::backend::{
    TunnelActiveBackend, TunnelBackend, TunnelCapabilities, TunnelChannelStatus, TunnelConfig,
    TunnelDnsJournalPort, TunnelError, TunnelFuture, TunnelLifecycleState, TunnelLiveSnapshot,
    TunnelStatus, TunnelStatusCallback,
};
use super::clash_api::ClashApiClient;
use super::compile_mihomo::{MihomoCompileOptions, compile_mihomo};
use super::failover::{
    build_failover_chain_for_config, build_failover_proxy_group_json, build_failover_tier_map,
    classify_channel_status, resolve_channel_status,
};
use super::integrity::{SidecarManifestEntry, verify_sidecar_integrity};
use super::macos_ne_ipc::{MacOsNeController, NeControlResponse, NeStartParams};
use super::sidecar::platform_tun_capabilities;
use crate::core::pro_token::ProAccessStatus;
use crate::state::{CoreTunnelMode, CoreTunnelTransportMode};

/// In-memory `TunnelDnsJournalPort` recording DNS override and crash-rollback calls.
#[derive(Debug, Default)]
pub struct FakeTunnelDnsJournal {
    recorded_tags: std::sync::Mutex<Vec<String>>,
    rollback_calls: AtomicUsize,
    fail_rollback: AtomicBool,
}

impl FakeTunnelDnsJournal {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn set_fail_rollback(&self, fail: bool) {
        self.fail_rollback.store(fail, Ordering::SeqCst);
    }

    pub fn recorded_tags(&self) -> Vec<String> {
        self.recorded_tags
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
    }

    pub fn rollback_count(&self) -> usize {
        self.rollback_calls.load(Ordering::SeqCst)
    }
}

impl TunnelDnsJournalPort for FakeTunnelDnsJournal {
    fn record_dns_override(&self, tag: &str) -> Result<(), TunnelError> {
        self.recorded_tags
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .push(tag.to_string());
        Ok(())
    }

    fn rollback(&self) -> Result<(), TunnelError> {
        self.rollback_calls.fetch_add(1, Ordering::SeqCst);
        if self.fail_rollback.load(Ordering::SeqCst) {
            return Err(TunnelError::Io(std::io::Error::other(
                "simulated dns rollback error",
            )));
        }
        Ok(())
    }
}

/// Recorded lifecycle operations on [`FakeTunnelBackend`].
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct FakeTunnelCallLog {
    pub start_modes: Vec<CoreTunnelMode>,
    pub reload_modes: Vec<CoreTunnelMode>,
    pub reset_hosts: Vec<Vec<String>>,
    pub stop_calls: usize,
}

/// In-memory `TunnelBackend` supporting optional real loopback `ClashApiClient` delegation,
/// sidecar integrity verification simulation, failover simulation, and crash injection.
pub struct FakeTunnelBackend {
    capabilities: TunnelCapabilities,
    clash_api: Option<ClashApiClient>,
    manifest: std::sync::Mutex<Option<SidecarManifestEntry>>,
    dns_journal: Arc<dyn TunnelDnsJournalPort>,
    status: Arc<Mutex<TunnelStatus>>,
    calls: Arc<Mutex<FakeTunnelCallLog>>,
    last_config: Arc<Mutex<Option<TunnelConfig>>>,
    status_callback: std::sync::Mutex<Option<TunnelStatusCallback>>,
    last_emitted: std::sync::Mutex<Option<TunnelLiveSnapshot>>,
}

impl Default for FakeTunnelBackend {
    fn default() -> Self {
        Self::new()
    }
}

impl FakeTunnelBackend {
    pub fn new() -> Self {
        Self {
            capabilities: platform_tun_capabilities(),
            clash_api: None,
            manifest: std::sync::Mutex::new(None),
            dns_journal: Arc::new(FakeTunnelDnsJournal::new()),
            status: Arc::new(Mutex::new(TunnelStatus::default())),
            calls: Arc::new(Mutex::new(FakeTunnelCallLog::default())),
            last_config: Arc::new(Mutex::new(None)),
            status_callback: std::sync::Mutex::new(None),
            last_emitted: std::sync::Mutex::new(Some(TunnelLiveSnapshot::default())),
        }
    }

    pub fn with_status_callback(self, callback: TunnelStatusCallback) -> Self {
        self.set_status_callback(callback);
        self
    }

    pub fn set_status_callback(&self, callback: TunnelStatusCallback) {
        *self
            .status_callback
            .lock()
            .unwrap_or_else(|e| e.into_inner()) = Some(callback);
    }

    fn emit_if_changed(&self, st: &TunnelStatus) {
        let snap = TunnelLiveSnapshot::from(st);
        let changed = {
            let mut last = self.last_emitted.lock().unwrap_or_else(|e| e.into_inner());
            if last.as_ref() == Some(&snap) {
                false
            } else {
                *last = Some(snap);
                true
            }
        };
        if changed
            && let Some(cb) = self
                .status_callback
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .as_ref()
                .cloned()
        {
            cb(st.clone());
        }
    }

    pub fn with_capabilities(mut self, capabilities: TunnelCapabilities) -> Self {
        self.capabilities = capabilities;
        self
    }

    pub fn with_clash_api(mut self, client: ClashApiClient) -> Self {
        self.clash_api = Some(client);
        self
    }

    pub fn with_dns_journal(mut self, journal: Arc<dyn TunnelDnsJournalPort>) -> Self {
        self.dns_journal = journal;
        self
    }

    pub fn with_manifest(self, manifest: SidecarManifestEntry) -> Self {
        *self.manifest.lock().unwrap_or_else(|e| e.into_inner()) = Some(manifest);
        self
    }

    pub async fn call_log(&self) -> FakeTunnelCallLog {
        self.calls.lock().await.clone()
    }

    pub async fn last_config(&self) -> Option<TunnelConfig> {
        self.last_config.lock().await.clone()
    }

    /// Simulates a sidecar crash (`SIGKILL`/exit) and triggers `TunnelDnsJournalPort::rollback`.
    pub async fn simulate_crash(&self, reason: &str) -> Result<(), TunnelError> {
        let snapshot = {
            let mut st = self.status.lock().await;
            st.state = TunnelLifecycleState::Error;
            st.channel_status = TunnelChannelStatus::Inactive;
            st.mixed_port = None;
            st.controller_addr = None;
            st.active_node = None;
            st.available_nodes.clear();
            st.tun_elevated = false;
            st.fail_closed_active = true;
            st.last_error = Some(reason.to_string());
            st.clone()
        };
        self.emit_if_changed(&snapshot);
        self.dns_journal.rollback()
    }

    /// Simulates primary node degradation and failover switch to a backup node.
    pub async fn simulate_failover_to(&self, backup_node_name: &str) {
        let cfg = self.last_config.lock().await.clone();
        let snapshot = {
            let mut st = self.status.lock().await;
            st.active_node = Some(backup_node_name.to_string());
            if let Some(c) = cfg {
                let pro = if c.is_pro_allowed {
                    ProAccessStatus::ProActive {
                        plan: crate::core::pro_token::ProPlan::Pro,
                        expires_at: u64::MAX,
                    }
                } else {
                    ProAccessStatus::Free
                };
                st.channel_status = resolve_channel_status(
                    st.state == TunnelLifecycleState::Running,
                    c.failover_policy,
                    pro,
                    Some(backup_node_name),
                    &c.nodes,
                );
            } else {
                st.channel_status = TunnelChannelStatus::BackupStable;
            }
            st.clone()
        };
        self.emit_if_changed(&snapshot);
    }

    fn stop_with_fail_closed<'a>(
        &'a self,
        reason: Option<&'a str>,
    ) -> TunnelFuture<'a, Result<(), TunnelError>> {
        Box::pin(async move {
            self.calls.lock().await.stop_calls += 1;
            let snapshot = {
                let mut st = self.status.lock().await;
                st.state = TunnelLifecycleState::Stopped;
                st.channel_status = TunnelChannelStatus::Inactive;
                st.mixed_port = None;
                st.controller_addr = None;
                st.active_node = None;
                st.available_nodes.clear();
                st.tun_elevated = false;
                st.fail_closed_active = reason.is_some();
                st.integrity_error = None;
                st.last_error = reason.map(ToString::to_string);
                st.clone()
            };
            self.emit_if_changed(&snapshot);
            self.dns_journal.rollback()?;
            Ok(())
        })
    }

    fn verify_manifest_if_set(&self) -> Result<(), TunnelError> {
        let guard = self.manifest.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(manifest) = guard.as_ref() {
            verify_sidecar_integrity(manifest)?;
        }
        Ok(())
    }

    fn compile_payload(cfg: &TunnelConfig) -> String {
        let pro = if cfg.is_pro_allowed {
            ProAccessStatus::ProActive {
                plan: crate::core::pro_token::ProPlan::Pro,
                expires_at: u64::MAX,
            }
        } else {
            ProAccessStatus::Free
        };
        let plan = build_failover_chain_for_config(cfg, &BTreeMap::new(), pro);
        let mut compiled = compile_mihomo(
            &cfg.nodes,
            &MihomoCompileOptions {
                mixed_port: cfg.mixed_port,
                controller_port: cfg.controller_port,
                controller_secret: cfg.controller_secret.clone(),
                mode: cfg.mode,
                tun_enabled: cfg.tun_enabled,
                failover_policy: cfg.failover_policy,
                custom_ai_domains: cfg.custom_ai_domains.clone(),
                creator_preset_enabled: cfg.creator_preset_enabled,
                proxy_github_oauth: cfg.proxy_github_oauth,
                proxy_x_oauth: cfg.proxy_x_oauth,
                proxy_perplexity: cfg.proxy_perplexity,
                provider_routes: cfg
                    .provider_routes
                    .iter()
                    .map(|(k, v)| (k.clone(), v.clone()))
                    .collect(),
                disabled_providers: cfg.disabled_providers.iter().cloned().collect(),
                selected_node: cfg.selected_node.clone(),
                provider_nodes: cfg.provider_nodes.clone(),
                claude_silence_enabled: cfg.claude_silence_enabled,
                bypass_ips: cfg.bypass_ips.clone(),
                ..MihomoCompileOptions::default()
            },
        );
        if (plan.enabled || cfg.strict_pinning_enabled)
            && let Some(groups) = compiled
                .value
                .get_mut("proxy-groups")
                .and_then(serde_json::Value::as_array_mut)
            && !groups.is_empty()
        {
            groups[0] = build_failover_proxy_group_json(&plan);
            compiled.yaml = serde_json::to_string_pretty(&compiled.value).unwrap_or(compiled.yaml);
        }
        compiled.yaml
    }
}

impl TunnelBackend for FakeTunnelBackend {
    fn capabilities(&self) -> TunnelCapabilities {
        self.capabilities.clone()
    }

    fn start<'a>(&'a self, cfg: &'a TunnelConfig) -> TunnelFuture<'a, Result<(), TunnelError>> {
        Box::pin(async move {
            self.calls.lock().await.start_modes.push(cfg.mode);
            if cfg.fail_closed_guard.is_blocked() {
                let mut st = self.status.lock().await;
                st.fail_closed_active = true;
                let msg = cfg
                    .fail_closed_guard
                    .block_reason()
                    .unwrap_or("fail-closed guard active")
                    .to_string();
                st.last_error = Some(msg.clone());
                return Err(TunnelError::FailClosedActive(msg));
            }
            if cfg.transport == CoreTunnelTransportMode::PacCompat {
                let snapshot = {
                    let mut st = self.status.lock().await;
                    st.state = TunnelLifecycleState::Stopped;
                    st.active_backend = TunnelActiveBackend::PacCompat;
                    st.channel_status = TunnelChannelStatus::Inactive;
                    st.mixed_port = None;
                    st.controller_addr = None;
                    st.active_node = None;
                    st.available_nodes.clear();
                    st.tun_elevated = false;
                    st.fail_closed_active = false;
                    st.integrity_error = None;
                    st.last_error = None;
                    st.clone()
                };
                self.emit_if_changed(&snapshot);
                return Ok(());
            }
            if cfg.tun_enabled && !self.capabilities.supports_tun {
                return Err(TunnelError::SigningGateBlocked(
                    self.capabilities
                        .signing_gate_reason
                        .clone()
                        .unwrap_or_else(|| "signing gate blocked".to_string()),
                ));
            }
            if let Err(err) = self.verify_manifest_if_set() {
                let mut st = self.status.lock().await;
                st.fail_closed_active = true;
                st.integrity_error = Some(err.to_string());
                st.last_error = Some(err.to_string());
                st.state = match &err {
                    TunnelError::SidecarQuarantined(_) => TunnelLifecycleState::Quarantined,
                    _ => TunnelLifecycleState::Error,
                };
                return Err(err);
            }

            let pro = if cfg.is_pro_allowed {
                ProAccessStatus::ProActive {
                    plan: crate::core::pro_token::ProPlan::Pro,
                    expires_at: u64::MAX,
                }
            } else {
                ProAccessStatus::Free
            };
            let plan = build_failover_chain_for_config(cfg, &BTreeMap::new(), pro);
            if plan.strict_pinning_blocked {
                return Err(TunnelError::FailClosedActive(
                    "strict IP pinning excluded all available tunnel nodes".to_string(),
                ));
            }
            let active_node = plan.ordered_proxy_names.first().cloned();
            let channel = resolve_channel_status(
                true,
                cfg.failover_policy,
                pro,
                active_node.as_deref(),
                &cfg.nodes,
            );
            *self.last_config.lock().await = Some(cfg.clone());
            let snapshot = {
                let mut st = self.status.lock().await;
                st.state = TunnelLifecycleState::Running;
                st.active_backend = TunnelActiveBackend::MixedPortSidecar;
                st.channel_status = channel;
                st.mixed_port = Some(cfg.mixed_port);
                st.controller_addr = self
                    .clash_api
                    .as_ref()
                    .map(|c| c.base_url().to_string())
                    .or_else(|| Some(format!("127.0.0.1:{}", cfg.controller_port)));
                st.integrity_error = None;
                st.last_error = None;
                st.fail_closed_active = false;
                st.active_node = active_node;
                st.available_nodes = plan.ordered_proxy_names;
                st.tun_elevated = cfg.tun_enabled && self.capabilities.supports_tun;
                st.clone()
            };
            self.emit_if_changed(&snapshot);
            Ok(())
        })
    }

    fn reload<'a>(&'a self, cfg: &'a TunnelConfig) -> TunnelFuture<'a, Result<(), TunnelError>> {
        Box::pin(async move {
            self.calls.lock().await.reload_modes.push(cfg.mode);
            if cfg.fail_closed_guard.is_blocked() {
                let mut st = self.status.lock().await;
                st.fail_closed_active = true;
                return Err(TunnelError::FailClosedActive(
                    cfg.fail_closed_guard
                        .block_reason()
                        .unwrap_or("fail-closed")
                        .to_string(),
                ));
            }
            if self.status.lock().await.state != TunnelLifecycleState::Running {
                return Err(TunnelError::NotRunning);
            }
            if let Some(client) = &self.clash_api {
                let payload = Self::compile_payload(cfg);
                client.put_config_force(&payload).await?;
            }
            *self.last_config.lock().await = Some(cfg.clone());
            Ok(())
        })
    }

    fn reset_connections<'a>(
        &'a self,
        hosts: &'a [String],
    ) -> TunnelFuture<'a, Result<usize, TunnelError>> {
        Box::pin(async move {
            self.calls.lock().await.reset_hosts.push(hosts.to_vec());
            if let Some(client) = &self.clash_api {
                return client.reset_connections_for_hosts(hosts).await;
            }
            Ok(hosts.len())
        })
    }

    fn stop<'a>(&'a self) -> TunnelFuture<'a, Result<(), TunnelError>> {
        self.stop_with_fail_closed(None)
    }

    fn stop_keeping_fail_closed<'a>(
        &'a self,
        reason: &'a str,
    ) -> TunnelFuture<'a, Result<(), TunnelError>> {
        self.stop_with_fail_closed(Some(reason))
    }

    fn status<'a>(&'a self) -> TunnelFuture<'a, Result<TunnelStatus, TunnelError>> {
        Box::pin(async move { Ok(self.status.lock().await.clone()) })
    }

    fn select_node<'a>(
        &'a self,
        group: &'a str,
        node: &'a str,
    ) -> TunnelFuture<'a, Result<(), TunnelError>> {
        Box::pin(async move {
            if self.status.lock().await.state != TunnelLifecycleState::Running {
                return Err(TunnelError::NotRunning);
            }
            if let Some(client) = &self.clash_api {
                client.select_proxy_node(group, node).await?;
            }
            if group.trim() != "ZASTAVA_PROXY" {
                return Ok(());
            }
            let cfg = self.last_config.lock().await.clone();
            let trimmed = node.trim().to_string();
            let snapshot = {
                let mut st = self.status.lock().await;
                st.active_node = Some(trimmed.clone());
                if !st.available_nodes.contains(&trimmed) {
                    st.available_nodes.push(trimmed.clone());
                }
                if let Some(c) = cfg {
                    let eff_policy = if c.is_pro_allowed {
                        c.failover_policy
                    } else {
                        crate::state::FailoverPolicy::Manual
                    };
                    let tiers = build_failover_tier_map(&c.nodes);
                    st.channel_status =
                        classify_channel_status(eff_policy, None, Some(trimmed.as_str()), |name| {
                            tiers.get(name).is_some_and(|t| t.is_backup_tier())
                        });
                }
                st.clone()
            };
            self.emit_if_changed(&snapshot);
            Ok(())
        })
    }

    fn test_node_delay<'a>(
        &'a self,
        node: &'a str,
        timeout_ms: u32,
    ) -> TunnelFuture<'a, Result<u32, TunnelError>> {
        Box::pin(async move {
            if self.status.lock().await.state != TunnelLifecycleState::Running {
                return Err(TunnelError::NotRunning);
            }
            let client = self.clash_api.clone().ok_or_else(|| {
                TunnelError::UnsupportedOperation(
                    "fake backend has no ClashApiClient configured".to_string(),
                )
            })?;
            client.test_proxy_delay(node, timeout_ms).await
        })
    }

    fn set_status_callback(&self, callback: TunnelStatusCallback) {
        FakeTunnelBackend::set_status_callback(self, callback);
    }
}

/// Deterministic in-memory [`MacOsNeController`] double for Stage 3 macOS NE E2E tests.
pub struct FakeMacOsNeController {
    start_response: std::sync::Mutex<NeControlResponse>,
    running: AtomicBool,
    utun_interface: std::sync::Mutex<Option<String>>,
    approval_required: AtomicBool,
    start_calls: std::sync::Mutex<Vec<NeStartParams>>,
    stop_calls: AtomicUsize,
    status_calls: AtomicUsize,
    fail_status: AtomicBool,
}

impl Default for FakeMacOsNeController {
    fn default() -> Self {
        Self::new()
    }
}

impl FakeMacOsNeController {
    pub fn new() -> Self {
        Self {
            start_response: std::sync::Mutex::new(NeControlResponse::Started {
                utun_interface: "utun99".to_string(),
            }),
            running: AtomicBool::new(false),
            utun_interface: std::sync::Mutex::new(None),
            approval_required: AtomicBool::new(false),
            start_calls: std::sync::Mutex::new(Vec::new()),
            stop_calls: AtomicUsize::new(0),
            status_calls: AtomicUsize::new(0),
            fail_status: AtomicBool::new(false),
        }
    }

    pub fn with_start_response(self, resp: NeControlResponse) -> Self {
        self.set_start_response(resp);
        self
    }

    pub fn set_start_response(&self, resp: NeControlResponse) {
        *self
            .start_response
            .lock()
            .unwrap_or_else(|e| e.into_inner()) = resp;
    }

    pub fn set_running(&self, running: bool) {
        self.running.store(running, Ordering::SeqCst);
        if !running {
            *self
                .utun_interface
                .lock()
                .unwrap_or_else(|e| e.into_inner()) = None;
        }
    }

    pub fn set_fail_status(&self, fail: bool) {
        self.fail_status.store(fail, Ordering::SeqCst);
    }

    pub fn start_calls(&self) -> Vec<NeStartParams> {
        self.start_calls
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
    }

    pub fn stop_count(&self) -> usize {
        self.stop_calls.load(Ordering::SeqCst)
    }

    pub fn status_count(&self) -> usize {
        self.status_calls.load(Ordering::SeqCst)
    }
}

impl MacOsNeController for FakeMacOsNeController {
    fn start_ne<'a>(
        &'a self,
        params: NeStartParams,
    ) -> TunnelFuture<'a, Result<NeControlResponse, TunnelError>> {
        Box::pin(async move {
            self.start_calls
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .push(params);
            let resp = self
                .start_response
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .clone();
            match &resp {
                NeControlResponse::Started { utun_interface } => {
                    self.running.store(true, Ordering::SeqCst);
                    self.approval_required.store(false, Ordering::SeqCst);
                    *self
                        .utun_interface
                        .lock()
                        .unwrap_or_else(|e| e.into_inner()) = Some(utun_interface.clone());
                }
                NeControlResponse::ApprovalRequired { .. } => {
                    self.running.store(false, Ordering::SeqCst);
                    self.approval_required.store(true, Ordering::SeqCst);
                    *self
                        .utun_interface
                        .lock()
                        .unwrap_or_else(|e| e.into_inner()) = None;
                }
                _ => {
                    self.running.store(false, Ordering::SeqCst);
                    *self
                        .utun_interface
                        .lock()
                        .unwrap_or_else(|e| e.into_inner()) = None;
                }
            }
            Ok(resp)
        })
    }

    fn stop_ne<'a>(&'a self) -> TunnelFuture<'a, Result<NeControlResponse, TunnelError>> {
        Box::pin(async move {
            self.stop_calls.fetch_add(1, Ordering::SeqCst);
            self.running.store(false, Ordering::SeqCst);
            *self
                .utun_interface
                .lock()
                .unwrap_or_else(|e| e.into_inner()) = None;
            Ok(NeControlResponse::Stopped)
        })
    }

    fn status_ne<'a>(&'a self) -> TunnelFuture<'a, Result<NeControlResponse, TunnelError>> {
        Box::pin(async move {
            self.status_calls.fetch_add(1, Ordering::SeqCst);
            if self.fail_status.load(Ordering::SeqCst) {
                return Err(TunnelError::Io(std::io::Error::other(
                    "simulated NE status IPC failure",
                )));
            }
            Ok(NeControlResponse::Status {
                running: self.running.load(Ordering::SeqCst),
                utun_interface: self
                    .utun_interface
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .clone(),
                approval_required: self.approval_required.load(Ordering::SeqCst),
            })
        })
    }
}
