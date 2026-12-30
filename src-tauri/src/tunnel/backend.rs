//! Layer 2 abstract tunnel backend contract, lifecycle DTOs, DNS rollback journal port,
//! and fail-closed `NetworkGuard` snapshot types.

use std::collections::BTreeMap;
use std::fmt;
use std::future::Future;
use std::path::PathBuf;
use std::pin::Pin;
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};
use thiserror::Error;

use super::parser::ParsedProxyNode;
use crate::proxy::NetworkGuard;
use crate::state::{
    AppStateData, CoreTunnelMode, CoreTunnelTransportMode, FailoverPolicy, TunnelRoutingConfig,
};

/// Boxed future alias used by [`TunnelBackend`] without extra proc-macro crate dependencies.
pub type TunnelFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

/// Default AI provider hostnames whose active keep-alive sessions must be closed on
/// account / Clean Room transitions.
pub const DEFAULT_AI_RESET_HOSTS: &[&str] = &[
    "api.openai.com",
    "chatgpt.com",
    "api.anthropic.com",
    "claude.ai",
    "generativelanguage.googleapis.com",
    "daily-cloudcode-pa.googleapis.com",
    "cloudcode-pa.googleapis.com",
];

/// Returns the default AI host list for `DELETE /connections/{id}` isolation.
pub fn default_ai_reset_hosts() -> Vec<String> {
    DEFAULT_AI_RESET_HOSTS
        .iter()
        .map(|h| (*h).to_string())
        .collect()
}

/// Runtime capability flags advertised by a [`TunnelBackend`] implementation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TunnelCapabilities {
    pub supports_tun: bool,
    pub supports_mixed_port: bool,
    pub signing_gate_reason: Option<String>,
}

/// Coarse lifecycle state of the tunnel core.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TunnelLifecycleState {
    #[default]
    Stopped,
    Starting,
    Running,
    Quarantined,
    Error,
}

impl TunnelLifecycleState {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Stopped => "stopped",
            Self::Starting => "starting",
            Self::Running => "running",
            Self::Quarantined => "quarantined",
            Self::Error => "error",
        }
    }
}

/// Active transport / backend realization currently serving or gated.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TunnelActiveBackend {
    #[default]
    PacCompat,
    MixedPortSidecar,
    TunGated,
}

impl TunnelActiveBackend {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::PacCompat => "pac_compat",
            Self::MixedPortSidecar => "mixed_port_sidecar",
            Self::TunGated => "tun_gated",
        }
    }
}

/// Human-readable failover / channel status (`F3`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TunnelChannelStatus {
    Primary,
    BackupStable,
    Manual,
    #[default]
    Inactive,
}

impl TunnelChannelStatus {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Primary => "primary",
            Self::BackupStable => "backup_stable",
            Self::Manual => "manual",
            Self::Inactive => "inactive",
        }
    }
}

/// Snapshot of fail-closed `NetworkGuard` / pinning constraints evaluated before starting or
/// reloading a tunnel backend.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct FailClosedSnapshot {
    pub manual_killswitch: bool,
    pub ip_change_cooldown_active: bool,
    pub strict_pinning_blocked: bool,
}

impl FailClosedSnapshot {
    pub fn is_blocked(&self) -> bool {
        self.manual_killswitch || self.ip_change_cooldown_active || self.strict_pinning_blocked
    }

    pub fn block_reason(&self) -> Option<&'static str> {
        if self.manual_killswitch {
            Some("manual kill-switch is active")
        } else if self.ip_change_cooldown_active {
            Some("ip-change cooldown or network guard block is active")
        } else if self.strict_pinning_blocked {
            Some("strict IP pinning constraint blocks tunnel activation")
        } else {
            None
        }
    }
}

/// Maps internal [`FailClosedSnapshot::block_reason`] strings to user-facing Russian text
/// while keeping [`FailClosedSnapshot::block_reason`] stable for internal checks and tests.
pub fn localize_fail_closed_reason_ru(reason: &str) -> String {
    match reason.trim() {
        "manual kill-switch is active" => {
            "Включён ручной Kill-Switch — все ИИ-запросы остановлены".to_string()
        }
        "ip-change cooldown or network guard block is active" => {
            "Защита сети временно заблокировала запуск туннеля после смены IP".to_string()
        }
        "strict IP pinning constraint blocks tunnel activation" => {
            "Строгая привязка IP заблокировала запуск туннеля".to_string()
        }
        "strict IP pinning excluded all available tunnel nodes" => {
            "Строгая привязка IP исключила все доступные узлы туннеля".to_string()
        }
        "fail-closed"
        | "fail-closed guard active"
        | "tunnel suspended by fail-closed protection" => {
            "Туннель приостановлен защитой fail-closed".to_string()
        }
        other => other.to_string(),
    }
}

/// Callback invoked when live tunnel status changes.
pub type TunnelStatusCallback = Arc<dyn Fn(TunnelStatus) + Send + Sync>;

/// Comparable live snapshot used to suppress duplicate status-change emissions.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct TunnelLiveSnapshot {
    pub state: TunnelLifecycleState,
    pub active_backend: TunnelActiveBackend,
    pub channel_status: TunnelChannelStatus,
    pub active_node: Option<String>,
    pub available_nodes: Vec<String>,
    pub last_error: Option<String>,
    pub mixed_port: Option<u16>,
    pub tun_elevated: bool,
}

impl From<&TunnelStatus> for TunnelLiveSnapshot {
    fn from(s: &TunnelStatus) -> Self {
        Self {
            state: s.state,
            active_backend: s.active_backend,
            channel_status: s.channel_status,
            active_node: s.active_node.clone(),
            available_nodes: s.available_nodes.clone(),
            last_error: s.last_error.clone(),
            mixed_port: s.mixed_port,
            tun_elevated: s.tun_elevated,
        }
    }
}

/// Runtime status returned by [`TunnelBackend::status`].
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct TunnelStatus {
    pub state: TunnelLifecycleState,
    pub active_backend: TunnelActiveBackend,
    pub channel_status: TunnelChannelStatus,
    pub mixed_port: Option<u16>,
    pub controller_addr: Option<String>,
    pub integrity_error: Option<String>,
    pub last_error: Option<String>,
    pub fail_closed_active: bool,
    pub active_node: Option<String>,
    #[serde(default)]
    pub available_nodes: Vec<String>,
    #[serde(default)]
    pub tun_elevated: bool,
}

fn default_true() -> bool {
    true
}

/// Desired tunnel configuration passed to [`TunnelBackend::start`] and [`TunnelBackend::reload`].
/// Secrets (`controller_secret`, node credentials) are redacted in [`fmt::Debug`].
#[derive(Clone, PartialEq, Serialize, Deserialize)]
pub struct TunnelConfig {
    pub profile_id: Option<String>,
    pub profile_name: Option<String>,
    pub nodes: Vec<ParsedProxyNode>,
    pub mode: CoreTunnelMode,
    pub transport: CoreTunnelTransportMode,
    pub failover_policy: FailoverPolicy,
    #[serde(default)]
    pub custom_ai_domains: Vec<String>,
    #[serde(default)]
    pub creator_preset_enabled: bool,
    #[serde(default)]
    pub proxy_github_oauth: bool,
    #[serde(default)]
    pub proxy_x_oauth: bool,
    #[serde(default)]
    pub proxy_perplexity: bool,
    pub mixed_port: u16,
    pub controller_port: u16,
    #[serde(default)]
    pub dns_port: Option<u16>,
    #[serde(default)]
    pub primary_interface: Option<String>,
    pub controller_secret: String,
    pub tun_enabled: bool,
    pub is_pro_allowed: bool,
    pub strict_pinning_enabled: bool,
    pub pinned_ip: Option<String>,
    pub fail_closed_guard: FailClosedSnapshot,
    #[serde(default)]
    pub selected_node: Option<String>,
    #[serde(default)]
    pub provider_nodes: BTreeMap<String, String>,
    #[serde(default)]
    pub provider_routes: BTreeMap<String, String>,
    #[serde(default)]
    pub disabled_providers: Vec<String>,
    #[serde(default = "default_true")]
    pub claude_silence_enabled: bool,
    #[serde(default)]
    pub bypass_ips: Vec<String>,
    #[serde(default)]
    pub routing_rules: TunnelRoutingConfig,
    #[serde(default)]
    pub geo_dir: Option<PathBuf>,
}

impl Default for TunnelConfig {
    fn default() -> Self {
        Self {
            profile_id: None,
            profile_name: None,
            nodes: Vec::new(),
            mode: CoreTunnelMode::SmartAiTunnel,
            transport: CoreTunnelTransportMode::Auto,
            failover_policy: FailoverPolicy::Manual,
            custom_ai_domains: Vec::new(),
            creator_preset_enabled: false,
            proxy_github_oauth: false,
            proxy_x_oauth: false,
            proxy_perplexity: false,
            mixed_port: 18080,
            controller_port: 19090,
            dns_port: None,
            primary_interface: None,
            controller_secret: String::new(),
            tun_enabled: false,
            is_pro_allowed: false,
            strict_pinning_enabled: false,
            pinned_ip: None,
            fail_closed_guard: FailClosedSnapshot::default(),
            selected_node: None,
            provider_nodes: BTreeMap::new(),
            provider_routes: BTreeMap::new(),
            disabled_providers: Vec::new(),
            claude_silence_enabled: true,
            bypass_ips: Vec::new(),
            routing_rules: TunnelRoutingConfig::default(),
            geo_dir: None,
        }
    }
}

impl fmt::Debug for TunnelConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TunnelConfig")
            .field("profile_id", &self.profile_id)
            .field("profile_name", &self.profile_name)
            .field("node_count", &self.nodes.len())
            .field("mode", &self.mode)
            .field("transport", &self.transport)
            .field("failover_policy", &self.failover_policy)
            .field("custom_ai_domains", &self.custom_ai_domains)
            .field("creator_preset_enabled", &self.creator_preset_enabled)
            .field("proxy_github_oauth", &self.proxy_github_oauth)
            .field("proxy_x_oauth", &self.proxy_x_oauth)
            .field("proxy_perplexity", &self.proxy_perplexity)
            .field("mixed_port", &self.mixed_port)
            .field("controller_port", &self.controller_port)
            .field("dns_port", &self.dns_port)
            .field("primary_interface", &self.primary_interface)
            .field(
                "controller_secret",
                &if self.controller_secret.is_empty() {
                    "<empty>"
                } else {
                    "***"
                },
            )
            .field("tun_enabled", &self.tun_enabled)
            .field("is_pro_allowed", &self.is_pro_allowed)
            .field("strict_pinning_enabled", &self.strict_pinning_enabled)
            .field("pinned_ip", &self.pinned_ip)
            .field("fail_closed_guard", &self.fail_closed_guard)
            .field("selected_node", &self.selected_node)
            .field("provider_nodes", &self.provider_nodes)
            .field("provider_routes", &self.provider_routes)
            .field("disabled_providers", &self.disabled_providers)
            .field("claude_silence_enabled", &self.claude_silence_enabled)
            .field("bypass_ips", &self.bypass_ips)
            .field("routing_rules", &self.routing_rules)
            .field("geo_dir", &self.geo_dir)
            .finish()
    }
}

/// Errors produced by Layer 2 tunnel backends, integrity verification, and Clash API operations.
/// Error variants never embed passwords, UUIDs, private keys, or controller bearer tokens.
#[derive(Debug, Error)]
pub enum TunnelError {
    #[error("sidecar integrity check failed: {0}")]
    IntegrityFailed(String),
    #[error("sidecar binary missing or quarantined: {0}")]
    SidecarQuarantined(String),
    #[error("TUN backend blocked by signing gate: {0}")]
    SigningGateBlocked(String),
    #[error("UAC elevation declined by user: {0}")]
    ElevationDeclined(String),
    #[error("fail-closed guard active: {0}")]
    FailClosedActive(String),
    #[error("local controller API error: {0}")]
    ClashApiError(String),
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
    #[error("invalid tunnel configuration: {0}")]
    InvalidConfig(String),
    #[error("tunnel backend is not running")]
    NotRunning,
    #[error("tunnel sidecar exited unexpectedly: {0}")]
    ProcessExited(String),
    #[error("unsupported tunnel operation: {0}")]
    UnsupportedOperation(String),
}

/// Layer 2 contract implemented by `MihomoSidecarManager`, `FakeTunnelBackend`, and future
/// signed TUN backends (`WinTunBackend`, `AppleNeTunnelBackend`).
pub trait TunnelBackend: Send + Sync {
    fn capabilities(&self) -> TunnelCapabilities;
    fn start<'a>(&'a self, cfg: &'a TunnelConfig) -> TunnelFuture<'a, Result<(), TunnelError>>;
    fn reload<'a>(&'a self, cfg: &'a TunnelConfig) -> TunnelFuture<'a, Result<(), TunnelError>>;
    fn reset_connections<'a>(
        &'a self,
        hosts: &'a [String],
    ) -> TunnelFuture<'a, Result<usize, TunnelError>>;
    fn stop<'a>(&'a self) -> TunnelFuture<'a, Result<(), TunnelError>>;
    /// Stops the backend while keeping fail-closed protection active (`TUNNEL_FAIL_CLOSED = true`).
    fn stop_keeping_fail_closed<'a>(
        &'a self,
        _reason: &'a str,
    ) -> TunnelFuture<'a, Result<(), TunnelError>> {
        self.stop()
    }
    fn status<'a>(&'a self) -> TunnelFuture<'a, Result<TunnelStatus, TunnelError>>;

    /// Switches the active node in `group` via the local Clash controller API.
    fn select_node<'a>(
        &'a self,
        _group: &'a str,
        _node: &'a str,
    ) -> TunnelFuture<'a, Result<(), TunnelError>> {
        Box::pin(async {
            Err(TunnelError::UnsupportedOperation(
                "manual node selection is not supported by this backend".to_string(),
            ))
        })
    }

    /// Returns the active macOS `utun*` interface owned by this backend, if any.
    fn active_utun_interface(&self) -> Option<String> {
        None
    }

    /// Registers a status-change callback invoked when live tunnel status changes.
    fn set_status_callback(&self, _callback: TunnelStatusCallback) {}

    /// Measures HTTP 204 latency (ms) of a single proxy node via the local Clash controller API.
    fn test_node_delay<'a>(
        &'a self,
        _node: &'a str,
        _timeout_ms: u32,
    ) -> TunnelFuture<'a, Result<u32, TunnelError>> {
        Box::pin(async {
            Err(TunnelError::UnsupportedOperation(
                "proxy delay test is not supported by this backend".to_string(),
            ))
        })
    }
}

/// Rollback port for temporary OS DNS overrides used by dev/future TUN backends when a
/// sidecar crashes or exits unexpectedly.
pub trait TunnelDnsJournalPort: Send + Sync {
    fn record_dns_override(&self, tag: &str) -> Result<(), TunnelError>;
    fn rollback(&self) -> Result<(), TunnelError>;
}

/// Default no-op DNS journal used when running in loopback `mixed-port` or `PacCompat` modes
/// that never mutate OS DNS settings.
#[derive(Debug, Default)]
pub struct NoopDnsJournal;

impl TunnelDnsJournalPort for NoopDnsJournal {
    fn record_dns_override(&self, _tag: &str) -> Result<(), TunnelError> {
        Ok(())
    }

    fn rollback(&self) -> Result<(), TunnelError> {
        Ok(())
    }
}

pub use super::sidecar::{
    platform_tun_capabilities, platform_tun_capabilities_in_dir,
    windows_tun_capabilities_in_dir_with_hashes,
};

/// Evaluates `NetworkGuard` + `AppStateData` fail-closed conditions independently of the sidecar.
pub fn fail_closed_snapshot_from(
    data: &AppStateData,
    guard: Option<&NetworkGuard>,
) -> FailClosedSnapshot {
    let now_i64 = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| i64::try_from(d.as_secs()).unwrap_or(i64::MAX))
        .unwrap_or(0);
    let manual_killswitch =
        data.manual_killswitch || guard.is_some_and(|g| g.is_manual_killswitch());
    let guard_blocked = guard.is_some_and(|g| g.is_paused() || g.any_provider_gate_blocked());
    let ip_change_cooldown_active =
        data.ip_change_cooldown_remaining_secs(now_i64).is_some() || guard_blocked;
    let strict_pinning_blocked = data.strict_pinning_enabled && guard_blocked;
    FailClosedSnapshot {
        manual_killswitch,
        ip_change_cooldown_active,
        strict_pinning_blocked,
    }
}

pub(super) use super::sidecar_setup::write_private_config;
