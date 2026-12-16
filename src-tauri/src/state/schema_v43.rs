//! Schema v4.3.0 state structs: Zastava Pro entitlement, Creator Preset, Time Machine exclusion,
//! Quota Cockpit cache, Agent Hygiene SHA-256 pins, alert debounce timestamps, and opt-in API key refs.

use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::fmt;

/// Persisted verification/lifecycle state of `ProEntitlementState`.
#[derive(Debug, Clone, Copy, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum ProEntitlementStatus {
    #[default]
    Free,
    Active,
    Grace,
    PendingVerification,
    Invalid,
}

/// Persisted offline Ed25519 Pro entitlement metadata (`F5`).
/// `pro_token` is masked in `Debug` and cleared in `redact_for_ui()`.
#[derive(Clone, Serialize, Deserialize, Default, PartialEq, Eq)]
#[serde(default)]
pub struct ProEntitlementState {
    pub pro_token: Option<String>,
    pub plan: Option<String>,
    pub kid: Option<String>,
    pub issued_at: Option<u64>,
    pub expires_at: Option<u64>,
    pub grace_hours: u64,
    pub last_verified_at: Option<u64>,
    pub activated_via: Option<String>,
    pub offline_grace_started_at: Option<u64>,
    pub status: ProEntitlementStatus,
    pub last_error: Option<String>,
}

impl fmt::Debug for ProEntitlementState {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ProEntitlementState")
            .field("pro_token", &self.pro_token.as_ref().map(|_| "***"))
            .field("plan", &self.plan)
            .field("kid", &self.kid)
            .field("issued_at", &self.issued_at)
            .field("expires_at", &self.expires_at)
            .field("grace_hours", &self.grace_hours)
            .field("last_verified_at", &self.last_verified_at)
            .field("activated_via", &self.activated_via)
            .field("offline_grace_started_at", &self.offline_grace_started_at)
            .field("status", &self.status)
            .field("last_error", &self.last_error)
            .finish()
    }
}

/// Aggregated token usage summary extracted from a local Claude Code `.jsonl` session log.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(default)]
pub struct ClaudeJsonlUsageSummary {
    pub input_tokens: u64,
    pub output_tokens: u64,
    pub cache_creation_tokens: u64,
    pub cache_read_tokens: u64,
    pub sessions_count: u32,
    pub last_event_at: Option<u64>,
    pub model: Option<String>,
}

/// Mtime + size keyed cache entry for a single Claude `.jsonl` log file (`path -> entry`).
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(default)]
pub struct ClaudeJsonlCacheEntry {
    pub mtime_secs: u64,
    pub size: u64,
    pub usage_summary: ClaudeJsonlUsageSummary,
}

/// Cached quota/balance snapshot for Codex, DeepSeek, or OpenRouter (Zero-Telemetry, local only).
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
#[serde(default)]
pub struct ProviderQuotaSnapshot {
    pub provider: String,
    pub fetched_at: u64,
    pub remaining_pct: Option<f64>,
    pub balance_usd: Option<f64>,
    pub currency: Option<String>,
    pub used_usd: Option<f64>,
    pub limit_usd: Option<f64>,
    pub reset_at: Option<u64>,
    pub plan_label: Option<String>,
    pub status: String,
    pub error: Option<String>,
}

/// Local Quota Cockpit cache (`claude_jsonl` by file path + last Codex/DeepSeek/OpenRouter snapshots).
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
#[serde(default)]
pub struct QuotaCockpitCacheState {
    pub claude_jsonl: BTreeMap<String, ClaudeJsonlCacheEntry>,
    pub codex: Option<ProviderQuotaSnapshot>,
    pub deepseek: Option<ProviderQuotaSnapshot>,
    pub openrouter: Option<ProviderQuotaSnapshot>,
    pub updated_at: Option<u64>,
}

/// Integrity pin for a local AI agent configuration file (`CLAUDE.md`, `mcp.json`, etc.).
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(default)]
pub struct AgentConfigPin {
    pub path: String,
    pub sha256: String,
    pub pinned_at: u64,
}

/// Debounce timestamps (Unix seconds) for anti-spam quota & hygiene alerts.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(default)]
pub struct LastQuotaAlertsState {
    pub codex_low: Option<u64>,
    pub codex_reset: Option<u64>,
    pub ag_429: Option<u64>,
    pub hygiene_tamper: Option<u64>,
}

/// Reference to an opt-in provider API key stored in the local `0600` secret store (never the raw key).
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(default)]
pub struct OptInProviderKeyRef {
    pub enabled: bool,
    pub secret_id: Option<String>,
    pub key_hint: Option<String>,
    pub updated_at: Option<u64>,
}

/// Opt-in local secret references for DeepSeek and OpenRouter quota balance checks.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(default)]
pub struct QuotaApiKeysState {
    pub deepseek: OptInProviderKeyRef,
    pub openrouter: OptInProviderKeyRef,
}

/// Aggregated 5-minute token usage bucket inside a single Claude `.jsonl` file.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(default)]
pub struct ClaudeUsageBucket {
    pub bucket_ts: u64,
    pub model: Option<String>,
    pub input_tokens: u64,
    pub output_tokens: u64,
    pub cache_creation_tokens: u64,
    pub cache_read_tokens: u64,
    pub cache_creation_1h_tokens: u64,
}

/// Mtime + size keyed bucket cache for fast 5h/7d Claude windowing without re-reading files.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(default)]
pub struct ClaudeFileBuckets {
    pub mtime_secs: u64,
    pub size: u64,
    pub buckets: Vec<ClaudeUsageBucket>,
}

/// Persistent v4.3.0 state embedded in `AppStateData`.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
#[serde(default)]
pub struct V43State {
    pub pro_entitlement: ProEntitlementState,
    pub creator_preset_enabled: bool,
    pub tmutil_excluded: bool,
    pub quota_cockpit_cache: QuotaCockpitCacheState,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub claude_usage_buckets: BTreeMap<String, ClaudeFileBuckets>,
    pub agent_hygiene_pins: Vec<AgentConfigPin>,
    pub last_quota_alerts: LastQuotaAlertsState,
    pub quota_api_keys: QuotaApiKeysState,
}

impl V43State {
    /// Clears sensitive raw signed tokens before handing `AppStateData` to the UI.
    pub fn redact_for_ui(&mut self) {
        self.pro_entitlement.pro_token = None;
    }
}
