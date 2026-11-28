//! Schema v3.3 state structs: UI flags and offline supporter license state.

use serde::{Deserialize, Serialize};

/// Persisted offline Ed25519 supporter license metadata.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct SupporterState {
    #[serde(default)]
    pub v: u8,
    #[serde(default)]
    pub kid: String,
    #[serde(default)]
    pub tier: String,
    #[serde(default)]
    pub goal_id: String,
    #[serde(default)]
    pub issued_at: i64,
    #[serde(default)]
    pub activated_at: i64,
    #[serde(default)]
    pub nonce: String,
    #[serde(default)]
    pub tg_hash: String,
}

/// Persisted validated SafePresetV1 preferences applied via `zastava://preset/...`.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct ActivePresetState {
    #[serde(default)]
    pub name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub label: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub preferred_country: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ai_domains_only: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sandbox_profile_hint: Option<String>,
    #[serde(default)]
    pub applied_at: i64,
}

/// Persistent v3.3 preferences and supporter status embedded in `AppStateData`.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct V33State {
    #[serde(default)]
    pub star_prompt_dismissed: bool,
    #[serde(default)]
    pub ai_dna_hide_vpn: bool,
    #[serde(default)]
    pub supporter: Option<SupporterState>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub active_preset: Option<ActivePresetState>,
}
