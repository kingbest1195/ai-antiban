//! Schema v5.1.0 persistent state structs (Layer 1).

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

/// Maximum number of dismissed reset-radar notice IDs persisted in `state.json`.
pub const MAX_RESET_RADAR_DISMISSED_IDS: usize = 64;
/// Maximum number of fired reset-radar notification keys persisted in `state.json`.
pub const MAX_RESET_RADAR_FIRED_KEYS: usize = 128;

/// Pending confirmation record for an observed quota reset window.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
#[serde(default)]
pub struct ResetRadarPendingEntry {
    pub provider: String,
    pub window_kind: String,
    pub source_hash: String,
    pub prev_used_pct: f64,
    pub scheduled_reset_at_utc: u64,
    pub first_confirm_at_utc: u64,
    pub first_confirm_used_pct: f64,
}

/// Persistent v5.1.0 state embedded in `AppStateData`.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
#[serde(default)]
pub struct V51State {
    #[serde(default)]
    pub ios_launch_notice_dismissed: bool,
    /// Capped at [`MAX_RESET_RADAR_DISMISSED_IDS`].
    #[serde(default)]
    pub reset_radar_dismissed_ids: Vec<String>,
    #[serde(default)]
    pub reset_radar_pending: BTreeMap<String, ResetRadarPendingEntry>,
    /// Capped at [`MAX_RESET_RADAR_FIRED_KEYS`].
    #[serde(default)]
    pub reset_radar_fired_keys: Vec<String>,
}

impl V51State {
    /// Redacts sensitive fields before exposing `AppStateData` to the UI.
    /// `V51State` contains no secrets.
    pub fn redact_for_ui(&mut self) {}
}
