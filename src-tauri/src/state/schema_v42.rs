//! Schema v4.2.0 state structs: Survival stats (`F1`) and opt-in GuardBridge (`F3`, off by default).

use serde::{Deserialize, Serialize};
use std::fmt;

/// Persistent local survival and protection-level counters (`F1`).
#[derive(Debug, Clone, Serialize, Deserialize, Default, PartialEq, Eq)]
#[serde(default)]
pub struct SurvivalStats {
    pub streak_started_at: Option<u64>,
    pub zero_leak_streak_days: u32,
    pub blocked_leaks_count: u32,
    pub failover_events_count: u32,
    pub last_xray_score: Option<u8>,
    pub last_xray_at: Option<u64>,
}

/// Persistent opt-in GuardBridge configuration (`F3`). Strictly disabled (`enabled: false`) by default.
#[derive(Clone, Serialize, Deserialize, Default, PartialEq, Eq)]
#[serde(default)]
pub struct GuardBridgeState {
    pub enabled: bool,
    pub endpoint_url: String,
    pub device_token_enc: Option<String>,
    pub device_label: String,
    pub last_ack_at: Option<u64>,
}

impl fmt::Debug for GuardBridgeState {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("GuardBridgeState")
            .field("enabled", &self.enabled)
            .field("endpoint_url", &self.endpoint_url)
            .field(
                "device_token_enc",
                &self.device_token_enc.as_ref().map(|_| "***"),
            )
            .field("device_label", &self.device_label)
            .field("last_ack_at", &self.last_ack_at)
            .finish()
    }
}

/// Persistent Clean Room v4.2.0 settings (opt-in Windows CDP timezone fallback, off by default).
#[derive(Debug, Clone, Serialize, Deserialize, Default, PartialEq, Eq)]
#[serde(default)]
pub struct CleanRoomV42Settings {
    /// When `true`, Windows Clean Room launches fall back to `--remote-debugging-port=0` +
    /// CDP `Emulation.setTimezoneOverride` instead of native `SetDynamicTimeZoneInformation`.
    pub use_cdp_tz_fallback: bool,
}

/// Persistent v4.2.0 state embedded in `AppStateData`.
#[derive(Debug, Clone, Serialize, Deserialize, Default, PartialEq, Eq)]
#[serde(default)]
pub struct V42State {
    pub survival: SurvivalStats,
    pub guard_bridge: GuardBridgeState,
    pub clean_room: CleanRoomV42Settings,
}

impl V42State {
    /// Clears encrypted/sensitive device tokens before sending `AppStateData` to the UI.
    pub fn redact_for_ui(&mut self) {
        self.guard_bridge.device_token_enc = None;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn defaults_keep_guard_bridge_strictly_disabled() {
        let v42 = V42State::default();
        assert!(!v42.guard_bridge.enabled);
        assert!(v42.guard_bridge.endpoint_url.is_empty());
        assert_eq!(v42.guard_bridge.device_token_enc, None);
        assert_eq!(v42.survival.zero_leak_streak_days, 0);
        assert_eq!(v42.survival.blocked_leaks_count, 0);
        assert_eq!(v42.survival.last_xray_score, None);
        assert!(!v42.clean_room.use_cdp_tz_fallback);
    }

    #[test]
    fn partial_json_deserializes_with_safe_defaults_and_redacts_token() {
        let raw = r#"{"survival":{"zero_leak_streak_days":7,"blocked_leaks_count":3},"guard_bridge":{"device_token_enc":"secret-tok"}}"#;
        let mut parsed: V42State = serde_json::from_str(raw).unwrap();
        assert_eq!(parsed.survival.zero_leak_streak_days, 7);
        assert_eq!(parsed.survival.blocked_leaks_count, 3);
        assert!(!parsed.guard_bridge.enabled);
        assert!(!parsed.clean_room.use_cdp_tz_fallback);
        let dbg = format!("{parsed:?}");
        assert!(!dbg.contains("secret-tok"));
        assert!(dbg.contains("***"));
        parsed.redact_for_ui();
        assert_eq!(parsed.guard_bridge.device_token_enc, None);

        let opt_in: V42State =
            serde_json::from_str(r#"{"clean_room":{"use_cdp_tz_fallback":true}}"#).unwrap();
        assert!(opt_in.clean_room.use_cdp_tz_fallback);
    }
}
