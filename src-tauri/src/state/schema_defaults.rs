//! Extracted value types, enum definitions, and `Default` impls for `schema.rs`.

use super::schema::{
    AppStateData, BunkerSettings, CURRENT_SCHEMA_VERSION, CleanRoomState, KNOWN_PROVIDERS,
    PersonaSelfCheck,
};
use super::schema_v4::V4State;
use super::schema_v33::V33State;
use super::schema_v42::V42State;
use super::schema_v43::V43State;
use super::schema_v50::V50State;
use super::schema_v51::V51State;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashMap, HashSet};

pub(super) fn default_true() -> bool {
    true
}

/// Single connection/audit history record for an AI provider.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct IpHistoryEntry {
    pub ip: String,
    pub country_code: String,
    #[serde(default, deserialize_with = "deserialize_asn")]
    pub asn: Option<u32>,
    pub timestamp: u64,
}

impl IpHistoryEntry {
    pub fn new(
        ip: impl Into<String>,
        country_code: impl Into<String>,
        asn: Option<u32>,
        timestamp: u64,
    ) -> Self {
        Self {
            ip: ip.into(),
            country_code: country_code.into().to_ascii_uppercase(),
            asn,
            timestamp,
        }
    }
}

/// Helper deserializer to tolerate integer, string (e.g. "AS20473" or "20473"), or null ASN values.
fn deserialize_asn<'de, D>(deserializer: D) -> Result<Option<u32>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    struct AsnVisitor;

    impl<'de> serde::de::Visitor<'de> for AsnVisitor {
        type Value = Option<u32>;

        fn expecting(&self, formatter: &mut std::fmt::Formatter) -> std::fmt::Result {
            formatter.write_str("an integer ASN, a string with optional 'AS' prefix, or null")
        }

        fn visit_none<E>(self) -> Result<Self::Value, E> {
            Ok(None)
        }

        fn visit_unit<E>(self) -> Result<Self::Value, E> {
            Ok(None)
        }

        fn visit_u64<E>(self, v: u64) -> Result<Self::Value, E> {
            Ok(Some(v as u32))
        }

        fn visit_i64<E>(self, v: i64) -> Result<Self::Value, E> {
            if v >= 0 { Ok(Some(v as u32)) } else { Ok(None) }
        }

        fn visit_str<E>(self, v: &str) -> Result<Self::Value, E>
        where
            E: serde::de::Error,
        {
            let cleaned = v.trim().trim_start_matches("AS").trim_start_matches("as");
            match cleaned.parse::<u32>() {
                Ok(num) => Ok(Some(num)),
                Err(_) => Ok(None),
            }
        }
    }

    deserializer.deserialize_any(AsnVisitor)
}

/// Preset behavior rules when risk or VPN drop is detected.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, Default)]
#[serde(rename_all = "snake_case")]
pub enum InterceptionBehavior {
    /// Show the top-right non-focus-stealing alert popup and wait for user choice (default)
    #[default]
    AskPopup,
    /// Automatically lock/freeze AI traffic on VPN drop or risk WITHOUT showing any popup ("Тихий лок без попапа")
    AutoLockSilent,
    /// Automatically allow session if the new country is not in global_blocked_countries (RU/BY/CN/HK/IR/KP/SY/CU)
    AutoAllowTrusted,
}

/// Where the protection of command-line tools goes (`cli_mode` in `state.json`).
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, Default)]
#[serde(rename_all = "snake_case")]
pub enum CliMode {
    /// Only the AI clients and the editors: `~/.claude/settings.json`, `~/.gemini/settings.json`
    /// and the editors' `settings.json`. Nothing is written into shell profiles, so `npm`, `brew`
    /// and `git` in a plain terminal go directly (default).
    #[default]
    AiOnly,
    /// Additionally a marked block in the interactive shell profiles (`~/.zshrc`,
    /// `~/.bash_profile`; on Windows the PowerShell profile).
    GlobalTerminal,
}

/// Alert popup screen placement.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, Default)]
#[serde(rename_all = "snake_case")]
pub enum PopupPosition {
    /// Top-right corner of the primary screen (default)
    #[default]
    #[serde(alias = "topRight")]
    TopRight,
    #[serde(alias = "topLeft")]
    TopLeft,
    #[serde(alias = "bottomRight")]
    BottomRight,
    #[serde(alias = "bottomLeft")]
    BottomLeft,
    /// Legacy v3 top-center under the notch (kept for backwards compatibility)
    #[serde(alias = "topCenter")]
    TopCenter,
}

/// Legacy (v1.3.x) single upstream proxy. Since schema v2 this is a read-only mirror of the
/// legacy/default route, kept for the existing commands, `get_state` and downgrade safety.
#[derive(Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct UpstreamProxyConfig {
    pub enabled: bool,
    pub raw_key: String,
    pub protocol: String,
    pub host: String,
    pub port: u16,
    pub username: Option<String>,
    pub password: Option<String>,
    pub label: Option<String>,
}

impl UpstreamProxyConfig {
    /// Copy without secrets (no password, masked username, display-safe `raw_key`) for command
    /// results.
    pub fn without_secrets(&self) -> UpstreamProxyConfig {
        UpstreamProxyConfig {
            raw_key: crate::routing::mask_raw_key(&self.raw_key),
            username: self.username.as_deref().map(crate::routing::mask_secret),
            password: None,
            ..self.clone()
        }
    }
}

impl std::fmt::Debug for UpstreamProxyConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("UpstreamProxyConfig")
            .field("enabled", &self.enabled)
            .field("raw_key", &"***")
            .field("protocol", &self.protocol)
            .field("host", &self.host)
            .field("port", &self.port)
            .field(
                "username",
                &self.username.as_deref().map(crate::routing::mask_secret),
            )
            .field("password", &self.password.as_ref().map(|_| "***"))
            .field("label", &self.label)
            .finish()
    }
}

impl Default for AppStateData {
    fn default() -> Self {
        let mut ip_history = HashMap::new();
        for &provider in &KNOWN_PROVIDERS {
            ip_history.insert(provider.to_string(), Vec::new());
        }

        Self {
            schema_version: CURRENT_SCHEMA_VERSION,
            pinned_ip: None,
            pinned_ips: HashMap::new(),
            pinned_ips_multi: HashMap::new(),
            strict_pinning_enabled: false,
            onboarding_v2_2_done: false,
            hide_ip_mode: false,
            ip_history,
            session_allowed_providers: HashSet::new(),
            blocked_providers: HashSet::new(),
            trusted_exceptions: BTreeMap::new(),
            disabled_providers: HashSet::new(),
            upstream_proxy: None,
            warmup_started_at: None,
            synced_ai_timezone: None,
            sync_ai_tz_enabled: true,
            keep_system_tz_on_exit: false,
            cli_mode: CliMode::AiOnly,
            auto_update_enabled: true,
            autostart_enabled: false,
            cowork_guard_enabled: false,
            interception_behavior: InterceptionBehavior::AskPopup,
            popup_position: PopupPosition::TopRight,
            custom_ai_domains: Vec::new(),
            proxy_github_oauth: false,
            proxy_x_oauth: false,
            antigravity_migrated: true,
            routes: Vec::new(),
            provider_routes: HashMap::new(),
            default_route_id: None,
            profile_route_id: None,
            legacy_route_id: None,
            profile_route_invalid: None,
            manual_killswitch: false,
            split_tunnel_mode: false,
            skipped_routes: Vec::new(),
            ip_change_cooldown_until: None,
            ip_change_cooldown_reason: None,
            last_safe_logout_at: None,
            clean_room: CleanRoomState::default(),
            bunker: BunkerSettings::default(),
            persona_self_check: PersonaSelfCheck::default(),
            onboarding_v3_done: false,
            whats_new_v3_seen: false,
            dismissed_hints: Vec::new(),
            bin_radar_opt_in: false,
            v33: V33State::default(),
            v4: V4State::default(),
            v42: V42State::default(),
            v43: V43State::default(),
            v50: V50State::default(),
            v51: V51State::default(),
        }
    }
}
