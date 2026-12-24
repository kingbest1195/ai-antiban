//! Schema v5.0.0 state structs: core tunnel mode, transport mode, failover policy, and
//! sidecar verification metadata (Layer 1 — strictly independent of `crate::tunnel`).

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

/// Primary routing strategy for the v5.0 core tunnel engine.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum CoreTunnelMode {
    /// Route only AI providers and configured AI/OAuth endpoints through the tunnel (default).
    #[default]
    SmartAiTunnel,
    /// Route all non-Russian traffic through the tunnel while keeping `.ru`/`.su`/RF local direct.
    FullVpnExceptRu,
}

/// Local interception / transport mechanism for the v5.0 core tunnel.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum CoreTunnelTransportMode {
    /// Automatically choose TUN / mixed-port / PAC based on platform privileges and availability.
    #[default]
    Auto,
    /// Force legacy PAC + HTTP/SOCKS5 local gateway compatibility mode.
    PacCompat,
}

/// Upstream recovery policy when the active tunnel node fails health checks.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum FailoverPolicy {
    /// Automatically fail over to the next healthy node in the active profile.
    AutoFallback,
    /// Keep the selected node pinned until the user switches manually (fail-closed, default).
    #[default]
    Manual,
}

/// Persistent v5.0.0 core-tunnel configuration embedded in `AppStateData`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(default)]
pub struct V50State {
    pub tunnel_mode: CoreTunnelMode,
    pub transport_mode: CoreTunnelTransportMode,
    pub failover_policy: FailoverPolicy,
    pub tunnel_profile_id: Option<String>,
    pub last_sidecar_sha256: Option<String>,
    pub xray_fallback_enabled: bool,
    #[serde(default)]
    pub selected_tunnel_node: Option<String>,
    #[serde(default)]
    pub provider_tunnel_nodes: BTreeMap<String, String>,
}

impl V50State {
    /// Redacts any sensitive fields before exposing `AppStateData` to the UI.
    /// Raw tunnel credentials and subscription URLs live in `routes`/secret storage, not `V50State`.
    pub fn redact_for_ui(&mut self) {}
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn v50_defaults_and_partial_json_deserialize_cleanly() {
        let v50 = V50State::default();
        assert_eq!(v50.tunnel_mode, CoreTunnelMode::SmartAiTunnel);
        assert_eq!(v50.transport_mode, CoreTunnelTransportMode::Auto);
        assert_eq!(v50.failover_policy, FailoverPolicy::Manual);
        assert_eq!(v50.tunnel_profile_id, None);
        assert_eq!(v50.last_sidecar_sha256, None);
        assert!(!v50.xray_fallback_enabled);

        let raw = r#"{"tunnel_mode":"full_vpn_except_ru","xray_fallback_enabled":true}"#;
        let mut parsed: V50State = serde_json::from_str(raw).unwrap();
        assert_eq!(parsed.tunnel_mode, CoreTunnelMode::FullVpnExceptRu);
        assert_eq!(parsed.transport_mode, CoreTunnelTransportMode::Auto);
        assert_eq!(parsed.failover_policy, FailoverPolicy::Manual);
        assert!(parsed.xray_fallback_enabled);
        parsed.redact_for_ui();
    }
}
