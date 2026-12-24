use std::collections::BTreeMap;

use tempfile::tempdir;

use super::backend::TunnelConfig;
use super::failover::{
    build_failover_chain_for_config, build_failover_proxy_group_json,
    prepare_sidecar_setup_with_tun,
};
use super::parser::{ParsedProxyNode, ProxyProtocol, SecurityKind, TransportKind};
use super::profile_library::{
    TunnelProfile, TunnelProfilesLibrary, load_profiles_library, merge_library_nodes,
    profiles_library_path, save_profiles_library,
};
use super::profile_store::{PersistedTunnelProfile, active_profile_path, save_active_profile};
use crate::core::pro_token::{ProAccessStatus, ProPlan};
use crate::state::FailoverPolicy;

#[test]
fn profiles_library_migrates_legacy_active_profile_and_upserts_losslessly() {
    let dir = tempdir().unwrap();
    let legacy = PersistedTunnelProfile {
        id: "legacy-1".to_string(),
        name: "Legacy Profile".to_string(),
        nodes: vec![ParsedProxyNode::new(
            "Germany",
            ProxyProtocol::Vless,
            "185.10.10.1",
            443,
        )],
        source_url: Some("https://sub.example.com/a?tok=SEC_A".to_string()),
    };
    save_active_profile(dir.path(), &legacy).unwrap();
    assert!(active_profile_path(dir.path()).is_file());
    assert!(!profiles_library_path(dir.path()).exists());

    // First load performs lossless one-way migration into profiles_library.json (0600)
    let mut lib = load_profiles_library(dir.path()).unwrap();
    assert!(profiles_library_path(dir.path()).is_file());
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(profiles_library_path(dir.path()))
            .unwrap()
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(mode, 0o600);
    }
    assert_eq!(lib.version, 1);
    assert_eq!(lib.active_profile_id.as_deref(), Some("legacy-1"));
    assert_eq!(lib.profiles.len(), 1);
    assert_eq!(lib.profiles[0].kind, "subscription");

    // Adding a second subscription with different source_url APPENDS without overwriting legacy-1
    let sub2 = TunnelProfile {
        id: "sub-2".to_string(),
        name: "Sub Beta".to_string(),
        kind: "subscription".to_string(),
        nodes: vec![ParsedProxyNode::new(
            "Germany",
            ProxyProtocol::Trojan,
            "185.10.10.2",
            443,
        )],
        source_url: Some("https://sub.example.com/b?tok=SEC_B".to_string()),
        updated_at: 200,
    };
    lib.upsert_profile(sub2);
    assert_eq!(lib.profiles.len(), 2);

    // Re-importing same source_url updates existing profile in-place preserving its id
    let sub1_updated = TunnelProfile {
        id: "new-temp-id".to_string(),
        name: "Legacy Updated".to_string(),
        kind: "subscription".to_string(),
        nodes: vec![
            ParsedProxyNode::new("Germany", ProxyProtocol::Vless, "185.10.10.10", 443),
            ParsedProxyNode::new("Finland", ProxyProtocol::Vless, "185.10.10.11", 443),
        ],
        source_url: Some("https://sub.example.com/a?tok=SEC_A".to_string()),
        updated_at: 300,
    };
    let updated_id = lib.upsert_profile(sub1_updated);
    assert_eq!(updated_id, "legacy-1");
    assert_eq!(lib.profiles.len(), 2);
    assert_eq!(lib.profiles[0].nodes.len(), 2);

    save_profiles_library(dir.path(), &lib).unwrap();
    let reloaded: TunnelProfilesLibrary = load_profiles_library(dir.path()).unwrap();
    assert_eq!(reloaded.profiles.len(), 2);

    // Colliding node names ("Germany") are disambiguated cleanly while preserving display_name
    let merged = merge_library_nodes(&reloaded.profiles);
    assert_eq!(merged.len(), 3);
    assert_eq!(merged[0].unique_name, "Germany");
    assert_eq!(merged[0].display_name, "Germany");
    assert_eq!(merged[1].unique_name, "Finland");
    assert_eq!(merged[2].unique_name, "Germany · Sub Beta");
    assert_eq!(merged[2].display_name, "Germany");
    assert_eq!(merged[2].profile_id, "sub-2");
}

#[tokio::test]
async fn manual_and_autofailover_strict_pinning_decision_a2_semantics() {
    let vless_primary = ParsedProxyNode::new("NL-VLESS", ProxyProtocol::Vless, "185.10.10.1", 443);
    let mut xhttp_match =
        ParsedProxyNode::new("FI-Match", ProxyProtocol::Vless, "185.10.10.2", 443);
    xhttp_match.transport = TransportKind::Xhttp;
    xhttp_match.exit_ip = Some("198.51.100.10".to_string());
    let mut xhttp_mismatch =
        ParsedProxyNode::new("US-Mismatch", ProxyProtocol::Vless, "185.10.10.3", 443);
    xhttp_mismatch.transport = TransportKind::Xhttp;
    xhttp_mismatch.exit_ip = Some("203.0.113.99".to_string());
    let mut frag_unverified =
        ParsedProxyNode::new("DE-Frag-None", ProxyProtocol::Vless, "185.10.10.4", 443);
    frag_unverified.security = SecurityKind::Reality;
    frag_unverified.fragment = Some("10-20,10-30,tlshello".to_string());

    // 1. FailoverPolicy::Manual + strict_pinning_enabled: NEVER excludes selected primary with exit_ip: None,
    //    and ZASTAVA_PROXY contains ONLY that single primary node (zero silent failover).
    let manual_cfg = TunnelConfig {
        nodes: vec![
            vless_primary.clone(),
            xhttp_match.clone(),
            xhttp_mismatch.clone(),
        ],
        failover_policy: FailoverPolicy::Manual,
        strict_pinning_enabled: true,
        pinned_ip: Some("198.51.100.10".to_string()),
        selected_node: Some("NL-VLESS".to_string()),
        ..TunnelConfig::default()
    };
    let manual_plan =
        build_failover_chain_for_config(&manual_cfg, &BTreeMap::new(), ProAccessStatus::Free);
    assert!(!manual_plan.strict_pinning_blocked);
    assert_eq!(
        manual_plan.ordered_proxy_names,
        vec!["NL-VLESS".to_string()]
    );
    let group = build_failover_proxy_group_json(&manual_plan);
    assert_eq!(group["type"], "select");
    assert_eq!(group["proxies"], serde_json::json!(["NL-VLESS"]));

    let setup = prepare_sidecar_setup_with_tun(&manual_cfg, false)
        .await
        .unwrap();
    assert_eq!(setup.active_node.as_deref(), Some("NL-VLESS"));
    assert_eq!(setup.available_nodes, vec!["NL-VLESS".to_string()]);

    // 2. FailoverPolicy::AutoFallback + strict_pinning_enabled: allows confirmed selected primary,
    //    while backup candidates are strictly filtered by pinned_ip (excludes US-Mismatch & DE-Frag-None).
    let auto_cfg = TunnelConfig {
        nodes: vec![vless_primary, xhttp_match, xhttp_mismatch, frag_unverified],
        failover_policy: FailoverPolicy::AutoFallback,
        is_pro_allowed: true,
        strict_pinning_enabled: true,
        pinned_ip: Some("198.51.100.10".to_string()),
        selected_node: Some("NL-VLESS".to_string()),
        ..TunnelConfig::default()
    };
    let pro = ProAccessStatus::ProActive {
        plan: ProPlan::Pro,
        expires_at: u64::MAX,
    };
    let auto_plan = build_failover_chain_for_config(&auto_cfg, &BTreeMap::new(), pro);
    assert!(!auto_plan.strict_pinning_blocked);
    assert!(auto_plan.enabled);
    assert_eq!(auto_plan.group_type, "fallback");
    assert_eq!(
        auto_plan.ordered_proxy_names,
        vec!["NL-VLESS".to_string(), "FI-Match".to_string()]
    );

    // 3. AutoFallback + strict_pinning_enabled + pinned_ip=None (e.g. after allow_repin on a
    //    standard VLESS node with exit_ip=None) MUST forbid jumping to other countries/nodes!
    let unpinned_strict_cfg = TunnelConfig {
        nodes: vec![
            ParsedProxyNode::new("NL-VLESS", ProxyProtocol::Vless, "185.10.10.1", 443),
            ParsedProxyNode::new("DE-Backup", ProxyProtocol::Vless, "185.10.10.2", 443),
            ParsedProxyNode::new("US-Backup", ProxyProtocol::Trojan, "185.10.10.3", 443),
        ],
        failover_policy: FailoverPolicy::AutoFallback,
        is_pro_allowed: true,
        strict_pinning_enabled: true,
        pinned_ip: None,
        selected_node: Some("NL-VLESS".to_string()),
        ..TunnelConfig::default()
    };
    let unpinned_plan =
        build_failover_chain_for_config(&unpinned_strict_cfg, &BTreeMap::new(), pro);
    assert!(!unpinned_plan.strict_pinning_blocked);
    assert!(!unpinned_plan.enabled);
    assert_eq!(unpinned_plan.group_type, "select");
    assert_eq!(
        unpinned_plan.ordered_proxy_names,
        vec!["NL-VLESS".to_string()]
    );
    let unpinned_setup = prepare_sidecar_setup_with_tun(&unpinned_strict_cfg, false)
        .await
        .unwrap();
    let parsed_yaml: serde_json::Value = serde_json::from_str(&unpinned_setup.yaml).unwrap();
    assert_eq!(parsed_yaml["proxy-groups"][0]["type"], "select");
    assert_eq!(
        parsed_yaml["proxy-groups"][0]["proxies"],
        serde_json::json!(["NL-VLESS"])
    );

    // 4. AutoFallback + strict_pinning_enabled + pinned_ip=None when primary HAS declared exit_ip
    //    allows ONLY backups sharing that exact declared exit_ip.
    let mut nl_primary =
        ParsedProxyNode::new("NL-Primary", ProxyProtocol::Vless, "185.10.10.1", 443);
    nl_primary.exit_ip = Some("198.51.100.10".to_string());
    let mut nl_xhttp_same =
        ParsedProxyNode::new("NL-XHTTP-Same", ProxyProtocol::Vless, "185.10.10.2", 443);
    nl_xhttp_same.transport = TransportKind::Xhttp;
    nl_xhttp_same.exit_ip = Some("198.51.100.10".to_string());
    let mut de_diff = ParsedProxyNode::new("DE-Diff", ProxyProtocol::Vless, "185.10.10.3", 443);
    de_diff.exit_ip = Some("203.0.113.5".to_string());
    let nl_unk = ParsedProxyNode::new("NL-Unknown", ProxyProtocol::Vless, "185.10.10.4", 443);
    let shared_exit_cfg = TunnelConfig {
        nodes: vec![nl_primary, nl_xhttp_same, de_diff, nl_unk],
        failover_policy: FailoverPolicy::AutoFallback,
        is_pro_allowed: true,
        strict_pinning_enabled: true,
        pinned_ip: None,
        selected_node: Some("NL-Primary".to_string()),
        ..TunnelConfig::default()
    };
    let shared_plan = build_failover_chain_for_config(&shared_exit_cfg, &BTreeMap::new(), pro);
    assert!(shared_plan.enabled);
    assert_eq!(shared_plan.group_type, "fallback");
    assert_eq!(
        shared_plan.ordered_proxy_names,
        vec!["NL-Primary".to_string(), "NL-XHTTP-Same".to_string()]
    );
}
