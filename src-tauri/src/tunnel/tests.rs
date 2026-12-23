use std::fs;
use std::sync::Arc;

use tempfile::tempdir;

use super::backend::{
    FailClosedSnapshot, TunnelBackend, TunnelConfig, TunnelError, TunnelLifecycleState,
};
use super::clash_api::ClashApiClient;
use super::failover::{
    FailoverTier, build_failover_chain, build_failover_proxy_group_json, classify_node_tier,
};
use super::fakes::{FakeTunnelBackend, FakeTunnelDnsJournal};
use super::integrity::{
    SidecarManifestEntry, normalize_sha256_hex, sha256_file_hex, verify_sidecar_integrity,
};
use super::parser::{ParsedProxyNode, ProxyProtocol, RealityOptions, SecurityKind, TransportKind};
use super::sidecar::{MihomoSidecarManager, platform_tun_capabilities};
use crate::core::pro_token::{ProAccessStatus, ProPlan};
use crate::state::FailoverPolicy;

#[test]
fn integrity_detects_missing_and_tampered_sidecar_and_wintun() {
    let dir = tempdir().unwrap();
    let bin = dir.path().join("mihomo");
    let wt = dir.path().join("wintun.dll");

    assert!(matches!(
        sha256_file_hex(&bin).unwrap_err(),
        TunnelError::SidecarQuarantined(_)
    ));

    fs::write(&bin, b"mihomo-test-payload").unwrap();
    fs::write(&wt, b"wintun-test-payload").unwrap();
    let bin_hash = sha256_file_hex(&bin).unwrap();
    let wt_hash = sha256_file_hex(&wt).unwrap();

    let report = verify_sidecar_integrity(&SidecarManifestEntry {
        binary_path: bin.clone(),
        expected_sha256: bin_hash.to_ascii_uppercase(),
        optional_wintun: Some((wt.clone(), wt_hash.clone())),
    })
    .unwrap();
    assert_eq!(report.binary_sha256, bin_hash);
    assert_eq!(report.wintun_sha256, Some(wt_hash));

    assert!(matches!(
        verify_sidecar_integrity(&SidecarManifestEntry {
            binary_path: bin,
            expected_sha256: "f".repeat(64),
            optional_wintun: None,
        })
        .unwrap_err(),
        TunnelError::IntegrityFailed(_)
    ));
    assert!(normalize_sha256_hex("not-hex").is_err());
}

#[test]
fn clash_api_accepts_only_loopback_ip_literals() {
    assert!(ClashApiClient::new("http://127.0.0.1:19090", "s").is_ok());
    assert!(ClashApiClient::new("http://[::1]:19090", "s").is_ok());
    assert!(ClashApiClient::new("http://0.0.0.0:19090", "s").is_err());
    assert!(ClashApiClient::new("http://192.168.0.1:19090", "s").is_err());
    assert!(ClashApiClient::new("http://localhost:19090", "s").is_err());
    assert!(ClashApiClient::new("https://127.0.0.1:19090", "s").is_err());
}

#[test]
fn failover_orders_reality_fragment_xhttp_for_pro_and_select_for_free() {
    let mut xhttp = ParsedProxyNode::new("xhttp", ProxyProtocol::Vless, "c.example.com", 443);
    xhttp.transport = TransportKind::Xhttp;
    let mut frag = ParsedProxyNode::new("frag", ProxyProtocol::Vless, "1.1.1.1", 443);
    frag.security = SecurityKind::Reality;
    frag.fragment = Some("10-20,10-30,tlshello".to_string());
    let mut reality = ParsedProxyNode::new("real", ProxyProtocol::Vless, "1.1.1.2", 443);
    reality.security = SecurityKind::Reality;
    reality.reality = Some(RealityOptions::default());

    assert_eq!(classify_node_tier(&reality), FailoverTier::RealityTcp);
    assert_eq!(classify_node_tier(&frag), FailoverTier::TlsFragment);
    assert_eq!(classify_node_tier(&xhttp), FailoverTier::Xhttp443);

    let nodes = vec![xhttp, frag, reality];
    let pro_plan = build_failover_chain(
        &nodes,
        ProAccessStatus::ProActive {
            plan: ProPlan::Pro,
            expires_at: u64::MAX,
        },
        FailoverPolicy::AutoFallback,
        false,
        None,
    );
    assert_eq!(pro_plan.ordered_proxy_names, vec!["real", "frag", "xhttp"]);
    let group_json = build_failover_proxy_group_json(&pro_plan);
    assert_eq!(group_json["type"], "fallback");

    let free_plan = build_failover_chain(
        &nodes,
        ProAccessStatus::Free,
        FailoverPolicy::AutoFallback,
        false,
        None,
    );
    assert!(!free_plan.enabled);
    assert_eq!(free_plan.group_type, "select");
}

#[tokio::test]
async fn signing_gate_and_fail_closed_guard_prevent_activation() {
    let caps = platform_tun_capabilities();
    assert!(!caps.supports_tun);
    assert!(caps.supports_mixed_port);

    let dir = tempdir().unwrap();
    let mgr = MihomoSidecarManager::new(dir.path().join("mihomo"), dir.path().to_path_buf());
    let err = mgr
        .start(&TunnelConfig {
            tun_enabled: true,
            ..TunnelConfig::default()
        })
        .await
        .unwrap_err();
    assert!(matches!(err, TunnelError::SigningGateBlocked(_)));

    let journal = Arc::new(FakeTunnelDnsJournal::new());
    let fake = FakeTunnelBackend::new().with_dns_journal(journal.clone());
    let fc_err = fake
        .start(&TunnelConfig {
            fail_closed_guard: FailClosedSnapshot {
                manual_killswitch: true,
                ip_change_cooldown_active: false,
                strict_pinning_blocked: false,
            },
            ..TunnelConfig::default()
        })
        .await
        .unwrap_err();
    assert!(matches!(fc_err, TunnelError::FailClosedActive(_)));
    fake.simulate_crash("test-crash").await.unwrap();
    assert_eq!(journal.rollback_count(), 1);
    assert_eq!(
        fake.status().await.unwrap().state,
        TunnelLifecycleState::Error
    );
}
