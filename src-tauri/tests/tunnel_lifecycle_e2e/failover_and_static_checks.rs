use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use serde_json::json;
use tempfile::tempdir;

use zastava_lib::commands::tunnel::{
    TunnelRuntime, get_tunnel_status_core, import_tunnel_profile_core,
    set_tunnel_transport_mode_core,
};
use zastava_lib::core::pro_token::{ProAccessStatus, ProPlan};
use zastava_lib::proxy::NetworkGuard;
use zastava_lib::state::{AppState, AppStateData, CoreTunnelTransportMode, FailoverPolicy};
use zastava_lib::tunnel::fakes::{FakeTunnelBackend, FakeTunnelDnsJournal};
use zastava_lib::tunnel::{
    ClashApiClient, FailClosedSnapshot, MihomoSidecarManager, SidecarManifestEntry, TunnelBackend,
    TunnelChannelStatus, TunnelConfig, TunnelDnsJournalPort, TunnelError, TunnelLifecycleState,
    build_failover_chain, build_failover_chain_with_exits, fail_closed_snapshot_from,
    platform_tun_capabilities, resolve_channel_status, sha256_file_hex,
};

use super::{
    MockClashServer, sample_fragment_node, sample_reality_node, sample_xhttp_node,
    wave2a_lifecycle_proxy,
};

#[tokio::test]
async fn e2e_integrity_quarantine_fail_closed_and_crash_dns_rollback() {
    let _lock = wave2a_lifecycle_proxy::MIXED_PORT_GLOBAL_TEST_LOCK
        .lock()
        .await;
    let _guard = wave2a_lifecycle_proxy::MixedPortGuard;

    let dir = tempdir().unwrap();
    let missing_bin = dir.path().join("mihomo-missing");
    let runtime_dir = dir.path().join("rt");
    let journal = Arc::new(FakeTunnelDnsJournal::new());
    journal.record_dns_override("utun99").unwrap();

    // 1. Missing binary -> SidecarQuarantined + fail_closed_active + Quarantined state
    let mgr_missing = MihomoSidecarManager::new(missing_bin.clone(), runtime_dir.clone())
        .with_dns_journal(journal.clone());
    let err = mgr_missing
        .start(&TunnelConfig::default())
        .await
        .unwrap_err();
    assert!(matches!(err, TunnelError::SidecarQuarantined(_)));
    let st = mgr_missing.status().await.unwrap();
    assert_eq!(st.state, TunnelLifecycleState::Quarantined);
    assert!(st.fail_closed_active);
    assert!(st.integrity_error.is_some());

    // 2. Corrupted binary -> IntegrityFailed + fail_closed_active
    let tampered_bin = dir.path().join("mihomo-tampered");
    fs::write(&tampered_bin, b"tampered-binary-bytes").unwrap();
    let expected_hash = "0".repeat(64);
    let mgr_tampered = MihomoSidecarManager::new(tampered_bin.clone(), runtime_dir.clone())
        .with_expected_sha256(expected_hash.clone())
        .with_dns_journal(journal.clone());
    let err2 = mgr_tampered
        .start(&TunnelConfig::default())
        .await
        .unwrap_err();
    assert!(matches!(err2, TunnelError::IntegrityFailed(_)));
    let st2 = mgr_tampered.status().await.unwrap();
    assert_eq!(st2.state, TunnelLifecycleState::Error);
    assert!(st2.fail_closed_active);
    assert!(st2.integrity_error.unwrap().contains("SHA-256 mismatch"));

    // 3. Signing capability gate: unsigned builds keep supports_tun = false
    let caps = platform_tun_capabilities();
    assert!(!caps.supports_tun);
    assert!(caps.signing_gate_reason.is_some());
    let gated_err = mgr_tampered
        .start(&TunnelConfig {
            tun_enabled: true,
            ..TunnelConfig::default()
        })
        .await
        .unwrap_err();
    assert!(matches!(gated_err, TunnelError::SigningGateBlocked(_)));

    // 4. Fail-closed NetworkGuard invariant blocks activation even with valid binary hash
    let real_hash = sha256_file_hex(&tampered_bin).unwrap();
    let mgr_valid = MihomoSidecarManager::new(tampered_bin.clone(), runtime_dir.clone())
        .with_expected_sha256(real_hash.clone())
        .with_dns_journal(journal.clone());
    let app_data = AppStateData {
        manual_killswitch: true,
        ..AppStateData::default()
    };
    let guard = NetworkGuard::new();
    let app_state = AppState::new(app_data, None);
    let snap = fail_closed_snapshot_from(&app_state.get_data().await, Some(&guard));
    assert!(snap.is_blocked());
    let fc_err = mgr_valid
        .start(&TunnelConfig {
            fail_closed_guard: snap,
            ..TunnelConfig::default()
        })
        .await
        .unwrap_err();
    assert!(matches!(fc_err, TunnelError::FailClosedActive(_)));

    // 4b. Verify ip_change_cooldown_until and NetworkGuard manual killswitch also block activation
    let cooldown_data = AppStateData {
        ip_change_cooldown_until: Some(i64::MAX),
        ..AppStateData::default()
    };
    assert!(fail_closed_snapshot_from(&cooldown_data, Some(&guard)).is_blocked());

    let guard_ks = NetworkGuard::new();
    let ks_state = AppState::new_in_memory();
    guard_ks.set_manual_killswitch(true, &ks_state).await;
    assert!(fail_closed_snapshot_from(&AppStateData::default(), Some(&guard_ks)).is_blocked());

    // 5. Simulated crash via FakeTunnelBackend + Layer 3 status + DNS journal rollback
    let fake_with_manifest = Arc::new(
        FakeTunnelBackend::new()
            .with_dns_journal(journal.clone())
            .with_manifest(SidecarManifestEntry {
                binary_path: missing_bin,
                expected_sha256: expected_hash,
                optional_wintun: None,
            }),
    );
    let rt = TunnelRuntime::with_backend(fake_with_manifest.clone());
    let q_err = fake_with_manifest
        .start(&TunnelConfig::default())
        .await
        .unwrap_err();
    assert!(matches!(q_err, TunnelError::SidecarQuarantined(_)));
    let dto = get_tunnel_status_core(&AppState::new_in_memory(), None, &rt)
        .await
        .unwrap();
    assert_eq!(dto.state, "quarantined");
    assert!(dto.fail_closed_active);
    assert!(!dto.tun_available);

    fake_with_manifest.simulate_crash("SIGKILL").await.unwrap();
    assert_eq!(journal.rollback_count(), 1);
    let crashed_status = fake_with_manifest.status().await.unwrap();
    assert_eq!(crashed_status.state, TunnelLifecycleState::Error);
    assert!(crashed_status.fail_closed_active);
    assert_eq!(journal.recorded_tags(), vec!["utun99".to_string()]);
}

#[tokio::test]
async fn e2e_f3_pro_failover_chain_pinning_and_free_gating() {
    let nodes = vec![
        sample_xhttp_node("FI-XHTTP", Some("198.51.100.10")),
        sample_fragment_node("DE-Frag"),
        sample_reality_node("NL-Reality", Some("198.51.100.10")),
        sample_xhttp_node("US-XHTTP-OtherIP", Some("203.0.113.99")),
    ];

    // ProActive orders Reality TCP -> TLS Fragment -> XHTTP :443
    let pro_active = ProAccessStatus::ProActive {
        plan: ProPlan::Pro,
        expires_at: u64::MAX,
    };
    let pro_plan = build_failover_chain(
        &nodes,
        pro_active,
        FailoverPolicy::AutoFallback,
        false,
        None,
    );
    assert!(pro_plan.enabled);
    assert_eq!(pro_plan.group_type, "fallback");
    assert_eq!(
        pro_plan.ordered_proxy_names,
        vec![
            "NL-Reality".to_string(),
            "DE-Frag".to_string(),
            "FI-XHTTP".to_string(),
            "US-XHTTP-OtherIP".to_string()
        ]
    );

    // ProGrace also retains auto-failover
    let pro_grace = ProAccessStatus::ProGrace {
        plan: ProPlan::Pro,
        expires_at: 100,
        grace_until: 200,
    };
    let grace_plan =
        build_failover_chain(&nodes, pro_grace, FailoverPolicy::AutoFallback, false, None);
    assert!(grace_plan.enabled);

    // strict_pinning_enabled excludes nodes with mismatched exit_ip
    let pinned_plan = build_failover_chain(
        &nodes,
        pro_active,
        FailoverPolicy::AutoFallback,
        true,
        Some("198.51.100.10"),
    );
    assert!(!pinned_plan.strict_pinning_blocked);
    assert!(
        !pinned_plan
            .ordered_proxy_names
            .contains(&"US-XHTTP-OtherIP".to_string())
    );
    assert!(
        pinned_plan
            .ordered_proxy_names
            .contains(&"NL-Reality".to_string())
    );
    assert!(
        pinned_plan
            .ordered_proxy_names
            .contains(&"FI-XHTTP".to_string())
    );

    // strict_pinning_enabled blocks if NO node matches pinned exit IP
    let mut exit_map = BTreeMap::new();
    exit_map.insert("DE-Frag".to_string(), "203.0.113.88".to_string());
    let blocked_plan = build_failover_chain_with_exits(
        &nodes,
        &exit_map,
        pro_active,
        FailoverPolicy::AutoFallback,
        true,
        Some("192.0.2.77"),
    );
    assert!(blocked_plan.strict_pinning_blocked);
    assert!(blocked_plan.ordered_proxy_names.is_empty());

    // Free users keep manual selection (zero auto-failover)
    let free_plan = build_failover_chain(
        &nodes,
        ProAccessStatus::Free,
        FailoverPolicy::AutoFallback,
        false,
        None,
    );
    assert!(!free_plan.enabled);
    assert_eq!(free_plan.group_type, "select");
    assert_eq!(
        resolve_channel_status(
            true,
            FailoverPolicy::AutoFallback,
            ProAccessStatus::Free,
            Some("NL-Reality"),
            &nodes
        ),
        TunnelChannelStatus::Manual
    );

    // Simulated primary Reality degradation -> XHTTP backup yields BackupStable
    let fake = FakeTunnelBackend::new();
    fake.start(&TunnelConfig {
        nodes: nodes.clone(),
        is_pro_allowed: true,
        failover_policy: FailoverPolicy::AutoFallback,
        ..TunnelConfig::default()
    })
    .await
    .unwrap();
    assert_eq!(
        fake.status().await.unwrap().channel_status,
        TunnelChannelStatus::Primary
    );
    fake.simulate_failover_to("FI-XHTTP").await;
    assert_eq!(
        fake.status().await.unwrap().channel_status,
        TunnelChannelStatus::BackupStable
    );

    // Clash REST API GET /proxies/ZASTAVA_PROXY verification
    let server = MockClashServer::start(
        "s1",
        json!({}),
        json!({
            "name": "ZASTAVA_PROXY",
            "type": "Fallback",
            "now": "FI-XHTTP",
            "all": ["NL-Reality", "DE-Frag", "FI-XHTTP"]
        }),
    )
    .await;
    let api = ClashApiClient::from_loopback_port(server.addr.port(), "s1").unwrap();
    let group = api.get_group_status("ZASTAVA_PROXY").await.unwrap();
    assert_eq!(group.now.as_deref(), Some("FI-XHTTP"));
}

#[tokio::test]
async fn e2e_clash_api_rejects_non_loopback_urls_and_layers_happ_error() {
    let _lock = wave2a_lifecycle_proxy::MIXED_PORT_GLOBAL_TEST_LOCK
        .lock()
        .await;
    let _guard = wave2a_lifecycle_proxy::MixedPortGuard;
    for bad in [
        "http://0.0.0.0:9090",
        "http://192.168.1.50:9090",
        "http://8.8.8.8:9090",
        "http://evil.example.com:9090",
        "https://127.0.0.1:9090",
        "http://user:pass@127.0.0.1:9090",
        "http://127.0.0.1",
    ] {
        let err = ClashApiClient::new(bad, "secret").unwrap_err();
        assert!(
            matches!(err, TunnelError::InvalidConfig(_)),
            "expected InvalidConfig for {bad}, got {err:?}"
        );
    }

    let state = AppState::new_in_memory();
    let runtime = TunnelRuntime::with_backend(Arc::new(FakeTunnelBackend::new()));
    let happ_err = import_tunnel_profile_core(
        "happ://crypt5/AbCdEfGhIjKlMnOp".to_string(),
        &state,
        &runtime,
    )
    .await
    .unwrap_err();
    assert!(happ_err.starts_with("PROPRIETARY_HAPP:"));

    let dto =
        set_tunnel_transport_mode_core(CoreTunnelTransportMode::PacCompat, &state, None, &runtime)
            .await
            .unwrap();
    assert_eq!(dto.transport_mode, CoreTunnelTransportMode::PacCompat);
    assert_eq!(dto.active_backend, "pac_compat");
}

#[test]
fn static_zero_lolbin_and_gplv3_boundary_scan_for_tunnel_module() {
    let tunnel_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("src")
        .join("tunnel");
    let mut rs_files = Vec::new();
    collect_rs_files(&tunnel_dir, &mut rs_files);
    assert!(!rs_files.is_empty());

    let forbidden_lolbins = [
        "powershell",
        "cmd.exe",
        "schtasks",
        "sc.exe",
        "netstat",
        "tasklist",
        "tzutil",
    ];

    for path in rs_files {
        let content = fs::read_to_string(&path).unwrap();
        let lower = content.to_ascii_lowercase();
        for tool in forbidden_lolbins {
            assert!(
                !lower.contains(tool),
                "Zero-LOLBin violation: '{}' contains forbidden token '{}'",
                path.display(),
                tool
            );
        }
        assert!(
            !(lower.contains("extern \"c\"") && lower.contains("mihomo")),
            "GPLv3 FFI boundary violation in '{}'",
            path.display()
        );
    }

    // FailClosedSnapshot default check
    assert!(!FailClosedSnapshot::default().is_blocked());
}

fn collect_rs_files(dir: &Path, out: &mut Vec<PathBuf>) {
    for entry in fs::read_dir(dir).unwrap() {
        let entry = entry.unwrap();
        let p = entry.path();
        if p.is_dir() {
            collect_rs_files(&p, out);
        } else if p.extension().and_then(|e| e.to_str()) == Some("rs") {
            out.push(p);
        }
    }
}
