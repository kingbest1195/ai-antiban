#[cfg(unix)]
use std::fs;
use std::sync::Arc;

use serde_json::json;
use tempfile::tempdir;

use super::MockClashServer;
#[cfg(unix)]
use super::sample_reality_node;
use zastava_lib::commands::tunnel::{
    TunnelRuntime, build_tunnel_config, get_tunnel_status_core, import_tunnel_profile_core,
};
use zastava_lib::state::AppState;
use zastava_lib::tunnel::fakes::FakeTunnelBackend;
use zastava_lib::tunnel::{ClashApiClient, OutlinePrefixForwarder};
#[cfg(unix)]
use zastava_lib::tunnel::{
    FailClosedSnapshot, MihomoSidecarManager, TunnelBackend, TunnelChannelStatus, TunnelConfig,
    TunnelError, TunnelLifecycleState, sha256_file_hex,
};

#[tokio::test]
async fn e2e_per_session_random_controller_secret_and_ephemeral_ports() {
    let state = AppState::new_in_memory();
    let rt1 = TunnelRuntime::with_backend(Arc::new(FakeTunnelBackend::new()));
    let rt2 = TunnelRuntime::with_backend(Arc::new(FakeTunnelBackend::new()));

    let cfg1a = build_tunnel_config(&state, None, &rt1).await;
    let cfg1b = build_tunnel_config(&state, None, &rt1).await;
    let cfg2 = build_tunnel_config(&state, None, &rt2).await;

    assert!(!cfg1a.controller_secret.is_empty());
    assert_eq!(cfg1a.controller_secret.len(), 32);
    assert_eq!(cfg1a.controller_secret, cfg1b.controller_secret);
    assert_ne!(cfg1a.controller_secret, cfg2.controller_secret);

    assert_ne!(cfg1a.mixed_port, 0);
    assert_ne!(cfg1a.controller_port, 0);
    assert_ne!(cfg1a.mixed_port, cfg1a.controller_port);
    assert_eq!(cfg1a.mixed_port, cfg1b.mixed_port);
    assert_eq!(cfg1a.controller_port, cfg1b.controller_port);
    assert!(cfg1a.mixed_port != 18080 || cfg1a.controller_port != 19090);

    let dbg = format!("{cfg1a:?}");
    assert!(
        !dbg.contains(&cfg1a.controller_secret),
        "TunnelConfig::Debug leaked controller_secret"
    );
    assert!(dbg.contains("***"));
}

#[tokio::test]
async fn e2e_import_tunnel_profile_dispatches_https_and_happ_to_ssrf_and_keeps_honest_stopped() {
    let _lock = super::wave2a_lifecycle_proxy::MIXED_PORT_GLOBAL_TEST_LOCK
        .lock()
        .await;
    let _guard = super::wave2a_lifecycle_proxy::MixedPortGuard;
    let dir = tempdir().unwrap();
    let state = AppState::new_in_memory();
    let runtime = TunnelRuntime::new_in_dir(dir.path().to_path_buf());

    for bad_sub in [
        "https://127.1/sub",
        "https://0x7f.1/sub",
        "happ://add/https://127.1/sub",
        "happ://add/https%3A%2F%2F0x7f.1%2Fsub",
        "http://sub.example.com/sub",
    ] {
        let err = import_tunnel_profile_core(bad_sub.to_string(), &state, &runtime)
            .await
            .unwrap_err();
        assert!(
            err.to_ascii_lowercase().contains("unsafe subscription url"),
            "expected SSRF / unsafe URL rejection for '{bad_sub}', got: {err}"
        );
        assert!(
            !err.contains("unsupported proxy scheme"),
            "must not fall through to sync UnsupportedScheme for '{bad_sub}': {err}"
        );
    }

    // Encrypted happ://crypto / happ://crypt5 still returns PROPRIETARY_HAPP:
    let enc_err =
        import_tunnel_profile_core("happ://crypto/ABCDEF123456".to_string(), &state, &runtime)
            .await
            .unwrap_err();
    assert!(enc_err.starts_with("PROPRIETARY_HAPP:"));

    // Unwrapped happ://add/vless://... succeeds and keeps Stage 1 honest "stopped" + "pac_compat"
    let imported = import_tunnel_profile_core(
        "happ://add/vless://11111111-2222-3333-4444-555555555555@185.10.10.1:443?security=reality&pbk=PUBKEY_SECRET#Happ-VLESS".to_string(),
        &state,
        &runtime,
    )
    .await
    .unwrap();
    assert_eq!(imported.source_kind, "happ_open");
    assert_eq!(imported.node_count, 1);

    let status = get_tunnel_status_core(&state, None, &runtime)
        .await
        .unwrap();
    assert_eq!(status.state, "stopped");
    assert_eq!(status.active_backend, "pac_compat");
    assert_eq!(status.profile_id.as_deref(), Some(imported.id.as_str()));
    assert_eq!(status.node_count, 1);
}

#[cfg(unix)]
#[tokio::test]
async fn e2e_sidecar_reload_stops_active_child_when_fail_closed_engages() {
    use std::os::unix::fs::PermissionsExt;

    let dir = tempdir().unwrap();
    let bin_path = dir.path().join("mihomo-stub");
    fs::write(&bin_path, "#!/bin/sh\nsleep 30\n").unwrap();
    let mut perms = fs::metadata(&bin_path).unwrap().permissions();
    perms.set_mode(0o755);
    fs::set_permissions(&bin_path, perms).unwrap();

    let sha = sha256_file_hex(&bin_path).unwrap();
    let rt_dir = dir.path().join("rt");
    let mgr = MihomoSidecarManager::new(bin_path, rt_dir.clone())
        .with_expected_sha256(sha)
        .with_readiness_check_for_test(false);

    let server = MockClashServer::start("sec-123", json!({"connections": []}), json!({})).await;
    let cfg = TunnelConfig {
        nodes: vec![sample_reality_node("NL-1", None)],
        mixed_port: 49210,
        controller_port: server.addr.port(),
        controller_secret: "sec-123".to_string(),
        ..TunnelConfig::default()
    };

    mgr.start(&cfg).await.unwrap();
    let running = mgr.status().await.unwrap();
    assert_eq!(running.state, TunnelLifecycleState::Running);
    assert!(rt_dir.join("mihomo-runtime.json").is_file());

    let mut fc_cfg = cfg.clone();
    fc_cfg.fail_closed_guard = FailClosedSnapshot {
        manual_killswitch: true,
        ip_change_cooldown_active: false,
        strict_pinning_blocked: false,
    };
    let err = mgr.reload(&fc_cfg).await.unwrap_err();
    assert!(matches!(err, TunnelError::FailClosedActive(_)));

    let after = mgr.status().await.unwrap();
    assert_eq!(after.state, TunnelLifecycleState::Stopped);
    assert_eq!(after.channel_status, TunnelChannelStatus::Inactive);
    assert!(after.fail_closed_active);
    assert!(!rt_dir.join("mihomo-runtime.json").exists());
}

#[tokio::test]
async fn e2e_outline_upstream_resolution_and_clash_api_url_segments() {
    assert_eq!(
        OutlinePrefixForwarder::resolve_upstream("185.10.10.1", 8388)
            .await
            .unwrap()
            .to_string(),
        "185.10.10.1:8388"
    );
    assert!(
        OutlinePrefixForwarder::resolve_upstream("127.0.0.1", 8388)
            .await
            .is_err()
    );
    assert!(
        OutlinePrefixForwarder::resolve_upstream("localhost", 8388)
            .await
            .is_err()
    );
    assert!(
        OutlinePrefixForwarder::resolve_upstream("nonexistent.invalid", 8388)
            .await
            .is_err()
    );

    let secret = "seg-secret";
    let conns = json!({
        "connections": [
            { "id": "conn id 1", "metadata": { "host": "api.openai.com", "destinationIP": "1.1.1.1" } }
        ]
    });
    let server = MockClashServer::start(secret, conns, json!({})).await;
    let client = ClashApiClient::from_loopback_port(server.addr.port(), secret).unwrap();
    let closed = client
        .reset_connections_for_hosts(&["api.openai.com".to_string()])
        .await
        .unwrap();
    assert_eq!(closed, 1);
    assert_eq!(
        server.deleted_ids.lock().unwrap().as_slice(),
        &["conn%20id%201".to_string()]
    );
}
