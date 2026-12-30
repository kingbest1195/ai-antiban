//! Sidecar integration test split from `tunnel_parser_e2e.rs` to stay under architecture limits.

#[cfg(unix)]
#[tokio::test]
async fn free_user_sidecar_start_compiles_select_group_even_with_auto_fallback_policy() {
    use std::os::unix::fs::PermissionsExt;
    use zastava_lib::state::FailoverPolicy;
    use zastava_lib::tunnel::{
        MihomoSidecarManager, TunnelBackend, TunnelConfig, parse_profile, sha256_file_hex,
    };

    let dir = tempfile::tempdir().unwrap();
    let bin = dir.path().join("mihomo-stub");
    std::fs::write(&bin, "#!/bin/sh\nsleep 30\n").unwrap();
    let mut perms = std::fs::metadata(&bin).unwrap().permissions();
    perms.set_mode(0o755);
    std::fs::set_permissions(&bin, perms).unwrap();
    let sha = sha256_file_hex(&bin).unwrap();

    let rt_dir = dir.path().join("rt");
    let mgr = MihomoSidecarManager::new(bin, rt_dir.clone())
        .with_expected_sha256(sha)
        .with_readiness_check_for_test(false);
    let prof = parse_profile(
        "vless://11111111-2222-3333-4444-555555555555@185.10.10.1:443?type=tcp&security=reality&pbk=PBK#N1\ntrojan://pw@185.10.10.2:443#N2",
    )
    .unwrap();
    let cfg = TunnelConfig {
        nodes: prof.nodes,
        mixed_port: 49391,
        controller_port: 49392,
        controller_secret: "free-select-sec".to_string(),
        failover_policy: FailoverPolicy::AutoFallback,
        is_pro_allowed: false,
        ..TunnelConfig::default()
    };

    mgr.start(&cfg).await.unwrap();
    let runtime_json: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(rt_dir.join("mihomo-runtime.json")).unwrap())
            .unwrap();
    assert_eq!(runtime_json["proxy-groups"][0]["name"], "ZASTAVA_PROXY");
    assert_eq!(runtime_json["proxy-groups"][0]["type"], "select");
    mgr.stop().await.unwrap();
}
