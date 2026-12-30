//! Tests for multi-subscription library management, cross-profile merging/routing,
//! Decision A2 strict IP pinning conflict modal & repin flow, and `tunnel_active_primary`.

use std::sync::Arc;

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use serde_json::json;
use tempfile::tempdir;

use super::tunnel_library::{
    delete_tunnel_node_core, delete_tunnel_profile_core, ping_tunnel_profile_core,
    select_tunnel_node_in_profile_core,
};
use super::tunnel_nodes::set_provider_tunnel_node_core;
use super::{
    TunnelRuntime, build_tunnel_config, get_tunnel_status_core, import_tunnel_profile_core,
    select_tunnel_node_core_with_repin, start_tunnel_core_with_repin, stop_tunnel_core,
};
use crate::state::AppState;
use crate::tunnel::compile_mihomo::{MihomoCompileOptions, compile_mihomo};
use crate::tunnel::fakes::FakeTunnelBackend;

#[tokio::test]
async fn multi_subscription_library_appends_merges_and_crud_preserves_other_profiles() {
    let _lock = crate::tunnel::profile_store::tunnel_global_test_lock()
        .lock()
        .await;
    let _reset_globals = crate::tunnel::profile_store::TunnelGlobalsResetGuard;
    let dir = tempdir().unwrap();
    let fake = Arc::new(FakeTunnelBackend::new());
    let runtime =
        TunnelRuntime::with_backend(fake.clone()).with_runtime_dir(dir.path().to_path_buf());
    let state = AppState::new_in_memory();

    // 1. Import Subscription A (with sub_url secret + 2 nodes, one named "Germany")
    let sub_a_json = json!({
        "v": 2,
        "id": "sub-a-raw",
        "label": "Sub Alpha",
        "sub_url": "https://sub.invalid/alpha?token=SECRET_ALPHA_1",
        "entry": [{"proto": "https", "host": "185.10.10.1", "port": 443, "username": "u1", "password": "p1"}]
    });
    let sub_a_uri = format!(
        "zastava://{}",
        URL_SAFE_NO_PAD.encode(sub_a_json.to_string().as_bytes())
    );
    let imp_a = import_tunnel_profile_core(
        format!("{sub_a_uri}\nvless://11111111-2222-3333-4444-555555555555@185.10.10.2:443?security=reality&pbk=PBK#Germany"),
        &state,
        &runtime,
    )
    .await
    .unwrap();
    // Standalone import with colliding name "Germany"
    let imp_b = import_tunnel_profile_core(
        "vless://22222222-2222-3333-4444-666666666666@185.10.10.3:443?security=reality&pbk=PBK#Germany\nvless://33333333-2222-3333-4444-777777777777@185.10.10.4:443?security=reality&pbk=PBK#🇳🇱 Netherlands".to_string(),
        &state,
        &runtime,
    )
    .await
    .unwrap();

    // Both profiles are preserved in status.profiles and merged in status.nodes
    let st = get_tunnel_status_core(&state, None, &runtime)
        .await
        .unwrap();
    assert_eq!(st.profiles.len(), 2);
    assert_eq!(st.profiles[0].id, imp_a.id);
    assert!(st.profiles[0].has_source_url);
    assert_eq!(st.profiles[1].id, imp_b.id);
    assert!(!st.profiles[1].has_source_url);
    assert_eq!(st.node_count, 4);

    // Raw source_url secret must never leak in DTO JSON
    let st_json = serde_json::to_string(&st).unwrap();
    assert!(!st_json.contains("SECRET_ALPHA_1"));

    // Colliding "Germany" in profile B was disambiguated cleanly while keeping display_name
    let b_germany = &st.profiles[1].nodes[0];
    assert_eq!(b_germany.display_name, "Germany");
    assert_ne!(b_germany.name, "Germany");
    assert_eq!(b_germany.profile_id, imp_b.id);

    // Provider routing can assign a node from Profile A ("Sub Alpha") and primary from Profile B
    set_provider_tunnel_node_core(
        "anthropic".to_string(),
        Some("Germany".to_string()),
        &state,
        None,
        &runtime,
    )
    .await
    .unwrap();
    select_tunnel_node_in_profile_core(&imp_b.id, &b_germany.name, false, &state, None, &runtime)
        .await
        .unwrap();

    // build_tunnel_config & compile_mihomo merge nodes from ALL profiles
    let cfg = build_tunnel_config(&state, None, &runtime).await;
    assert_eq!(cfg.nodes.len(), 4);
    let compiled = compile_mihomo(
        &cfg.nodes,
        &MihomoCompileOptions {
            selected_node: cfg.selected_node.clone(),
            provider_nodes: cfg.provider_nodes.clone(),
            ..Default::default()
        },
    );
    assert_eq!(compiled.proxy_names.len(), 4);
    assert!(compiled.proxy_names.contains(&"Germany".to_string()));
    assert!(compiled.proxy_names.contains(&b_germany.name));

    // Restart hydration loads entire library from profiles_library.json
    let rt_restarted = TunnelRuntime::with_backend(Arc::new(FakeTunnelBackend::new()))
        .with_runtime_dir(dir.path().to_path_buf());
    let st_restarted = get_tunnel_status_core(&state, None, &rt_restarted)
        .await
        .unwrap();
    assert_eq!(st_restarted.profiles.len(), 2);
    assert_eq!(st_restarted.node_count, 4);

    // ping_tunnel_profile pings only nodes in requested profile
    let pings_b = ping_tunnel_profile_core(&imp_b.id, &state, None, &runtime)
        .await
        .unwrap();
    assert_eq!(pings_b.len(), 2);

    // delete_tunnel_node removes one node from profile B without harming profile A
    let after_del_node =
        delete_tunnel_node_core(&imp_b.id, &b_germany.name, &state, None, &runtime)
            .await
            .unwrap();
    assert_eq!(after_del_node.profiles.len(), 2);
    assert_eq!(after_del_node.node_count, 3);

    // delete_tunnel_profile removes profile B cleanly while preserving profile A
    let after_del_prof = delete_tunnel_profile_core(&imp_b.id, &state, None, &runtime)
        .await
        .unwrap();
    assert_eq!(after_del_prof.profiles.len(), 1);
    assert_eq!(after_del_prof.profiles[0].id, imp_a.id);
}

#[tokio::test]
async fn strict_pinning_conflict_returns_json_and_allow_repin_starts_cleanly() {
    let _lock = crate::tunnel::profile_store::tunnel_global_test_lock()
        .lock()
        .await;
    let _reset_globals = crate::tunnel::profile_store::TunnelGlobalsResetGuard;
    let dir = tempdir().unwrap();
    let fake = Arc::new(FakeTunnelBackend::new());
    let runtime =
        TunnelRuntime::with_backend(fake.clone()).with_runtime_dir(dir.path().to_path_buf());
    let state = AppState::new_in_memory();

    // Legacy v4.3.0 pinned Sweden IP + strict pinning enabled
    state.set_strict_pinning_enabled(true).await.unwrap();
    state
        .set_pinned_ip_for("default", Some("70.34.208.239".to_string()))
        .await
        .unwrap();
    state
        .set_pinned_ip_for("anthropic", Some("70.34.208.239".to_string()))
        .await
        .unwrap();
    state
        .record_ip_history(
            "anthropic::direct",
            crate::state::IpHistoryEntry {
                ip: "70.34.208.239".to_string(),
                country_code: "SE".to_string(),
                asn: None,
                timestamp: 100,
            },
        )
        .await
        .unwrap();

    import_tunnel_profile_core(
        "vless://11111111-2222-3333-4444-555555555555@185.10.10.1:443?security=reality&pbk=PBK#🇳🇱 NL-Core\nvless://22222222-2222-3333-4444-666666666666@185.10.10.2:443?security=reality&pbk=PBK#🇩🇪 DE-Core".to_string(),
        &state,
        &runtime,
    )
    .await
    .unwrap();

    // 1. Starting without allow_repin returns STRICT_PIN_CONFLICT:<json>
    let err = start_tunnel_core_with_repin(&state, None, &runtime, false)
        .await
        .unwrap_err();
    let raw_json = err
        .strip_prefix("STRICT_PIN_CONFLICT:")
        .expect("expected STRICT_PIN_CONFLICT prefix");
    let payload: serde_json::Value = serde_json::from_str(raw_json).unwrap();
    assert_eq!(payload["pinned_ip"], "70.34.208.239");
    assert_eq!(payload["pinned_country"], "SE");
    assert_eq!(payload["target_name"], "🇳🇱 NL-Core");
    assert!(payload["target_exit_ip"].is_null());

    // 2. Starting with allow_repin = true clears stale pin, sets tunnel_active_primary, and starts!
    let started = start_tunnel_core_with_repin(&state, None, &runtime, true)
        .await
        .unwrap();
    assert_eq!(started.state, "running");
    assert_eq!(started.active_node.as_deref(), Some("🇳🇱 NL-Core"));
    let d_after_start = state.get_data().await;
    assert!(d_after_start.v50.tunnel_active_primary);
    assert_eq!(d_after_start.pinned_ip, None);
    assert_eq!(
        d_after_start.v50.pinned_tunnel_node.as_deref(),
        Some("🇳🇱 NL-Core")
    );

    // 3. Simulate live probe pinning resolved IP 185.10.10.1 -> reconnecting SAME node does NOT conflict!
    state
        .set_pinned_ip_for("anthropic", Some("185.10.10.1".to_string()))
        .await
        .unwrap();
    stop_tunnel_core(&state, None, &runtime).await.unwrap();
    assert!(!state.get_data().await.v50.tunnel_active_primary);

    let restarted = start_tunnel_core_with_repin(&state, None, &runtime, false)
        .await
        .unwrap();
    assert_eq!(restarted.state, "running");

    // 4. Selecting a DIFFERENT node while strict_pinning is active returns STRICT_PIN_CONFLICT
    let sel_err = select_tunnel_node_core_with_repin("🇩🇪 DE-Core", false, &state, None, &runtime)
        .await
        .unwrap_err();
    assert!(sel_err.starts_with("STRICT_PIN_CONFLICT:"));

    // 5. Confirming with allow_repin = true updates pin and reloads running tunnel cleanly
    let sel_ok = select_tunnel_node_core_with_repin("🇩🇪 DE-Core", true, &state, None, &runtime)
        .await
        .unwrap();
    assert_eq!(sel_ok.active_node.as_deref(), Some("🇩🇪 DE-Core"));
    assert_eq!(
        state.get_data().await.v50.pinned_tunnel_node.as_deref(),
        Some("🇩🇪 DE-Core")
    );
}

#[tokio::test]
async fn macos_sysext_enabled_gating_and_parser() {
    use super::tunnel_pinning::parse_macos_sysext_enabled;
    let active_out = "*\t*\tW6955PMSX3\tio.zastava.desktop.packet-tunnel (5.0.0-4/1)\tZastava Packet Tunnel\t[activated enabled]\n";
    assert!(parse_macos_sysext_enabled(active_out));
    let pending_out = "\t*\tW6955PMSX3\tio.zastava.desktop.packet-tunnel (5.0.0-4/1)\tZastava Packet Tunnel\t[activated waiting for user]\n";
    assert!(!parse_macos_sysext_enabled(pending_out));
    assert!(!parse_macos_sysext_enabled("0 extension(s)\n"));

    let _lock = crate::tunnel::profile_store::tunnel_global_test_lock()
        .lock()
        .await;
    let _reset_globals = crate::tunnel::profile_store::TunnelGlobalsResetGuard;
    let dir = tempdir().unwrap();
    let fake = Arc::new(FakeTunnelBackend::new().with_capabilities(
        crate::tunnel::TunnelCapabilities {
            supports_tun: true,
            supports_mixed_port: true,
            signing_gate_reason: None,
        },
    ));
    let runtime =
        TunnelRuntime::with_backend(fake.clone()).with_runtime_dir(dir.path().to_path_buf());
    let state = AppState::new_in_memory();

    state.write().await.v50.tunnel_mode = crate::state::CoreTunnelMode::SmartAiTunnel;
    let smart_dto = get_tunnel_status_core(&state, None, &runtime)
        .await
        .unwrap();
    assert_eq!(smart_dto.macos_sysext_enabled, None);

    state.write().await.v50.tunnel_mode = crate::state::CoreTunnelMode::FullVpnExceptRu;
    crate::tunnel::TunnelBackend::start(
        fake.as_ref(),
        &crate::tunnel::TunnelConfig {
            tun_enabled: true,
            ..Default::default()
        },
    )
    .await
    .unwrap();
    let elev_dto = get_tunnel_status_core(&state, None, &runtime)
        .await
        .unwrap();
    assert!(elev_dto.tun_elevated);
    assert_eq!(elev_dto.macos_sysext_enabled, None);
}

#[tokio::test]
async fn refresh_tunnel_profile_localizes_fail_closed_errors_ru() {
    let _lock = crate::tunnel::profile_store::tunnel_global_test_lock()
        .lock()
        .await;
    let _reset_globals = crate::tunnel::profile_store::TunnelGlobalsResetGuard;

    let fake = Arc::new(FakeTunnelBackend::new());
    let runtime = TunnelRuntime::with_backend(fake);
    runtime.mark_hydration_attempted();
    let state = AppState::new_in_memory();
    let guard = crate::proxy::NetworkGuard::new();

    // Manual kill-switch
    guard.set_manual_killswitch(true, &state).await;
    let err = super::tunnel_library::refresh_tunnel_profile_core(
        "prof-1",
        &state,
        Some(&guard),
        &runtime,
    )
    .await
    .unwrap_err();
    assert!(
        err.contains("Включён ручной Kill-Switch"),
        "expected localized kill-switch error, got: {err}"
    );
    assert!(
        !err.contains("manual kill-switch is active"),
        "raw English leaked: {err}"
    );

    // Cooldown without kill-switch
    guard.set_manual_killswitch(false, &state).await;
    state
        .start_ip_change_cooldown_with_reason(3600, "unexpected_ip_change")
        .await
        .unwrap();
    let err_cd = super::tunnel_library::refresh_tunnel_profile_core(
        "prof-1",
        &state,
        Some(&guard),
        &runtime,
    )
    .await
    .unwrap_err();
    assert!(
        err_cd.contains("Защита сети временно заблокировала запуск туннеля"),
        "expected localized cooldown error, got: {err_cd}"
    );
    assert!(
        !err_cd.contains("ip-change cooldown"),
        "raw English leaked: {err_cd}"
    );
}
