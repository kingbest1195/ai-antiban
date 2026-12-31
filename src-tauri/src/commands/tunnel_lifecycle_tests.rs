use super::lifecycle_helpers::reload_if_running;
use super::*;
use crate::tunnel::backend::TunnelStatusCallback;
use crate::tunnel::{
    ParsedProxyNode, ProxyProtocol, TunnelCapabilities, TunnelConfig, TunnelFuture, TunnelStatus,
};
use std::sync::{Arc, Mutex};

struct StubReloadBackend {
    next_start_err: Mutex<Option<TunnelError>>,
    next_reload_err: Mutex<Option<TunnelError>>,
    tun_elevated: Mutex<bool>,
    last_error: Mutex<Option<String>>,
}

impl crate::tunnel::TunnelBackend for StubReloadBackend {
    fn capabilities(&self) -> TunnelCapabilities {
        TunnelCapabilities {
            supports_tun: true,
            supports_mixed_port: true,
            signing_gate_reason: None,
        }
    }
    fn start<'a>(&'a self, _cfg: &'a TunnelConfig) -> TunnelFuture<'a, Result<(), TunnelError>> {
        let err = self.next_start_err.lock().unwrap().take();
        Box::pin(async move {
            match err {
                Some(e) => Err(e),
                None => Ok(()),
            }
        })
    }
    fn reload<'a>(&'a self, _cfg: &'a TunnelConfig) -> TunnelFuture<'a, Result<(), TunnelError>> {
        let err = self.next_reload_err.lock().unwrap().take();
        Box::pin(async move {
            match err {
                Some(e) => Err(e),
                None => Ok(()),
            }
        })
    }
    fn reset_connections<'a>(
        &'a self,
        _hosts: &'a [String],
    ) -> TunnelFuture<'a, Result<usize, TunnelError>> {
        Box::pin(async { Ok(0) })
    }
    fn stop<'a>(&'a self) -> TunnelFuture<'a, Result<(), TunnelError>> {
        Box::pin(async { Ok(()) })
    }
    fn stop_keeping_fail_closed<'a>(
        &'a self,
        _reason: &'a str,
    ) -> TunnelFuture<'a, Result<(), TunnelError>> {
        Box::pin(async { Ok(()) })
    }
    fn status<'a>(&'a self) -> TunnelFuture<'a, Result<TunnelStatus, TunnelError>> {
        let tun_elevated = *self.tun_elevated.lock().unwrap();
        let last_error = self.last_error.lock().unwrap().clone();
        Box::pin(async move {
            Ok(TunnelStatus {
                state: TunnelLifecycleState::Running,
                active_backend: if tun_elevated {
                    TunnelActiveBackend::TunGated
                } else {
                    TunnelActiveBackend::MixedPortSidecar
                },
                tun_elevated,
                last_error,
                ..TunnelStatus::default()
            })
        })
    }
    fn select_node<'a>(
        &'a self,
        _group: &'a str,
        _node: &'a str,
    ) -> TunnelFuture<'a, Result<(), TunnelError>> {
        Box::pin(async { Ok(()) })
    }
    fn test_node_delay<'a>(
        &'a self,
        _node: &'a str,
        _timeout_ms: u32,
    ) -> TunnelFuture<'a, Result<u32, TunnelError>> {
        Box::pin(async { Ok(50) })
    }
    fn set_status_callback(&self, _callback: TunnelStatusCallback) {}
}

#[tokio::test]
async fn reload_if_running_does_not_poison_tun_uac_declined_without_elevation_declined() {
    let stub = Arc::new(StubReloadBackend {
        next_start_err: Mutex::new(None),
        next_reload_err: Mutex::new(None),
        tun_elevated: Mutex::new(false),
        last_error: Mutex::new(Some("NE approval required".to_string())),
    });
    let rt = TunnelRuntime::with_backend(stub.clone());
    let state = AppState::new_in_memory();
    {
        let mut w = state.write().await;
        w.v50.tunnel_mode = CoreTunnelMode::FullVpnExceptRu;
        w.v50.transport_mode = CoreTunnelTransportMode::Auto;
        w.v50.tunnel_profile_id = Some("p1".to_string());
    }
    *rt.active_profile.write().await = Some(super::super::tunnel::ActiveTunnelProfile {
        id: "p1".to_string(),
        name: "test".to_string(),
        nodes: vec![ParsedProxyNode::new(
            "NL",
            ProxyProtocol::Vless,
            "1.2.3.4",
            443,
        )],
        source_url: None,
    });
    rt.mark_hydration_attempted();
    assert!(!rt.is_tun_uac_declined());

    // Ok reload with !tun_elevated + last_error (macOS NE fallback) must NOT poison tun_uac_declined.
    reload_if_running(&state, None, &rt).await.unwrap();
    assert!(
        !rt.is_tun_uac_declined(),
        "NE fallback with last_error must not poison tun_uac_declined on Ok reload"
    );

    // Ok reload with !tun_elevated + last_error=None (WinTun silent UAC decline fallback) MUST mark declined.
    *stub.last_error.lock().unwrap() = None;
    reload_if_running(&state, None, &rt).await.unwrap();
    assert!(rt.is_tun_uac_declined());

    // Reload failing with non-ElevationDeclined error must NOT poison tun_uac_declined.
    rt.mark_tun_uac_declined(false);
    *stub.next_reload_err.lock().unwrap() = Some(TunnelError::ClashApiError("boom".to_string()));
    assert!(reload_if_running(&state, None, &rt).await.is_err());
    assert!(!rt.is_tun_uac_declined());

    // Reload failing with ElevationDeclined MUST set tun_uac_declined.
    *stub.next_reload_err.lock().unwrap() = Some(TunnelError::ElevationDeclined("uac".to_string()));
    assert!(reload_if_running(&state, None, &rt).await.is_err());
    assert!(rt.is_tun_uac_declined());
}

struct StubIdleBackend {
    state: TunnelLifecycleState,
    reported_backend: TunnelActiveBackend,
    reported_tun_elevated: bool,
}

impl crate::tunnel::TunnelBackend for StubIdleBackend {
    fn capabilities(&self) -> TunnelCapabilities {
        TunnelCapabilities {
            supports_tun: true,
            supports_mixed_port: true,
            signing_gate_reason: None,
        }
    }
    fn start<'a>(&'a self, _cfg: &'a TunnelConfig) -> TunnelFuture<'a, Result<(), TunnelError>> {
        Box::pin(async { Ok(()) })
    }
    fn reload<'a>(&'a self, _cfg: &'a TunnelConfig) -> TunnelFuture<'a, Result<(), TunnelError>> {
        Box::pin(async { Ok(()) })
    }
    fn reset_connections<'a>(
        &'a self,
        _hosts: &'a [String],
    ) -> TunnelFuture<'a, Result<usize, TunnelError>> {
        Box::pin(async { Ok(0) })
    }
    fn stop<'a>(&'a self) -> TunnelFuture<'a, Result<(), TunnelError>> {
        Box::pin(async { Ok(()) })
    }
    fn stop_keeping_fail_closed<'a>(
        &'a self,
        _reason: &'a str,
    ) -> TunnelFuture<'a, Result<(), TunnelError>> {
        Box::pin(async { Ok(()) })
    }
    fn status<'a>(&'a self) -> TunnelFuture<'a, Result<TunnelStatus, TunnelError>> {
        let state = self.state;
        let active_backend = self.reported_backend;
        let tun_elevated = self.reported_tun_elevated;
        Box::pin(async move {
            Ok(TunnelStatus {
                state,
                active_backend,
                tun_elevated,
                ..TunnelStatus::default()
            })
        })
    }
    fn select_node<'a>(
        &'a self,
        _group: &'a str,
        _node: &'a str,
    ) -> TunnelFuture<'a, Result<(), TunnelError>> {
        Box::pin(async { Ok(()) })
    }
    fn test_node_delay<'a>(
        &'a self,
        _node: &'a str,
        _timeout_ms: u32,
    ) -> TunnelFuture<'a, Result<u32, TunnelError>> {
        Box::pin(async { Ok(0) })
    }
    fn set_status_callback(&self, _callback: TunnelStatusCallback) {}
}

#[tokio::test]
async fn idle_tunnel_status_does_not_report_active_sidecar_or_tun_elevated() {
    for non_running in [
        TunnelLifecycleState::Stopped,
        TunnelLifecycleState::Starting,
        TunnelLifecycleState::Error,
        TunnelLifecycleState::Quarantined,
    ] {
        let stub = Arc::new(StubIdleBackend {
            state: non_running,
            reported_backend: TunnelActiveBackend::MixedPortSidecar,
            reported_tun_elevated: true,
        });
        let rt = TunnelRuntime::with_backend(stub);
        rt.mark_hydration_attempted();
        let state = AppState::new_in_memory();
        {
            let mut w = state.write().await;
            w.v50.transport_mode = CoreTunnelTransportMode::Auto;
            w.v50.tunnel_mode = CoreTunnelMode::SmartAiTunnel;
        }
        let dto = get_tunnel_status_core(&state, None, &rt).await.unwrap();
        assert_eq!(dto.state, non_running.as_str());
        assert_eq!(
            dto.active_backend, "pac_compat",
            "non-running state {:?} must not advertise active sidecar",
            non_running
        );
        assert!(
            !dto.tun_elevated,
            "non-running state {:?} must not advertise tun_elevated=true",
            non_running
        );
        assert_eq!(dto.channel_status, "inactive");
    }
}

#[tokio::test]
async fn manual_start_clears_stale_non_killswitch_cooldown_and_localizes_errors() {
    let _lock = crate::tunnel::profile_store::tunnel_global_test_lock()
        .lock()
        .await;
    let _reset_globals = crate::tunnel::profile_store::TunnelGlobalsResetGuard;

    let dir = tempfile::tempdir().unwrap();
    let state_path = dir.path().join("state.json");
    let state = AppState::load_or_default(state_path.clone());
    let fake = Arc::new(crate::tunnel::fakes::FakeTunnelBackend::new());
    let rt = TunnelRuntime::with_backend(fake).with_runtime_dir(dir.path().to_path_buf());
    *rt.active_profile.write().await = Some(super::super::tunnel::ActiveTunnelProfile {
        id: "p1".to_string(),
        name: "test".to_string(),
        nodes: vec![ParsedProxyNode::new(
            "NL",
            ProxyProtocol::Vless,
            "1.2.3.4",
            443,
        )],
        source_url: None,
    });
    {
        let mut w = state.write().await;
        w.v50.tunnel_profile_id = Some("p1".to_string());
        w.v50.transport_mode = CoreTunnelTransportMode::Auto;
        w.v50.tunnel_mode = CoreTunnelMode::SmartAiTunnel;
    }
    rt.mark_hydration_attempted();

    // Seed non-killswitch cooldown (even active / future): failed start must preserve it,
    // while a successful manual start clears & persists it.
    state
        .start_ip_change_cooldown_with_reason(3600, "unexpected_ip_change")
        .await
        .unwrap();
    let fail_stub = Arc::new(StubReloadBackend {
        next_start_err: Mutex::new(Some(TunnelError::ClashApiError("boom".to_string()))),
        next_reload_err: Mutex::new(None),
        tun_elevated: Mutex::new(false),
        last_error: Mutex::new(None),
    });
    let rt_fail = TunnelRuntime::with_backend(fail_stub).with_runtime_dir(dir.path().to_path_buf());
    *rt_fail.active_profile.write().await = Some(super::super::tunnel::ActiveTunnelProfile {
        id: "p1".to_string(),
        name: "test".to_string(),
        nodes: vec![ParsedProxyNode::new(
            "NL",
            ProxyProtocol::Vless,
            "1.2.3.4",
            443,
        )],
        source_url: None,
    });
    rt_fail.mark_hydration_attempted();
    assert!(
        start_tunnel_core_with_repin(&state, None, &rt_fail, false)
            .await
            .is_err()
    );
    let data_after_fail = state.get_data().await;
    assert!(data_after_fail.ip_change_cooldown_until.is_some());
    assert_eq!(
        data_after_fail.ip_change_cooldown_reason.as_deref(),
        Some("unexpected_ip_change")
    );
    let disk_after_fail: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(&state_path).unwrap()).unwrap();
    assert!(!disk_after_fail["ip_change_cooldown_until"].is_null());

    let _ = start_tunnel_core_with_repin(&state, None, &rt, false)
        .await
        .unwrap();
    let data = state.get_data().await;
    assert_eq!(data.ip_change_cooldown_until, None);
    assert_eq!(data.ip_change_cooldown_reason, None);
    let disk: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(&state_path).unwrap()).unwrap();
    assert!(disk["ip_change_cooldown_until"].is_null());
    assert!(disk["ip_change_cooldown_reason"].is_null());

    // Verify reload_if_running and save_routing_rules_core return clean Russian errors.
    let stub = Arc::new(StubReloadBackend {
        next_start_err: Mutex::new(None),
        next_reload_err: Mutex::new(Some(TunnelError::FailClosedActive(
            "strict IP pinning excluded all available tunnel nodes".to_string(),
        ))),
        tun_elevated: Mutex::new(false),
        last_error: Mutex::new(None),
    });
    let rt_err = TunnelRuntime::with_backend(stub.clone());
    *rt_err.active_profile.write().await = Some(super::super::tunnel::ActiveTunnelProfile {
        id: "p1".to_string(),
        name: "test".to_string(),
        nodes: vec![ParsedProxyNode::new(
            "NL",
            ProxyProtocol::Vless,
            "1.2.3.4",
            443,
        )],
        source_url: None,
    });
    rt_err.mark_hydration_attempted();

    let reload_err = reload_if_running(&state, None, &rt_err).await.unwrap_err();
    assert!(
        reload_err.contains("Строгая привязка IP исключила все доступные узлы туннеля"),
        "expected Russian localization from reload_if_running, got: {reload_err}"
    );
    assert!(
        !reload_err.contains("strict IP pinning excluded"),
        "raw English leaked in reload_if_running: {reload_err}"
    );

    *stub.next_reload_err.lock().unwrap() = Some(TunnelError::FailClosedActive(
        "strict IP pinning excluded all available tunnel nodes".to_string(),
    ));
    let routing_err = super::super::tunnel_routing::save_routing_rules_core(
        crate::state::TunnelRoutingConfig::default(),
        &state,
        None,
        &rt_err,
    )
    .await
    .unwrap_err();
    assert!(
        routing_err.contains("Строгая привязка IP исключила все доступные узлы туннеля"),
        "expected Russian localization from save_routing_rules_core, got: {routing_err}"
    );
    assert!(
        !routing_err.contains("strict IP pinning excluded"),
        "raw English leaked in save_routing_rules_core: {routing_err}"
    );
}

#[tokio::test]
async fn set_tunnel_mode_clears_non_killswitch_cooldown_and_hides_fail_closed_jargon() {
    use super::lifecycle_helpers::set_tunnel_mode_core;
    use crate::commands::tunnel::tunnel_pinning::format_tunnel_error_ru;

    let _lock = crate::tunnel::profile_store::tunnel_global_test_lock()
        .lock()
        .await;
    let _reset_globals = crate::tunnel::profile_store::TunnelGlobalsResetGuard;

    let err_msg = format_tunnel_error_ru(&TunnelError::FailClosedActive(
        "ip-change cooldown or network guard block is active".to_string(),
    ));
    assert!(
        err_msg.contains("Защита остановила запуск подключения:"),
        "expected plain Russian message, got: {err_msg}"
    );
    assert!(
        !err_msg.to_ascii_lowercase().contains("fail-closed"),
        "jargon leaked: {err_msg}"
    );

    let state = AppState::new_in_memory();
    let fake = Arc::new(crate::tunnel::fakes::FakeTunnelBackend::new());
    let rt = TunnelRuntime::with_backend(fake);
    *rt.active_profile.write().await = Some(super::super::tunnel::ActiveTunnelProfile {
        id: "p1".to_string(),
        name: "test".to_string(),
        nodes: vec![ParsedProxyNode::new(
            "SE",
            ProxyProtocol::Vless,
            "70.34.208.239",
            443,
        )],
        source_url: None,
    });
    {
        let mut w = state.write().await;
        w.v50.tunnel_profile_id = Some("p1".to_string());
        w.v50.transport_mode = CoreTunnelTransportMode::Auto;
        w.v50.tunnel_mode = CoreTunnelMode::SmartAiTunnel;
    }
    rt.mark_hydration_attempted();
    start_tunnel_core_with_repin(&state, None, &rt, false)
        .await
        .unwrap();

    // Active non-killswitch cooldown is cleared when user explicitly switches mode while running.
    state
        .start_ip_change_cooldown_with_reason(1800, "unexpected_ip_change")
        .await
        .unwrap();
    let dto = set_tunnel_mode_core(CoreTunnelMode::FullVpnExceptRu, &state, None, &rt)
        .await
        .unwrap();
    assert_eq!(dto.tunnel_mode, CoreTunnelMode::FullVpnExceptRu);
    assert_eq!(state.get_data().await.ip_change_cooldown_until, None);

    // Under manual_killswitch, cooldown must NOT be cleared and mode reload stays blocked.
    state
        .start_ip_change_cooldown_with_reason(1800, "unexpected_ip_change")
        .await
        .unwrap();
    state.set_manual_killswitch_saved(true).await.unwrap();
    let res = set_tunnel_mode_core(CoreTunnelMode::SmartAiTunnel, &state, None, &rt).await;
    assert!(res.is_err());
    assert!(state.get_data().await.ip_change_cooldown_until.is_some());
}
