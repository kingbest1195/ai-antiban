use super::lifecycle_helpers::reload_if_running;
use super::*;
use crate::tunnel::backend::TunnelStatusCallback;
use crate::tunnel::{
    ParsedProxyNode, ProxyProtocol, TunnelCapabilities, TunnelConfig, TunnelFuture, TunnelStatus,
};
use std::sync::{Arc, Mutex};

struct StubReloadBackend {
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
        Box::pin(async { Ok(()) })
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
