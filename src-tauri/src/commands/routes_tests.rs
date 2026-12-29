use super::*;
use crate::tunnel::backend::TunnelStatusCallback;
use crate::tunnel::{
    TunnelActiveBackend, TunnelBackend, TunnelCapabilities, TunnelConfig, TunnelError,
    TunnelFuture, TunnelLifecycleState, TunnelStatus,
};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

struct MockTunBackend {
    stopped: AtomicUsize,
    fail_stop: std::sync::atomic::AtomicBool,
}

impl TunnelBackend for MockTunBackend {
    fn capabilities(&self) -> TunnelCapabilities {
        TunnelCapabilities {
            supports_tun: true,
            supports_mixed_port: true,
            signing_gate_reason: None,
        }
    }
    fn start<'a>(&'a self, _: &'a TunnelConfig) -> TunnelFuture<'a, Result<(), TunnelError>> {
        Box::pin(async { Ok(()) })
    }
    fn reload<'a>(&'a self, _: &'a TunnelConfig) -> TunnelFuture<'a, Result<(), TunnelError>> {
        Box::pin(async { Ok(()) })
    }
    fn reset_connections<'a>(
        &'a self,
        _: &'a [String],
    ) -> TunnelFuture<'a, Result<usize, TunnelError>> {
        Box::pin(async { Ok(0) })
    }
    fn stop<'a>(&'a self) -> TunnelFuture<'a, Result<(), TunnelError>> {
        self.stopped.fetch_add(1, Ordering::SeqCst);
        let fail = self.fail_stop.load(Ordering::SeqCst);
        Box::pin(async move {
            if fail {
                Err(TunnelError::ClashApiError("stop failed".to_string()))
            } else {
                Ok(())
            }
        })
    }
    fn status<'a>(&'a self) -> TunnelFuture<'a, Result<TunnelStatus, TunnelError>> {
        let st = TunnelStatus {
            state: TunnelLifecycleState::Running,
            active_backend: TunnelActiveBackend::TunGated,
            tun_elevated: true,
            mixed_port: Some(49421),
            ..TunnelStatus::default()
        };
        Box::pin(async move { Ok(st) })
    }
    fn select_node<'a>(
        &'a self,
        _: &'a str,
        _: &'a str,
    ) -> TunnelFuture<'a, Result<(), TunnelError>> {
        Box::pin(async { Ok(()) })
    }
    fn set_status_callback(&self, _: TunnelStatusCallback) {}
}

#[tokio::test]
async fn bind_direct_route_allows_with_external_tun_and_stops_conflicting_tun_mode() {
    let state = crate::state::AppState::new_in_memory();
    let guard = proxy::NetworkGuard::new();
    let backend = Arc::new(MockTunBackend {
        stopped: AtomicUsize::new(0),
        fail_stop: std::sync::atomic::AtomicBool::new(false),
    });
    let runtime = crate::commands::tunnel::TunnelRuntime::with_backend(backend.clone());

    // Without external VPN/TUN -> fail-closed rejection, backend NOT stopped.
    let err = bind_provider_route_core_with_vpn_probe(
        "anthropic",
        Some(routing::DIRECT_ROUTE_ID),
        &state,
        &guard,
        &runtime,
        || false,
    )
    .await
    .unwrap_err();
    assert!(err.contains("домашнего IP"));
    assert_eq!(backend.stopped.load(Ordering::SeqCst), 0);

    // If stop() fails while switching to DIRECT_ROUTE_ID, route state must NOT be mutated.
    backend.fail_stop.store(true, Ordering::SeqCst);
    let stop_err = bind_provider_route_core_with_vpn_probe(
        "anthropic",
        Some(routing::DIRECT_ROUTE_ID),
        &state,
        &guard,
        &runtime,
        || true,
    )
    .await
    .unwrap_err();
    assert!(stop_err.contains("stop failed"));
    assert_eq!(backend.stopped.load(Ordering::SeqCst), 1);
    assert!(
        !state
            .get_data()
            .await
            .provider_routes
            .contains_key("anthropic")
    );

    // With external VPN/TUN (e.g. Happ) -> allowed and stops conflicting tun_mode backend.
    backend.fail_stop.store(false, Ordering::SeqCst);
    bind_provider_route_core_with_vpn_probe(
        "anthropic",
        Some(routing::DIRECT_ROUTE_ID),
        &state,
        &guard,
        &runtime,
        || true,
    )
    .await
    .unwrap();
    assert_eq!(backend.stopped.load(Ordering::SeqCst), 2);
    assert_eq!(
        state
            .get_data()
            .await
            .provider_routes
            .get("anthropic")
            .map(String::as_str),
        Some(routing::DIRECT_ROUTE_ID)
    );
    assert!(!state.get_data().await.v50.tunnel_active_primary);
}
