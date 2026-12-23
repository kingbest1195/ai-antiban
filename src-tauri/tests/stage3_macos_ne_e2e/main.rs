//! End-to-end tests for Stage 3 macOS `AppleNeTunnelBackend` (`TunnelBackend`),
//! MIT/GPLv3 process isolation, authenticated Unix-socket IPC (`UnixSocketNeController`),
//! `Contents/Resources/mihomo` resolution, and graceful `MixedPortSidecar` / `PacCompat` fallback.

use std::fs;
use std::path::Path;
use std::sync::Arc;

use tempfile::tempdir;
use zastava_lib::state::{CoreTunnelMode, CoreTunnelTransportMode, FailoverPolicy};
use zastava_lib::tunnel::fakes::FakeMacOsNeController;
use zastava_lib::tunnel::{
    AppleNeTunnelBackend, ParsedProxyNode, ProxyProtocol, SecurityKind, TransportKind,
    TunnelBackend, TunnelCapabilities, TunnelConfig, TunnelLifecycleState, sha256_file_hex,
};

mod signing_and_ipc;
#[cfg(unix)]
mod unix_e2e;

fn free_loopback_port() -> u16 {
    std::net::TcpListener::bind(("127.0.0.1", 0))
        .unwrap()
        .local_addr()
        .unwrap()
        .port()
}

fn create_dummy_mihomo(dir: &Path) -> (std::path::PathBuf, String) {
    let bin = dir.join("mihomo");
    fs::write(&bin, "#!/bin/sh\nsleep 30\n").unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&bin, fs::Permissions::from_mode(0o755)).unwrap();
    }
    let sha = sha256_file_hex(&bin).unwrap();
    (bin, sha)
}

fn sample_tunnel_config(mode: CoreTunnelMode) -> TunnelConfig {
    let mut node = ParsedProxyNode::new("NL-1", ProxyProtocol::Vless, "185.10.10.1", 443);
    node.security = SecurityKind::Reality;
    node.transport = TransportKind::Tcp;
    TunnelConfig {
        profile_id: Some("prof-ne-1".to_string()),
        profile_name: Some("Zastava Mac".to_string()),
        nodes: vec![node],
        mode,
        transport: CoreTunnelTransportMode::Auto,
        failover_policy: FailoverPolicy::AutoFallback,
        mixed_port: free_loopback_port(),
        controller_port: free_loopback_port(),
        controller_secret: "ne-test-controller-secret-12345".to_string(),
        tun_enabled: true,
        is_pro_allowed: true,
        ..TunnelConfig::default()
    }
}

fn signed_gate() -> Arc<dyn Fn() -> TunnelCapabilities + Send + Sync> {
    Arc::new(|| TunnelCapabilities {
        supports_tun: true,
        supports_mixed_port: true,
        signing_gate_reason: None,
    })
}
