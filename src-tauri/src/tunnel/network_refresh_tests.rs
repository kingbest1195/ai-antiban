use std::collections::BTreeSet;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use super::*;
use crate::tunnel::fakes::FakeTunnelBackend;
use crate::tunnel::{
    ParsedProxyNode, ProxyProtocol, TunnelCapabilities, TunnelFuture, TunnelStatus,
};

struct CountingBackend {
    inner: FakeTunnelBackend,
    starts: AtomicUsize,
    stops: AtomicUsize,
    stops_fc: AtomicUsize,
    reloads: AtomicUsize,
}

impl CountingBackend {
    fn new() -> Self {
        Self {
            inner: FakeTunnelBackend::new(),
            starts: AtomicUsize::new(0),
            stops: AtomicUsize::new(0),
            stops_fc: AtomicUsize::new(0),
            reloads: AtomicUsize::new(0),
        }
    }
}

impl TunnelBackend for CountingBackend {
    fn capabilities(&self) -> TunnelCapabilities {
        self.inner.capabilities()
    }
    fn start<'a>(&'a self, cfg: &'a TunnelConfig) -> TunnelFuture<'a, Result<(), TunnelError>> {
        self.starts.fetch_add(1, Ordering::SeqCst);
        self.inner.start(cfg)
    }
    fn reload<'a>(&'a self, cfg: &'a TunnelConfig) -> TunnelFuture<'a, Result<(), TunnelError>> {
        self.reloads.fetch_add(1, Ordering::SeqCst);
        self.inner.reload(cfg)
    }
    fn reset_connections<'a>(
        &'a self,
        h: &'a [String],
    ) -> TunnelFuture<'a, Result<usize, TunnelError>> {
        self.inner.reset_connections(h)
    }
    fn stop<'a>(&'a self) -> TunnelFuture<'a, Result<(), TunnelError>> {
        self.stops.fetch_add(1, Ordering::SeqCst);
        self.inner.stop()
    }
    fn stop_keeping_fail_closed<'a>(
        &'a self,
        reason: &'a str,
    ) -> TunnelFuture<'a, Result<(), TunnelError>> {
        self.stops_fc.fetch_add(1, Ordering::SeqCst);
        self.inner.stop_keeping_fail_closed(reason)
    }
    fn status<'a>(&'a self) -> TunnelFuture<'a, Result<TunnelStatus, TunnelError>> {
        self.inner.status()
    }
}

#[test]
fn debounce_predicate_enforces_1500ms_window() {
    assert!(should_trigger_refresh(None, 0, NETWORK_REFRESH_DEBOUNCE_MS));
    assert!(!should_trigger_refresh(Some(1000), 2000, 1500));
    assert!(!should_trigger_refresh(Some(1000), 2499, 1500));
    assert!(should_trigger_refresh(Some(1000), 2500, 1500));
    assert!(should_trigger_refresh(Some(1000), 5000, 1500));
}

#[test]
fn virtual_adapter_filter_blocks_virtual_and_accepts_physical() {
    for (name, desc) in [
        ("vEthernet (WSL)", "Hyper-V Virtual Ethernet Adapter"),
        ("Tailscale", "Tailscale Tunnel"),
        ("Zastava Tunnel", "Wintun Userspace Tunnel"),
        ("Ethernet 3", "Hyper-V Virtual Ethernet Adapter"),
        ("vEthernet (Default Switch)", "Hyper-V"),
        ("DockerNAT", "Docker Desktop"),
        ("wg0", "WireGuard Tunnel"),
        ("OpenVPN", "TAP-Windows Adapter V9"),
        ("Local Area Connection", "VMware Virtual Ethernet Adapter"),
        (
            "VirtualBox Host-Only",
            "VirtualBox Host-Only Ethernet Adapter",
        ),
        (
            "Npcap Loopback Adapter",
            "Microsoft KM-TEST Loopback Adapter",
        ),
    ] {
        assert!(
            is_virtual_adapter_name(name, desc),
            "expected virtual adapter to be filtered: {name} / {desc}"
        );
    }

    for (name, desc) in [
        ("Wi-Fi", "Intel(R) Wi-Fi 6 AX201 160MHz"),
        ("Ethernet", "Realtek PCIe GbE Family Controller"),
        ("Ethernet 2", "Intel(R) Ethernet Controller I225-V"),
    ] {
        assert!(
            !is_virtual_adapter_name(name, desc),
            "expected physical adapter to be accepted: {name} / {desc}"
        );
    }
}

#[test]
fn physical_adapter_candidate_checks_type_up_and_ip() {
    assert!(!is_physical_adapter_candidate(
        IF_TYPE_SOFTWARE_LOOPBACK,
        true,
        "Loopback",
        "",
        true
    ));
    assert!(!is_physical_adapter_candidate(
        IF_TYPE_TUNNEL,
        true,
        "Ethernet",
        "Realtek",
        true
    ));
    assert!(!is_physical_adapter_candidate(
        IF_TYPE_ETHERNET_CSMACD,
        false,
        "Ethernet",
        "Realtek",
        true
    ));
    assert!(!is_physical_adapter_candidate(
        IF_TYPE_IEEE80211,
        true,
        "Wi-Fi",
        "Intel Wi-Fi 6",
        false
    ));
    assert!(!is_physical_adapter_candidate(
        IF_TYPE_ETHERNET_CSMACD,
        true,
        "vEthernet (WSL)",
        "",
        true
    ));
    assert!(is_physical_adapter_candidate(
        IF_TYPE_IEEE80211,
        true,
        "Wi-Fi",
        "Intel(R) Wi-Fi 6",
        true
    ));
    assert!(is_physical_adapter_candidate(
        IF_TYPE_ETHERNET_CSMACD,
        true,
        "Ethernet",
        "Realtek PCIe GbE",
        true
    ));
}

#[test]
fn wake_decision_keeps_alive_when_running_and_restarts_only_when_dead() {
    assert_eq!(
        decide_wake_action(TunnelLifecycleState::Running),
        WakeAction::RebindOnly
    );
    assert_eq!(
        decide_wake_action(TunnelLifecycleState::Starting),
        WakeAction::RebindOnly
    );
    assert_eq!(
        decide_wake_action(TunnelLifecycleState::Stopped),
        WakeAction::RestartRequired
    );
    assert_eq!(
        decide_wake_action(TunnelLifecycleState::Error),
        WakeAction::RestartRequired
    );
    assert_eq!(
        decide_wake_action(TunnelLifecycleState::Quarantined),
        WakeAction::Noop
    );
}

#[test]
fn route_inputs_changed_detects_iface_and_ddns_ip_rotation() {
    let mut a = BTreeSet::new();
    a.insert("198.51.100.1".parse().unwrap());
    let mut b = a.clone();
    assert!(!has_route_inputs_changed(Some("en0"), &a, Some("en0"), &b));
    assert!(has_route_inputs_changed(Some("en0"), &a, Some("en1"), &b));
    b.insert("198.51.100.2".parse().unwrap());
    assert!(has_route_inputs_changed(Some("en0"), &a, Some("en0"), &b));
}

struct StubClashServer {
    port: u16,
    stop: Arc<std::sync::atomic::AtomicBool>,
    delete_hits: Arc<AtomicUsize>,
    handle: Option<std::thread::JoinHandle<()>>,
}

impl StubClashServer {
    fn bind(addr: &str) -> Self {
        use std::io::{ErrorKind, Read, Write};
        let listener = std::net::TcpListener::bind(addr).unwrap();
        let port = listener.local_addr().unwrap().port();
        listener.set_nonblocking(true).unwrap();
        let stop = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let stop_c = Arc::clone(&stop);
        let delete_hits = Arc::new(AtomicUsize::new(0));
        let delete_hits_c = Arc::clone(&delete_hits);
        let handle = std::thread::spawn(move || {
            while !stop_c.load(Ordering::SeqCst) {
                match listener.accept() {
                    Ok((mut stream, _)) => {
                        let mut buf = [0u8; 1024];
                        let n = stream.read(&mut buf).unwrap_or(0);
                        let req = String::from_utf8_lossy(&buf[..n]);
                        let resp = if req.starts_with("DELETE /connections") {
                            delete_hits_c.fetch_add(1, Ordering::SeqCst);
                            b"HTTP/1.1 204 No Content\r\nContent-Length: 0\r\nConnection: close\r\n\r\n".as_slice()
                        } else {
                            b"HTTP/1.1 200 OK\r\nContent-Length: 18\r\nConnection: close\r\n\r\n{\"version\":\"1.19\"}".as_slice()
                        };
                        let _ = stream.write_all(resp);
                    }
                    Err(e) if e.kind() == ErrorKind::WouldBlock => {
                        std::thread::sleep(Duration::from_millis(5));
                    }
                    Err(_) => break,
                }
            }
        });
        Self {
            port,
            stop,
            delete_hits,
            handle: Some(handle),
        }
    }

    fn delete_hits(&self) -> usize {
        self.delete_hits.load(Ordering::SeqCst)
    }
}

static ROUTE_SNAPSHOT_TEST_LOCK: LazyLock<tokio::sync::Mutex<()>> =
    LazyLock::new(|| tokio::sync::Mutex::new(()));

impl Drop for StubClashServer {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
        if let Some(h) = self.handle.take() {
            let _ = h.join();
        }
    }
}

#[test]
fn wake_rebind_guard_tracks_nested_scopes_and_clears_on_drop() {
    fn early_return_with_guard() -> bool {
        let _g = enter_wake_rebind();
        is_wake_rebind_in_flight()
    }

    assert!(!is_wake_rebind_in_flight());
    {
        let outer = enter_wake_rebind();
        assert!(is_wake_rebind_in_flight());
        {
            let inner = enter_wake_rebind();
            assert!(is_wake_rebind_in_flight());
            drop(inner);
        }
        assert!(
            is_wake_rebind_in_flight(),
            "dropping inner nested guard must not clear outer guard"
        );
        drop(outer);
    }
    assert!(!is_wake_rebind_in_flight());
    assert!(early_return_with_guard());
    assert!(!is_wake_rebind_in_flight());
}

#[test]
fn decide_wake_rebind_outcome_requires_live_probe_on_wake() {
    assert!(!decide_wake_rebind_outcome(true, false));
    assert!(decide_wake_rebind_outcome(true, true));
    assert!(decide_wake_rebind_outcome(false, false));
    assert!(decide_wake_rebind_outcome(false, true));
}

#[tokio::test]
async fn handle_wake_returns_restart_required_when_status_running_but_controller_dead() {
    let dead_port = std::net::TcpListener::bind(("127.0.0.1", 0))
        .unwrap()
        .local_addr()
        .unwrap()
        .port();
    let cfg = TunnelConfig {
        nodes: vec![ParsedProxyNode::new(
            "NL-1",
            ProxyProtocol::Vless,
            "185.10.10.1",
            443,
        )],
        controller_port: dead_port,
        ..TunnelConfig::default()
    };
    let backend = Arc::new(CountingBackend::new());
    let dyn_backend: Arc<dyn TunnelBackend> = backend.clone();
    dyn_backend.start(&cfg).await.unwrap();

    assert_eq!(
        handle_wake_or_network_change(&dyn_backend, &cfg, "os_wake").await,
        NetworkRefreshAction::RestartRequired
    );

    let zero_port_cfg = TunnelConfig {
        controller_port: 0,
        ..cfg
    };
    assert_eq!(
        handle_wake_or_network_change(&dyn_backend, &zero_port_cfg, "os_wake").await,
        NetworkRefreshAction::RestartRequired
    );
}

#[tokio::test]
async fn status_poll_during_wake_rebind_guard_keeps_fail_closed_armed() {
    use crate::commands::tunnel::{
        TunnelRuntime, get_tunnel_status_core, import_tunnel_profile_core, start_tunnel_core,
        suspend_tunnel_for_fail_closed,
    };
    use crate::proxy::NetworkGuard;
    use crate::state::AppState;
    use crate::tunnel::profile_store::{
        TunnelGlobalsResetGuard, active_mixed_port_addr, is_tunnel_fail_closed,
        notify_tunnel_fail_closed_suspend, tunnel_global_test_lock,
    };

    let _lock = tunnel_global_test_lock().lock().await;
    let _reset = TunnelGlobalsResetGuard;
    struct SleepReset;
    impl Drop for SleepReset {
        fn drop(&mut self) {
            clear_sleep_state();
        }
    }
    let _sleep_reset = SleepReset;

    let state = AppState::new_in_memory();
    let guard = NetworkGuard::new();
    let backend = Arc::new(CountingBackend::new());
    let rt = TunnelRuntime::with_backend(backend);

    import_tunnel_profile_core(
        "vless://11111111-2222-3333-4444-555555555555@185.10.10.1:443?type=tcp&security=reality&pbk=PUBKEY#NL-1"
            .to_string(),
        &state,
        &rt,
    )
    .await
    .unwrap();
    start_tunnel_core(&state, Some(&guard), &rt).await.unwrap();
    set_os_sleep_active(true);
    notify_tunnel_fail_closed_suspend();
    suspend_tunnel_for_fail_closed(&state, Some(&guard), &rt)
        .await
        .unwrap();

    // Simulate the mid-wake window: take_tunnel_sleeping() cleared TUNNEL_SLEEPING while
    // WakeRebindGuard is still held.
    let wake_guard = enter_wake_rebind();
    assert!(take_tunnel_sleeping());
    let mid_wake = get_tunnel_status_core(&state, Some(&guard), &rt)
        .await
        .unwrap();
    assert!(mid_wake.fail_closed_active);
    assert!(is_tunnel_fail_closed());
    assert_eq!(active_mixed_port_addr(), None);

    drop(wake_guard);
    let post_wake = get_tunnel_status_core(&state, Some(&guard), &rt)
        .await
        .unwrap();
    assert!(!post_wake.fail_closed_active);
    assert!(!is_tunnel_fail_closed());
}

#[tokio::test]
async fn handle_wake_rebinds_without_restart_when_alive_and_restarts_when_dead() {
    let _snap_lock = ROUTE_SNAPSHOT_TEST_LOCK.lock().await;
    let stub = StubClashServer::bind("127.0.0.1:0");
    let cfg = TunnelConfig {
        nodes: vec![ParsedProxyNode::new(
            "NL-1",
            ProxyProtocol::Vless,
            "185.10.10.1",
            443,
        )],
        controller_port: stub.port,
        ..TunnelConfig::default()
    };
    let backend = Arc::new(CountingBackend::new());
    let dyn_backend: Arc<dyn TunnelBackend> = backend.clone();

    // Dead backend on wake -> RestartRequired
    assert_eq!(
        handle_wake_or_network_change(&dyn_backend, &cfg, "os_wake").await,
        NetworkRefreshAction::RestartRequired
    );
    // Dead backend on NetworkChanged -> Noop
    assert_eq!(
        handle_wake_or_network_change(&dyn_backend, &cfg, "network_changed").await,
        NetworkRefreshAction::Noop
    );

    // Alive backend with live controller on wake -> RebindOnly, ZERO stop/start calls!
    dyn_backend.start(&cfg).await.unwrap();
    let before_starts = backend.starts.load(Ordering::SeqCst);
    *LAST_ROUTE_SNAPSHOT
        .lock()
        .unwrap_or_else(|e| e.into_inner()) = None;
    let outcome = handle_wake_or_network_change(&dyn_backend, &cfg, "os_wake").await;
    assert!(matches!(
        outcome,
        NetworkRefreshAction::Rebound {
            connections_closed: true,
            ..
        }
    ));
    assert_eq!(backend.starts.load(Ordering::SeqCst), before_starts);
    assert_eq!(backend.stops.load(Ordering::SeqCst), 0);

    // Seed a different previous interface/DDNS snapshot -> reload triggered without restart
    let mut old_ips = BTreeSet::new();
    old_ips.insert("203.0.113.7".parse().unwrap());
    *LAST_ROUTE_SNAPSHOT
        .lock()
        .unwrap_or_else(|e| e.into_inner()) = Some(("fake-old-iface".to_string().into(), old_ips));
    let mut new_ips = BTreeSet::new();
    new_ips.insert("198.51.100.42".parse().unwrap());
    let before_reloads = backend.reloads.load(Ordering::SeqCst);
    let outcome2 = handle_wake_or_network_change_inner(
        &dyn_backend,
        &cfg,
        "network_changed",
        Some((Some("en1".to_string()), new_ips)),
    )
    .await;
    assert!(matches!(
        outcome2,
        NetworkRefreshAction::Rebound { reloaded: true, .. }
    ));
    assert_eq!(backend.reloads.load(Ordering::SeqCst), before_reloads + 1);
    assert_eq!(backend.starts.load(Ordering::SeqCst), before_starts);
    assert_eq!(backend.stops.load(Ordering::SeqCst), 0);
}

#[tokio::test]
async fn os_sleep_keeps_backend_alive_and_wake_rebinds_without_restart() {
    use crate::commands::tunnel::{
        TunnelRuntime, import_tunnel_profile_core, resume_tunnel_if_eligible, start_tunnel_core,
        suspend_tunnel_for_fail_closed,
    };
    use crate::proxy::NetworkGuard;
    use crate::state::AppState;
    use crate::tunnel::profile_store::{
        TunnelGlobalsResetGuard, is_tunnel_fail_closed, notify_tunnel_fail_closed_suspend,
        tunnel_global_test_lock,
    };

    let _lock = tunnel_global_test_lock().lock().await;
    let _snap_lock = ROUTE_SNAPSHOT_TEST_LOCK.lock().await;
    let _reset = TunnelGlobalsResetGuard;
    struct SleepReset;
    impl Drop for SleepReset {
        fn drop(&mut self) {
            clear_sleep_state();
        }
    }
    let _sleep_reset = SleepReset;

    let state = AppState::new_in_memory();
    let guard = NetworkGuard::new();
    let backend = Arc::new(CountingBackend::new());
    let rt = TunnelRuntime::with_backend(backend.clone());

    import_tunnel_profile_core(
        "vless://11111111-2222-3333-4444-555555555555@185.10.10.1:443?type=tcp&security=reality&pbk=PUBKEY#NL-1"
            .to_string(),
        &state,
        &rt,
    )
    .await
    .unwrap();
    start_tunnel_core(&state, Some(&guard), &rt).await.unwrap();
    assert_eq!(backend.starts.load(Ordering::SeqCst), 1);
    let ctrl_addr = rt
        .backend()
        .status()
        .await
        .unwrap()
        .controller_addr
        .unwrap();
    let stub = StubClashServer::bind(&ctrl_addr);

    // 1. OS WillSleep keeps elevated backend alive while arming fail-closed.
    set_os_sleep_active(true);
    notify_tunnel_fail_closed_suspend();
    assert!(is_tunnel_fail_closed());
    let susp = suspend_tunnel_for_fail_closed(&state, Some(&guard), &rt)
        .await
        .unwrap();
    assert_eq!(susp.state, "running");
    assert!(susp.fail_closed_active);
    assert!(is_tunnel_sleeping());
    assert_eq!(backend.stops.load(Ordering::SeqCst), 0);
    assert_eq!(backend.stops_fc.load(Ordering::SeqCst), 0);

    // 2. OS DidWake with alive backend and live controller rebinds in place (NO start() restart / NO UAC!).
    set_os_sleep_active(false);
    let resumed = resume_tunnel_if_eligible(&state, Some(&guard), &rt)
        .await
        .unwrap();
    assert_eq!(resumed.state, "running");
    assert!(!is_tunnel_sleeping());
    assert!(!is_tunnel_fail_closed());
    assert_eq!(backend.starts.load(Ordering::SeqCst), 1);

    // 3. OS DidWake when cached status is still Running but controller died during sleep
    //    MUST fall back to full restart instead of opening fail-closed against a dead sidecar.
    set_os_sleep_active(true);
    suspend_tunnel_for_fail_closed(&state, Some(&guard), &rt)
        .await
        .unwrap();
    drop(stub);
    set_os_sleep_active(false);
    let restarted = resume_tunnel_if_eligible(&state, Some(&guard), &rt)
        .await
        .unwrap();
    assert_eq!(restarted.state, "running");
    assert!(!restarted.fail_closed_active);
    assert!(!is_tunnel_fail_closed());
    assert_eq!(backend.starts.load(Ordering::SeqCst), 2);

    // 4. OS DidWake when backend genuinely stopped during sleep falls back to full restart.
    set_os_sleep_active(true);
    suspend_tunnel_for_fail_closed(&state, Some(&guard), &rt)
        .await
        .unwrap();
    backend.inner.stop().await.unwrap();
    set_os_sleep_active(false);
    let restarted2 = resume_tunnel_if_eligible(&state, Some(&guard), &rt)
        .await
        .unwrap();
    assert_eq!(restarted2.state, "running");
    assert_eq!(backend.starts.load(Ordering::SeqCst), 3);
}

#[tokio::test]
async fn network_changed_without_route_change_does_not_close_connections_or_flush_dns() {
    let _snap_lock = ROUTE_SNAPSHOT_TEST_LOCK.lock().await;
    let stub = StubClashServer::bind("127.0.0.1:0");
    let cfg = TunnelConfig {
        nodes: vec![ParsedProxyNode::new(
            "NL-1",
            ProxyProtocol::Vless,
            "185.10.10.1",
            443,
        )],
        primary_interface: Some("en0".to_string()),
        controller_port: stub.port,
        ..TunnelConfig::default()
    };
    let backend = Arc::new(CountingBackend::new());
    let dyn_backend: Arc<dyn TunnelBackend> = backend.clone();
    dyn_backend.start(&cfg).await.unwrap();

    let mut ips = BTreeSet::new();
    ips.insert("198.51.100.10".parse().unwrap());
    *LAST_ROUTE_SNAPSHOT
        .lock()
        .unwrap_or_else(|e| e.into_inner()) = Some((Some("en0".to_string()), ips.clone()));

    let outcome = handle_wake_or_network_change_inner(
        &dyn_backend,
        &cfg,
        "network_changed",
        Some((Some("en0".to_string()), ips.clone())),
    )
    .await;
    assert_eq!(
        outcome,
        NetworkRefreshAction::Rebound {
            reloaded: false,
            primary_interface: Some("en0".to_string()),
            resolved_ip_count: 1,
            connections_closed: false,
            dns_flushed: false,
        }
    );
    assert_eq!(stub.delete_hits(), 0);
    assert_eq!(backend.reloads.load(Ordering::SeqCst), 0);
}

#[tokio::test]
async fn network_changed_with_transient_none_iface_keeps_snapshot_and_live_connections() {
    let _snap_lock = ROUTE_SNAPSHOT_TEST_LOCK.lock().await;
    let stub = StubClashServer::bind("127.0.0.1:0");
    let cfg = TunnelConfig {
        nodes: vec![ParsedProxyNode::new(
            "NL-1",
            ProxyProtocol::Vless,
            "185.10.10.1",
            443,
        )],
        primary_interface: Some("en0".to_string()),
        controller_port: stub.port,
        ..TunnelConfig::default()
    };
    let backend = Arc::new(CountingBackend::new());
    let dyn_backend: Arc<dyn TunnelBackend> = backend.clone();
    dyn_backend.start(&cfg).await.unwrap();

    let mut ips = BTreeSet::new();
    ips.insert("198.51.100.10".parse().unwrap());
    *LAST_ROUTE_SNAPSHOT
        .lock()
        .unwrap_or_else(|e| e.into_inner()) = Some((Some("en0".to_string()), ips.clone()));

    // Simulate transient SCDynamicStore flap returning iface = None and empty DNS set.
    let outcome = handle_wake_or_network_change_inner(
        &dyn_backend,
        &cfg,
        "network_changed",
        Some((None, BTreeSet::new())),
    )
    .await;
    assert_eq!(
        outcome,
        NetworkRefreshAction::Rebound {
            reloaded: false,
            primary_interface: Some("en0".to_string()),
            resolved_ip_count: 1,
            connections_closed: false,
            dns_flushed: false,
        }
    );
    assert_eq!(stub.delete_hits(), 0);
    assert_eq!(backend.reloads.load(Ordering::SeqCst), 0);
    let saved = LAST_ROUTE_SNAPSHOT
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .clone();
    assert_eq!(saved, Some((Some("en0".to_string()), ips)));
}

#[tokio::test]
async fn os_wake_still_closes_stale_pre_sleep_connections() {
    let _snap_lock = ROUTE_SNAPSHOT_TEST_LOCK.lock().await;
    let stub = StubClashServer::bind("127.0.0.1:0");
    let cfg = TunnelConfig {
        nodes: vec![ParsedProxyNode::new(
            "NL-1",
            ProxyProtocol::Vless,
            "185.10.10.1",
            443,
        )],
        primary_interface: Some("en0".to_string()),
        controller_port: stub.port,
        ..TunnelConfig::default()
    };
    let backend = Arc::new(CountingBackend::new());
    let dyn_backend: Arc<dyn TunnelBackend> = backend.clone();
    dyn_backend.start(&cfg).await.unwrap();

    let mut ips = BTreeSet::new();
    ips.insert("198.51.100.10".parse().unwrap());
    *LAST_ROUTE_SNAPSHOT
        .lock()
        .unwrap_or_else(|e| e.into_inner()) = Some((Some("en0".to_string()), ips.clone()));

    let outcome = handle_wake_or_network_change_inner(
        &dyn_backend,
        &cfg,
        "os_wake",
        Some((Some("en0".to_string()), ips)),
    )
    .await;
    assert!(matches!(
        outcome,
        NetworkRefreshAction::Rebound {
            reloaded: false,
            connections_closed: true,
            ..
        }
    ));
    assert_eq!(stub.delete_hits(), 1);
}
