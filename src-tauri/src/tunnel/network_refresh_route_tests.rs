use super::*;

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
