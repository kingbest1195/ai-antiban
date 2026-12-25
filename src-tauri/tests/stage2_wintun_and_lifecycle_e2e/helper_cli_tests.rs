use super::*;
use zastava_lib::commands::tunnel::{start_tunnel_core, stop_tunnel_core};
#[cfg(unix)]
use zastava_lib::tunnel::MihomoSidecarManager;
use zastava_lib::tunnel::sidecar::capabilities_hash_compute_count;
#[cfg(unix)]
use zastava_lib::tunnel::sidecar::{
    TunnelHelperPidMetadata, build_tunnel_helper_params, run_tunnel_helper_with_hashes,
};
use zastava_lib::tunnel::win_dns_journal::{
    parse_rollback_dns_journal_cli_args, run_rollback_dns_journal_cli_with_ops,
};
use zastava_lib::tunnel::{
    cleanup_tunnel_on_uninstall, dns_journal_path, platform_tun_capabilities_in_dir,
    windows_tun_capabilities_in_dir_with_hashes,
};

#[tokio::test]
async fn e2e_wintun_uac_declined_returns_typed_error_and_gracefully_falls_back() {
    let dir = tempdir().unwrap();
    let rt_dir = dir.path().join("tunnel");
    let (mihomo, wintun, m_sha, w_sha) = create_test_sidecars(dir.path());
    let dns_ops = Arc::new(MockDnsAdapter::with_baseline());
    let journal = Arc::new(WindowsDnsJournal::with_ops(rt_dir.clone(), dns_ops.clone()));
    let elevation = Arc::new(MockElevation::new(false, false));
    let launcher = Arc::new(StubLauncher::default());

    let backend = Arc::new(
        WinTunBackend::new(mihomo, wintun, rt_dir.clone())
            .with_expected_hashes(m_sha, w_sha)
            .with_dns_journal(journal.clone())
            .with_elevation_adapter(elevation.clone())
            .with_process_launcher(launcher.clone()),
    );

    assert!(matches!(
        backend.start(&sample_tun_config(true)).await.unwrap_err(),
        TunnelError::ElevationDeclined(_)
    ));
    assert!(!journal.has_pending_snapshot());
    assert_eq!(elevation.prompts(), 1);

    let fb = backend
        .start_with_fallback(&sample_tun_config(true))
        .await
        .unwrap();
    assert_eq!(
        fb,
        WinTunStartOutcome::MixedPortFallback {
            elevation_declined: true
        }
    );
    assert_eq!(elevation.prompts(), 2);
    assert_eq!(launcher.spawns.load(Ordering::SeqCst), 1);

    let st = backend.status().await.unwrap();
    assert_eq!(st.state, TunnelLifecycleState::Running);
    assert!(!st.tun_elevated);
    assert_eq!(st.active_backend, TunnelActiveBackend::MixedPortSidecar);
    let compiled: Value =
        serde_json::from_str(&backend.last_compiled_config().await.unwrap()).unwrap();
    assert_eq!(compiled["tun"]["enable"], false);
    assert!(compiled["mixed-port"].as_u64().unwrap_or(0) > 0);
    backend.stop().await.unwrap();

    let mut empty_cfg = sample_tun_config(true);
    empty_cfg.nodes.clear();
    assert_eq!(
        backend.start_with_fallback(&empty_cfg).await.unwrap(),
        WinTunStartOutcome::PacCompatFallback {
            elevation_declined: true
        }
    );
    let pac_st = backend.status().await.unwrap();
    assert_eq!(pac_st.state, TunnelLifecycleState::Stopped);
    assert_eq!(pac_st.active_backend, TunnelActiveBackend::PacCompat);

    let prompts_before = elevation.prompts();
    let state = AppState::new_in_memory();
    let rt = TunnelRuntime::with_backend(backend.clone()).with_runtime_dir(rt_dir);
    import_tunnel_profile_core(
        "vless://11111111-2222-3333-4444-555555555555@185.10.10.1:443?type=tcp&security=reality&pbk=PUBKEY#NL-Primary".to_string(),
        &state, &rt,
    ).await.unwrap();
    // P0-1: SmartAiTunnel never triggers UAC and runs MixedPortSidecar.
    let dto = start_tunnel_core(&state, None, &rt).await.unwrap();
    assert_eq!(
        (
            dto.state.as_str(),
            dto.active_backend.as_str(),
            dto.tun_elevated
        ),
        ("running", "mixed_port_sidecar", false)
    );
    assert_eq!(elevation.prompts(), prompts_before);
    stop_tunnel_core(&state, None, &rt).await.unwrap();

    // FullVpnExceptRu triggers UAC and falls back cleanly on decline.
    state.write().await.v50.tunnel_mode = zastava_lib::state::CoreTunnelMode::FullVpnExceptRu;
    let dto_full = start_tunnel_core(&state, None, &rt).await.unwrap();
    assert_eq!(
        (
            dto_full.state.as_str(),
            dto_full.active_backend.as_str(),
            dto_full.tun_elevated
        ),
        ("running", "mixed_port_sidecar", false)
    );
    assert_eq!(elevation.prompts(), prompts_before + 1);

    // P0-3: Explicit stop + start retries UAC instead of permanently locking out WinTun.
    stop_tunnel_core(&state, None, &rt).await.unwrap();
    let dto2 = start_tunnel_core(&state, None, &rt).await.unwrap();
    assert!((dto2.state == "running") && !dto2.tun_elevated);
    assert_eq!(elevation.prompts(), prompts_before + 2);
    stop_tunnel_core(&state, None, &rt).await.unwrap();
}

#[tokio::test]
async fn e2e_windows_dns_journal_crash_rollback_and_watchdog_recovery() {
    let dir = tempdir().unwrap();
    let app_data = dir.path().join("app_data");
    let rt_dir = app_data.join("tunnel");
    let (mihomo, wintun, m_sha, w_sha) = create_test_sidecars(dir.path());
    let dns_ops = Arc::new(MockDnsAdapter::with_baseline());
    let journal = Arc::new(WindowsDnsJournal::with_ops(rt_dir.clone(), dns_ops.clone()));

    // 1. Atomic write -> simulated WinTun crash -> automatic DNS rollback & journal cleared
    let backend = WinTunBackend::new(mihomo, wintun, rt_dir.clone())
        .with_expected_hashes(m_sha, w_sha)
        .with_dns_journal(journal.clone())
        .with_elevation_adapter(Arc::new(MockElevation::new(true, true)))
        .with_process_launcher(Arc::new(StubLauncher::default()));
    backend.start(&sample_tun_config(true)).await.unwrap();
    let jpath = dns_journal_path(&rt_dir);
    assert!(jpath.is_file());
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = fs::metadata(&jpath).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);
    }

    dns_ops.mutate_for_tun();
    backend.handle_unexpected_exit("SIGKILL").await.unwrap();
    assert!(
        !jpath.exists(),
        "journal must be cleared after crash rollback"
    );
    let after_crash = dns_ops.snapshot();
    assert_eq!(
        after_crash.global_search_list.as_deref(),
        Some("corp.local")
    );
    assert_eq!(
        after_crash.interfaces[0].ipv4_name_server.as_deref(),
        Some("192.168.1.1")
    );
    assert_eq!(after_crash.interfaces[1].ipv4_name_server, None);
    assert_eq!(after_crash.restore_calls, 1);
    assert_eq!(after_crash.flush_calls, 1);

    // 2. Real crashing child process watched by MihomoSidecarManager watchdog triggers WindowsDnsJournal rollback
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let crash_bin = dir.path().join("mihomo-crash");
        fs::write(&crash_bin, "#!/bin/sh\nsleep 0.1\nexit 42\n").unwrap();
        fs::set_permissions(&crash_bin, fs::Permissions::from_mode(0o755)).unwrap();
        let crash_sha = sha256_file_hex(&crash_bin).unwrap();

        journal.record_dns_override("watchdog-pre-tun").unwrap();
        dns_ops.mutate_for_tun();
        assert!(jpath.is_file());

        let mgr = MihomoSidecarManager::new(crash_bin, rt_dir.clone())
            .with_expected_sha256(crash_sha)
            .with_readiness_check_for_test(false)
            .with_dns_journal(journal.clone())
            .with_poll_interval(Duration::from_millis(50));
        mgr.start(&sample_tun_config(false)).await.unwrap();

        let deadline = tokio::time::Instant::now() + Duration::from_secs(3);
        loop {
            if !jpath.exists() && mgr.status().await.unwrap().state == TunnelLifecycleState::Error {
                break;
            }
            assert!(
                tokio::time::Instant::now() < deadline,
                "watchdog did not roll back dns_journal.json in time"
            );
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        assert_eq!(dns_ops.snapshot().restore_calls, 2);
        assert_eq!(dns_ops.snapshot().flush_calls, 2);
    }

    // 3. cleanup_tunnel_on_uninstall removes leftover runtime config & runs journal rollback
    fs::create_dir_all(&rt_dir).unwrap();
    let stale_cfg = rt_dir.join("mihomo-runtime.json");
    fs::write(&stale_cfg, "{}").unwrap();
    cleanup_tunnel_on_uninstall(&app_data);
    assert!(!stale_cfg.exists());

    // 4. Re-recording while unrecovered snapshot exists preserves original pre-TUN baseline
    journal.record_dns_override("first-baseline").unwrap();
    dns_ops.mutate_for_tun();
    journal
        .record_dns_override("second-overwrite-attempt")
        .unwrap();
    journal.rollback().unwrap();
    assert_eq!(
        dns_ops.snapshot().global_search_list.as_deref(),
        Some("corp.local")
    );
    assert!(!jpath.exists());
}

#[test]
fn e2e_platform_tun_capabilities_in_dir_valid_missing_and_mismatch() {
    let dir = tempdir().unwrap();
    let (_mihomo, wintun, m_sha, w_sha) = create_test_sidecars(dir.path());

    let valid = windows_tun_capabilities_in_dir_with_hashes(dir.path(), Some(&m_sha), Some(&w_sha));
    assert!(valid.supports_tun && valid.supports_mixed_port && valid.signing_gate_reason.is_none());

    fs::write(&wintun, b"tampered-wintun").unwrap();
    let mismatch =
        windows_tun_capabilities_in_dir_with_hashes(dir.path(), Some(&m_sha), Some(&w_sha));
    let reason = mismatch.signing_gate_reason.unwrap();
    assert!(!mismatch.supports_tun && reason.contains("SHA-256") && !reason.contains("SignPath"));

    fs::remove_file(&wintun).unwrap();
    let missing =
        windows_tun_capabilities_in_dir_with_hashes(dir.path(), Some(&m_sha), Some(&w_sha));
    assert!(!missing.supports_tun && !missing.signing_gate_reason.unwrap().contains("SignPath"));

    let host_caps = platform_tun_capabilities_in_dir(dir.path());
    assert!(host_caps.supports_mixed_port);
    if cfg!(target_os = "macos") {
        assert!(
            !host_caps.supports_tun
                && host_caps
                    .signing_gate_reason
                    .as_deref()
                    .is_some_and(|r| r.contains("Apple Developer ID"))
        );
    } else if cfg!(target_os = "windows") {
        assert!(!host_caps.supports_tun);
    }
}

#[tokio::test]
async fn e2e_wintun_readiness_timeout_early_exit_and_elevated_watchdog() {
    let dir = tempdir().unwrap();
    let rt_dir = dir.path().join("tunnel");
    let (mihomo, wintun, m_sha, w_sha) = create_test_sidecars(dir.path());
    let dns_ops = Arc::new(MockDnsAdapter::with_baseline());
    let journal = Arc::new(WindowsDnsJournal::with_ops(rt_dir.clone(), dns_ops.clone()));

    let cfg = sample_tun_config(true);
    let timeout_backend = WinTunBackend::new(mihomo.clone(), wintun.clone(), rt_dir.clone())
        .with_expected_hashes(m_sha.clone(), w_sha.clone())
        .with_dns_journal(journal.clone())
        .with_elevation_adapter(Arc::new(MockElevation::new(false, true).without_server()))
        .with_readiness_timeout(Duration::from_millis(120));
    assert!(matches!(
        timeout_backend.start(&cfg).await.unwrap_err(),
        TunnelError::ClashApiError(_)
    ));
    let st = timeout_backend.status().await.unwrap();
    assert_ne!(st.state, TunnelLifecycleState::Running);
    assert!(st.mixed_port.is_none());
    assert!(!journal.has_pending_snapshot());

    let early_backend = WinTunBackend::new(mihomo.clone(), wintun.clone(), rt_dir.clone())
        .with_expected_hashes(m_sha.clone(), w_sha.clone())
        .with_dns_journal(journal.clone())
        .with_elevation_adapter(Arc::new(
            MockElevation::new(false, true)
                .without_server()
                .with_early_exit(),
        ));
    assert!(matches!(
        early_backend.start(&cfg).await.unwrap_err(),
        TunnelError::ProcessExited(_)
    ));
    assert_eq!(
        early_backend.status().await.unwrap().state,
        TunnelLifecycleState::Error
    );
    assert!(!journal.has_pending_snapshot());

    let alive = Arc::new(AtomicBool::new(true));
    let alive_ref = Arc::clone(&alive);
    let backend = WinTunBackend::new(mihomo, wintun, rt_dir.clone())
        .with_expected_hashes(m_sha, w_sha)
        .with_dns_journal(journal.clone())
        .with_elevation_adapter(Arc::new(MockElevation::new(false, true)))
        .with_pid_liveness_check(Arc::new(move |_| alive_ref.load(Ordering::SeqCst)));
    backend.start(&cfg).await.unwrap();
    assert_eq!(
        backend.status().await.unwrap().state,
        TunnelLifecycleState::Running
    );
    assert!(rt_dir.join("tunnel-helper.pid").is_file());

    dns_ops.mutate_for_tun();
    alive.store(false, Ordering::SeqCst);
    let deadline = tokio::time::Instant::now() + Duration::from_secs(3);
    while tokio::time::Instant::now() < deadline {
        if backend.status().await.unwrap().state == TunnelLifecycleState::Error
            && !journal.has_pending_snapshot()
        {
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    let crashed = backend.status().await.unwrap();
    assert_eq!(crashed.state, TunnelLifecycleState::Error);
    assert!(crashed.fail_closed_active);
    assert!(!journal.has_pending_snapshot());
    assert_eq!(
        dns_ops.snapshot().global_search_list.as_deref(),
        Some("corp.local")
    );
}

#[test]
fn e2e_dns_journal_access_denied_fallback_nonfatal_flush_and_cache() {
    let dir = tempdir().unwrap();
    let rt_dir = dir.path().join("tunnel");
    let dns_ops = Arc::new(MockDnsAdapter::with_baseline());

    dns_ops.set_flush_fails(true);
    let journal = WindowsDnsJournal::with_ops(rt_dir.clone(), dns_ops.clone());
    journal.record_dns_override("flush-warn").unwrap();
    dns_ops.mutate_for_tun();
    journal.rollback().unwrap();
    assert!(!journal.has_pending_snapshot());
    assert_eq!(
        dns_ops.snapshot().global_search_list.as_deref(),
        Some("corp.local")
    );
    dns_ops.set_flush_fails(false);

    journal.record_dns_override("access-denied").unwrap();
    dns_ops.mutate_for_tun();
    dns_ops.set_restore_access_denied(true);
    let elevated_ops = Arc::new(MockDnsAdapter::with_baseline());
    elevated_ops.mutate_for_tun();
    let elevated_clone = Arc::clone(&elevated_ops);
    let elev = Arc::new(
        MockElevation::new(false, true).with_wait_handler(move |params| {
            let jpath = parse_rollback_dns_journal_cli_args(&split_cli_params(params))
                .unwrap()
                .unwrap();
            assert_eq!(
                run_rollback_dns_journal_cli_with_ops(
                    &jpath,
                    Arc::clone(&elevated_clone) as Arc<dyn DnsAdapterOps>
                ),
                0
            );
            Ok(ElevationOutcome::ElevatedGranted)
        }),
    );
    WindowsDnsJournal::with_ops(rt_dir.clone(), dns_ops.clone())
        .with_elevation_adapter(elev.clone())
        .rollback()
        .unwrap();
    assert_eq!(elev.wait_calls.load(Ordering::SeqCst), 1);
    assert!(!journal.has_pending_snapshot());
    assert_eq!(
        elevated_ops.snapshot().global_search_list.as_deref(),
        Some("corp.local")
    );

    let cap_dir = dir.path().join("caps");
    fs::create_dir_all(&cap_dir).unwrap();
    let (_m, wt, m_sha, w_sha) = create_test_sidecars(&cap_dir);
    let before = capabilities_hash_compute_count();
    for _ in 0..5 {
        assert!(
            windows_tun_capabilities_in_dir_with_hashes(&cap_dir, Some(&m_sha), Some(&w_sha))
                .supports_tun
        );
    }
    assert_eq!(capabilities_hash_compute_count(), before + 2);
    fs::write(&wt, b"changed-wintun-bytes").unwrap();
    assert!(
        !windows_tun_capabilities_in_dir_with_hashes(&cap_dir, Some(&m_sha), Some(&w_sha))
            .supports_tun
    );
}

#[cfg(unix)]
#[test]
fn e2e_tunnel_helper_cli_verifies_sha_spawns_and_stops_cleanly() {
    use std::os::unix::fs::PermissionsExt;
    let dir = tempdir().unwrap();
    let rt_dir = dir.path().join("tunnel");
    fs::create_dir_all(&rt_dir).unwrap();
    let mihomo = dir.path().join("mihomo");
    fs::write(&mihomo, "#!/bin/sh\nsleep 30\n").unwrap();
    fs::set_permissions(&mihomo, fs::Permissions::from_mode(0o755)).unwrap();
    let m_sha = sha256_file_hex(&mihomo).unwrap();

    let (cfg_path, secret_path, jpath, pid_file) = (
        rt_dir.join("mihomo-runtime.json"),
        rt_dir.join("tunnel-helper.secret"),
        dns_journal_path(&rt_dir),
        rt_dir.join("tunnel-helper.pid"),
    );
    fs::write(&cfg_path, "{}").unwrap();
    fs::write(&secret_path, "secret-val").unwrap();
    let params =
        build_tunnel_helper_params(&cfg_path, &mihomo, 19123, &secret_path, &jpath, &pid_file);
    let parsed = parse_tunnel_helper_cli_args(&split_cli_params(&params))
        .unwrap()
        .unwrap();
    assert!(matches!(
        run_tunnel_helper_with_hashes(&parsed, Some(&"0".repeat(64)), None, None).unwrap_err(),
        TunnelError::IntegrityFailed(_)
    ));

    // Requiring wintun SHA-256 must fail closed if wintun.dll is missing (never skip via exists())
    fs::write(&secret_path, "secret-val").unwrap();
    assert!(matches!(
        run_tunnel_helper_with_hashes(&parsed, Some(&m_sha), Some(&"a".repeat(64)), None)
            .unwrap_err(),
        TunnelError::SidecarQuarantined(_)
    ));

    fs::write(&secret_path, "secret-val").unwrap();
    let dns_ops = Arc::new(MockDnsAdapter::with_baseline());
    let ops_thread: Arc<dyn DnsAdapterOps> = dns_ops.clone();
    let handle = std::thread::spawn(move || {
        run_tunnel_helper_with_hashes(&parsed, Some(&m_sha), None, Some(ops_thread))
    });
    let deadline = std::time::Instant::now() + Duration::from_secs(3);
    let meta: TunnelHelperPidMetadata = loop {
        if let Ok(raw) = fs::read_to_string(&pid_file)
            && let Ok(parsed_meta) = serde_json::from_str::<TunnelHelperPidMetadata>(&raw)
        {
            break parsed_meta;
        }
        assert!(
            std::time::Instant::now() < deadline,
            "helper did not write valid pid metadata"
        );
        std::thread::sleep(Duration::from_millis(20));
    };
    assert!(meta.mihomo_pid > 0 && !secret_path.exists() && jpath.is_file());
    dns_ops.mutate_for_tun();
    fs::write(stop_flag_path_from_pid_file(&pid_file), b"stop").unwrap();
    handle.join().unwrap().unwrap();
    assert!(!pid_file.exists() && !jpath.exists());
    assert_eq!(
        dns_ops.snapshot().global_search_list.as_deref(),
        Some("corp.local")
    );
}
