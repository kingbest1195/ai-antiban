//! E2E tests for Antigravity Reanimator (F3): 4-vector pre-launch diagnostics,
//! 1-click lock & region-cache cleanup with backup, and byte-for-byte preservation of user data.

use std::fs;
use std::path::PathBuf;
use std::sync::Arc;

use zastava_lib::auditor::antigravity_cleaner::{
    is_macos_antigravity_process, is_windows_antigravity_process, reanimate_antigravity_in_dirs,
    resolve_antigravity_scan_dirs_in_home,
};
use zastava_lib::auditor::antigravity_shield::{
    AntigravityVectorStatus, evaluate_antigravity_reanimator_with_inputs,
};
use zastava_lib::auditor::seams::fakes::{FakeDns, FakeProbe, FakeSystem, FakeUdp};
use zastava_lib::auditor::seams::{AuditEnv, HttpProbeOutcome, LookupOutcome};
use zastava_lib::auditor::{AuditProtectionFlags, Auditor, NetworkTelemetry};
use zastava_lib::routing::parse_route_key;
use zastava_lib::state::{AppState, CleanProfileStatus, CleanRoomProfile, IpHistoryEntry};

fn make_route(id: &str, cc: &str) -> zastava_lib::routing::Route {
    let mut r = parse_route_key("socks5://127.0.0.1:1080#ag-test", 1_700_000_000).unwrap();
    r.id = id.to_string();
    r.country = Some(cc.to_string());
    r
}

#[tokio::test]
async fn e2e_reanimator_cleans_locks_and_region_caches_with_backup_and_preserves_user_files_byte_for_byte()
 {
    zastava_lib::sysproxy::force_os_dry_run();

    let tmp = tempfile::tempdir().unwrap();
    let home = tmp.path().join("home");
    let backup_root = tmp.path().join("zastava_backups");

    // Realistic multi-platform Antigravity directory structure
    let cfg_ag = home.join(".config/antigravity");
    let mac_ag = home.join("Library/Application Support/Antigravity");
    let win_ag = home.join("AppData/Roaming/Antigravity");
    let dot_gemini = home.join(".gemini");
    let dot_gemini_ag = dot_gemini.join("antigravity");
    let dot_ag = home.join(".antigravity");

    let electron_roots = [&cfg_ag, &mac_ag, &win_ag];
    let mut preserved_snapshots: Vec<(PathBuf, Vec<u8>)> = Vec::new();

    for (idx, root) in electron_roots.iter().enumerate() {
        fs::create_dir_all(root.join("User/globalStorage")).unwrap();
        fs::create_dir_all(root.join("extensions/rust-analyzer")).unwrap();
        fs::create_dir_all(root.join("projects/zastava-demo")).unwrap();
        fs::create_dir_all(root.join("Network")).unwrap();
        fs::create_dir_all(root.join("IndexedDB/https_accounts.google.com_0.indexeddb.leveldb"))
            .unwrap();
        fs::create_dir_all(root.join("IndexedDB/vscode-webview_ext_keep")).unwrap();

        // Inject stale locks + region/network caches
        #[cfg(unix)]
        std::os::unix::fs::symlink(format!("host-{idx}-99999"), root.join("SingletonLock"))
            .unwrap();
        #[cfg(not(unix))]
        fs::write(root.join("SingletonLock"), b"99999").unwrap();
        fs::write(root.join("SingletonCookie"), b"cookie-123").unwrap();
        fs::write(root.join("SingletonSocket"), b"sock-123").unwrap();
        fs::write(root.join("language_server.lock"), b"pid=88888").unwrap();
        fs::write(root.join("Local State"), br#"{"variations_country":"ru"}"#).unwrap();
        fs::write(root.join("Cookies"), b"stale-cookie").unwrap();
        fs::write(
            root.join("Network/Network Persistent State"),
            b"stale-net-state",
        )
        .unwrap();
        fs::write(
            root.join("ant-device-registry.json"),
            br#"{"device":"old"}"#,
        )
        .unwrap();
        fs::write(
            root.join("IndexedDB/https_accounts.google.com_0.indexeddb.leveldb/0001.log"),
            b"google-idb",
        )
        .unwrap();

        // Protected user files (including binary non-UTF8 bytes in state.vscdb)
        let settings_bytes = format!(r#"{{"editor.fontSize":15,"profile":{idx}}}"#).into_bytes();
        let vscdb_bytes: Vec<u8> = b"SQLite format 3\x00\x01\x02\xfe\xffUSER_STATE".to_vec();
        let ext_bytes = br#"{"name":"rust-analyzer","version":"1.0.0"}"#.to_vec();
        let proj_bytes = b"fn main() { println!(\"keep\"); }\n".to_vec();
        let webview_idb_bytes = b"keep-webview-state".to_vec();

        let p_settings = root.join("User/settings.json");
        let p_vscdb = root.join("User/globalStorage/state.vscdb");
        let p_ext = root.join("extensions/rust-analyzer/package.json");
        let p_proj = root.join("projects/zastava-demo/main.rs");
        let p_wv = root.join("IndexedDB/vscode-webview_ext_keep/data.bin");

        fs::write(&p_settings, &settings_bytes).unwrap();
        fs::write(&p_vscdb, &vscdb_bytes).unwrap();
        fs::write(&p_ext, &ext_bytes).unwrap();
        fs::write(&p_proj, &proj_bytes).unwrap();
        fs::write(&p_wv, &webview_idb_bytes).unwrap();

        preserved_snapshots.extend([
            (p_settings, settings_bytes),
            (p_vscdb, vscdb_bytes),
            (p_ext, ext_bytes),
            (p_proj, proj_bytes),
            (p_wv, webview_idb_bytes),
        ]);
    }

    fs::create_dir_all(dot_gemini.join("rules")).unwrap();
    fs::create_dir_all(dot_gemini_ag.join("skills/my-skill")).unwrap();
    fs::create_dir_all(&dot_ag).unwrap();

    // CLI region/auth caches to clean
    fs::write(dot_gemini.join("oauth_creds.json"), br#"{"token":"old"}"#).unwrap();
    fs::write(
        dot_gemini_ag.join("region_cache.json"),
        br#"{"country":"RU"}"#,
    )
    .unwrap();
    fs::write(dot_ag.join("country_cache.json"), br#"{"country":"RU"}"#).unwrap();

    // CLI preserved files
    let cli_preserved: Vec<(PathBuf, Vec<u8>)> = vec![
        (
            dot_gemini.join("GEMINI.md"),
            b"# Project Instructions\nKeep forever.\n".to_vec(),
        ),
        (
            dot_gemini.join("mcp_config.json"),
            br#"{"mcpServers":{"memory":{"command":"npx"}}}"#.to_vec(),
        ),
        (
            dot_gemini.join(".rules"),
            b"always verify before shipping\n".to_vec(),
        ),
        (
            dot_gemini.join("rules/security.md"),
            b"Zero-MITM & Zero-Telemetry\n".to_vec(),
        ),
        (
            dot_gemini_ag.join("mcp.json"),
            br#"{"mcpServers":{}}"#.to_vec(),
        ),
        (
            dot_gemini_ag.join("skills/my-skill/SKILL.md"),
            b"# Skill\nKeep\n".to_vec(),
        ),
    ];
    for (p, bytes) in &cli_preserved {
        fs::write(p, bytes).unwrap();
        preserved_snapshots.push((p.clone(), bytes.clone()));
    }

    // 1) Pre-reanimation 4-vector check detects problems
    let state = AppState::load_or_default(tmp.path().join("state.json"));
    state.upsert_route(make_route("r-pac", "NL")).await.unwrap();
    state
        .bind_provider_route("antigravity", Some("r-pac"))
        .await
        .unwrap();
    {
        let mut w = state.write().await;
        w.clean_room.active_profile_id = Some("room-us".into());
        w.clean_room.profiles.push(CleanRoomProfile {
            id: "room-us".into(),
            label: "Clean US".into(),
            provider: "antigravity".into(),
            browser_engine: "chromium".into(),
            bound_route_id: Some("r-pac".into()),
            last_exit_ip: Some("198.51.100.7".into()),
            last_exit_country: Some("US".into()),
            status: CleanProfileStatus::Active,
            created_at: 1_700_000_000,
            last_opened_at: None,
            warmup_started_at: None,
            launchpad_step: 1,
            completed_checklist: Vec::new(),
            post_payment_quarantine: None,
        });
        w.ip_history
            .entry("antigravity".into())
            .or_default()
            .push(IpHistoryEntry::new(
                "198.51.100.7",
                "US",
                None,
                1_700_000_000,
            ));
    }

    let mut sys_dirty = FakeSystem::healthy();
    sys_dirty.global_ipv6 = Some(true);
    let auditor_dirty = Auditor::with_env(AuditEnv {
        dns: Arc::new(FakeDns::new(LookupOutcome::NotFound).with(
            "cloudcode-pa.googleapis.com",
            LookupOutcome::Addrs(vec!["2a00:1450::1".parse().unwrap()]),
        )),
        probe: Arc::new(
            FakeProbe::new(HttpProbeOutcome::Response {
                status: 200,
                body: "ip=185.212.1.2\nloc=NL\n".into(),
            })
            .with_route(
                "2606:4700:4700::1111",
                HttpProbeOutcome::Response {
                    status: 200,
                    body: "loc=RU\n".into(),
                },
            )
            .with_route(
                "daily-cloudcode-pa.googleapis.com",
                HttpProbeOutcome::Response {
                    status: 400,
                    body: "FAILED_PRECONDITION".into(),
                },
            ),
        ),
        udp: Arc::new(FakeUdp::new()),
        system: Arc::new(sys_dirty),
    })
    .unwrap();
    auditor_dirty
        .resolver
        .set_cached(NetworkTelemetry {
            ip: "185.212.1.2".into(),
            country_code: "NL".into(),
            hostname: None,
            asn: None,
            org: None,
            isp: None,
            timezone: Some("Europe/Amsterdam".into()),
            resolved_at: zastava_lib::auditor::network::current_timestamp(),
        })
        .await;
    auditor_dirty.set_protection_flags(AuditProtectionFlags {
        sysproxy_active: true,
        ..Default::default()
    });

    let before = evaluate_antigravity_reanimator_with_inputs(
        &auditor_dirty,
        &state,
        Some(&home),
        Some(&["CLIProxyAPI"]),
    )
    .await;
    assert!(!before.overall_ok);
    assert!(before.pac_only_warning);
    assert!(before.failed_precondition_detected);
    assert!(before.ipv6_leak_detected);
    assert!(before.clean_room_country_jump);
    assert!(!before.detected_locks.is_empty());
    assert!(!before.detected_region_caches.is_empty());
    assert!(
        before
            .conflicting_tools
            .contains(&"CLIProxyAPI".to_string())
    );
    assert_eq!(before.vectors[0].status, AntigravityVectorStatus::Critical);
    assert_eq!(before.vectors[1].status, AntigravityVectorStatus::Warning);
    assert_eq!(before.vectors[2].status, AntigravityVectorStatus::Critical);
    assert_eq!(before.vectors[3].status, AntigravityVectorStatus::Critical);

    // 2) Run 1-click Reanimator on the home dir structure
    let (cli_dirs, electron_dirs) = resolve_antigravity_scan_dirs_in_home(&home, None, None);
    let res = reanimate_antigravity_in_dirs(
        &cli_dirs,
        &electron_dirs,
        &backup_root,
        2,
        vec![
            "Antigravity (Electron)".into(),
            "language_server (Antigravity)".into(),
        ],
    );
    assert!(res.success, "{:?}", res);
    assert_eq!(res.terminated_count, 2);
    assert!(!res.cleaned_locks.is_empty());
    assert!(!res.cleaned_caches.is_empty());
    assert!(res.files_removed >= 25, "removed={}", res.files_removed);
    let bpath = PathBuf::from(res.backup_path.as_ref().expect("backup path created"));
    assert!(bpath.is_dir());
    assert_eq!(
        fs::read(bpath.join("cli/.gemini/oauth_creds.json")).unwrap(),
        br#"{"token":"old"}"#
    );
    assert_eq!(
        fs::read(bpath.join("cli/antigravity/region_cache.json")).unwrap(),
        br#"{"country":"RU"}"#
    );

    // All lock files & region caches must be gone
    for root in electron_roots {
        assert!(fs::symlink_metadata(root.join("SingletonLock")).is_err());
        assert!(fs::symlink_metadata(root.join("SingletonCookie")).is_err());
        assert!(fs::symlink_metadata(root.join("SingletonSocket")).is_err());
        assert!(fs::symlink_metadata(root.join("language_server.lock")).is_err());
        assert!(!root.join("Local State").exists());
        assert!(!root.join("Cookies").exists());
        assert!(!root.join("ant-device-registry.json").exists());
        assert!(
            !root
                .join("IndexedDB/https_accounts.google.com_0.indexeddb.leveldb")
                .exists()
        );
    }
    assert!(!dot_gemini.join("oauth_creds.json").exists());
    assert!(!dot_gemini_ag.join("region_cache.json").exists());
    assert!(!dot_ag.join("country_cache.json").exists());

    // IRONCLAD PRESERVATION INVARIANT: every preserved file matches byte-for-byte
    for (path, expected) in &preserved_snapshots {
        let actual = fs::read(path).unwrap_or_else(|e| panic!("missing {}: {e}", path.display()));
        assert_eq!(
            &actual,
            expected,
            "preserved file mutated: {}",
            path.display()
        );
    }

    // Also verify VS Code is never matched by process matchers
    assert!(!is_macos_antigravity_process(
        "/Applications/Visual Studio Code.app/Contents/MacOS/Electron"
    ));
    assert!(!is_windows_antigravity_process(
        "Code.exe",
        r"C:\Program Files\Microsoft VS Code\Code.exe"
    ));

    // 3) Post-reanimation check on clean full VPN passes all 4 vectors
    let state_clean = AppState::load_or_default(tmp.path().join("state_clean.json"));
    let mut sys_clean = FakeSystem::healthy();
    sys_clean.global_ipv6 = Some(false);
    let auditor_clean = Auditor::with_env(AuditEnv {
        dns: Arc::new(FakeDns::new(LookupOutcome::NotFound)),
        probe: Arc::new(
            FakeProbe::new(HttpProbeOutcome::Response {
                status: 200,
                body: "ip=51.140.10.20\nloc=GB\n".into(),
            })
            .with_route(
                "cloudcode-pa.googleapis.com",
                HttpProbeOutcome::Response {
                    status: 404,
                    body: "Not Found".into(),
                },
            )
            .with_route(
                "daily-cloudcode-pa.googleapis.com",
                HttpProbeOutcome::Response {
                    status: 404,
                    body: "Not Found".into(),
                },
            ),
        ),
        udp: Arc::new(FakeUdp::new()),
        system: Arc::new(sys_clean),
    })
    .unwrap();
    auditor_clean
        .resolver
        .set_cached(NetworkTelemetry {
            ip: "51.140.10.20".into(),
            country_code: "GB".into(),
            hostname: None,
            asn: None,
            org: None,
            isp: None,
            timezone: Some("Europe/London".into()),
            resolved_at: zastava_lib::auditor::network::current_timestamp(),
        })
        .await;

    let after = evaluate_antigravity_reanimator_with_inputs(
        &auditor_clean,
        &state_clean,
        Some(&home),
        Some(&[]),
    )
    .await;
    assert!(after.overall_ok, "after={:?}", after.vectors);
    assert!(!after.pac_only_warning);
    assert!(after.detected_locks.is_empty());
    assert!(after.detected_region_caches.is_empty());
    assert!(
        after
            .vectors
            .iter()
            .all(|v| v.status == AntigravityVectorStatus::Ok)
    );
}
