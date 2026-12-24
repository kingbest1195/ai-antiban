use super::super::*;

#[tokio::test]
async fn test_safe_logout_clears_auth_preserves_device_id_and_starts_cooldown() {
    crate::sysproxy::force_os_dry_run();
    assert!(!crate::sysproxy::os_effects_enabled());

    let temp = tempfile::tempdir().unwrap();
    let claude_dir = temp.path().join("Claude");
    let home_dir = temp.path().join("home");
    let state_path = temp.path().join("state.json");
    fs::create_dir_all(claude_dir.join("Network")).unwrap();
    fs::create_dir_all(claude_dir.join("Local Storage/leveldb")).unwrap();
    fs::create_dir_all(claude_dir.join("Session Storage")).unwrap();
    fs::create_dir_all(claude_dir.join("IndexedDB")).unwrap();
    fs::create_dir_all(claude_dir.join("WebStorage")).unwrap();
    fs::create_dir_all(claude_dir.join("SharedStorage")).unwrap();
    fs::create_dir_all(home_dir.join(".claude")).unwrap();

    // Auth/session files that MUST be deleted
    fs::write(claude_dir.join("Cookies"), "cookie-bytes").unwrap();
    fs::write(claude_dir.join("Cookies-journal"), "journal").unwrap();
    fs::write(claude_dir.join("Network/Cookies"), "net-cookie").unwrap();
    fs::write(claude_dir.join("Network/Cookies-journal"), "net-journal").unwrap();
    fs::write(claude_dir.join("Network/Network Persistent State"), "{}").unwrap();
    fs::write(claude_dir.join("Network/Trust Tokens"), "tok").unwrap();
    fs::write(claude_dir.join("Local Storage/leveldb/000001.ldb"), "ls").unwrap();
    fs::write(claude_dir.join("Session Storage/000001.log"), "ss").unwrap();
    fs::write(claude_dir.join("IndexedDB/db.bin"), "idb").unwrap();
    fs::write(claude_dir.join("WebStorage/ws.bin"), "ws").unwrap();
    fs::write(claude_dir.join("SharedStorage/ss.db"), "shared").unwrap();
    fs::write(claude_dir.join("DIPS"), "dips").unwrap();
    fs::write(claude_dir.join("DIPS-wal"), "dips-wal").unwrap();
    fs::write(
        home_dir.join(".claude/.credentials.json"),
        r#"{"token":"secret"}"#,
    )
    .unwrap();
    fs::write(
        home_dir.join(".claude.json"),
        r#"{"oauthAccount":{"email":"a@b.c"},"userID":"u1","machineID":"mach-123","projects":{"/tmp/app":{}},"theme":"dark","mcpServers":{"s1":{}}}"#,
    )
    .unwrap();

    // Safari DataVault / Cookies.binarycookies MUST NEVER be touched, read, or deleted
    let safari_cookies_dir =
        home_dir.join("Library/Containers/com.apple.Safari/Data/Library/Cookies");
    fs::create_dir_all(&safari_cookies_dir).unwrap();
    let safari_cookies_file = safari_cookies_dir.join("Cookies.binarycookies");
    let safari_cookie_bytes = b"cook\x00\x00\x00\x01safari-untouched";
    fs::write(&safari_cookies_file, safari_cookie_bytes).unwrap();

    // Device identity & configs that MUST BE STRICTLY PRESERVED
    let reg_json = r#"{"deviceId":"dev-preserve-123","version":1}"#;
    let ccd_json = r#"{"device_id":"dev-preserve-123","client_id":"client_dev"}"#;
    let desktop_cfg = r#"{"mcpServers":{"local":{}}}"#;
    let cli_settings = r#"{"env":{"HTTPS_PROXY":"http://127.0.0.1:8899"}}"#;
    fs::write(claude_dir.join("ant-device-registry.json"), reg_json).unwrap();
    fs::write(claude_dir.join("ccd-ids.json"), ccd_json).unwrap();
    fs::write(claude_dir.join("claude_desktop_config.json"), desktop_cfg).unwrap();
    fs::write(home_dir.join(".claude/settings.json"), cli_settings).unwrap();

    let state = crate::state::AppState::load_or_default(state_path.clone());
    let res = safe_logout_claude_with_dirs(&state, claude_dir.clone(), Some(home_dir.clone()))
        .await
        .expect("safe_logout succeeds");

    assert_eq!(res.closed_processes, 0);
    assert!(res.preserved_device_id);
    assert_eq!(res.cooldown_secs, 14_400);
    assert!(res.cooldown_until > 0);
    assert!(!res.cleared_items.is_empty());

    // Auth/session files deleted
    assert!(!claude_dir.join("Cookies").exists());
    assert!(!claude_dir.join("Cookies-journal").exists());
    assert!(!claude_dir.join("Network/Cookies").exists());
    assert!(!claude_dir.join("Network/Cookies-journal").exists());
    assert!(!claude_dir.join("Network/Network Persistent State").exists());
    assert!(!claude_dir.join("Network/Trust Tokens").exists());
    assert!(!claude_dir.join("Local Storage").exists());
    assert!(!claude_dir.join("Session Storage").exists());
    assert!(!claude_dir.join("IndexedDB").exists());
    assert!(!claude_dir.join("WebStorage").exists());
    assert!(!claude_dir.join("SharedStorage").exists());
    assert!(!claude_dir.join("DIPS").exists());
    assert!(!claude_dir.join("DIPS-wal").exists());
    assert!(!home_dir.join(".claude/.credentials.json").exists());

    let claude_json: serde_json::Value =
        serde_json::from_str(&fs::read_to_string(home_dir.join(".claude.json")).unwrap()).unwrap();
    assert!(claude_json.get("oauthAccount").is_none());
    assert!(claude_json.get("userID").is_none());
    assert!(claude_json.get("machineID").is_none());
    assert!(claude_json.get("mcpServers").is_some());
    assert!(claude_json.get("projects").is_some());
    assert_eq!(
        claude_json.get("theme").and_then(|v| v.as_str()),
        Some("dark")
    );

    // Preserved files untouched
    assert_eq!(
        fs::read_to_string(claude_dir.join("ant-device-registry.json")).unwrap(),
        reg_json
    );
    assert_eq!(
        fs::read_to_string(claude_dir.join("ccd-ids.json")).unwrap(),
        ccd_json
    );
    assert_eq!(
        fs::read_to_string(claude_dir.join("claude_desktop_config.json")).unwrap(),
        desktop_cfg
    );
    assert_eq!(
        fs::read_to_string(home_dir.join(".claude/settings.json")).unwrap(),
        cli_settings
    );

    // Safari Cookies.binarycookies untouched (§2.2 hard security invariant)
    assert!(safari_cookies_file.exists());
    assert_eq!(fs::read(&safari_cookies_file).unwrap(), safari_cookie_bytes);

    // 4h cooldown persisted in state.json
    let reloaded = crate::state::AppState::load_or_default(state_path);
    let data = reloaded.get_data().await;
    assert_eq!(data.ip_change_cooldown_until, Some(res.cooldown_until));
    assert!(data.last_safe_logout_at.is_some());
}

#[test]
fn test_safe_logout_result_running_browsers_serde_and_classifiers() {
    // Backward-compatible deserialization when running_browsers is absent
    let legacy_json = r#"{
        "closed_processes": 1,
        "cleared_items": ["Cookies"],
        "preserved_device_id": true,
        "cooldown_until": 1700014400,
        "cooldown_secs": 14400
    }"#;
    let parsed: SafeLogoutResult = serde_json::from_str(legacy_json).unwrap();
    assert!(parsed.running_browsers.is_empty());

    let with_browsers = SafeLogoutResult {
        running_browsers: vec!["Safari".to_string(), "Google Chrome".to_string()],
        ..parsed
    };
    let roundtrip: SafeLogoutResult =
        serde_json::from_str(&serde_json::to_string(&with_browsers).unwrap()).unwrap();
    assert_eq!(roundtrip.running_browsers, vec!["Safari", "Google Chrome"]);

    // macOS process classifier (including Cryptex Safari path)
    let macos_ps = "\
/System/Volumes/Preboot/Cryptexes/App/System/Applications/Safari.app/Contents/MacOS/Safari
/Applications/Google Chrome.app/Contents/MacOS/Google Chrome --flag
/Applications/Google Chrome.app/Contents/Frameworks/Google Chrome Framework.framework/Helpers/Google Chrome Helper.app/Contents/MacOS/Google Chrome Helper
/Applications/Arc.app/Contents/MacOS/Arc
/Applications/Microsoft Edge.app/Contents/MacOS/Microsoft Edge
/Applications/Firefox.app/Contents/MacOS/firefox
/Applications/Brave Browser.app/Contents/MacOS/Brave Browser
/Applications/Claude.app/Contents/MacOS/Claude
";
    assert_eq!(
        browsers::classify_macos_running_browsers(macos_ps),
        vec![
            "Safari",
            "Google Chrome",
            "Arc",
            "Microsoft Edge",
            "Firefox",
            "Brave Browser",
        ]
    );

    // Windows process classifier (pure, tested cross-platform)
    let win_exes = [
        r"C:\Program Files\Google\Chrome\Application\chrome.exe",
        "CHROME.EXE",
        "msedge.exe",
        r"C:\Program Files\Mozilla Firefox\firefox.exe",
        "Arc.exe",
        "brave.exe",
        "claude.exe",
    ];
    assert_eq!(
        browsers::classify_windows_running_browsers(win_exes),
        vec![
            "Google Chrome",
            "Microsoft Edge",
            "Firefox",
            "Arc",
            "Brave Browser",
        ]
    );
}

#[test]
fn test_strip_cli_oauth_removes_machine_id_and_preserves_user_config() {
    let temp = tempfile::tempdir().unwrap();
    let home = temp.path();
    let cfg_path = home.join(".claude.json");
    fs::write(
        &cfg_path,
        r#"{
            "oauthAccount": {"email": "user@example.com"},
            "userID": "uid-42",
            "machineID": "mid-upper-99",
            "machineId": "mid-camel-99",
            "mcpServers": {"filesystem": {"command": "npx"}},
            "projects": {"/Users/me/proj": {"hasTrustDialogAccepted": true}},
            "installMethod": "native",
            "theme": "dark"
        }"#,
    )
    .unwrap();

    assert!(session::strip_cli_oauth_from_claude_json(home).unwrap());
    assert!(cfg_path.exists());
    let parsed: serde_json::Value =
        serde_json::from_str(&fs::read_to_string(&cfg_path).unwrap()).unwrap();
    assert!(parsed.get("oauthAccount").is_none());
    assert!(parsed.get("userID").is_none());
    assert!(parsed.get("machineID").is_none());
    assert!(parsed.get("machineId").is_none());
    assert!(parsed.get("mcpServers").is_some());
    assert!(parsed.get("projects").is_some());
    assert_eq!(
        parsed.get("installMethod").and_then(|v| v.as_str()),
        Some("native")
    );
    assert_eq!(parsed.get("theme").and_then(|v| v.as_str()), Some("dark"));

    // Idempotent when tracking keys are already absent
    assert!(!session::strip_cli_oauth_from_claude_json(home).unwrap());
}

#[test]
fn test_safe_logout_removes_claude_user_data_ids_in_parent_dirs_safely() {
    crate::sysproxy::force_os_dry_run();
    let temp = tempfile::tempdir().unwrap();

    // 1. macOS ~/Library/Application Support/Claude
    let mac_support = temp.path().join("mac/Library/Application Support");
    let mac_claude = mac_support.join("Claude");
    fs::create_dir_all(&mac_claude).unwrap();
    fs::write(
        mac_claude.join("ant-device-registry.json"),
        r#"{"deviceId":"d1"}"#,
    )
    .unwrap();
    fs::write(mac_support.join(".user-data-ids.claude_mac"), "id1").unwrap();
    fs::write(mac_support.join(".user-data-ids.Claude_Upper"), "id2").unwrap();
    fs::write(mac_support.join(".user-data-ids.other_app"), "keep-other").unwrap();
    fs::write(mac_support.join("neighbor.json"), "keep-neighbor").unwrap();
    fs::create_dir_all(mac_support.join(".user-data-ids.claude_dir")).unwrap();

    #[cfg(unix)]
    let decoy = {
        let d = temp.path().join("decoy_target.txt");
        fs::write(&d, "must-not-delete").unwrap();
        std::os::unix::fs::symlink(&d, mac_support.join(".user-data-ids.claude_symlink")).unwrap();
        d
    };

    // 2. Windows MSIX .../Packages/Claude_.../LocalCache/Roaming/Claude
    let msix_roaming = temp
        .path()
        .join("win/AppData/Local/Packages/Claude_pzs8sxrjxfjjc/LocalCache/Roaming");
    let msix_claude = msix_roaming.join("Claude");
    fs::create_dir_all(&msix_claude).unwrap();
    fs::write(
        msix_roaming.join(".user-data-ids.claude_pzs8sxrjxfjjc"),
        "id3",
    )
    .unwrap();
    fs::write(msix_roaming.join(".user-data-ids.cursor"), "keep-cursor").unwrap();

    let (_, cleared, preserved) =
        safe_logout::safe_logout_claude_fs_in_dirs(&[mac_claude.clone(), msix_claude], None)
            .unwrap();

    assert!(preserved);
    assert!(!mac_support.join(".user-data-ids.claude_mac").exists());
    assert!(!mac_support.join(".user-data-ids.Claude_Upper").exists());
    assert!(
        !msix_roaming
            .join(".user-data-ids.claude_pzs8sxrjxfjjc")
            .exists()
    );

    assert!(cleared.contains(&"../.user-data-ids.claude_mac".to_string()));
    assert!(cleared.contains(&"../.user-data-ids.Claude_Upper".to_string()));
    assert!(cleared.contains(&"../.user-data-ids.claude_pzs8sxrjxfjjc".to_string()));

    // Non-Claude Electron apps, directories, symlinks, and neighbor files stay untouched
    assert!(mac_support.join(".user-data-ids.other_app").exists());
    assert!(mac_support.join("neighbor.json").exists());
    assert!(mac_support.join(".user-data-ids.claude_dir").is_dir());
    assert!(msix_roaming.join(".user-data-ids.cursor").exists());
    #[cfg(unix)]
    {
        assert!(fs::symlink_metadata(mac_support.join(".user-data-ids.claude_symlink")).is_ok());
        assert_eq!(fs::read_to_string(&decoy).unwrap(), "must-not-delete");
    }
}

#[test]
fn test_macos_close_claude_escalates_to_sigkill_after_sigterm_grace() {
    let mut polls = 0usize;
    let mut signals: Vec<(String, Vec<String>)> = Vec::new();
    let mut slept = Vec::new();

    let closed = safe_logout::terminate_macos_claude_pids_with(
        &["101".to_string(), "102".to_string()],
        || {},
        || {
            polls += 1;
            // Stay alive through all 8 quit polls + initial remaining + all 5 TERM polls (14 polls),
            // then exit after SIGKILL.
            if polls <= 15 {
                vec!["101".to_string()]
            } else {
                Vec::new()
            }
        },
        |sig, pids| signals.push((sig.to_string(), pids.to_vec())),
        |d| slept.push(d),
    );

    assert_eq!(closed, 2);
    assert_eq!(
        signals,
        vec![
            ("-TERM".to_string(), vec!["101".to_string()]),
            ("-KILL".to_string(), vec!["101".to_string()]),
        ]
    );
    // 8 ticks for quit + 5 ticks (500ms) for SIGTERM grace before SIGKILL + 1 tick after SIGKILL.
    assert!(
        slept.len() >= 13,
        "expected >= 13 ticks, got {}",
        slept.len()
    );

    // When SIGTERM succeeds within grace, SIGKILL must NOT be sent.
    let mut polls2 = 0usize;
    let mut signals2: Vec<String> = Vec::new();
    safe_logout::terminate_macos_claude_pids_with(
        &["201".to_string()],
        || {},
        || {
            polls2 += 1;
            if polls2 <= 10 {
                vec!["201".to_string()]
            } else {
                Vec::new()
            }
        },
        |sig, _| signals2.push(sig.to_string()),
        |_| {},
    );
    assert_eq!(signals2, vec!["-TERM".to_string()]);
}
