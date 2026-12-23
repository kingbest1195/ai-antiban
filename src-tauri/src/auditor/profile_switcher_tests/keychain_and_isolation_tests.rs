use super::super::{keychain::KeychainBackend, *};

#[test]
fn test_switch_isolates_keychain_xdg_indexeddb_machine_id_multi_dir_and_telemetry() {
    let temp = tempfile::tempdir().unwrap();
    let storage = temp.path().join(".zastava/claude_profiles");
    let (dir1, dir2, home) = (
        temp.path().join("ClaudeClassic"),
        temp.path().join("ClaudeMsix"),
        temp.path().join("home"),
    );
    for d in [
        dir1.join("Network"),
        dir1.join("IndexedDB"),
        dir1.join("Session Storage"),
        dir1.join("Crashpad"),
        dir1.join("Sentry"),
        dir2.join("IndexedDB"),
        home.join(".claude/statsig"),
        home.join(".config/claude"),
    ] {
        fs::create_dir_all(d).unwrap();
    }
    for (p, c) in [
        (dir1.join("Cookies"), "c1"),
        (dir1.join("IndexedDB/db.bin"), "idb1"),
        (dir1.join("Session Storage/s.log"), "ss1"),
        (dir1.join("Network/Reporting and Nel"), "nel1"),
        (dir1.join("Crashpad/dump"), "dmp"),
        (dir1.join("Sentry/ev"), "snt"),
        (dir2.join("Cookies"), "c2"),
        (dir2.join("IndexedDB/db2.bin"), "idb2"),
        (home.join(".claude/statsig/cache.json"), "st"),
        (home.join(".claude/telemetry.json"), "tl"),
        (home.join(".config/claude/.credentials.json"), "xdg1"),
        (
            home.join(".claude.json"),
            r#"{"oauthAccount":{"email":"a@b"},"userID":"u1","machineID":"m1","machineId":"m2","theme":"dark"}"#,
        ),
    ] {
        fs::write(p, c).unwrap();
    }

    let kc = keychain::MemoryKeychainBackend::with_initial(Some(b"kc-secret-1".to_vec()));
    let dirs = vec![dir1.clone(), dir2.clone()];
    let _ = list_claude_profiles_in(&storage, &dir1, None).unwrap();
    let p2_id = create_claude_profile_in(&storage, &dir1, "P2", None, None, None)
        .unwrap()
        .profiles[1]
        .id
        .clone();

    profiles_store::switch_claude_profile_in_with_dirs_and_keychain(
        &storage,
        &dirs,
        Some(&home),
        &kc,
        &p2_id,
    )
    .unwrap();
    assert_eq!(kc.read(), None);
    for gone in [
        dir1.join("Network/Reporting and Nel"),
        dir1.join("Crashpad"),
        dir1.join("Sentry"),
        home.join(".claude/statsig"),
        home.join(".claude/telemetry.json"),
        home.join(".config/claude/.credentials.json"),
        dir2.join("IndexedDB/db2.bin"),
    ] {
        assert!(!gone.exists(), "expected removed: {}", gone.display());
    }
    let snap_kc = storage.join("default/snapshot/cli_keychain.bin");
    assert_eq!(fs::read(&snap_kc).unwrap(), b"kc-secret-1");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(
            fs::metadata(&snap_kc).unwrap().permissions().mode() & 0o777,
            0o600
        );
    }

    profiles_store::switch_claude_profile_in_with_dirs_and_keychain(
        &storage,
        &dirs,
        Some(&home),
        &kc,
        "default",
    )
    .unwrap();
    assert_eq!(kc.read().as_deref(), Some(b"kc-secret-1".as_slice()));
    assert_eq!(
        fs::read_to_string(dir1.join("IndexedDB/db.bin")).unwrap(),
        "idb1"
    );
    assert_eq!(
        fs::read_to_string(dir1.join("Session Storage/s.log")).unwrap(),
        "ss1"
    );
    assert_eq!(
        fs::read_to_string(dir2.join("IndexedDB/db2.bin")).unwrap(),
        "idb2"
    );
    assert_eq!(
        fs::read_to_string(home.join(".config/claude/.credentials.json")).unwrap(),
        "xdg1"
    );
    let cj: serde_json::Value =
        serde_json::from_str(&fs::read_to_string(home.join(".claude.json")).unwrap()).unwrap();
    assert_eq!(
        (&cj["machineID"], &cj["machineId"]),
        (&serde_json::json!("m1"), &serde_json::json!("m2"))
    );
}

#[test]
fn test_safe_logout_clears_keychain_xdg_telemetry_and_detects_ides() {
    let temp = tempfile::tempdir().unwrap();
    let (claude_dir, home) = (temp.path().join("Claude"), temp.path().join("home"));
    for d in [
        claude_dir.join("Network"),
        claude_dir.join("Crashpad"),
        claude_dir.join("Sentry"),
        home.join(".claude/statsig"),
        home.join(".config/claude"),
    ] {
        fs::create_dir_all(d).unwrap();
    }
    for (p, c) in [
        (claude_dir.join("Network/Reporting and Nel"), "nel"),
        (claude_dir.join("Crashpad/d"), "1"),
        (claude_dir.join("Sentry/e"), "1"),
        (home.join(".claude/telemetry.bin"), "1"),
        (home.join(".config/claude/.credentials.json"), "xdg"),
    ] {
        fs::write(p, c).unwrap();
    }
    let kc = keychain::MemoryKeychainBackend::with_initial(Some(b"kc-tok".to_vec()));

    let (_, cleared, _) = safe_logout::safe_logout_claude_fs_in_dirs_with_keychain(
        std::slice::from_ref(&claude_dir),
        Some(&home),
        &kc,
    )
    .unwrap();
    assert_eq!(kc.read(), None);
    assert!(
        cleared.iter().any(|s| s.contains("Keychain"))
            && cleared
                .iter()
                .any(|s| s.contains(".config/claude/.credentials.json"))
    );
    for gone in [
        claude_dir.join("Network/Reporting and Nel"),
        claude_dir.join("Crashpad"),
        claude_dir.join("Sentry"),
        home.join(".claude/telemetry.bin"),
        home.join(".config/claude/statsig"),
    ] {
        assert!(!gone.exists());
    }
    assert_eq!(
        browsers::classify_macos_running_ides(
            "/Applications/Cursor.app/Contents/MacOS/Cursor\n/Applications/Visual Studio Code.app/Contents/MacOS/Electron\n"
        ),
        vec!["Cursor", "Visual Studio Code"]
    );
    assert_eq!(
        browsers::classify_windows_running_ides([r"C:\Apps\cursor.exe", "Code.exe"]),
        vec!["Cursor", "Visual Studio Code"]
    );
}
