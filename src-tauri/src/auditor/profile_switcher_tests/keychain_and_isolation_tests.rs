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

#[test]
fn test_keychain_envelope_preserves_account_and_checks_windows_blob_limit() {
    let encoded = keychain::encode_keychain_payload(Some("alice@claude"), b"tok-123");
    let (acct, raw) = keychain::decode_keychain_payload(&encoded, Some("fallback"));
    assert_eq!(acct.as_deref(), Some("alice@claude"));
    assert_eq!(raw.as_ref(), b"tok-123");

    // Backward-compatible with raw legacy bytes, falling back to $USER when absent.
    let (legacy_acct, legacy_raw) = keychain::decode_keychain_payload(b"raw-legacy", Some("bob"));
    assert_eq!(legacy_acct.as_deref(), Some("bob"));
    assert_eq!(legacy_raw.as_ref(), b"raw-legacy");

    // Windows CRED_MAX_CREDENTIAL_BLOB_SIZE (2560 bytes) enforcement.
    assert_eq!(
        keychain::validate_windows_cred_blob_len(&[0u8; 2560]),
        Ok(2560)
    );
    let err = keychain::validate_windows_cred_blob_len(&[0u8; 2561]).unwrap_err();
    assert!(err.contains("2560"), "{err}");
}

struct FailOnTargetWriteKeychain {
    inner: std::sync::Mutex<Option<Vec<u8>>>,
    fail_on: Vec<u8>,
}

impl KeychainBackend for FailOnTargetWriteKeychain {
    fn read(&self) -> Option<Vec<u8>> {
        self.inner.lock().unwrap().clone()
    }
    fn write(&self, data: &[u8]) -> Result<(), String> {
        if data == self.fail_on.as_slice() {
            return Err("simulated keychain write failure".to_string());
        }
        *self.inner.lock().unwrap() = Some(data.to_vec());
        Ok(())
    }
    fn delete(&self) -> Result<bool, String> {
        Ok(self.inner.lock().unwrap().take().is_some())
    }
}

#[test]
fn test_switch_rollback_restores_previous_profile_on_target_restore_failure() {
    let temp = tempfile::tempdir().unwrap();
    let storage = temp.path().join(".zastava/claude_profiles");
    let claude_dir = temp.path().join("Claude");
    let home = temp.path().join("home");
    fs::create_dir_all(&claude_dir).unwrap();
    fs::create_dir_all(home.join(".claude")).unwrap();

    fs::write(claude_dir.join("Cookies"), "p1-cookies").unwrap();
    fs::write(home.join(".claude/.credentials.json"), "p1-cli-creds").unwrap();

    let kc = FailOnTargetWriteKeychain {
        inner: std::sync::Mutex::new(Some(b"kc-p1".to_vec())),
        fail_on: b"kc-p2-boom".to_vec(),
    };
    let dirs = vec![claude_dir.clone()];
    let list = list_claude_profiles_in(&storage, &claude_dir, None).unwrap();
    let p1_device = list.profiles[0].isolated_device_id.clone();
    let p2_id = create_claude_profile_in(&storage, &claude_dir, "P2", None, None, None)
        .unwrap()
        .profiles[1]
        .id
        .clone();

    // Seed P2 snapshot with a keychain blob that will fail when restoring P2.
    let p2_snap = storage.join(&p2_id).join("snapshot");
    fs::create_dir_all(&p2_snap).unwrap();
    fs::write(p2_snap.join("Cookies"), "p2-cookies").unwrap();
    fs::write(p2_snap.join("cli_keychain.bin"), b"kc-p2-boom").unwrap();
    // Mark P2 as having a saved session in profiles.json.
    let pjson = storage.join("profiles.json");
    let mut st: serde_json::Value =
        serde_json::from_str(&fs::read_to_string(&pjson).unwrap()).unwrap();
    st["profiles"][1]["has_saved_session"] = serde_json::json!(true);
    fs::write(&pjson, serde_json::to_string_pretty(&st).unwrap()).unwrap();

    let err = profiles_store::switch_claude_profile_in_with_dirs_and_keychain(
        &storage,
        &dirs,
        Some(&home),
        &kc,
        &p2_id,
    )
    .unwrap_err();
    assert!(err.contains("simulated keychain write failure"), "{err}");

    // Active state must be rolled back to default (P1) on disk, keychain, and metadata!
    let after = list_claude_profiles_in(&storage, &claude_dir, None).unwrap();
    assert_eq!(after.active_profile_id, "default");
    assert_eq!(
        fs::read_to_string(claude_dir.join("Cookies")).unwrap(),
        "p1-cookies"
    );
    assert_eq!(
        fs::read_to_string(home.join(".claude/.credentials.json")).unwrap(),
        "p1-cli-creds"
    );
    assert_eq!(kc.read().as_deref(), Some(b"kc-p1".as_slice()));
    let reg = fs::read_to_string(claude_dir.join("ant-device-registry.json")).unwrap();
    assert!(reg.contains(&p1_device), "{reg}");
}

#[test]
fn test_delete_active_profile_in_with_dirs_switches_across_multi_dirs() {
    let temp = tempfile::tempdir().unwrap();
    let storage = temp.path().join(".zastava/claude_profiles");
    let (dir1, dir2) = (temp.path().join("Claude1"), temp.path().join("Claude2"));
    fs::create_dir_all(&dir1).unwrap();
    fs::create_dir_all(&dir2).unwrap();
    fs::write(dir1.join("Cookies"), "d1-c1").unwrap();
    fs::write(dir2.join("Cookies"), "d2-c1").unwrap();

    let _ = list_claude_profiles_in(&storage, &dir1, None).unwrap();
    let p2_id = create_claude_profile_in(&storage, &dir1, "P2", None, None, None)
        .unwrap()
        .profiles[1]
        .id
        .clone();
    let dirs = vec![dir1.clone(), dir2.clone()];
    switch_claude_profile_in_with_dirs(&storage, &dirs, None, &p2_id).unwrap();
    fs::write(dir1.join("Cookies"), "d1-c2").unwrap();
    fs::write(dir2.join("Cookies"), "d2-c2").unwrap();

    let after = delete_claude_profile_in_with_dirs(&storage, &dirs, None, &p2_id).unwrap();
    assert_eq!(after.active_profile_id, "default");
    assert_eq!(fs::read_to_string(dir1.join("Cookies")).unwrap(), "d1-c1");
    assert_eq!(fs::read_to_string(dir2.join("Cookies")).unwrap(), "d2-c1");
}
