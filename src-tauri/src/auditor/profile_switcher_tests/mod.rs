use super::*;

mod keychain_and_isolation_tests;
mod safe_logout_tests;

#[test]
fn test_profile_creation_and_default_initialization() {
    let temp = tempfile::tempdir().unwrap();
    let storage_dir = temp.path().join(".zastava").join("claude_profiles");
    let claude_dir = temp.path().join("Claude");
    fs::create_dir_all(&claude_dir).unwrap();

    // 1. Initial list auto-creates default profile
    let resp = list_claude_profiles_in(&storage_dir, &claude_dir, Some("145.241.10.5")).unwrap();
    assert_eq!(resp.profiles.len(), 1);
    assert_eq!(resp.profiles[0].id, "default");
    assert_eq!(resp.profiles[0].name, "Основной аккаунт");
    assert_eq!(resp.profiles[0].bound_ip.as_deref(), Some("145.241.10.5"));
    assert!(resp.profiles[0].is_active);

    // 2. Create second profile
    let resp2 = create_claude_profile_in(
        &storage_dir,
        &claude_dir,
        "Рабочий Claude Pro",
        Some("195.12.34.56".to_string()),
        Some("NL".to_string()),
        Some("socks5://proxy.example.com:1080".to_string()),
    )
    .unwrap();
    assert_eq!(resp2.profiles.len(), 2);
    assert_eq!(resp2.profiles[1].name, "Рабочий Claude Pro");
    assert_eq!(resp2.profiles[1].bound_upstream_key, None);
    assert!(resp2.profiles[1].bound_route_id.is_some());
    let disk_json = fs::read_to_string(storage_dir.join("profiles.json")).unwrap();
    assert!(!disk_json.contains("bound_upstream_key"), "{disk_json}");
    assert!(!disk_json.contains("socks5://"), "{disk_json}");
    assert_ne!(
        resp2.profiles[0].isolated_device_id,
        resp2.profiles[1].isolated_device_id
    );
}

#[test]
fn test_profile_switching_and_snapshot_restoration() {
    let temp = tempfile::tempdir().unwrap();
    let storage_dir = temp.path().join(".zastava").join("claude_profiles");
    let claude_dir = temp.path().join("Claude");
    fs::create_dir_all(&claude_dir).unwrap();

    // Put initial session file in claude_dir for default profile
    fs::write(claude_dir.join("Cookies"), "session_default_cookie_data").unwrap();
    fs::create_dir_all(claude_dir.join("Cache")).unwrap();
    fs::write(
        claude_dir.join("Cache").join("cache_file.bin"),
        "cached_telemetry",
    )
    .unwrap();

    // Preserve claude_desktop_config.json
    fs::write(
        claude_dir.join("claude_desktop_config.json"),
        r#"{"mcpServers":{}}"#,
    )
    .unwrap();

    // Create second profile
    let resp = create_claude_profile_in(
        &storage_dir,
        &claude_dir,
        "Резервный аккаунт",
        None,
        None,
        Some("http://10.0.0.1:8080".to_string()),
    )
    .unwrap();
    let p2_id = resp.profiles[1].id.clone();

    // Switch to profile 2
    let switch_res = switch_claude_profile_in(&storage_dir, &claude_dir, &p2_id).unwrap();
    assert_eq!(switch_res.previous_profile_id, "default");
    assert_eq!(switch_res.active_profile.id, p2_id);
    assert_eq!(switch_res.bound_upstream_key_updated, None);
    assert!(switch_res.active_profile.bound_route_id.is_some());
    let disk_json = fs::read_to_string(storage_dir.join("profiles.json")).unwrap();
    assert!(!disk_json.contains("http://"), "{disk_json}");

    // Caches were cleaned
    assert!(!claude_dir.join("Cache").exists());
    // claude_desktop_config.json strictly preserved
    assert!(claude_dir.join("claude_desktop_config.json").exists());

    // Default profile's snapshot contains old Cookies
    let default_snapshot = storage_dir.join("default").join("snapshot").join("Cookies");
    assert!(default_snapshot.exists());
    assert_eq!(
        fs::read_to_string(&default_snapshot).unwrap(),
        "session_default_cookie_data"
    );

    // Claude dir now has profile 2's fresh isolated device registry
    assert!(claude_dir.join("ant-device-registry.json").exists());
    let registry_content = fs::read_to_string(claude_dir.join("ant-device-registry.json")).unwrap();
    assert!(registry_content.contains(&resp.profiles[1].isolated_device_id));

    // Switch back to default profile
    let switch_back = switch_claude_profile_in(&storage_dir, &claude_dir, "default").unwrap();
    assert_eq!(switch_back.active_profile.id, "default");
    assert_eq!(switch_back.bound_upstream_key_updated, None);
    assert!(claude_dir.join("Cookies").exists());
    assert_eq!(
        fs::read_to_string(claude_dir.join("Cookies")).unwrap(),
        "session_default_cookie_data"
    );
}

#[test]
fn test_delete_profile_and_prevent_last_deletion() {
    let temp = tempfile::tempdir().unwrap();
    let storage_dir = temp.path().join(".zastava").join("claude_profiles");
    let claude_dir = temp.path().join("Claude");

    // Single profile cannot be deleted
    let _ = list_claude_profiles_in(&storage_dir, &claude_dir, None).unwrap();
    let del_err = delete_claude_profile_in(&storage_dir, &claude_dir, "default");
    assert!(del_err.is_err());

    // Add second profile and delete it
    let resp =
        create_claude_profile_in(&storage_dir, &claude_dir, "Temporary", None, None, None).unwrap();
    let p2_id = resp.profiles[1].id.clone();
    let after_del = delete_claude_profile_in(&storage_dir, &claude_dir, &p2_id).unwrap();
    assert_eq!(after_del.profiles.len(), 1);
}

#[test]
fn test_ip_binding_update() {
    let temp = tempfile::tempdir().unwrap();
    let storage_dir = temp.path().join(".zastava").join("claude_profiles");
    let claude_dir = temp.path().join("Claude");

    let _ = list_claude_profiles_in(&storage_dir, &claude_dir, None).unwrap();
    let updated = update_profile_bound_ip_in(
        &storage_dir,
        &claude_dir,
        "default",
        Some("104.28.19.2".to_string()),
        Some("US".to_string()),
    )
    .unwrap();

    assert_eq!(updated.profiles[0].bound_ip.as_deref(), Some("104.28.19.2"));
    assert_eq!(updated.profiles[0].bound_country.as_deref(), Some("US"));

    let updated_upstream = update_profile_bound_upstream_in(
        &storage_dir,
        &claude_dir,
        "default",
        Some("socks5://127.0.0.1:1080".to_string()),
    )
    .unwrap();
    assert_eq!(updated_upstream.profiles[0].bound_upstream_key, None);
    assert!(updated_upstream.profiles[0].bound_route_id.is_some());
    let disk_json = fs::read_to_string(storage_dir.join("profiles.json")).unwrap();
    assert!(!disk_json.contains("socks5://"), "{disk_json}");
}

#[test]
fn test_sync_profiles_for_route_update_in() {
    let temp = tempfile::tempdir().unwrap();
    let storage_dir = temp.path().join(".zastava").join("claude_profiles");
    let claude_dir = temp.path().join("Claude");

    let _ = list_claude_profiles_in(&storage_dir, &claude_dir, None).unwrap();
    let initial_key = "socks5://127.0.0.1:1080#NL";
    let bound = update_profile_bound_upstream_in(
        &storage_dir,
        &claude_dir,
        "default",
        Some(initial_key.to_string()),
    )
    .unwrap();
    let route_id = bound.profiles[0].bound_route_id.clone().unwrap();

    // Update raw key for the same route ID
    let updated_key = "socks5://127.0.0.1:1080#NL-Updated";
    let res =
        sync_profiles_for_route_update_in(&storage_dir, &claude_dir, &route_id, Some(updated_key))
            .unwrap();
    assert_eq!(res, Some(Some(updated_key.to_string())));

    // Remove route -> clears profile binding and reports active profile cleared
    let removed =
        sync_profiles_for_route_update_in(&storage_dir, &claude_dir, &route_id, None).unwrap();
    assert_eq!(removed, Some(None));
    let after = list_claude_profiles_in(&storage_dir, &claude_dir, None).unwrap();
    assert_eq!(after.profiles[0].bound_upstream_key, None);
    assert_eq!(after.profiles[0].bound_route_id, None);
}

#[test]
fn test_delete_active_profile_switches_and_persists_cleanly() {
    let temp = tempfile::tempdir().unwrap();
    let storage_dir = temp.path().join(".zastava").join("claude_profiles");
    let claude_dir = temp.path().join("Claude");
    fs::create_dir_all(&claude_dir).unwrap();
    fs::write(claude_dir.join("Cookies"), "default_cookies").unwrap();

    let _ = list_claude_profiles_in(&storage_dir, &claude_dir, Some("1.1.1.1")).unwrap();
    update_profile_bound_upstream_in(
        &storage_dir,
        &claude_dir,
        "default",
        Some("socks5://127.0.0.1:1080#DefaultNL".to_string()),
    )
    .unwrap();

    let created = create_claude_profile_in(
        &storage_dir,
        &claude_dir,
        "TempActive",
        Some("2.2.2.2".to_string()),
        Some("DE".to_string()),
        Some("socks5://127.0.0.1:1081#TempDE".to_string()),
    )
    .unwrap();
    let temp_id = created.profiles[1].id.clone();

    switch_claude_profile_in(&storage_dir, &claude_dir, &temp_id).unwrap();
    fs::write(claude_dir.join("Cookies"), "temp_active_cookies").unwrap();

    let after_del = delete_claude_profile_in(&storage_dir, &claude_dir, &temp_id).unwrap();
    assert_eq!(after_del.profiles.len(), 1);
    assert_eq!(after_del.active_profile_id, "default");
    assert!(after_del.profiles[0].is_active);
    assert_eq!(after_del.profiles[0].bound_ip.as_deref(), Some("1.1.1.1"));
    assert_eq!(after_del.profiles[0].bound_upstream_key, None);
    assert!(after_del.profiles[0].bound_route_id.is_some());
    assert!(!storage_dir.join(&temp_id).exists());
    assert_eq!(
        fs::read_to_string(claude_dir.join("Cookies")).unwrap(),
        "default_cookies"
    );

    let reloaded = list_claude_profiles_in(&storage_dir, &claude_dir, None).unwrap();
    assert_eq!(reloaded.profiles.len(), 1);
    assert_eq!(reloaded.active_profile_id, "default");
}

#[test]
fn test_concurrent_profile_operations_do_not_corrupt_storage() {
    let temp = tempfile::tempdir().unwrap();
    let storage_dir = temp.path().join(".zastava").join("claude_profiles");
    let claude_dir = temp.path().join("Claude");
    fs::create_dir_all(&claude_dir).unwrap();
    let _ = list_claude_profiles_in(&storage_dir, &claude_dir, None).unwrap();

    std::thread::scope(|s| {
        for i in 0..8 {
            let sd = &storage_dir;
            let cd = &claude_dir;
            s.spawn(move || {
                create_claude_profile_in(
                    sd,
                    cd,
                    &format!("Worker-{i}"),
                    Some(format!("10.0.0.{}", i + 10)),
                    Some("NL".to_string()),
                    None,
                )
                .unwrap();
            });
        }
    });

    let listed = list_claude_profiles_in(&storage_dir, &claude_dir, None).unwrap();
    assert_eq!(listed.profiles.len(), 9);
}

#[test]
fn test_active_profile_binding_state_in() {
    let temp = tempfile::tempdir().unwrap();
    let storage_dir = temp.path().join(".zastava").join("claude_profiles");
    let claude_dir = temp.path().join("Claude");
    fs::create_dir_all(&claude_dir).unwrap();

    assert_eq!(active_profile_binding_state_in(&storage_dir).unwrap(), None);

    let created = create_claude_profile_in(
        &storage_dir,
        &claude_dir,
        "Work",
        Some("185.10.20.30".to_string()),
        Some("FR".to_string()),
        Some("socks5://127.0.0.1:1080#FR".to_string()),
    )
    .unwrap();
    let work_id = created.profiles[1].id.clone();
    switch_claude_profile_in(&storage_dir, &claude_dir, &work_id).unwrap();

    let state = active_profile_binding_state_in(&storage_dir)
        .unwrap()
        .expect("binding state must exist");
    assert_eq!(state.profile_id, work_id);
    assert_eq!(state.bound_ip.as_deref(), Some("185.10.20.30"));
    assert_eq!(state.bound_upstream_key, None);
    assert!(state.bound_route_id.is_some());
}

#[test]
fn test_legacy_profiles_json_migrates_and_purges_plaintext_secrets_using_state_json() {
    let temp = tempfile::tempdir().unwrap();
    let app_dir = temp.path().join(".zastava");
    let storage_dir = app_dir.join("claude_profiles");
    let claude_dir = temp.path().join("Claude");
    fs::create_dir_all(&storage_dir).unwrap();
    fs::create_dir_all(&claude_dir).unwrap();

    let secret_key =
        "zastava://alice:SUPER_SECRET_PASSWORD@proxy.example.com:1080#pro_token=SECRET_PRO_TOK";
    fs::write(
        app_dir.join("state.json"),
        serde_json::json!({
            "routes": [{
                "id": "r-canonical-gb",
                "raw_key": secret_key
            }]
        })
        .to_string(),
    )
    .unwrap();

    fs::write(
        storage_dir.join("profiles.json"),
        serde_json::json!({
            "profiles": [{
                "id": "default",
                "name": "Основной аккаунт",
                "bound_ip": "198.51.100.7",
                "bound_country": "GB",
                "bound_upstream_key": secret_key,
                "bound_route_id": null,
                "isolated_device_id": "dev-123",
                "created_at": 1700000000,
                "last_used_at": 1700000000,
                "is_active": true,
                "has_saved_session": false
            }]
        })
        .to_string(),
    )
    .unwrap();

    let listed = list_claude_profiles_in(&storage_dir, &claude_dir, None).unwrap();
    assert_eq!(
        listed.profiles[0].bound_route_id.as_deref(),
        Some("r-canonical-gb")
    );
    assert_eq!(listed.profiles[0].bound_upstream_key, None);

    let disk_after = fs::read_to_string(storage_dir.join("profiles.json")).unwrap();
    for forbidden in [
        "SUPER_SECRET_PASSWORD",
        "SECRET_PRO_TOK",
        "zastava://",
        "pro_token",
        "password",
        "bound_upstream_key",
    ] {
        assert!(
            !disk_after.contains(forbidden),
            "plaintext secret leaked ({forbidden}): {disk_after}"
        );
    }
    assert!(disk_after.contains("r-canonical-gb"), "{disk_after}");
}
