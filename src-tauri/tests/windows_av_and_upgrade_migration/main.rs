use std::fs;
use zastava_lib::auditor::profile_switcher::{
    active_profile_binding_state_in, list_claude_profiles_in, resolve_route_id_for_key,
    switch_claude_profile_in, sync_profiles_for_route_update_in,
};
use zastava_lib::autostart::windows_run_value;
use zastava_lib::cowork_guard::{
    APPLY_COWORK_GUARD_ONCE_ARG, COWORK_ERROR_FILE_ARG, COWORK_TASK_FULL_NAME, COWORK_TASK_SDDL,
    INSTALL_COWORK_GUARD_ARG, build_elevated_cli_params, build_schtasks_create_args,
    build_windows_summary, build_windows_task_xml_with_exe, decode_windows_cmd_text,
    encode_utf16_le_with_bom, is_task_xml_healthy, parse_install_cli_args, parse_reg_start_dword,
    parse_sc_running, parse_tasklist_has_claude, validate_windows_task_xml,
};
use zastava_lib::routing::RouteSelection;
use zastava_lib::state::{AppState, AppStateData, CURRENT_SCHEMA_VERSION, STATE_V2_BACKUP_NAME};
use zastava_lib::sysproxy::{build_powershell_guard_block_with_tz, force_os_dry_run};
use zastava_lib::win_reg::{
    decode_dword, decode_multi_sz, decode_utf16_le_string, encode_utf16_le_bytes, encode_utf16_nul,
};

#[test]
fn windows_artifacts_avoid_defender_and_bropass_av_heuristics() {
    let xml = build_windows_task_xml_with_exe(r"C:\Program Files\Zastava\zastava.exe");
    let elevated_params = build_elevated_cli_params(Some(std::path::Path::new(
        r"C:\Users\Ivan\AppData\Local\Temp\zastava-cowork-err.txt",
    )));
    let ps_profile_block =
        build_powershell_guard_block_with_tz("http://127.0.0.1:8899", Some("Europe/Amsterdam"));

    let forbidden_av_patterns = [
        "-encodedcommand",
        "-enc ",
        "-executionpolicy bypass",
        "-ep bypass",
        "start-process",
        "-verb runas",
        "wscript",
        "cscript",
        "vbscript",
        ".vbs",
        "frombase64string",
        "mshta",
        "certutil",
        "bitsadmin",
    ];

    for (label, text) in [
        ("task_xml", xml.as_str()),
        ("task_sddl", COWORK_TASK_SDDL),
        ("elevated_params", elevated_params.as_str()),
        ("ps_profile_block", ps_profile_block.as_str()),
    ] {
        let lower = text.to_ascii_lowercase();
        for pattern in forbidden_av_patterns {
            assert!(
                !lower.contains(pattern),
                "{label} must not contain AV-sensitive pattern `{pattern}`"
            );
        }
    }

    // Task XML must invoke native zastava.exe --apply-cowork-guard-once with ZERO shells
    let xml_lower = xml.to_ascii_lowercase();
    assert!(!xml_lower.contains("%localappdata%"));
    assert!(!xml_lower.contains("powershell"));
    assert!(!xml_lower.contains("pwsh"));
    assert!(!xml_lower.contains("cmd.exe"));
    assert!(xml.contains(APPLY_COWORK_GUARD_ONCE_ARG));
    assert!(!xml_lower.contains("logontype"));
    assert!(!xml.contains("Disabled"));

    // Elevated CLI params roundtrip preserves paths with spaces cleanly
    let parsed = parse_install_cli_args(&[
        INSTALL_COWORK_GUARD_ARG.to_string(),
        COWORK_ERROR_FILE_ARG.to_string(),
        r"C:\Users\Ivan Petrov\AppData\Local\Temp\err.txt".to_string(),
    ]);
    assert_eq!(
        parsed,
        Some(Some(std::path::PathBuf::from(
            r"C:\Users\Ivan Petrov\AppData\Local\Temp\err.txt"
        )))
    );

    // Win32 Registry UTF-16 helpers & Run key value preserve Cyrillic Windows paths cleanly
    let cyr_path = r"C:\Users\Иван Петров\AppData\Local\Zastava\zastava.exe";
    let nul_units = encode_utf16_nul(cyr_path);
    assert_eq!(nul_units.last(), Some(&0));
    let bytes = encode_utf16_le_bytes(cyr_path);
    assert_eq!(decode_utf16_le_string(&bytes).unwrap(), cyr_path);
    assert_eq!(decode_dword(&3u32.to_le_bytes()).unwrap(), 3);
    let mut multi = encode_utf16_le_bytes("ru-RU");
    multi.extend(encode_utf16_le_bytes("en-US"));
    multi.extend([0, 0]);
    assert_eq!(
        decode_multi_sz(&multi).unwrap(),
        vec!["ru-RU".to_string(), "en-US".to_string()]
    );
    assert_eq!(
        windows_run_value(std::path::Path::new(cyr_path)),
        format!("\"{cyr_path}\" --minimized")
    );
}

#[tokio::test]
async fn upgrade_from_v2_2_0_state_json_migrates_cleanly_without_data_loss() {
    force_os_dry_run();
    let dir = tempfile::tempdir().unwrap();
    let state_path = dir.path().join("state.json");

    // Representative v2.2.0 state.json:
    // - missing `disabled_providers`, `trusted_exceptions`, `pinned_ips`, `split_tunnel_mode`
    // - has `pinned_ip`, stale `session_allowed_providers`, persisted `blocked_providers`
    // - has `routes`, `provider_routes`, `ip_history` (with both string "AS..." and numeric ASN)
    let legacy_v220_json = r#"{
      "schema_version": 2, "pinned_ip": "185.10.20.30", "strict_pinning_enabled": true,
      "onboarding_v2_2_done": true, "hide_ip_mode": false,
      "ip_history": {
        "anthropic": [{ "ip": "185.10.20.30", "country_code": "nl", "asn": "AS20473", "timestamp": 1700000000 }],
        "openai": [{ "ip": "198.51.100.7", "country_code": "DE", "asn": 24940, "timestamp": 1700000100 }]
      },
      "session_allowed_providers": ["anthropic", "openai"], "blocked_providers": ["gemini"],
      "synced_ai_timezone": "Europe/Amsterdam", "sync_ai_tz_enabled": true, "cli_mode": "ai_only",
      "auto_update_enabled": true, "autostart_enabled": true, "cowork_guard_enabled": true,
      "interception_behavior": "ask_popup", "popup_position": "top_right",
      "custom_ai_domains": ["my-ai.example.com"],
      "routes": [{
        "id": "route-eu-1", "label": "Amsterdam VPS",
        "raw_key": "socks5://alice:s3cret@185.10.20.30:1080#NL", "enabled": true,
        "entries": [{ "proto": "socks5", "host": "185.10.20.30", "port": 1080, "username": "alice", "password": "s3cret", "sni": null }],
        "added_at": 1700000000
      }],
      "provider_routes": { "anthropic": "route-eu-1" },
      "default_route_id": null, "profile_route_id": null, "legacy_route_id": null, "profile_route_invalid": null,
      "manual_killswitch": true
    }"#;

    fs::write(&state_path, legacy_v220_json).unwrap();

    let state = AppState::load_or_default(state_path.clone());
    let data = state.get_data().await;

    assert_eq!(data.schema_version, CURRENT_SCHEMA_VERSION);
    assert!(data.disabled_providers.is_empty());
    assert!(data.trusted_exceptions.is_empty());
    assert!(!data.split_tunnel_mode);

    // Ephemeral session allowances from v2.2.0 must NEVER survive an upgrade/restart
    assert!(data.session_allowed_providers.is_empty());
    // Persisted blocks, routes, pin, and flags must survive cleanly
    assert!(data.blocked_providers.contains("gemini"));
    assert_eq!(data.blocked_providers.len(), 1);
    assert_eq!(data.pinned_ip.as_deref(), Some("185.10.20.30"));
    assert_eq!(
        data.pinned_ips.get("default").map(String::as_str),
        Some("185.10.20.30")
    );
    assert!(data.strict_pinning_enabled);
    assert!(data.manual_killswitch);
    assert!(data.cowork_guard_enabled);
    assert!(data.autostart_enabled);
    assert_eq!(data.custom_ai_domains, vec!["my-ai.example.com"]);
    assert_eq!(data.routes.len(), 1);
    assert_eq!(data.routes[0].id, "route-eu-1");
    assert_eq!(
        data.provider_routes.get("anthropic").map(String::as_str),
        Some("route-eu-1")
    );
    assert!(matches!(
        state.route_selection("anthropic").await,
        RouteSelection::Route(ref r) if r.id == "route-eu-1"
    ));
    assert_eq!(
        data.ip_history.get("anthropic").unwrap()[0].asn,
        Some(20473)
    );
    assert_eq!(data.ip_history.get("openai").unwrap()[0].asn, Some(24940));

    // Re-loading the migrated file on disk must remain idempotent
    let reloaded = AppState::load_or_default(state_path);
    assert_eq!(reloaded.get_data().await, data);
}

#[tokio::test]
async fn upgrade_from_v2_2_1_state_json_handles_pinned_ips_stale_blocks_and_unknown_routes() {
    force_os_dry_run();
    let dir = tempfile::tempdir().unwrap();
    let state_path = dir.path().join("state.json");

    // Representative v2.2.1 state.json:
    // - has `pinned_ips` per provider, missing `disabled_providers` & `trusted_exceptions`
    // - has stale `session_allowed_providers` and `blocked_providers`
    // - includes one valid route and one future/unrecognized route entry
    let legacy_v221_json = r#"{
      "schema_version": 2, "pinned_ip": "1.1.1.1",
      "pinned_ips": { "default": "1.1.1.1", "anthropic": "5.6.7.8" },
      "session_allowed_providers": ["gemini"], "blocked_providers": ["openai"],
      "routes": [
        {
          "id": "route-valid", "label": "DE", "raw_key": "http://198.51.100.10:8080#DE", "enabled": true,
          "entries": [{ "proto": "http", "host": "198.51.100.10", "port": 8080, "username": null, "password": null, "sni": null }],
          "added_at": 1700000200
        },
        { "id": "route-future", "entries": "not-an-array-in-future-schema" }
      ],
      "provider_routes": { "openai": "route-valid" }
    }"#;

    fs::write(&state_path, legacy_v221_json).unwrap();

    let state = AppState::load_or_default(state_path.clone());
    let data = state.get_data().await;

    assert!(data.session_allowed_providers.is_empty());
    assert!(data.blocked_providers.contains("openai"));
    assert!(data.disabled_providers.is_empty());
    assert!(data.trusted_exceptions.is_empty());
    assert_eq!(
        data.pinned_ips.get("default").map(String::as_str),
        Some("1.1.1.1")
    );
    assert_eq!(
        data.pinned_ips.get("anthropic").map(String::as_str),
        Some("5.6.7.8")
    );
    assert_eq!(data.routes.len(), 1);
    assert_eq!(data.routes[0].id, "route-valid");
    assert_eq!(data.skipped_routes.len(), 1);

    // New v2.2.2 features work on top of migrated v2.2.1 state and persist across restart
    state
        .set_provider_monitoring("openai", false)
        .await
        .unwrap();
    state
        .add_trusted_exception("anthropic", "5.6.7.8")
        .await
        .unwrap();

    let reloaded = AppState::load_or_default(state_path);
    assert!(reloaded.is_provider_disabled("openai").await);
    assert!(!reloaded.is_provider_blocked("openai").await);
    assert!(
        reloaded
            .is_ip_trusted_for_provider("anthropic", "5.6.7.8")
            .await
    );
    assert_eq!(reloaded.get_data().await.skipped_routes.len(), 1);

    let ui = serde_json::to_string(&reloaded.get_data().await.redacted_for_ui()).unwrap();
    assert!(!ui.contains("route-future"));
    let _: AppStateData = serde_json::from_str(&ui).unwrap();
}

#[test]
fn upgrade_from_legacy_profiles_json_without_bound_route_id_migrates_cleanly() {
    let temp = tempfile::tempdir().unwrap();
    let storage_dir = temp.path().join(".zastava").join("claude_profiles");
    let claude_dir = temp.path().join("Claude");
    fs::create_dir_all(&storage_dir).unwrap();
    fs::create_dir_all(&claude_dir).unwrap();
    fs::write(claude_dir.join("Cookies"), "work-cookie-v220").unwrap();
    fs::write(
        claude_dir.join("ant-device-registry.json"),
        r#"{"deviceId":"dev-work-111"}"#,
    )
    .unwrap();

    let work_key = "socks5://alice:pass@198.51.100.2:1080#WorkEU";
    let expected_route_id = resolve_route_id_for_key(Some(work_key)).unwrap();

    // Legacy v2.2.0 / v2.2.1 profiles.json without `bound_route_id` field
    let legacy_profiles_json = format!(
        r#"{{
          "profiles": [
            {{
              "id": "default", "name": "Основной аккаунт", "bound_ip": "198.51.100.2", "bound_country": "NL",
              "bound_upstream_key": "{work_key}", "isolated_device_id": "dev-work-111",
              "created_at": 1700000000, "last_used_at": 1700000500, "is_active": true, "has_saved_session": true
            }},
            {{
              "id": "profile-personal", "name": "Личный", "bound_ip": null, "bound_country": null,
              "isolated_device_id": "dev-pers-222", "created_at": 1700000100, "last_used_at": 1700000200,
              "is_active": false, "has_saved_session": false
            }}
          ]
        }}"#
    );
    fs::write(storage_dir.join("profiles.json"), legacy_profiles_json).unwrap();

    let list = list_claude_profiles_in(&storage_dir, &claude_dir, None).unwrap();
    assert_eq!(list.profiles.len(), 2);
    assert_eq!(list.active_profile_id, "default");
    assert_eq!(
        list.profiles[0].bound_route_id.as_deref(),
        Some(expected_route_id.as_str())
    );
    // v5.1.4 security invariant: plaintext bound_upstream_key is scrubbed on load/migration.
    assert_eq!(list.profiles[0].bound_upstream_key, None);
    let migrated_disk = fs::read_to_string(storage_dir.join("profiles.json")).unwrap();
    assert!(
        !migrated_disk.contains(work_key),
        "plaintext key must be purged from profiles.json on migration"
    );
    assert_eq!(list.profiles[1].bound_route_id, None);
    assert_eq!(list.profiles[1].bound_upstream_key, None);

    let binding = active_profile_binding_state_in(&storage_dir)
        .unwrap()
        .expect("active binding state must resolve");
    assert_eq!(binding.profile_id, "default");
    assert_eq!(binding.bound_ip.as_deref(), Some("198.51.100.2"));
    assert_eq!(binding.bound_upstream_key, None);
    assert_eq!(
        binding.bound_route_id.as_deref(),
        Some(expected_route_id.as_str())
    );

    // Switching away and back preserves the legacy session data and isolated device ID
    let switched = switch_claude_profile_in(&storage_dir, &claude_dir, "profile-personal").unwrap();
    assert_eq!(switched.active_profile.id, "profile-personal");
    let switched_back = switch_claude_profile_in(&storage_dir, &claude_dir, "default").unwrap();
    assert_eq!(switched_back.active_profile.id, "default");
    assert_eq!(
        fs::read_to_string(claude_dir.join("Cookies")).unwrap(),
        "work-cookie-v220"
    );

    // Updating the route key syncs even profiles loaded without persisted `bound_route_id`
    let new_key = "socks5://alice:pass@198.51.100.2:1080#WorkEU-Renamed";
    let synced = sync_profiles_for_route_update_in(
        &storage_dir,
        &claude_dir,
        &expected_route_id,
        Some(new_key),
    )
    .unwrap();
    assert_eq!(synced, Some(Some(new_key.to_string())));
}

#[tokio::test]
async fn upgrade_from_v2_3_0_state_json_migrates_to_v3_with_backup_and_zero_data_loss() {
    force_os_dry_run();
    let dir = tempfile::tempdir().unwrap();
    let state_path = dir.path().join("state.json");
    let v2_bak_path = dir.path().join(STATE_V2_BACKUP_NAME);

    let active_cooldown_until = (std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs() as i64)
        + 3600;
    let v230_json = r#"{
      "schema_version": 2, "pinned_ip": "185.10.20.30",
      "pinned_ips": { "default": "185.10.20.30", "openai": "198.51.100.7" },
      "strict_pinning_enabled": true, "onboarding_v2_2_done": true, "hide_ip_mode": true,
      "ip_history": {
        "anthropic": [{ "ip": "185.10.20.30", "country_code": "NL", "asn": 20473, "timestamp": 1730000000 }]
      },
      "trusted_exceptions": { "anthropic": ["185.10.20.30"] }, "disabled_providers": ["gemini"],
      "warmup_started_at": 1730001234, "synced_ai_timezone": "Europe/Amsterdam",
      "sync_ai_tz_enabled": false, "cli_mode": "global_terminal",
      "custom_ai_domains": ["my-ai.example.com"],
      "routes": [
        {
          "id": "route-nl", "label": "NL Node", "raw_key": "socks5://alice:s3cret@185.10.20.30:1080#NL", "enabled": true,
          "entries": [{ "proto": "socks5", "host": "185.10.20.30", "port": 1080, "username": "alice", "password": "s3cret", "sni": null }],
          "added_at": 1730000000
        },
        {
          "id": "route-de", "label": "DE Node", "raw_key": "http://198.51.100.7:8080#DE", "enabled": true,
          "entries": [{ "proto": "http", "host": "198.51.100.7", "port": 8080, "username": null, "password": null, "sni": null }],
          "added_at": 1730000100
        }
      ],
      "provider_routes": { "openai": "route-de" },
      "default_route_id": "route-nl", "profile_route_id": "route-nl",
      "ip_change_cooldown_until": 1730014400, "last_safe_logout_at": 1730000000
    }"#
    .replace("1730014400", &active_cooldown_until.to_string());

    fs::write(&state_path, &v230_json).unwrap();
    let state = AppState::load_or_default(state_path.clone());
    let data = state.get_data().await;

    // Backup state.v2.bak.json created once with original v2.3.0 payload.
    assert!(v2_bak_path.exists(), "state.v2.bak.json must be created");
    assert_eq!(fs::read_to_string(&v2_bak_path).unwrap(), v230_json);
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = fs::metadata(&v2_bak_path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);
    }

    // Schema bumped to 3 & v3 migration defaults applied.
    assert_eq!(data.schema_version, CURRENT_SCHEMA_VERSION);
    assert_eq!(CURRENT_SCHEMA_VERSION, 3);
    assert!(data.onboarding_v3_done);
    assert!(!data.whats_new_v3_seen);
    assert!(data.bunker.auto_backup_enabled);
    assert_eq!(data.bunker.interval_hours, 24);
    assert_eq!(data.bunker.retention_count, 7);
    assert_eq!(data.bunker.last_backup_at, None);
    assert_eq!(data.bunker.last_backup_size_bytes, None);
    assert!(data.clean_room.profiles.is_empty());
    assert_eq!(data.clean_room.active_profile_id, None);
    assert!(data.clean_room.tainted_ips.is_empty());
    assert!(!data.persona_self_check.bought_or_grey_account);
    assert!(!data.persona_self_check.virtual_sms_used);
    assert!(!data.persona_self_check.reseller_payment_used);
    assert!(!data.persona_self_check.multi_account_same_browser);
    assert!(data.dismissed_hints.is_empty());

    // Zero data loss across EVERY v2.3.0 field.
    assert_eq!(data.routes.len(), 2);
    assert_eq!(
        data.provider_routes.get("openai").map(String::as_str),
        Some("route-de")
    );
    assert_eq!(data.default_route_id.as_deref(), Some("route-nl"));
    assert_eq!(data.profile_route_id.as_deref(), Some("route-nl"));
    assert_eq!(
        data.pinned_ips.get("openai").map(String::as_str),
        Some("198.51.100.7")
    );
    assert_eq!(
        data.trusted_exceptions.get("anthropic").unwrap(),
        &vec!["185.10.20.30".to_string()]
    );
    assert_eq!(
        data.ip_history.get("anthropic").unwrap()[0].asn,
        Some(20473)
    );
    assert_eq!(data.ip_change_cooldown_until, Some(active_cooldown_until));
    assert_eq!(data.last_safe_logout_at, Some(1730000000));
    assert_eq!(data.custom_ai_domains, vec!["my-ai.example.com"]);
    assert!(data.disabled_providers.contains("gemini"));
    assert_eq!(data.cli_mode, zastava_lib::state::CliMode::GlobalTerminal);
    assert!(!data.sync_ai_tz_enabled);
    assert_eq!(data.warmup_started_at, Some(1730001234));

    // Sentinel check: state.v2.bak.json is NOT overwritten on subsequent loads, and migration is idempotent.
    fs::write(&v2_bak_path, "sentinel-keep-me").unwrap();
    let reloaded = AppState::load_or_default(state_path.clone());
    assert_eq!(reloaded.get_data().await, data);
    assert_eq!(
        fs::read_to_string(&v2_bak_path).unwrap(),
        "sentinel-keep-me"
    );

    // Also verify onboarding_v2_2_done=false yields onboarding_v3_done=false.
    let dir2 = tempfile::tempdir().unwrap();
    let p2 = dir2.path().join("state.json");
    fs::write(&p2, r#"{"schema_version":2,"onboarding_v2_2_done":false}"#).unwrap();
    let s2 = AppState::load_or_default(p2);
    let d2 = s2.get_data().await;
    assert_eq!(d2.schema_version, 3);
    assert!(!d2.onboarding_v3_done);
    assert!(!d2.whats_new_v3_seen);
}

#[test]
fn cowork_guard_handles_v2_2_0_and_v2_2_1_upgrade_repair_and_windows_encodings() {
    // 1. Overwrite/repair uses `/Create ... /F` for idempotent replacement of v2.2.0/v2.2.1 tasks
    let args = build_schtasks_create_args(r"C:\Temp\zastava-cowork-task-123.xml");
    assert_eq!(
        args,
        [
            "/Create",
            "/TN",
            COWORK_TASK_FULL_NAME,
            "/XML",
            r"C:\Temp\zastava-cowork-task-123.xml",
            "/F"
        ]
    );

    // 2. Newly generated v3.1.0 Zero-LOLBin Task XML passes schema & health checks and encodes to UTF-16LE BOM
    let v310_xml = build_windows_task_xml_with_exe(r"C:\Program Files\Zastava\zastava.exe");
    assert!(validate_windows_task_xml(&v310_xml).is_ok());
    assert!(is_task_xml_healthy(&v310_xml));
    let utf16_bom = encode_utf16_le_with_bom(&v310_xml);
    assert_eq!(&utf16_bom[..2], &[0xFF, 0xFE]);
    assert_eq!(decode_windows_cmd_text(&utf16_bom), v310_xml.trim());

    // 3. v2.2.1 XML had encoding="UTF-8", which validate_windows_task_xml rejects for new installs
    let v221_utf8_xml = v310_xml.replace("encoding=\"UTF-16\"", "encoding=\"UTF-8\"");
    assert!(validate_windows_task_xml(&v221_utf8_xml).is_err());

    // 4. Legacy v2.2.0 PowerShell Task Scheduler XML is flagged unhealthy so upgrade repairs it to Zero-LOLBin,
    //    while native UTF-16LE BOM exported XML passes cleanly and unexpanded %LOCALAPPDATA% is rejected.
    let v220_exported_xml = r#"<?xml version="1.0" encoding="UTF-16"?>
<Task version="1.2" xmlns="http://schemas.microsoft.com/windows/2004/02/mit/task">
  <Triggers><BootTrigger><Enabled>true</Enabled></BootTrigger></Triggers>
  <Principals><Principal id="Author"><UserId>S-1-5-18</UserId><LogonType>ServiceAccount</LogonType><RunLevel>HighestAvailable</RunLevel></Principal></Principals>
  <Actions Context="Author"><Exec><Command>C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe</Command><Arguments>-NoProfile -NonInteractive -WindowStyle Hidden -Command 'Set-Service CoworkVMService -StartupType Manual'</Arguments></Exec></Actions>
</Task>"#;
    let mut exported_utf16 = encode_utf16_le_with_bom(v220_exported_xml);
    exported_utf16.extend([0, 0]); // Simulate trailing NUL from console tool output
    let decoded = decode_windows_cmd_text(&exported_utf16);
    assert!(!is_task_xml_healthy(&decoded));
    assert!(validate_windows_task_xml(&decoded).is_err());

    let mut native_utf16 = encode_utf16_le_with_bom(&v310_xml);
    native_utf16.extend([0, 0]);
    assert!(is_task_xml_healthy(&decode_windows_cmd_text(&native_utf16)));

    let legacy_localappdata_xml = v310_xml.replace(
        r"C:\Program Files\Zastava\zastava.exe",
        r"%LOCALAPPDATA%\Zastava\zastava.exe",
    );
    assert!(!is_task_xml_healthy(&legacy_localappdata_xml));

    // 5. Status & repair detection matrix across Windows states
    let (repair_auto, _) = build_windows_summary(true, Some(2), true, true, true);
    assert!(repair_auto);
    let (repair_disabled, _) = build_windows_summary(true, Some(4), false, true, true);
    assert!(repair_disabled);
    let (repair_unhealthy_task, _) = build_windows_summary(true, Some(3), false, true, false);
    assert!(repair_unhealthy_task);
    let (repair_ok, _) = build_windows_summary(true, Some(3), false, true, true);
    assert!(!repair_ok);

    // 6. Console output parsers handle Windows CRLF / UTF-16LE output
    let sc_utf16 = encode_utf16_le_with_bom(
        "SERVICE_NAME: CoworkVMService\r\n        STATE              : 4  RUNNING\r\n",
    );
    assert!(parse_sc_running(&decode_windows_cmd_text(&sc_utf16)));
    assert_eq!(
        parse_reg_start_dword("    Start    REG_DWORD    0x3\r\n"),
        Some(3)
    );
    assert!(parse_tasklist_has_claude(
        "\"claude.exe\",\"4242\",\"Console\",\"1\",\"90,000 K\""
    ));
}

#[test]
fn windows_native_adapter_signature_detects_vpn_interface_changes_without_lolbins() {
    use zastava_lib::proxy::guard::format_windows_interfaces_signature;
    use zastava_lib::win_native::network::AdapterInfo;

    let wifi = AdapterInfo {
        friendly_name: "Wi-Fi".to_string(),
        description: "Intel Wi-Fi 6".to_string(),
        adapter_name: "{1111-WIFI}".to_string(),
        is_up: true,
        if_type: 71,
        ipv4_addrs: vec!["192.168.1.42".to_string()],
        ipv6_addrs: vec!["fe80::1".to_string()], // link-local must be ignored
        dns_servers: vec!["192.168.1.1".to_string()],
    };
    let loopback = AdapterInfo {
        friendly_name: "Loopback Pseudo-Interface 1".to_string(),
        description: "Software Loopback".to_string(),
        adapter_name: "{0000-LOOP}".to_string(),
        is_up: true,
        if_type: 24, // IF_TYPE_SOFTWARE_LOOPBACK
        ipv4_addrs: vec!["127.0.0.1".to_string()],
        ipv6_addrs: vec!["::1".to_string()],
        dns_servers: vec![],
    };
    let tun_down = AdapterInfo {
        friendly_name: "V2BOX TUN".to_string(),
        description: "Wintun Userspace Tunnel".to_string(),
        adapter_name: "{2222-TUN}".to_string(),
        is_up: false,
        if_type: 53,
        ipv4_addrs: vec!["10.0.0.2".to_string()],
        ipv6_addrs: vec![],
        dns_servers: vec![],
    };
    let mut tun_up = tun_down.clone();
    tun_up.is_up = true;
    tun_up.ipv6_addrs = vec!["fd00::2".to_string()];

    // All down/loopback -> "none".
    assert_eq!(
        format_windows_interfaces_signature(&[loopback.clone(), tun_down.clone()]),
        "none"
    );

    let sig_no_vpn =
        format_windows_interfaces_signature(&[wifi.clone(), loopback.clone(), tun_down]);
    assert_eq!(sig_no_vpn, "{1111-WIFI}=192.168.1.42");

    let sig_with_vpn =
        format_windows_interfaces_signature(&[wifi.clone(), loopback.clone(), tun_up.clone()]);
    assert_eq!(
        sig_with_vpn,
        "{1111-WIFI}=192.168.1.42,{2222-TUN}=10.0.0.2,{2222-TUN}=fd00:0:0:0::/64"
    );
    assert_ne!(sig_no_vpn, sig_with_vpn);

    // Changing TUN IP inside an already-UP tunnel adapter also changes the signature.
    let mut tun_switched = tun_up;
    tun_switched.ipv4_addrs = vec!["10.0.1.2".to_string()];
    let sig_switched = format_windows_interfaces_signature(&[wifi, loopback, tun_switched]);
    assert_ne!(sig_with_vpn, sig_switched);
}

#[test]
fn clean_room_sandbox_descendant_traversal_collects_tree_and_blocks_reused_pids() {
    use zastava_lib::clean_room::sandbox_proc::collect_sandbox_descendants;
    use zastava_lib::win_native::process::ProcessEntry;

    let mk = |pid: u32, parent_pid: u32, exe_name: &str| ProcessEntry {
        pid,
        parent_pid,
        exe_name: exe_name.to_string(),
    };

    let entries = vec![
        mk(100, 50, "explorer.exe"),
        // Sandbox Chrome root (200) -> renderer (201), gpu (202) -> utility (203), plus unrelated child (204)
        mk(200, 100, "chrome.exe"),
        mk(201, 200, "chrome.exe"),
        mk(202, 200, "chrome.exe"),
        mk(203, 202, "chrome.exe"),
        mk(204, 200, "notepad.exe"),
        // User's personal Edge browser (300 -> 301) must never be touched
        mk(300, 100, "msedge.exe"),
        mk(301, 300, "msedge.exe"),
        // Reused PID 400 now running svchost.exe (must be rejected even if passed as root)
        mk(400, 10, "svchost.exe"),
    ];

    assert_eq!(
        collect_sandbox_descendants(&entries, &[200], 9999),
        vec![200, 201, 202, 203]
    );
    // Reused non-Chromium root PID and missing root PID yield empty without touching personal Edge.
    assert!(collect_sandbox_descendants(&entries, &[400, 999], 9999).is_empty());
    // Self PID is never included.
    assert_eq!(
        collect_sandbox_descendants(&entries, &[200], 201),
        vec![200, 202, 203]
    );
}

mod lolbin_scan;
