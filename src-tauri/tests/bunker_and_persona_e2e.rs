//! End-to-end integration tests for Zastava v3.0.0:
//! - Free Local Bunker full backup (Claude Code + Claude Desktop MSIX + Cursor IDE)
//! - Secret & OAuth/API key sanitization + `state.vscdb` exclusion + Unix 0o600/0o700 perms
//! - 7-snapshot FIFO retention
//! - Web export conversion (`conversations.json` + `export.zip` + zip-bomb/traversal guard)
//! - `RESTORE_PROMPT.md` generation (Claude Code + Cursor + MCP)
//! - Persona Risk Index evaluation (auto technical signals + self-check toggles + score clamping)
//! - 4-State Tray (`TrayColor::Gray` transitions)

use std::fs;
use std::io::Write;
use std::path::Path;

use zip::write::SimpleFileOptions;

use zastava_lib::auditor::claude_exporter::scan_claude_dir;
use zastava_lib::auditor::geo_matrix::{CheckResult, ProviderId};
use zastava_lib::auditor::ip_type::IpType;
use zastava_lib::auditor::network::NetworkTelemetry;
use zastava_lib::auditor::persona_risk::{
    PersonaRiskInput, PersonaRiskLevel, PersonaSelfCheckPatch, evaluate_persona_risk,
};
use zastava_lib::auditor::{OverallStatus, RiskReport};
use zastava_lib::bunker::codex_export::scan_codex_data;
use zastava_lib::bunker::restore::execute_bunker_restore_in;
use zastava_lib::bunker::retention::{
    list_snapshots, prune_old_snapshots, prune_old_teleports, write_snapshot_meta,
};
use zastava_lib::bunker::scheduler::{
    FIRST_STARTUP_DELAY_SECS, NORMAL_STARTUP_DELAY_SECS, initial_scheduler_delay_secs,
    should_run_scheduled_backup,
};
use zastava_lib::bunker::teleport::{bunker_teleports_dir, run_context_teleport_in};
use zastava_lib::bunker::web_helper::convert_web_export_to;
use zastava_lib::bunker::{
    bunker_snapshots_dir, generate_bunker_restore_prompt_in, get_bunker_status_in,
    run_bunker_backup_in,
};
use zastava_lib::core::context_teleport::TeleportTarget;
use zastava_lib::state::{AppStateData, BunkerSettings};
use zastava_lib::sysproxy;
use zastava_lib::tray::inspect_tray_state_transition;

fn build_rich_home(home: &Path) {
    let claude_dir = home.join(".claude");
    let proj_dir = claude_dir.join("projects").join("-Users-dev-zastava");
    fs::create_dir_all(proj_dir.join("memory")).unwrap();
    fs::write(proj_dir.join("memory/MEMORY.md"), "# Zastava\nLayered Rust").unwrap();
    fs::write(
        proj_dir.join("latest.jsonl"),
        r#"{"type":"last-prompt","lastPrompt":"Verify Bunker E2E and Persona Risk Index"}"#,
    )
    .unwrap();
    fs::create_dir_all(claude_dir.join("plans")).unwrap();
    fs::write(claude_dir.join("plans/v3.md"), "# v3.0.0 Plan").unwrap();
    fs::write(claude_dir.join("CLAUDE.md"), "# Rules").unwrap();
    fs::write(claude_dir.join("history.jsonl"), "{}\n").unwrap();
    fs::write(
        claude_dir.join("settings.json"),
        r#"{"model":"claude-sonnet","env":{"ANTHROPIC_API_KEY":"sk-ant-real-secret-1234567890"}}"#,
    )
    .unwrap();
    // Must never be copied:
    fs::write(
        claude_dir.join(".credentials.json"),
        r#"{"claudeAiOauth":{"accessToken":"oauth-secret-xyz"}}"#,
    )
    .unwrap();
    fs::write(
        home.join(".claude.json"),
        r#"{"theme":"dark","oauthAccount":{"emailAddress":"dev@example.com"},"primaryApiKey":"sk-ant-key-999"}"#,
    )
    .unwrap();

    // Cursor IDE
    #[cfg(target_os = "macos")]
    let cursor_user = home.join("Library/Application Support/Cursor/User");
    #[cfg(target_os = "windows")]
    let cursor_user = home.join("AppData/Roaming/Cursor/User");
    #[cfg(not(any(target_os = "macos", target_os = "windows")))]
    let cursor_user = home.join(".config/Cursor/User");

    fs::create_dir_all(cursor_user.join("snippets")).unwrap();
    fs::write(
        cursor_user.join("settings.json"),
        r#"{"editor.tabSize":4,"refreshToken":"cursor-refresh-secret"}"#,
    )
    .unwrap();
    fs::write(cursor_user.join("keybindings.json"), "[]").unwrap();
    fs::write(cursor_user.join("snippets/ts.json"), "{}").unwrap();
    fs::write(cursor_user.join("state.vscdb"), "SENSITIVE_SQLITE_DB").unwrap();
    fs::write(
        cursor_user.join("state.vscdb.backup"),
        "SENSITIVE_SQLITE_BAK",
    )
    .unwrap();

    fs::create_dir_all(home.join(".cursor")).unwrap();
    fs::write(
        home.join(".cursor/mcp.json"),
        r#"{"mcpServers":{"github":{"command":"npx","env":{"GITHUB_TOKEN":"ghp_secret_123"}}}}"#,
    )
    .unwrap();
    fs::write(
        home.join(".cursorrules"),
        "Follow Clean Hexagonal architecture.",
    )
    .unwrap();
}

#[test]
fn e2e_bunker_backup_sanitization_and_7_snapshot_fifo_rotation() {
    assert!(!sysproxy::os_effects_enabled());

    let tmp = tempfile::tempdir().unwrap();
    let app_data = tmp.path().join("app_data");
    let home = tmp.path().join("home");
    let dest = tmp.path().join("user_export");
    build_rich_home(&home);

    let settings = BunkerSettings::default();
    assert_eq!(settings.retention_count, 7);

    let status_before = get_bunker_status_in(&app_data, &home, &settings);
    assert!(status_before.has_any_local_data);
    assert!(
        status_before
            .sources
            .iter()
            .any(|s| s.kind == "claude_code" && s.available)
    );
    assert!(
        status_before
            .sources
            .iter()
            .any(|s| s.kind == "cursor" && s.available)
    );

    // Run 9 backups with monotonic created_at -> verify FIFO keeps 7 newest
    for i in 0..9u64 {
        let copy_dest = if i == 8 { Some(dest.as_path()) } else { None };
        let res = run_bunker_backup_in(&app_data, &home, &settings, "manual", copy_dest).unwrap();
        let snap_dir = Path::new(&res.snapshot.snapshot_dir);
        let mut meta = res.snapshot.clone();
        meta.created_at = 1_750_000_000 + i;
        write_snapshot_meta(snap_dir, &meta).unwrap();
        let _ = prune_old_snapshots(
            &bunker_snapshots_dir(&app_data),
            settings.retention_count,
            settings.max_total_mb.saturating_mul(1024 * 1024),
        );

        if i == 8 {
            assert!(res.exported_copy_dir.is_some());
            assert!(!snap_dir.join(".credentials.json").exists());
            assert!(!snap_dir.join("cursor/User/state.vscdb").exists());
            assert!(!snap_dir.join("cursor/User/state.vscdb.backup").exists());

            let cli_cfg =
                fs::read_to_string(snap_dir.join("configs/claude_cli_config.json")).unwrap();
            assert!(!cli_cfg.contains("sk-ant-key-999"));
            assert!(!cli_cfg.contains("dev@example.com"));
            assert!(cli_cfg.contains("[REDACTED]"));

            let mcp = fs::read_to_string(snap_dir.join("cursor/mcp.json")).unwrap();
            assert!(!mcp.contains("ghp_secret_123"));
            assert!(mcp.contains("github"));

            let prompt = fs::read_to_string(&res.restore_prompt_path).unwrap();
            assert!(prompt.contains("Verify Bunker E2E and Persona Risk Index"));
            assert!(prompt.contains("github"));
            assert!(prompt.contains("Cursor IDE"));

            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                assert_eq!(
                    fs::metadata(snap_dir).unwrap().permissions().mode() & 0o777,
                    0o700
                );
                assert_eq!(
                    fs::metadata(&res.restore_prompt_path)
                        .unwrap()
                        .permissions()
                        .mode()
                        & 0o777,
                    0o600
                );
            }
        }
    }

    let snapshots = list_snapshots(&bunker_snapshots_dir(&app_data));
    assert_eq!(snapshots.len(), 7);
    assert_eq!(snapshots[0].created_at, 1_750_000_008);
    assert_eq!(snapshots[6].created_at, 1_750_000_002);

    let live_prompt = generate_bunker_restore_prompt_in(&app_data, &home);
    assert!(live_prompt.contains("Verify Bunker E2E and Persona Risk Index"));
    assert!(live_prompt.contains("github"));
}

#[test]
fn e2e_web_export_zip_and_json_conversion_with_security_guards() {
    let tmp = tempfile::tempdir().unwrap();

    // Claude export.zip
    let claude_zip = tmp.path().join("claude_export.zip");
    {
        let f = fs::File::create(&claude_zip).unwrap();
        let mut w = zip::ZipWriter::new(f);
        w.start_file("nested/conversations.json", SimpleFileOptions::default())
            .unwrap();
        let payload = r#"[
          {
            "name": "Payment Setup",
            "created_at": "2026-11-10T10:00:00Z",
            "chat_messages": [
              {"sender": "human", "text": "Which US state has 0% sales tax?"},
              {"sender": "assistant", "text": "Delaware, Oregon, New Hampshire, Montana, Alaska."}
            ]
          }
        ]"#;
        w.write_all(payload.as_bytes()).unwrap();
        w.finish().unwrap();
    }
    let out_dir = tmp.path().join("converted_claude");
    let res = convert_web_export_to(&claude_zip, &out_dir).unwrap();
    assert_eq!(res.detected_provider, "claude");
    assert_eq!(res.conversations_count, 1);
    assert!(Path::new(&res.restore_prompt_path).is_file());
    let md = fs::read_to_string(&res.markdown_files[0]).unwrap();
    assert!(md.contains("Delaware, Oregon"));

    // ChatGPT conversations.json
    let chatgpt_json = tmp.path().join("conversations.json");
    fs::write(
        &chatgpt_json,
        r#"[
          {
            "title": "Clean Room Guide",
            "create_time": 1730000000.0,
            "current_node": "m2",
            "mapping": {
              "m1": {"id": "m1", "parent": null, "message": {"author": {"role": "user"}, "content": {"parts": ["Use isolated profile"]}}},
              "m2": {"id": "m2", "parent": "m1", "message": {"author": {"role": "assistant"}, "content": {"parts": ["Always isolate cookies and timezone."]}}}
            }
          }
        ]"#,
    )
    .unwrap();
    let res_gpt = convert_web_export_to(&chatgpt_json, &tmp.path().join("converted_gpt")).unwrap();
    assert_eq!(res_gpt.detected_provider, "chatgpt");
    assert_eq!(res_gpt.conversations_count, 1);

    // Path traversal rejection
    let bad_zip = tmp.path().join("bad.zip");
    {
        let f = fs::File::create(&bad_zip).unwrap();
        let mut w = zip::ZipWriter::new(f);
        w.start_file("../../etc/passwd", SimpleFileOptions::default())
            .unwrap();
        w.write_all(b"x").unwrap();
        w.finish().unwrap();
    }
    assert!(convert_web_export_to(&bad_zip, &tmp.path().join("out_bad")).is_err());
}

#[test]
fn e2e_persona_risk_index_and_tray_gray_state_transitions() {
    let mut state = AppStateData::default();
    let ok = CheckResult::ok("OK", "ok");
    let mut report = RiskReport {
        provider: ProviderId::Anthropic,
        overall_status: OverallStatus::Green,
        trust_score: 100,
        telemetry: NetworkTelemetry {
            ip: "198.51.100.77".to_string(),
            country_code: "US".to_string(),
            hostname: None,
            isp: Some("Hetzner".to_string()),
            org: None,
            asn: Some(24940),
            timezone: Some("America/New_York".to_string()),
            resolved_at: 1_700_000_000,
        },
        geo_result: ok.clone(),
        pinning_result: CheckResult::ok("STRICT_PINNING_DISABLED", "off"),
        travel_result: CheckResult::ok("TRAVEL_NORMAL", "ok"),
        dnsbl_result: ok.clone(),
        dnsbl_clean_count: "0/5".to_string(),
        asn_result: CheckResult::ok("IP_TYPE_HOSTING", "hosting").with_ip_type(IpType::Hosting),
        ipv6_result: CheckResult::ok("IPV6_ENCAPSULATED", "ok"),
        timezone_result: CheckResult::ok("TIMEZONE_MATCH", "ok"),
        ipv6_exit: false,
        checks: vec![ok],
        unknown_count: 0,
        applicable_count: 14,
        incomplete: false,
        gateway_latency_ms: None,
        effective_passed_count: 14,
        effective_total_count: 14,
        dns_probe_exempt_count: 0,
        dns_probe_exempt: false,
    };

    // Unpinned Hosting (+15) + sysproxy off (+15) = 30 (medium)
    let r1 = evaluate_persona_risk(&PersonaRiskInput {
        state_data: &state,
        risk_report: Some(&report),
        sysproxy_active: false,
        os_tz: Some("America/New_York"),
        has_personal_browser_traces: false,
        has_desktop_traces: false,
        now_secs: 1_700_000_100,
    });
    assert_eq!(r1.score, 30);
    assert_eq!(r1.level, PersonaRiskLevel::Medium);

    // Self-check patch (+45) + RU TZ (+20) + sysproxy on -> 15 + 20 + 45 = 80 (high)
    let patch = PersonaSelfCheckPatch {
        bought_or_grey_account: Some(true),
        ..Default::default()
    };
    patch.apply_to(&mut state.persona_self_check);
    report.timezone_result = CheckResult::warning("TIMEZONE_LEAK_RU", "ru tz", None);
    let r2 = evaluate_persona_risk(&PersonaRiskInput {
        state_data: &state,
        risk_report: Some(&report),
        sysproxy_active: true,
        os_tz: Some("Europe/Moscow"),
        has_personal_browser_traces: false,
        has_desktop_traces: false,
        now_secs: 1_700_000_100,
    });
    assert_eq!(r2.score, 80);
    assert_eq!(r2.level, PersonaRiskLevel::High);

    // 4-State Tray transitions:
    // 1. Protection off (!sysproxy_active, !has_blocked) -> Gray (with non-empty tray-gray.png bytes)
    let (color_off, title_off, bytes_off) =
        inspect_tray_state_transition(false, false, OverallStatus::Green);
    assert_eq!(color_off, "gray");
    assert_eq!(title_off, " Защита выключена");
    assert!(!bytes_off.is_empty());

    // 2. Kill-switch / blocked overrides Gray -> Red
    let (color_blk, _, _) = inspect_tray_state_transition(true, false, OverallStatus::Green);
    assert_eq!(color_blk, "red");

    // 3. Protection on + Green -> Green
    let (color_on, _, _) = inspect_tray_state_transition(false, true, OverallStatus::Green);
    assert_eq!(color_on, "green");
}

#[test]
fn e2e_bunker_web_exports_bounded_fifo_and_atomic_dirs() {
    let tmp = tempfile::tempdir().unwrap();
    let app_data = tmp.path().join("app_data");
    let src_json = tmp.path().join("conversations.json");
    fs::write(
        &src_json,
        r#"[{"uuid":"c1","name":"FIFO Test","created_at":"2026-11-10T10:00:00Z","chat_messages":[{"sender":"human","text":"hi"},{"sender":"assistant","text":"hello"}]}]"#,
    )
    .unwrap();

    for _ in 0..5 {
        let res =
            zastava_lib::commands::bunker::convert_web_export_in(&app_data, &src_json, None, 3)
                .unwrap();
        assert!(Path::new(&res.restore_prompt_path).is_file());
    }

    let web_root = zastava_lib::bunker::bunker_web_exports_dir(&app_data);
    let remaining: Vec<_> = fs::read_dir(&web_root)
        .unwrap()
        .flatten()
        .filter(|e| e.path().is_dir())
        .collect();
    assert_eq!(
        remaining.len(),
        3,
        "web-exports must be bounded to retention_count=3"
    );

    // Failed conversion must not leave an empty allocated directory in web-exports/
    let missing_src = tmp.path().join("does_not_exist.json");
    assert!(
        zastava_lib::commands::bunker::convert_web_export_in(&app_data, &missing_src, None, 3)
            .is_err()
    );
    let after_err: Vec<_> = fs::read_dir(&web_root)
        .unwrap()
        .flatten()
        .filter(|e| e.path().is_dir())
        .collect();
    assert_eq!(after_err.len(), 3);
}

#[test]
fn e2e_scenario_8_bunker_hygiene_codex_claude_allowlist_delay_and_teleports_retention() {
    let tmp = tempfile::tempdir().unwrap();
    let app_data = tmp.path().join("app_data");
    let home = tmp.path().join("home");

    // 1. Codex with ONLY excluded/secret artifacts must report unavailable
    let codex = home.join(".codex");
    fs::create_dir_all(codex.join("visualizations/card-chrome-profile/Default/Extensions/ext"))
        .unwrap();
    fs::write(
        codex.join(
            "visualizations/card-chrome-profile/Default/Extensions/ext/index.html-C8AtkSjv.js",
        ),
        "console.log('chrome-ext');",
    )
    .unwrap();
    fs::write(
        codex.join("auth.json"),
        r#"{"tokens":{"access_token":"codex-live-secret"}}"#,
    )
    .unwrap();
    assert!(!scan_codex_data(&home).available);

    // Add allowlisted top-level files & dirs + nested junk inside skills/ and sessions/
    fs::write(
        codex.join("config.toml"),
        "model = \"gpt-5-codex\"\nopenai_api_key = \"sk-proj-secret-toml-123456\"\n",
    )
    .unwrap();
    fs::write(codex.join("instructions.md"), "Follow TDD.").unwrap();
    fs::write(codex.join("AGENTS.md"), "Keep Layer 0 pure.").unwrap();
    fs::write(
        codex.join("models_cache.json"),
        r#"{"models":["gpt-5-codex"],"api_key":"sk-proj-cache-secret"}"#,
    )
    .unwrap();
    fs::write(
        codex.join("unlisted_script.mjs"),
        "console.log('not allowlisted');",
    )
    .unwrap();

    fs::create_dir_all(codex.join("rules")).unwrap();
    fs::write(codex.join("rules/safe.rules"), "allow read").unwrap();
    fs::create_dir_all(codex.join("memories")).unwrap();
    fs::write(codex.join("memories/notes.md"), "# Memory").unwrap();
    fs::create_dir_all(codex.join("skills/docs/node_modules/pkg")).unwrap();
    fs::write(codex.join("skills/docs/SKILL.md"), "# Docs skill").unwrap();
    fs::write(
        codex.join("skills/docs/node_modules/pkg/fetch-codex-manual.mjs"),
        "evil()",
    )
    .unwrap();
    fs::create_dir_all(codex.join("sessions/2026")).unwrap();
    fs::write(
        codex.join("sessions/2026/rollout.jsonl"),
        "{\"msg\":\"hello\"}\n",
    )
    .unwrap();
    for excluded_dir in [
        "worktrees/w1",
        "vendor_imports/v1",
        "sqlite/db",
        "shell_snapshots/s1",
        "Service Worker/sw",
        "IndexedDB/idb",
        "blob_storage/bs",
        "dist",
        "build",
        "target",
        ".venv/bin",
    ] {
        let p = codex.join(excluded_dir);
        fs::create_dir_all(&p).unwrap();
        fs::write(p.join("artifact.js"), "junk").unwrap();
    }

    // 2. Claude Code with bloated node_modules / .git / Extensions / .venv / dist / build
    let claude_dir = home.join(".claude");
    fs::create_dir_all(claude_dir.join("projects/-Users-alice-proj/memory")).unwrap();
    fs::write(
        claude_dir.join("projects/-Users-alice-proj/memory/MEMORY.md"),
        "# Memory",
    )
    .unwrap();
    fs::write(claude_dir.join("CLAUDE.md"), "# Global Claude").unwrap();
    fs::create_dir_all(claude_dir.join("skills/helper/node_modules/dep")).unwrap();
    fs::write(claude_dir.join("skills/helper/SKILL.md"), "# Helper").unwrap();
    fs::write(
        claude_dir.join("skills/helper/node_modules/dep/index.js"),
        "x".repeat(4096),
    )
    .unwrap();
    for junk in [
        ".git/objects",
        "Extensions/e1",
        "Service Worker/s",
        "IndexedDB/i",
        ".venv",
        "dist",
        "build",
    ] {
        let p = claude_dir.join("skills/helper").join(junk);
        fs::create_dir_all(&p).unwrap();
        fs::write(p.join("junk.mjs"), "junk").unwrap();
    }

    let claude_summary = scan_claude_dir(&claude_dir, &home);
    assert!(
        claude_summary.total_size_bytes < 1024,
        "scan_claude_dir must exclude node_modules and junk dirs, got {} bytes",
        claude_summary.total_size_bytes
    );

    // 3. Create teleports so retention pruning can be verified via backup & direct call
    let teleports_root = bunker_teleports_dir(&app_data);
    for _ in 0..5 {
        let res = run_context_teleport_in(
            &app_data,
            &home,
            TeleportTarget::Universal,
            None,
            Some(false),
        )
        .unwrap();
        assert!(Path::new(&res.output_dir).is_dir());
        std::thread::sleep(std::time::Duration::from_millis(12));
    }

    // Run backup with retention_count = 3 -> prunes snapshots AND teleports
    let settings = BunkerSettings {
        retention_count: 3,
        ..BunkerSettings::default()
    };
    let res = run_bunker_backup_in(&app_data, &home, &settings, "manual", None).unwrap();
    let snap = Path::new(&res.snapshot.snapshot_dir);

    // Allowlisted Codex items present & sanitized
    assert!(snap.join("codex/config.toml").is_file());
    assert!(snap.join("codex/instructions.md").is_file());
    assert!(snap.join("codex/AGENTS.md").is_file());
    assert!(snap.join("codex/models_cache.json").is_file());
    assert!(snap.join("codex/rules/safe.rules").is_file());
    assert!(snap.join("codex/memories/notes.md").is_file());
    assert!(snap.join("codex/skills/docs/SKILL.md").is_file());
    assert!(snap.join("codex/sessions/2026/rollout.jsonl").is_file());
    let models_json = fs::read_to_string(snap.join("codex/models_cache.json")).unwrap();
    assert!(!models_json.contains("sk-proj-cache-secret"));
    assert!(models_json.contains("[REDACTED]"));

    // Excluded Codex items absent
    assert!(!snap.join("codex/auth.json").exists());
    assert!(!snap.join("codex/unlisted_script.mjs").exists());
    for excluded in [
        "visualizations",
        "card-chrome-profile",
        "worktrees",
        "vendor_imports",
        "sqlite",
        "shell_snapshots",
        "Service Worker",
        "IndexedDB",
        "blob_storage",
        "dist",
        "build",
        "target",
        ".venv",
    ] {
        assert!(
            !snap.join("codex").join(excluded).exists(),
            "codex/{excluded} must be excluded"
        );
    }
    assert!(!snap.join("codex/skills/docs/node_modules").exists());

    // Excluded Claude dirs absent while RESTORE_PROMPT.md & valid files preserved
    assert!(snap.join("skills/helper/SKILL.md").is_file());
    for junk in [
        "node_modules",
        ".git",
        "Extensions",
        "Service Worker",
        "IndexedDB",
        ".venv",
        "dist",
        "build",
    ] {
        assert!(
            !snap.join("skills/helper").join(junk).exists(),
            "claude skills/helper/{junk} must be excluded"
        );
    }
    assert!(Path::new(&res.restore_prompt_path).is_file());

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(
            fs::metadata(snap).unwrap().permissions().mode() & 0o777,
            0o700
        );
        assert_eq!(
            fs::metadata(&res.restore_prompt_path)
                .unwrap()
                .permissions()
                .mode()
                & 0o777,
            0o600
        );
    }

    // 4. Verify teleports retention (keep 3 of 5) and direct prune_old_teleports
    let remaining_teleports: Vec<_> = fs::read_dir(&teleports_root)
        .unwrap()
        .flatten()
        .filter(|e| e.path().is_dir())
        .collect();
    assert_eq!(remaining_teleports.len(), 3);
    let pruned_more = prune_old_teleports(&teleports_root, 1, 0).unwrap();
    assert_eq!(pruned_more, 2);

    // 5. Restore preserves local secrets (auth.json untouched)
    fs::write(codex.join("instructions.md"), "LOCAL_EDITED").unwrap();
    execute_bunker_restore_in(
        &app_data,
        &home,
        &settings,
        &res.snapshot.id,
        &["codex".into()],
    )
    .unwrap();
    assert_eq!(
        fs::read_to_string(codex.join("instructions.md")).unwrap(),
        "Follow TDD."
    );
    assert_eq!(
        fs::read_to_string(codex.join("auth.json")).unwrap(),
        r#"{"tokens":{"access_token":"codex-live-secret"}}"#
    );

    // 6. Scheduler 900s initial delay on first startup (last_backup_at == None) vs 60s when Some
    let mut sched_settings = BunkerSettings::default();
    assert_eq!(sched_settings.last_backup_at, None);
    assert_eq!(initial_scheduler_delay_secs(&sched_settings), 900);
    assert_eq!(FIRST_STARTUP_DELAY_SECS, 900);

    sched_settings.last_backup_at = Some(1_750_000_000);
    assert_eq!(initial_scheduler_delay_secs(&sched_settings), 60);
    assert_eq!(NORMAL_STARTUP_DELAY_SECS, 60);

    sched_settings.auto_backup_enabled = false;
    assert!(!should_run_scheduled_backup(
        &sched_settings,
        1_750_200_000,
        true
    ));
}
