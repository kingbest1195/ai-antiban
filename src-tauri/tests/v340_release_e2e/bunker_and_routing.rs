use std::collections::HashSet;
use std::fs;
use std::io::Write;
use std::path::Path;

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use chrono::{Duration as ChronoDuration, Local};
use zip::write::SimpleFileOptions;

use zastava_lib::auditor::geo_matrix::{CheckStatus, ProviderId, evaluate_provider_geo};
use zastava_lib::auditor::network::current_timestamp;
use zastava_lib::auditor::rules::ProviderMatrix;
#[cfg(unix)]
use zastava_lib::bunker::bunker_snapshots_dir;
use zastava_lib::bunker::restore::{execute_bunker_restore_in, preview_bunker_restore_in};
#[cfg(unix)]
use zastava_lib::bunker::retention::list_snapshots;
use zastava_lib::bunker::teleport::run_context_teleport_in;
use zastava_lib::bunker::web_helper::{
    CHATGPT_EXPORT_URL, CLAUDE_EXPORT_URL, check_web_export_nudge_at, convert_web_export_to,
    record_imported_web_export, scan_downloads_web_exports_in,
};
use zastava_lib::bunker::{bunker_web_exports_dir, get_bunker_status_in, run_bunker_backup_in};
use zastava_lib::core::context_teleport::TeleportTarget;
use zastava_lib::cowork_guard::proc_start::{
    classify_ai_main_image, classify_windows_main_process,
};
use zastava_lib::proxy::pac::{
    DEFAULT_AI_DOMAINS, generate_pac_script, get_all_ai_domains, get_all_ai_domains_filtered,
    get_all_ai_domains_filtered_with_options,
};
use zastava_lib::proxy::server::VERDICT_ROUTE_DOWN;
use zastava_lib::routing::{parse_route_key, snapshot as routing_snapshot};
use zastava_lib::state::{
    AI_DNA_STATS_FILE_NAME, AiRhythmDay, AiRhythmStats, AppStateData, BunkerSettings,
    GatewayStatsTracker, MAX_RECENT_EVENTS,
};

fn walk_files(root: &Path, out: &mut Vec<std::path::PathBuf>) {
    let Ok(entries) = fs::read_dir(root) else {
        return;
    };
    for entry in entries.flatten() {
        let p = entry.path();
        if entry.file_type().is_ok_and(|ft| ft.is_dir()) {
            walk_files(&p, out);
        } else {
            out.push(p);
        }
    }
}

#[tokio::test]
async fn scenario_4_gateway_stats_200_event_ring_buffer_e2e() {
    assert_eq!(MAX_RECENT_EVENTS, 200);
    let tracker = GatewayStatsTracker::new();
    for i in 0..250usize {
        match i % 4 {
            0 => tracker.record_protected(&format!("h-{i:03}.anthropic.com"), "anthropic", "NL"),
            1 => tracker.record_manual_allow(&format!("h-{i:03}.google.com"), "gemini", "RU"),
            2 => tracker.record_intercepted(
                &format!("h-{i:03}.openai.com"),
                "openai",
                if i % 8 == 2 {
                    VERDICT_ROUTE_DOWN
                } else {
                    "BLOCKED"
                },
                "??",
            ),
            _ => tracker.record_direct_bypassed_host(&format!("h-{i:03}.example.com")),
        }
    }

    let snap = tracker.snapshot().await;
    assert_eq!(snap.recent_events.len(), 200);
    assert_eq!(
        (
            snap.protected_ai_requests,
            snap.intercepted_leaks,
            snap.direct_bypassed_requests
        ),
        (126, 62, 62)
    );
    for (pos, ev) in snap.recent_events.iter().enumerate() {
        let idx = 50 + pos;
        assert!(
            ev.host.starts_with(&format!("h-{idx:03}.")),
            "pos {pos} expected h-{idx:03}, got {}",
            ev.host
        );
    }
}

#[test]
fn scenario_5_bunker_v2_safe_restore_and_web_nudge_e2e() {
    let tmp = tempfile::tempdir().unwrap();
    let app_data = tmp.path().join("app_data");
    let home = tmp.path().join("home");
    let project_dir = home.join("proj-v340");
    let downloads = tmp.path().join("Downloads");
    fs::create_dir_all(&downloads).unwrap();
    fs::create_dir_all(project_dir.join(".github")).unwrap();
    fs::create_dir_all(project_dir.join(".cursor/rules/nested")).unwrap();
    fs::write(
        project_dir.join(".github/copilot-instructions.md"),
        "Safe Rust. GEMINI_API_KEY=gem-leak-secret-123 CODEX_API_KEY=cdx-leak-secret-456",
    )
    .unwrap();
    fs::write(
        project_dir.join(".cursor/rules/nested/rust.mdc"),
        "---\nalwaysApply: true\n---\nNo unwrap.\n",
    )
    .unwrap();

    let slug = zastava_lib::auditor::claude_exporter::encode_project_slug(&project_dir);
    fs::create_dir_all(home.join(".claude/projects").join(slug)).unwrap();
    fs::write(home.join(".claude/CLAUDE.md"), "# Claude Rules").unwrap();
    fs::write(home.join(".claude.json"), r#"{"theme":"dark","oauthAccount":{"email":"me@example.com"},"primaryApiKey":"sk-ant-real-123"}"#).unwrap();

    let codex = home.join(".codex");
    fs::create_dir_all(codex.join("skills/deploy")).unwrap();
    fs::write(
        codex.join("config.toml"),
        "model = \"gpt-5-codex\"\nCODEX_API_KEY=cdx-raw-999\n",
    )
    .unwrap();
    fs::write(codex.join("instructions.md"), "Follow TDD.").unwrap();
    fs::write(
        codex.join("auth.json"),
        r#"{"tokens":{"access_token":"codex-oauth-secret"}}"#,
    )
    .unwrap();

    let gemini = home.join(".gemini");
    fs::create_dir_all(gemini.join("antigravity")).unwrap();
    fs::create_dir_all(home.join(".antigravity/rules")).unwrap();
    fs::write(
        gemini.join("GEMINI.md"),
        "# Gemini Rules\nGEMINI_API_KEY=gem-raw-888",
    )
    .unwrap();
    fs::write(
        gemini.join("antigravity/mcp_config.json"),
        r#"{"mcpServers":{"ctx":{"command":"npx","env":{"API_TOKEN":"ag-secret-tok"}}}}"#,
    )
    .unwrap();
    fs::write(
        gemini.join("oauth_creds.json"),
        r#"{"refresh_token":"g-secret-oauth"}"#,
    )
    .unwrap();
    fs::write(gemini.join("Cookies"), "gemini-cookies-secret").unwrap();
    fs::write(home.join(".antigravity/rules/ag.md"), "AG custom").unwrap();

    fs::create_dir_all(home.join(".cursor/rules/lang")).unwrap();
    fs::write(home.join(".cursor/rules/global.mdc"), "Global mdc").unwrap();
    fs::write(home.join(".cursor/rules/lang/ts.mdc"), "Strict TS").unwrap();
    #[cfg(target_os = "macos")]
    let vscode_user = home.join("Library/Application Support/Code/User");
    #[cfg(target_os = "windows")]
    let vscode_user = home.join("AppData/Roaming/Code/User");
    #[cfg(not(any(target_os = "macos", target_os = "windows")))]
    let vscode_user = home.join(".config/Code/User");
    fs::create_dir_all(&vscode_user).unwrap();
    fs::write(
        vscode_user.join("settings.json"),
        r#"{"editor.fontSize":15,"github.copilot.token":"ghp_secret_vscode_123456"}"#,
    )
    .unwrap();
    fs::write(vscode_user.join("Cookies"), "vscode-cookies-secret").unwrap();

    let settings = BunkerSettings::default();
    let status = get_bunker_status_in(&app_data, &home, &settings);
    for kind in ["claude_code", "codex", "antigravity", "cursor", "vscode"] {
        assert!(
            status.sources.iter().any(|s| s.kind == kind && s.available),
            "missing {kind}"
        );
    }

    let snap_res = run_bunker_backup_in(&app_data, &home, &settings, "manual", None).unwrap();
    let snap_dir = Path::new(&snap_res.snapshot.snapshot_dir);
    let mut files = Vec::new();
    walk_files(snap_dir, &mut files);
    for file in &files {
        let fname = file.file_name().unwrap().to_string_lossy();
        assert!(
            !matches!(fname.as_ref(), "auth.json" | "oauth_creds.json" | "Cookies"),
            "secret file exported: {}",
            file.display()
        );
        let body = fs::read_to_string(file).unwrap_or_default();
        for leak in [
            "sk-ant-real-123",
            "codex-oauth-secret",
            "g-secret-oauth",
            "ag-secret-tok",
            "ghp_secret_vscode_123456",
            "gem-leak-secret-123",
            "cdx-leak-secret-456",
            "gem-raw-888",
            "cdx-raw-999",
        ] {
            assert!(
                !body.contains(leak),
                "secret `{leak}` leaked into {}",
                file.display()
            );
        }
    }
    assert!(
        snap_dir
            .join("cursor/rules_mdc/global/global.mdc")
            .is_file()
            && snap_dir
                .join("cursor/rules_mdc/global/lang/ts.mdc")
                .is_file()
    );

    fs::write(home.join(".claude.json"), r#"{"theme":"light","oauthAccount":{"email":"live@example.com"},"primaryApiKey":"sk-ant-live"}"#).unwrap();
    fs::write(home.join(".codex/instructions.md"), "LOCAL MODIFIED").unwrap();
    assert!(
        preview_bunker_restore_in(&app_data, &home, &snap_res.snapshot.id)
            .unwrap()
            .categories
            .iter()
            .any(|c| c.category == "codex")
    );
    let restored = execute_bunker_restore_in(
        &app_data,
        &home,
        &settings,
        &snap_res.snapshot.id,
        &["claude_code".into(), "codex".into(), "antigravity".into()],
    )
    .unwrap();
    assert!(restored.safety_snapshot_id.starts_with("auto-pre-restore-"));
    assert_eq!(
        fs::read_to_string(Path::new(&restored.safety_snapshot_dir).join("codex/instructions.md"))
            .unwrap(),
        "LOCAL MODIFIED"
    );
    assert_eq!(
        fs::read_to_string(home.join(".codex/instructions.md")).unwrap(),
        "Follow TDD."
    );
    assert_eq!(
        fs::read_to_string(home.join(".codex/auth.json")).unwrap(),
        r#"{"tokens":{"access_token":"codex-oauth-secret"}}"#
    );
    let merged_claude = fs::read_to_string(home.join(".claude.json")).unwrap();
    assert!(
        merged_claude.contains(r#""theme": "dark""#)
            && merged_claude.contains("live@example.com")
            && merged_claude.contains("sk-ant-live")
    );

    assert!(
        execute_bunker_restore_in(&app_data, &home, &settings, "../escape", &["codex".into()])
            .is_err()
    );
    #[cfg(unix)]
    {
        let outside = tmp.path().join("outside.txt");
        fs::write(&outside, "KEEP_ME").unwrap();
        let target = home.join(".codex/instructions.md");
        fs::remove_file(&target).unwrap();
        std::os::unix::fs::symlink(&outside, &target).unwrap();
        let count_before = list_snapshots(&bunker_snapshots_dir(&app_data)).len();
        assert!(
            execute_bunker_restore_in(
                &app_data,
                &home,
                &settings,
                &snap_res.snapshot.id,
                &["codex".into()]
            )
            .is_err()
        );
        assert_eq!(fs::read_to_string(&outside).unwrap(), "KEEP_ME");
        assert_eq!(
            list_snapshots(&bunker_snapshots_dir(&app_data)).len(),
            count_before
        );
    }

    let today = Local::now().date_naive();
    let mut stats = AiRhythmStats::default();
    let mut day = AiRhythmDay::default();
    day.products.insert("claude".to_string(), 10);
    stats.days.insert(
        (today - ChronoDuration::days(1))
            .format("%Y-%m-%d")
            .to_string(),
        day,
    );
    fs::write(
        app_data.join(AI_DNA_STATS_FILE_NAME),
        serde_json::to_vec(&stats).unwrap(),
    )
    .unwrap();

    let now = current_timestamp();
    let nudge = check_web_export_nudge_at(&app_data, today, now);
    assert!(nudge.should_nudge && nudge.recommended_url.as_deref() == Some(CLAUDE_EXPORT_URL));
    let _ = CHATGPT_EXPORT_URL;

    let zip_path = downloads.join("data-2026-12-01.zip");
    {
        let mut w = zip::ZipWriter::new(fs::File::create(&zip_path).unwrap());
        w.start_file("conversations.json", SimpleFileOptions::default())
            .unwrap();
        w.write_all(
            br#"[{"uuid":"1","name":"Chat 1","chat_messages":[{"sender":"human","text":"Hi"}]}]"#,
        )
        .unwrap();
        w.finish().unwrap();
    }
    let detected = scan_downloads_web_exports_in(&app_data, &downloads, now);
    assert_eq!(detected.len(), 1);
    assert_eq!(detected[0].file_name, "data-2026-12-01.zip");
    let out_dir = bunker_web_exports_dir(&app_data).join("2026-12-01_120000");
    assert_eq!(
        convert_web_export_to(&zip_path, &out_dir)
            .unwrap()
            .conversations_count,
        1
    );
    record_imported_web_export(&app_data, &zip_path, now).unwrap();
    assert!(
        run_context_teleport_in(
            &app_data,
            &home,
            TeleportTarget::Universal,
            None,
            Some(false)
        )
        .unwrap()
        .sources_used
        .contains(&"web_export".to_string())
    );
    assert!(scan_downloads_web_exports_in(&app_data, &downloads, now).is_empty());
    assert!(!check_web_export_nudge_at(&app_data, today, now).should_nudge);
}

#[test]
fn scenario_6_vscode_antigravity_gemini_routing_migration_and_keyv2_e2e() {
    let matrix = ProviderMatrix::load_bundled().unwrap();
    assert_eq!(matrix.version, "1.2.0");

    let pac_default = generate_pac_script(&get_all_ai_domains(&matrix), "127.0.0.1:8899", None);
    for host in [
        "vscode.dev",
        "code.visualstudio.com",
        "update.code.visualstudio.com",
        "marketplace.visualstudio.com",
        "gallery.vsassets.io",
        "vscode-sync.trafficmanager.net",
        "login.microsoftonline.com",
        "login.live.com",
        "dc.services.visualstudio.com",
    ] {
        assert_eq!(ProviderId::from_host(host), Some(ProviderId::Openai));
        assert!(DEFAULT_AI_DOMAINS.contains(&host) && pac_default.contains(&format!("\"{host}\"")));
    }
    assert_eq!(
        classify_ai_main_image("/Applications/Visual Studio Code.app/Contents/MacOS/Electron"),
        Some("VSCode")
    );
    assert_eq!(
        classify_ai_main_image(
            "/Applications/Visual Studio Code.app/Contents/Frameworks/Code Helper.app/Contents/MacOS/Code Helper"
        ),
        None
    );
    assert_eq!(
        classify_windows_main_process(r"C:\Program Files\Microsoft VS Code\Code.exe", None),
        Some("VSCode")
    );
    assert_eq!(
        classify_windows_main_process(
            r"C:\Program Files\Microsoft VS Code\Code.exe",
            Some(r#""Code.exe" --type=renderer"#)
        ),
        None
    );

    let pac_off = generate_pac_script(
        &get_all_ai_domains_filtered_with_options(&matrix, &[], &HashSet::new(), false),
        "127.0.0.1:8899",
        None,
    );
    assert!(!pac_off.contains("\"github.com\"") && !pac_off.contains("\"api.github.com\""));
    let pac_on = generate_pac_script(
        &get_all_ai_domains_filtered_with_options(&matrix, &[], &HashSet::new(), true),
        "127.0.0.1:8899",
        None,
    );
    assert!(pac_on.contains("\"github.com\"") && pac_on.contains("\"api.github.com\""));

    assert_eq!(
        ProviderId::from_host("antigravity.google"),
        Some(ProviderId::Antigravity)
    );
    assert_eq!(
        ProviderId::from_host("cloudaicompanion.googleapis.com"),
        Some(ProviderId::Antigravity)
    );
    assert_eq!(
        ProviderId::from_host("cloudcode-pa.googleapis.com"),
        Some(ProviderId::Antigravity)
    );
    assert_eq!(
        ProviderId::from_host("gemini.google.com"),
        Some(ProviderId::Gemini)
    );
    assert_eq!(
        evaluate_provider_geo(&matrix, ProviderId::Antigravity, "RU").status,
        CheckStatus::Critical
    );

    let only_gemini_off: HashSet<String> = ["gemini".to_string()].into_iter().collect();
    let d1 = get_all_ai_domains_filtered(&matrix, &[], &only_gemini_off);
    assert!(
        d1.iter().any(|d| d == "accounts.google.com")
            && d1.iter().any(|d| d == "oauth2.googleapis.com")
    );
    assert!(
        d1.iter().any(|d| d == "antigravity.google")
            && !d1.iter().any(|d| d == "gemini.google.com")
    );

    let both_off: HashSet<String> = ["gemini".to_string(), "antigravity".to_string()]
        .into_iter()
        .collect();
    let d2 = get_all_ai_domains_filtered(&matrix, &[], &both_off);
    assert!(
        !d2.iter().any(|d| d == "accounts.google.com")
            && !d2.iter().any(|d| d == "oauth2.googleapis.com")
    );

    let legacy_key = format!("zastava://{}", URL_SAFE_NO_PAD.encode(br#"{"v":2,"id":"legacy-v331","label":"EU Legacy","country":"NL","expires_at":1800000000,"entry":[{"proto":"https","host":"entry.example.net","port":443}]}"#));
    let v34_key = format!("zastava://{}", URL_SAFE_NO_PAD.encode(br#"{"v":2,"id":"route-eu-1","label":"Personal IP","country":"NL","issued_at":1760000000,"expires_at":1800000000,"tier":"dedicated_isp","quota_gb":5,"entry":[{"proto":"https","host":"entry2.example.net","port":443}]}"#));
    let r_old = parse_route_key(&legacy_key, 10).unwrap();
    let r_new = parse_route_key(&v34_key, 20).unwrap();
    assert_eq!(
        (r_old.tier.as_deref(), r_old.quota_gb, r_old.issued_at),
        (None, None, None)
    );
    assert_eq!(
        (r_new.tier.as_deref(), r_new.quota_gb, r_new.issued_at),
        (Some("dedicated_isp"), Some(5.0), Some(1760000000))
    );

    let mut data: AppStateData =
        serde_json::from_str(r#"{"schema_version":3,"provider_routes":{"gemini":"route-eu-1"}}"#)
            .unwrap();
    data.routes.push(r_old);
    data.routes.push(r_new);
    assert!(!data.proxy_github_oauth && data.migrate(1_760_000_100));
    assert_eq!(
        data.provider_routes.get("antigravity").map(String::as_str),
        Some("route-eu-1")
    );

    let snap = routing_snapshot(&data, &Default::default(), 1_760_000_100);
    assert_eq!(
        snap.effective.get("antigravity").and_then(|v| v.as_deref()),
        Some("route-eu-1")
    );
    let view_new = snap.routes.iter().find(|r| r.id == "route-eu-1").unwrap();
    assert_eq!(
        (
            view_new.tier.as_deref(),
            view_new.quota_gb,
            view_new.issued_at
        ),
        (Some("dedicated_isp"), Some(5.0), Some(1_760_000_000))
    );
}
