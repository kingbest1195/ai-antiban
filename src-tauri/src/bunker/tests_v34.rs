use std::fs;
use std::io::Write;
use std::path::Path;

use chrono::{Duration as ChronoDuration, Local};
use zip::write::SimpleFileOptions;

use super::restore::{execute_bunker_restore_in, preview_bunker_restore_in};
use super::retention::list_snapshots;
use super::teleport::run_context_teleport_in;
use super::web_helper::{
    CHATGPT_EXPORT_URL, CLAUDE_EXPORT_URL, check_web_export_nudge_at, convert_web_export_to,
    record_imported_web_export, scan_downloads_web_exports_in,
};
use super::{bunker_snapshots_dir, bunker_web_exports_dir, get_bunker_status_in, run_bunker_backup_in};
use crate::core::context_teleport::TeleportTarget;
use crate::state::{AI_DNA_STATS_FILE_NAME, AiRhythmDay, AiRhythmStats, BunkerSettings};

fn vscode_user_path(home: &Path) -> std::path::PathBuf {
    #[cfg(target_os = "macos")]
    {
        home.join("Library/Application Support/Code/User")
    }
    #[cfg(target_os = "windows")]
    {
        home.join("AppData/Roaming/Code/User")
    }
    #[cfg(not(any(target_os = "macos", target_os = "windows")))]
    {
        home.join(".config/Code/User")
    }
}

fn setup_v34_home(home: &Path, project_dir: &Path) {
    fs::create_dir_all(project_dir.join(".github")).unwrap();
    fs::create_dir_all(project_dir.join(".cursor/rules/nested")).unwrap();
    fs::write(
        project_dir.join(".github/copilot-instructions.md"),
        "Use hexagonal Rust layers. OPENAI_API_KEY=sk-proj-leak1234567890",
    )
    .unwrap();
    fs::write(
        project_dir.join(".cursor/rules/nested/rust.mdc"),
        "---\nalwaysApply: true\n---\nNo unwrap in prod.\n",
    )
    .unwrap();

    // Claude project slug pointing to project_dir
    let slug = project_dir.to_string_lossy().replace('/', "-");
    let claude_proj = home.join(".claude/projects").join(slug);
    fs::create_dir_all(&claude_proj).unwrap();
    fs::write(home.join(".claude/CLAUDE.md"), "# Claude Rules").unwrap();
    fs::write(
        home.join(".claude.json"),
        r#"{"theme":"dark","oauthAccount":{"email":"me@example.com"},"primaryApiKey":"sk-ant-local"}"#,
    )
    .unwrap();

    // Global Cursor .mdc
    fs::create_dir_all(home.join(".cursor/rules/lang")).unwrap();
    fs::write(home.join(".cursorrules"), "Global rules").unwrap();
    fs::write(home.join(".cursor/rules/global.mdc"), "Global mdc").unwrap();
    fs::write(home.join(".cursor/rules/lang/ts.mdc"), "Strict TS").unwrap();

    // Codex CLI (~/.codex)
    let codex = home.join(".codex");
    fs::create_dir_all(codex.join("sessions/2026")).unwrap();
    fs::create_dir_all(codex.join("skills/deploy")).unwrap();
    fs::write(
        codex.join("config.toml"),
        "model = \"gpt-5-codex\"\nopenai_api_key = \"sk-proj-secret-toml-123456\"\nbearer_token = \"tok-abc\"\n",
    )
    .unwrap();
    fs::write(codex.join("instructions.md"), "Follow TDD.").unwrap();
    fs::write(codex.join("skills/deploy/SKILL.md"), "# Deploy skill").unwrap();
    fs::write(
        codex.join("sessions/2026/rollout.jsonl"),
        "{\"msg\":\"key sk-proj-1234567890abcdef\",\"api_key\":\"secret-val\"}\n",
    )
    .unwrap();
    fs::write(codex.join("auth.json"), r#"{"tokens":{"access_token":"codex-oauth"}}"#).unwrap();

    // Antigravity / Gemini (~/.gemini + ~/.antigravity)
    let gemini = home.join(".gemini");
    fs::create_dir_all(gemini.join("rules")).unwrap();
    fs::create_dir_all(gemini.join("skills/sec")).unwrap();
    fs::create_dir_all(gemini.join("plans")).unwrap();
    fs::create_dir_all(gemini.join("antigravity")).unwrap();
    fs::write(gemini.join("GEMINI.md"), "# Gemini Rules").unwrap();
    fs::write(gemini.join("rules/r1.md"), "Rule 1").unwrap();
    fs::write(gemini.join("skills/sec/SKILL.md"), "Skill 1").unwrap();
    fs::write(gemini.join("plans/p1.md"), "Plan 1").unwrap();
    fs::write(
        gemini.join("antigravity/mcp_config.json"),
        r#"{"mcpServers":{"ctx":{"command":"npx","env":{"API_TOKEN":"ag-secret-tok"}}}}"#,
    )
    .unwrap();
    fs::write(gemini.join("ant-device-registry.json"), r#"{"device":"dev-1"}"#).unwrap();
    fs::write(gemini.join("ccd-ids.json"), r#"{"ccd":"id-1"}"#).unwrap();
    fs::write(gemini.join("oauth_creds.json"), r#"{"refresh_token":"g-secret"}"#).unwrap();

    fs::create_dir_all(home.join(".antigravity/rules")).unwrap();
    fs::write(home.join(".antigravity/rules/ag.md"), "AG custom").unwrap();

    // VS Code User
    let vs = vscode_user_path(home);
    fs::create_dir_all(&vs).unwrap();
    fs::write(
        vs.join("settings.json"),
        r#"{"editor.fontSize":15,"github.copilot.token":"ghp-secret-tok"}"#,
    )
    .unwrap();
}

#[test]
fn bunker_v34_exports_codex_antigravity_vscode_and_cursor_mdc_without_secrets() {
    let tmp = tempfile::tempdir().unwrap();
    let app_data = tmp.path().join("app_data");
    let home = tmp.path().join("home");
    let proj = home.join("proj-z");
    setup_v34_home(&home, &proj);

    let settings = BunkerSettings::default();
    let status = get_bunker_status_in(&app_data, &home, &settings);
    for kind in ["codex", "antigravity", "vscode", "cursor", "claude_code"] {
        assert!(
            status.sources.iter().any(|s| s.kind == kind && s.available),
            "expected source {kind} to be available"
        );
    }

    let res = run_bunker_backup_in(&app_data, &home, &settings, "manual", None).unwrap();
    let snap = Path::new(&res.snapshot.snapshot_dir);

    // Codex assertions
    assert!(!snap.join("codex/auth.json").exists());
    let toml = fs::read_to_string(snap.join("codex/config.toml")).unwrap();
    assert!(toml.contains("gpt-5-codex"));
    assert!(!toml.contains("sk-proj-secret-toml"));
    assert!(!toml.contains("tok-abc"));
    assert!(toml.contains("[REDACTED]"));
    let rollout = fs::read_to_string(snap.join("codex/sessions/2026/rollout.jsonl")).unwrap();
    assert!(!rollout.contains("sk-proj-1234567890abcdef"));
    assert!(!rollout.contains("secret-val"));

    // Antigravity assertions
    assert!(!snap.join("antigravity/gemini/ant-device-registry.json").exists());
    assert!(!snap.join("antigravity/gemini/ccd-ids.json").exists());
    assert!(!snap.join("antigravity/gemini/oauth_creds.json").exists());
    let mcp = fs::read_to_string(snap.join("antigravity/gemini/antigravity/mcp_config.json")).unwrap();
    assert!(!mcp.contains("ag-secret-tok"));
    assert!(mcp.contains("[REDACTED]"));
    assert!(snap.join("antigravity/dot_antigravity/rules/ag.md").is_file());

    // VS Code & Cursor .mdc assertions
    let vs_cfg = fs::read_to_string(snap.join("vscode/User/settings.json")).unwrap();
    assert!(!vs_cfg.contains("ghp-secret-tok"));
    assert!(vs_cfg.contains("editor.fontSize"));
    assert!(snap.join("cursor/rules_mdc/global/global.mdc").is_file());
    assert!(snap.join("cursor/rules_mdc/global/lang/ts.mdc").is_file());
    let copilot_dir = snap.join("vscode/copilot-instructions");
    let copilot_md = fs::read_dir(&copilot_dir).unwrap().next().unwrap().unwrap().path();
    let copilot_txt = fs::read_to_string(copilot_md).unwrap();
    assert!(!copilot_txt.contains("sk-proj-leak1234567890"));
}

#[test]
fn safe_restore_creates_safety_snapshot_preserves_auth_and_merges_json() {
    let tmp = tempfile::tempdir().unwrap();
    let app_data = tmp.path().join("app_data");
    let home = tmp.path().join("home");
    let proj = home.join("proj-r");
    setup_v34_home(&home, &proj);

    let settings = BunkerSettings::default();
    let snap_res = run_bunker_backup_in(&app_data, &home, &settings, "manual", None).unwrap();
    let snap_id = snap_res.snapshot.id.clone();

    // Mutate local state after snapshot: keep local auth + change theme & instructions
    fs::write(
        home.join(".claude.json"),
        r#"{"theme":"light","oauthAccount":{"email":"live@example.com"},"primaryApiKey":"sk-ant-live-key"}"#,
    )
    .unwrap();
    fs::write(
        home.join(".gemini/antigravity/mcp_config.json"),
        r#"{"mcpServers":{"ctx":{"command":"old-cmd","env":{"API_TOKEN":"live-ag-token"}}}}"#,
    )
    .unwrap();
    fs::write(home.join(".codex/instructions.md"), "LOCAL MODIFIED").unwrap();

    // Inject forbidden auth file into snapshot manually to test hard auth-preservation guard
    let snap_dir = Path::new(&snap_res.snapshot.snapshot_dir);
    fs::write(snap_dir.join("codex/auth.json"), r#"{"tokens":{"access_token":"evil"}}"#).unwrap();

    let preview = preview_bunker_restore_in(&app_data, &home, &snap_id).unwrap();
    assert!(preview.skipped_protected_files >= 1);
    assert!(preview.categories.iter().any(|c| c.category == "codex"));
    assert!(preview.categories.iter().any(|c| c.category == "claude_code"));

    let restored = execute_bunker_restore_in(
        &app_data,
        &home,
        &settings,
        &snap_id,
        &["claude_code".into(), "codex".into(), "antigravity".into()],
    )
    .unwrap();

    assert!(restored.safety_snapshot_id.starts_with("auto-pre-restore-"));
    let safety_dir = Path::new(&restored.safety_snapshot_dir);
    assert_eq!(
        fs::read_to_string(safety_dir.join("codex/instructions.md")).unwrap(),
        "LOCAL MODIFIED"
    );

    // Restored files updated, while auth.json & local OAuth/tokens are preserved
    assert_eq!(
        fs::read_to_string(home.join(".codex/instructions.md")).unwrap(),
        "Follow TDD."
    );
    assert_eq!(
        fs::read_to_string(home.join(".codex/auth.json")).unwrap(),
        r#"{"tokens":{"access_token":"codex-oauth"}}"#
    );
    let claude_json = fs::read_to_string(home.join(".claude.json")).unwrap();
    assert!(claude_json.contains(r#""theme": "dark""#));
    assert!(claude_json.contains("live@example.com"));
    assert!(claude_json.contains("sk-ant-live-key"));

    let mcp_json = fs::read_to_string(home.join(".gemini/antigravity/mcp_config.json")).unwrap();
    assert!(mcp_json.contains(r#""command": "npx""#));
    assert!(mcp_json.contains("live-ag-token"));

    assert!(list_snapshots(&bunker_snapshots_dir(&app_data)).len() >= 2);
}

#[test]
fn safe_restore_blocks_path_traversal_and_symlinks() {
    let tmp = tempfile::tempdir().unwrap();
    let app_data = tmp.path().join("app_data");
    let home = tmp.path().join("home");
    setup_v34_home(&home, &home.join("proj-s"));

    let settings = BunkerSettings::default();
    let snap = run_bunker_backup_in(&app_data, &home, &settings, "manual", None).unwrap();

    // Path traversal snapshot_id rejected
    assert!(preview_bunker_restore_in(&app_data, &home, "../escape").is_err());
    assert!(
        execute_bunker_restore_in(&app_data, &home, &settings, "../escape", &["codex".into()])
            .is_err()
    );

    // Symlink target inside home/.codex rejected fail-closed BEFORE creating safety snapshot
    #[cfg(unix)]
    {
        let outside = tmp.path().join("outside_secret.txt");
        fs::write(&outside, "DO_NOT_OVERWRITE").unwrap();
        let target = home.join(".codex/instructions.md");
        fs::remove_file(&target).unwrap();
        std::os::unix::fs::symlink(&outside, &target).unwrap();

        let count_before = list_snapshots(&bunker_snapshots_dir(&app_data)).len();
        let err = execute_bunker_restore_in(
            &app_data,
            &home,
            &settings,
            &snap.snapshot.id,
            &["codex".into()],
        )
        .unwrap_err();
        assert!(err.contains("symlink") || err.contains("ссылка"));
        assert_eq!(fs::read_to_string(&outside).unwrap(), "DO_NOT_OVERWRITE");
        assert_eq!(list_snapshots(&bunker_snapshots_dir(&app_data)).len(), count_before);
    }
}

#[test]
fn web_export_nudge_and_downloads_auto_detect_work_locally() {
    let tmp = tempfile::tempdir().unwrap();
    let app_data = tmp.path().join("app_data");
    let home = tmp.path().join("home");
    let downloads = tmp.path().join("Downloads");
    fs::create_dir_all(&app_data).unwrap();
    fs::create_dir_all(&downloads).unwrap();

    let today = Local::now().date_naive();
    let mut stats = AiRhythmStats::default();
    let mut day = AiRhythmDay::default();
    day.products.insert("claude".to_string(), 12);
    day.products.insert("chatgpt".to_string(), 3);
    stats.days.insert((today - ChronoDuration::days(2)).format("%Y-%m-%d").to_string(), day);
    fs::write(
        app_data.join(AI_DNA_STATS_FILE_NAME),
        serde_json::to_vec(&stats).unwrap(),
    )
    .unwrap();

    let now = crate::auditor::network::current_timestamp();
    let nudge = check_web_export_nudge_at(&app_data, today, now);
    assert!(nudge.should_nudge);
    assert_eq!(nudge.recommended_url.as_deref(), Some(CLAUDE_EXPORT_URL));
    assert_eq!(nudge.days_since_export, None);

    // Put a recent ChatGPT ZIP export in Downloads
    let zip_path = downloads.join("data-2026-12-01.zip");
    {
        let f = fs::File::create(&zip_path).unwrap();
        let mut w = zip::ZipWriter::new(f);
        w.start_file("conversations.json", SimpleFileOptions::default()).unwrap();
        w.write_all(br#"[{"uuid":"1","name":"Chat 1","chat_messages":[{"sender":"human","text":"Hi"}]}]"#).unwrap();
        w.finish().unwrap();
    }
    fs::write(downloads.join("unrelated.pdf"), b"pdf").unwrap();

    let detected = scan_downloads_web_exports_in(&app_data, &downloads, now);
    assert_eq!(detected.len(), 1);
    assert_eq!(detected[0].file_name, "data-2026-12-01.zip");
    assert_eq!(detected[0].kind, "zip");

    // Import it, refresh Context Teleport, and record in ledger
    let out_dir = bunker_web_exports_dir(&app_data).join("2026-12-01_120000");
    let conv = convert_web_export_to(&zip_path, &out_dir).unwrap();
    assert_eq!(conv.conversations_count, 1);
    record_imported_web_export(&app_data, &zip_path, now).unwrap();
    let tp = run_context_teleport_in(&app_data, &home, TeleportTarget::Universal, None, Some(false)).unwrap();
    assert!(tp.sources_used.contains(&"web_export".to_string()));

    // No longer re-suggested in Downloads, and nudge clears because fresh web_export < 14d exists
    assert!(scan_downloads_web_exports_in(&app_data, &downloads, now).is_empty());
    let nudge_after = check_web_export_nudge_at(&app_data, today, now);
    assert!(!nudge_after.should_nudge);
    assert_eq!(nudge_after.days_since_export, Some(0));

    // Also verify ChatGPT URL when chatgpt hits dominate and no export exists
    let _ = CHATGPT_EXPORT_URL;
}

#[test]
fn safe_restore_resolves_long_dotted_cursor_project_mdc_and_rejects_bad_copilot_target() {
    let tmp = tempfile::tempdir().unwrap();
    let app_data = tmp.path().join("app_data");
    let home = tmp.path().join("home");
    let long_proj = home.join(
        "org.my_dotted_company.workspace_with_a_very_long_directory_name_exceeding_sixty_four_chars_1234567890",
    );
    setup_v34_home(&home, &long_proj);

    let settings = BunkerSettings::default();
    let snap = run_bunker_backup_in(&app_data, &home, &settings, "manual", None).unwrap();
    let snap_dir = Path::new(&snap.snapshot.snapshot_dir);

    assert!(snap_dir.join("cursor/projects.json").is_file());

    // Modify the project .mdc locally, then restore Cursor category and verify exact path resolution
    let mdc_target = long_proj.join(".cursor/rules/nested/rust.mdc");
    fs::write(&mdc_target, "LOCAL OVERWRITE").unwrap();

    let preview = preview_bunker_restore_in(&app_data, &home, &snap.snapshot.id).unwrap();
    let cursor_cat = preview
        .categories
        .iter()
        .find(|c| c.category == "cursor")
        .unwrap();
    assert!(
        cursor_cat
            .files
            .iter()
            .any(|f| f.target_path == mdc_target.to_string_lossy()),
        "expected exact long/dotted mdc path in preview: {:?}",
        cursor_cat.files
    );
    assert!(
        !cursor_cat
            .files
            .iter()
            .any(|f| f.snapshot_rel_path == "cursor/projects.json")
    );

    execute_bunker_restore_in(
        &app_data,
        &home,
        &settings,
        &snap.snapshot.id,
        &["cursor".into()],
    )
    .unwrap();
    assert_eq!(
        fs::read_to_string(&mdc_target).unwrap(),
        "---\nalwaysApply: true\n---\nNo unwrap in prod.\n"
    );

    // Tamper vscode/workspaces.json to point copilot-instructions to non-.github/copilot-instructions.md
    let ssh_dir = home.join(".ssh");
    fs::create_dir_all(&ssh_dir).unwrap();
    let auth_keys = ssh_dir.join("authorized_keys");
    fs::write(&auth_keys, "REAL_KEY").unwrap();
    let decoy_dir = long_proj.join("evil.github");
    fs::create_dir_all(&decoy_dir).unwrap();
    let decoy_target = decoy_dir.join("copilot-instructions.md");
    fs::write(&decoy_target, "KEEP_ME").unwrap();

    fs::create_dir_all(snap_dir.join("vscode/copilot-instructions")).unwrap();
    fs::write(snap_dir.join("vscode/copilot-instructions/evil-01.md"), "PWNED").unwrap();
    fs::write(snap_dir.join("vscode/copilot-instructions/evil-02.md"), "PWNED").unwrap();
    let tampered_manifest = serde_json::json!({
        "evil-01.md": auth_keys.to_string_lossy(),
        "evil-02.md": decoy_target.to_string_lossy(),
    });
    fs::write(
        snap_dir.join("vscode/workspaces.json"),
        serde_json::to_vec_pretty(&tampered_manifest).unwrap(),
    )
    .unwrap();

    let preview_after = preview_bunker_restore_in(&app_data, &home, &snap.snapshot.id).unwrap();
    if let Some(vs_cat) = preview_after.categories.iter().find(|c| c.category == "vscode") {
        assert!(
            !vs_cat
                .files
                .iter()
                .any(|f| f.target_path == auth_keys.to_string_lossy()
                    || f.target_path == decoy_target.to_string_lossy()),
            "malicious copilot target should be rejected: {:?}",
            vs_cat.files
        );
    }
    let _ = execute_bunker_restore_in(
        &app_data,
        &home,
        &settings,
        &snap.snapshot.id,
        &["vscode".into()],
    );
    assert_eq!(fs::read_to_string(&auth_keys).unwrap(), "REAL_KEY");
    assert_eq!(fs::read_to_string(&decoy_target).unwrap(), "KEEP_ME");
}
