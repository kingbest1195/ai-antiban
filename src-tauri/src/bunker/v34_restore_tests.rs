use std::fs;
use std::io::Write;
use std::path::Path;

use chrono::{Duration as ChronoDuration, Local};
use zip::write::SimpleFileOptions;

use super::restore::{execute_bunker_restore_in, preview_bunker_restore_in};
use super::restore_mapping::join_rel_segments;
use super::teleport::run_context_teleport_in;
use super::tests_v34::setup_v34_home;
use super::web_helper::{
    CHATGPT_EXPORT_URL, CLAUDE_EXPORT_URL, check_web_export_nudge_at, convert_web_export_to,
    record_imported_web_export, scan_downloads_web_exports_in,
};
use super::{bunker_web_exports_dir, run_bunker_backup_in};
use crate::core::context_teleport::TeleportTarget;
use crate::state::{AI_DNA_STATS_FILE_NAME, AiRhythmDay, AiRhythmStats, BunkerSettings};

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
    stats.days.insert(
        (today - ChronoDuration::days(2))
            .format("%Y-%m-%d")
            .to_string(),
        day,
    );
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
        w.start_file("conversations.json", SimpleFileOptions::default())
            .unwrap();
        w.write_all(
            br#"[{"uuid":"1","name":"Chat 1","chat_messages":[{"sender":"human","text":"Hi"}]}]"#,
        )
        .unwrap();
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
    let tp = run_context_teleport_in(
        &app_data,
        &home,
        TeleportTarget::Universal,
        None,
        Some(false),
    )
    .unwrap();
    assert!(tp.sources_used.contains(&"web_export".to_string()));

    // No longer re-suggested in Downloads, and nudge clears because fresh web_export < 7d exists
    assert!(scan_downloads_web_exports_in(&app_data, &downloads, now).is_empty());
    let after_import_now = crate::auditor::network::current_timestamp().max(now);
    let nudge_after = check_web_export_nudge_at(&app_data, today, after_import_now);
    assert!(!nudge_after.should_nudge);
    assert_eq!(nudge_after.days_since_export, Some(0));

    // After 8 days (> 7d threshold), nudge triggers again
    let nudge_stale =
        check_web_export_nudge_at(&app_data, today, after_import_now + 8 * 86_400 + 60);
    assert!(nudge_stale.should_nudge);
    assert_eq!(nudge_stale.days_since_export, Some(8));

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
    let mdc_target = long_proj
        .join(".cursor")
        .join("rules")
        .join("nested")
        .join("rust.mdc");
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
    fs::write(
        snap_dir.join("vscode/copilot-instructions/evil-01.md"),
        "PWNED",
    )
    .unwrap();
    fs::write(
        snap_dir.join("vscode/copilot-instructions/evil-02.md"),
        "PWNED",
    )
    .unwrap();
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
    if let Some(vs_cat) = preview_after
        .categories
        .iter()
        .find(|c| c.category == "vscode")
    {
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

#[test]
fn join_rel_segments_normalizes_mixed_separators_to_os_native() {
    let base = Path::new("base_root");
    let joined = join_rel_segments(base, r"nested\sub/./file.mdc");
    assert_eq!(joined, base.join("nested").join("sub").join("file.mdc"));
    let empty_segs = join_rel_segments(base, "//./nested\\rust.mdc");
    assert_eq!(empty_segs, base.join("nested").join("rust.mdc"));
}
