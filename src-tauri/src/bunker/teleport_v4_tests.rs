use std::fs;

use zip::ZipArchive;

use super::project_drop::{drop_files_to_project, restore_project_drop_backup};
use super::run_bunker_backup_in;
use super::teleport::{run_bidirectional_context_teleport_in, run_context_teleport_in};
use super::zip_export::export_bunker_zip_in;
use crate::core::context_teleport::TeleportTarget;
use crate::core::context_teleport_agents::ContextDirection;
use crate::state::BunkerSettings;

#[test]
fn bidirectional_teleport_redacts_secrets_creates_backup_and_restores() {
    let tmp = tempfile::tempdir().unwrap();
    let home = tmp.path().join("home");
    let proj = tmp.path().join("project");
    fs::create_dir_all(&home).unwrap();
    fs::create_dir_all(proj.join(".gemini")).unwrap();

    fs::write(
        proj.join("CLAUDE.md"),
        "Use strict Rust layers.\nANTHROPIC_API_KEY=sk-ant-api03-secret-999999\nGOOGLE_KEY=AIzaSySecretKey1234567890\n",
    )
    .unwrap();
    fs::write(proj.join("AGENTS.md"), "OLD AGENTS CONTENT\n").unwrap();
    fs::write(proj.join(".gemini/GEMINI.md"), "OLD GEMINI CONTENT\n").unwrap();

    let res = run_bidirectional_context_teleport_in(
        &home,
        Some(&proj),
        ContextDirection::ClaudeToAgents,
        true,
        Some(false),
    )
    .expect("teleport Claude -> Agents");

    assert!(res.secrets_redacted_count >= 2);
    assert_eq!(res.files_written.len(), 2);
    assert_eq!(res.backup_files.len(), 2);

    let new_agents = fs::read_to_string(proj.join("AGENTS.md")).unwrap();
    let new_gemini = fs::read_to_string(proj.join(".gemini/GEMINI.md")).unwrap();
    assert!(!new_agents.contains("sk-ant-"));
    assert!(!new_gemini.contains("AIzaSySecretKey"));
    assert!(new_agents.contains("[REDACTED]"));
    assert!(new_gemini.contains("[REDACTED]"));

    assert_eq!(
        fs::read_to_string(proj.join(".zastava-backup/AGENTS.md")).unwrap(),
        "OLD AGENTS CONTENT\n"
    );
    assert_eq!(
        fs::read_to_string(proj.join(".zastava-backup/.gemini/GEMINI.md")).unwrap(),
        "OLD GEMINI CONTENT\n"
    );

    // Reverse direction: Agents/Gemini -> CLAUDE.md
    let back = run_bidirectional_context_teleport_in(
        &home,
        Some(&proj),
        ContextDirection::AgentsToClaude,
        false,
        Some(true),
    )
    .expect("reverse copy_only");
    assert!(back.files_written.is_empty());
    assert!(back.primary_markdown.contains("Use strict Rust layers."));

    // Rollback from .zastava-backup
    let restored = restore_project_drop_backup(&proj).expect("restore backup");
    assert_eq!(restored.restored_files.len(), 2);
    assert_eq!(
        fs::read_to_string(proj.join("AGENTS.md")).unwrap(),
        "OLD AGENTS CONTENT\n"
    );
    assert_eq!(
        fs::read_to_string(proj.join(".gemini/GEMINI.md")).unwrap(),
        "OLD GEMINI CONTENT\n"
    );
}

#[test]
fn project_drop_rejects_traversal_and_symlinks_and_teleport_reads_agents() {
    let tmp = tempfile::tempdir().unwrap();
    let proj = tmp.path().join("proj");
    let outside = tmp.path().join("outside");
    let home = tmp.path().join("home");
    let app_data = tmp.path().join("app_data");
    fs::create_dir_all(&proj).unwrap();
    fs::create_dir_all(&outside).unwrap();
    fs::create_dir_all(home.join(".gemini")).unwrap();
    fs::create_dir_all(home.join(".codex")).unwrap();

    let err = drop_files_to_project(&proj, &[("../escape.md".to_string(), "bad".to_string())])
        .unwrap_err();
    assert!(err.contains("запрещ") || err.contains("пределами"));

    #[cfg(unix)]
    {
        std::os::unix::fs::symlink(&outside, proj.join(".gemini")).unwrap();
        let sym_err = drop_files_to_project(
            &proj,
            &[(".gemini/GEMINI.md".to_string(), "bad".to_string())],
        )
        .unwrap_err();
        assert!(sym_err.contains("ссылка"));
    }

    fs::write(home.join(".gemini/GEMINI.md"), "Gemini home rules").unwrap();
    fs::write(home.join(".codex/AGENTS.md"), "Codex home rules").unwrap();
    let tel = run_context_teleport_in(
        &app_data,
        &home,
        TeleportTarget::Universal,
        None,
        Some(true),
    )
    .unwrap();
    assert!(tel.sources_used.contains(&"gemini_cli".to_string()));
    assert!(tel.sources_used.contains(&"codex_cli".to_string()));
    assert!(tel.primary_paste_text.contains("Gemini home rules"));
    assert!(tel.primary_paste_text.contains("Codex home rules"));
}

#[test]
fn export_bunker_zip_creates_valid_archive_from_latest_snapshot() {
    let tmp = tempfile::tempdir().unwrap();
    let app_data = tmp.path().join("app_data");
    let home = tmp.path().join("home");
    let out_dir = tmp.path().join("downloads");
    fs::create_dir_all(home.join(".claude")).unwrap();
    fs::write(home.join(".claude/CLAUDE.md"), "# Rules\nHello Zastava\n").unwrap();
    fs::write(
        home.join(".claude/.credentials.json"),
        r#"{"token":"must-not-export"}"#,
    )
    .unwrap();

    let backup =
        run_bunker_backup_in(&app_data, &home, &BunkerSettings::default(), "manual", None).unwrap();
    let exported = export_bunker_zip_in(&app_data, &out_dir, None, None).unwrap();
    assert_eq!(exported.snapshot_id, backup.snapshot.id);
    assert!(exported.files_count >= 2);
    assert!(exported.total_bytes > 0);

    let file = fs::File::open(&exported.zip_path).unwrap();
    let mut archive = ZipArchive::new(file).unwrap();
    let mut names = Vec::new();
    for i in 0..archive.len() {
        names.push(archive.by_index(i).unwrap().name().to_string());
    }
    assert!(names.iter().any(|n| n.ends_with("RESTORE_PROMPT.md")));
    assert!(names.iter().any(|n| n.ends_with("CLAUDE.md")));
    assert!(!names.iter().any(|n| n.contains(".credentials.json")));
}
