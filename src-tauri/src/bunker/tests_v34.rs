use std::fs;
use std::path::Path;

use super::restore::{execute_bunker_restore_in, preview_bunker_restore_in};
use super::retention::list_snapshots;
use super::{bunker_snapshots_dir, get_bunker_status_in, run_bunker_backup_in};
use crate::state::BunkerSettings;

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

pub(super) fn setup_v34_home(home: &Path, project_dir: &Path) {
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
    let slug = crate::auditor::claude_exporter::encode_project_slug(project_dir);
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
    fs::write(
        codex.join("auth.json"),
        r#"{"tokens":{"access_token":"codex-oauth"}}"#,
    )
    .unwrap();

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
    fs::write(
        gemini.join("ant-device-registry.json"),
        r#"{"device":"dev-1"}"#,
    )
    .unwrap();
    fs::write(gemini.join("ccd-ids.json"), r#"{"ccd":"id-1"}"#).unwrap();
    fs::write(
        gemini.join("oauth_creds.json"),
        r#"{"refresh_token":"g-secret"}"#,
    )
    .unwrap();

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
    assert!(
        !snap
            .join("antigravity/gemini/ant-device-registry.json")
            .exists()
    );
    assert!(!snap.join("antigravity/gemini/ccd-ids.json").exists());
    assert!(!snap.join("antigravity/gemini/oauth_creds.json").exists());
    let mcp =
        fs::read_to_string(snap.join("antigravity/gemini/antigravity/mcp_config.json")).unwrap();
    assert!(!mcp.contains("ag-secret-tok"));
    assert!(mcp.contains("[REDACTED]"));
    assert!(
        snap.join("antigravity/dot_antigravity/rules/ag.md")
            .is_file()
    );

    // VS Code & Cursor .mdc assertions
    let vs_cfg = fs::read_to_string(snap.join("vscode/User/settings.json")).unwrap();
    assert!(!vs_cfg.contains("ghp-secret-tok"));
    assert!(vs_cfg.contains("editor.fontSize"));
    assert!(snap.join("cursor/rules_mdc/global/global.mdc").is_file());
    assert!(snap.join("cursor/rules_mdc/global/lang/ts.mdc").is_file());
    let copilot_dir = snap.join("vscode/copilot-instructions");
    let copilot_md = fs::read_dir(&copilot_dir)
        .unwrap()
        .next()
        .unwrap()
        .unwrap()
        .path();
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
    fs::write(
        snap_dir.join("codex/auth.json"),
        r#"{"tokens":{"access_token":"evil"}}"#,
    )
    .unwrap();

    let preview = preview_bunker_restore_in(&app_data, &home, &snap_id).unwrap();
    assert!(preview.skipped_protected_files >= 1);
    assert!(preview.categories.iter().any(|c| c.category == "codex"));
    assert!(
        preview
            .categories
            .iter()
            .any(|c| c.category == "claude_code")
    );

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
    #[cfg_attr(not(unix), allow(unused_variables))]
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
        assert_eq!(
            list_snapshots(&bunker_snapshots_dir(&app_data)).len(),
            count_before
        );
    }
}
