use super::*;

fn test_ctx<'a>(
    home_dir: &'a Path,
    cursor_user: &'a Path,
    vscode_user: &'a Path,
    empty_map: &'a HashMap<String, PathBuf>,
) -> RestoreMapContext<'a> {
    RestoreMapContext {
        home_dir,
        cursor_user,
        vscode_user,
        desktop_target: None,
        cursor_proj_map: empty_map,
        ws_map: empty_map,
    }
}

#[test]
fn join_rel_segments_rejects_traversal_and_drive_prefixes_on_all_oses() {
    let base = Path::new("base_root");
    for bad in [
        "../evil",
        "a/../../evil",
        r"..\evil",
        r"C:\foo",
        "C:foo",
        "D:/bar",
        "bad\0file",
    ] {
        assert_eq!(
            try_join_rel_segments(base, bad),
            None,
            "unsafe path `{bad}` must be rejected"
        );
        assert_eq!(
            join_rel_segments(base, bad),
            base,
            "join_rel_segments must never escape base for `{bad}`"
        );
    }

    let empty_map = HashMap::new();
    let home = Path::new("/tmp/test-home");
    let cu = home.join(".cursor-user");
    let vu = home.join(".vscode-user");
    let ctx = test_ctx(home, &cu, &vu, &empty_map);
    for rel in [
        "projects/../../evil",
        "projects/a/../../evil",
        r"projects/C:\foo",
        "projects/C:foo",
        "projects/D:/bar",
        "codex//etc/passwd",
        "/etc/passwd",
        r"\Windows\System32\evil",
        "codex/../evil",
        r"codex/C:\foo",
    ] {
        assert!(
            map_rel_path(rel, &ctx).is_none(),
            "map_rel_path must reject `{rel}`"
        );
    }
}

#[test]
fn claude_code_valid_restore_uses_join_rel_segments_and_passes_safety_checks() {
    let tmp = tempfile::tempdir().unwrap();
    let snap = tmp.path().join("snapshot");
    let home = tmp.path().join("home");
    fs::create_dir_all(snap.join("projects/demo-proj")).unwrap();
    fs::create_dir_all(snap.join("plans")).unwrap();
    fs::create_dir_all(snap.join("skills/helper")).unwrap();
    fs::create_dir_all(&home).unwrap();

    fs::write(snap.join("projects/demo-proj/session.jsonl"), "{}").unwrap();
    fs::write(snap.join("plans/plan.md"), "# Plan").unwrap();
    fs::write(snap.join("skills/helper/SKILL.md"), "# Skill").unwrap();
    fs::write(snap.join("CLAUDE.md"), "# Claude").unwrap();
    fs::write(snap.join("settings.json"), r#"{"theme":"dark"}"#).unwrap();

    let (candidates, skipped) = collect_restore_candidates(&snap, &home);
    assert_eq!(skipped, 0);
    assert_eq!(candidates.len(), 5);
    let expected_root = home.join(".claude");
    for cand in &candidates {
        assert_eq!(cand.category, "claude_code");
        assert_eq!(cand.target_root, expected_root);
        verify_safe_restore_paths(
            &home,
            &cand.target_root,
            &cand.target_path,
            &cand.src_path,
            &snap,
        )
        .expect("valid claude_code candidate should pass restore path verification");
    }
    assert!(
        candidates
            .iter()
            .any(|c| c.target_path == expected_root.join("projects/demo-proj/session.jsonl"))
    );
    assert!(
        candidates
            .iter()
            .any(|c| c.target_path == expected_root.join("settings.json"))
    );
}
