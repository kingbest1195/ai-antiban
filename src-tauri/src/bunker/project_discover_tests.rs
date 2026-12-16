use super::*;

#[test]
fn discovers_claude_json_and_bounded_dirs_skipping_ignored_and_capping_at_8() {
    let tmp = tempfile::tempdir().unwrap();
    let home = tmp.path();

    let claude_proj = home.join("custom-claude-app");
    fs::create_dir_all(&claude_proj).unwrap();
    fs::write(claude_proj.join("CLAUDE.md"), "# rules").unwrap();
    let claude_json = serde_json::json!({
        "projects": {
            claude_proj.to_string_lossy().to_string(): { "allowedTools": [] }
        }
    });
    fs::write(home.join(".claude.json"), claude_json.to_string()).unwrap();

    let projects_root = home.join("projects");
    for i in 0..10 {
        let dir = projects_root.join(format!("app-{i:02}"));
        fs::create_dir_all(dir.join(".gemini")).unwrap();
        if i % 2 == 0 {
            fs::write(dir.join("AGENTS.md"), "# agents").unwrap();
        } else {
            fs::write(dir.join(".gemini").join("GEMINI.md"), "# gemini").unwrap();
        }
    }
    // Ignored dirs must be skipped
    let nm = projects_root.join("node_modules").join("pkg");
    fs::create_dir_all(&nm).unwrap();
    fs::write(nm.join("CLAUDE.md"), "# ignore").unwrap();
    let tgt = projects_root.join("target").join("debug");
    fs::create_dir_all(&tgt).unwrap();
    fs::write(tgt.join("CLAUDE.md"), "# ignore").unwrap();

    // Depth > 2 must be skipped
    let deep = projects_root.join("nested").join("lvl2").join("too-deep");
    fs::create_dir_all(&deep).unwrap();
    fs::write(deep.join("CLAUDE.md"), "# deep").unwrap();

    let found = discover_teleport_projects(home);
    assert_eq!(found.len(), 8);
    assert_eq!(found[0].name, "custom-claude-app");
    assert!(found[0].has_claude_md);
    assert!(
        !found
            .iter()
            .any(|p| p.name == "pkg" || p.name == "debug" || p.name == "too-deep")
    );
}

#[test]
fn auto_discovery_never_scans_documents_desktop_or_downloads_unless_explicit() {
    let tmp = tempfile::tempdir().unwrap();
    let home = tmp.path();

    for tcc_dir in ["Documents", "Desktop", "Downloads"] {
        let proj = home.join(tcc_dir).join(format!("secret-{tcc_dir}"));
        fs::create_dir_all(&proj).unwrap();
        fs::write(proj.join("CLAUDE.md"), "# tcc").unwrap();
    }
    for dev_dir in ["Projects", "Code", "Developer", "workspace", "repos"] {
        let proj = home.join(dev_dir).join(format!("app-{dev_dir}"));
        fs::create_dir_all(&proj).unwrap();
        fs::write(proj.join("AGENTS.md"), "# ok").unwrap();
    }

    let found = discover_teleport_projects(home);
    assert!(
        !found.iter().any(|p| p.name.starts_with("secret-")),
        "TCC dirs must not be auto-scanned: {found:?}"
    );
    assert!(found.iter().any(|p| p.name == "app-Projects"));
    assert!(found.iter().any(|p| p.name == "app-Code"));
    assert!(found.iter().any(|p| p.name == "app-Developer"));

    // Explicit user-provided root under Documents still works when requested.
    let explicit_docs = home.join("Documents");
    let with_explicit = discover_teleport_projects_in(home, &[explicit_docs]);
    assert!(with_explicit.iter().any(|p| p.name == "secret-Documents"));
}

#[test]
fn is_macos_tcc_protected_dir_matches_documents_desktop_downloads_only() {
    let home = Path::new("/Users/tester");
    assert!(is_macos_tcc_protected_dir(
        home,
        Path::new("/Users/tester/Documents")
    ));
    assert!(is_macos_tcc_protected_dir(
        home,
        Path::new("/Users/tester/Documents/my-proj")
    ));
    assert!(is_macos_tcc_protected_dir(
        home,
        Path::new("/Users/tester/desktop/notes")
    ));
    assert!(is_macos_tcc_protected_dir(
        home,
        Path::new("/Users/tester/Downloads/archive")
    ));
    assert!(is_macos_tcc_protected_dir(
        home,
        Path::new("/Users/tester/Projects/../Documents/secret")
    ));
    assert!(!is_macos_tcc_protected_dir(
        home,
        Path::new("/Users/tester/Projects/app")
    ));
    assert!(!is_macos_tcc_protected_dir(
        home,
        Path::new("/Users/tester/Developer/Documents")
    ));
    assert!(!is_macos_tcc_protected_dir(
        home,
        Path::new("/Users/other/Documents/proj")
    ));
}
