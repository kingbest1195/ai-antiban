use super::*;

#[test]
fn env_files_are_excluded_case_insensitively() {
    assert!(is_excluded_secret_name(".env"));
    assert!(is_excluded_secret_name(".ENV"));
    assert!(is_excluded_secret_name(".env.local"));
    assert!(is_excluded_secret_name(".env.production"));
    assert!(!is_excluded_secret_name("notes.md"));
}

#[test]
fn sanitize_json_value_redacts_embedded_tokens() {
    let mut val = serde_json::json!({
        "note": "Use ANTHROPIC_API_KEY=sk-ant-api03-1234567890abcdef and Bearer eyJhbGciOiJIUzI1NiJ9.payload",
        "gh": "token ghp_1234567890abcdef123456 and AIzaSyDummyKey1234567890123",
        "slack": "bot xoxb-1234567890-abcdef",
        "safe": "normal disk-12345678901234567890 text"
    });
    sanitize_json_value(&mut val);
    let note = val["note"].as_str().unwrap();
    assert!(!note.contains("sk-ant-api03"), "{note}");
    assert!(!note.contains("eyJhbGci"), "{note}");
    let gh = val["gh"].as_str().unwrap();
    assert!(!gh.contains("ghp_1234"), "{gh}");
    assert!(!gh.contains("AIzaSy"), "{gh}");
    let slack = val["slack"].as_str().unwrap();
    assert!(!slack.contains("xoxb-1234"), "{slack}");
    assert_eq!(
        val["safe"].as_str().unwrap(),
        "normal disk-12345678901234567890 text"
    );
}

#[test]
fn copy_private_dir_filtered_excludes_env_and_redacts_jsonl_and_uppercase_json() {
    let tmp = tempfile::tempdir().unwrap();
    let src = tmp.path().join("src");
    let dst = tmp.path().join("dst");
    fs::create_dir_all(&src).unwrap();

    fs::write(
        src.join(".env"),
        "ANTHROPIC_API_KEY=sk-ant-api03-secret12345",
    )
    .unwrap();
    fs::write(src.join(".env.local"), "OPENAI_API_KEY=sk-proj-secret12345").unwrap();
    fs::write(
        src.join("session.jsonl"),
        "{\"msg\":\"hello sk-ant-api03-secret99999\"}\n{\"api_key\":\"secret-val\"}\n",
    )
    .unwrap();
    fs::write(
        src.join("CONFIG.JSON"),
        "{\"note\":\"OPENAI_API_KEY=sk-proj-abc12345678\"}",
    )
    .unwrap();

    copy_private_dir_filtered(&src, &dst).unwrap();
    assert!(!dst.join(".env").exists());
    assert!(!dst.join(".env.local").exists());

    let jsonl = fs::read_to_string(dst.join("session.jsonl")).unwrap();
    assert!(!jsonl.contains("sk-ant-api03"), "{jsonl}");
    assert!(!jsonl.contains("secret-val"), "{jsonl}");
    assert!(jsonl.contains("[REDACTED]"), "{jsonl}");

    let cfg = fs::read_to_string(dst.join("CONFIG.JSON")).unwrap();
    assert!(!cfg.contains("sk-proj-abc"), "{cfg}");
    assert!(cfg.contains("[REDACTED]"), "{cfg}");
}

#[test]
fn copy_private_dir_filtered_sanitizes_code_config_rules_and_snippets() {
    let tmp = tempfile::tempdir().unwrap();
    let src = tmp.path().join("src");
    let dst = tmp.path().join("dst");
    fs::create_dir_all(&src).unwrap();

    let text_exts = [
        "rule.mdc",
        "project.rules",
        "setup.sh",
        "init.bash",
        "env.zsh",
        "deploy.ps1",
        "build.bat",
        "run.cmd",
        "app.ini",
        "app.cfg",
        "nginx.conf",
        "config.xml",
        "client.ts",
        "client.js",
        "agent.py",
        "main.rs",
    ];
    for name in text_exts {
        fs::write(
            src.join(name),
            format!("header\nOPENAI_API_KEY=sk-proj-secret-{name}-123456\n"),
        )
        .unwrap();
    }
    fs::write(
        src.join("valid.code-snippets"),
        r#"{"API":{"prefix":"api","body":"Bearer eyJhbGciOiJIUzI1NiJ9.secret"},"apiKey":"sk-ant-api03-1234567890"}"#,
    )
    .unwrap();
    fs::write(
        src.join("jsonc.code-snippets"),
        "// comment\n{\"body\":\"OPENAI_API_KEY=sk-proj-jsonc12345678\"}\n",
    )
    .unwrap();

    copy_private_dir_filtered(&src, &dst).unwrap();

    for name in text_exts {
        let out = fs::read_to_string(dst.join(name)).unwrap();
        assert!(!out.contains("sk-proj-secret"), "{name}: {out}");
        assert!(out.contains("[REDACTED]"), "{name}: {out}");
    }

    let valid_snip = fs::read_to_string(dst.join("valid.code-snippets")).unwrap();
    assert!(!valid_snip.contains("eyJhbGci"), "{valid_snip}");
    assert!(!valid_snip.contains("sk-ant-api03"), "{valid_snip}");
    assert!(valid_snip.contains("[REDACTED]"), "{valid_snip}");

    let jsonc_snip = fs::read_to_string(dst.join("jsonc.code-snippets")).unwrap();
    assert!(!jsonc_snip.contains("sk-proj-jsonc"), "{jsonc_snip}");
    assert!(jsonc_snip.contains("[REDACTED]"), "{jsonc_snip}");
}

#[test]
fn oversized_and_non_utf8_text_files_never_copy_raw_unsanitized_bytes() {
    let tmp = tempfile::tempdir().unwrap();
    let src = tmp.path().join("big.sh");
    let dst = tmp.path().join("big_out.sh");

    // 1) Small limit test via copy_sanitized_text_file_with_limit
    fs::write(
        &src,
        "export OPENAI_API_KEY=sk-proj-first12345678\nexport TAIL=sk-ant-api03-second1234567890\n",
    )
    .unwrap();
    copy_sanitized_text_file_with_limit(&src, &dst, false, 48).unwrap();
    let out = fs::read_to_string(&dst).unwrap();
    assert!(!out.contains("sk-proj-first"), "{out}");
    assert!(!out.contains("sk-ant-api03"), "{out}");
    assert!(out.contains("[REDACTED]"), "{out}");
    assert!(out.contains("[TRUNCATED BY SANITIZER]"), "{out}");

    // 2) Full MAX_SANITIZED_TEXT_BYTES threshold via copy_sanitized_text_file (>16 MiB)
    let big_src = tmp.path().join("huge.txt");
    let big_dst = tmp.path().join("huge_out.txt");
    let mut payload = String::from("OPENAI_API_KEY=sk-proj-hugehead123456\n");
    let pad_line = "safe padding line without secrets 0123456789abcdef\n";
    while payload.len() <= MAX_SANITIZED_TEXT_BYTES as usize + 1024 {
        payload.push_str(pad_line);
    }
    payload.push_str("ANTHROPIC_API_KEY=sk-ant-api03-hugetail12345678\n");
    fs::write(&big_src, payload.as_bytes()).unwrap();
    copy_sanitized_text_file(&big_src, &big_dst, false).unwrap();
    let big_out = fs::read_to_string(&big_dst).unwrap();
    assert!(!big_out.contains("sk-proj-hugehead"), "head secret leaked");
    assert!(
        !big_out.contains("sk-ant-api03-hugetail"),
        "tail secret leaked"
    );
    assert!(big_out.contains("[TRUNCATED BY SANITIZER]"));

    // 3) Invalid UTF-8 bytes in a text file must still redact secrets
    let bad_utf8_src = tmp.path().join("mixed.txt");
    let bad_utf8_dst = tmp.path().join("mixed_out.txt");
    let mut raw_bytes = vec![0xff, 0xfe, b'\n'];
    raw_bytes.extend_from_slice(b"OPENAI_API_KEY=sk-proj-utf8fallback1234\n");
    fs::write(&bad_utf8_src, &raw_bytes).unwrap();
    copy_sanitized_text_file(&bad_utf8_src, &bad_utf8_dst, false).unwrap();
    let bad_out = fs::read_to_string(&bad_utf8_dst).unwrap();
    assert!(!bad_out.contains("sk-proj-utf8fallback"), "{bad_out}");
    assert!(bad_out.contains("[REDACTED]"), "{bad_out}");
}

#[test]
fn excluded_backup_dirs_are_filtered_case_insensitively() {
    for dir in [
        "node_modules",
        "NODE_MODULES",
        ".git",
        "extensions",
        "Extensions",
        "Service Worker",
        "IndexedDB",
        "blob_storage",
        "EBWebView",
        "dist",
        "build",
        "target",
        ".venv",
        "__pycache__",
        "tmp",
        "temp",
    ] {
        assert!(is_excluded_backup_dir(dir), "expected excluded: {dir}");
    }
    for allowed in [
        "skills", "rules", "memories", "sessions", "projects", "plans",
    ] {
        assert!(
            !is_excluded_backup_dir(allowed),
            "expected allowed: {allowed}"
        );
    }
}

#[test]
fn copy_private_dir_filtered_skips_runtime_and_dependency_dirs() {
    let tmp = tempfile::tempdir().unwrap();
    let src = tmp.path().join("src");
    let dst = tmp.path().join("dst");
    fs::create_dir_all(src.join("valid_skill")).unwrap();
    fs::write(src.join("valid_skill/SKILL.md"), "# Valid skill\n").unwrap();

    for junk in [
        "node_modules/pkg",
        ".git/objects",
        "Extensions/ext1",
        "Service Worker/CacheStorage",
        "IndexedDB/db1",
        "blob_storage/b1",
        "EBWebView/Default",
        "dist",
        "build",
        "target/debug",
        ".venv/lib",
        "__pycache__",
        "tmp",
        "temp",
    ] {
        let dir = src.join("valid_skill").join(junk);
        fs::create_dir_all(&dir).unwrap();
        fs::write(dir.join("payload.js"), "console.log('junk');").unwrap();
    }

    let (count, _) = copy_private_dir_filtered(&src, &dst).unwrap();
    assert_eq!(count, 1);
    assert!(dst.join("valid_skill/SKILL.md").is_file());
    for top in [
        "node_modules",
        ".git",
        "Extensions",
        "Service Worker",
        "IndexedDB",
        "blob_storage",
        "EBWebView",
        "dist",
        "build",
        "target",
        ".venv",
        "__pycache__",
        "tmp",
        "temp",
    ] {
        assert!(
            !dst.join("valid_skill").join(top).exists(),
            "{top} should be excluded"
        );
    }
}
