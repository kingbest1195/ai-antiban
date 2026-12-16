use std::fs;
use std::path::Path;

use super::{
    clean_antigravity_auth_cache_in_home, clean_antigravity_session_in_dirs,
    is_antigravity_preserved, is_linux_antigravity_process, is_macos_antigravity_process,
    is_windows_antigravity_process, resolve_antigravity_electron_dirs_for_platform,
    resolve_antigravity_scan_dirs_in_home, scan_antigravity_locks_and_caches_in_dirs,
};

#[test]
fn resolves_antigravity_electron_dirs_across_platforms() {
    let home = Path::new("/Users/alice");
    assert_eq!(
        resolve_antigravity_electron_dirs_for_platform("macos", Some(home), None, None),
        vec![home.join("Library/Application Support/Antigravity")]
    );

    let win_roaming = Path::new(r"C:\Users\alice\AppData\Roaming");
    let win_dirs = resolve_antigravity_electron_dirs_for_platform(
        "windows",
        Some(Path::new(r"C:\Users\alice")),
        Some(win_roaming),
        None,
    );
    assert_eq!(win_dirs[0], win_roaming.join("Antigravity"));

    let linux_dirs =
        resolve_antigravity_electron_dirs_for_platform("linux", Some(home), None, None);
    assert_eq!(linux_dirs, vec![home.join(".config/Antigravity")]);
}

#[test]
fn clean_antigravity_session_in_dirs_backs_up_and_preserves_user_data_on_macos_and_windows() {
    let tmp = tempfile::tempdir().unwrap();
    let home = tmp.path();
    let backup_root = home.join("zastava-backups");

    // 1. Emulate macOS Electron dir + Windows Electron dir + ~/.gemini + ~/.antigravity
    let mac_electron = home.join("Library/Application Support/Antigravity");
    let win_electron = home.join("AppData/Roaming/Antigravity");
    let dot_gemini = home.join(".gemini");
    let dot_anti = home.join(".antigravity");

    for ed in [&mac_electron, &win_electron] {
        fs::create_dir_all(ed.join("Local Storage/leveldb")).unwrap();
        fs::create_dir_all(ed.join("Session Storage")).unwrap();
        fs::create_dir_all(ed.join("Partitions/antigravity/Network")).unwrap();
        fs::create_dir_all(ed.join("Network")).unwrap();
        fs::create_dir_all(ed.join("IndexedDB/https_accounts.google.com_0.indexeddb.leveldb"))
            .unwrap();
        fs::create_dir_all(ed.join("IndexedDB/vscode-webview_ext_demo")).unwrap();
        fs::create_dir_all(ed.join("User/globalStorage")).unwrap();
        fs::create_dir_all(ed.join("User/workspaceStorage/ws-1")).unwrap();
        fs::create_dir_all(ed.join("extensions/my-ext")).unwrap();
        fs::create_dir_all(ed.join("projects/demo")).unwrap();

        // Auth/session files to back up and remove
        fs::write(ed.join("Cookies"), "secret-cookie").unwrap();
        fs::write(ed.join("Cookies-journal"), "cookie-j").unwrap();
        fs::write(ed.join("Local Storage/leveldb/000003.ldb"), "ls-token").unwrap();
        fs::write(ed.join("Session Storage/LOG"), "ss-data").unwrap();
        fs::write(ed.join("Partitions/antigravity/Cookies"), "part-cookie").unwrap();
        fs::write(ed.join("Network/Cookies"), "net-cookie").unwrap();
        fs::write(
            ed.join("IndexedDB/https_accounts.google.com_0.indexeddb.leveldb/0001.log"),
            "idb-auth",
        )
        .unwrap();

        // Strictly preserved user artifacts
        fs::write(ed.join("User/settings.json"), r#"{"editor.fontSize":14}"#).unwrap();
        fs::write(ed.join("User/globalStorage/state.vscdb"), "sqlite-user-db").unwrap();
        fs::write(
            ed.join("User/workspaceStorage/ws-1/workspace.json"),
            r#"{"folder":"demo"}"#,
        )
        .unwrap();
        fs::write(
            ed.join("extensions/my-ext/package.json"),
            r#"{"name":"ext"}"#,
        )
        .unwrap();
        fs::write(ed.join("projects/demo/README.md"), "# Demo").unwrap();
        fs::write(
            ed.join("IndexedDB/vscode-webview_ext_demo/state.bin"),
            "keep-ext-idb",
        )
        .unwrap();
    }

    fs::create_dir_all(dot_gemini.join("rules")).unwrap();
    fs::create_dir_all(dot_gemini.join("skills/my-skill")).unwrap();
    fs::create_dir_all(dot_anti.join("extensions")).unwrap();
    fs::write(
        dot_gemini.join("oauth_creds.json"),
        r#"{"access_token":"t1"}"#,
    )
    .unwrap();
    fs::write(dot_gemini.join("GEMINI.md"), "# Keep GEMINI.md").unwrap();
    fs::write(dot_gemini.join("rules/rust.md"), "Keep rules").unwrap();
    fs::write(dot_gemini.join("skills/my-skill/SKILL.md"), "Keep skill").unwrap();
    fs::write(
        dot_anti.join("google_accounts.json"),
        r#"{"email":"a@b.c"}"#,
    )
    .unwrap();
    fs::write(dot_anti.join("mcp.json"), r#"{"mcpServers":{}}"#).unwrap();
    fs::write(dot_anti.join("extensions/ext.json"), "{}").unwrap();

    let res = clean_antigravity_session_in_dirs(
        &[dot_gemini.clone(), dot_anti.clone()],
        &[mac_electron.clone(), win_electron.clone()],
        &backup_root,
    );

    assert!(res.success);
    assert!(res.found_dir);
    assert!(res.locked_targets.is_empty());
    // 7 auth files * 2 Electron dirs + 2 CLI auth files = 16
    assert_eq!(res.files_removed, 16);
    assert!(res.bytes_freed > 0);
    assert!(
        res.preserved_sections
            .iter()
            .any(|s| s == "User/settings.json")
    );
    assert!(
        res.preserved_sections
            .iter()
            .any(|s| s == "User/globalStorage/state.vscdb")
    );
    assert!(res.preserved_sections.iter().any(|s| s == "skills"));

    // Backup exists and contains backed-up auth files
    let bpath = Path::new(res.backup_path.as_ref().expect("backup_path must be set"));
    assert!(bpath.is_dir());
    assert_eq!(
        fs::read_to_string(bpath.join("electron/0/Cookies")).unwrap(),
        "secret-cookie"
    );
    assert_eq!(
        fs::read_to_string(bpath.join("electron/1/Partitions/antigravity/Cookies")).unwrap(),
        "part-cookie"
    );
    assert_eq!(
        fs::read_to_string(bpath.join("cli/.gemini/oauth_creds.json")).unwrap(),
        r#"{"access_token":"t1"}"#
    );

    // Auth/session files were removed from macOS & Windows dirs
    for ed in [&mac_electron, &win_electron] {
        assert!(!ed.join("Cookies").exists());
        assert!(!ed.join("Cookies-journal").exists());
        assert!(!ed.join("Local Storage").exists());
        assert!(!ed.join("Session Storage").exists());
        assert!(!ed.join("Partitions").exists());
        assert!(!ed.join("Network/Cookies").exists());
        assert!(
            !ed.join("IndexedDB/https_accounts.google.com_0.indexeddb.leveldb")
                .exists()
        );

        // User settings, state.vscdb, extensions, projects, and extension webview IDB MUST remain
        assert_eq!(
            fs::read_to_string(ed.join("User/settings.json")).unwrap(),
            r#"{"editor.fontSize":14}"#
        );
        assert_eq!(
            fs::read_to_string(ed.join("User/globalStorage/state.vscdb")).unwrap(),
            "sqlite-user-db"
        );
        assert!(
            ed.join("User/workspaceStorage/ws-1/workspace.json")
                .is_file()
        );
        assert!(ed.join("extensions/my-ext/package.json").is_file());
        assert!(ed.join("projects/demo/README.md").is_file());
        assert!(
            ed.join("IndexedDB/vscode-webview_ext_demo/state.bin")
                .is_file()
        );
    }

    assert!(!dot_gemini.join("oauth_creds.json").exists());
    assert!(!dot_anti.join("google_accounts.json").exists());
    assert!(dot_gemini.join("GEMINI.md").is_file());
    assert!(dot_gemini.join("rules/rust.md").is_file());
    assert!(dot_gemini.join("skills/my-skill/SKILL.md").is_file());
    assert!(dot_anti.join("mcp.json").is_file());
    assert!(dot_anti.join("extensions/ext.json").is_file());

    // Re-running clean_antigravity_auth_cache_in_home when already clean creates no empty backup
    let res2 = clean_antigravity_auth_cache_in_home(home);
    assert!(res2.success);
    assert_eq!(res2.files_removed, 0);
    assert!(res2.backup_path.is_none());
}

#[test]
fn process_matchers_target_antigravity_and_never_kill_vscode_or_windsurf() {
    assert!(is_windows_antigravity_process(
        "Antigravity.exe",
        r"C:\Users\alice\AppData\Local\Programs\Antigravity\Antigravity.exe"
    ));
    assert!(is_windows_antigravity_process(
        "language_server_windows_x64.exe",
        r"C:\Users\alice\.gemini\antigravity\bin\language_server_windows_x64.exe"
    ));
    assert!(!is_windows_antigravity_process(
        "Code.exe",
        r"C:\Program Files\Microsoft VS Code\Code.exe"
    ));
    assert!(!is_windows_antigravity_process(
        "language_server_windows_x64.exe",
        r"C:\Program Files\Windsurf\resources\app\language_server_windows_x64.exe"
    ));

    assert!(is_macos_antigravity_process(
        "/Applications/Antigravity.app/Contents/MacOS/Antigravity --no-sandbox"
    ));
    assert!(is_macos_antigravity_process(
        "/Users/alice/.gemini/antigravity/bin/language_server_macos_arm --lsp"
    ));
    assert!(!is_macos_antigravity_process(
        "/Applications/Visual Studio Code.app/Contents/MacOS/Electron"
    ));
    assert!(!is_macos_antigravity_process(
        "/Applications/Windsurf.app/Contents/Resources/app/language_server_macos_arm"
    ));

    assert!(is_linux_antigravity_process("/opt/Antigravity/antigravity"));
    assert!(!is_linux_antigravity_process("/usr/share/code/code"));
}

#[test]
fn preserves_rules_mcp_settings_vscdb_and_detects_locks_including_symlinks() {
    let tmp = tempfile::tempdir().unwrap();
    let home = tmp.path();
    let ag_sub = home.join(".gemini/antigravity");
    let cfg_ag = home.join(".config/antigravity");
    fs::create_dir_all(ag_sub.join("skills/s1")).unwrap();
    fs::create_dir_all(cfg_ag.join("User/globalStorage")).unwrap();

    assert!(is_antigravity_preserved(&ag_sub.join(".rules")));
    assert!(is_antigravity_preserved(&ag_sub.join("mcp_config.json")));
    assert!(is_antigravity_preserved(&ag_sub.join("mcp.json")));
    assert!(is_antigravity_preserved(&cfg_ag.join("User/settings.json")));
    assert!(is_antigravity_preserved(
        &cfg_ag.join("User/globalStorage/state.vscdb")
    ));

    fs::write(ag_sub.join("region_cache.json"), r#"{"country":"RU"}"#).unwrap();
    fs::write(cfg_ag.join("Local State"), r#"{"variations_country":"ru"}"#).unwrap();
    fs::write(cfg_ag.join("SingletonCookie"), "12345").unwrap();
    #[cfg(unix)]
    std::os::unix::fs::symlink("MacBook.local-99999", cfg_ag.join("SingletonLock")).unwrap();
    #[cfg(not(unix))]
    fs::write(cfg_ag.join("SingletonLock"), "99999").unwrap();

    let (cli, el) = resolve_antigravity_scan_dirs_in_home(home, None, None);
    let scan = scan_antigravity_locks_and_caches_in_dirs(&cli, &el);
    assert!(
        scan.locks.iter().any(|l| l.contains("SingletonLock")),
        "{:?}",
        scan.locks
    );
    assert!(
        scan.locks.iter().any(|l| l.contains("SingletonCookie")),
        "{:?}",
        scan.locks
    );
    assert!(
        scan.region_caches
            .iter()
            .any(|c| c.contains("region_cache.json")),
        "{:?}",
        scan.region_caches
    );
    assert!(
        scan.region_caches.iter().any(|c| c.contains("Local State")),
        "{:?}",
        scan.region_caches
    );
}
