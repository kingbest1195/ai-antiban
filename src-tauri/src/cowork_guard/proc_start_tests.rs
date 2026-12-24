use super::*;

#[test]
fn tv_to_epoch_ms_combines_seconds_and_microseconds() {
    assert_eq!(
        tv_to_epoch_ms(1_700_000_000, 250_999),
        Some(1_700_000_000_250)
    );
    assert_eq!(tv_to_epoch_ms(0, 500), None);
    assert_eq!(tv_to_epoch_ms(u64::MAX, 0), None);
}

#[test]
fn filetime_converts_to_unix_epoch_ms() {
    // 2023-11-14T22:13:20Z == 1_700_000_000 s => ticks = (s + 11644473600) * 10^7.
    let ticks: u64 = (1_700_000_000 + 11_644_473_600) * 10_000_000;
    let (low, high) = (ticks as u32, (ticks >> 32) as u32);
    assert_eq!(filetime_to_epoch_ms(low, high), Some(1_700_000_000_000));
    assert_eq!(filetime_to_epoch_ms(0, 0), None);
    assert_eq!(filetime_to_epoch_ms(1, 0), None, "pre-1970 is rejected");
}

#[test]
fn classifies_only_main_processes_on_macos() {
    for (path, want) in [
        (
            "/Applications/ChatGPT.app/Contents/MacOS/ChatGPT",
            "ChatGPT",
        ),
        ("/Applications/Claude.app/Contents/MacOS/Claude", "Claude"),
        ("/Applications/Cursor.app/Contents/MacOS/Cursor", "Cursor"),
        (
            "/Applications/Antigravity.app/Contents/MacOS/Antigravity",
            "Antigravity",
        ),
        (
            "/Applications/Antigravity.app/Contents/MacOS/Electron",
            "Antigravity",
        ),
        ("/Applications/Codex.app/Contents/MacOS/Codex", "Codex"),
        (
            "/Users/a/Applications/Codex.app/Contents/MacOS/Electron",
            "Codex",
        ),
        (
            "/Users/a/Applications/Claude.app/Contents/MacOS/Claude",
            "Claude",
        ),
        (
            "/Applications/Visual Studio Code.app/Contents/MacOS/Electron",
            "VSCode",
        ),
        (
            "/Users/a/Applications/Visual Studio Code.app/Contents/MacOS/Electron",
            "VSCode",
        ),
    ] {
        assert_eq!(classify_ai_main_image(path), Some(want), "{path}");
    }
    for helper in [
        "/Applications/Claude.app/Contents/Frameworks/Claude Helper (Renderer).app/Contents/MacOS/Claude Helper (Renderer)",
        "/Applications/Cursor.app/Contents/Frameworks/Cursor Helper (GPU).app/Contents/MacOS/Cursor Helper (GPU)",
        "/Applications/Claude.app/Contents/Frameworks/Squirrel.framework/Resources/ShipIt",
        "/Applications/ChatGPT.app/Contents/Helpers/ChatGPT Helper",
        "/Applications/Visual Studio Code.app/Contents/Frameworks/Code Helper (Renderer).app/Contents/MacOS/Code Helper (Renderer)",
        "/Applications/Visual Studio Code.app/Contents/Frameworks/Code Helper (GPU).app/Contents/MacOS/Code Helper (GPU)",
        "/Applications/Visual Studio Code.app/Contents/Frameworks/Code Helper (Plugin).app/Contents/MacOS/Code Helper (Plugin)",
        "/Applications/Visual Studio Code.app/Contents/Frameworks/Code Helper.app/Contents/MacOS/Code Helper",
        "/Applications/Visual Studio Code.app/Contents/Frameworks/Electron Framework.framework/Helpers/chrome_crashpad_handler",
        "/Applications/Visual Studio Code.app/Contents/Resources/app/bin/code",
        "/Applications/Codex.app/Contents/Frameworks/Codex Helper.app/Contents/MacOS/Codex Helper",
        "/Applications/Codex.app/Contents/Helpers/Codex",
        "/Applications/Other.app/Contents/MacOS/Electron",
        "/usr/local/bin/claude",
        "/usr/local/bin/codex",
        "/Applications/Other.app/Contents/MacOS/Claude",
        "Claude",
        "Codex",
        "",
    ] {
        assert_eq!(classify_ai_main_image(helper), None, "{helper}");
    }
}

#[test]
fn classifies_windows_exe_and_excludes_cli_dirs() {
    assert_eq!(classify_ai_main_image("claude.exe"), Some("Claude"));
    assert_eq!(classify_ai_main_image("Cursor.EXE"), Some("Cursor"));
    assert_eq!(classify_ai_main_image("Code.exe"), Some("VSCode"));
    assert_eq!(
        classify_ai_main_image(r"C:\Program Files\WindowsApps\Claude_1.0\app\claude.exe"),
        Some("Claude")
    );
    assert_eq!(
        classify_ai_main_image(r"C:\Users\a\AppData\Local\Programs\cursor\Cursor.exe"),
        Some("Cursor")
    );
    assert_eq!(
        classify_ai_main_image(r"C:\Users\a\AppData\Local\Programs\Microsoft VS Code\Code.exe"),
        Some("VSCode")
    );
    assert_eq!(
        classify_ai_main_image(r"C:\Program Files\Microsoft VS Code\Code.exe"),
        Some("VSCode")
    );
    assert_eq!(
        classify_ai_main_image(r"C:\Program Files (x86)\Microsoft VS Code\Code.exe"),
        Some("VSCode")
    );
    assert_eq!(
        classify_ai_main_image(r"C:\Users\a\.local\bin\claude.exe"),
        None
    );
    assert_eq!(
        classify_ai_main_image(r"C:\Users\a\AppData\Roaming\npm\claude.exe"),
        None
    );
    assert_eq!(
        classify_ai_main_image(r"C:\Users\a\node_modules\.bin\code.exe"),
        None
    );
    assert_eq!(
        classify_ai_main_image(r"C:\Program Files\WindowsApps\OpenAI.Codex_1.0\app\Codex.exe"),
        Some("Codex")
    );
    assert_eq!(
        classify_ai_main_image(r"C:\Users\a\AppData\Local\Programs\Codex\Codex.exe"),
        Some("Codex")
    );
    assert_eq!(classify_ai_main_image("codex.exe"), None);
    assert_eq!(
        classify_ai_main_image(r"C:\Users\a\.codex\bin\Codex.exe"),
        None
    );
    assert_eq!(classify_ai_main_image("chrome.exe"), None);
}

#[test]
fn windows_vscode_filters_electron_child_workers_and_picks_earliest_filetime() {
    let main_exe = r"C:\Users\a\AppData\Local\Programs\Microsoft VS Code\Code.exe".to_string();
    assert!(is_electron_child_cmdline(
        r#""C:\Program Files\Microsoft VS Code\Code.exe" --type=renderer --lang=en-US"#
    ));
    assert!(is_electron_child_cmdline(
        r#""C:\Program Files\Microsoft VS Code\Code.exe" --type=extensionHost --ms-enable-electron-run-as-node"#
    ));
    assert!(is_electron_child_cmdline(
        r#""C:\Program Files\Microsoft VS Code\Code.exe" --ms-enable-electron-run-as-node /path/to/worker.js"#
    ));
    assert!(!is_electron_child_cmdline(
        r#""C:\Program Files\Microsoft VS Code\Code.exe" --folder-uri file:///c:/work"#
    ));

    let t_child_earlier = filetime_to_epoch_ms(0, 0x01DA_0000).unwrap();
    let t_main = filetime_to_epoch_ms(1_000_000, 0x01DA_0001).unwrap();
    let t_second_window = filetime_to_epoch_ms(2_000_000, 0x01DA_0002).unwrap();

    let starts = earliest_windows_per_app([
        (
            main_exe.clone(),
            Some(format!(r#""{main_exe}" --type=crashpad-handler"#)),
            t_child_earlier,
        ),
        (
            main_exe.clone(),
            Some(format!(r#""{main_exe}" --type=extensionHost"#)),
            t_child_earlier,
        ),
        (
            main_exe.clone(),
            Some(format!(
                r#""{main_exe}" --ms-enable-electron-run-as-node worker.js"#
            )),
            t_child_earlier,
        ),
        (
            main_exe.clone(),
            Some(format!(r#""{main_exe}" "C:\proj2""#)),
            t_second_window,
        ),
        (
            main_exe.clone(),
            Some(format!(r#""{main_exe}" "C:\proj1""#)),
            t_main,
        ),
    ]);
    assert_eq!(
        starts,
        vec![AiAppStart {
            name: "VSCode",
            started_at_ms: t_main,
        }]
    );
}

#[test]
fn windows_parent_pid_tree_separates_main_process_from_electron_helpers() {
    let vscode = r"C:\Users\a\AppData\Local\Programs\Microsoft VS Code\Code.exe".to_string();
    let claude = r"C:\Program Files\WindowsApps\Claude_1.0\app\claude.exe".to_string();
    let claude_cli = r"C:\Users\a\.local\bin\claude.exe".to_string();
    let cursor = r"C:\Users\a\AppData\Local\Programs\cursor\Cursor.exe".to_string();
    let chatgpt = r"C:\Program Files\WindowsApps\OpenAI.ChatGPT\app\ChatGPT.exe".to_string();
    let antigravity = r"C:\Users\a\AppData\Local\Programs\Antigravity\Antigravity.exe".to_string();

    let tree = classify_windows_process_tree([
        // explorer.exe (50) -> VSCode main (100) -> renderer (101), gpu (102), extHost (103) -> worker (104)
        (50, 4, r"C:\Windows\explorer.exe".to_string()),
        (100, 50, vscode.clone()),
        (101, 100, vscode.clone()),
        (102, 100, vscode.clone()),
        (103, 100, vscode.clone()),
        (104, 103, vscode.clone()),
        // Second independent main VSCode window launched by explorer (150)
        (150, 50, vscode.clone()),
        // Claude Desktop main (200) -> renderer (201); plus Claude Code CLI in .local/bin (250)
        (200, 50, claude.clone()),
        (201, 200, claude.clone()),
        (250, 103, claude_cli),
        // Cursor main (300) spawned from unrelated shell (99) -> gpu (301)
        (300, 99, cursor.clone()),
        (301, 300, cursor.clone()),
        // ChatGPT main (400) and Antigravity main (500) -> renderer (501)
        (400, 50, chatgpt.clone()),
        (500, 50, antigravity.clone()),
        (501, 500, antigravity.clone()),
    ]);

    let is_main = |pid: u32| tree.iter().find(|m| m.pid == pid).map(|m| m.is_main);
    assert_eq!(is_main(50), None);
    assert_eq!(is_main(250), None, "CLI path must be excluded");
    assert_eq!(is_main(100), Some(true));
    assert_eq!(is_main(150), Some(true));
    assert_eq!(is_main(101), Some(false), "renderer child");
    assert_eq!(is_main(102), Some(false), "gpu child");
    assert_eq!(is_main(103), Some(false), "extensionHost child");
    assert_eq!(is_main(104), Some(false), "nested worker child");
    assert_eq!(is_main(200), Some(true));
    assert_eq!(is_main(201), Some(false));
    assert_eq!(is_main(300), Some(true));
    assert_eq!(is_main(301), Some(false));
    assert_eq!(is_main(400), Some(true));
    assert_eq!(is_main(500), Some(true));
    assert_eq!(is_main(501), Some(false));

    // Even if a helper somehow reports an earlier timestamp, only main processes count.
    let starts = earliest_windows_tree_per_app([
        (101, 100, vscode.clone(), 1_000),
        (103, 100, vscode.clone(), 1_100),
        (100, 50, vscode.clone(), 2_500),
        (150, 50, vscode, 3_500),
        (201, 200, claude.clone(), 500),
        (200, 50, claude, 4_000),
    ]);
    assert_eq!(
        starts,
        vec![
            AiAppStart {
                name: "Claude",
                started_at_ms: 4_000,
            },
            AiAppStart {
                name: "VSCode",
                started_at_ms: 2_500,
            },
        ]
    );
}

#[test]
fn earliest_start_per_app_wins_and_order_is_canonical() {
    let out = earliest_per_app([
        (r"C:\x\claude.exe".to_string(), 9_000),
        (r"C:\x\claude.exe".to_string(), 5_000), // main process started first
        (r"C:\x\claude.exe".to_string(), 7_000),
        ("/Applications/ChatGPT.app/Contents/MacOS/ChatGPT".to_string(), 3_000),
        ("/Applications/Cursor.app/Contents/Frameworks/Cursor Helper.app/Contents/MacOS/Cursor Helper".to_string(), 1),
        ("notepad.exe".to_string(), 2),
    ]);
    assert_eq!(
        out,
        vec![
            AiAppStart {
                name: "ChatGPT",
                started_at_ms: 3_000
            },
            AiAppStart {
                name: "Claude",
                started_at_ms: 5_000
            },
        ]
    );
}

#[test]
fn enrich_fills_running_apps_only() {
    let mk = |name: &str, kind: &str, running: bool| crate::cowork_guard::DetectedAiProcess {
        name: name.to_string(),
        kind: kind.to_string(),
        running,
        detail: String::new(),
        started_at_ms: None,
    };
    let mut detected = vec![
        mk("Claude Desktop", "app", true),
        mk("Cursor IDE", "app", false),
        mk("Claude Desktop Updater (ShipIt)", "helper", true),
        mk("ChatGPT Desktop", "app", true),
    ];
    let starts = [
        AiAppStart {
            name: "Claude",
            started_at_ms: 42,
        },
        AiAppStart {
            name: "Cursor",
            started_at_ms: 43,
        },
    ];
    enrich_started_at(&mut detected, &starts);
    assert_eq!(detected[0].started_at_ms, Some(42));
    assert_eq!(detected[1].started_at_ms, None);
    assert_eq!(detected[2].started_at_ms, None);
    assert_eq!(detected[3].started_at_ms, None);
}

#[cfg(target_os = "macos")]
#[test]
fn own_process_start_is_recent_and_before_now() {
    let started = current_process_start_ms().expect("own start time");
    let now = crate::diagnostics::now_epoch_ms();
    assert!(started <= now, "start {started} > now {now}");
    assert!(
        now - started < 24 * 3600 * 1000,
        "test process older than a day?"
    );
}
