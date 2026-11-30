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
            "/Users/a/Applications/Claude.app/Contents/MacOS/Claude",
            "Claude",
        ),
    ] {
        assert_eq!(classify_ai_main_image(path), Some(want), "{path}");
    }
    for helper in [
        "/Applications/Claude.app/Contents/Frameworks/Claude Helper (Renderer).app/Contents/MacOS/Claude Helper (Renderer)",
        "/Applications/Cursor.app/Contents/Frameworks/Cursor Helper (GPU).app/Contents/MacOS/Cursor Helper (GPU)",
        "/Applications/Claude.app/Contents/Frameworks/Squirrel.framework/Resources/ShipIt",
        "/Applications/ChatGPT.app/Contents/Helpers/ChatGPT Helper",
        "/usr/local/bin/claude",
        "/Applications/Other.app/Contents/MacOS/Claude",
        "Claude",
        "",
    ] {
        assert_eq!(classify_ai_main_image(helper), None, "{helper}");
    }
}

#[test]
fn classifies_windows_exe_and_excludes_cli_dirs() {
    assert_eq!(classify_ai_main_image("claude.exe"), Some("Claude"));
    assert_eq!(classify_ai_main_image("Cursor.EXE"), Some("Cursor"));
    assert_eq!(
        classify_ai_main_image(r"C:\Program Files\WindowsApps\Claude_1.0\app\claude.exe"),
        Some("Claude")
    );
    assert_eq!(
        classify_ai_main_image(r"C:\Users\a\AppData\Local\Programs\cursor\Cursor.exe"),
        Some("Cursor")
    );
    assert_eq!(
        classify_ai_main_image(r"C:\Users\a\.local\bin\claude.exe"),
        None
    );
    assert_eq!(
        classify_ai_main_image(r"C:\Users\a\AppData\Roaming\npm\claude.exe"),
        None
    );
    assert_eq!(classify_ai_main_image("chrome.exe"), None);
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
