//! Startup Proof e2e: a simulated Zastava timeline plus a simulated process table must produce
//! the right per-app verdicts, with the exact JSON contract the UI consumes.

use std::path::Path;

use zastava_lib::commands::startup_proof::{StartupVerdict, build_startup_proof};
use zastava_lib::cowork_guard::proc_start::earliest_per_app;
use zastava_lib::diagnostics::StartupTimeline;

const MAC: &str = "/Applications";

fn mac(app: &str, exe: &str) -> String {
    format!("{MAC}/{app}.app/Contents/MacOS/{exe}")
}

fn helper(app: &str, name: &str) -> String {
    format!("{MAC}/{app}.app/Contents/Frameworks/{name}.app/Contents/MacOS/{name}")
}

fn verdicts(v: &serde_json::Value) -> Vec<(String, String)> {
    v["apps"]
        .as_array()
        .expect("apps")
        .iter()
        .map(|a| {
            (
                a["name"].as_str().unwrap().to_string(),
                a["verdict"].as_str().unwrap().to_string(),
            )
        })
        .collect()
}

#[test]
fn login_item_boot_protection_precedes_ai_apps() {
    // Zastava (login item) started at t=100_000, proxy bound +80ms, protection on +400ms.
    let timeline = StartupTimeline {
        process_started_ms: 100_000,
        proxy_bound_ms: Some(100_080),
        protection_on_ms: Some(100_400),
    };
    let samples = vec![
        (mac("ChatGPT", "ChatGPT"), 101_500),
        (helper("ChatGPT", "ChatGPT Helper"), 90_000), // helper is ignored
        (mac("Claude", "Claude"), 99_000),             // started before protection
        (helper("Claude", "Claude Helper (Renderer)"), 120_000),
        (mac("Cursor", "Cursor"), 100_400), // exactly at protection_on => after
        ("/usr/bin/ssh".to_string(), 1),
    ];
    let apps = earliest_per_app(samples);
    let proof = build_startup_proof(&timeline, &apps, Some(Path::new("/l/autostart.log")));
    let json = serde_json::to_value(&proof).unwrap();

    assert_eq!(json["protection_delay_ms"], 400);
    assert_eq!(json["log_path"], "/l/autostart.log");
    assert_eq!(
        verdicts(&json),
        vec![
            ("ChatGPT".to_string(), "after_protection".to_string()),
            ("Claude".to_string(), "before_protection".to_string()),
            ("Cursor".to_string(), "after_protection".to_string()),
        ]
    );
}

#[test]
fn zastava_restart_does_not_flip_verdicts_of_long_running_apps() {
    // Claude has been running since t=1_000. Zastava is restarted at t=500_000.
    let timeline = StartupTimeline {
        process_started_ms: 500_000,
        proxy_bound_ms: Some(500_050),
        protection_on_ms: Some(500_300),
    };
    let apps = earliest_per_app(vec![
        (mac("Claude", "Claude"), 1_000),
        (mac("Antigravity", "Antigravity"), 500_100), // between Zastava start and protection
        (mac("ChatGPT", "ChatGPT"), 600_000),
    ]);
    let proof = build_startup_proof(&timeline, &apps, None);
    let by_name = |n: &str| proof.apps.iter().find(|a| a.name == n).unwrap().verdict;
    assert_eq!(by_name("Claude"), StartupVerdict::BeforeProtection);
    assert_eq!(by_name("Antigravity"), StartupVerdict::BeforeProtection);
    assert_eq!(by_name("ChatGPT"), StartupVerdict::AfterProtection);
}

#[test]
fn windows_electron_children_use_earliest_start_and_cli_is_ignored() {
    let timeline = StartupTimeline {
        process_started_ms: 10_000,
        proxy_bound_ms: Some(10_020),
        protection_on_ms: Some(10_200),
    };
    let apps = earliest_per_app(vec![
        (
            r"C:\Program Files\WindowsApps\Claude_1\app\claude.exe".to_string(),
            12_000,
        ),
        (
            r"C:\Program Files\WindowsApps\Claude_1\app\claude.exe".to_string(),
            11_000,
        ), // main
        (r"C:\Users\u\.local\bin\claude.exe".to_string(), 1_000), // Claude Code CLI: ignored
        (
            r"C:\Users\u\AppData\Local\Programs\cursor\Cursor.exe".to_string(),
            9_000,
        ),
    ]);
    let proof = build_startup_proof(&timeline, &apps, None);
    let json = serde_json::to_value(&proof).unwrap();
    assert_eq!(
        verdicts(&json),
        vec![
            ("Claude".to_string(), "after_protection".to_string()),
            ("Cursor".to_string(), "before_protection".to_string()),
        ]
    );
    assert_eq!(json["apps"][0]["started_at_ms"], 11_000);
}

#[test]
fn protection_failed_means_unknown_everywhere() {
    let timeline = StartupTimeline {
        process_started_ms: 10_000,
        proxy_bound_ms: Some(10_020),
        protection_on_ms: None,
    };
    let apps = earliest_per_app(vec![(mac("Claude", "Claude"), 20_000)]);
    let json = serde_json::to_value(build_startup_proof(&timeline, &apps, None)).unwrap();
    assert!(json["protection_on_ms"].is_null() && json["protection_delay_ms"].is_null());
    assert_eq!(
        verdicts(&json),
        vec![("Claude".to_string(), "unknown".to_string())]
    );
}
