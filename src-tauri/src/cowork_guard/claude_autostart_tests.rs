use std::collections::HashMap;
use std::sync::Mutex;
use std::time::Instant;

use super::*;

struct MockClaudeBackend {
    platform: &'static str,
    macos_installed: bool,
    has_appdata_dir: Mutex<bool>,
    msix_states: Mutex<HashMap<String, Option<u32>>>,
    run_entries: Mutex<Vec<WindowsRunEntry>>,
    writes: Mutex<Vec<String>>,
}

impl MockClaudeBackend {
    fn windows() -> Self {
        Self {
            platform: "windows",
            macos_installed: false,
            has_appdata_dir: Mutex::new(false),
            msix_states: Mutex::new(HashMap::new()),
            run_entries: Mutex::new(Vec::new()),
            writes: Mutex::new(Vec::new()),
        }
    }

    fn macos(installed: bool) -> Self {
        Self {
            platform: "macos",
            macos_installed: installed,
            has_appdata_dir: Mutex::new(false),
            msix_states: Mutex::new(HashMap::new()),
            run_entries: Mutex::new(Vec::new()),
            writes: Mutex::new(Vec::new()),
        }
    }
}

impl ClaudeOsBackend for MockClaudeBackend {
    fn platform(&self) -> &'static str {
        self.platform
    }

    fn probe_windows(&self, startup_proof: Option<String>) -> WindowsClaudeProbe {
        let msix = self
            .msix_states
            .lock()
            .unwrap()
            .iter()
            .map(|(k, v)| WindowsMsixStartupEntry {
                package_family_name: k.clone(),
                state: *v,
            })
            .collect();
        WindowsClaudeProbe {
            has_claude_appdata_dir: *self.has_appdata_dir.lock().unwrap(),
            msix_entries: msix,
            run_entries: self.run_entries.lock().unwrap().clone(),
            startup_proof,
        }
    }

    fn set_msix_state(&self, package_family_name: &str, state: u32) -> Result<(), String> {
        self.writes
            .lock()
            .unwrap()
            .push(format!("msix:{package_family_name}={state}"));
        self.msix_states
            .lock()
            .unwrap()
            .insert(package_family_name.to_string(), Some(state));
        Ok(())
    }

    fn delete_run_value(&self, name: &str) -> Result<(), String> {
        self.writes.lock().unwrap().push(format!("del_run:{name}"));
        self.run_entries.lock().unwrap().retain(|e| e.name != name);
        Ok(())
    }

    fn set_run_value(&self, name: &str, value: &str, is_expand_sz: bool) -> Result<(), String> {
        self.writes
            .lock()
            .unwrap()
            .push(format!("set_run:{name}={value} (expand={is_expand_sz})"));
        self.run_entries.lock().unwrap().push(WindowsRunEntry {
            name: name.to_string(),
            value: value.to_string(),
            is_expand_sz,
            startup_approved_bytes: None,
        });
        Ok(())
    }

    fn query_macos_installed(&self) -> bool {
        self.macos_installed
    }
}

#[test]
fn parses_msix_startup_states_0_to_4() {
    assert_eq!(parse_msix_startup_state(0), (Some(false), false));
    assert_eq!(parse_msix_startup_state(1), (Some(false), false));
    assert_eq!(parse_msix_startup_state(2), (Some(true), false));
    assert_eq!(parse_msix_startup_state(3), (Some(false), true));
    assert_eq!(parse_msix_startup_state(4), (Some(true), true));
    assert_eq!(parse_msix_startup_state(99), (None, false));
}

#[test]
fn parses_startup_approved_run_even_and_odd_first_bytes() {
    assert!(parse_startup_approved_enabled(None));
    assert!(parse_startup_approved_enabled(Some(&[])));
    // 0x02 = enabled in Windows Task Manager / StartupApproved
    assert!(parse_startup_approved_enabled(Some(&[
        0x02, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00
    ])));
    // 0x06 = also even -> enabled
    assert!(parse_startup_approved_enabled(Some(&[
        0x06, 0x00, 0x00, 0x00
    ])));
    // 0x03 = disabled by user (odd first byte)
    assert!(!parse_startup_approved_enabled(Some(&[
        0x03, 0x00, 0x00, 0x00, 0x80, 0x11, 0x22, 0x33, 0x44, 0x55, 0xd8, 0x01
    ])));
    // 0x01 / 0x05 = odd -> disabled
    assert!(!parse_startup_approved_enabled(Some(&[0x01, 0x00])));
    assert!(!parse_startup_approved_enabled(Some(&[0x05, 0x00])));
}

#[test]
fn identifies_claude_msix_packages_and_run_entries_without_false_positives() {
    assert!(is_claude_msix_package_name("Claude_pzs8sxrjxfjjc"));
    assert!(is_claude_msix_package_name("claude_abc123"));
    assert!(!is_claude_msix_package_name(
        "Microsoft.WindowsTerminal_8wekyb3d8bbwe"
    ));

    assert!(is_claude_run_entry(
        "Claude",
        r#""C:\Users\Alice\AppData\Local\AnthropicClaude\Claude.exe" --startup"#
    ));
    assert!(is_claude_run_entry(
        "com.anthropic.claudefordesktop",
        r#"C:\Program Files\Claude\Claude.exe"#
    ));
    assert!(!is_claude_run_entry(
        "Zastava",
        r#""C:\Program Files\Zastava\zastava.exe" --minimized"#
    ));
    assert!(!is_claude_run_entry(
        "ClaudeCodeHelper",
        r#"C:\Users\Alice\.claude\claude.exe"#
    ));
}

#[test]
fn evaluates_windows_msix_and_classic_run_branches() {
    // 1. Not installed -> zero noise
    let not_installed = evaluate_windows_probe(&WindowsClaudeProbe::default());
    assert!(!not_installed.installed);
    assert_eq!(not_installed.enabled, None);
    assert!(!not_installed.can_disable_one_click);
    assert_eq!(not_installed.source, None);

    // 2. MSIX State = 2 (Enabled)
    let msix_enabled = evaluate_windows_probe(&WindowsClaudeProbe {
        has_claude_appdata_dir: true,
        msix_entries: vec![WindowsMsixStartupEntry {
            package_family_name: "Claude_pzs8sxrjxfjjc".to_string(),
            state: Some(2),
        }],
        run_entries: Vec::new(),
        startup_proof: Some("before_protection".to_string()),
    });
    assert!(msix_enabled.installed);
    assert_eq!(msix_enabled.enabled, Some(true));
    assert!(!msix_enabled.policy_locked);
    assert!(msix_enabled.can_disable_one_click);
    assert_eq!(msix_enabled.source.as_deref(), Some("msix_startup"));
    assert_eq!(
        msix_enabled.startup_proof.as_deref(),
        Some("before_protection")
    );

    // 3. MSIX State = 4 (EnabledByPolicy)
    let msix_policy = evaluate_windows_probe(&WindowsClaudeProbe {
        has_claude_appdata_dir: true,
        msix_entries: vec![WindowsMsixStartupEntry {
            package_family_name: "Claude_pzs8sxrjxfjjc".to_string(),
            state: Some(4),
        }],
        run_entries: Vec::new(),
        startup_proof: None,
    });
    assert!(msix_policy.installed);
    assert_eq!(msix_policy.enabled, Some(true));
    assert!(msix_policy.policy_locked);
    assert!(!msix_policy.can_disable_one_click);

    // 4. Classic Run enabled vs disabled via StartupApproved\Run
    let classic_enabled = evaluate_windows_probe(&WindowsClaudeProbe {
        has_claude_appdata_dir: false,
        msix_entries: Vec::new(),
        run_entries: vec![WindowsRunEntry {
            name: "Claude".to_string(),
            value: r#""C:\Users\Alice\AppData\Local\AnthropicClaude\Claude.exe""#.to_string(),
            is_expand_sz: false,
            startup_approved_bytes: Some(vec![0x02, 0x00, 0x00, 0x00]),
        }],
        startup_proof: None,
    });
    assert!(classic_enabled.installed);
    assert_eq!(classic_enabled.enabled, Some(true));
    assert!(classic_enabled.can_disable_one_click);
    assert_eq!(classic_enabled.source.as_deref(), Some("hkcu_run"));

    let classic_disabled = evaluate_windows_probe(&WindowsClaudeProbe {
        has_claude_appdata_dir: false,
        msix_entries: Vec::new(),
        run_entries: vec![WindowsRunEntry {
            name: "Claude".to_string(),
            value: r#""C:\Users\Alice\AppData\Local\AnthropicClaude\Claude.exe""#.to_string(),
            is_expand_sz: false,
            startup_approved_bytes: Some(vec![0x03, 0x00, 0x00, 0x00]),
        }],
        startup_proof: None,
    });
    assert!(classic_disabled.installed);
    assert_eq!(classic_disabled.enabled, Some(false));
    assert!(!classic_disabled.can_disable_one_click);
}

#[test]
fn disable_and_rollback_windows_entries_roundtrip_and_respect_policy_lock() {
    let dir = tempfile::tempdir().unwrap();
    let backend = MockClaudeBackend::windows();
    *backend.has_appdata_dir.lock().unwrap() = true;
    backend
        .msix_states
        .lock()
        .unwrap()
        .insert("Claude_pzs8sxrjxfjjc".to_string(), Some(2));
    backend.run_entries.lock().unwrap().push(WindowsRunEntry {
        name: "Claude".to_string(),
        value: r#""%LOCALAPPDATA%\AnthropicClaude\Claude.exe" --startup"#.to_string(),
        is_expand_sz: true,
        startup_approved_bytes: None,
    });

    let disabled = disable_claude_autostart_in_dir(&backend, Some(dir.path()), None).unwrap();
    assert_eq!(disabled.enabled, Some(false));
    assert!(!disabled.can_disable_one_click);
    assert!(dir.path().join(CLAUDE_AUTOSTART_ROLLBACK_FILE).is_file());
    assert_eq!(
        *backend
            .msix_states
            .lock()
            .unwrap()
            .get("Claude_pzs8sxrjxfjjc")
            .unwrap(),
        Some(1)
    );
    assert!(backend.run_entries.lock().unwrap().is_empty());

    let restored = restore_claude_autostart_in_dir(&backend, dir.path(), None).unwrap();
    assert_eq!(restored.enabled, Some(true));
    assert!(restored.can_disable_one_click);
    assert!(!dir.path().join(CLAUDE_AUTOSTART_ROLLBACK_FILE).exists());
    assert_eq!(
        *backend
            .msix_states
            .lock()
            .unwrap()
            .get("Claude_pzs8sxrjxfjjc")
            .unwrap(),
        Some(2)
    );
    let runs = backend.run_entries.lock().unwrap();
    assert_eq!(runs.len(), 1);
    assert!(runs[0].is_expand_sz);

    // State == 4 (EnabledByPolicy) must NOT mutate Registry and must return clear policy error.
    let policy_backend = MockClaudeBackend::windows();
    policy_backend
        .msix_states
        .lock()
        .unwrap()
        .insert("Claude_pzs8sxrjxfjjc".to_string(), Some(4));
    let err = disable_claude_autostart_in_dir(&policy_backend, Some(dir.path()), None).unwrap_err();
    assert!(
        err.contains("EnabledByPolicy") || err.contains("политик"),
        "{err}"
    );
    assert!(policy_backend.writes.lock().unwrap().is_empty());
    assert!(!dir.path().join(CLAUDE_AUTOSTART_ROLLBACK_FILE).exists());
}

#[test]
fn dry_run_skips_os_mutations_and_rollback() {
    crate::sysproxy::force_os_dry_run();
    let dir = tempfile::tempdir().unwrap();

    let status = get_claude_autostart_status();
    assert!(!status.installed);
    assert!(!status.can_disable_one_click);

    let disabled = disable_claude_autostart(Some(dir.path())).unwrap();
    assert!(!disabled.installed);
    assert!(!dir.path().join(CLAUDE_AUTOSTART_ROLLBACK_FILE).exists());

    let restored = restore_claude_autostart(dir.path()).unwrap();
    assert!(!restored.installed);
    assert!(open_os_login_items_settings().is_ok());
}

#[test]
fn macos_probe_is_fast_and_never_calls_sfltool_or_osascript() {
    let dir = tempfile::tempdir().unwrap();
    let sys_missing = dir.path().join("Applications-sys").join("Claude.app");
    assert!(!query_macos_installed_in(
        &sys_missing,
        Some(&dir.path().join("nonexistent"))
    ));

    let app_dir = dir.path().join("Applications").join("Claude.app");
    std::fs::create_dir_all(&app_dir).unwrap();
    assert!(query_macos_installed_in(&sys_missing, Some(dir.path())));

    let data_dir = dir
        .path()
        .join("Library")
        .join("Application Support")
        .join("Claude");
    std::fs::remove_dir_all(&app_dir).unwrap();
    std::fs::create_dir_all(&data_dir).unwrap();
    assert!(query_macos_installed_in(&sys_missing, Some(dir.path())));

    let t0 = Instant::now();
    let st = query_status_with(
        &MockClaudeBackend::macos(true),
        compute_claude_startup_proof(Some(900), Some(1_000)),
    );
    assert!(t0.elapsed().as_millis() < 5, "elapsed: {:?}", t0.elapsed());
    assert!(st.installed);
    assert_eq!(st.platform, "macos");
    assert_eq!(st.enabled, None);
    assert_eq!(st.source.as_deref(), Some("macos_login_items"));
    assert_eq!(st.startup_proof.as_deref(), Some("before_protection"));
    assert!(!st.can_disable_one_click);

    let src = concat!(
        include_str!("claude_autostart.rs"),
        include_str!("claude_autostart_backend.rs")
    );
    let code_only: String = src
        .lines()
        .filter(|l| !l.trim_start().starts_with("//"))
        .collect::<Vec<_>>()
        .join("\n");
    assert!(!code_only.contains("sfltool"), "must never invoke sfltool");
    assert!(
        !code_only.contains("osascript"),
        "must never invoke osascript"
    );
}
