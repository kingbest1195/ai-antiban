use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use super::env_apply::apply_in;
use super::journal::{EnvBackend, load_journal_or_default};
use super::rollback::rollback_in;
use super::verify::{
    compute_verification_status, detect_claude_desktop_with, is_claude_process_name,
    parse_ps_etime_secs, probe_live_claude_processes, verify_config_layer,
};
use super::{
    CLAUDE_PRIVACY_JOURNAL_FILE, CLAUDE_PRIVACY_RC_END, CLAUDE_PRIVACY_RC_START,
    ClaudePrivacyVerificationStatus, resolve_claude_settings_paths,
};
use crate::state::ClaudeTelemetryProfile;
use crate::sysproxy::fs::{FakeFs, Fs, FsOp, WriteMode};
use crate::sysproxy::{Os, SystemProbe, acquire_claude_settings_lock};

#[derive(Default)]
struct FakeEnvBackend {
    supported: bool,
    vars: Mutex<BTreeMap<String, String>>,
    broadcasts: Mutex<usize>,
}

impl FakeEnvBackend {
    fn windows() -> Self {
        Self {
            supported: true,
            ..Default::default()
        }
    }
}

impl EnvBackend for FakeEnvBackend {
    fn is_supported(&self) -> bool {
        self.supported
    }

    fn get_user_env(&self, name: &str) -> Result<Option<String>, String> {
        Ok(self.vars.lock().unwrap().get(name).cloned())
    }

    fn set_user_env(&self, name: &str, value: &str) -> Result<(), String> {
        self.vars
            .lock()
            .unwrap()
            .insert(name.to_string(), value.to_string());
        Ok(())
    }

    fn delete_user_env(&self, name: &str) -> Result<(), String> {
        self.vars.lock().unwrap().remove(name);
        Ok(())
    }

    fn broadcast_change(&self) -> Result<(), String> {
        *self.broadcasts.lock().unwrap() += 1;
        Ok(())
    }
}

struct FakePsProbe {
    stdout: String,
}

impl SystemProbe for FakePsProbe {
    fn run(&self, program: &str, _args: &[&str]) -> Option<String> {
        (program == "ps").then(|| self.stdout.clone())
    }
}

fn read_text(fs: &FakeFs, path: &Path) -> String {
    String::from_utf8(fs.read(path).unwrap().unwrap()).unwrap()
}

#[test]
fn safe_vs_strict_jsonc_merge_preserves_comments_hooks_and_mode_0600() {
    let fs = FakeFs::new();
    let env = FakeEnvBackend::default();
    let home = PathBuf::from("/Users/alice");
    let settings_path = home.join(".claude/settings.json");
    let claude_json_path = home.join(".claude.json");
    let journal_path = PathBuf::from("/data/zastava").join(CLAUDE_PRIVACY_JOURNAL_FILE);
    let lock_dir = PathBuf::from("/data/zastava");
    let zshrc = home.join(".zshrc");

    let initial_jsonc = r#"{
  // Keep user comment intact
  "hooks": { "PreToolUse": [] },
  "permissions": { "allow": ["Read"] },
  "mcpServers": { "sentry": { "url": "https://api.sentry.io/mcp" } },
  "env": {
    "CUSTOM_KEEP": "yes",
    "OTEL_METRICS_EXPORTER": "otlp"
  }
}
"#;
    fs.put(&settings_path, initial_jsonc.as_bytes(), 0o644);
    fs.put(&claude_json_path, b"{\"oauthAccount\":\"keep\"}\n", 0o600);

    let report = apply_in(
        &fs,
        &env,
        &journal_path,
        Some(&lock_dir),
        std::slice::from_ref(&settings_path),
        std::slice::from_ref(&zshrc),
        ClaudeTelemetryProfile::Safe,
        true,
        1_700_000_000,
    )
    .unwrap();
    assert!(report.unapplied_targets.is_empty());

    let after_safe = read_text(&fs, &settings_path);
    assert!(after_safe.contains("// Keep user comment intact"));
    assert!(after_safe.contains("\"hooks\""));
    assert!(after_safe.contains("\"permissions\""));
    assert!(after_safe.contains("\"mcpServers\""));
    assert!(after_safe.contains("\"CUSTOM_KEEP\": \"yes\""));
    assert!(after_safe.contains("\"DISABLE_ERROR_REPORTING\": \"1\""));
    assert!(after_safe.contains("\"CLAUDE_CODE_ENABLE_TELEMETRY\": \"0\""));
    assert!(after_safe.contains("\"OTEL_METRICS_EXPORTER\": \"none\""));
    assert!(!after_safe.contains("DISABLE_TELEMETRY"));
    assert!(!after_safe.contains("CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC"));
    assert!(!after_safe.contains("DO_NOT_TRACK"));
    assert_eq!(fs.mode(&settings_path).unwrap(), Some(0o600));
    assert_eq!(
        read_text(&fs, &claude_json_path),
        "{\"oauthAccount\":\"keep\"}\n"
    );

    let zsh_text = read_text(&fs, &zshrc);
    assert!(zsh_text.contains(CLAUDE_PRIVACY_RC_START));
    assert!(zsh_text.contains(CLAUDE_PRIVACY_RC_END));
    assert!(!zsh_text.contains("nc -z"));

    // Upgrade Safe -> Strict adds Strict-only keys.
    apply_in(
        &fs,
        &env,
        &journal_path,
        Some(&lock_dir),
        std::slice::from_ref(&settings_path),
        std::slice::from_ref(&zshrc),
        ClaudeTelemetryProfile::Strict,
        true,
        1_700_000_100,
    )
    .unwrap();
    let after_strict = read_text(&fs, &settings_path);
    assert!(after_strict.contains("\"DISABLE_TELEMETRY\": \"1\""));
    assert!(after_strict.contains("\"CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC\": \"1\""));
    assert!(after_strict.contains("\"DO_NOT_TRACK\": \"1\""));

    // Downgrade Strict -> Safe retires Strict-only keys while preserving Safe keys.
    apply_in(
        &fs,
        &env,
        &journal_path,
        Some(&lock_dir),
        std::slice::from_ref(&settings_path),
        std::slice::from_ref(&zshrc),
        ClaudeTelemetryProfile::Safe,
        true,
        1_700_000_200,
    )
    .unwrap();
    let downgraded = read_text(&fs, &settings_path);
    assert!(downgraded.contains("\"DISABLE_ERROR_REPORTING\": \"1\""));
    assert!(!downgraded.contains("DISABLE_TELEMETRY"));
    assert!(!downgraded.contains("CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC"));
    assert!(!downgraded.contains("DO_NOT_TRACK"));
}

#[test]
fn explicit_rollback_restores_baseline_and_rebases_user_edited_otel_exporter() {
    let fs = FakeFs::new();
    let env = FakeEnvBackend::windows();
    let home = PathBuf::from("/Users/alice");
    let settings_path = home.join(".claude/settings.json");
    let journal_path = PathBuf::from("/data/zastava").join(CLAUDE_PRIVACY_JOURNAL_FILE);
    let lock_dir = PathBuf::from("/data/zastava");

    // Case 1: User already had OTEL_METRICS_EXPORTER="otlp" before enabling.
    fs.put(
        &settings_path,
        b"{\n  \"env\": {\n    \"OTEL_METRICS_EXPORTER\": \"otlp\"\n  }\n}\n",
        0o600,
    );
    apply_in(
        &fs,
        &env,
        &journal_path,
        Some(&lock_dir),
        std::slice::from_ref(&settings_path),
        &[],
        ClaudeTelemetryProfile::Safe,
        false,
        100,
    )
    .unwrap();
    assert!(read_text(&fs, &settings_path).contains("\"OTEL_METRICS_EXPORTER\": \"none\""));
    assert_eq!(
        env.get_user_env("DISABLE_ERROR_REPORTING")
            .unwrap()
            .as_deref(),
        Some("1")
    );
    assert_eq!(*env.broadcasts.lock().unwrap(), 1);

    rollback_in(
        &fs,
        &env,
        &journal_path,
        Some(&lock_dir),
        std::slice::from_ref(&settings_path),
        &[],
    )
    .unwrap();
    let restored = read_text(&fs, &settings_path);
    assert!(restored.contains("\"OTEL_METRICS_EXPORTER\": \"otlp\""));
    assert!(!restored.contains("DISABLE_ERROR_REPORTING"));
    assert_eq!(env.get_user_env("DISABLE_ERROR_REPORTING").unwrap(), None);
    assert_eq!(*env.broadcasts.lock().unwrap(), 2);

    // Case 2: User had NO OTEL_METRICS_EXPORTER initially, then manually set "otlp" while protected.
    fs.put(&settings_path, b"{\n  \"hooks\": {}\n}\n", 0o600);
    apply_in(
        &fs,
        &env,
        &journal_path,
        Some(&lock_dir),
        std::slice::from_ref(&settings_path),
        &[],
        ClaudeTelemetryProfile::Safe,
        false,
        200,
    )
    .unwrap();
    let edited = read_text(&fs, &settings_path).replace(
        "\"OTEL_METRICS_EXPORTER\": \"none\"",
        "\"OTEL_METRICS_EXPORTER\": \"otlp\"",
    );
    fs.write_atomic(&settings_path, edited.as_bytes(), WriteMode::KeepExisting)
        .unwrap();

    rollback_in(
        &fs,
        &env,
        &journal_path,
        Some(&lock_dir),
        std::slice::from_ref(&settings_path),
        &[],
    )
    .unwrap();
    let rebased = read_text(&fs, &settings_path);
    assert!(
        rebased.contains("\"OTEL_METRICS_EXPORTER\": \"otlp\""),
        "user's post-apply edit must be preserved on rollback: {rebased}"
    );
    assert!(!rebased.contains("DISABLE_ERROR_REPORTING"));
}

#[test]
fn shutdown_cleanup_does_not_rollback_claude_telemetry_journal() {
    crate::sysproxy::force_os_dry_run();
    let tmp = tempfile::tempdir().unwrap();
    let data_dir = tmp.path().join("app_data");
    let home_dir = tmp.path().join("home");
    let settings_path = home_dir.join(".claude").join("settings.json");
    let journal_path = data_dir.join(CLAUDE_PRIVACY_JOURNAL_FILE);
    let fs = crate::sysproxy::fs::RealFs;
    let env = FakeEnvBackend::default();

    apply_in(
        &fs,
        &env,
        &journal_path,
        Some(&data_dir),
        std::slice::from_ref(&settings_path),
        &[],
        ClaudeTelemetryProfile::Safe,
        false,
        500,
    )
    .unwrap();

    // Simulate gateway disable & app quit cleanup.
    let _ = crate::sysproxy::disable_cli_protection();
    crate::sysproxy::reset_shutdown_cleanup_guard();
    let _ = crate::sysproxy::cleanup_on_shutdown_once(None, "quit");

    let persisted = load_journal_or_default(&fs, &journal_path);
    assert_eq!(persisted.profile, ClaudeTelemetryProfile::Safe);
    assert_eq!(persisted.applied_at_unix, Some(500));
    let on_disk = std::fs::read_to_string(&settings_path).unwrap();
    assert!(on_disk.contains("\"DISABLE_ERROR_REPORTING\": \"1\""));
}

#[test]
fn claude_config_dir_read_only_reports_partial_config_only() {
    let fs = FakeFs::new();
    let env = FakeEnvBackend::default();
    let home = PathBuf::from("/Users/alice");
    let custom_dir = PathBuf::from("/opt/claude-ro");
    let paths = resolve_claude_settings_paths(&home, Some(&custom_dir));
    assert_eq!(paths.len(), 2);

    let journal_path = PathBuf::from("/data/zastava").join(CLAUDE_PRIVACY_JOURNAL_FILE);
    // Journal write 0 succeeds, primary settings write 1 succeeds, custom_dir settings write 2 fails.
    fs.fail_after(FsOp::WriteAtomic, 3);

    let report = apply_in(
        &fs,
        &env,
        &journal_path,
        None,
        &paths,
        &[],
        ClaudeTelemetryProfile::Safe,
        false,
        900,
    )
    .unwrap();
    assert_eq!(report.settings_paths.len(), 1);
    assert_eq!(
        report.unapplied_targets,
        vec![
            custom_dir
                .join("settings.json")
                .to_string_lossy()
                .into_owned()
        ]
    );

    let journal = load_journal_or_default(&fs, &journal_path);
    let check = verify_config_layer(&fs, &paths, ClaudeTelemetryProfile::Safe, &journal);
    assert!(!check.all_ok);
    let (status, _) = compute_verification_status(
        ClaudeTelemetryProfile::Safe,
        Some(900),
        check.all_ok,
        true,
        &[],
    );
    assert_eq!(status, ClaudePrivacyVerificationStatus::PartialConfigOnly);
}

#[test]
fn proof_of_privacy_detects_partial_restart_needed_and_protected() {
    assert_eq!(parse_ps_etime_secs("03:15"), Some(195));
    assert_eq!(parse_ps_etime_secs("01:02:03"), Some(3723));
    assert_eq!(parse_ps_etime_secs("2-00:00:10"), Some(172_810));
    assert!(is_claude_process_name(
        "/Applications/Claude.app/Contents/MacOS/Claude"
    ));
    assert!(is_claude_process_name("claude.exe"));
    assert!(!is_claude_process_name("/usr/bin/python3"));

    let probe = FakePsProbe {
        stdout: "  101 05:00 /usr/local/bin/claude\n  202 00:05 /Applications/Claude.app/Contents/MacOS/Claude\n".to_string(),
    };
    let now = 2_000u64;
    let procs = probe_live_claude_processes(&probe, Os::Macos, now);
    assert_eq!(procs.len(), 2);
    // pid 101 started at 1700 (< 1900), pid 202 started at 1995 (>= 1900).
    let (status, live) = compute_verification_status(
        ClaudeTelemetryProfile::Safe,
        Some(1_900),
        true,
        true,
        &procs,
    );
    assert_eq!(
        status,
        ClaudePrivacyVerificationStatus::PartialRestartNeeded
    );
    assert!(live[0].needs_restart);
    assert!(!live[1].needs_restart);

    // When only newer processes are running and gateway shield is active -> Protected.
    let (protected, _) = compute_verification_status(
        ClaudeTelemetryProfile::Safe,
        Some(1_600),
        true,
        true,
        &procs,
    );
    assert_eq!(protected, ClaudePrivacyVerificationStatus::Protected);

    // Gateway off -> PartialConfigOnly.
    let (cfg_only, _) = compute_verification_status(
        ClaudeTelemetryProfile::Safe,
        Some(1_600),
        true,
        false,
        &procs,
    );
    assert_eq!(cfg_only, ClaudePrivacyVerificationStatus::PartialConfigOnly);
}

#[test]
fn layer2_detects_claude_desktop_and_shared_lock_serializes() {
    let tmp = tempfile::tempdir().unwrap();
    let app_dir = tmp
        .path()
        .join("Library")
        .join("Application Support")
        .join("Claude");
    std::fs::create_dir_all(&app_dir).unwrap();
    std::fs::write(app_dir.join("claude_desktop_config.json"), b"{}").unwrap();

    let det = detect_claude_desktop_with("macos", Some(tmp.path()), None, None);
    assert!(det.detected);
    assert!(det.config_exists);

    let fs = FakeFs::new();
    let lock_dir = PathBuf::from("/data/lock");
    let guard = acquire_claude_settings_lock(&fs, Some(&lock_dir)).unwrap();
    drop(guard);
    let _guard2 = Arc::new(acquire_claude_settings_lock(&fs, Some(&lock_dir)).unwrap());
}
