use super::macos::{
    MacOsMechanism, build_launch_agent_plist_in, extract_plist_program_arg,
    is_app_translocation_path, is_dmg_path, is_launchd_service_disabled_in_output,
    is_valid_program_path_with, macos_autostart_log_path_in, probe_launch_agent_with,
    validate_install_location,
};
use super::macos_sm::{SmAppServiceStatus, enclosing_app_bundle_from_exe, sm_status};
use super::windows::windows_run_needs_repair;
use super::*;
use std::path::Path;
use tempfile::tempdir;

#[test]
fn plist_contains_aqua_bundle_id_logs_minimized_and_run_at_load() {
    let home = Path::new("/Users/tester");
    let plist = build_launch_agent_plist_in(
        Some(home),
        Path::new("/Applications/Zastava & Co.app/Contents/MacOS/zastava"),
    );
    assert!(plist.contains("<string>io.zastava.desktop</string>"));
    assert!(plist.contains("<key>LimitLoadToSessionType</key>\n    <string>Aqua</string>"));
    assert!(plist.contains(
        "<key>AssociatedBundleIdentifiers</key>\n    <array>\n        <string>io.zastava.desktop</string>\n    </array>"
    ));
    assert!(
        plist
            .contains("<string>/Applications/Zastava &amp; Co.app/Contents/MacOS/zastava</string>")
    );
    assert!(plist.contains("<string>--minimized</string>"));
    assert!(plist.contains("<key>RunAtLoad</key>\n    <true/>"));
    let expected_log = macos_autostart_log_path_in(home);
    assert!(plist.contains(&format!(
        "<string>{}</string>",
        expected_log.to_string_lossy()
    )));
    assert_eq!(
        extract_plist_program_arg(&plist).as_deref(),
        Some("/Applications/Zastava & Co.app/Contents/MacOS/zastava")
    );
}

#[test]
fn rejects_dmg_and_app_translocation_paths() {
    let dmg_exe = Path::new("/Volumes/Zastava 3.3.1/Zastava.app/Contents/MacOS/zastava");
    let dmg_bundle = Path::new("/Volumes/Zastava 3.3.1/Zastava.app");
    assert!(is_dmg_path(dmg_exe));
    assert!(!is_app_translocation_path(dmg_exe));

    let err_no_app = validate_install_location(dmg_exe, Some(dmg_bundle), false).unwrap_err();
    assert!(err_no_app.contains("/Applications"), "got: {err_no_app}");

    let err_has_app = validate_install_location(dmg_exe, Some(dmg_bundle), true).unwrap_err();
    assert!(
        err_has_app.contains("/Applications/Zastava.app"),
        "got: {err_has_app}"
    );

    let transloc_exe = Path::new(
        "/private/var/folders/xx/abc/T/AppTranslocation/1234-5678/d/Zastava.app/Contents/MacOS/zastava",
    );
    assert!(is_app_translocation_path(transloc_exe));
    let err_trans = validate_install_location(transloc_exe, None, false).unwrap_err();
    assert!(err_trans.contains("App Translocation"), "got: {err_trans}");

    let good_exe = Path::new("/Applications/Zastava.app/Contents/MacOS/zastava");
    let good_bundle = Path::new("/Applications/Zastava.app");
    assert!(validate_install_location(good_exe, Some(good_bundle), true).is_ok());
}

#[test]
fn parses_launchctl_print_disabled_output() {
    let sample = r#"
disabled services = {
    "com.apple.Safari" => enabled
    "io.zastava.desktop" => disabled
    "org.legacy.agent" => true
}
"#;
    assert!(is_launchd_service_disabled_in_output(
        sample,
        "io.zastava.desktop"
    ));
    assert!(is_launchd_service_disabled_in_output(
        sample,
        "org.legacy.agent"
    ));
    assert!(!is_launchd_service_disabled_in_output(
        sample,
        "com.apple.Safari"
    ));
    assert!(!is_launchd_service_disabled_in_output(
        sample,
        "io.zastava.other"
    ));
}

#[test]
fn launch_agent_probe_honestly_checks_binary_and_launchctl_disabled() {
    let home = Path::new("/Users/alice");
    let valid_plist = build_launch_agent_plist_in(
        Some(home),
        Path::new("/Applications/Zastava.app/Contents/MacOS/zastava"),
    );

    let ok_probe =
        probe_launch_agent_with(home, |_| Some(valid_plist.clone()), |_| true, || false).unwrap();
    assert!(ok_probe.active_in_os);
    assert_eq!(ok_probe.mechanism, MacOsMechanism::LaunchAgent);
    assert!(ok_probe.target.is_none());
    assert!(ok_probe.detail.is_empty());
    assert!(
        ok_probe
            .technical_detail
            .contains("/Applications/Zastava.app/Contents/MacOS/zastava")
    );

    let missing_bin =
        probe_launch_agent_with(home, |_| Some(valid_plist.clone()), |_| false, || false).unwrap();
    assert!(!missing_bin.active_in_os);
    assert!(missing_bin.target.is_none());
    assert!(!missing_bin.detail.is_empty());

    let disabled_probe =
        probe_launch_agent_with(home, |_| Some(valid_plist.clone()), |_| true, || true).unwrap();
    assert!(!disabled_probe.active_in_os);
    assert!(disabled_probe.target.is_none());
    assert!(!disabled_probe.detail.is_empty());

    let dmg_plist = build_launch_agent_plist_in(
        Some(home),
        Path::new("/Volumes/Zastava/Zastava.app/Contents/MacOS/zastava"),
    );
    let dmg_probe =
        probe_launch_agent_with(home, |_| Some(dmg_plist.clone()), |_| true, || false).unwrap();
    assert!(!dmg_probe.active_in_os);
    assert!(dmg_probe.target.is_none());
    assert!(dmg_probe.detail.contains("/Volumes/"));
    assert!(!is_valid_program_path_with(
        Path::new("/Volumes/Zastava/Zastava.app/Contents/MacOS/zastava"),
        |_| true
    ));
}

#[test]
fn launch_mode_detects_cli_arg_and_macos_login_item_only() {
    let args_normal = vec!["/Applications/Zastava.app/Contents/MacOS/zastava".to_string()];
    assert_eq!(
        detect_launch_mode_with(&args_normal, false),
        LaunchMode::Interactive
    );
    assert!(!detect_launch_mode_with(&args_normal, false).is_minimized());

    assert_eq!(
        detect_launch_mode_with(&args_normal, true),
        LaunchMode::MinimizedLoginItem
    );
    assert!(detect_launch_mode_with(&args_normal, true).is_minimized());

    let args_min = vec![
        "/Applications/Zastava.app/Contents/MacOS/zastava".to_string(),
        "--minimized".to_string(),
    ];
    assert_eq!(
        detect_launch_mode_with(&args_min, false),
        LaunchMode::MinimizedCliArg
    );
    assert!(detect_launch_mode_with(&args_min, false).is_minimized());
}

#[test]
fn windows_run_value_quotes_exe_and_detects_repair_need() {
    let exe = Path::new(r"C:\Program Files\Zastava\zastava.exe");
    let val = windows_run_value(exe);
    assert_eq!(val, r#""C:\Program Files\Zastava\zastava.exe" --minimized"#);
    assert!(!windows_run_needs_repair(Some(&val), exe));
    assert!(windows_run_needs_repair(None, exe));
    assert!(windows_run_needs_repair(
        Some(r#""C:\Old\zastava.exe" --minimized"#),
        exe
    ));
}

#[test]
fn launch_agent_install_and_remove_in_tempdir() {
    let dir = tempdir().unwrap();
    let exe = Path::new("/Applications/Zastava.app/Contents/MacOS/zastava");
    assert!(!is_launch_agent_installed_in(dir.path()));

    assert!(set_launch_agent_in(dir.path(), exe, true).unwrap());
    let plist_path = launch_agent_plist_path_in(dir.path());
    assert!(plist_path.is_file());
    assert!(
        macos_autostart_log_path_in(dir.path())
            .parent()
            .unwrap()
            .is_dir()
    );
    let body = std::fs::read_to_string(&plist_path).unwrap();
    assert!(body.contains("--minimized"));
    assert!(body.contains("LimitLoadToSessionType"));

    assert!(!set_launch_agent_in(dir.path(), exe, false).unwrap());
    assert!(!plist_path.exists());
    // Removing again is idempotent.
    assert!(!set_launch_agent_in(dir.path(), exe, false).unwrap());
}

#[test]
fn status_hides_developer_jargon_and_raw_paths_in_dry_run() {
    crate::sysproxy::force_os_dry_run();
    let status = build_status(true, true);
    assert!(status.target.is_none());
    assert!(status.detail.is_empty());
    assert!(!status.detail.contains("SMAppService"));
    assert!(!status.detail.contains("LaunchAgent"));
    assert!(!status.detail.contains("/Applications/"));
    assert!(!status.requires_approval);
    assert!(!query_os_autostart_active());
    let res = apply_os_autostart(true).unwrap();
    assert_eq!(res, is_supported_platform());
    let off = apply_os_autostart(false).unwrap();
    assert!(!off);
    assert_eq!(
        reconcile_on_startup(true),
        AutostartReconcileOutcome::SkippedDryRun
    );
}

#[test]
fn enclosing_app_bundle_and_sm_ffi_smoke() {
    assert_eq!(
        enclosing_app_bundle_from_exe(Path::new(
            "/Applications/Zastava.app/Contents/MacOS/zastava"
        )),
        Some(PathBuf::from("/Applications/Zastava.app"))
    );
    assert_eq!(
        enclosing_app_bundle_from_exe(Path::new("/usr/local/bin/zastava")),
        None
    );
    // Calling `sm_status()` via ObjC FFI must be memory-safe even from test binaries.
    let status = sm_status();
    assert_ne!(status, SmAppServiceStatus::Unknown(-99999));
}

#[test]
fn cleanup_legacy_launch_agent_removes_stale_plist_only_when_bundle_matches() {
    use super::macos::cleanup_legacy_launch_agent_if_present_with;
    use std::cell::Cell;

    let home = Path::new("/Users/alice");
    let app_bundle = Path::new("/Applications/Zastava.app");
    let matching_plist = build_launch_agent_plist_in(
        Some(home),
        Path::new("/Applications/Zastava.app/Contents/MacOS/zastava"),
    );
    let foreign_plist = build_launch_agent_plist_in(
        Some(home),
        Path::new("/Users/alice/Other/Zastava.app/Contents/MacOS/zastava"),
    );

    let removed = Cell::new(false);
    assert!(!cleanup_legacy_launch_agent_if_present_with(
        home,
        Some(app_bundle),
        |_| None,
        |_| {
            removed.set(true);
            Ok(())
        }
    ));
    assert!(!removed.get());

    assert!(!cleanup_legacy_launch_agent_if_present_with(
        home,
        Some(app_bundle),
        |_| Some(foreign_plist.clone()),
        |_| {
            removed.set(true);
            Ok(())
        }
    ));
    assert!(
        !removed.get(),
        "must not remove plist pointing to another path"
    );

    assert!(cleanup_legacy_launch_agent_if_present_with(
        home,
        Some(app_bundle),
        |p| p
            .ends_with("io.zastava.desktop.plist")
            .then(|| matching_plist.clone()),
        |_| {
            removed.set(true);
            Ok(())
        }
    ));
    assert!(removed.get());
}
