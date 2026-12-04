use super::*;
use crate::sysproxy::fs::Fs;
use crate::sysproxy::journal::{JournalError, RecoveryReport};
use std::cell::Cell;
use std::path::Path;

#[test]
fn cleanup_cli_orchestration_respects_app_lock_fail_closed_and_runs_post_cleanup() {
    let dir = Path::new("/tmp/zastava-cleanup-test");

    // 1. Running app holding app.lock -> exit 0, recover & post-cleanup NOT invoked.
    let recovered = Cell::new(false);
    let files_ran = Cell::new(false);
    let post_ran = Cell::new(false);
    let code = run_cleanup_cli_with(
        dir,
        true,
        || Ok(None),
        || {
            recovered.set(true);
            Ok(RecoveryReport::default())
        },
        || {
            files_ran.set(true);
            RecoveryReport::default()
        },
        |_| {
            post_ran.set(true);
            UninstallCleanupSummary::default()
        },
    );
    assert_eq!(code, 0);
    assert!(!recovered.get() && !files_ran.get() && !post_ran.get());

    // 2. Corrupt journal -> fail closed (exit 2), files & post-cleanup NOT invoked.
    let files_ran = Cell::new(false);
    let post_ran = Cell::new(false);
    let code = run_cleanup_cli_with(
        dir,
        false,
        || Ok(None),
        || Err(JournalError::Corrupt),
        || {
            files_ran.set(true);
            RecoveryReport::default()
        },
        |_| {
            post_ran.set(true);
            UninstallCleanupSummary::default()
        },
    );
    assert_eq!(code, 2);
    assert!(!files_ran.get() && !post_ran.get());

    // 3. Normal cleanup with app.lock acquired -> runs recover, CLI files, Clean Room + os_tz cleanup.
    let fs = FakeFs::new();
    let lock = fs.try_lock(&Path::new(dir).join("app.lock")).unwrap();
    let files_ran = Cell::new(false);
    let post_dir = std::cell::RefCell::new(None);
    let code = run_cleanup_cli_with(
        dir,
        true,
        || Ok(Some(lock)),
        || Ok(RecoveryReport::default()),
        || {
            files_ran.set(true);
            RecoveryReport::default()
        },
        |d| {
            *post_dir.borrow_mut() = Some(d.to_path_buf());
            UninstallCleanupSummary {
                sandboxes_terminated: 2,
                os_tz_restored: true,
                os_tz_error: None,
            }
        },
    );
    assert_eq!(code, 0);
    assert!(files_ran.get());
    assert_eq!(post_dir.borrow().as_deref(), Some(dir));
}

#[test]
fn post_journal_uninstall_cleanup_terminates_sandboxes_and_keeps_uac_cancel_best_effort() {
    let dir = Path::new("/tmp/zastava-post-cleanup");
    let ok_summary = run_post_journal_uninstall_cleanup_with(dir, |_| 3, |_| Ok(true));
    assert_eq!(
        ok_summary,
        UninstallCleanupSummary {
            sandboxes_terminated: 3,
            os_tz_restored: true,
            os_tz_error: None,
        }
    );

    let cancel_summary = run_post_journal_uninstall_cleanup_with(
        dir,
        |_| 1,
        |_| Err("OS_TZ_ELEVATION_CANCELLED".to_string()),
    );
    assert_eq!(cancel_summary.sandboxes_terminated, 1);
    assert!(!cancel_summary.os_tz_restored);
    assert_eq!(
        cancel_summary.os_tz_error.as_deref(),
        Some("OS_TZ_ELEVATION_CANCELLED")
    );
}

#[test]
fn cleanup_cli_wait_returns_exit_code_3_when_app_lock_held() {
    let dir = Path::new("/tmp/zastava-cleanup-wait-test");
    let recovered = Cell::new(false);
    let files_ran = Cell::new(false);
    let post_ran = Cell::new(false);

    let code = super::win_uninstall_cleanup::run_cleanup_cli_with_wait(
        dir,
        true,
        true,
        || Ok(None),
        || {
            recovered.set(true);
            Ok(RecoveryReport::default())
        },
        || {
            files_ran.set(true);
            RecoveryReport::default()
        },
        |_| {
            post_ran.set(true);
            UninstallCleanupSummary::default()
        },
    );
    assert_eq!(
        code,
        super::win_uninstall_cleanup::CLEANUP_EXIT_APP_LOCK_WAIT
    );
    assert_eq!(code, 3);
    assert!(!recovered.get() && !files_ran.get() && !post_ran.get());
}
