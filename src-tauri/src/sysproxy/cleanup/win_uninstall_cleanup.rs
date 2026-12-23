//! Uninstall / `--cleanup` orchestration helpers: Clean Room orphan termination and
//! `os_tz_baseline.json` restoration extracted from `sysproxy/orchestrator.rs`.

use crate::os_tz::{OsTzPlatform, RealOsTzPlatform};
use crate::sysproxy::fs::FsLock;
use crate::sysproxy::journal::{JournalError, RecoveryReport};
use crate::sysproxy::os_effects_enabled;
use std::path::Path;

/// Summary of post-journal `--cleanup` actions (Clean Room sandboxes and OS timezone baseline).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(crate) struct UninstallCleanupSummary {
    pub sandboxes_terminated: usize,
    pub os_tz_restored: bool,
    pub os_tz_error: Option<String>,
}

pub(crate) fn run_post_journal_uninstall_cleanup_with<FTerm, FTz>(
    data_dir: &Path,
    mut terminate_sandboxes: FTerm,
    mut restore_tz: FTz,
) -> UninstallCleanupSummary
where
    FTerm: FnMut(&Path) -> usize,
    FTz: FnMut(&Path) -> Result<bool, String>,
{
    let sandboxes_terminated = terminate_sandboxes(data_dir);
    let (os_tz_restored, os_tz_error) = match restore_tz(data_dir) {
        Ok(restored) => (restored, None),
        Err(err) => {
            // Best-effort: avoid failing `--cleanup` so the NSIS 5x retry loop does not
            // re-prompt UAC if the user cancelled `ShellExecuteExW("runas")`.
            crate::diagnostics::record("cleanup:os_tz", &err);
            eprintln!("Zastava --cleanup: OS timezone restore failed: {err}");
            (false, Some(err))
        }
    };
    UninstallCleanupSummary {
        sandboxes_terminated,
        os_tz_restored,
        os_tz_error,
    }
}

pub(crate) fn run_post_journal_uninstall_cleanup(
    data_dir: &Path,
    os_tz_platform: &dyn OsTzPlatform,
) -> UninstallCleanupSummary {
    if !os_effects_enabled() {
        return UninstallCleanupSummary::default();
    }
    run_post_journal_uninstall_cleanup_with(
        data_dir,
        |dir| {
            crate::tunnel::cleanup_tunnel_on_uninstall(dir);
            let count = crate::clean_room::sandbox_proc::terminate_orphaned_sandboxes_in(dir);
            crate::clean_room::win_tz_sandbox::recover_sandbox_tz_on_start(dir);
            count
        },
        |dir| crate::os_tz::restore_baseline_on_cleanup_with(os_tz_platform, dir),
    )
}

pub(crate) const CLEANUP_EXIT_APP_LOCK_WAIT: i32 = 3;

#[allow(clippy::too_many_arguments)]
pub(crate) fn run_cleanup_cli_with_wait<FGate, FRecover, FFiles, FPost>(
    dir: &Path,
    os_effects: bool,
    wait_on_app_lock: bool,
    gate_fn: FGate,
    recover_fn: FRecover,
    files_fn: FFiles,
    post_fn: FPost,
) -> i32
where
    FGate: FnOnce() -> Result<Option<FsLock>, JournalError>,
    FRecover: FnOnce() -> Result<RecoveryReport, JournalError>,
    FFiles: FnOnce() -> RecoveryReport,
    FPost: FnOnce(&Path) -> UninstallCleanupSummary,
{
    let _app_guard = if os_effects {
        match gate_fn() {
            Ok(guard) if guard.is_some() => guard,
            Ok(_) if wait_on_app_lock => {
                eprintln!(
                    "Zastava --cleanup: app.lock is still held by an exiting instance; retry requested"
                );
                return CLEANUP_EXIT_APP_LOCK_WAIT;
            }
            Ok(_) => {
                eprintln!(
                    "Zastava --cleanup: the app is running and restores its own settings; nothing was changed"
                );
                return 0;
            }
            Err(e) => {
                eprintln!("Zastava --cleanup: {e}; nothing was changed");
                return 2;
            }
        }
    } else {
        None
    };

    match recover_fn() {
        Err(e) => {
            eprintln!("Zastava --cleanup: {e}; nothing was changed");
            2
        }
        Ok(report) => {
            eprintln!("Zastava --cleanup: {}", report.summary());
            let files = files_fn();
            let _post = post_fn(dir);
            i32::from(report.has_failures() || files.has_failures())
        }
    }
}

#[cfg(test)]
pub(crate) fn run_cleanup_cli_with<FGate, FRecover, FFiles, FPost>(
    dir: &Path,
    os_effects: bool,
    gate_fn: FGate,
    recover_fn: FRecover,
    files_fn: FFiles,
    post_fn: FPost,
) -> i32
where
    FGate: FnOnce() -> Result<Option<FsLock>, JournalError>,
    FRecover: FnOnce() -> Result<RecoveryReport, JournalError>,
    FFiles: FnOnce() -> RecoveryReport,
    FPost: FnOnce(&Path) -> UninstallCleanupSummary,
{
    run_cleanup_cli_with_wait(
        dir, os_effects, false, gate_fn, recover_fn, files_fn, post_fn,
    )
}

pub(crate) fn run_cleanup_cli_with_dir<FGate, FRecover>(
    dir: &Path,
    wait_on_app_lock: bool,
    gate_fn: FGate,
    recover_fn: FRecover,
) -> i32
where
    FGate: FnOnce() -> Result<Option<FsLock>, JournalError>,
    FRecover: FnOnce() -> Result<RecoveryReport, JournalError>,
{
    run_cleanup_cli_with_wait(
        dir,
        os_effects_enabled(),
        wait_on_app_lock,
        gate_fn,
        recover_fn,
        super::cleanup_cli_files,
        |d| run_post_journal_uninstall_cleanup(d, &RealOsTzPlatform),
    )
}
