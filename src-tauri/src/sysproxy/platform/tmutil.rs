//! Async, persistent Time Machine exclusion (`tmutil addexclusion`) on macOS.
//!
//! Avoids blocking startup or sysproxy switches on slow `tmutil` calls (up to 4×8s) by checking an
//! in-memory cache + `.tmutil_excluded` marker file and executing `tmutil` asynchronously in the
//! background (`tokio::spawn` when inside a Tokio runtime, or a named background thread otherwise).

use super::PResult;
use super::real::{run_ok, write_gate};
use std::collections::HashSet;
use std::path::{Path, PathBuf};
use std::sync::{Mutex, OnceLock};

pub const TMUTIL_MARKER_FILE: &str = ".tmutil_excluded";

static TMUTIL_PATHS: OnceLock<Mutex<HashSet<PathBuf>>> = OnceLock::new();

fn excluded_set() -> &'static Mutex<HashSet<PathBuf>> {
    TMUTIL_PATHS.get_or_init(|| Mutex::new(HashSet::new()))
}

fn marker_path(dir: &Path) -> PathBuf {
    dir.join(TMUTIL_MARKER_FILE)
}

/// Seeds the in-memory set from persisted `v43.tmutil_excluded = true` at startup so no `tmutil`
/// process is spawned on subsequent runs.
pub fn mark_tmutil_excluded(data_dir: &Path) {
    let mut guard = excluded_set().lock().unwrap_or_else(|e| e.into_inner());
    guard.insert(data_dir.to_path_buf());
    guard.insert(data_dir.join("ownership"));
}

/// Returns `true` when `path` is already excluded in-memory or carries the persistent marker file.
pub fn is_path_excluded(path: &Path) -> bool {
    if excluded_set()
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .contains(path)
    {
        return true;
    }
    marker_path(path).exists()
}

fn try_claim_exclusion(path: &Path) -> bool {
    if marker_path(path).exists() {
        let mut guard = excluded_set().lock().unwrap_or_else(|e| e.into_inner());
        guard.insert(path.to_path_buf());
        return false;
    }
    let mut guard = excluded_set().lock().unwrap_or_else(|e| e.into_inner());
    guard.insert(path.to_path_buf())
}

fn write_marker_best_effort(path: &Path) {
    let marker = marker_path(path);
    if !marker.exists() {
        let _ = std::fs::write(&marker, b"1\n");
    }
}

/// Executes `tmutil addexclusion` synchronously (intended for background `spawn_blocking` tasks)
/// and records the `.tmutil_excluded` marker file on success.
pub fn run_tmutil_exclusion_blocking(path: &Path) -> bool {
    if !cfg!(target_os = "macos") {
        return true;
    }
    match write_gate("tmutil:addexclusion") {
        Ok(false) => return false,
        Err(_) => return false,
        Ok(true) => {}
    }
    if is_path_excluded(path) {
        return true;
    }
    let p = path.to_string_lossy();
    let ok = run_ok("tmutil", &["addexclusion", &p], "exclude_from_backup").is_ok();
    if ok {
        write_marker_best_effort(path);
        excluded_set()
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .insert(path.to_path_buf());
    }
    ok
}

/// Non-blocking `RealPlatform::exclude_from_backup` implementation: checks the persistent marker
/// and in-memory cache, then schedules `tmutil addexclusion` asynchronously via `tokio::spawn`
/// without blocking the caller thread.
pub(super) fn exclude_from_backup_async(path: &Path) -> PResult<()> {
    if !cfg!(target_os = "macos") {
        return Ok(());
    }
    if !write_gate("tmutil:addexclusion")? {
        return Ok(());
    }
    if !try_claim_exclusion(path) {
        return Ok(());
    }
    let target = path.to_path_buf();
    let run_job = move || {
        let p = target.to_string_lossy();
        if run_ok("tmutil", &["addexclusion", &p], "exclude_from_backup").is_ok() {
            write_marker_best_effort(&target);
        } else if let Ok(mut guard) = excluded_set().lock() {
            guard.remove(&target);
        }
    };
    if let Ok(handle) = tokio::runtime::Handle::try_current() {
        handle.spawn(async move {
            let _ = tokio::task::spawn_blocking(run_job).await;
        });
    } else {
        let _ = std::thread::Builder::new()
            .name("zastava-tmutil".into())
            .spawn(run_job);
    }
    Ok(())
}

#[cfg(test)]
pub(crate) fn clear_tmutil_cache_for_test() {
    excluded_set()
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .clear();
}
