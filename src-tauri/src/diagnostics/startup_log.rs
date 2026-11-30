//! Non-blocking, size-bounded persistent startup and autostart diagnostic log.
//!
//! Writes sanitized, Zero-PII lifecycle lines to:
//! - macOS: `~/Library/Logs/Zastava/autostart.log`
//! - Windows / other: `<app_data_dir>/logs/startup.log`
//!
//! Rotates once the active file reaches [`STARTUP_LOG_MAX_BYTES`] (256 KiB).

use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::mpsc::{self, SyncSender};
use std::sync::{Mutex, OnceLock};

use super::sanitize_single_line;
use crate::core::redact::sanitize_diagnostic_text;

pub const STARTUP_LOG_MAX_BYTES: u64 = 256 * 1024;
const CHANNEL_CAPACITY: usize = 128;

static LOG_TX: OnceLock<SyncSender<(PathBuf, String)>> = OnceLock::new();
static LOG_PATH: Mutex<Option<PathBuf>> = Mutex::new(None);

/// Resolves the startup log file path for the given platform parameters.
pub fn resolve_startup_log_path_for(
    is_macos: bool,
    home_dir: Option<&Path>,
    app_data_dir: Option<&Path>,
) -> Option<PathBuf> {
    if is_macos && let Some(home) = home_dir {
        return Some(
            home.join("Library")
                .join("Logs")
                .join("Zastava")
                .join("autostart.log"),
        );
    }
    app_data_dir.map(|dir| dir.join("logs").join("startup.log"))
}

/// Resolves the active platform startup log file path.
pub fn current_startup_log_path(app_data_dir: Option<&Path>) -> Option<PathBuf> {
    let home = std::env::var_os("HOME")
        .or_else(|| std::env::var_os("USERPROFILE"))
        .map(PathBuf::from);
    resolve_startup_log_path_for(cfg!(target_os = "macos"), home.as_deref(), app_data_dir)
}

/// Resolved startup log path pinned by [`init_startup_log`] (if any).
pub fn startup_log_path() -> Option<PathBuf> {
    LOG_PATH.lock().ok().and_then(|g| g.clone())
}

/// Initializes the persistent startup log path and spawns the background writer thread.
/// Safe to call multiple times; never blocks the caller.
pub fn init_startup_log(app_data_dir: Option<&Path>) {
    if let Some(path) = current_startup_log_path(app_data_dir)
        && let Ok(mut slot) = LOG_PATH.lock()
    {
        *slot = Some(path);
    }
    if !crate::sysproxy::os_effects_enabled() {
        return;
    }
    let _ = LOG_TX.get_or_init(|| {
        let (tx, rx) = mpsc::sync_channel::<(PathBuf, String)>(CHANNEL_CAPACITY);
        let _ = std::thread::Builder::new()
            .name("zastava-startup-log".to_string())
            .spawn(move || {
                while let Ok((path, line)) = rx.recv() {
                    let _ = append_with_rotation(&path, &line, STARTUP_LOG_MAX_BYTES);
                }
            });
        tx
    });
}

/// Appends one sanitized line to the persistent startup log without blocking.
/// Also mirrors the event into the in-memory diagnostic ring buffer.
pub fn record_startup(stage: &str, message: &str) {
    let clean = sanitize_single_line(&sanitize_diagnostic_text(message));
    if clean.is_empty() {
        return;
    }
    super::record(&format!("startup:{stage}"), &clean);

    if !crate::sysproxy::os_effects_enabled() {
        return;
    }
    let Some(path) = LOG_PATH.lock().ok().and_then(|g| g.clone()) else {
        return;
    };
    let Some(tx) = LOG_TX.get() else {
        return;
    };
    let ts = chrono::Local::now().format("%Y-%m-%d %H:%M:%S%.3f");
    let pid = std::process::id();
    let ver = env!("CARGO_PKG_VERSION");
    let line = format!("[{ts}] [v{ver}] [pid={pid}] [{stage}] {clean}");
    let _ = tx.try_send((path, line));
}

/// Appends `line` to `path`, rotating `path` -> `<path>.1` if its size is `>= max_bytes`.
pub fn append_with_rotation(path: &Path, line: &str, max_bytes: u64) -> std::io::Result<()> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
    }
    if max_bytes > 0
        && let Ok(meta) = fs::metadata(path)
        && meta.len() >= max_bytes
    {
        let backup = rotated_backup_path(path);
        let _ = fs::remove_file(&backup);
        let _ = fs::rename(path, &backup);
    }
    let mut file = OpenOptions::new().create(true).append(true).open(path)?;
    writeln!(file, "{line}")?;
    Ok(())
}

pub fn rotated_backup_path(path: &Path) -> PathBuf {
    let mut os = path.as_os_str().to_os_string();
    os.push(".1");
    PathBuf::from(os)
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::tempdir;

    #[test]
    fn resolves_macos_library_logs_and_windows_app_data_logs() {
        let home = Path::new("/Users/alice");
        let app_data = Path::new("/Users/alice/Library/Application Support/io.zastava.desktop");
        assert_eq!(
            resolve_startup_log_path_for(true, Some(home), Some(app_data)),
            Some(PathBuf::from(
                "/Users/alice/Library/Logs/Zastava/autostart.log"
            ))
        );
        let win_data = Path::new("zastava-win-data");
        assert_eq!(
            resolve_startup_log_path_for(false, Some(home), Some(win_data)),
            Some(win_data.join("logs").join("startup.log"))
        );
    }

    #[test]
    fn append_with_rotation_rotates_when_exceeding_max_bytes() {
        let dir = tempdir().unwrap();
        let log = dir.path().join("autostart.log");
        let first = "A".repeat(120);
        append_with_rotation(&log, &first, 100).unwrap();
        assert!(log.is_file());
        assert!(!rotated_backup_path(&log).exists());

        // Second write sees len >= 100 and rotates first entry into .1
        append_with_rotation(&log, "second-entry", 100).unwrap();
        let backup = rotated_backup_path(&log);
        assert!(backup.is_file());
        let backup_body = fs::read_to_string(&backup).unwrap();
        let current_body = fs::read_to_string(&log).unwrap();
        assert!(backup_body.contains(&first));
        assert_eq!(current_body.trim(), "second-entry");
    }
}
