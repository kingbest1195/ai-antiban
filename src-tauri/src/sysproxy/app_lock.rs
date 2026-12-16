use super::{fs, journal};
use std::path::Path;
use std::sync::Mutex;

/// The app lock of this process (held until it exits; the OS drops it with the process).
static APP_LOCK: Mutex<Option<fs::FsLock>> = Mutex::new(None);

/// Takes the lock that marks "a Zastava is running on this data directory" and keeps it for the
/// life of the process. Unlike the journal lock (held for one operation) it is long-lived, so a
/// `--cleanup` started while the app runs can tell and leaves the app's PAC alone. A second call
/// in the same process does nothing. `Locked` when another process holds it.
pub(crate) fn hold_app_lock(
    fs: &dyn fs::Fs,
    data_dir: &Path,
) -> Result<(), journal::JournalError> {
    let mut slot = APP_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    if slot.is_some() {
        return Ok(());
    }
    *slot = Some(take_app_lock(fs, data_dir)?);
    Ok(())
}

pub(in crate::sysproxy) fn take_app_lock(
    fs: &dyn fs::Fs,
    data_dir: &Path,
) -> Result<fs::FsLock, journal::JournalError> {
    fs.create_private_dir_all(&journal::ownership_dir(data_dir))
        .map_err(|e| journal::JournalError::Io("create_dir", e.kind()))?;
    fs.try_lock(&journal::app_lock_path(data_dir))
        .map_err(|e| match e {
            fs::LockError::Held => journal::JournalError::Locked,
            fs::LockError::Io(k) => journal::JournalError::Io("app_lock", k),
        })
}

/// What `--cleanup` may do on `data_dir`: `Ok(Some(lock))` - no app is running, go on (the lock
/// keeps an app from starting in the middle of it); `Ok(None)` - a running app holds the app lock
/// and restores its own settings, so nothing is touched.
pub(crate) fn cleanup_cli_gate(
    fs: &dyn fs::Fs,
    data_dir: &Path,
) -> Result<Option<fs::FsLock>, journal::JournalError> {
    match take_app_lock(fs, data_dir) {
        Ok(lock) => Ok(Some(lock)),
        Err(journal::JournalError::Locked) => Ok(None),
        Err(e) => Err(e),
    }
}
