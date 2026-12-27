//! Native Unix (macOS `libproc` / Linux `/proc`) orphaned `mihomo` sidecar cleanup.
//!
//! Zero shell calls: reads the PID file inside the tunnel runtime directory, confirms the PID
//! is alive AND its executable image path is a `mihomo` binary inside `dir` (or the app's exe
//! directory), then sends `SIGTERM`, waits up to 2s, and falls back to `SIGKILL`.

use std::fs;
use std::path::Path;
#[cfg(unix)]
use std::time::{Duration, Instant};

pub(super) const SIDECAR_PID_FILE_NAME: &str = "mihomo-sidecar.pid";

#[cfg(unix)]
const SIGTERM_GRACE_TIMEOUT: Duration = Duration::from_secs(2);
#[cfg(unix)]
const KILL_CONFIRM_TIMEOUT: Duration = Duration::from_millis(500);
#[cfg(unix)]
const POLL_INTERVAL: Duration = Duration::from_millis(50);

pub(super) fn write_sidecar_pid_file(runtime_dir: &Path, pid: u32) {
    if pid == 0 {
        return;
    }
    let _ = fs::create_dir_all(runtime_dir);
    let final_path = runtime_dir.join(SIDECAR_PID_FILE_NAME);
    let tmp_path = runtime_dir.join(format!(".mihomo-sidecar.pid.{}", std::process::id()));
    let content = format!("{pid}\n");
    if fs::write(&tmp_path, content.as_bytes()).is_ok() {
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = fs::set_permissions(&tmp_path, fs::Permissions::from_mode(0o600));
        }
        if fs::rename(&tmp_path, &final_path).is_err() {
            let _ = fs::remove_file(&tmp_path);
        }
    }
}

pub(super) fn remove_sidecar_pid_file(runtime_dir: &Path) {
    let _ = fs::remove_file(runtime_dir.join(SIDECAR_PID_FILE_NAME));
}

#[cfg(any(unix, test))]
pub(super) fn read_sidecar_pid_file(runtime_dir: &Path) -> Option<u32> {
    let raw = fs::read_to_string(runtime_dir.join(SIDECAR_PID_FILE_NAME)).ok()?;
    raw.trim().parse::<u32>().ok().filter(|&p| p > 0)
}

/// Returns `true` only when `exe_path` points to a `mihomo` binary residing inside `dir`
/// (or inside `exe_dir`, where bundled sidecars live).
#[cfg(any(unix, test))]
pub(super) fn is_mihomo_path_in_dir(exe_path: &Path, dir: &Path, exe_dir: Option<&Path>) -> bool {
    let Some(name) = exe_path.file_name().and_then(|n| n.to_str()) else {
        return false;
    };
    let lower = name.to_ascii_lowercase();
    let looks_like_mihomo = lower == "mihomo" || lower.starts_with("mihomo-");
    if !looks_like_mihomo {
        return false;
    }
    let norm = |p: &Path| fs::canonicalize(p).unwrap_or_else(|_| p.to_path_buf());
    let exe_norm = norm(exe_path);
    let in_dir = exe_norm.starts_with(norm(dir));
    let in_exe_dir = exe_dir.is_some_and(|ed| exe_norm.starts_with(norm(ed)));
    in_dir || in_exe_dir
}

#[cfg(unix)]
use super::unix_proc_path::query_pid_exe_path;

#[cfg(unix)]
fn is_pid_alive_unix(pid: u32) -> bool {
    let Ok(raw) = libc::pid_t::try_from(pid) else {
        return false;
    };
    if raw <= 0 {
        return false;
    }
    // SAFETY: `kill(pid, 0)` checks existence without delivering a signal.
    let rc = unsafe { libc::kill(raw, 0) };
    rc == 0 || std::io::Error::last_os_error().raw_os_error() == Some(libc::EPERM)
}

#[cfg(unix)]
fn terminate_verified_pid(pid: u32, dir: &Path, exe_dir: Option<&Path>) {
    if pid == 0 || pid == std::process::id() || !is_pid_alive_unix(pid) {
        return;
    }
    let Some(exe_path) = query_pid_exe_path(pid) else {
        return;
    };
    if !is_mihomo_path_in_dir(&exe_path, dir, exe_dir) {
        return;
    }
    let Ok(raw) = libc::pid_t::try_from(pid) else {
        return;
    };
    // SAFETY: PID ownership was verified against `mihomo` path inside `dir`/`exe_dir`.
    if unsafe { libc::kill(raw, libc::SIGTERM) } == 0 {
        let deadline = Instant::now() + SIGTERM_GRACE_TIMEOUT;
        while Instant::now() < deadline {
            if !is_pid_alive_unix(pid) {
                return;
            }
            std::thread::sleep(POLL_INTERVAL);
        }
    }
    if is_pid_alive_unix(pid) {
        // SAFETY: Process survived SIGTERM grace window; escalate to SIGKILL.
        unsafe {
            let _ = libc::kill(raw, libc::SIGKILL);
        }
        let deadline = Instant::now() + KILL_CONFIRM_TIMEOUT;
        while Instant::now() < deadline && is_pid_alive_unix(pid) {
            std::thread::sleep(POLL_INTERVAL);
        }
    }
}

/// Terminates any orphaned `mihomo` process recorded under `dir` (`mihomo-sidecar.pid` or
/// `tunnel-helper.pid`) after verifying the PID belongs to a `mihomo` binary inside `dir`.
#[cfg(any(unix, test))]
pub(super) fn terminate_orphaned_mihomo_in_dir(dir: &Path) {
    #[cfg(unix)]
    {
        let exe_dir = std::env::current_exe()
            .ok()
            .and_then(|p| p.parent().map(Path::to_path_buf));
        let mut candidates = Vec::new();
        if let Some(pid) = read_sidecar_pid_file(dir) {
            candidates.push(pid);
        }
        let helper_pid_file = dir.join(super::profile_store::HELPER_PID_FILE_NAME);
        if let Some(meta) = super::wintun_helper_cli::read_helper_pid_metadata(&helper_pid_file)
            && !candidates.contains(&meta.mihomo_pid)
        {
            candidates.push(meta.mihomo_pid);
        }
        for pid in candidates {
            terminate_verified_pid(pid, dir, exe_dir.as_deref());
        }
        remove_sidecar_pid_file(dir);
    }
    #[cfg(not(unix))]
    {
        let _ = dir;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::tempdir;

    #[test]
    fn is_mihomo_path_in_dir_checks_name_and_directory() {
        let dir = Path::new("/tmp/zastava-test/tunnel");
        let exe_dir = Path::new("/Applications/Zastava.app/Contents/MacOS");
        assert!(is_mihomo_path_in_dir(
            Path::new("/tmp/zastava-test/tunnel/mihomo"),
            dir,
            Some(exe_dir)
        ));
        assert!(is_mihomo_path_in_dir(
            Path::new("/Applications/Zastava.app/Contents/MacOS/mihomo-arm64"),
            dir,
            Some(exe_dir)
        ));
        assert!(!is_mihomo_path_in_dir(
            Path::new("/opt/other/mihomo"),
            dir,
            Some(exe_dir)
        ));
        assert!(!is_mihomo_path_in_dir(
            Path::new("/tmp/zastava-test/tunnel/python3"),
            dir,
            Some(exe_dir)
        ));
    }

    #[test]
    fn pid_file_roundtrip_and_non_mihomo_process_is_not_killed() {
        let dir = tempdir().unwrap();
        write_sidecar_pid_file(dir.path(), 12345);
        assert_eq!(read_sidecar_pid_file(dir.path()), Some(12345));
        remove_sidecar_pid_file(dir.path());
        assert_eq!(read_sidecar_pid_file(dir.path()), None);

        #[cfg(unix)]
        {
            let mut child = std::process::Command::new("/bin/sleep")
                .arg("30")
                .spawn()
                .unwrap();
            let pid = child.id();
            write_sidecar_pid_file(dir.path(), pid);
            terminate_orphaned_mihomo_in_dir(dir.path());
            assert!(
                child.try_wait().unwrap().is_none(),
                "non-mihomo process must never be terminated"
            );
            assert!(!dir.path().join(SIDECAR_PID_FILE_NAME).exists());
            let _ = child.kill();
            let _ = child.wait();
        }
    }
}
