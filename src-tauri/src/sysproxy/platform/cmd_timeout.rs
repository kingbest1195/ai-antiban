//! Bounded-timeout subprocess runner for `RealPlatform` OS commands (`networksetup`, `scutil`, etc.).
//!
//! Prevents `OS_OPS` from deadlocking indefinitely if `configd` or `SystemConfiguration` wedges
//! after macOS sleep/wake.

use std::io::{Read, Write};
use std::process::{Child, Command, Stdio};
use std::sync::OnceLock;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

use super::{PResult, PlatformError};

pub(super) const OS_CMD_TIMEOUT: Duration = Duration::from_secs(8);
const CONFIGD_BACKOFF_WINDOW: Duration = Duration::from_secs(15);
#[cfg(unix)]
const UNIX_SIGTERM_GRACE: Duration = Duration::from_millis(1200);

static MONO_EPOCH: OnceLock<Instant> = OnceLock::new();
static CONFIGD_BACKOFF_UNTIL_MS: AtomicU64 = AtomicU64::new(0);

fn mono_ms_now() -> u64 {
    let origin = MONO_EPOCH.get_or_init(Instant::now);
    origin.elapsed().as_millis().min(u128::from(u64::MAX)) as u64
}

pub(super) fn should_record_configd_timeout(program: &str) -> bool {
    matches!(program, "networksetup" | "scutil")
}

pub(super) fn record_configd_timeout() {
    let until = mono_ms_now().saturating_add(CONFIGD_BACKOFF_WINDOW.as_millis() as u64);
    CONFIGD_BACKOFF_UNTIL_MS.fetch_max(until, Ordering::AcqRel);
}

/// Returns `true` when `networksetup` or `scutil` recently timed out (15s stress backoff window).
pub fn is_configd_backoff_active() -> bool {
    let until = CONFIGD_BACKOFF_UNTIL_MS.load(Ordering::Acquire);
    until > 0 && mono_ms_now() < until
}

#[cfg(unix)]
unsafe extern "C" {
    fn kill(pid: i32, sig: i32) -> i32;
}

fn terminate_timed_out_child(
    child: &mut Child,
    program: &'static str,
    timeout: Duration,
    op: &str,
) {
    #[cfg(unix)]
    {
        const SIGTERM: i32 = 15;
        if let Ok(pid) = i32::try_from(child.id())
            && pid > 0
        {
            // Send SIGTERM first so networksetup/scutil releases SCPreferences/configd locks.
            unsafe {
                let _ = kill(pid, SIGTERM);
            }
            let grace_deadline = Instant::now() + UNIX_SIGTERM_GRACE;
            loop {
                match child.try_wait() {
                    Ok(Some(_)) => {
                        crate::diagnostics::record(
                            "sysproxy",
                            &format!(
                                "{op}: {program} timed out after {}ms (terminated via SIGTERM)",
                                timeout.as_millis()
                            ),
                        );
                        return;
                    }
                    Ok(None) => {
                        let now = Instant::now();
                        if now >= grace_deadline {
                            break;
                        }
                        let rem = grace_deadline.saturating_duration_since(now);
                        std::thread::sleep(rem.min(Duration::from_millis(20)));
                    }
                    Err(_) => break,
                }
            }
        }
    }
    let _ = child.kill();
    let _ = child.wait();
    crate::diagnostics::record(
        "sysproxy",
        &format!(
            "{op}: {program} timed out after {}ms (killed)",
            timeout.as_millis()
        ),
    );
}

/// Spawns `program` with `args` and optional `stdin_bytes`, waiting at most `timeout`.
/// Drains stdout/stderr on helper threads so large output cannot deadlock the pipe; kills and reaps
/// the child on timeout.
pub(super) fn run_command_with_timeout(
    program: &'static str,
    args: &[&str],
    stdin_bytes: Option<&[u8]>,
    timeout: Duration,
    op: &'static str,
) -> PResult<(bool, Option<i32>, String, String)> {
    let mut cmd = crate::sysproxy::silent_command(program);
    cmd.args(args);
    run_prepared_with_timeout(cmd, program, stdin_bytes, timeout, op)
}

pub(super) fn run_prepared_with_timeout(
    mut cmd: Command,
    program: &'static str,
    stdin_bytes: Option<&[u8]>,
    timeout: Duration,
    op: &'static str,
) -> PResult<(bool, Option<i32>, String, String)> {
    if stdin_bytes.is_some() {
        cmd.stdin(Stdio::piped());
    } else {
        cmd.stdin(Stdio::null());
    }
    cmd.stdout(Stdio::piped()).stderr(Stdio::piped());

    let mut child = cmd.spawn().map_err(|e| {
        crate::diagnostics::record(
            "sysproxy",
            &format!("{op}: failed to spawn {program}: {}", e.kind()),
        );
        PlatformError::Failed(op)
    })?;

    let stdin_owned = stdin_bytes.map(|b| b.to_vec());
    let stdin_pipe = child.stdin.take();
    let in_thread = stdin_owned.zip(stdin_pipe).map(|(bytes, mut stdin)| {
        std::thread::spawn(move || {
            let _ = stdin.write_all(&bytes);
            drop(stdin);
        })
    });

    let stdout_pipe = child.stdout.take();
    let stderr_pipe = child.stderr.take();
    let out_thread = std::thread::spawn(move || read_pipe(stdout_pipe));
    let err_thread = std::thread::spawn(move || read_pipe(stderr_pipe));

    let deadline = Instant::now() + timeout;
    let status = loop {
        match child.try_wait() {
            Ok(Some(st)) => break st,
            Ok(None) => {
                let now = Instant::now();
                if now >= deadline {
                    if should_record_configd_timeout(program) {
                        record_configd_timeout();
                    }
                    terminate_timed_out_child(&mut child, program, timeout, op);
                    return Err(PlatformError::Failed(op));
                }
                let rem = deadline.saturating_duration_since(now);
                std::thread::sleep(rem.min(Duration::from_millis(20)));
            }
            Err(e) => {
                let _ = child.kill();
                let _ = child.wait();
                crate::diagnostics::record(
                    "sysproxy",
                    &format!("{op}: try_wait failed for {program}: {}", e.kind()),
                );
                return Err(PlatformError::Failed(op));
            }
        }
    };

    if let Some(t) = in_thread {
        let _ = t.join();
    }
    let stdout_bytes = out_thread.join().unwrap_or_default();
    let stderr_bytes = err_thread.join().unwrap_or_default();
    Ok((
        status.success(),
        status.code(),
        String::from_utf8_lossy(&stdout_bytes).into_owned(),
        String::from_utf8_lossy(&stderr_bytes).into_owned(),
    ))
}

fn read_pipe<R: Read>(pipe: Option<R>) -> Vec<u8> {
    let mut buf = Vec::new();
    if let Some(mut r) = pipe {
        let _ = r.read_to_end(&mut buf);
    }
    buf
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn timeout_kills_hanging_command_without_deadlock() {
        #[cfg(unix)]
        let mut cmd = Command::new("sh");
        #[cfg(unix)]
        cmd.args(["-c", "sleep 10"]);
        #[cfg(windows)]
        let cmd = {
            use std::os::windows::process::CommandExt;
            let mut c = Command::new("cmd");
            c.args(["/c", "ping -n 10 127.0.0.1 >nul"])
                .creation_flags(0x08000000);
            c
        };

        let start = Instant::now();
        let err = run_prepared_with_timeout(
            cmd,
            "sleep-hang-test",
            None,
            Duration::from_millis(120),
            "timeout_test",
        )
        .unwrap_err();
        assert_eq!(err, PlatformError::Failed("timeout_test"));
        assert!(start.elapsed() < Duration::from_secs(3));
    }

    #[test]
    fn completes_fast_command_with_stdin_and_stdout() {
        #[cfg(unix)]
        let cmd = Command::new("cat");
        #[cfg(windows)]
        let cmd = {
            use std::os::windows::process::CommandExt;
            let mut c = Command::new("cmd");
            c.args(["/c", "echo hello-timeout-ok"])
                .creation_flags(0x08000000);
            c
        };
        #[cfg(unix)]
        let stdin_data = Some(b"hello-timeout-ok\n".as_slice());
        #[cfg(windows)]
        let stdin_data = None;

        let (ok, code, stdout, _) = run_prepared_with_timeout(
            cmd,
            "fast-echo-test",
            stdin_data,
            Duration::from_secs(2),
            "fast_test",
        )
        .unwrap();
        assert!(ok);
        assert_eq!(code, Some(0));
        assert!(stdout.contains("hello-timeout-ok"));
    }

    #[cfg(unix)]
    #[test]
    fn timeout_sends_sigterm_before_sigkill_on_unix() {
        let dir = tempfile::tempdir().unwrap();
        let marker = dir.path().join("sigterm_seen");
        let script = format!(
            "trap 'echo term > \"{}\"; kill $! 2>/dev/null; exit 0' TERM; sleep 10 & wait $!",
            marker.display()
        );
        let mut cmd = Command::new("sh");
        cmd.args(["-c", &script]);

        let start = Instant::now();
        let err = run_prepared_with_timeout(
            cmd,
            "sigterm-test",
            None,
            Duration::from_millis(120),
            "sigterm_test",
        )
        .unwrap_err();
        assert_eq!(err, PlatformError::Failed("sigterm_test"));
        assert!(marker.exists(), "child must receive SIGTERM before SIGKILL");
        assert!(
            start.elapsed() < Duration::from_millis(1000),
            "clean SIGTERM exit should complete well before 1200ms SIGKILL fallback"
        );
    }

    #[test]
    fn configd_timeout_backoff_activates_for_networksetup_and_scutil() {
        struct ResetBackoff;
        impl Drop for ResetBackoff {
            fn drop(&mut self) {
                CONFIGD_BACKOFF_UNTIL_MS.store(0, Ordering::Release);
            }
        }
        let _reset = ResetBackoff;
        assert!(should_record_configd_timeout("networksetup"));
        assert!(should_record_configd_timeout("scutil"));
        assert!(!should_record_configd_timeout("launchctl"));

        CONFIGD_BACKOFF_UNTIL_MS.store(0, Ordering::Release);
        assert!(!is_configd_backoff_active());
        record_configd_timeout();
        assert!(is_configd_backoff_active());
    }

    #[cfg(unix)]
    #[test]
    fn timeout_does_not_deadlock_when_child_ignores_large_stdin() {
        let mut cmd = Command::new("sh");
        cmd.args(["-c", "sleep 10"]);
        let large_stdin = vec![b'x'; 256 * 1024];

        let start = Instant::now();
        let err = run_prepared_with_timeout(
            cmd,
            "stdin-hang-test",
            Some(&large_stdin),
            Duration::from_millis(120),
            "stdin_timeout_test",
        )
        .unwrap_err();
        assert_eq!(err, PlatformError::Failed("stdin_timeout_test"));
        assert!(start.elapsed() < Duration::from_secs(3));
    }
}
