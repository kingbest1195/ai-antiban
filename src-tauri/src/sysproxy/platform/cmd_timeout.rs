//! Bounded-timeout subprocess runner for `RealPlatform` OS commands (`networksetup`, `scutil`, etc.).
//!
//! Prevents `OS_OPS` from deadlocking indefinitely if `configd` or `SystemConfiguration` wedges
//! after macOS sleep/wake.

use std::io::{Read, Write};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

use super::{PResult, PlatformError};

pub(super) const OS_CMD_TIMEOUT: Duration = Duration::from_secs(8);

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

    if let Some(bytes) = stdin_bytes
        && let Some(mut stdin) = child.stdin.take()
    {
        let _ = stdin.write_all(bytes);
        drop(stdin);
    }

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
                    let _ = child.kill();
                    let _ = child.wait();
                    crate::diagnostics::record(
                        "sysproxy",
                        &format!(
                            "{op}: {program} timed out after {}ms (killed)",
                            timeout.as_millis()
                        ),
                    );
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
        let mut cmd = {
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
        let mut cmd = Command::new("cat");
        #[cfg(windows)]
        let mut cmd = {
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
        let _ = &mut cmd;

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
}
