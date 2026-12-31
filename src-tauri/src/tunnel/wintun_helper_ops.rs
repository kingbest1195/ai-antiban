//! Windows CRT command-line quoting and graceful stop helpers for `--tunnel-helper`.

use std::io::{Read, Seek, SeekFrom};
use std::path::{Path, PathBuf};
use std::process::{Child, Stdio};
use std::time::{Duration, Instant};

/// Win32 creation flags: `CREATE_NO_WINDOW | CREATE_NEW_PROCESS_GROUP` so `mihomo.exe` runs
/// headless in its own process group and can receive `CTRL_BREAK_EVENT` safely.
#[cfg_attr(not(target_os = "windows"), allow(dead_code))]
pub(super) const CREATE_NO_WINDOW_NEW_GROUP: u32 = 0x0800_0000 | 0x0000_0200;

/// Grace period given to `mihomo` to clean up TUN routes/adapter before forced termination.
pub const HELPER_GRACEFUL_STOP_TIMEOUT: Duration = Duration::from_secs(4);

/// Delay after `PATCH /configs {"tun":{"enable":false}}` so `mihomo` tears down Wintun,
/// routes, and DNS hijack before termination signals are sent.
pub(super) const TUN_DISABLE_SETTLE_DELAY: Duration = Duration::from_millis(400);

pub(super) const MIHOMO_WINTUN_LOG_FILE: &str = "mihomo-wintun.log";
pub(super) const MIHOMO_CACHE_DB_FILE: &str = "cache.db";

const STOP_POLL_INTERVAL: Duration = Duration::from_millis(50);

/// Returns `<runtime_dir>/mihomo-wintun.log`.
pub fn mihomo_wintun_log_path(runtime_dir: &Path) -> PathBuf {
    runtime_dir.join(MIHOMO_WINTUN_LOG_FILE)
}

/// Best-effort removal of `mihomo`'s persistent FakeIP `cache.db` so stale entries never
/// poison subsequent starts, mode switches, or third-party VPN coexistence.
pub(super) fn remove_cache_db_best_effort(runtime_dir: &Path) {
    let _ = std::fs::remove_file(runtime_dir.join(MIHOMO_CACHE_DB_FILE));
}

/// Opens (truncating per launch) `<runtime_dir>/mihomo-wintun.log` and clones the handle
/// so both stdout and stderr of `mihomo.exe` are captured without pipes that could deadlock.
pub(super) fn open_mihomo_log_stdio(runtime_dir: &Path) -> (Stdio, Stdio) {
    let _ = std::fs::create_dir_all(runtime_dir);
    let log_path = mihomo_wintun_log_path(runtime_dir);
    match std::fs::File::create(&log_path) {
        Ok(stdout_file) => match stdout_file.try_clone() {
            Ok(stderr_file) => (Stdio::from(stdout_file), Stdio::from(stderr_file)),
            Err(_) => (Stdio::from(stdout_file), Stdio::null()),
        },
        Err(_) => (Stdio::null(), Stdio::null()),
    }
}

/// Reads the trailing up to `max_bytes` bytes of `<runtime_dir>/mihomo-wintun.log`.
pub fn read_mihomo_wintun_log_tail_in(runtime_dir: &Path, max_bytes: usize) -> Option<String> {
    if max_bytes == 0 {
        return None;
    }
    let path = mihomo_wintun_log_path(runtime_dir);
    let mut file = std::fs::File::open(path).ok()?;
    let len = file.metadata().ok()?.len();
    if len == 0 {
        return None;
    }
    let cap = max_bytes as u64;
    if len > cap {
        let neg_offset = i64::try_from(cap).ok()?.checked_neg()?;
        file.seek(SeekFrom::End(neg_offset)).ok()?;
    }
    let mut buf = Vec::with_capacity(len.min(cap) as usize);
    file.read_to_end(&mut buf).ok()?;
    if buf.is_empty() {
        return None;
    }
    Some(String::from_utf8_lossy(&buf).into_owned())
}

/// Reads the trailing up to `max_bytes` bytes of the default `<app_data_dir>/tunnel/mihomo-wintun.log`.
pub fn read_mihomo_wintun_log_tail(max_bytes: usize) -> Option<String> {
    let runtime_dir = crate::sysproxy::default_app_data_dir()?.join("tunnel");
    read_mihomo_wintun_log_tail_in(&runtime_dir, max_bytes)
}

/// Reads the first `head_bytes` and trailing `tail_bytes` of `<runtime_dir>/mihomo-wintun.log`,
/// joining them with `... [truncated N bytes] ...` when the file exceeds `head_bytes + tail_bytes`.
pub fn read_mihomo_wintun_log_head_and_tail_in(
    runtime_dir: &Path,
    head_bytes: usize,
    tail_bytes: usize,
) -> Option<String> {
    if head_bytes == 0 && tail_bytes == 0 {
        return None;
    }
    let path = mihomo_wintun_log_path(runtime_dir);
    let mut file = std::fs::File::open(path).ok()?;
    let len = file.metadata().ok()?.len();
    if len == 0 {
        return None;
    }
    let total_cap = (head_bytes as u64).saturating_add(tail_bytes as u64);
    if len <= total_cap {
        let mut buf = Vec::with_capacity(len as usize);
        file.read_to_end(&mut buf).ok()?;
        return (!buf.is_empty()).then(|| String::from_utf8_lossy(&buf).into_owned());
    }
    let mut head_buf = vec![0u8; head_bytes];
    if head_bytes > 0 {
        let n = file.read(&mut head_buf).ok()?;
        head_buf.truncate(n);
    }
    let mut tail_buf = Vec::with_capacity(tail_bytes);
    if tail_bytes > 0 {
        let neg_offset = i64::try_from(tail_bytes).ok()?.checked_neg()?;
        file.seek(SeekFrom::End(neg_offset)).ok()?;
        file.read_to_end(&mut tail_buf).ok()?;
    }
    let truncated = len.saturating_sub((head_buf.len() + tail_buf.len()) as u64);
    let head_str = String::from_utf8_lossy(&head_buf);
    let tail_str = String::from_utf8_lossy(&tail_buf);
    if head_buf.is_empty() {
        return Some(tail_str.into_owned());
    }
    if tail_buf.is_empty() {
        return Some(head_str.into_owned());
    }
    Some(format!(
        "{head_str}\n... [truncated {truncated} bytes] ...\n{tail_str}"
    ))
}

/// Reads the startup head + trailing tail of `<app_data_dir>/tunnel/mihomo-wintun.log`.
pub fn read_mihomo_wintun_log_head_and_tail(
    head_bytes: usize,
    tail_bytes: usize,
) -> Option<String> {
    let runtime_dir = crate::sysproxy::default_app_data_dir()?.join("tunnel");
    read_mihomo_wintun_log_head_and_tail_in(&runtime_dir, head_bytes, tail_bytes)
}

/// Quotes a single command-line argument following Windows `CommandLineToArgvW` / CRT rules.
/// Properly doubles backslashes preceding embedded quotes and trailing backslashes so paths
/// like `C:\Users\Имя\dir\`, `C:\Program Files\Zastava\`, and `C:\a\\` round-trip verbatim.
pub fn quote_windows_arg(arg: &str) -> String {
    let needs_quotes = arg.is_empty()
        || arg
            .chars()
            .any(|c| matches!(c, ' ' | '\t' | '\n' | '\r' | '\x0b' | '"'))
        || arg.ends_with('\\');
    if !needs_quotes {
        return arg.to_string();
    }
    let mut out = String::with_capacity(arg.len() + 4);
    out.push('"');
    let mut backslashes = 0usize;
    for ch in arg.chars() {
        match ch {
            '\\' => backslashes += 1,
            '"' => {
                for _ in 0..(backslashes * 2 + 1) {
                    out.push('\\');
                }
                out.push('"');
                backslashes = 0;
            }
            _ => {
                for _ in 0..backslashes {
                    out.push('\\');
                }
                out.push(ch);
                backslashes = 0;
            }
        }
    }
    for _ in 0..(backslashes * 2) {
        out.push('\\');
    }
    out.push('"');
    out
}

/// Builds the `--tunnel-helper` parameter string with CRT-safe Windows argument quoting.
pub(super) fn build_helper_params_string(
    config: &Path,
    mihomo: &Path,
    controller_port: u16,
    secret_file: &Path,
    journal: &Path,
    pid_file: &Path,
    parent_pid: Option<u32>,
) -> String {
    let mut base = format!(
        "--tunnel-helper --config {} --mihomo {} --controller-port {} --secret-file {} --journal {} --pid-file {}",
        quote_windows_arg(&config.to_string_lossy()),
        quote_windows_arg(&mihomo.to_string_lossy()),
        controller_port,
        quote_windows_arg(&secret_file.to_string_lossy()),
        quote_windows_arg(&journal.to_string_lossy()),
        quote_windows_arg(&pid_file.to_string_lossy()),
    );
    if let Some(pid) = parent_pid.filter(|&p| p > 0) {
        base.push_str(&format!(" --parent-pid {pid}"));
    }
    base
}

#[cfg(target_os = "windows")]
mod signal {
    use std::time::Duration;

    const CTRL_C_EVENT: u32 = 0;
    const CTRL_BREAK_EVENT: u32 = 1;

    #[link(name = "kernel32")]
    unsafe extern "system" {
        fn AttachConsole(dw_process_id: u32) -> i32;
        fn FreeConsole() -> i32;
        fn SetConsoleCtrlHandler(
            handler_routine: Option<unsafe extern "system" fn(u32) -> i32>,
            add: i32,
        ) -> i32;
        fn GenerateConsoleCtrlEvent(dw_ctrl_event: u32, dw_process_group_id: u32) -> i32;
    }

    unsafe extern "system" fn ignore_ctrl_break(ctrl_type: u32) -> i32 {
        // `SetConsoleCtrlHandler(NULL, TRUE)` ignores CTRL_C only; a real handler is
        // required so the helper itself is never terminated by CTRL_BREAK_EVENT.
        if ctrl_type == CTRL_C_EVENT || ctrl_type == CTRL_BREAK_EVENT {
            1
        } else {
            0
        }
    }

    pub fn try_send_graceful_stop(pid: u32) -> bool {
        if pid == 0 {
            return false;
        }
        // SAFETY: `AttachConsole` only attaches if the helper has no console and `pid` owns one.
        if unsafe { AttachConsole(pid) } == 0 {
            return false;
        }
        // SAFETY: `ignore_ctrl_break` is a pure extern "system" fn with static lifetime.
        let handler_ok = unsafe { SetConsoleCtrlHandler(Some(ignore_ctrl_break), 1) } != 0;
        let sent = if handler_ok {
            // SAFETY: Target `mihomo.exe` runs in its own process group (`dw_process_group_id == pid`).
            unsafe { GenerateConsoleCtrlEvent(CTRL_BREAK_EVENT, pid) != 0 }
        } else {
            false
        };
        if sent {
            std::thread::sleep(Duration::from_millis(20));
        }
        // SAFETY: Releases the console we just attached before removing our ctrl handler.
        unsafe {
            let _ = FreeConsole();
            if handler_ok {
                let _ = SetConsoleCtrlHandler(Some(ignore_ctrl_break), 0);
            }
        }
        sent
    }
}

#[cfg(unix)]
mod signal {
    pub fn try_send_graceful_stop(pid: u32) -> bool {
        let Ok(raw) = libc::pid_t::try_from(pid) else {
            return false;
        };
        if raw <= 0 {
            return false;
        }
        // SAFETY: Sends standard POSIX `SIGTERM` to our own spawned child process.
        unsafe { libc::kill(raw, libc::SIGTERM) == 0 }
    }
}

#[cfg(not(any(target_os = "windows", unix)))]
mod signal {
    pub fn try_send_graceful_stop(_pid: u32) -> bool {
        false
    }
}

/// Requests graceful child shutdown and waits up to `grace`, falling back to `child.kill()`
/// only if the child does not exit within `grace`.
pub fn wait_or_terminate_child(child: &mut Child, grace: Duration) {
    if matches!(child.try_wait(), Ok(Some(_))) {
        return;
    }
    let signaled = signal::try_send_graceful_stop(child.id());
    if signaled && !grace.is_zero() {
        let deadline = Instant::now() + grace;
        while Instant::now() < deadline {
            match child.try_wait() {
                Ok(Some(_)) | Err(_) => return,
                Ok(None) => std::thread::sleep(STOP_POLL_INTERVAL),
            }
        }
    }
    let _ = child.kill();
    let _ = child.wait();
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Exact `CommandLineToArgvW` / MSVC CRT decoder for round-trip verification.
    fn decode_windows_arg(quoted: &str) -> String {
        let chars: Vec<char> = quoted.chars().collect();
        let (mut i, mut in_quotes, mut out) = (0usize, false, String::new());
        while i < chars.len() {
            let mut bs = 0usize;
            while i < chars.len() && chars[i] == '\\' {
                bs += 1;
                i += 1;
            }
            if i < chars.len() && chars[i] == '"' {
                for _ in 0..(bs / 2) {
                    out.push('\\');
                }
                if bs.is_multiple_of(2) {
                    in_quotes = !in_quotes;
                } else {
                    out.push('"');
                }
                i += 1;
            } else {
                for _ in 0..bs {
                    out.push('\\');
                }
                if i < chars.len() {
                    out.push(chars[i]);
                    i += 1;
                }
            }
        }
        let _ = in_quotes;
        out
    }

    #[test]
    fn quote_windows_arg_handles_cyrillic_spaces_quotes_and_trailing_backslashes() {
        let cases = [
            (r"C:\plain\file.json", r"C:\plain\file.json"),
            (r"C:\Users\Имя\dir\", r#""C:\Users\Имя\dir\\""#),
            (
                r"C:\Program Files\Zastava\",
                r#""C:\Program Files\Zastava\\""#,
            ),
            (r"C:\a\\", r#""C:\a\\\\""#),
            (r#"C:\dir\a"b\"#, r#""C:\dir\a\"b\\""#),
            (r#"C:\dir\\"x"#, r#""C:\dir\\\\\"x""#),
            ("", r#""""#),
        ];
        for (input, expected) in cases {
            let encoded = quote_windows_arg(input);
            assert_eq!(encoded, expected, "input={input:?}");
            assert_eq!(
                decode_windows_arg(&encoded),
                input,
                "round-trip failed for input={input:?} encoded={encoded:?}"
            );
        }
    }

    #[test]
    fn build_helper_params_quotes_all_paths_and_appends_parent_pid() {
        let params = build_helper_params_string(
            Path::new(r"C:\Users\Имя\AppData\mihomo-runtime.json"),
            Path::new(r"C:\Program Files\Zastava\mihomo.exe"),
            19090,
            Path::new(r"C:\a\\"),
            Path::new(r"C:\Users\Имя\dir\"),
            Path::new(r#"C:\tmp\a"b.pid"#),
            Some(4242),
        );
        assert!(params.contains(r"--config C:\Users\Имя\AppData\mihomo-runtime.json"));
        assert!(params.contains(r#"--mihomo "C:\Program Files\Zastava\mihomo.exe""#));
        assert!(params.contains("--controller-port 19090"));
        assert!(params.contains(r#"--secret-file "C:\a\\\\""#));
        assert!(params.contains(r#"--journal "C:\Users\Имя\dir\\""#));
        assert!(params.contains(r#"--pid-file "C:\tmp\a\"b.pid""#));
        assert!(params.ends_with("--parent-pid 4242"));
    }
}
