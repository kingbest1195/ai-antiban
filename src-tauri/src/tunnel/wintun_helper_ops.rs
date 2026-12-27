//! Windows CRT command-line quoting and graceful stop helpers for `--tunnel-helper`.

use std::path::Path;
use std::process::Child;
use std::time::{Duration, Instant};

/// Win32 creation flags: `CREATE_NO_WINDOW | CREATE_NEW_PROCESS_GROUP` so `mihomo.exe` runs
/// headless in its own process group and can receive `CTRL_BREAK_EVENT` safely.
#[cfg_attr(not(target_os = "windows"), allow(dead_code))]
pub(super) const CREATE_NO_WINDOW_NEW_GROUP: u32 = 0x0800_0000 | 0x0000_0200;

/// Grace period given to `mihomo` to clean up TUN routes/adapter before forced termination.
pub const HELPER_GRACEFUL_STOP_TIMEOUT: Duration = Duration::from_secs(4);

const STOP_POLL_INTERVAL: Duration = Duration::from_millis(50);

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
