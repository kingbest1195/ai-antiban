//! Native `ShellExecuteW("open")` for opening a folder/file in Explorer without spawning
//! `explorer.exe`/`cmd` (Zero-LOLBin).

use std::path::Path;

/// Opens `path` (folder or file) with the shell's default handler.
#[cfg(target_os = "windows")]
pub fn open_path(path: &Path) -> Result<(), String> {
    use windows::Win32::UI::Shell::ShellExecuteW;
    use windows::Win32::UI::WindowsAndMessaging::SW_SHOWNORMAL;
    use windows::core::PCWSTR;

    let verb = super::encode_wide_nul("open");
    let target = super::encode_wide_nul(&path.to_string_lossy());
    // SAFETY: `verb` and `target` are NUL-terminated UTF-16 buffers alive for the whole call.
    let result = unsafe {
        ShellExecuteW(
            None,
            PCWSTR(verb.as_ptr()),
            PCWSTR(target.as_ptr()),
            PCWSTR::null(),
            PCWSTR::null(),
            SW_SHOWNORMAL,
        )
    };
    // Per the Win32 contract, values greater than 32 mean success.
    if result.0 as isize > 32 {
        Ok(())
    } else {
        Err(format!(
            "ShellExecuteW failed with code {}",
            result.0 as isize
        ))
    }
}

/// Non-Windows stub: callers use their own platform opener.
#[cfg(not(target_os = "windows"))]
pub fn open_path(_path: &Path) -> Result<(), String> {
    Err("ShellExecuteW is only available on Windows".to_string())
}

/// Posts `WM_CLOSE` to all top-level windows belonging to any PID in `pids` (Zero-LOLBin).
/// Returns the number of windows that received `WM_CLOSE`.
#[cfg(target_os = "windows")]
pub fn close_windows_for_pids(pids: &[u32]) -> usize {
    use windows::Win32::Foundation::{HWND, LPARAM, WPARAM};
    use windows::Win32::UI::WindowsAndMessaging::{
        EnumWindows, GetWindowThreadProcessId, PostMessageW, WM_CLOSE,
    };
    use windows::core::BOOL;

    if pids.is_empty() {
        return 0;
    }

    struct EnumCtx<'a> {
        pids: &'a [u32],
        sent: usize,
    }

    unsafe extern "system" fn enum_proc(hwnd: HWND, lparam: LPARAM) -> BOOL {
        // SAFETY: `lparam` points to `EnumCtx` for the synchronous duration of `EnumWindows`.
        let ctx = unsafe { &mut *(lparam.0 as *mut EnumCtx<'_>) };
        let mut win_pid: u32 = 0;
        // SAFETY: `hwnd` is a valid top-level window handle passed by `EnumWindows`.
        unsafe {
            GetWindowThreadProcessId(hwnd, Some(&mut win_pid));
        }
        if win_pid != 0
            && ctx.pids.contains(&win_pid)
            // SAFETY: `PostMessageW` safely queues `WM_CLOSE` to the window's message queue.
            && unsafe { PostMessageW(Some(hwnd), WM_CLOSE, WPARAM(0), LPARAM(0)) }.is_ok()
        {
            ctx.sent += 1;
        }
        BOOL(1)
    }

    let mut ctx = EnumCtx { pids, sent: 0 };
    let ptr = (&mut ctx as *mut EnumCtx<'_>) as isize;
    // SAFETY: `enum_proc` runs synchronously inside `EnumWindows` while `ctx` is live.
    unsafe {
        let _ = EnumWindows(Some(enum_proc), LPARAM(ptr));
    }
    ctx.sent
}

/// Non-Windows stub for [`close_windows_for_pids`].
#[cfg(not(target_os = "windows"))]
pub fn close_windows_for_pids(_pids: &[u32]) -> usize {
    0
}

#[cfg(all(test, not(target_os = "windows")))]
mod tests {
    use super::*;

    #[test]
    fn non_windows_stub_reports_error() {
        assert!(open_path(Path::new("/tmp")).is_err());
        assert_eq!(close_windows_for_pids(&[1234]), 0);
    }
}
