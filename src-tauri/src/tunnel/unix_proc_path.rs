//! Pure OS executable-path lookup for Unix PIDs (macOS `libproc` / Linux `/proc`).
//!
//! Isolated from sidecar management modules to keep FFI boundaries minimal and auditable.

#[cfg(any(unix, test))]
use std::path::PathBuf;

#[cfg(target_os = "macos")]
pub(super) fn query_pid_exe_path(pid: u32) -> Option<PathBuf> {
    use core::ffi::c_void;
    const PROC_PIDPATHINFO_MAXSIZE: usize = 4096;
    #[link(name = "proc")]
    unsafe extern "C" {
        fn proc_pidpath(pid: libc::c_int, buffer: *mut c_void, buffersize: u32) -> libc::c_int;
    }
    let raw_pid = libc::pid_t::try_from(pid).ok()?;
    let mut buf = vec![0u8; PROC_PIDPATHINFO_MAXSIZE];
    // SAFETY: `buf` is valid writable memory of `buf.len()` bytes.
    let len = unsafe { proc_pidpath(raw_pid, buf.as_mut_ptr().cast::<c_void>(), buf.len() as u32) };
    if len <= 0 {
        return None;
    }
    let slice = &buf[..(len as usize).min(buf.len())];
    let text = std::str::from_utf8(slice).ok()?;
    (!text.is_empty()).then(|| PathBuf::from(text))
}

#[cfg(target_os = "linux")]
pub(super) fn query_pid_exe_path(pid: u32) -> Option<PathBuf> {
    std::fs::read_link(format!("/proc/{pid}/exe")).ok()
}

#[cfg(all(any(unix, test), not(any(target_os = "macos", target_os = "linux"))))]
pub(super) fn query_pid_exe_path(_pid: u32) -> Option<PathBuf> {
    None
}
