//! Win32 UAC elevation adapter, sidecar launcher trait, and WinTun outcome types.

use std::path::Path;
use std::process::Stdio;
use std::time::Duration;

use tokio::process::{Child, Command};

use super::backend::TunnelError;

pub type HelperExitProbe = Box<dyn Fn() -> Option<String> + Send + Sync>;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ElevationOutcome {
    AlreadyElevated,
    ElevatedGranted,
    DeclinedByUser,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum WinTunStartOutcome {
    TunElevated,
    MixedPortFallback { elevation_declined: bool },
    PacCompatFallback { elevation_declined: bool },
}

/// Injectable Win32 UAC elevation adapter for deterministic cross-platform testing.
pub trait ElevationAdapter: Send + Sync {
    fn is_elevated(&self) -> bool;
    fn request_elevation(
        &self,
        exe_path: &Path,
        params: &str,
    ) -> Result<ElevationOutcome, TunnelError>;
    fn request_elevation_and_wait(
        &self,
        exe_path: &Path,
        params: &str,
        _timeout: Duration,
    ) -> Result<ElevationOutcome, TunnelError> {
        self.request_elevation(exe_path, params)
    }
    fn spawn_elevated_helper(
        &self,
        exe_path: &Path,
        params: &str,
    ) -> Result<(ElevationOutcome, Option<HelperExitProbe>), TunnelError> {
        self.request_elevation(exe_path, params).map(|o| (o, None))
    }
}

/// Injectable sidecar launcher so `WinTunBackend` can be verified without real PE binaries.
pub trait TunnelProcessLauncher: Send + Sync {
    fn spawn_sidecar(
        &self,
        binary_path: &Path,
        runtime_dir: &Path,
        config_path: &Path,
    ) -> Result<Option<Child>, TunnelError>;
}

#[derive(Debug, Default)]
pub struct DefaultSidecarLauncher;

impl TunnelProcessLauncher for DefaultSidecarLauncher {
    fn spawn_sidecar(
        &self,
        binary_path: &Path,
        runtime_dir: &Path,
        config_path: &Path,
    ) -> Result<Option<Child>, TunnelError> {
        super::wintun_helper_ops::remove_cache_db_best_effort(runtime_dir);
        let (stdout_stdio, stderr_stdio) =
            super::wintun_helper_ops::open_mihomo_log_stdio(runtime_dir);
        let mut cmd = Command::new(binary_path);
        cmd.args([
            "-d",
            &runtime_dir.to_string_lossy(),
            "-f",
            &config_path.to_string_lossy(),
        ])
        .stdin(Stdio::null())
        .stdout(stdout_stdio)
        .stderr(stderr_stdio)
        .kill_on_drop(true);
        #[cfg(target_os = "windows")]
        cmd.creation_flags(0x0800_0000);
        Ok(Some(cmd.spawn()?))
    }
}

/// Native Win32 elevation check (`OpenProcessToken` + `GetTokenInformation(TokenElevation)`)
/// and visible UAC prompt (`ShellExecuteExW` with `"runas"` and `SW_SHOWNOACTIVATE`).
#[derive(Debug, Default)]
pub struct Win32ElevationAdapter;

#[cfg(target_os = "windows")]
mod win {
    use super::{ElevationOutcome, HelperExitProbe};
    use crate::tunnel::TunnelError;
    use crate::win_native::encode_wide_nul;
    use core::ffi::c_void;
    use std::path::Path;
    use std::sync::Arc;
    use std::time::Duration;
    use windows::Win32::Foundation::{
        CloseHandle, ERROR_CANCELLED, HANDLE, STILL_ACTIVE, WAIT_OBJECT_0, WAIT_TIMEOUT,
    };
    use windows::Win32::Security::{
        GetTokenInformation, TOKEN_ELEVATION, TOKEN_QUERY, TokenElevation,
    };
    use windows::Win32::System::Threading::{
        GetCurrentProcess, GetExitCodeProcess, OpenProcess, OpenProcessToken,
        PROCESS_QUERY_LIMITED_INFORMATION, WaitForSingleObject,
    };
    use windows::Win32::UI::Shell::{
        SEE_MASK_NO_CONSOLE, SEE_MASK_NOCLOSEPROCESS, SHELLEXECUTEINFOW, ShellExecuteExW,
    };
    use windows::Win32::UI::WindowsAndMessaging::SW_SHOWNOACTIVATE;
    use windows::core::PCWSTR;

    struct OwnedProcessHandle(usize);
    impl OwnedProcessHandle {
        fn raw(&self) -> HANDLE {
            HANDLE(self.0 as *mut c_void)
        }
    }
    impl Drop for OwnedProcessHandle {
        fn drop(&mut self) {
            if self.0 != 0 {
                // SAFETY: `self.0` is an owned process handle returned by `ShellExecuteExW`.
                unsafe {
                    let _ = CloseHandle(self.raw());
                }
            }
        }
    }

    pub fn is_process_token_elevated() -> bool {
        let mut token = HANDLE::default();
        // SAFETY: Opens the current process token for `TOKEN_QUERY` only.
        if unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) }.is_err() {
            return false;
        }
        let (mut elevation, mut ret_len) = (TOKEN_ELEVATION::default(), 0u32);
        // SAFETY: `elevation` is properly sized and aligned for `TokenElevation`.
        let ok = unsafe {
            GetTokenInformation(
                token,
                TokenElevation,
                Some((&mut elevation as *mut TOKEN_ELEVATION).cast::<c_void>()),
                core::mem::size_of::<TOKEN_ELEVATION>() as u32,
                &mut ret_len,
            )
        }
        .is_ok();
        // SAFETY: `token` is an owned handle opened by `OpenProcessToken`.
        unsafe {
            let _ = CloseHandle(token);
        }
        ok && elevation.TokenIsElevated != 0
    }

    fn shellexec_runas(
        exe_path: &Path,
        params: &str,
    ) -> Result<Option<OwnedProcessHandle>, TunnelError> {
        let (verb, file, params_w) = (
            encode_wide_nul("runas"),
            encode_wide_nul(&exe_path.to_string_lossy()),
            encode_wide_nul(params),
        );
        let mut info = SHELLEXECUTEINFOW {
            cbSize: core::mem::size_of::<SHELLEXECUTEINFOW>() as u32,
            fMask: SEE_MASK_NOCLOSEPROCESS | SEE_MASK_NO_CONSOLE,
            lpVerb: PCWSTR(verb.as_ptr()),
            lpFile: PCWSTR(file.as_ptr()),
            lpParameters: PCWSTR(params_w.as_ptr()),
            nShow: SW_SHOWNOACTIVATE.0,
            ..Default::default()
        };
        // SAFETY: `verb`, `file`, and `params_w` remain alive for the entire `ShellExecuteExW` call.
        if let Err(err) = unsafe { ShellExecuteExW(&mut info) } {
            if err.code() == ERROR_CANCELLED.to_hresult() {
                return Ok(None);
            }
            return Err(TunnelError::Io(std::io::Error::other(format!(
                "ShellExecuteExW failed: {err}"
            ))));
        }
        let raw = if info.hProcess.is_invalid() {
            0
        } else {
            info.hProcess.0 as usize
        };
        Ok(Some(OwnedProcessHandle(raw)))
    }

    pub fn request_elevation(
        exe_path: &Path,
        params: &str,
    ) -> Result<ElevationOutcome, TunnelError> {
        Ok(match shellexec_runas(exe_path, params)? {
            Some(_) => ElevationOutcome::ElevatedGranted,
            None => ElevationOutcome::DeclinedByUser,
        })
    }

    pub fn request_elevation_and_wait(
        exe_path: &Path,
        params: &str,
        timeout: Duration,
    ) -> Result<ElevationOutcome, TunnelError> {
        let Some(handle) = shellexec_runas(exe_path, params)? else {
            return Ok(ElevationOutcome::DeclinedByUser);
        };
        if handle.0 != 0 {
            let ms = u32::try_from(timeout.as_millis()).unwrap_or(u32::MAX);
            // SAFETY: `handle.raw()` is a valid process handle for `WaitForSingleObject` / `GetExitCodeProcess`.
            let wait = unsafe { WaitForSingleObject(handle.raw(), ms) };
            if wait == WAIT_TIMEOUT {
                return Err(TunnelError::Io(std::io::Error::new(
                    std::io::ErrorKind::TimedOut,
                    "elevated helper timed out",
                )));
            }
            if wait == WAIT_OBJECT_0 {
                let mut code: u32 = 0;
                if unsafe { GetExitCodeProcess(handle.raw(), &mut code) }.is_ok() && code != 0 {
                    return Err(TunnelError::Io(std::io::Error::other(format!(
                        "elevated helper exited with code {code}"
                    ))));
                }
            }
        }
        Ok(ElevationOutcome::ElevatedGranted)
    }

    pub fn spawn_elevated_helper(
        exe_path: &Path,
        params: &str,
    ) -> Result<(ElevationOutcome, Option<HelperExitProbe>), TunnelError> {
        let Some(handle) = shellexec_runas(exe_path, params)? else {
            return Ok((ElevationOutcome::DeclinedByUser, None));
        };
        if handle.0 == 0 {
            return Ok((ElevationOutcome::ElevatedGranted, None));
        }
        let shared = Arc::new(handle);
        let probe: HelperExitProbe = Box::new(move || {
            // SAFETY: `shared.raw()` is kept alive by `Arc<OwnedProcessHandle>`.
            let wait = unsafe { WaitForSingleObject(shared.raw(), 0) };
            if wait == WAIT_TIMEOUT {
                return None;
            }
            let mut code: u32 = STILL_ACTIVE.0 as u32;
            unsafe {
                let _ = GetExitCodeProcess(shared.raw(), &mut code);
            }
            if code == STILL_ACTIVE.0 as u32 {
                None
            } else {
                Some(format!(
                    "elevated tunnel helper exited early with code {code}"
                ))
            }
        });
        Ok((ElevationOutcome::ElevatedGranted, Some(probe)))
    }

    pub fn is_parent_process_alive(pid: u32) -> bool {
        if pid == 0 {
            return false;
        }
        // SAFETY: Opens parent process only with `PROCESS_QUERY_LIMITED_INFORMATION` to read exit status.
        let Ok(handle) = (unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, false, pid) })
        else {
            return false;
        };
        let guard = OwnedProcessHandle(handle.0 as usize);
        let mut exit_code: u32 = 0;
        // SAFETY: `guard.raw()` is valid for limited query and `exit_code` is writable.
        unsafe { GetExitCodeProcess(guard.raw(), &mut exit_code) }.is_ok()
            && exit_code == STILL_ACTIVE.0 as u32
    }
}

#[cfg(not(target_os = "windows"))]
mod win {
    use super::{ElevationOutcome, HelperExitProbe};
    use crate::tunnel::TunnelError;
    use std::path::Path;
    use std::time::Duration;
    fn unsupported<T>() -> Result<T, TunnelError> {
        Err(TunnelError::UnsupportedOperation(
            "WinTun UAC elevation is only supported on Windows".into(),
        ))
    }
    pub fn is_process_token_elevated() -> bool {
        false
    }
    pub fn request_elevation(_: &Path, _: &str) -> Result<ElevationOutcome, TunnelError> {
        unsupported()
    }
    pub fn request_elevation_and_wait(
        _: &Path,
        _: &str,
        _: Duration,
    ) -> Result<ElevationOutcome, TunnelError> {
        unsupported()
    }
    pub fn spawn_elevated_helper(
        _: &Path,
        _: &str,
    ) -> Result<(ElevationOutcome, Option<HelperExitProbe>), TunnelError> {
        unsupported()
    }
    pub fn is_parent_process_alive(pid: u32) -> bool {
        #[cfg(unix)]
        {
            let Ok(raw) = libc::pid_t::try_from(pid) else {
                return false;
            };
            if raw <= 0 {
                return false;
            }
            // SAFETY: `kill(pid, 0)` sends no signal and only checks process existence.
            let rc = unsafe { libc::kill(raw, 0) };
            rc == 0 || std::io::Error::last_os_error().raw_os_error() == Some(libc::EPERM)
        }
        #[cfg(not(unix))]
        {
            let _ = pid;
            true
        }
    }
}

pub(super) fn is_parent_process_alive(pid: u32) -> bool {
    win::is_parent_process_alive(pid)
}

impl ElevationAdapter for Win32ElevationAdapter {
    fn is_elevated(&self) -> bool {
        win::is_process_token_elevated()
    }
    fn request_elevation(
        &self,
        exe_path: &Path,
        params: &str,
    ) -> Result<ElevationOutcome, TunnelError> {
        win::request_elevation(exe_path, params)
    }
    fn request_elevation_and_wait(
        &self,
        exe_path: &Path,
        params: &str,
        timeout: Duration,
    ) -> Result<ElevationOutcome, TunnelError> {
        win::request_elevation_and_wait(exe_path, params, timeout)
    }
    fn spawn_elevated_helper(
        &self,
        exe_path: &Path,
        params: &str,
    ) -> Result<(ElevationOutcome, Option<HelperExitProbe>), TunnelError> {
        win::spawn_elevated_helper(exe_path, params)
    }
}
