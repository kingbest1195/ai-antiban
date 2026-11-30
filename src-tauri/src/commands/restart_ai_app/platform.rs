use super::{AiRestartOps, RunningAiApp};
#[cfg(target_os = "macos")]
use super::{
    is_macos_bundle_runtime_path, is_macos_main_process_path, macos_bundle_root_from_path,
    macos_open_args,
};
use std::net::SocketAddr;
use std::path::Path;

pub(super) struct RealRestartOps;

fn earliest_pid_start_ms(pids: &[u32]) -> Option<u64> {
    pids.iter()
        .filter_map(|&pid| crate::cowork_guard::proc_start::pid_start_ms(pid))
        .min()
}

impl AiRestartOps for RealRestartOps {
    fn is_windows(&self) -> bool {
        cfg!(target_os = "windows")
    }

    fn find_running(&self, app_name: &str) -> Result<RunningAiApp, String> {
        #[cfg(target_os = "macos")]
        {
            Ok(mac::find_running(app_name))
        }
        #[cfg(target_os = "windows")]
        {
            win::find_running(app_name)
        }
        #[cfg(not(any(target_os = "macos", target_os = "windows")))]
        {
            let _ = app_name;
            Err("Перезапуск ИИ-приложений поддерживается только на macOS и Windows.".to_string())
        }
    }

    fn alive_pids(&self, pids: &[u32]) -> Vec<u32> {
        #[cfg(target_os = "macos")]
        {
            mac::alive_pids(pids)
        }
        #[cfg(target_os = "windows")]
        {
            let self_pid = std::process::id();
            pids.iter()
                .copied()
                .filter(|&pid| {
                    pid != 0 && pid != self_pid && crate::win_native::process::is_pid_alive(pid)
                })
                .collect()
        }
        #[cfg(not(any(target_os = "macos", target_os = "windows")))]
        {
            let _ = pids;
            Vec::new()
        }
    }

    fn graceful_quit(&self, main_pids: &[u32]) -> Result<(), String> {
        #[cfg(target_os = "macos")]
        {
            mac::graceful_quit(main_pids);
            Ok(())
        }
        #[cfg(target_os = "windows")]
        {
            let _ = crate::win_native::shell::close_windows_for_pids(main_pids);
            Ok(())
        }
        #[cfg(not(any(target_os = "macos", target_os = "windows")))]
        {
            let _ = main_pids;
            Ok(())
        }
    }

    fn send_sigterm(&self, pids: &[u32]) {
        #[cfg(target_os = "macos")]
        mac::send_signal(pids, libc::SIGTERM);
        #[cfg(not(target_os = "macos"))]
        let _ = pids;
    }

    fn force_terminate(&self, pids: &[u32]) -> Result<(), String> {
        #[cfg(target_os = "macos")]
        {
            mac::force_terminate(pids);
            Ok(())
        }
        #[cfg(target_os = "windows")]
        {
            let self_pid = std::process::id();
            for &pid in pids {
                if pid != 0 && pid != self_pid {
                    let _ = crate::win_native::process::terminate_process_by_pid(pid, 0);
                }
            }
            Ok(())
        }
        #[cfg(not(any(target_os = "macos", target_os = "windows")))]
        {
            let _ = pids;
            Ok(())
        }
    }

    fn launch(
        &self,
        app_name: &str,
        launch_target: Option<&Path>,
        gateway: Option<SocketAddr>,
    ) -> Result<(), String> {
        #[cfg(target_os = "macos")]
        {
            let args = macos_open_args(app_name, launch_target, gateway);
            let out = crate::sysproxy::silent_command("open")
                .args(&args)
                .output()
                .map_err(|e| format!("Не удалось запустить «{app_name}»: {e}"))?;
            if !out.status.success() {
                let err = String::from_utf8_lossy(&out.stderr).trim().to_string();
                return Err(if err.is_empty() {
                    format!("Не удалось запустить «{app_name}».")
                } else {
                    format!("Не удалось запустить «{app_name}»: {err}")
                });
            }
            Ok(())
        }
        #[cfg(target_os = "windows")]
        {
            let _ = gateway;
            win::launch_app(app_name, launch_target)
        }
        #[cfg(not(any(target_os = "macos", target_os = "windows")))]
        {
            let _ = (app_name, launch_target, gateway);
            Err("Перезапуск ИИ-приложений поддерживается только на macOS и Windows.".to_string())
        }
    }
}

#[cfg(target_os = "macos")]
mod mac {
    use super::{
        RunningAiApp, earliest_pid_start_ms, is_macos_bundle_runtime_path,
        is_macos_main_process_path, macos_bundle_root_from_path,
    };
    use core::ffi::{CStr, c_char, c_int, c_void};
    use std::path::PathBuf;

    #[link(name = "AppKit", kind = "framework")]
    unsafe extern "C" {}

    #[link(name = "objc")]
    unsafe extern "C" {
        fn objc_getClass(name: *const c_char) -> *mut c_void;
        fn sel_registerName(name: *const c_char) -> *mut c_void;
        fn objc_msgSend();
        fn objc_autoreleasePoolPush() -> *mut c_void;
        fn objc_autoreleasePoolPop(pool: *mut c_void);
    }

    struct AutoreleasePool(*mut c_void);

    impl AutoreleasePool {
        fn new() -> Self {
            // SAFETY: `objc_autoreleasePoolPush` returns an opaque pool token for this thread.
            Self(unsafe { objc_autoreleasePoolPush() })
        }
    }

    impl Drop for AutoreleasePool {
        fn drop(&mut self) {
            if !self.0.is_null() {
                // SAFETY: `self.0` was returned by `objc_autoreleasePoolPush` on this thread.
                unsafe {
                    objc_autoreleasePoolPop(self.0);
                }
            }
        }
    }

    fn list_pids() -> Vec<c_int> {
        // SAFETY: passing null buffer with size 0 queries the current PID count.
        let count = unsafe { libc::proc_listallpids(core::ptr::null_mut(), 0) };
        if count <= 0 {
            return Vec::new();
        }
        let mut pids = vec![0 as c_int; count as usize + 128];
        let bytes = (pids.len() * core::mem::size_of::<c_int>()) as c_int;
        // SAFETY: `pids` is writable for `bytes` bytes.
        let got = unsafe { libc::proc_listallpids(pids.as_mut_ptr().cast::<c_void>(), bytes) };
        pids.truncate(got.max(0) as usize);
        pids.retain(|&p| p > 0);
        pids
    }

    fn pid_path(pid: c_int) -> Option<String> {
        let mut buf = vec![0u8; libc::PROC_PIDPATHINFO_MAXSIZE as usize];
        // SAFETY: `buf` is writable for `buf.len()` bytes.
        let n =
            unsafe { libc::proc_pidpath(pid, buf.as_mut_ptr().cast::<c_void>(), buf.len() as u32) };
        (n > 0).then(|| String::from_utf8_lossy(&buf[..n as usize]).into_owned())
    }

    pub(super) fn find_running(app_name: &str) -> RunningAiApp {
        let self_pid = std::process::id();
        let mut main_pids = Vec::new();
        let mut all_pids = Vec::new();
        let mut launch_target: Option<PathBuf> = None;

        for pid in list_pids() {
            let pid_u32 = pid as u32;
            if pid_u32 == self_pid {
                continue;
            }
            let Some(path) = pid_path(pid) else {
                continue;
            };
            if !is_macos_bundle_runtime_path(&path, app_name) {
                continue;
            }
            let Some(bundle) = macos_bundle_root_from_path(&path, app_name) else {
                continue;
            };
            if launch_target.is_none() {
                launch_target = Some(bundle);
            }
            all_pids.push(pid_u32);
            if is_macos_main_process_path(&path, app_name) {
                main_pids.push(pid_u32);
            }
        }

        if launch_target.is_none() {
            let sys_bundle = PathBuf::from(format!("/Applications/{app_name}.app"));
            if sys_bundle.exists() {
                launch_target = Some(sys_bundle);
            } else if let Some(home) = std::env::var_os("HOME") {
                let user_bundle = PathBuf::from(home)
                    .join("Applications")
                    .join(format!("{app_name}.app"));
                if user_bundle.exists() {
                    launch_target = Some(user_bundle);
                }
            }
        }

        let started_at_ms = earliest_pid_start_ms(if main_pids.is_empty() {
            &all_pids
        } else {
            &main_pids
        });

        RunningAiApp {
            main_pids,
            all_pids,
            launch_target,
            started_at_ms,
        }
    }

    pub(super) fn alive_pids(pids: &[u32]) -> Vec<u32> {
        let self_pid = std::process::id();
        pids.iter()
            .copied()
            .filter(|&pid| {
                if pid == 0 || pid == self_pid {
                    return false;
                }
                // SAFETY: `kill(pid, 0)` only probes process existence without sending a signal.
                let rc = unsafe { libc::kill(pid as libc::pid_t, 0) };
                if rc == 0 {
                    true
                } else {
                    std::io::Error::last_os_error().raw_os_error() == Some(libc::EPERM)
                }
            })
            .collect()
    }

    fn try_ns_running_app_action(pid: i32, selector: &CStr) -> bool {
        let _pool = AutoreleasePool::new();
        type MsgByPid = unsafe extern "C" fn(*mut c_void, *mut c_void, i32) -> *mut c_void;
        type MsgBool = unsafe extern "C" fn(*mut c_void, *mut c_void) -> i8;
        // SAFETY: `NSRunningApplication` lookup & boolean action selector match the ObjC ABI.
        unsafe {
            let cls = objc_getClass(c"NSRunningApplication".as_ptr());
            if cls.is_null() {
                return false;
            }
            let sel_by_pid = sel_registerName(c"runningApplicationWithProcessIdentifier:".as_ptr());
            let by_pid = std::mem::transmute::<unsafe extern "C" fn(), MsgByPid>(objc_msgSend);
            let app = by_pid(cls, sel_by_pid, pid);
            if app.is_null() {
                return false;
            }
            let sel = sel_registerName(selector.as_ptr());
            let act = std::mem::transmute::<unsafe extern "C" fn(), MsgBool>(objc_msgSend);
            act(app, sel) != 0
        }
    }

    pub(super) fn send_signal(pids: &[u32], sig: c_int) {
        let self_pid = std::process::id();
        for &pid in pids {
            if pid != 0 && pid != self_pid {
                // SAFETY: `pid` is a valid non-self process id.
                unsafe {
                    libc::kill(pid as libc::pid_t, sig);
                }
            }
        }
    }

    pub(super) fn graceful_quit(main_pids: &[u32]) {
        let self_pid = std::process::id();
        for &pid in main_pids {
            if pid == 0 || pid == self_pid {
                continue;
            }
            if !try_ns_running_app_action(pid as i32, c"terminate") {
                send_signal(&[pid], libc::SIGTERM);
            }
        }
    }

    pub(super) fn force_terminate(pids: &[u32]) {
        let self_pid = std::process::id();
        for &pid in pids {
            if pid == 0 || pid == self_pid {
                continue;
            }
            let _ = try_ns_running_app_action(pid as i32, c"forceTerminate");
            send_signal(&[pid], libc::SIGKILL);
        }
    }
}

#[cfg(target_os = "windows")]
mod win {
    use super::{RunningAiApp, earliest_pid_start_ms};
    use crate::cowork_guard::proc_start::classify_ai_main_image;
    use crate::win_native::process::{list_processes, query_process_image_path};
    use crate::win_native::shell::open_path;
    use std::path::{Path, PathBuf};

    pub(super) fn find_running(app_name: &str) -> Result<RunningAiApp, String> {
        let self_pid = std::process::id();
        let procs = list_processes()?;
        let mut all_pids = Vec::new();
        let mut launch_target: Option<PathBuf> = None;

        for p in procs {
            if p.pid == 0 || p.pid == self_pid {
                continue;
            }
            if classify_ai_main_image(&p.exe_name) != Some(app_name) {
                continue;
            }
            let image = query_process_image_path(p.pid).unwrap_or(p.exe_name);
            if classify_ai_main_image(&image) != Some(app_name) {
                continue;
            }
            if launch_target.is_none() {
                let candidate = PathBuf::from(&image);
                if candidate.is_absolute() && candidate.exists() {
                    launch_target = Some(candidate);
                }
            }
            all_pids.push(p.pid);
        }

        let started_at_ms = earliest_pid_start_ms(&all_pids);
        let main_pids = all_pids.clone();
        Ok(RunningAiApp {
            main_pids,
            all_pids,
            launch_target,
            started_at_ms,
        })
    }

    pub(super) fn launch_app(app_name: &str, launch_target: Option<&Path>) -> Result<(), String> {
        let Some(path) = launch_target else {
            return Err(format!(
                "Не удалось определить путь запуска для «{app_name}»."
            ));
        };
        match open_path(path) {
            Ok(()) => Ok(()),
            Err(first_err) => {
                let raw = path.to_string_lossy();
                if raw.to_ascii_lowercase().contains("\\windowsapps\\")
                    && let Some(file_name) = path.file_name()
                    && let Some(local_app_data) = std::env::var_os("LOCALAPPDATA")
                {
                    let alias = PathBuf::from(local_app_data)
                        .join("Microsoft")
                        .join("WindowsApps")
                        .join(file_name);
                    if alias.exists() && open_path(&alias).is_ok() {
                        return Ok(());
                    }
                }
                Err(format!("Не удалось запустить «{app_name}»: {first_err}"))
            }
        }
    }
}
