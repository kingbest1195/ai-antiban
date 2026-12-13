#[cfg(target_os = "macos")]
#[path = "macos.rs"]
mod mac;

#[cfg(target_os = "macos")]
use super::macos_open_args;
use super::{AiRestartOps, RunningAiApp};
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

#[cfg(target_os = "windows")]
mod win {
    use super::super::targets::resolve_windows_launch_target;
    use super::{RunningAiApp, earliest_pid_start_ms};
    use crate::cowork_guard::proc_start::{classify_ai_main_image, classify_windows_process_tree};
    use crate::win_native::process::{list_processes, query_process_image_path};
    use crate::win_native::shell::open_path;
    use std::path::{Path, PathBuf};

    pub(super) fn find_running(app_name: &str) -> Result<RunningAiApp, String> {
        let self_pid = std::process::id();
        let procs = list_processes()?;
        let is_codex_desktop_exe = |exe: &str, image: &str| {
            let norm = image.replace('\\', "/").to_ascii_lowercase();
            let cli_dir = [
                "/.codex/",
                "/.local/",
                "/npm/",
                "/node_modules/",
                "/scoop/",
                "/cargo/",
            ]
            .iter()
            .any(|m| norm.contains(m));
            !cli_dir
                && (exe.eq_ignore_ascii_case("Codex.exe")
                    || norm.contains("windowsapps/openai.codex_"))
        };
        let candidates = procs
            .into_iter()
            .filter(|p| p.pid != 0 && p.pid != self_pid)
            .filter_map(|p| {
                let image = query_process_image_path(p.pid).unwrap_or_else(|_| p.exe_name.clone());
                let matched = if app_name == "Codex" {
                    is_codex_desktop_exe(&p.exe_name, &image)
                } else {
                    classify_ai_main_image(&p.exe_name) == Some(app_name)
                };
                matched.then_some((p.pid, p.parent_pid, image))
            });

        let mut main_pids = Vec::new();
        let mut all_pids = Vec::new();
        let mut launch_target: Option<PathBuf> = None;

        if app_name == "Codex" {
            for (pid, _ppid, image) in candidates {
                if launch_target.is_none() {
                    let candidate = PathBuf::from(&image);
                    if candidate.is_absolute() && candidate.exists() {
                        launch_target = Some(candidate);
                    }
                }
                all_pids.push(pid);
            }
        } else {
            for matched in classify_windows_process_tree(candidates) {
                if matched.app_name != app_name {
                    continue;
                }
                if launch_target.is_none() {
                    let candidate = PathBuf::from(&matched.image);
                    if candidate.is_absolute() && candidate.exists() {
                        launch_target = Some(candidate);
                    }
                }
                all_pids.push(matched.pid);
                if matched.is_main {
                    main_pids.push(matched.pid);
                }
            }
        }

        if main_pids.is_empty() {
            main_pids = all_pids.clone();
        }
        if launch_target.is_none() {
            launch_target = resolve_windows_launch_target(app_name, None);
        }

        let started_at_ms = earliest_pid_start_ms(&main_pids);
        Ok(RunningAiApp {
            main_pids,
            all_pids,
            launch_target,
            started_at_ms,
        })
    }

    pub(super) fn launch_app(app_name: &str, launch_target: Option<&Path>) -> Result<(), String> {
        let Some(resolved) = resolve_windows_launch_target(app_name, launch_target) else {
            return Err(format!(
                "Не удалось определить путь запуска для «{app_name}»."
            ));
        };
        let path = resolved.as_path();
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
