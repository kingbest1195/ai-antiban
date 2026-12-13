//! One-click restart of supported AI desktop apps (`ChatGPT`, `Claude`, `Cursor`, `Antigravity`,
//! `VSCode`) from the Startup Proof panel.
//!
//! - **macOS**: 3-stage escalation (`NSRunningApplication.terminate` -> `SIGTERM` ->
//!   `forceTerminate` + `SIGKILL`) tracked strictly against the initial `old_pids` snapshot,
//!   detecting OS auto-respawn (`KeepAlive`) before relaunching via `open -a`.
//! - **Windows (Zero-LOLBin)**: `CreateToolhelp32Snapshot` + `QueryFullProcessImageNameW` via
//!   `win_native::process`, `WM_CLOSE` -> `TerminateProcess` tracked strictly against `old_pids`
//!   via `OpenProcess`/`WaitForSingleObject`, respawn check, and relaunch via `ShellExecuteW`.

mod platform;
mod targets;

#[cfg(test)]
mod tests;

pub use targets::*;

use std::collections::HashSet;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::{Mutex, OnceLock};
use std::time::{Duration, Instant};

use crate::proxy::ProxyManager;
use platform::RealRestartOps;

const QUIT_POLL_INTERVAL: Duration = Duration::from_millis(100);
const MACOS_SIGTERM_AFTER: Duration = Duration::from_millis(1200);
const MACOS_SIGTERM_WAIT: Duration = Duration::from_millis(1500);
const MACOS_FORCE_WAIT: Duration = Duration::from_millis(1500);
const WIN_GRACEFUL_TIMEOUT: Duration = Duration::from_millis(1500);
const WIN_FORCE_TIMEOUT: Duration = Duration::from_millis(1500);

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct RunningAiApp {
    pub main_pids: Vec<u32>,
    pub all_pids: Vec<u32>,
    pub launch_target: Option<PathBuf>,
    pub started_at_ms: Option<u64>,
}

#[derive(Debug, Clone, Copy)]
pub(crate) struct RestartTiming {
    pub poll_interval: Duration,
    pub macos_sigterm_after: Duration,
    pub macos_sigterm_wait: Duration,
    pub macos_force_wait: Duration,
    pub win_graceful_timeout: Duration,
    pub win_force_timeout: Duration,
}

impl RestartTiming {
    pub const DEFAULT: Self = Self {
        poll_interval: QUIT_POLL_INTERVAL,
        macos_sigterm_after: MACOS_SIGTERM_AFTER,
        macos_sigterm_wait: MACOS_SIGTERM_WAIT,
        macos_force_wait: MACOS_FORCE_WAIT,
        win_graceful_timeout: WIN_GRACEFUL_TIMEOUT,
        win_force_timeout: WIN_FORCE_TIMEOUT,
    };
}

pub(crate) trait AiRestartOps {
    fn is_windows(&self) -> bool;
    fn find_running(&self, app_name: &str) -> Result<RunningAiApp, String>;
    fn alive_pids(&self, pids: &[u32]) -> Vec<u32>;
    fn graceful_quit(&self, main_pids: &[u32]) -> Result<(), String>;
    fn send_sigterm(&self, pids: &[u32]);
    fn force_terminate(&self, pids: &[u32]) -> Result<(), String>;
    fn launch(
        &self,
        app_name: &str,
        launch_target: Option<&Path>,
        gateway: Option<SocketAddr>,
    ) -> Result<(), String>;
}

pub(crate) fn restart_ai_app_with_ops(
    app_name: &str,
    gateway: Option<SocketAddr>,
    ops: &dyn AiRestartOps,
    timing: RestartTiming,
) -> Result<(), String> {
    let canonical = canonical_restart_app_internal(app_name)
        .ok_or_else(|| format!("Перезапуск приложения «{app_name}» не поддерживается."))?;

    let initial = ops.find_running(canonical)?;
    let old_pids = initial.all_pids.clone();
    if old_pids.is_empty() {
        return Ok(());
    }
    let old_started_at_ms = initial.started_at_ms;
    let mut launch_target = initial.launch_target.clone();

    let targets = if initial.main_pids.is_empty() {
        &old_pids
    } else {
        &initial.main_pids
    };
    ops.graceful_quit(targets)?;

    if ops.is_windows() {
        stop_windows(canonical, &old_pids, ops, timing)?;
    } else {
        stop_macos(canonical, &old_pids, ops, timing)?;
    }

    let post = ops.find_running(canonical)?;
    if launch_target.is_none() && post.launch_target.is_some() {
        launch_target = post.launch_target.clone();
    }
    if has_fresh_respawn(&old_pids, old_started_at_ms, &post) {
        return Ok(());
    }

    ops.launch(canonical, launch_target.as_deref(), gateway)?;
    Ok(())
}

fn wait_for_pids_exit(
    ops: &dyn AiRestartOps,
    mut remaining: Vec<u32>,
    timeout: Duration,
    poll_interval: Duration,
) -> Vec<u32> {
    let started = Instant::now();
    loop {
        remaining = ops.alive_pids(&remaining);
        if remaining.is_empty() || started.elapsed() >= timeout {
            return remaining;
        }
        std::thread::sleep(poll_interval);
    }
}

fn has_fresh_respawn(
    old_pids: &[u32],
    old_started_at_ms: Option<u64>,
    post: &RunningAiApp,
) -> bool {
    let candidates = if post.main_pids.is_empty() {
        &post.all_pids
    } else {
        &post.main_pids
    };
    if !candidates.iter().any(|pid| !old_pids.contains(pid)) {
        return false;
    }
    match (old_started_at_ms, post.started_at_ms) {
        (Some(old_ms), Some(new_ms)) => new_ms > old_ms,
        _ => true,
    }
}

fn stop_macos(
    app_name: &str,
    old_pids: &[u32],
    ops: &dyn AiRestartOps,
    timing: RestartTiming,
) -> Result<(), String> {
    let mut remaining = wait_for_pids_exit(
        ops,
        old_pids.to_vec(),
        timing.macos_sigterm_after,
        timing.poll_interval,
    );
    if !remaining.is_empty() {
        ops.send_sigterm(&remaining);
        remaining = wait_for_pids_exit(
            ops,
            remaining,
            timing.macos_sigterm_wait,
            timing.poll_interval,
        );
    }
    if !remaining.is_empty() {
        ops.force_terminate(&remaining)?;
        remaining = wait_for_pids_exit(
            ops,
            remaining,
            timing.macos_force_wait,
            timing.poll_interval,
        );
    }
    if !remaining.is_empty() {
        return Err(format!(
            "Приложение «{app_name}» не успело закрыться. Закройте его вручную и повторите попытку."
        ));
    }
    Ok(())
}

fn stop_windows(
    app_name: &str,
    old_pids: &[u32],
    ops: &dyn AiRestartOps,
    timing: RestartTiming,
) -> Result<(), String> {
    let mut remaining = wait_for_pids_exit(
        ops,
        old_pids.to_vec(),
        timing.win_graceful_timeout,
        timing.poll_interval,
    );
    if !remaining.is_empty() {
        ops.force_terminate(&remaining)?;
        remaining = wait_for_pids_exit(
            ops,
            remaining,
            timing.win_force_timeout,
            timing.poll_interval,
        );
    }
    if !remaining.is_empty() {
        return Err(format!(
            "Приложение «{app_name}» не закрылось полностью. Закройте его вручную и повторите попытку."
        ));
    }
    Ok(())
}

static IN_FLIGHT: OnceLock<Mutex<HashSet<&'static str>>> = OnceLock::new();

struct AppBusyGuard(&'static str);

impl AppBusyGuard {
    fn enter(app: &'static str) -> Option<Self> {
        let lock = IN_FLIGHT.get_or_init(|| Mutex::new(HashSet::new()));
        let mut guard = lock.lock().unwrap_or_else(|e| e.into_inner());
        guard.insert(app).then_some(Self(app))
    }
}

impl Drop for AppBusyGuard {
    fn drop(&mut self) {
        if let Some(lock) = IN_FLIGHT.get() {
            let mut guard = lock.lock().unwrap_or_else(|e| e.into_inner());
            guard.remove(self.0);
        }
    }
}

/// Gracefully restarts one of the supported AI apps (`ChatGPT`, `Claude`, `Cursor`, `Antigravity`,
/// `VSCode` / `"Visual Studio Code"`).
#[tauri::command]
pub async fn restart_ai_app(
    app_name: String,
    proxy_manager: tauri::State<'_, ProxyManager>,
) -> Result<(), String> {
    let canonical = canonical_ai_app_name(&app_name)
        .ok_or_else(|| format!("Перезапуск приложения «{app_name}» не поддерживается."))?;
    let Some(_busy) = AppBusyGuard::enter(canonical) else {
        return Err(format!("Перезапуск «{canonical}» уже выполняется."));
    };
    if !crate::sysproxy::os_effects_enabled() {
        return Ok(());
    }

    let gateway = Some(proxy_manager.server.bound_addr);
    let res = tokio::task::spawn_blocking(move || {
        restart_ai_app_with_ops(canonical, gateway, &RealRestartOps, RestartTiming::DEFAULT)
    })
    .await
    .map_err(|e| format!("Ошибка перезапуска «{canonical}»: {e}"))?;

    match &res {
        Ok(()) => {
            if cfg!(target_os = "macos") && canonical == "Antigravity" {
                crate::sysproxy::record_gateway_launched_app("Antigravity");
            }
            crate::diagnostics::record_startup("restart_ai_app", &format!("ok app={canonical}"));
        }
        Err(err) => {
            crate::diagnostics::record_startup(
                "restart_ai_app",
                &format!("err app={canonical} msg={err}"),
            );
        }
    }
    res
}

/// Safe blocking restart entry point used by Telegram Guard remote control (`claude`, `cursor`,
/// `codex`, `antigravity`). Zero-LOLBin on Windows.
pub fn restart_ai_app_for_guard(
    app_id: &str,
    gateway: Option<SocketAddr>,
) -> Result<String, String> {
    let canonical = canonical_guard_restart_app(app_id)
        .ok_or_else(|| format!("Перезапуск приложения «{app_id}» не поддерживается."))?;
    let Some(_busy) = AppBusyGuard::enter(canonical) else {
        return Err(format!("Перезапуск «{canonical}» уже выполняется."));
    };
    if !crate::sysproxy::os_effects_enabled() {
        return Ok(canonical.to_string());
    }
    restart_ai_app_with_ops(canonical, gateway, &RealRestartOps, RestartTiming::DEFAULT)?;
    if cfg!(target_os = "macos") && canonical == "Antigravity" {
        crate::sysproxy::record_gateway_launched_app("Antigravity");
    }
    crate::diagnostics::record_startup("restart_ai_app_guard", &format!("ok app={canonical}"));
    Ok(canonical.to_string())
}
