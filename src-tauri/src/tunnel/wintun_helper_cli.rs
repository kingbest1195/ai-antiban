//! Elevated `--tunnel-helper` CLI parsing, atomic PID metadata persistence, execution,
//! and WinTun helper spawn/readiness orchestration.

use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};
use tokio::process::Child;

use super::backend::{
    TunnelConfig, TunnelDnsJournalPort, TunnelError, TunnelLifecycleState, write_private_config,
};
use super::integrity::{EMBEDDED_MIHOMO_SHA256, EMBEDDED_WINTUN_SHA256, verify_file_sha256};
use super::sidecar_core::{
    ElevatedHelperSession, SidecarCore, build_probe_client, is_helper_pid_alive,
    probe_controller_version, stop_elevated_helper_session,
};
use super::win_dns_journal::{DnsAdapterOps, WindowsDnsJournal, dns_journal_path};
use super::wintun_elevation::{
    ElevationAdapter, ElevationOutcome, HelperExitProbe, TunnelProcessLauncher,
    is_parent_process_alive,
};

pub(super) const HELPER_SECRET_FILE: &str = "tunnel-helper.secret";
const HELPER_PID_FILE: &str = "tunnel-helper.pid";

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TunnelHelperPidMetadata {
    pub helper_pid: u32,
    pub mihomo_pid: u32,
    pub controller_port: u16,
    pub started_at_unix: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TunnelHelperArgs {
    pub config: PathBuf,
    pub mihomo: PathBuf,
    pub controller_port: u16,
    pub secret_file: PathBuf,
    pub journal: PathBuf,
    pub pid_file: PathBuf,
    pub parent_pid: Option<u32>,
}

pub fn stop_flag_path_from_pid_file(pid_file: &Path) -> PathBuf {
    pid_file.with_extension("stop")
}

pub fn read_helper_pid_metadata(pid_file: &Path) -> Option<TunnelHelperPidMetadata> {
    let raw = std::fs::read_to_string(pid_file).ok()?;
    serde_json::from_str(&raw).ok()
}

pub fn build_tunnel_helper_params_with_parent(
    config: &Path,
    mihomo: &Path,
    controller_port: u16,
    secret_file: &Path,
    journal: &Path,
    pid_file: &Path,
    parent_pid: Option<u32>,
) -> String {
    super::wintun_helper_ops::build_helper_params_string(
        config,
        mihomo,
        controller_port,
        secret_file,
        journal,
        pid_file,
        parent_pid,
    )
}

pub fn build_tunnel_helper_params(
    config: &Path,
    mihomo: &Path,
    controller_port: u16,
    secret_file: &Path,
    journal: &Path,
    pid_file: &Path,
) -> String {
    build_tunnel_helper_params_with_parent(
        config,
        mihomo,
        controller_port,
        secret_file,
        journal,
        pid_file,
        Some(std::process::id()),
    )
}

pub fn parse_tunnel_helper_cli_args(args: &[String]) -> Option<Result<TunnelHelperArgs, String>> {
    if !args.iter().any(|a| a == "--tunnel-helper") {
        return None;
    }
    let val = |flag: &str| -> Result<String, String> {
        let idx = args
            .iter()
            .position(|a| a == flag)
            .ok_or_else(|| format!("missing {flag}"))?;
        args.get(idx + 1)
            .cloned()
            .ok_or_else(|| format!("missing value for {flag}"))
    };
    Some((|| {
        let port: u16 = val("--controller-port")?
            .parse()
            .map_err(|_| "invalid --controller-port".to_string())?;
        if port == 0 {
            return Err("--controller-port must be > 0".to_string());
        }
        let parent_pid = match args.iter().position(|a| a == "--parent-pid") {
            Some(idx) => {
                let raw = args
                    .get(idx + 1)
                    .ok_or_else(|| "missing value for --parent-pid".to_string())?;
                let pid: u32 = raw
                    .parse()
                    .map_err(|_| "invalid --parent-pid".to_string())?;
                if pid == 0 {
                    return Err("--parent-pid must be > 0".to_string());
                }
                Some(pid)
            }
            None => None,
        };
        Ok(TunnelHelperArgs {
            config: PathBuf::from(val("--config")?),
            mihomo: PathBuf::from(val("--mihomo")?),
            controller_port: port,
            secret_file: PathBuf::from(val("--secret-file")?),
            journal: PathBuf::from(val("--journal")?),
            pid_file: PathBuf::from(val("--pid-file")?),
            parent_pid,
        })
    })())
}

fn write_pid_metadata_atomic(
    pid_file: &Path,
    meta: &TunnelHelperPidMetadata,
) -> Result<(), TunnelError> {
    let bytes = serde_json::to_vec(meta).map_err(|e| TunnelError::InvalidConfig(e.to_string()))?;
    if let Some(parent) = pid_file.parent()
        && !parent.as_os_str().is_empty()
    {
        std::fs::create_dir_all(parent)?;
    }
    let tmp_path = pid_file.with_extension("pid.tmp");
    {
        let mut f = std::fs::File::create(&tmp_path)?;
        if let Err(err) = f.write_all(&bytes).and_then(|()| f.sync_all()) {
            drop(f);
            let _ = std::fs::remove_file(&tmp_path);
            return Err(TunnelError::Io(err));
        }
    }
    #[cfg(target_os = "windows")]
    if pid_file.exists() {
        let _ = std::fs::remove_file(pid_file);
    }
    if let Err(err) = std::fs::rename(&tmp_path, pid_file) {
        let _ = std::fs::remove_file(&tmp_path);
        return Err(TunnelError::Io(err));
    }
    Ok(())
}

/// Executes the elevated GUI-subsystem `--tunnel-helper` lifecycle: verifies `mihomo.exe` SHA-256,
/// records the DNS journal, spawns `mihomo.exe` with `CREATE_NO_WINDOW`, writes PID metadata
/// atomically, monitors until `mihomo` exits or the stop flag appears, and rolls back DNS.
pub fn run_tunnel_helper_with_hashes(
    args: &TunnelHelperArgs,
    expected_mihomo_sha256: Option<&str>,
    expected_wintun_sha256: Option<&str>,
    ops: Option<Arc<dyn DnsAdapterOps>>,
) -> Result<(), TunnelError> {
    let secret = std::fs::read_to_string(&args.secret_file)?;
    let _ = std::fs::remove_file(&args.secret_file);
    let secret = secret.trim().to_string();
    if secret.is_empty() {
        return Err(TunnelError::InvalidConfig(
            "tunnel-helper secret file is empty".to_string(),
        ));
    }
    let m_sha = expected_mihomo_sha256
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| {
            TunnelError::SigningGateBlocked("EMBEDDED_MIHOMO_SHA256 is not configured".to_string())
        })?;
    verify_file_sha256(&args.mihomo, m_sha)?;
    if let Some(w_sha) = expected_wintun_sha256
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        let wintun = args
            .mihomo
            .parent()
            .map(|d| d.join("wintun.dll"))
            .unwrap_or_else(|| PathBuf::from("wintun.dll"));
        verify_file_sha256(&wintun, w_sha)?;
    }

    let journal = match ops {
        Some(custom) => WindowsDnsJournal::for_journal_path_with_ops(args.journal.clone(), custom),
        None => WindowsDnsJournal::for_journal_path(args.journal.clone()),
    };
    journal.record_dns_override("wintun")?;

    let runtime_dir = args.config.parent().unwrap_or_else(|| Path::new("."));
    super::wintun_helper_ops::remove_cache_db_best_effort(runtime_dir);
    let (stdout_stdio, stderr_stdio) = super::wintun_helper_ops::open_mihomo_log_stdio(runtime_dir);
    let mut cmd = std::process::Command::new(&args.mihomo);
    if let Some(mihomo_dir) = args
        .mihomo
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .map(|p| std::fs::canonicalize(p).unwrap_or_else(|_| p.to_path_buf()))
    {
        cmd.current_dir(mihomo_dir);
    }
    cmd.args([
        "-d",
        &runtime_dir.to_string_lossy(),
        "-f",
        &args.config.to_string_lossy(),
    ])
    .stdin(Stdio::null())
    .stdout(stdout_stdio)
    .stderr(stderr_stdio);
    #[cfg(target_os = "windows")]
    {
        use std::os::windows::process::CommandExt;
        cmd.creation_flags(super::wintun_helper_ops::CREATE_NO_WINDOW_NEW_GROUP);
    }
    let mut child = cmd.spawn().map_err(|err| {
        let _ = journal.rollback();
        TunnelError::Io(err)
    })?;

    let meta = TunnelHelperPidMetadata {
        helper_pid: std::process::id(),
        mihomo_pid: child.id(),
        controller_port: args.controller_port,
        started_at_unix: SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0),
    };
    if let Err(err) = write_pid_metadata_atomic(&args.pid_file, &meta) {
        let _ = child.kill();
        let _ = child.wait();
        let _ = journal.rollback();
        return Err(err);
    }

    let stop_flag = stop_flag_path_from_pid_file(&args.pid_file);
    let graceful_shutdown = |child: &mut std::process::Child| {
        if super::clash_api::patch_tun_enabled_sync(args.controller_port, &secret, false).is_ok() {
            std::thread::sleep(super::wintun_helper_ops::TUN_DISABLE_SETTLE_DELAY);
        }
        super::wintun_helper_ops::wait_or_terminate_child(
            child,
            super::wintun_helper_ops::HELPER_GRACEFUL_STOP_TIMEOUT,
        );
    };
    loop {
        if stop_flag.exists() {
            graceful_shutdown(&mut child);
            break;
        }
        if let Some(ppid) = args.parent_pid
            && !is_parent_process_alive(ppid)
        {
            graceful_shutdown(&mut child);
            break;
        }
        match child.try_wait() {
            Ok(Some(_)) | Err(_) => break,
            Ok(None) => std::thread::sleep(Duration::from_millis(100)),
        }
    }

    let rollback_res = journal.rollback();
    super::wintun_helper_ops::remove_cache_db_best_effort(runtime_dir);
    let _ = std::fs::remove_file(args.pid_file.with_extension("pid.tmp"));
    let _ = std::fs::remove_file(&args.pid_file);
    let _ = std::fs::remove_file(&stop_flag);
    let _ = std::fs::remove_file(&args.secret_file);
    let _ = std::fs::remove_file(&args.config);
    rollback_res
}

pub fn run_tunnel_helper_cli(args: &[String]) -> Option<i32> {
    let parsed = match parse_tunnel_helper_cli_args(args)? {
        Ok(a) => a,
        Err(msg) => {
            eprintln!("[zastava] {msg}");
            return Some(2);
        }
    };
    match run_tunnel_helper_with_hashes(
        &parsed,
        EMBEDDED_MIHOMO_SHA256,
        EMBEDDED_WINTUN_SHA256,
        None,
    ) {
        Ok(()) => Some(0),
        Err(err) => {
            eprintln!("[zastava] --tunnel-helper failed: {err}");
            Some(1)
        }
    }
}

pub(super) async fn cleanup_failed_start(
    core: &SidecarCore,
    config_path: &Path,
    secret_path: Option<&Path>,
) {
    if let Some(sp) = secret_path {
        let _ = tokio::fs::remove_file(sp).await;
    }
    let _ = core.dns_journal.rollback();
    super::wintun_helper_ops::remove_cache_db_best_effort(&core.runtime_dir);
    let _ = tokio::fs::remove_file(config_path).await;
}

pub(super) async fn record_start_failure(
    core: &SidecarCore,
    state: TunnelLifecycleState,
    msg: String,
) {
    let changed = {
        let mut g = core.inner.lock().await;
        g.status.state = state;
        g.clear_runtime();
        g.status.last_error = Some(msg);
        g.take_changed()
    };
    core.emit(changed);
}

#[allow(clippy::too_many_arguments)]
pub(super) async fn spawn_or_elevate_tun_helper(
    core: &SidecarCore,
    elevation: &dyn ElevationAdapter,
    launcher: &dyn TunnelProcessLauncher,
    binary_path: &Path,
    helper_exe_path: Option<&PathBuf>,
    pid_liveness_check: Option<&Arc<dyn Fn(u32) -> bool + Send + Sync>>,
    cfg: &TunnelConfig,
    config_path: &Path,
) -> Result<
    (
        Option<Child>,
        Option<ElevatedHelperSession>,
        Option<HelperExitProbe>,
    ),
    TunnelError,
> {
    core.dns_journal.record_dns_override("wintun")?;
    if elevation.is_elevated() {
        return match launcher.spawn_sidecar(binary_path, &core.runtime_dir, config_path) {
            Ok(c) => Ok((c, None, None)),
            Err(e) => {
                let _ = core.dns_journal.rollback();
                let _ = tokio::fs::remove_file(config_path).await;
                Err(e)
            }
        };
    }
    let secret_path = core.runtime_dir.join(HELPER_SECRET_FILE);
    let pid_path = core.runtime_dir.join(HELPER_PID_FILE);
    let stop_path = stop_flag_path_from_pid_file(&pid_path);
    let _ = tokio::fs::remove_file(&pid_path).await;
    let _ = tokio::fs::remove_file(&stop_path).await;
    write_private_config(&secret_path, cfg.controller_secret.as_bytes()).await?;

    let helper_exe = match helper_exe_path {
        Some(p) => p.clone(),
        None => std::env::current_exe().map_err(|e| {
            let _ = core.dns_journal.rollback();
            TunnelError::Io(e)
        })?,
    };
    let params = build_tunnel_helper_params(
        config_path,
        binary_path,
        cfg.controller_port,
        &secret_path,
        &dns_journal_path(&core.runtime_dir),
        &pid_path,
    );
    match elevation.spawn_elevated_helper(&helper_exe, &params) {
        Ok((ElevationOutcome::AlreadyElevated | ElevationOutcome::ElevatedGranted, probe)) => Ok((
            None,
            Some(ElevatedHelperSession {
                pid_file: pid_path,
                stop_flag_path: stop_path,
                secret_file: Some(secret_path),
                controller_port: cfg.controller_port,
                controller_secret: cfg.controller_secret.clone(),
                pid_liveness_check: pid_liveness_check.cloned(),
            }),
            probe,
        )),
        Ok((ElevationOutcome::DeclinedByUser, _)) => {
            cleanup_failed_start(core, config_path, Some(&secret_path)).await;
            let msg = "Пользователь отклонил запрос UAC для запуска TUN-адаптера".to_string();
            record_start_failure(core, TunnelLifecycleState::Stopped, msg.clone()).await;
            Err(TunnelError::ElevationDeclined(msg))
        }
        Err(e) => {
            cleanup_failed_start(core, config_path, Some(&secret_path)).await;
            Err(e)
        }
    }
}

pub(super) async fn wait_for_controller_readiness_loop(
    core: &SidecarCore,
    readiness_timeout: Duration,
    cfg: &TunnelConfig,
    child: &mut Option<Child>,
    helper_session: &Option<ElevatedHelperSession>,
    helper_probe: &Option<HelperExitProbe>,
    config_path: &Path,
) -> Result<(), TunnelError> {
    let client = build_probe_client(Duration::from_millis(400)).ok_or_else(|| {
        TunnelError::ClashApiError("failed to initialize readiness client".to_string())
    })?;
    let deadline = Instant::now() + readiness_timeout;
    let mut saw_pid_file = false;
    let failure = loop {
        if let Some(c) = child.as_mut()
            && let Ok(Some(st)) = c.try_wait()
        {
            break TunnelError::ProcessExited(format!(
                "sidecar exited before controller became ready: {st}"
            ));
        }
        if let Some(probe) = helper_probe.as_ref()
            && let Some(reason) = probe()
        {
            break TunnelError::ProcessExited(reason);
        }
        if let Some(s) = helper_session.as_ref() {
            if let Some(meta) = read_helper_pid_metadata(&s.pid_file) {
                saw_pid_file = true;
                if !is_helper_pid_alive(meta.helper_pid, s.pid_liveness_check.as_ref())
                    || !is_helper_pid_alive(meta.mihomo_pid, s.pid_liveness_check.as_ref())
                {
                    break TunnelError::ProcessExited(
                        "elevated tunnel helper exited before ready".to_string(),
                    );
                }
            } else if saw_pid_file && !s.pid_file.exists() {
                break TunnelError::ProcessExited(
                    "elevated tunnel helper removed pid file before ready".to_string(),
                );
            }
        }
        if probe_controller_version(&client, cfg.controller_port, &cfg.controller_secret).await {
            return Ok(());
        }
        if Instant::now() >= deadline {
            break TunnelError::ClashApiError(format!(
                "mihomo controller on 127.0.0.1:{} did not become ready in time",
                cfg.controller_port
            ));
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    };

    if let Some(c) = child.as_mut() {
        let _ = c.kill().await;
        let _ = c.wait().await;
    }
    if let Some(s) = helper_session.as_ref() {
        stop_elevated_helper_session(s).await;
    }
    cleanup_failed_start(core, config_path, None).await;
    record_start_failure(core, TunnelLifecycleState::Error, failure.to_string()).await;
    Err(failure)
}
