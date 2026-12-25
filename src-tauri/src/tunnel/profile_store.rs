//! Layer 2 persistent tunnel profile store (`<app_data_dir>/tunnel/active_profile.json`),
//! sidecar SHA-256 recorder, lock-free `active_mixed_port_addr()`, and Layer 2 -> Layer 3 hooks.

use std::fmt;
use std::fs::{self, OpenOptions};
use std::io::{ErrorKind, Write};
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
#[cfg(not(test))]
use std::sync::atomic::{AtomicBool, AtomicU16, Ordering};
use std::sync::{Arc, RwLock};

use serde::{Deserialize, Serialize};

use super::backend::{
    TunnelActiveBackend, TunnelDnsJournalPort, TunnelError, TunnelLifecycleState, TunnelStatus,
};
use super::integrity::{sha256_file_hex, verify_file_sha256};
use super::parser::ParsedProxyNode;
use super::win_dns_journal::WindowsDnsJournal;
use crate::state::AppState;

pub const ACTIVE_PROFILE_FILE_NAME: &str = "active_profile.json";
pub(super) const RUNTIME_CONFIG_FILE_NAME: &str = "mihomo-runtime.json";

/// Persisted active tunnel profile stored in `<app_data_dir>/tunnel/active_profile.json`.
/// Node credentials are kept only on disk with `0600` permissions and redacted in `Debug`.
#[derive(Clone, PartialEq, Serialize, Deserialize)]
pub struct PersistedTunnelProfile {
    pub id: String,
    pub name: String,
    pub nodes: Vec<ParsedProxyNode>,
    #[serde(default)]
    pub source_url: Option<String>,
}

impl fmt::Debug for PersistedTunnelProfile {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PersistedTunnelProfile")
            .field("id", &self.id)
            .field("name", &self.name)
            .field("node_count", &self.nodes.len())
            .field(
                "source_url_present",
                &self
                    .source_url
                    .as_deref()
                    .is_some_and(|u| !u.trim().is_empty()),
            )
            .finish()
    }
}

pub fn active_profile_path(runtime_dir: &Path) -> PathBuf {
    runtime_dir.join(ACTIVE_PROFILE_FILE_NAME)
}

pub(super) fn write_atomic_json_0600<T: Serialize>(
    runtime_dir: &Path,
    file_name: &str,
    tmp_prefix: &str,
    value: &T,
) -> Result<PathBuf, TunnelError> {
    fs::create_dir_all(runtime_dir)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(runtime_dir, fs::Permissions::from_mode(0o700));
    }

    let final_path = runtime_dir.join(file_name);
    let tmp_name = format!("{tmp_prefix}.{}", uuid::Uuid::new_v4().simple());
    let tmp_path = runtime_dir.join(tmp_name);
    let bytes = serde_json::to_vec_pretty(value).map_err(|e| {
        TunnelError::InvalidConfig(format!("failed to serialize tunnel profile: {e}"))
    })?;

    let write_res = (|| -> std::io::Result<()> {
        let mut opts = OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }
        let mut file = opts.open(&tmp_path)?;
        file.write_all(&bytes)?;
        file.sync_all()?;
        drop(file);
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&tmp_path, fs::Permissions::from_mode(0o600))?;
        }
        fs::rename(&tmp_path, &final_path)?;
        Ok(())
    })();

    if let Err(err) = write_res {
        let _ = fs::remove_file(&tmp_path);
        return Err(TunnelError::Io(err));
    }
    Ok(final_path)
}

/// Persists `profile` to `<runtime_dir>/active_profile.json` atomically (`write tmp -> fsync -> rename`),
/// enforcing `0600` file permissions on Unix.
pub fn save_active_profile(
    runtime_dir: &Path,
    profile: &PersistedTunnelProfile,
) -> Result<PathBuf, TunnelError> {
    write_atomic_json_0600(
        runtime_dir,
        ACTIVE_PROFILE_FILE_NAME,
        ".active_profile.tmp",
        profile,
    )
}

/// Loads `<runtime_dir>/active_profile.json` if it exists and matches `expected_profile_id`.
/// Falls back to `profiles_library.json` when `active_profile.json` is absent.
pub fn load_active_profile(
    runtime_dir: &Path,
    expected_profile_id: Option<&str>,
) -> Result<Option<PersistedTunnelProfile>, TunnelError> {
    let Some(expected_id) = expected_profile_id.map(str::trim).filter(|s| !s.is_empty()) else {
        return Ok(None);
    };
    let path = active_profile_path(runtime_dir);
    match fs::read_to_string(&path) {
        Ok(raw) => {
            let parsed: PersistedTunnelProfile = serde_json::from_str(&raw).map_err(|e| {
                TunnelError::InvalidConfig(format!("invalid persisted tunnel profile: {e}"))
            })?;
            if parsed.id == expected_id && !parsed.nodes.is_empty() {
                return Ok(Some(parsed));
            }
        }
        Err(e) if e.kind() == ErrorKind::NotFound => {}
        Err(e) => return Err(TunnelError::Io(e)),
    }
    let lib = super::profile_library::load_profiles_library(runtime_dir)?;
    Ok(lib
        .profiles
        .into_iter()
        .find(|p| p.id == expected_id && !p.nodes.is_empty())
        .map(|p| p.to_persisted_active()))
}

/// Computes and optionally verifies the SHA-256 hex digest of `bin_path` if the file exists.
pub fn verify_and_read_sidecar_sha256(
    bin_path: &Path,
    expected_sha256: Option<&str>,
) -> Result<Option<String>, TunnelError> {
    if !bin_path.exists() {
        return Ok(None);
    }
    match expected_sha256.map(str::trim).filter(|s| !s.is_empty()) {
        Some(expected) => verify_file_sha256(bin_path, expected).map(Some),
        None => sha256_file_hex(bin_path).map(Some),
    }
}

/// Persists `V50State.last_sidecar_sha256` when a verified sidecar starts.
pub async fn record_sidecar_sha256(state: &AppState, sha256: &str) -> Result<(), String> {
    let trimmed = sha256.trim();
    if trimmed.is_empty() {
        return Ok(());
    }
    let changed = {
        let mut w = state.write().await;
        if w.v50.last_sidecar_sha256.as_deref() == Some(trimmed) {
            false
        } else {
            w.v50.last_sidecar_sha256 = Some(trimmed.to_string());
            true
        }
    };
    if changed {
        state.save_async().await.map_err(|e| e.to_string())?;
    }
    Ok(())
}

#[cfg(test)]
pub(crate) fn tunnel_global_test_lock() -> &'static tokio::sync::Mutex<()> {
    static LOCK: std::sync::OnceLock<tokio::sync::Mutex<()>> = std::sync::OnceLock::new();
    LOCK.get_or_init(|| tokio::sync::Mutex::new(()))
}

#[cfg(test)]
pub(crate) struct TunnelGlobalsResetGuard;

#[cfg(test)]
impl Drop for TunnelGlobalsResetGuard {
    fn drop(&mut self) {
        set_active_mixed_port(None);
        set_tunnel_fail_closed(false);
        set_active_tunnel_node(None);
    }
}

#[cfg(not(test))]
static ACTIVE_MIXED_PORT: AtomicU16 = AtomicU16::new(0);
#[cfg(not(test))]
static TUNNEL_FAIL_CLOSED: AtomicBool = AtomicBool::new(false);
#[cfg(not(test))]
static ACTIVE_TUNNEL_NODE: RwLock<Option<String>> = RwLock::new(None);

#[cfg(test)]
thread_local! {
    static TEST_ACTIVE_MIXED_PORT: std::cell::Cell<u16> = const { std::cell::Cell::new(0) };
    static TEST_TUNNEL_FAIL_CLOSED: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
    static TEST_ACTIVE_TUNNEL_NODE: std::cell::RefCell<Option<String>> = const { std::cell::RefCell::new(None) };
}

/// Fast lock-free lookup returning `Some(127.0.0.1:<port>)` ONLY when the tunnel is
/// `Running` with `active_backend == MixedPortSidecar` or `TunGated`.
pub fn active_mixed_port_addr() -> Option<SocketAddr> {
    #[cfg(not(test))]
    let port = ACTIVE_MIXED_PORT.load(Ordering::Acquire);
    #[cfg(test)]
    let port = TEST_ACTIVE_MIXED_PORT.with(|c| c.get());
    (port != 0).then(|| SocketAddr::from(([127, 0, 0, 1], port)))
}

pub fn set_active_mixed_port(port: Option<u16>) {
    #[cfg(not(test))]
    ACTIVE_MIXED_PORT.store(port.unwrap_or(0), Ordering::Release);
    #[cfg(test)]
    TEST_ACTIVE_MIXED_PORT.with(|c| c.set(port.unwrap_or(0)));
}

/// Returns the active node name reported by the running Core Tunnel, if any.
pub fn active_tunnel_node() -> Option<String> {
    #[cfg(not(test))]
    return ACTIVE_TUNNEL_NODE
        .read()
        .unwrap_or_else(|e| e.into_inner())
        .clone();
    #[cfg(test)]
    TEST_ACTIVE_TUNNEL_NODE.with(|c| c.borrow().clone())
}

pub fn set_active_tunnel_node(node: Option<&str>) {
    let normalized = node
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToString::to_string);
    #[cfg(not(test))]
    if let Ok(mut guard) = ACTIVE_TUNNEL_NODE.write() {
        *guard = normalized;
    }
    #[cfg(test)]
    TEST_ACTIVE_TUNNEL_NODE.with(|c| *c.borrow_mut() = normalized);
}

/// Returns `true` when the tunnel backend is in a fail-closed state (`Error`, `Quarantined`,
/// or `fail_closed_active == true`) and AI/payment traffic must NOT fall back to direct transit.
pub fn is_tunnel_fail_closed() -> bool {
    #[cfg(not(test))]
    return TUNNEL_FAIL_CLOSED.load(Ordering::Acquire);
    #[cfg(test)]
    TEST_TUNNEL_FAIL_CLOSED.with(|c| c.get())
}

pub fn set_tunnel_fail_closed(fail_closed: bool) {
    #[cfg(not(test))]
    TUNNEL_FAIL_CLOSED.store(fail_closed, Ordering::Release);
    #[cfg(test)]
    TEST_TUNNEL_FAIL_CLOSED.with(|c| c.set(fail_closed));
}

pub fn sync_active_mixed_port_from_status(status: &TunnelStatus) {
    let is_active = status.state == TunnelLifecycleState::Running
        && matches!(
            status.active_backend,
            TunnelActiveBackend::MixedPortSidecar | TunnelActiveBackend::TunGated
        );
    set_active_mixed_port(
        is_active
            .then_some(status.mixed_port)
            .flatten()
            .filter(|&p| p != 0),
    );
    set_active_tunnel_node(if is_active {
        status.active_node.as_deref()
    } else {
        None
    });
    let fail_closed = status.fail_closed_active
        || matches!(
            status.state,
            TunnelLifecycleState::Error | TunnelLifecycleState::Quarantined
        );
    set_tunnel_fail_closed(fail_closed);
}

type HookFn = Arc<dyn Fn() + Send + Sync>;

#[derive(Clone)]
struct TunnelRuntimeHooks {
    on_shutdown: HookFn,
    on_suspend: HookFn,
    on_resume: HookFn,
}

static TUNNEL_HOOKS: RwLock<Option<TunnelRuntimeHooks>> = RwLock::new(None);

/// Registers Layer 3 callbacks invoked by Layer 2 shutdown/fail-closed transitions.
pub fn register_tunnel_runtime_hooks<FShut, FSusp, FRes>(
    on_shutdown: FShut,
    on_suspend: FSusp,
    on_resume: FRes,
) where
    FShut: Fn() + Send + Sync + 'static,
    FSusp: Fn() + Send + Sync + 'static,
    FRes: Fn() + Send + Sync + 'static,
{
    if let Ok(mut guard) = TUNNEL_HOOKS.write() {
        *guard = Some(TunnelRuntimeHooks {
            on_shutdown: Arc::new(on_shutdown),
            on_suspend: Arc::new(on_suspend),
            on_resume: Arc::new(on_resume),
        });
    }
}

/// Immediately arms `TUNNEL_FAIL_CLOSED` when a Core Tunnel is active (`active_mixed_port_addr().is_some()`),
/// clears `active_mixed_port_addr()`, and notifies the Layer 3 runtime to suspend any running sidecar
/// when `NetworkGuard` pauses, engages kill-switch, or enters cooldown.
pub fn notify_tunnel_fail_closed_suspend() {
    if active_mixed_port_addr().is_some() {
        set_tunnel_fail_closed(true);
    }
    set_active_mixed_port(None);
    set_active_tunnel_node(None);
    if let Some(f) = TUNNEL_HOOKS
        .read()
        .ok()
        .and_then(|g| g.as_ref().map(|h| Arc::clone(&h.on_suspend)))
    {
        f();
    }
}

/// Notifies the Layer 3 runtime that protection unlocked and a fail-closed-suspended tunnel may resume.
/// If no Layer 3 hooks are registered and no mixed port is active, clears `TUNNEL_FAIL_CLOSED` so it
/// never remains latched for non-Core-Tunnel (`v4.3.0`) users.
pub fn notify_tunnel_fail_closed_resume() {
    if let Some(f) = TUNNEL_HOOKS
        .read()
        .ok()
        .and_then(|g| g.as_ref().map(|h| Arc::clone(&h.on_resume)))
    {
        f();
    } else if active_mixed_port_addr().is_none() {
        set_tunnel_fail_closed(false);
    }
}

/// Stops any active sidecar and runs DNS journal rollback during app quit / signal shutdown.
pub fn shutdown_tunnel_on_exit() {
    set_active_mixed_port(None);
    set_active_tunnel_node(None);
    if let Some(f) = TUNNEL_HOOKS
        .read()
        .ok()
        .and_then(|g| g.as_ref().map(|h| Arc::clone(&h.on_shutdown)))
    {
        f();
    }
    let helper_exited = crate::sysproxy::default_app_data_dir()
        .is_none_or(|dir| stop_orphaned_elevated_helper(&dir.join("tunnel")));
    if helper_exited && WindowsDnsJournal::default_runtime().has_pending_snapshot() {
        let _ = WindowsDnsJournal::default_runtime().rollback();
    }
}

pub(super) const HELPER_PID_FILE_NAME: &str = "tunnel-helper.pid";
const HELPER_STOP_FILE_NAME: &str = "tunnel-helper.stop";
const HELPER_SECRET_FILE_NAME: &str = "tunnel-helper.secret";
const HELPER_STOP_WAIT_TIMEOUT: std::time::Duration = std::time::Duration::from_millis(5000);
const HELPER_STOP_POLL_INTERVAL: std::time::Duration = std::time::Duration::from_millis(50);

pub(super) fn is_helper_pid_alive_os(pid: u32) -> bool {
    #[cfg(target_os = "windows")]
    {
        crate::win_native::process::is_pid_alive(pid)
    }
    #[cfg(not(target_os = "windows"))]
    {
        let _ = pid;
        false
    }
}

/// Best-effort cleanup of orphaned tunnel runtime files/processes during `--cleanup --wait`.
pub fn cleanup_tunnel_on_uninstall(app_data_dir: &Path) {
    let tunnel_dir = app_data_dir.join("tunnel");
    let _ = stop_orphaned_elevated_helper(&tunnel_dir);
    shutdown_tunnel_on_exit();
    let _ = WindowsDnsJournal::from_app_data_dir(app_data_dir).rollback();
    let _ = fs::remove_file(tunnel_dir.join(RUNTIME_CONFIG_FILE_NAME));
    terminate_orphaned_mihomo_in_dir(&tunnel_dir);
    cleanup_helper_runtime_files(&tunnel_dir);
}

fn stop_orphaned_elevated_helper(tunnel_dir: &Path) -> bool {
    let pid_file = tunnel_dir.join(HELPER_PID_FILE_NAME);
    if !pid_file.exists() {
        return true;
    }
    let meta = super::wintun_helper_cli::read_helper_pid_metadata(&pid_file);
    let _ = fs::write(tunnel_dir.join(HELPER_STOP_FILE_NAME), b"stop\n");
    let deadline = std::time::Instant::now() + HELPER_STOP_WAIT_TIMEOUT;
    while std::time::Instant::now() < deadline {
        let pid_gone = !pid_file.exists();
        let helper_dead = meta
            .as_ref()
            .is_none_or(|m| !is_helper_pid_alive_os(m.helper_pid));
        if pid_gone && helper_dead {
            return true;
        }
        std::thread::sleep(HELPER_STOP_POLL_INTERVAL);
    }
    false
}

pub(super) fn cleanup_helper_runtime_files(tunnel_dir: &Path) {
    for name in [
        HELPER_PID_FILE_NAME,
        HELPER_STOP_FILE_NAME,
        HELPER_SECRET_FILE_NAME,
    ] {
        let _ = fs::remove_file(tunnel_dir.join(name));
    }
}

#[cfg(target_os = "windows")]
pub(super) fn terminate_orphaned_mihomo_in_dir(tunnel_dir: &Path) {
    let norm = |p: &Path| p.to_string_lossy().replace('/', "\\").to_ascii_lowercase();
    let (dir_norm, exe_dir) = (
        norm(tunnel_dir),
        std::env::current_exe()
            .ok()
            .and_then(|e| e.parent().map(norm)),
    );
    let Ok(procs) = crate::win_native::process::list_processes() else {
        return;
    };
    for p in procs
        .into_iter()
        .filter(|p| p.exe_name.eq_ignore_ascii_case("mihomo.exe"))
    {
        if let Ok(path) = crate::win_native::process::query_process_image_path(p.pid) {
            let path_norm = path.replace('/', "\\").to_ascii_lowercase();
            if path_norm.contains(&dir_norm)
                || exe_dir.as_ref().is_some_and(|ed| path_norm.starts_with(ed))
            {
                let _ = crate::win_native::process::terminate_process_by_pid(p.pid, 0);
            }
        }
    }
}

#[cfg(not(target_os = "windows"))]
pub(super) fn terminate_orphaned_mihomo_in_dir(_tunnel_dir: &Path) {
    // On Unix, sidecar processes are killed directly via Child::kill() in MihomoSidecarManager::stop()
    // and kill_on_drop(true) when Zastava exits.
}
