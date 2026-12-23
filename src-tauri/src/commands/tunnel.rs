//! Layer 3 Tauri IPC commands for the v5.0 Core Tunnel Engine (`F2`, `F3`, `F4`).
//!
//! Keeps startup instant ("window first, payload async") via lazy in-memory initialization,
//! persists profiles atomically (`0600`) via `tunnel::profile_store`, and never returns secrets
//! to the UI.

use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, OnceLock};

use tauri::{Emitter, Manager};
use tokio::sync::RwLock;

use super::AppContext;
pub use super::tunnel_import::{
    ImportedTunnelProfileDto, hydrate_profile_if_needed, import_tunnel_profile_core,
    init_tunnel_runtime_lazy,
};
pub use super::tunnel_lifecycle::{
    TunnelStatusDto, emit_status_changed_if_app, get_tunnel_status_core, parse_failover_policy,
    refresh_and_emit_status_for_app, reset_ai_tunnel_connections_core, resume_tunnel_if_eligible,
    select_tunnel_node_core, set_tunnel_failover_policy_core, set_tunnel_mode_core,
    set_tunnel_transport_mode_core, start_tunnel_core, stop_tunnel_core,
    suspend_tunnel_for_fail_closed,
};
use crate::licensing::{now_unix_secs, resolve_pro_access_from_state};
use crate::proxy::NetworkGuard;
use crate::state::{AppState, CoreTunnelMode, CoreTunnelTransportMode};
pub use crate::tunnel::active_mixed_port_addr;
use crate::tunnel::{
    AppleNeTunnelBackend, EMBEDDED_MIHOMO_SHA256, EMBEDDED_WINTUN_SHA256, MihomoSidecarManager,
    ParsedProxyNode, TunnelBackend, TunnelConfig, WinTunBackend, fail_closed_snapshot_from,
    platform_tun_capabilities_in_dir, register_tunnel_runtime_hooks, set_active_mixed_port,
    sync_active_mixed_port_from_status,
};

#[derive(Clone)]
pub struct ActiveTunnelProfile {
    pub id: String,
    pub name: String,
    pub nodes: Vec<ParsedProxyNode>,
}

/// In-memory Layer 3 runtime binding a `TunnelBackend` to the active parsed profile.
pub struct TunnelRuntime {
    backend: Arc<dyn TunnelBackend>,
    pub(super) active_profile: RwLock<Option<ActiveTunnelProfile>>,
    session_ports: OnceLock<(u16, u16)>,
    controller_secret: String,
    runtime_dir: Option<PathBuf>,
    binary_path: Option<PathBuf>,
    expected_sha256: Option<String>,
    pub(super) desired_running: AtomicBool,
    pub(super) suspended_by_fail_closed: AtomicBool,
    pub(super) hydration_attempted: AtomicBool,
    pub(super) tun_uac_declined: AtomicBool,
    pub(super) lifecycle_lock: tokio::sync::Mutex<()>,
    app_handle: OnceLock<tauri::AppHandle>,
}

fn allocate_ephemeral_loopback_ports() -> (u16, u16) {
    if let (Ok(l1), Ok(l2)) = (
        std::net::TcpListener::bind(("127.0.0.1", 0)),
        std::net::TcpListener::bind(("127.0.0.1", 0)),
    ) && let (Ok(a1), Ok(a2)) = (l1.local_addr(), l2.local_addr())
    {
        return (a1.port(), a2.port());
    }
    (49152, 49153)
}

/// Resolves the sidecar directory from `exe_dir`, checking `Contents/Resources/mihomo`
/// on macOS app bundles when `mihomo` is not adjacent to `current_exe()`.
pub fn resolve_default_sidecar_dir_from(exe_dir: Option<&std::path::Path>) -> Option<PathBuf> {
    let dir = exe_dir?;
    #[cfg(target_os = "macos")]
    {
        if dir.join("mihomo").is_file() {
            return Some(dir.to_path_buf());
        }
        if let Some(resources_dir) = dir.parent().map(|p| p.join("Resources"))
            && resources_dir.join("mihomo").is_file()
        {
            return Some(resources_dir);
        }
    }
    Some(dir.to_path_buf())
}

pub fn resolve_default_sidecar_dir() -> Option<PathBuf> {
    let exe_dir = std::env::current_exe()
        .ok()
        .and_then(|p| p.parent().map(|d| d.to_path_buf()));
    resolve_default_sidecar_dir_from(exe_dir.as_deref())
}

impl TunnelRuntime {
    pub fn with_backend(backend: Arc<dyn TunnelBackend>) -> Self {
        Self {
            backend,
            active_profile: RwLock::new(None),
            session_ports: OnceLock::new(),
            controller_secret: uuid::Uuid::new_v4().simple().to_string(),
            runtime_dir: None,
            binary_path: None,
            expected_sha256: None,
            desired_running: AtomicBool::new(false),
            suspended_by_fail_closed: AtomicBool::new(false),
            hydration_attempted: AtomicBool::new(false),
            tun_uac_declined: AtomicBool::new(false),
            lifecycle_lock: tokio::sync::Mutex::new(()),
            app_handle: OnceLock::new(),
        }
    }

    pub fn with_runtime_dir(mut self, runtime_dir: PathBuf) -> Self {
        self.runtime_dir = Some(runtime_dir);
        self
    }

    pub fn new_default() -> Self {
        let runtime_dir = crate::sysproxy::default_app_data_dir()
            .map(|d| d.join("tunnel"))
            .unwrap_or_else(|| std::env::temp_dir().join("zastava-tunnel"));
        Self::new_in_dir(runtime_dir)
    }

    pub fn new_in_dir(runtime_dir: PathBuf) -> Self {
        let bin_name = if cfg!(target_os = "windows") {
            "mihomo.exe"
        } else {
            "mihomo"
        };
        let sidecar_dir = resolve_default_sidecar_dir();
        let bin_path = sidecar_dir
            .as_ref()
            .map(|d| d.join(bin_name))
            .unwrap_or_else(|| PathBuf::from(bin_name));
        let expected_sha256 = EMBEDDED_MIHOMO_SHA256.map(ToString::to_string);
        let backend: Arc<dyn TunnelBackend> = if cfg!(target_os = "windows")
            && let Some(ref dir) = sidecar_dir
            && platform_tun_capabilities_in_dir(dir).supports_tun
        {
            Arc::new(WinTunBackend::new(
                bin_path.clone(),
                dir.join("wintun.dll"),
                runtime_dir.clone(),
            ))
        } else if cfg!(target_os = "macos") {
            let mac_dir = sidecar_dir.clone().unwrap_or_default();
            Arc::new(AppleNeTunnelBackend::new(mac_dir, runtime_dir.clone()))
        } else {
            let mut manager = MihomoSidecarManager::new(bin_path.clone(), runtime_dir.clone());
            if let Some(ref sha) = expected_sha256 {
                manager = manager.with_expected_sha256(sha);
            }
            if cfg!(target_os = "windows")
                && let Some(wintun_sha) = EMBEDDED_WINTUN_SHA256
                && let Some(dir) = sidecar_dir
            {
                manager = manager.with_wintun_manifest(dir.join("wintun.dll"), wintun_sha);
            }
            Arc::new(manager)
        };
        let mut rt = Self::with_backend(backend);
        rt.runtime_dir = Some(runtime_dir);
        rt.binary_path = Some(bin_path);
        rt.expected_sha256 = expected_sha256;
        rt
    }

    pub(super) fn is_tun_uac_declined(&self) -> bool {
        self.tun_uac_declined.load(Ordering::SeqCst)
    }

    pub(super) fn mark_tun_uac_declined(&self, declined: bool) {
        self.tun_uac_declined.store(declined, Ordering::SeqCst);
    }

    pub(super) fn runtime_dir_path(&self) -> Option<PathBuf> {
        self.runtime_dir.clone()
    }

    pub(super) fn mark_hydration_attempted(&self) -> bool {
        self.hydration_attempted.swap(true, Ordering::SeqCst)
    }

    pub(super) fn sidecar_manifest_paths(&self) -> Option<(PathBuf, Option<String>)> {
        self.binary_path
            .as_ref()
            .map(|p| (p.clone(), self.expected_sha256.clone()))
    }

    fn session_ports(&self) -> (u16, u16) {
        *self
            .session_ports
            .get_or_init(allocate_ephemeral_loopback_ports)
    }

    pub fn backend(&self) -> &Arc<dyn TunnelBackend> {
        &self.backend
    }
}

static DEFAULT_TUNNEL_RUNTIME: OnceLock<Arc<TunnelRuntime>> = OnceLock::new();

pub fn global_tunnel_runtime_for(app: Option<&tauri::AppHandle>) -> &'static Arc<TunnelRuntime> {
    let rt = DEFAULT_TUNNEL_RUNTIME.get_or_init(|| {
        let runtime_dir = app
            .and_then(|h| h.path().app_data_dir().ok())
            .or_else(crate::sysproxy::default_app_data_dir)
            .map(|d| d.join("tunnel"))
            .unwrap_or_else(|| std::env::temp_dir().join("zastava-tunnel"));
        let instance = Arc::new(TunnelRuntime::new_in_dir(runtime_dir));
        let weak_rt = Arc::downgrade(&instance);
        instance
            .backend
            .set_status_callback(Arc::new(move |status| {
                sync_active_mixed_port_from_status(&status);
                if let Some(strong) = weak_rt.upgrade()
                    && let Some(handle) = strong.app_handle.get().cloned()
                {
                    tauri::async_runtime::spawn(async move {
                        refresh_and_emit_status_for_app(&handle).await;
                    });
                }
            }));
        instance
    });
    if let Some(h) = app {
        let _ = rt.app_handle.set(h.clone());
    }
    rt
}

/// Registers non-blocking Layer 2 -> Layer 3 shutdown and fail-closed hooks at app startup.
pub fn register_runtime_hooks(app: tauri::AppHandle, state: AppState, guard: Arc<NetworkGuard>) {
    let app_suspend = app.clone();
    let state_suspend = state.clone();
    let guard_suspend = Arc::clone(&guard);

    let app_resume = app;
    let state_resume = state;
    let guard_resume = guard;

    register_tunnel_runtime_hooks(
        move || {
            set_active_mixed_port(None);
            let Some(rt) = DEFAULT_TUNNEL_RUNTIME.get().cloned() else {
                return;
            };
            let stop_task = std::thread::spawn(move || {
                tauri::async_runtime::block_on(async move {
                    let _ =
                        tokio::time::timeout(std::time::Duration::from_secs(2), rt.backend.stop())
                            .await;
                });
            });
            let _ = stop_task.join();
        },
        move || {
            let Some(rt) = DEFAULT_TUNNEL_RUNTIME.get().cloned() else {
                return;
            };
            let app_c = app_suspend.clone();
            let state_c = state_suspend.clone();
            let guard_c = Arc::clone(&guard_suspend);
            tauri::async_runtime::spawn(async move {
                if let Some(dto) =
                    suspend_tunnel_for_fail_closed(&state_c, Some(&guard_c), &rt).await
                {
                    emit_status_changed_if_app(&app_c, &dto);
                }
            });
        },
        move || {
            let Some(rt) = DEFAULT_TUNNEL_RUNTIME.get().cloned() else {
                return;
            };
            if !rt.suspended_by_fail_closed.load(Ordering::SeqCst) {
                return;
            }
            let app_c = app_resume.clone();
            let state_c = state_resume.clone();
            let guard_c = Arc::clone(&guard_resume);
            tauri::async_runtime::spawn(async move {
                if let Some(dto) = resume_tunnel_if_eligible(&state_c, Some(&guard_c), &rt).await {
                    emit_status_changed_if_app(&app_c, &dto);
                }
            });
        },
    );
}

pub async fn build_tunnel_config(
    state: &AppState,
    guard: Option<&NetworkGuard>,
    runtime: &TunnelRuntime,
) -> TunnelConfig {
    let data = state.get_data().await;
    let profile_guard = runtime.active_profile.read().await;
    let (profile_name, nodes) = match profile_guard.as_ref() {
        Some(p) => (Some(p.name.clone()), p.nodes.clone()),
        None => (None, Vec::new()),
    };
    let pro_access = resolve_pro_access_from_state(&data.v43.pro_entitlement, now_unix_secs());
    let (mixed_port, controller_port) = runtime.session_ports();
    let tun_enabled = data.v50.transport_mode == CoreTunnelTransportMode::Auto
        && runtime.backend().capabilities().supports_tun
        && !runtime.is_tun_uac_declined();
    TunnelConfig {
        profile_id: data.v50.tunnel_profile_id.clone(),
        profile_name,
        nodes,
        mode: data.v50.tunnel_mode,
        transport: data.v50.transport_mode,
        failover_policy: data.v50.failover_policy,
        custom_ai_domains: data.custom_ai_domains.clone(),
        mixed_port,
        controller_port,
        controller_secret: runtime.controller_secret.clone(),
        tun_enabled,
        is_pro_allowed: pro_access.is_pro_allowed(),
        strict_pinning_enabled: data.strict_pinning_enabled,
        pinned_ip: data.pinned_ip.clone(),
        fail_closed_guard: fail_closed_snapshot_from(&data, guard),
    }
}

#[tauri::command]
pub async fn import_tunnel_profile(
    raw: String,
    app: tauri::AppHandle,
    state: tauri::State<'_, AppContext>,
) -> Result<ImportedTunnelProfileDto, String> {
    let res =
        import_tunnel_profile_core(raw, &state, global_tunnel_runtime_for(Some(&app))).await?;
    let _ = app.emit("tunnel://profile-imported", &res);
    Ok(res)
}

#[tauri::command]
pub async fn get_tunnel_status(
    app: tauri::AppHandle,
    state: tauri::State<'_, AppContext>,
    guard: tauri::State<'_, Arc<NetworkGuard>>,
) -> Result<TunnelStatusDto, String> {
    get_tunnel_status_core(
        &state,
        Some(guard.inner()),
        global_tunnel_runtime_for(Some(&app)),
    )
    .await
}

#[tauri::command]
pub async fn start_tunnel(
    app: tauri::AppHandle,
    state: tauri::State<'_, AppContext>,
    guard: tauri::State<'_, Arc<NetworkGuard>>,
) -> Result<TunnelStatusDto, String> {
    let dto = start_tunnel_core(
        &state,
        Some(guard.inner()),
        global_tunnel_runtime_for(Some(&app)),
    )
    .await?;
    emit_status_changed_if_app(&app, &dto);
    Ok(dto)
}

#[tauri::command]
pub async fn stop_tunnel(
    app: tauri::AppHandle,
    state: tauri::State<'_, AppContext>,
    guard: tauri::State<'_, Arc<NetworkGuard>>,
) -> Result<TunnelStatusDto, String> {
    let dto = stop_tunnel_core(
        &state,
        Some(guard.inner()),
        global_tunnel_runtime_for(Some(&app)),
    )
    .await?;
    emit_status_changed_if_app(&app, &dto);
    Ok(dto)
}

#[tauri::command]
pub async fn set_tunnel_mode(
    mode: CoreTunnelMode,
    app: tauri::AppHandle,
    state: tauri::State<'_, AppContext>,
    guard: tauri::State<'_, Arc<NetworkGuard>>,
) -> Result<TunnelStatusDto, String> {
    let dto = set_tunnel_mode_core(
        mode,
        &state,
        Some(guard.inner()),
        global_tunnel_runtime_for(Some(&app)),
    )
    .await?;
    emit_status_changed_if_app(&app, &dto);
    Ok(dto)
}

#[tauri::command]
pub async fn set_tunnel_transport_mode(
    transport: CoreTunnelTransportMode,
    app: tauri::AppHandle,
    state: tauri::State<'_, AppContext>,
    guard: tauri::State<'_, Arc<NetworkGuard>>,
) -> Result<TunnelStatusDto, String> {
    let dto = set_tunnel_transport_mode_core(
        transport,
        &state,
        Some(guard.inner()),
        global_tunnel_runtime_for(Some(&app)),
    )
    .await?;
    emit_status_changed_if_app(&app, &dto);
    Ok(dto)
}

#[tauri::command]
pub async fn set_tunnel_failover_policy(
    policy: String,
    app: tauri::AppHandle,
    state: tauri::State<'_, AppContext>,
    guard: tauri::State<'_, Arc<NetworkGuard>>,
) -> Result<TunnelStatusDto, String> {
    let parsed = parse_failover_policy(&policy)?;
    let dto = set_tunnel_failover_policy_core(
        parsed,
        &state,
        Some(guard.inner()),
        global_tunnel_runtime_for(Some(&app)),
    )
    .await?;
    emit_status_changed_if_app(&app, &dto);
    Ok(dto)
}

#[tauri::command]
pub async fn select_tunnel_node(
    node: String,
    app: tauri::AppHandle,
    state: tauri::State<'_, AppContext>,
    guard: tauri::State<'_, Arc<NetworkGuard>>,
) -> Result<TunnelStatusDto, String> {
    let dto = select_tunnel_node_core(
        &node,
        &state,
        Some(guard.inner()),
        global_tunnel_runtime_for(Some(&app)),
    )
    .await?;
    emit_status_changed_if_app(&app, &dto);
    Ok(dto)
}

#[tauri::command]
pub async fn reset_ai_tunnel_connections(app: tauri::AppHandle) -> Result<usize, String> {
    reset_ai_tunnel_connections_core(global_tunnel_runtime_for(Some(&app))).await
}
