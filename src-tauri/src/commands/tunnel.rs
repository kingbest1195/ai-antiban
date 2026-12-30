//! Layer 3 Tauri IPC commands for the v5.0 Core Tunnel Engine (`F2`, `F3`, `F4`).
//!
//! Keeps startup instant ("window first, payload async") via lazy in-memory initialization,
//! persists profiles atomically (`0600`) via `tunnel::profile_store`, and never returns secrets
//! to the UI.

use std::collections::BTreeMap;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, OnceLock};

use tauri::{Emitter, Manager};
use tokio::sync::RwLock;

use super::AppContext;
#[path = "tunnel_library.rs"]
pub mod tunnel_library;
#[cfg(test)]
#[path = "tunnel_library_tests.rs"]
mod tunnel_library_tests;
#[path = "tunnel_nodes.rs"]
pub mod tunnel_nodes;
#[cfg(test)]
#[path = "tunnel_nodes_tests.rs"]
mod tunnel_nodes_tests;
#[path = "tunnel_ping.rs"]
pub mod tunnel_ping;
#[path = "tunnel_pinning.rs"]
pub(super) mod tunnel_pinning;
#[path = "tunnel_suspend.rs"]
mod tunnel_suspend;
pub use super::tunnel_import::{
    ImportedTunnelProfileDto, build_tunnel_config, hydrate_profile_if_needed,
    import_tunnel_profile_core, init_tunnel_runtime_lazy,
};
pub use super::tunnel_lifecycle::{
    TunnelNodeSummaryDto, TunnelProfileSummaryDto, TunnelStatusDto, get_tunnel_status_core,
    parse_failover_policy, reset_ai_tunnel_connections_core, select_tunnel_node_core,
    select_tunnel_node_core_with_repin, set_tunnel_failover_policy_core, set_tunnel_mode_core,
    set_tunnel_transport_mode_core, start_tunnel_core, start_tunnel_core_with_repin,
    stop_tunnel_core,
};
use crate::proxy::NetworkGuard;
use crate::state::{AppState, CoreTunnelMode, CoreTunnelTransportMode};
pub use crate::tunnel::active_mixed_port_addr;
use crate::tunnel::{
    AppleNeTunnelBackend, EMBEDDED_MIHOMO_SHA256, EMBEDDED_WINTUN_SHA256, MihomoSidecarManager,
    ParsedProxyNode, TunnelBackend, TunnelProfile, WinTunBackend, platform_tun_capabilities_in_dir,
    register_tunnel_runtime_hooks, set_active_mixed_port, set_active_tunnel_node,
    sync_active_mixed_port_from_status,
};
pub use tunnel_library::{
    delete_tunnel_node, delete_tunnel_node_core, delete_tunnel_profile, delete_tunnel_profile_core,
    ping_tunnel_profile, ping_tunnel_profile_core, refresh_tunnel_profile,
    refresh_tunnel_profile_core, select_tunnel_node_in_profile, select_tunnel_node_in_profile_core,
};
pub use tunnel_nodes::{
    TunnelNodeDto, refresh_tunnel_subscription_core, set_provider_tunnel_node_core,
};
pub use tunnel_ping::{TunnelNodePingDto, ping_tunnel_nodes_core};
pub use tunnel_suspend::{
    emit_status_changed_if_app, refresh_and_emit_status_for_app, resume_tunnel_if_eligible,
    suspend_tunnel_for_fail_closed,
};

pub(crate) async fn reload_running_tunnel_if_active(app: &tauri::AppHandle) {
    tunnel_suspend::reload_running_tunnel_if_active(
        app,
        DEFAULT_TUNNEL_RUNTIME.get().map(|arc| arc.as_ref()),
    )
    .await;
}

#[derive(Clone)]
pub struct ActiveTunnelProfile {
    pub id: String,
    pub name: String,
    pub nodes: Vec<ParsedProxyNode>,
    pub source_url: Option<String>,
}

/// In-memory Layer 3 runtime binding a `TunnelBackend` to the active parsed profile(s).
pub struct TunnelRuntime {
    backend: Arc<dyn TunnelBackend>,
    pub(super) active_profile: RwLock<Option<ActiveTunnelProfile>>,
    pub(super) profiles: RwLock<Vec<TunnelProfile>>,
    pub(super) node_pings: RwLock<BTreeMap<String, (Option<u32>, bool)>>,
    session_ports: OnceLock<(u16, u16, u16)>,
    pub(super) controller_secret: String,
    runtime_dir: Option<PathBuf>,
    binary_path: Option<PathBuf>,
    expected_sha256: Option<String>,
    pub(super) desired_running: AtomicBool,
    pub(super) suspended_by_fail_closed: AtomicBool,
    pub(super) hydration_attempted: AtomicBool,
    pub(super) tun_uac_declined: AtomicBool,
    pub(crate) lifecycle_lock: tokio::sync::Mutex<()>,
    app_handle: OnceLock<tauri::AppHandle>,
}

fn allocate_ephemeral_loopback_ports() -> (u16, u16, u16) {
    if let (Ok(l1), Ok(l2), Ok(l3)) = (
        std::net::TcpListener::bind(("127.0.0.1", 0)),
        std::net::TcpListener::bind(("127.0.0.1", 0)),
        std::net::UdpSocket::bind(("127.0.0.1", 0)),
    ) && let (Ok(a1), Ok(a2), Ok(a3)) = (l1.local_addr(), l2.local_addr(), l3.local_addr())
    {
        return (a1.port(), a2.port(), a3.port());
    }
    (49152, 49153, 49154)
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
            profiles: RwLock::new(Vec::new()),
            node_pings: RwLock::new(BTreeMap::new()),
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

    pub(super) fn session_ports(&self) -> (u16, u16, u16) {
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

pub(crate) async fn is_own_full_vpn_active(data: &crate::state::AppStateData) -> bool {
    if data.v50.tunnel_mode != CoreTunnelMode::FullVpnExceptRu {
        return false;
    }
    let Some(rt) = DEFAULT_TUNNEL_RUNTIME.get() else {
        return false;
    };
    matches!(
        rt.backend().status().await,
        Ok(st) if st.state == crate::tunnel::TunnelLifecycleState::Running && st.tun_elevated
    )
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
            set_active_tunnel_node(None);
            let Some(rt) = DEFAULT_TUNNEL_RUNTIME.get().cloned() else {
                return;
            };
            let stop_task = std::thread::spawn(move || {
                tauri::async_runtime::block_on(async move {
                    let _ =
                        tokio::time::timeout(std::time::Duration::from_secs(6), rt.backend.stop())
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
                crate::tunnel::profile_store::set_tunnel_fail_closed(false);
                return;
            };
            if !rt.suspended_by_fail_closed.load(Ordering::SeqCst)
                && !crate::tunnel::is_tunnel_fail_closed()
            {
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
    allow_repin: Option<bool>,
    app: tauri::AppHandle,
    state: tauri::State<'_, AppContext>,
    guard: tauri::State<'_, Arc<NetworkGuard>>,
) -> Result<TunnelStatusDto, String> {
    let dto = start_tunnel_core_with_repin(
        &state,
        Some(guard.inner()),
        global_tunnel_runtime_for(Some(&app)),
        allow_repin.unwrap_or(false),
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
    allow_repin: Option<bool>,
    app: tauri::AppHandle,
    state: tauri::State<'_, AppContext>,
    guard: tauri::State<'_, Arc<NetworkGuard>>,
) -> Result<TunnelStatusDto, String> {
    let dto = select_tunnel_node_core_with_repin(
        &node,
        allow_repin.unwrap_or(false),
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
