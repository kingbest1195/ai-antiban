//! Application bootstrap: Tauri builder, setup sequence and background tasks.

mod commands_registry;
mod cowork_watcher;
mod deep_links;
mod guard_bridge_host;
pub mod lifecycle;
mod power;
mod rlimit;
mod watchers;

#[cfg(test)]
mod tests;

#[cfg(any(test, feature = "test-support"))]
pub use deep_links::reconcile_active_profile_binding_async;
#[cfg(any(test, feature = "test-support"))]
pub use lifecycle::should_ignore_popover_blur;
#[cfg(any(test, feature = "test-support"))]
pub use power::should_resume_tunnel_after_wake;
pub use rlimit::raise_nofile_limit;
#[cfg(any(test, feature = "test-support"))]
#[allow(unused_imports)]
pub use watchers::try_silent_paused_recovery;

use crate::startup::{self, StartupSink, StartupSnapshot, StartupState, StartupSteps};
use crate::{auditor, bin_checker, os_tz, proxy, state, sysproxy, tray};
use cowork_watcher::spawn_cowork_guard_watcher;
use deep_links::{
    handle_initial_deep_links, handle_single_instance_launch, register_deep_link_handlers,
};
use std::sync::Arc;
use tauri::{Emitter, Manager};
use watchers::spawn_background_watchers;

pub fn run() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    if let Some(code) = crate::try_handle_early_cli_args(&args) {
        std::process::exit(code);
    }
    // Startup Proof: pin the REAL OS start of this process (falls back to "now" if refused).
    crate::diagnostics::init_timeline(
        crate::cowork_guard::proc_start::current_process_start_ms()
            .unwrap_or_else(crate::diagnostics::now_epoch_ms),
    );
    tauri::Builder::default()
        .plugin(tauri_plugin_single_instance::init(|app, argv, _cwd| {
            handle_single_instance_launch(app, &argv);
        }))
        .plugin(tauri_plugin_deep_link::init())
        .plugin(tauri_plugin_opener::init())
        .plugin(tauri_plugin_updater::Builder::new().build())
        .setup(|app| {
            // Register panic guard, Layer 0 shutdown/startup-drain hooks, and OS signal watcher
            crate::core::shutdown::register_shutdown_hook(|| {
                startup::note_shutdown_global();
            });
            crate::core::shutdown::register_startup_drain_hook(startup::wait_for_startup_drain);
            sysproxy::register_clean_exit_guard();
            sysproxy::spawn_signal_cleanup_watcher();
            // Only the directory is pinned here (cheap). The ownership recovery pass, the
            // protection and the guard run in the background sequence below: the window and the
            // tray must answer at once, not after a dozen `networksetup` calls.
            let data_dir = match app.path().app_data_dir() {
                Ok(dir) => {
                    sysproxy::set_data_dir(dir.clone());
                    os_tz::set_data_dir(dir.clone());
                    crate::clean_room::win_tz_sandbox::set_app_data_dir(dir.clone());
                    Some(dir)
                }
                Err(_) => None,
            };
            crate::diagnostics::init_startup_log(data_dir.as_deref());
            let app_for_admin_auth = app.handle().clone();
            sysproxy::register_admin_auth_required_hook(move |err| {
                let _ = app_for_admin_auth.emit("sysproxy://admin-auth-required", err);
            });
            crate::popup::init_alert_popup(app);
            crate::proxy::popup_port::register_ui_hooks(
                crate::popup::show_and_position_alert_popup_timed,
                crate::popup::hide_alert_popup,
                crate::update_tray_from_report,
                crate::update_tray_status,
            );
            crate::proxy::popup_port::register_tray_guard_hook(
                crate::tray::update_tray_from_guard_status,
            );
            crate::proxy::popup_port::register_popup_hidden_hook(crate::popup::mark_popup_hidden);
            let (app_state, risk_auditor, ai_dna) = init_services(app, data_dir.as_deref())?;
            let (guard_for_watcher, pac_url) = start_proxy(app, &risk_auditor, &app_state);
            app.manage(guard_for_watcher.clone());
            let guard_bridge = crate::guard_bridge::GuardBridgeRuntime::new(
                app_state.clone(),
                guard_for_watcher.clone(),
            );
            let gb_port = app
                .try_state::<proxy::ProxyManager>()
                .map(|pm| pm.server.bound_addr.port())
                .unwrap_or(0);
            let gb_host_ops = Arc::new(guard_bridge_host::RealGuardBridgeHostOps {
                app: app.handle().clone(),
                auditor: risk_auditor.clone(),
            });
            tauri::async_runtime::block_on(async {
                guard_bridge.attach_app(app.handle().clone(), gb_port).await;
                guard_bridge
                    .attach_services(
                        data_dir.clone(),
                        Some(risk_auditor.clone()),
                        Some(gb_host_ops),
                    )
                    .await;
            });
            app.manage(guard_bridge);
            app.manage(Arc::new(crate::pair::lan_server::PairLanManager::default()));

            let guard_for_shutdown = guard_for_watcher.clone();
            crate::core::shutdown::register_tunnel_abort_hook(move || {
                guard_for_shutdown.abort_all_tunnels_on_shutdown();
            });
            crate::commands::tunnel::register_runtime_hooks(
                app.handle().clone(),
                app_state.clone(),
                guard_for_watcher.clone(),
            );
            let app_for_sandbox_exit = app.handle().clone();
            crate::core::shutdown::register_sandbox_exit_hook(move || {
                terminate_sandboxes_once(&app_for_sandbox_exit);
            });

            let startup_state = Arc::new(StartupState::new());
            let startup_for_shutdown = startup_state.clone();
            let ai_dna_for_shutdown = ai_dna.clone();
            crate::core::shutdown::register_shutdown_hook(move || {
                let _ = ai_dna_for_shutdown.flush_now();
                startup::note_shutdown_global();
                startup_for_shutdown.begin_shutdown();
            });
            app.manage(startup_state.clone());

            // Show the main window as early as possible ("window first, payload async");
            // `--minimized` / macOS login-item (`lgit`) keeps Zastava strictly in the tray.
            let launch_mode = crate::autostart::detect_launch_mode();
            let start_minimized = launch_mode.is_minimized();
            crate::diagnostics::record_startup(
                "boot",
                &format!(
                    "mode={} argc={}",
                    launch_mode.label(),
                    std::env::args_os().len()
                ),
            );
            if !start_minimized && let Some(win) = app.get_webview_window("main") {
                let _ = win.show();
                let _ = win.set_focus();
            }

            let app_for_tunnel = app.handle().clone();
            let state_for_tunnel = app_state.clone();
            tauri::async_runtime::spawn(async move {
                crate::commands::tunnel::init_tunnel_runtime_lazy(
                    &app_for_tunnel,
                    &state_for_tunnel,
                )
                .await;
            });

            let matrix_data_dir = data_dir.clone();
            let matrix_rules = risk_auditor.rules.clone();
            let profile_state = app_state.clone();
            tauri::async_runtime::spawn(async move {
                let binding = tokio::task::spawn_blocking(move || {
                    auditor::matrix_sync::init_provider_matrix_sync(
                        matrix_data_dir.as_deref(),
                        &matrix_rules,
                    );
                    auditor::profile_switcher::active_profile_binding_state()
                })
                .await;
                if let Ok(Ok(Some(b))) = binding {
                    deep_links::reconcile_active_profile_binding_async(&profile_state, b).await;
                } else if let Ok(Err(err)) = binding {
                    crate::diagnostics::record("startup_profile", &err);
                }
            });

            tray::build_tray(app)?;
            tray::spawn_tray_time_ticker(app.handle());

            spawn_background_watchers(app, &risk_auditor, &app_state, guard_for_watcher.clone());
            spawn_cowork_guard_watcher(app);
            power::spawn_power_event_monitor(guard_for_watcher.clone(), ai_dna.clone());
            spawn_ai_dna_flusher(ai_dna);
            auditor::catalog_manifest::spawn_catalog_manifest_sync(data_dir.clone());
            let signals_app = app.handle().clone();
            auditor::client_signals::spawn_client_signals_sync(data_dir.clone(), move |signals| {
                let _ = signals_app.emit(
                    crate::commands::client_signals::CLIENT_SIGNALS_UPDATED_EVENT,
                    &signals,
                );
            });

            let autostart_state = app_state.clone();
            tauri::async_runtime::spawn(async move {
                let saved = autostart_state.is_autostart_enabled().await;
                if let Ok(outcome) = tokio::task::spawn_blocking(move || {
                    crate::autostart::reconcile_on_startup(saved)
                })
                .await
                {
                    crate::diagnostics::record_startup(
                        "autostart",
                        &format!("saved={saved} reconcile={outcome:?}"),
                    );
                }
            });

            // The gateway listens (`pac_url` exists only after the bind), so the sequence may
            // switch protection on: recovery -> protection -> guard, off the setup path.
            let steps = Arc::new(RealSteps {
                app: app.handle().clone(),
                data_dir,
                app_state: app_state.clone(),
                auditor: risk_auditor.clone(),
                guard: guard_for_watcher,
                pac_url,
            });
            let sink = Arc::new(TauriStartupSink(app.handle().clone()));
            if let Err(e) = startup::spawn(steps, startup_state.clone(), sink) {
                // Without the thread nothing would ever enable the protection or the guard.
                eprintln!("Застава: не удалось запустить фоновый старт: {e}");
            }

            register_deep_link_handlers(app);
            handle_initial_deep_links(app);

            Ok(())
        })
        .on_window_event(lifecycle::handle_window_event)
        .invoke_handler(commands_registry::invoke_handler())
        .build(tauri::generate_context!())
        .expect("error while building tauri application")
        .run(|app_handle, event| match event {
            #[cfg(target_os = "macos")]
            tauri::RunEvent::Opened { urls } => {
                for url in urls {
                    crate::commands::deeplink::handle_deep_link(app_handle, url.as_str());
                }
            }
            tauri::RunEvent::ExitRequested { .. } | tauri::RunEvent::Exit => {
                if let Some(ai_dna) = app_handle.try_state::<state::AiDnaStore>() {
                    let _ = ai_dna.flush_now();
                }
                if let Some(app_state) = app_handle.try_state::<state::AppState>() {
                    app_state.flush_survival_leaks_sync();
                }
                startup::note_shutdown(app_handle);
                terminate_sandboxes_once(app_handle);
                // Cmd+Q / closing the last window / external OS exit: run shutdown cleanup only if
                // it has not already executed via the async tray-quit or updater flows.
                if let Some(report) = sysproxy::cleanup_on_shutdown_once(Some(app_handle), "quit") {
                    if report.has_failures() {
                        eprintln!(
                            "Застава: часть настроек будет восстановлена при следующем запуске"
                        );
                    }
                    if report.restore_deferred_by_vpn_dns() {
                        sysproxy::notify_restore_deferred();
                    } else {
                        sysproxy::notify_amnezia_exit_warning_if_needed(false);
                    }
                }
            }
            _ => {}
        });
}

/// Initializes persistent AppState, the AI DNA store, the Risk Auditor Engine and the Payment Geo Checker.
fn init_services(
    app: &tauri::App,
    data_dir: Option<&std::path::Path>,
) -> Result<(state::AppState, auditor::Auditor, state::AiDnaStore), Box<dyn std::error::Error>> {
    let app_state = state::init_app_state(app.handle())
        .map_err(|e| Box::new(e) as Box<dyn std::error::Error>)?;
    let keep_tz = tauri::async_runtime::block_on(app_state.get_keep_system_tz_on_exit());
    os_tz::set_keep_system_tz_on_exit(keep_tz);
    if let Some(dir) = data_dir {
        let tz_info = os_tz::read_tray_tz_info(dir);
        if tz_info.tz_synced
            && let Some(orig) = tz_info.home_tz
            && tauri::async_runtime::block_on(app_state.get_home_tz()).is_none()
        {
            let _ = tauri::async_runtime::block_on(app_state.set_home_tz(Some(orig)));
        }
    }
    app.manage(app_state.clone());

    let ai_dna = match data_dir {
        Some(dir) => state::AiDnaStore::load_or_default(dir.join(state::AI_DNA_STATS_FILE_NAME)),
        None => state::AiDnaStore::new_in_memory(),
    };
    app.manage(ai_dna.clone());

    let risk_auditor = auditor::Auditor::new()
        .map_err(|e| Box::new(std::io::Error::other(e)) as Box<dyn std::error::Error>)?;
    app.manage(risk_auditor.clone());

    let bin_checker = bin_checker::BinChecker::new();
    app.manage(bin_checker);

    app.manage(crate::clean_room::browser_sandbox::SandboxProcessRegistry::new());

    Ok((app_state, risk_auditor, ai_dna))
}

fn spawn_ai_dna_flusher(ai_dna: state::AiDnaStore) {
    tauri::async_runtime::spawn(async move {
        let mut interval = tokio::time::interval(std::time::Duration::from_secs(45));
        interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        interval.tick().await;
        loop {
            interval.tick().await;
            if startup::is_shutting_down_global() {
                let _ = ai_dna.flush_now();
                break;
            }
            let _ = ai_dna.maybe_flush_async().await;
        }
    });
}

/// Initializes and starts the local selective PAC + Hold Proxy. Returns the network guard and the PAC URL.
fn start_proxy(
    app: &tauri::App,
    risk_auditor: &auditor::Auditor,
    app_state: &state::AppState,
) -> (Arc<proxy::NetworkGuard>, String) {
    let handle_clone = app.handle().clone();
    let auditor_for_proxy = risk_auditor.clone();
    let state_for_proxy = app_state.clone();
    tauri::async_runtime::block_on(async {
        let proxy_mgr =
            proxy::ProxyManager::start(auditor_for_proxy, state_for_proxy, Some(handle_clone))
                .await
                .expect("Failed to start proxy server");
        let guard = proxy_mgr.guard.clone();
        crate::diagnostics::mark_proxy_bound(proxy_mgr.server.bound_addr.port());
        guard.restore_manual_killswitch(app_state).await;
        let pac_url = format!("http://{}/proxy.pac", proxy_mgr.server.bound_addr);
        app.manage(proxy_mgr);
        (guard, pac_url)
    })
}

fn terminate_sandboxes_once(app_handle: &tauri::AppHandle) {
    static SANDBOX_SHUTDOWN_DONE: std::sync::atomic::AtomicBool =
        std::sync::atomic::AtomicBool::new(false);
    if !SANDBOX_SHUTDOWN_DONE.swap(true, std::sync::atomic::Ordering::SeqCst)
        && let Some(sandbox_registry) =
            app_handle.try_state::<crate::clean_room::browser_sandbox::SandboxProcessRegistry>()
    {
        let data_dir = app_handle.path().app_data_dir().ok();
        crate::clean_room::browser_sandbox::terminate_all_sandboxes_on_exit(
            &sandbox_registry,
            data_dir.as_deref(),
        );
    }
}

fn run_default_protection_with(
    is_shutting_down: impl Fn() -> bool,
    enable_sys: impl FnOnce(),
    enable_cli: impl FnOnce(),
) {
    if is_shutting_down() {
        return;
    }
    enable_sys();
    if is_shutting_down() {
        return;
    }
    enable_cli();
}

/// Protection is ON by default: route AI domains through the local interceptor.
fn enable_default_protection(app: &tauri::AppHandle, app_state: &state::AppState, pac_url: &str) {
    run_default_protection_with(
        startup::is_shutting_down_global,
        || match sysproxy::enable_sysproxy(pac_url) {
            Ok(status) => {
                crate::diagnostics::mark_protection_on();
                crate::diagnostics::record_startup(
                    "sysproxy",
                    &format!(
                        "ok services={} deferred={}",
                        status.services_configured.len(),
                        status.os_pac_deferred
                    ),
                );
                println!(
                    "Застава: сетевой контроль включен ({} сетевых служб)",
                    status.services_configured.len()
                );
            }
            Err(e) => {
                crate::diagnostics::record_startup("sysproxy", &e);
                if e.starts_with("ADMIN_AUTH_REQUIRED:") {
                    let _ = app.emit("sysproxy://admin-auth-required", &e);
                }
                eprintln!("Застава: не удалось включить защиту при старте: {e}");
            }
        },
        || {
            let (mode, tz) = tauri::async_runtime::block_on(async {
                let data = app_state.get_data().await;
                (data.cli_mode, data.effective_sync_tz())
            });
            if startup::is_shutting_down_global() {
                return;
            }
            let cli_report =
                sysproxy::enable_cli_and_ide_protection_with(pac_url, mode, tz.as_deref());
            if let Some(proxy_mgr) = app.try_state::<proxy::ProxyManager>() {
                proxy_mgr
                    .coverage
                    .sync_cli_protection_enabled(cli_report.enabled);
            }
            if cli_report.enabled {
                println!(
                    "Застава: защита CLI/IDE включена ({})",
                    cli_report.configured_targets.join(", ")
                );
            } else if let Some(err) = &cli_report.error {
                eprintln!("Застава: {err}");
            }
            for note in &cli_report.notes {
                eprintln!("Застава: {note}");
            }
        },
    );
}

/// The real steps of the background start (see [`startup`]).
struct RealSteps {
    app: tauri::AppHandle,
    data_dir: Option<std::path::PathBuf>,
    app_state: state::AppState,
    auditor: auditor::Auditor,
    guard: Arc<proxy::NetworkGuard>,
    pac_url: String,
}

impl StartupSteps for RealSteps {
    /// Restores only what the journal says Zastava changed in a previous run, then the one-time
    /// 1.3.x signature cleanup. Fail closed (logged, nothing is guessed).
    fn recover(&self) {
        match &self.data_dir {
            Some(dir) => {
                match sysproxy::recover_ownership_on_start(dir) {
                    Ok(report) => {
                        let summary = report.summary();
                        crate::diagnostics::record_startup("recover", &summary);
                        eprintln!("Застава: {summary}");
                    }
                    Err(e) => {
                        crate::diagnostics::record_startup("recover", &format!("deferred: {e}"));
                        eprintln!("Застава: восстановление отложено, {e}");
                    }
                }
                if !os_tz::keep_system_tz_on_exit() {
                    os_tz::recover_baseline_on_start(dir);
                }
                crate::clean_room::win_tz_sandbox::recover_sandbox_tz_on_start(dir);
                #[cfg(target_os = "windows")]
                crate::tunnel::win_dns_recovery::recover_stale_dns_journal_on_start(dir);
            }
            None => eprintln!("Застава: каталог данных недоступен, восстановление отложено"),
        }
    }

    fn enable_protection(&self) {
        enable_default_protection(&self.app, &self.app_state, &self.pac_url);
        tauri::async_runtime::block_on(self.auditor.resolver.check_cache().os.clear());
    }

    /// Network guard: detects sudden IP changes and freezes AI traffic until confirmed.
    fn start_guard(&self) {
        if !sysproxy::is_sysproxy_active() {
            sysproxy::clear_stale_browser_pac_prefs();
        }
        self.guard.start(proxy::GuardCtx {
            auditor: self.auditor.clone(),
            state: self.app_state.clone(),
            hold_queue: self.app.state::<proxy::ProxyManager>().hold_queue.clone(),
            app: self.app.clone(),
        });
        crate::diagnostics::mark_guard_started();
        if let Some(gb) = self
            .app
            .try_state::<Arc<crate::guard_bridge::GuardBridgeRuntime>>()
        {
            let gb = gb.inner().clone();
            tauri::async_runtime::spawn(async move {
                gb.sync_from_state().await;
            });
        }
    }

    fn undo_protection(&self) {
        let _ = sysproxy::cleanup_all_persistent_settings();
    }
}

/// Publishes the start phase to the interface.
struct TauriStartupSink(tauri::AppHandle);

impl StartupSink for TauriStartupSink {
    fn publish(&self, snapshot: &StartupSnapshot) {
        let _ = self.0.emit(startup::STARTUP_EVENT, snapshot);
    }
}
