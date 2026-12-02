use super::*;
use std::collections::VecDeque;
use std::sync::Mutex;

const FAST: RestartTiming = RestartTiming {
    poll_interval: Duration::from_millis(2),
    macos_sigterm_after: Duration::from_millis(10),
    macos_sigterm_wait: Duration::from_millis(10),
    macos_force_wait: Duration::from_millis(10),
    win_graceful_timeout: Duration::from_millis(10),
    win_force_timeout: Duration::from_millis(10),
};

struct FakeOps {
    is_win: bool,
    snapshots: Mutex<VecDeque<Result<RunningAiApp, String>>>,
    exit_on_event: Option<&'static str>,
    events: Mutex<Vec<String>>,
    launch_result: Mutex<Result<(), String>>,
}

impl FakeOps {
    fn new(is_win: bool, snapshots: Vec<Result<RunningAiApp, String>>) -> Self {
        Self {
            is_win,
            snapshots: Mutex::new(snapshots.into()),
            exit_on_event: None,
            events: Mutex::new(Vec::new()),
            launch_result: Mutex::new(Ok(())),
        }
    }

    fn with_exit_on_event(mut self, prefix: &'static str) -> Self {
        self.exit_on_event = Some(prefix);
        self
    }

    fn events(&self) -> Vec<String> {
        self.events.lock().unwrap().clone()
    }
}

impl AiRestartOps for FakeOps {
    fn is_windows(&self) -> bool {
        self.is_win
    }

    fn find_running(&self, _app_name: &str) -> Result<RunningAiApp, String> {
        let mut q = self.snapshots.lock().unwrap();
        if q.len() > 1 {
            q.pop_front().unwrap()
        } else {
            q.front().cloned().unwrap_or_else(|| {
                Ok(RunningAiApp {
                    main_pids: Vec::new(),
                    all_pids: Vec::new(),
                    launch_target: None,
                    started_at_ms: None,
                })
            })
        }
    }

    fn alive_pids(&self, pids: &[u32]) -> Vec<u32> {
        if let Some(prefix) = self.exit_on_event {
            let exited = self
                .events
                .lock()
                .unwrap()
                .iter()
                .any(|e| e.starts_with(prefix));
            return if exited { Vec::new() } else { pids.to_vec() };
        }
        let Ok(cur) = self.find_running("") else {
            return Vec::new();
        };
        pids.iter()
            .copied()
            .filter(|p| cur.all_pids.contains(p))
            .collect()
    }

    fn graceful_quit(&self, main_pids: &[u32]) -> Result<(), String> {
        self.events
            .lock()
            .unwrap()
            .push(format!("graceful_quit:{main_pids:?}"));
        Ok(())
    }

    fn send_sigterm(&self, pids: &[u32]) {
        self.events
            .lock()
            .unwrap()
            .push(format!("sigterm:{pids:?}"));
    }

    fn force_terminate(&self, pids: &[u32]) -> Result<(), String> {
        self.events
            .lock()
            .unwrap()
            .push(format!("force_terminate:{pids:?}"));
        Ok(())
    }

    fn launch(
        &self,
        app_name: &str,
        launch_target: Option<&Path>,
        gateway: Option<SocketAddr>,
    ) -> Result<(), String> {
        let target_str = launch_target
            .map(|p| p.to_string_lossy().into_owned())
            .unwrap_or_else(|| "<none>".to_string());
        self.events
            .lock()
            .unwrap()
            .push(format!("launch:{app_name}:{target_str}:{gateway:?}"));
        self.launch_result.lock().unwrap().clone()
    }
}

#[test]
fn whitelist_accepts_all_startup_proof_apps_and_vscode_aliases_only() {
    for app in ["ChatGPT", "Claude", "Cursor", "Antigravity", "VSCode"] {
        assert_eq!(canonical_ai_app_name(app), Some(app));
    }
    assert_eq!(canonical_ai_app_name("Visual Studio Code"), Some("VSCode"));
    assert_eq!(canonical_ai_app_name("VS Code"), Some("VSCode"));
    assert_eq!(canonical_ai_app_name("Safari"), None);
    assert_eq!(canonical_ai_app_name("chatgpt"), None);
    assert_eq!(canonical_ai_app_name("vscode"), None);
    assert_eq!(canonical_ai_app_name("antigravity; rm -rf /"), None);

    let ops = FakeOps::new(false, vec![]);
    assert!(restart_ai_app_with_ops("Safari", None, &ops, FAST).is_err());
    assert!(ops.events().is_empty());
}

#[test]
fn macos_helpers_parse_bundle_main_process_and_open_args() {
    assert_eq!(
        macos_bundle_root_from_path(
            "/Applications/ChatGPT.app/Contents/MacOS/ChatGPT",
            "ChatGPT"
        ),
        Some(PathBuf::from("/Applications/ChatGPT.app"))
    );
    assert_eq!(
        macos_bundle_root_from_path(
            "/Applications/Antigravity.app/Contents/MacOS/Electron",
            "Antigravity"
        ),
        Some(PathBuf::from("/Applications/Antigravity.app"))
    );
    assert!(is_macos_main_process_path(
        "/Applications/Cursor.app/Contents/MacOS/Cursor",
        "Cursor"
    ));
    assert!(is_macos_main_process_path(
        "/Applications/Antigravity.app/Contents/MacOS/Electron",
        "Antigravity"
    ));
    assert!(!is_macos_main_process_path(
        "/Applications/Cursor.app/Contents/Frameworks/Cursor Helper.app/Contents/MacOS/Cursor Helper",
        "Cursor"
    ));
    assert!(is_macos_bundle_runtime_path(
        "/Applications/ChatGPT.app/Contents/MacOS/ChatGPT",
        "ChatGPT"
    ));
    assert!(is_macos_bundle_runtime_path(
        "/Applications/ChatGPT.app/Contents/Frameworks/Codex Framework.framework/Helpers/Helper",
        "ChatGPT"
    ));
    assert!(!is_macos_bundle_runtime_path(
        "/Applications/ChatGPT.app/Contents/Resources/cua_node/bin/node_repl",
        "ChatGPT"
    ));
    assert!(!is_macos_bundle_runtime_path(
        "/Users/putiniye/.codex/plugins/cache/openai-bundled/chrome/latest/extension-host/macos/arm64/ChatGPT for Chrome",
        "ChatGPT"
    ));

    let gw: SocketAddr = "127.0.0.1:40111".parse().unwrap();
    let claude_args = macos_open_args(
        "Claude",
        Some(Path::new("/Applications/Claude.app")),
        Some(gw),
    );
    assert_eq!(claude_args, vec!["-a", "/Applications/Claude.app"]);

    let ag_args = macos_open_args(
        "Antigravity",
        Some(Path::new("/Applications/Antigravity.app")),
        Some(gw),
    );
    assert_eq!(
        ag_args,
        vec![
            "-a",
            "/Applications/Antigravity.app",
            "--env",
            "HTTPS_PROXY=http://127.0.0.1:40111",
            "--env",
            "HTTP_PROXY=http://127.0.0.1:40111",
            "--env",
            "NO_PROXY=localhost,127.0.0.1,::1",
        ]
    );
}

#[test]
fn macos_empty_old_pids_succeeds_without_killing_or_launching() {
    let not_running = RunningAiApp {
        main_pids: vec![],
        all_pids: vec![],
        launch_target: Some(PathBuf::from("/Applications/ChatGPT.app")),
        started_at_ms: None,
    };
    let ops = FakeOps::new(false, vec![Ok(not_running)]);
    assert_eq!(restart_ai_app_with_ops("ChatGPT", None, &ops, FAST), Ok(()));
    assert!(ops.events().is_empty(), "events: {:?}", ops.events());
}

#[test]
fn macos_graceful_restart_waits_for_exit_then_launches() {
    let running = RunningAiApp {
        main_pids: vec![4242],
        all_pids: vec![4242, 4243],
        launch_target: Some(PathBuf::from("/Applications/ChatGPT.app")),
        started_at_ms: Some(1_000),
    };
    let stopped = RunningAiApp {
        main_pids: vec![],
        all_pids: vec![],
        launch_target: Some(PathBuf::from("/Applications/ChatGPT.app")),
        started_at_ms: None,
    };
    let ops = FakeOps::new(false, vec![Ok(running), Ok(stopped.clone()), Ok(stopped)]);
    assert_eq!(restart_ai_app_with_ops("ChatGPT", None, &ops, FAST), Ok(()));
    assert_eq!(
        ops.events(),
        vec![
            "graceful_quit:[4242]",
            "launch:ChatGPT:/Applications/ChatGPT.app:None"
        ]
    );
}

#[test]
fn macos_escalates_terminate_to_sigterm_to_sigkill_then_launches() {
    let running = RunningAiApp {
        main_pids: vec![5100],
        all_pids: vec![5100, 5101],
        launch_target: Some(PathBuf::from("/Applications/ChatGPT.app")),
        started_at_ms: Some(1_000),
    };
    let stopped = RunningAiApp {
        main_pids: vec![],
        all_pids: vec![],
        launch_target: Some(PathBuf::from("/Applications/ChatGPT.app")),
        started_at_ms: None,
    };
    // Stay alive through stage 1 (terminate) and stage 2 (SIGTERM), exit on stage 3 (SIGKILL).
    let ops =
        FakeOps::new(false, vec![Ok(running), Ok(stopped)]).with_exit_on_event("force_terminate:");
    assert_eq!(restart_ai_app_with_ops("ChatGPT", None, &ops, FAST), Ok(()));
    let events = ops.events();
    assert_eq!(events[0], "graceful_quit:[5100]");
    assert!(
        events.iter().any(|e| e == "sigterm:[5100, 5101]"),
        "events: {events:?}"
    );
    assert!(
        events.iter().any(|e| e == "force_terminate:[5100, 5101]"),
        "events: {events:?}"
    );
    assert_eq!(
        events.last().unwrap(),
        "launch:ChatGPT:/Applications/ChatGPT.app:None"
    );
}

#[test]
fn macos_escalates_all_three_stages_and_errors_if_app_refuses_to_exit() {
    let running = RunningAiApp {
        main_pids: vec![777],
        all_pids: vec![777],
        launch_target: Some(PathBuf::from("/Applications/Claude.app")),
        started_at_ms: Some(1_000),
    };
    let ops = FakeOps::new(false, vec![Ok(running)]);
    let err = restart_ai_app_with_ops("Claude", None, &ops, FAST).unwrap_err();
    assert!(err.contains("Claude"), "got: {err}");
    let events = ops.events();
    assert!(events.iter().any(|e| e == "graceful_quit:[777]"));
    assert!(events.iter().any(|e| e == "sigterm:[777]"));
    assert!(events.iter().any(|e| e == "force_terminate:[777]"));
    assert!(!events.iter().any(|e| e.starts_with("launch:")));
}

#[test]
fn macos_tracks_old_pids_and_skips_duplicate_launch_on_keepalive_respawn() {
    let initial = RunningAiApp {
        main_pids: vec![100],
        all_pids: vec![100, 101],
        launch_target: Some(PathBuf::from("/Applications/ChatGPT.app")),
        started_at_ms: Some(1_000),
    };
    // Old PIDs [100, 101] already exited; LaunchAgent KeepAlive respawned new PID 200.
    let respawned = RunningAiApp {
        main_pids: vec![200],
        all_pids: vec![200, 201],
        launch_target: Some(PathBuf::from("/Applications/ChatGPT.app")),
        started_at_ms: Some(2_000),
    };
    let ops = FakeOps::new(false, vec![Ok(initial), Ok(respawned)]);
    assert_eq!(restart_ai_app_with_ops("ChatGPT", None, &ops, FAST), Ok(()));
    assert_eq!(ops.events(), vec!["graceful_quit:[100]"]);
}

#[test]
fn windows_wm_close_falls_back_to_terminate_process_then_launches() {
    let running = RunningAiApp {
        main_pids: vec![9001, 9002],
        all_pids: vec![9001, 9002],
        launch_target: Some(PathBuf::from(
            r"C:\Users\u\AppData\Local\Programs\cursor\Cursor.exe",
        )),
        started_at_ms: Some(1_000),
    };
    let stopped = RunningAiApp {
        main_pids: vec![],
        all_pids: vec![],
        launch_target: None,
        started_at_ms: None,
    };
    // Stay running past win_graceful_timeout (10ms), then exit after force_terminate.
    let ops =
        FakeOps::new(true, vec![Ok(running), Ok(stopped)]).with_exit_on_event("force_terminate:");
    assert_eq!(restart_ai_app_with_ops("Cursor", None, &ops, FAST), Ok(()));
    let events = ops.events();
    assert_eq!(events[0], "graceful_quit:[9001, 9002]");
    assert!(events.iter().any(|e| e == "force_terminate:[9001, 9002]"));
    assert!(
        events
            .last()
            .unwrap()
            .starts_with(r"launch:Cursor:C:\Users\u\AppData\Local\Programs\cursor\Cursor.exe:")
    );
}

#[test]
fn windows_empty_old_pids_and_respawn_skip_launch() {
    let empty = RunningAiApp {
        main_pids: vec![],
        all_pids: vec![],
        launch_target: None,
        started_at_ms: None,
    };
    let ops_empty = FakeOps::new(true, vec![Ok(empty)]);
    assert_eq!(
        restart_ai_app_with_ops("ChatGPT", None, &ops_empty, FAST),
        Ok(())
    );
    assert!(ops_empty.events().is_empty());

    let initial = RunningAiApp {
        main_pids: vec![300],
        all_pids: vec![300],
        launch_target: Some(PathBuf::from(r"C:\ChatGPT.exe")),
        started_at_ms: Some(1_000),
    };
    let respawned = RunningAiApp {
        main_pids: vec![301],
        all_pids: vec![301],
        launch_target: Some(PathBuf::from(r"C:\ChatGPT.exe")),
        started_at_ms: Some(2_000),
    };
    let ops_respawn = FakeOps::new(true, vec![Ok(initial), Ok(respawned)]);
    assert_eq!(
        restart_ai_app_with_ops("ChatGPT", None, &ops_respawn, FAST),
        Ok(())
    );
    assert_eq!(ops_respawn.events(), vec!["graceful_quit:[300]"]);
}

#[test]
fn macos_vscode_bundle_matching_and_open_args_normalize_aliases() {
    let main = "/Applications/Visual Studio Code.app/Contents/MacOS/Electron";
    let helper = "/Applications/Visual Studio Code.app/Contents/Frameworks/Code Helper (Renderer).app/Contents/MacOS/Code Helper (Renderer)";
    let cli = "/Applications/Visual Studio Code.app/Contents/Resources/app/bin/code";

    assert_eq!(macos_bundle_name("VSCode"), "Visual Studio Code");
    assert_eq!(
        macos_bundle_name("Visual Studio Code"),
        "Visual Studio Code"
    );
    assert_eq!(
        macos_bundle_root_from_path(main, "VSCode"),
        Some(PathBuf::from("/Applications/Visual Studio Code.app"))
    );
    assert_eq!(
        macos_bundle_root_from_path(helper, "Visual Studio Code"),
        Some(PathBuf::from("/Applications/Visual Studio Code.app"))
    );
    assert!(is_macos_main_process_path(main, "VSCode"));
    assert!(is_macos_main_process_path(main, "Visual Studio Code"));
    assert!(!is_macos_main_process_path(helper, "VSCode"));
    assert!(!is_macos_main_process_path(
        "/Applications/Visual Studio Code.app/Contents/MacOS/OtherBin",
        "VSCode"
    ));
    assert!(is_macos_bundle_runtime_path(main, "VSCode"));
    assert!(is_macos_bundle_runtime_path(helper, "VSCode"));
    assert!(!is_macos_bundle_runtime_path(cli, "VSCode"));

    assert_eq!(
        macos_open_args("VSCode", None, None),
        vec!["-a", "Visual Studio Code"]
    );
    assert_eq!(
        macos_open_args(
            "VSCode",
            Some(Path::new("/Applications/Visual Studio Code.app")),
            None
        ),
        vec!["-a", "/Applications/Visual Studio Code.app"]
    );
}

#[test]
fn macos_and_windows_restart_vscode_with_alias_and_standard_paths() {
    let running_mac = RunningAiApp {
        main_pids: vec![8100],
        all_pids: vec![8100, 8101],
        launch_target: None,
        started_at_ms: Some(1_000),
    };
    let stopped = RunningAiApp {
        main_pids: vec![],
        all_pids: vec![],
        launch_target: None,
        started_at_ms: None,
    };
    let ops_mac = FakeOps::new(
        false,
        vec![Ok(running_mac), Ok(stopped.clone()), Ok(stopped.clone())],
    )
    .with_exit_on_event("sigterm:");
    assert_eq!(
        restart_ai_app_with_ops("Visual Studio Code", None, &ops_mac, FAST),
        Ok(())
    );
    let mac_events = ops_mac.events();
    assert_eq!(mac_events[0], "graceful_quit:[8100]");
    assert!(mac_events.iter().any(|e| e == "sigterm:[8100, 8101]"));
    assert_eq!(mac_events.last().unwrap(), "launch:VSCode:<none>:None");

    let running_win = RunningAiApp {
        main_pids: vec![6100],
        all_pids: vec![6100, 6101],
        launch_target: Some(PathBuf::from(
            r"C:\Users\u\AppData\Local\Programs\Microsoft VS Code\Code.exe",
        )),
        started_at_ms: Some(1_000),
    };
    let ops_win = FakeOps::new(true, vec![Ok(running_win), Ok(stopped)])
        .with_exit_on_event("force_terminate:");
    assert_eq!(
        restart_ai_app_with_ops("VSCode", None, &ops_win, FAST),
        Ok(())
    );
    let win_events = ops_win.events();
    assert_eq!(win_events[0], "graceful_quit:[6100]");
    assert!(
        win_events
            .iter()
            .any(|e| e == "force_terminate:[6100, 6101]")
    );
    assert_eq!(
        win_events.last().unwrap(),
        r"launch:VSCode:C:\Users\u\AppData\Local\Programs\Microsoft VS Code\Code.exe:None"
    );
}

#[test]
fn windows_vscode_standard_paths_resolve_in_priority_order() {
    let local = Some(r"C:\Users\alice\AppData\Local");
    let pf = Some(r"C:\Program Files");
    let pf86 = Some(r"C:\Program Files (x86)");

    let candidates = windows_standard_app_paths("Visual Studio Code", local, pf, pf86);
    assert_eq!(
        candidates,
        vec![
            PathBuf::from(r"C:\Users\alice\AppData\Local\Programs\Microsoft VS Code\Code.exe"),
            PathBuf::from(r"C:\Program Files\Microsoft VS Code\Code.exe"),
            PathBuf::from(r"C:\Program Files (x86)\Microsoft VS Code\Code.exe"),
        ]
    );
    assert!(windows_standard_app_paths("Cursor", local, pf, pf86).is_empty());

    let user_exe = Path::new(r"C:\Users\alice\AppData\Local\Programs\Microsoft VS Code\Code.exe");
    let sys_exe = Path::new(r"C:\Program Files\Microsoft VS Code\Code.exe");
    let x86_exe = Path::new(r"C:\Program Files (x86)\Microsoft VS Code\Code.exe");
    let custom_exe = Path::new(r"D:\Tools\VSCode\Code.exe");

    assert_eq!(
        resolve_windows_launch_target_with("VSCode", Some(custom_exe), local, pf, pf86, |p| {
            p == custom_exe || p == user_exe
        }),
        Some(custom_exe.to_path_buf())
    );
    assert_eq!(
        resolve_windows_launch_target_with("VSCode", None, local, pf, pf86, |p| {
            p == user_exe || p == sys_exe
        }),
        Some(user_exe.to_path_buf())
    );
    assert_eq!(
        resolve_windows_launch_target_with("VSCode", None, local, pf, pf86, |p| p == sys_exe),
        Some(sys_exe.to_path_buf())
    );
    assert_eq!(
        resolve_windows_launch_target_with("VSCode", None, local, pf, pf86, |p| p == x86_exe),
        Some(x86_exe.to_path_buf())
    );
}
