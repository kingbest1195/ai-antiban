//! Scenario 10 (F9) integration tests:
//! - `--cleanup --wait` CLI routing & `hooks.nsh` exit-code-3 retry contract
//! - Strictly Zero-LOLBin audit for `win_per_conn.rs`, `win_per_conn_ffi.rs`, `app/power/windows.rs`, and `hooks.nsh`
//! - `reconcile.rs` uses journal-aware `cleanup_stale_windows_proxy_policies_with_journal`
//! - `ProxyServer` stays active serving `/proxy.pac` when `sysproxy_active == false` (§2.4)
//! - PAC fallback isolation (AI domains routed strictly via Zastava, non-AI fallback to `Happ` / `DIRECT`)

use std::fs;
use std::path::Path;
use std::sync::Arc;
use tempfile::TempDir;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use zastava_lib::auditor::Auditor;
use zastava_lib::proxy::{HoldQueue, ProxyServer, generate_pac_script};
use zastava_lib::state::AppState;
use zastava_lib::sysproxy::{is_sysproxy_active, set_chained_proxy};
use zastava_lib::try_handle_early_cli_args;

#[test]
fn hooks_nsh_uses_cleanup_wait_and_handles_exit_code_3() {
    let manifest_dir = Path::new(env!("CARGO_MANIFEST_DIR"));
    let hooks = fs::read_to_string(manifest_dir.join("windows/hooks.nsh")).unwrap();
    assert!(
        hooks.contains("ExecWait '\"$INSTDIR\\${MAINBINARYNAME}.exe\" --cleanup --wait' $0"),
        "NSIS_HOOK_PREUNINSTALL must pass --cleanup --wait so app.lock retries wait"
    );
    assert!(
        hooks.contains("${ElseIf} $0 = 3"),
        "NSIS_HOOK_PREUNINSTALL must handle exit code 3 (app.lock wait timeout)"
    );
}

#[test]
fn reconcile_rs_uses_journal_aware_windows_policy_cleanup() {
    let manifest_dir = Path::new(env!("CARGO_MANIFEST_DIR"));
    let src = fs::read_to_string(manifest_dir.join("src/sysproxy/browser_policies/reconcile.rs"))
        .unwrap();
    assert!(
        src.matches("cleanup_stale_windows_proxy_policies_with_journal")
            .count()
            >= 3,
        "reconcile.rs must use cleanup_stale_windows_proxy_policies_with_journal in both reconcile and clear_stale paths"
    );
}

#[test]
fn early_cli_args_routes_cleanup_and_cleanup_wait_safely_in_dry_run() {
    assert_eq!(try_handle_early_cli_args(&["zastava".to_string()]), None);
    let tmp = TempDir::new().unwrap();
    zastava_lib::sysproxy::set_data_dir(tmp.path().to_path_buf());
    // In test builds OS effects are off by default, so --cleanup and --cleanup --wait exit 0
    // without mutating the host OS.
    assert_eq!(
        try_handle_early_cli_args(&["zastava".to_string(), "--cleanup".to_string()]),
        Some(0)
    );
    assert_eq!(
        try_handle_early_cli_args(&[
            "zastava".to_string(),
            "--cleanup".to_string(),
            "--wait".to_string()
        ]),
        Some(0)
    );
}

#[test]
fn f9_windows_modules_are_strictly_zero_lolbin() {
    let manifest_dir = Path::new(env!("CARGO_MANIFEST_DIR"));
    let files = [
        "src/sysproxy/platform/win_per_conn.rs",
        "src/sysproxy/platform/win_per_conn_ffi.rs",
        "src/app/power/windows.rs",
        "src/sysproxy/windows.rs",
    ];
    let forbidden = [
        "std::process::Command",
        "silent_command",
        "powershell",
        "pwsh",
        "cmd.exe",
        "\"cmd\"",
        "schtasks",
        "taskkill",
        "tasklist",
        "tzutil",
        "netstat",
        "netsh",
        "reg.exe",
        "rundll32",
    ];
    for rel in files {
        let src = fs::read_to_string(manifest_dir.join(rel)).unwrap();
        let lower = src.to_ascii_lowercase();
        for pat in forbidden {
            assert!(
                !lower.contains(&pat.to_ascii_lowercase()),
                "Zero-LOLBin violation in {rel}: found {pat}"
            );
        }
    }
}

#[tokio::test]
async fn proxy_server_remains_active_when_sysproxy_disabled_and_pac_isolates_ai_from_happ() {
    let domains = vec!["chatgpt.com".to_string(), "claude.ai".to_string()];
    let pac = generate_pac_script(&domains, "127.0.0.1:8899", Some("http://127.0.0.1:2080"));
    assert!(
        pac.contains("return \"PROXY 127.0.0.1:8899\";"),
        "AI domains must fail-closed through Zastava without DIRECT fallback: {pac}"
    );
    assert!(
        pac.contains("return \"PROXY 127.0.0.1:2080; DIRECT\";"),
        "non-AI domains must fall back to chained Happ proxy + DIRECT: {pac}"
    );
    set_chained_proxy(None);

    // §2.4: ProxyServer must stay operational and serve /proxy.pac even when sysproxy_active == false.
    assert!(!is_sysproxy_active());
    let state = AppState::new_in_memory();
    let auditor = Auditor::new().unwrap();
    let server = Arc::new(
        ProxyServer::bind_ephemeral(auditor, state, Arc::new(HoldQueue::new()), None)
            .await
            .unwrap(),
    );
    let addr = server.bound_addr;
    let task = tokio::spawn({
        let s = server.clone();
        async move { s.run().await }
    });

    let mut stream = TcpStream::connect(addr).await.unwrap();
    stream
        .write_all(b"GET /proxy.pac HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n")
        .await
        .unwrap();
    let mut buf = Vec::new();
    stream.read_to_end(&mut buf).await.unwrap();
    let resp = String::from_utf8_lossy(&buf);
    assert!(
        resp.starts_with("HTTP/1.1 200 OK") && resp.contains("FindProxyForURL"),
        "ProxyServer must stay active when sysproxy_active == false, got: {resp}"
    );
    task.abort();
}
