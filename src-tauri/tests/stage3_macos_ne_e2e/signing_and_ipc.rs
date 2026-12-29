use super::*;
#[cfg(unix)]
use std::sync::Mutex;
#[cfg(unix)]
use std::time::Duration;
use zastava_lib::commands::tunnel::resolve_default_sidecar_dir_from;
use zastava_lib::tunnel::TunnelError;
#[cfg(unix)]
use zastava_lib::tunnel::macos_ne_ipc::{
    InProcessNeHostController, NE_HOST_DYLIB_EXEC_PATH, ZastavaNeHostController,
    resolve_ne_host_dylib_path, resolve_ne_host_path,
};
#[cfg(unix)]
use zastava_lib::tunnel::macos_signing_gate::{MACOS_APP_BUNDLE_ID, MACOS_SYSEXT_BUNDLE_ID};
#[cfg(unix)]
use zastava_lib::tunnel::{
    MacOsNeController, NeControlRequest, NeControlResponse, NeStartParams, TunnelActiveBackend,
    UnixSocketNeController,
};

#[tokio::test]
async fn e2e_5_tampered_mihomo_blocks_apple_ne_tunnel_and_engages_fail_closed() {
    let dir = tempdir().unwrap();
    let rt_dir = dir.path().join("tunnel");
    let (bin, sha) = create_dummy_mihomo(dir.path());
    fs::write(&bin, b"#!/bin/sh\necho tampered\n").unwrap();

    let ne_ctrl = Arc::new(FakeMacOsNeController::new());
    let backend = AppleNeTunnelBackend::new(dir.path().to_path_buf(), rt_dir)
        .with_expected_sha256(sha)
        .with_gate_probe(signed_gate())
        .with_controller(ne_ctrl.clone());

    let cfg = sample_tunnel_config(CoreTunnelMode::FullVpnExceptRu);
    let err = backend.start(&cfg).await.unwrap_err();
    assert!(matches!(err, TunnelError::IntegrityFailed(_)));
    assert!(
        ne_ctrl.start_calls().is_empty(),
        "start_ne must NEVER be called when mihomo SHA-256 verification fails"
    );

    let st = backend.status().await.unwrap();
    assert_eq!(st.state, TunnelLifecycleState::Error);
    assert!(st.fail_closed_active);
    assert!(!st.tun_elevated);
    assert!(st.integrity_error.is_some());
}

#[cfg(unix)]
#[tokio::test]
async fn e2e_7_unix_socket_ne_controller_roundtrip_token_auth_and_timeout_safety() {
    use std::os::unix::fs::PermissionsExt;
    use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
    use tokio::net::UnixListener;

    let dir = tempdir().unwrap();
    let sock_path = dir.path().join("ne-control.sock");
    let secret_path = dir.path().join("ne-control.secret");

    let controller = UnixSocketNeController::new_with_socket_path(sock_path.clone())
        .with_timeout(Duration::from_millis(300));

    // 1. Missing socket returns non-blocking Unavailable without hanging
    let missing_resp = controller.status_ne().await.unwrap();
    assert!(missing_resp.is_unavailable());
    assert!(secret_path.is_file());
    let expected_token = fs::read_to_string(&secret_path).unwrap();
    assert!(expected_token.len() >= 32);
    assert_eq!(
        fs::metadata(&secret_path).unwrap().permissions().mode() & 0o777,
        0o600
    );

    // 2. Real Unix socket server validating session_token and handling Start/Status/Stop
    let listener = UnixListener::bind(&sock_path).unwrap();
    fs::set_permissions(&sock_path, fs::Permissions::from_mode(0o600)).unwrap();
    let token_check = expected_token.trim().to_string();
    let received_reqs = Arc::new(Mutex::new(Vec::new()));
    let req_log = Arc::clone(&received_reqs);

    let srv = tokio::spawn(async move {
        for _ in 0..3 {
            let (stream, _) = listener.accept().await.unwrap();
            let (reader, mut writer) = stream.into_split();
            let mut line = String::new();
            BufReader::new(reader).read_line(&mut line).await.unwrap();
            let req: NeControlRequest = serde_json::from_str(line.trim()).unwrap();
            req_log.lock().unwrap().push(req.clone());

            let resp = match req {
                NeControlRequest::Start { session_token, .. } => {
                    if session_token == token_check {
                        NeControlResponse::Started {
                            utun_interface: "utun11".to_string(),
                        }
                    } else {
                        NeControlResponse::Error {
                            code: "unauthorized".to_string(),
                            message: "bad token".to_string(),
                        }
                    }
                }
                NeControlRequest::Status { session_token } => {
                    if session_token == token_check {
                        NeControlResponse::Status {
                            running: true,
                            utun_interface: Some("utun11".to_string()),
                            approval_required: false,
                        }
                    } else {
                        NeControlResponse::Error {
                            code: "unauthorized".to_string(),
                            message: "bad token".to_string(),
                        }
                    }
                }
                NeControlRequest::Stop { session_token } => {
                    if session_token == token_check {
                        NeControlResponse::Stopped
                    } else {
                        NeControlResponse::Error {
                            code: "unauthorized".to_string(),
                            message: "bad token".to_string(),
                        }
                    }
                }
            };
            let mut bytes = serde_json::to_vec(&resp).unwrap();
            bytes.push(b'\n');
            writer.write_all(&bytes).await.unwrap();
            writer.flush().await.unwrap();
        }
    });

    let start_resp = controller
        .start_ne(NeStartParams {
            mixed_port: 18080,
            dns_port: None,
            tunnel_mode: "smart_ai_tunnel".to_string(),
            excluded_cidrs: vec!["127.0.0.0/8".to_string(), "10.0.0.0/8".to_string()],
            dns_servers: vec!["1.1.1.1".to_string()],
            mtu: 1500,
        })
        .await
        .unwrap();
    assert_eq!(
        start_resp,
        NeControlResponse::Started {
            utun_interface: "utun11".to_string()
        }
    );

    let status_resp = controller.status_ne().await.unwrap();
    assert_eq!(
        status_resp,
        NeControlResponse::Status {
            running: true,
            utun_interface: Some("utun11".to_string()),
            approval_required: false,
        }
    );

    let stop_resp = controller.stop_ne().await.unwrap();
    assert_eq!(stop_resp, NeControlResponse::Stopped);
    srv.await.unwrap();
    assert_eq!(received_reqs.lock().unwrap().len(), 3);

    // 3. Stalled peer times out cleanly within timeout instead of hanging
    let hang_sock = dir.path().join("hang.sock");
    let hang_listener = UnixListener::bind(&hang_sock).unwrap();
    let _hang_task = tokio::spawn(async move {
        let (_stream, _) = hang_listener.accept().await.unwrap();
        tokio::time::sleep(Duration::from_secs(5)).await;
    });
    let fast_ctrl = UnixSocketNeController::new_with_socket_path(hang_sock)
        .with_timeout(Duration::from_millis(80));
    let timed_out = fast_ctrl.status_ne().await.unwrap();
    assert!(timed_out.is_unavailable());
}

#[test]
fn e2e_resolve_default_sidecar_dir_supports_macos_resources_bundle() {
    let dir = tempdir().unwrap();
    let contents = dir.path().join("Zastava.app").join("Contents");
    let macos_dir = contents.join("MacOS");
    let resources_dir = contents.join("Resources");
    fs::create_dir_all(&macos_dir).unwrap();
    fs::create_dir_all(&resources_dir).unwrap();

    // When mihomo is in Contents/Resources, resolve_default_sidecar_dir_from falls back to Resources
    fs::write(resources_dir.join("mihomo"), b"mihomo-res").unwrap();
    let resolved = resolve_default_sidecar_dir_from(Some(&macos_dir)).unwrap();
    if cfg!(target_os = "macos") {
        assert_eq!(resolved, resources_dir);
    } else {
        assert_eq!(resolved, macos_dir);
    }

    // When mihomo is also present in Contents/MacOS, Contents/MacOS wins
    fs::write(macos_dir.join("mihomo"), b"mihomo-bin").unwrap();
    assert_eq!(
        resolve_default_sidecar_dir_from(Some(&macos_dir)).unwrap(),
        macos_dir
    );
}

#[cfg(unix)]
#[tokio::test]
async fn e2e_8_zastava_ne_host_controller_bundle_id_reload_watchdog_and_fallback() {
    use std::os::unix::fs::PermissionsExt;
    assert_eq!(MACOS_APP_BUNDLE_ID, "io.zastava.desktop");
    assert_eq!(MACOS_SYSEXT_BUNDLE_ID, "io.zastava.desktop.packet-tunnel");
    assert!(MACOS_SYSEXT_BUNDLE_ID.starts_with(&format!("{MACOS_APP_BUNDLE_ID}.")));

    let dir = tempdir().unwrap();
    let contents = dir.path().join("Zastava.app/Contents");
    let macos_dir = contents.join("MacOS");
    let res_dir = contents.join("Resources");
    let rt_dir = dir.path().join("tunnel");
    fs::create_dir_all(&macos_dir).unwrap();
    fs::create_dir_all(&res_dir).unwrap();
    let (_bin, sha) = create_dummy_mihomo(&res_dir);

    // 1. Missing zastava-ne-host cleanly falls back to MixedPortSidecar via AppleNeTunnelBackend::new
    let missing_backend = AppleNeTunnelBackend::new(res_dir.clone(), rt_dir.clone())
        .with_expected_sha256(sha.clone())
        .with_gate_probe(signed_gate())
        .with_readiness_timeout(Duration::from_secs(2));
    let cfg = sample_tunnel_config(CoreTunnelMode::FullVpnExceptRu);
    let _clash = super::unix_e2e::spawn_mock_mihomo_listeners(&cfg);
    missing_backend.start(&cfg).await.unwrap();
    let fb = missing_backend.status().await.unwrap();
    assert_eq!(fb.active_backend, TunnelActiveBackend::MixedPortSidecar);
    assert!(!fb.tun_elevated);
    missing_backend.stop().await.unwrap();

    // 2. Sibling Contents/MacOS/zastava-ne-host resolved from Contents/Resources and roundtrips stdin/stdout JSON
    let host_bin = macos_dir.join("zastava-ne-host");
    fs::write(&host_bin, "#!/bin/sh\nread -r line\ncase \"$line\" in\n  *'\"type\":\"start\"'*) echo '{\"type\":\"started\",\"utun_interface\":\"utun12\"}' ;;\n  *'\"type\":\"status\"'*) echo '{\"type\":\"status\",\"running\":true,\"utun_interface\":\"utun12\",\"approval_required\":false}' ;;\n  *'\"type\":\"stop\"'*) echo '{\"type\":\"stopped\"}' ;;\n  *) echo '{\"type\":\"error\",\"code\":\"invalid\",\"message\":\"unknown\"}' ;;\nesac\n").unwrap();
    fs::set_permissions(&host_bin, fs::Permissions::from_mode(0o755)).unwrap();
    assert_eq!(resolve_ne_host_path(&res_dir), host_bin);
    let host_ctrl = ZastavaNeHostController::for_exe_dir(&res_dir);
    assert!(matches!(
        host_ctrl.start_ne(NeStartParams { mixed_port: 18080, dns_port: None, tunnel_mode: "smart_ai_tunnel".into(), excluded_cidrs: vec![], dns_servers: vec![], mtu: 1500 }).await.unwrap(),
        NeControlResponse::Started { ref utun_interface } if utun_interface == "utun12"
    ));
    assert_eq!(
        host_ctrl.status_ne().await.unwrap(),
        NeControlResponse::Status {
            running: true,
            utun_interface: Some("utun12".into()),
            approval_required: false
        }
    );
    assert_eq!(
        host_ctrl.stop_ne().await.unwrap(),
        NeControlResponse::Stopped
    );

    // 3. Symlinked helper refused; stalled helper times out cleanly
    let sym = dir.path().join("sym-host");
    std::os::unix::fs::symlink(&host_bin, &sym).unwrap();
    assert!(ZastavaNeHostController::new(sym).status_ne().await.is_err());
    let hang_bin = dir.path().join("hang-host");
    fs::write(&hang_bin, "#!/bin/sh\nsleep 5\n").unwrap();
    fs::set_permissions(&hang_bin, fs::Permissions::from_mode(0o755)).unwrap();
    assert!(
        ZastavaNeHostController::new(hang_bin)
            .with_timeout(Duration::from_millis(80))
            .status_ne()
            .await
            .unwrap()
            .is_unavailable()
    );

    // 4. reload_config triggers ensure_watchdog_healthy when NE drops
    let ne_ctrl = Arc::new(FakeMacOsNeController::new().with_start_response(
        NeControlResponse::Started {
            utun_interface: "utun13".into(),
        },
    ));
    let wb = AppleNeTunnelBackend::new(res_dir, dir.path().join("tunnel2"))
        .with_expected_sha256(sha)
        .with_gate_probe(signed_gate())
        .with_controller(ne_ctrl.clone())
        .with_readiness_timeout(Duration::from_secs(2));
    wb.start(&cfg).await.unwrap();
    assert!(wb.status().await.unwrap().tun_elevated);
    ne_ctrl.set_running(false);
    wb.reload_config(&cfg).await.unwrap();
    assert!(!wb.status().await.unwrap().tun_elevated);
    wb.stop().await.unwrap();
}

#[cfg(unix)]
#[tokio::test]
async fn e2e_9_in_process_ne_host_controller_dlopen_dlsym_roundtrip_and_safety() {
    use std::process::Command;

    let dir = tempdir().unwrap();
    let contents = dir.path().join("Zastava.app/Contents");
    let res_dir = contents.join("Resources");
    let fw_dir = contents.join("Frameworks");
    fs::create_dir_all(&res_dir).unwrap();
    fs::create_dir_all(&fw_dir).unwrap();

    // 1. Missing dylib and @executable_path default safely report Unavailable without hanging
    let default_ctrl = InProcessNeHostController::default();
    assert_eq!(
        default_ctrl.dylib_path().to_string_lossy(),
        NE_HOST_DYLIB_EXEC_PATH
    );
    assert!(default_ctrl.status_ne().await.unwrap().is_unavailable());
    assert!(
        InProcessNeHostController::new(dir.path().join("missing.dylib"))
            .status_ne()
            .await
            .unwrap()
            .is_unavailable()
    );

    // 2. Compile a mock C dylib exporting exact C-ABI and resolve via Contents/Frameworks/
    let c_src = dir.path().join("mock_ne_host.c");
    let dylib_path = fw_dir.join("libzastava_ne_host.dylib");
    fs::write(
        &c_src,
        r#"
#include <stdlib.h>
#include <string.h>
#include <stdint.h>
char* zastava_ne_request_json(const char* request_json, uint32_t timeout_ms) {
    (void)timeout_ms;
    const char* reply = "{\"type\":\"error\",\"code\":\"invalid\",\"message\":\"unknown\"}";
    if (request_json && strstr(request_json, "\"type\":\"start\"")) {
        reply = "{\"type\":\"started\",\"utun_interface\":\"utun15\"}";
    } else if (request_json && strstr(request_json, "\"type\":\"status\"")) {
        reply = "{\"type\":\"status\",\"running\":true,\"utun_interface\":\"utun15\",\"approval_required\":false}";
    } else if (request_json && strstr(request_json, "\"type\":\"stop\"")) {
        reply = "{\"type\":\"stopped\"}";
    }
    size_t len = strlen(reply);
    char* out = (char*)malloc(len + 1);
    if (out) memcpy(out, reply, len + 1);
    return out;
}
void zastava_ne_free_string(char* ptr) { free(ptr); }
"#,
    )
    .unwrap();
    let status = Command::new("cc")
        .arg("-shared")
        .arg("-fPIC")
        .arg(&c_src)
        .arg("-o")
        .arg(&dylib_path)
        .status()
        .expect("cc must be available to compile test dylib");
    assert!(status.success(), "mock C dylib failed to compile");

    assert_eq!(resolve_ne_host_dylib_path(&res_dir), dylib_path);
    let ctrl =
        InProcessNeHostController::for_exe_dir(&res_dir).with_timeout(Duration::from_secs(2));
    assert!(matches!(
        ctrl.start_ne(NeStartParams {
            mixed_port: 18080,
            dns_port: None,
            tunnel_mode: "smart_ai_tunnel".into(),
            excluded_cidrs: vec![],
            dns_servers: vec![],
            mtu: 1500,
        })
        .await
        .unwrap(),
        NeControlResponse::Started { ref utun_interface } if utun_interface == "utun15"
    ));
    assert_eq!(
        ctrl.status_ne().await.unwrap(),
        NeControlResponse::Status {
            running: true,
            utun_interface: Some("utun15".into()),
            approval_required: false,
        }
    );
    assert_eq!(ctrl.stop_ne().await.unwrap(), NeControlResponse::Stopped);

    // 3. Symlinked dylib is refused; dylib missing C-ABI symbols returns Unavailable cleanly
    let sym = dir.path().join("sym.dylib");
    std::os::unix::fs::symlink(&dylib_path, &sym).unwrap();
    assert!(
        InProcessNeHostController::new(sym)
            .status_ne()
            .await
            .is_err()
    );

    let empty_c = dir.path().join("empty_ne_host.c");
    let empty_dylib = dir.path().join("libempty_ne_host.dylib");
    fs::write(&empty_c, "int dummy_symbol(void) { return 42; }\n").unwrap();
    let empty_status = Command::new("cc")
        .arg("-shared")
        .arg("-fPIC")
        .arg(&empty_c)
        .arg("-o")
        .arg(&empty_dylib)
        .status()
        .unwrap();
    assert!(empty_status.success());
    assert!(
        InProcessNeHostController::new(empty_dylib)
            .status_ne()
            .await
            .unwrap()
            .is_unavailable()
    );
}
