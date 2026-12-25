//! End-to-end tests for Wave 3A Stage 2:
//! `WinTunBackend` (UAC granted / declined fallback), native `WindowsDnsJournal` atomic
//! snapshot & crash rollback, `TunnelRuntime` restart persistence, and dynamic
//! `platform_tun_capabilities_in_dir` checks.

use std::fs;
use std::io::{ErrorKind, Read, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use serde_json::Value;
use tempfile::tempdir;
use tokio::process::Child;

use zastava_lib::commands::tunnel::{
    TunnelRuntime, get_tunnel_status_core, import_tunnel_profile_core,
};
use zastava_lib::state::AppState;
use zastava_lib::tunnel::sidecar::{parse_tunnel_helper_cli_args, stop_flag_path_from_pid_file};
use zastava_lib::tunnel::wintun_backend::HelperExitProbe;
use zastava_lib::tunnel::{
    DnsAdapterOps, ElevationAdapter, ElevationOutcome, InterfaceDnsSnapshot, ParsedProxyNode,
    ProxyProtocol, SecurityKind, TransportKind, TunnelActiveBackend, TunnelBackend, TunnelConfig,
    TunnelDnsJournalPort, TunnelError, TunnelLifecycleState, TunnelProcessLauncher, WinTunBackend,
    WinTunStartOutcome, WindowsDnsJournal, sha256_file_hex,
};

mod helper_cli_tests;
mod win_tun_p0_p1_tests;

fn free_loopback_port() -> u16 {
    std::net::TcpListener::bind(("127.0.0.1", 0))
        .unwrap()
        .local_addr()
        .unwrap()
        .port()
}

struct MockServerHandle {
    stop: Arc<AtomicBool>,
    thread: Option<std::thread::JoinHandle<()>>,
}
impl MockServerHandle {
    fn stop_and_wait(mut self) {
        self.stop.store(true, Ordering::SeqCst);
        if let Some(h) = self.thread.take() {
            let _ = h.join();
        }
    }
}
impl Drop for MockServerHandle {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
    }
}

fn read_http_request(stream: &mut std::net::TcpStream) -> Vec<u8> {
    const MAX_REQ_BYTES: usize = 64 * 1024;
    let mut req_buf = Vec::with_capacity(2048);
    let mut chunk = [0u8; 2048];
    let mut header_end: Option<usize> = None;

    while req_buf.len() < MAX_REQ_BYTES {
        match stream.read(&mut chunk) {
            Ok(0) => break,
            Ok(n) => {
                let remaining = MAX_REQ_BYTES - req_buf.len();
                req_buf.extend_from_slice(&chunk[..n.min(remaining)]);
                if header_end.is_none() {
                    header_end = req_buf.windows(4).position(|w| w == b"\r\n\r\n");
                    if header_end.is_some() {
                        break;
                    }
                }
            }
            Err(e) if matches!(e.kind(), ErrorKind::WouldBlock | ErrorKind::TimedOut) => break,
            Err(_) => break,
        }
    }

    if let Some(hdr_end) = header_end {
        let headers = String::from_utf8_lossy(&req_buf[..hdr_end]);
        let content_len = headers
            .lines()
            .find_map(|line| {
                let (name, value) = line.split_once(':')?;
                name.trim()
                    .eq_ignore_ascii_case("content-length")
                    .then(|| value.trim().parse::<usize>().ok())
                    .flatten()
            })
            .unwrap_or(0);
        let total_needed = (hdr_end + 4).saturating_add(content_len).min(MAX_REQ_BYTES);
        while req_buf.len() < total_needed {
            match stream.read(&mut chunk) {
                Ok(0) => break,
                Ok(n) => {
                    let remaining = MAX_REQ_BYTES - req_buf.len();
                    req_buf.extend_from_slice(&chunk[..n.min(remaining)]);
                }
                Err(e) if matches!(e.kind(), ErrorKind::WouldBlock | ErrorKind::TimedOut) => break,
                Err(_) => break,
            }
        }
    }

    req_buf
}

fn spawn_mock_version_server(
    port: u16,
    expected_secret: String,
    pid_file: Option<PathBuf>,
) -> MockServerHandle {
    let stop = Arc::new(AtomicBool::new(false));
    let stop_task = Arc::clone(&stop);
    let listener = std::net::TcpListener::bind(("127.0.0.1", port)).unwrap();
    listener.set_nonblocking(true).unwrap();
    if let Some(ref pf) = pid_file {
        let _ = fs::write(pf, serde_json::json!({ "helper_pid": 90001u32, "mihomo_pid": 90002u32, "controller_port": port, "started_at_unix": 1u64 }).to_string());
    }
    let stop_flag = pid_file.as_ref().map(|p| stop_flag_path_from_pid_file(p));
    let thread = std::thread::spawn(move || {
        while !stop_task.load(Ordering::SeqCst) && !stop_flag.as_ref().is_some_and(|sf| sf.exists())
        {
            match listener.accept() {
                Ok((mut stream, _)) => {
                    let _ = stream.set_nonblocking(false);
                    let _ = stream.set_read_timeout(Some(Duration::from_millis(500)));
                    let req_buf = read_http_request(&mut stream);
                    let req = String::from_utf8_lossy(&req_buf);
                    let auth_ok = expected_secret.is_empty()
                        || req.lines().any(|l| {
                            l.eq_ignore_ascii_case(&format!(
                                "authorization: Bearer {expected_secret}"
                            ))
                        });
                    if !auth_ok {
                        let _ = stream.write_all(
                            b"HTTP/1.1 401 Unauthorized\r\nConnection: close\r\nContent-Length: 0\r\n\r\n",
                        );
                    } else if req.starts_with("POST /exit") {
                        let _ = stream.write_all(
                            b"HTTP/1.1 200 OK\r\nConnection: close\r\nContent-Length: 2\r\n\r\n{}",
                        );
                        stop_task.store(true, Ordering::SeqCst);
                    } else {
                        let _ = stream.write_all(
                            b"HTTP/1.1 200 OK\r\nConnection: close\r\nContent-Length: 18\r\n\r\n{\"version\":\"1.19\"}",
                        );
                    }
                    let _ = stream.flush();
                    let _ = stream.shutdown(std::net::Shutdown::Write);
                }
                Err(e) if e.kind() == ErrorKind::WouldBlock => {
                    std::thread::sleep(Duration::from_millis(10))
                }
                Err(_) => break,
            }
        }
        drop(listener);
        if let Some(pf) = pid_file {
            let _ = fs::remove_file(pf);
        }
    });
    MockServerHandle {
        stop,
        thread: Some(thread),
    }
}

type WaitElevateFn = Box<dyn Fn(&str) -> Result<ElevationOutcome, TunnelError> + Send + Sync>;

#[derive(Default)]
struct MockElevation {
    elevated: AtomicBool,
    grant_uac: AtomicBool,
    bind_controller: AtomicBool,
    early_exit: AtomicBool,
    prompt_calls: AtomicUsize,
    wait_calls: AtomicUsize,
    servers: Mutex<Vec<MockServerHandle>>,
    on_wait_elevate: Mutex<Option<WaitElevateFn>>,
}

impl MockElevation {
    fn new(elevated: bool, grant_uac: bool) -> Self {
        Self {
            elevated: AtomicBool::new(elevated),
            grant_uac: AtomicBool::new(grant_uac),
            bind_controller: AtomicBool::new(true),
            early_exit: AtomicBool::new(false),
            prompt_calls: AtomicUsize::new(0),
            wait_calls: AtomicUsize::new(0),
            servers: Mutex::new(Vec::new()),
            on_wait_elevate: Mutex::new(None),
        }
    }
    fn without_server(self) -> Self {
        self.bind_controller.store(false, Ordering::SeqCst);
        self
    }
    fn with_early_exit(self) -> Self {
        self.early_exit.store(true, Ordering::SeqCst);
        self
    }
    fn with_wait_handler<
        F: Fn(&str) -> Result<ElevationOutcome, TunnelError> + Send + Sync + 'static,
    >(
        self,
        f: F,
    ) -> Self {
        *self.on_wait_elevate.lock().unwrap() = Some(Box::new(f));
        self
    }
    fn prompts(&self) -> usize {
        self.prompt_calls.load(Ordering::SeqCst)
    }
}

impl Drop for MockElevation {
    fn drop(&mut self) {
        for s in self
            .servers
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .drain(..)
        {
            s.stop_and_wait();
        }
    }
}

fn split_cli_params(params: &str) -> Vec<String> {
    let (mut out, mut cur, mut in_q) = (Vec::new(), String::new(), false);
    for ch in params.chars() {
        match ch {
            '"' => in_q = !in_q,
            ' ' if !in_q => {
                if !cur.is_empty() {
                    out.push(std::mem::take(&mut cur));
                }
            }
            _ => cur.push(ch),
        }
    }
    if !cur.is_empty() {
        out.push(cur);
    }
    out
}

impl ElevationAdapter for MockElevation {
    fn is_elevated(&self) -> bool {
        self.elevated.load(Ordering::SeqCst)
    }
    fn request_elevation(
        &self,
        _exe_path: &Path,
        params: &str,
    ) -> Result<ElevationOutcome, TunnelError> {
        self.prompt_calls.fetch_add(1, Ordering::SeqCst);
        if !self.grant_uac.load(Ordering::SeqCst) {
            return Ok(ElevationOutcome::DeclinedByUser);
        }
        let prev: Vec<_> = self
            .servers
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .drain(..)
            .collect();
        for s in prev {
            s.stop_and_wait();
        }
        if self.bind_controller.load(Ordering::SeqCst)
            && let Some(Ok(parsed)) = parse_tunnel_helper_cli_args(&split_cli_params(params))
        {
            let secret = fs::read_to_string(&parsed.secret_file).unwrap_or_default();
            let srv = spawn_mock_version_server(
                parsed.controller_port,
                secret.trim().to_string(),
                Some(parsed.pid_file),
            );
            self.servers
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .push(srv);
        }
        Ok(ElevationOutcome::ElevatedGranted)
    }
    fn request_elevation_and_wait(
        &self,
        exe_path: &Path,
        params: &str,
        _timeout: Duration,
    ) -> Result<ElevationOutcome, TunnelError> {
        self.wait_calls.fetch_add(1, Ordering::SeqCst);
        if let Some(ref handler) = *self.on_wait_elevate.lock().unwrap() {
            return handler(params);
        }
        self.request_elevation(exe_path, params)
    }
    fn spawn_elevated_helper(
        &self,
        exe_path: &Path,
        params: &str,
    ) -> Result<(ElevationOutcome, Option<HelperExitProbe>), TunnelError> {
        let out = self.request_elevation(exe_path, params)?;
        if out == ElevationOutcome::ElevatedGranted && self.early_exit.load(Ordering::SeqCst) {
            return Ok((
                out,
                Some(Box::new(|| {
                    Some("elevated tunnel helper exited early with code 1".to_string())
                })),
            ));
        }
        Ok((out, None))
    }
}

#[derive(Default)]
struct StubLauncher {
    spawns: AtomicUsize,
    servers: Mutex<Vec<MockServerHandle>>,
}
impl Drop for StubLauncher {
    fn drop(&mut self) {
        for s in self
            .servers
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .drain(..)
        {
            s.stop_and_wait();
        }
    }
}
impl TunnelProcessLauncher for StubLauncher {
    fn spawn_sidecar(
        &self,
        _b: &Path,
        _r: &Path,
        config_path: &Path,
    ) -> Result<Option<Child>, TunnelError> {
        self.spawns.fetch_add(1, Ordering::SeqCst);
        let prev: Vec<_> = self
            .servers
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .drain(..)
            .collect();
        for s in prev {
            s.stop_and_wait();
        }
        if let Ok(raw) = fs::read_to_string(config_path)
            && let Ok(val) = serde_json::from_str::<Value>(&raw)
            && let Some(port) = val
                .get("external-controller")
                .and_then(|v| v.as_str())
                .and_then(|c| c.rsplit(':').next())
                .and_then(|p| p.parse::<u16>().ok())
        {
            let secret = val
                .get("secret")
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .to_string();
            self.servers
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .push(spawn_mock_version_server(port, secret, None));
        }
        Ok(None)
    }
}

#[derive(Debug, Clone)]
struct MockDnsState {
    interfaces: Vec<InterfaceDnsSnapshot>,
    global_search_list: Option<String>,
    flush_calls: usize,
    restore_calls: usize,
    restore_access_denied: bool,
    flush_fails: bool,
}

struct MockDnsAdapter {
    state: Mutex<MockDnsState>,
}

impl MockDnsAdapter {
    fn with_baseline() -> Self {
        Self {
            state: Mutex::new(MockDnsState {
                interfaces: vec![
                    InterfaceDnsSnapshot {
                        interface_guid: "{ETH-GUID-001}".into(),
                        friendly_name: "Ethernet".into(),
                        ipv4_name_server: Some("192.168.1.1".into()),
                        ipv6_name_server: None,
                        ipv4_domain: Some("home.arpa".into()),
                    },
                    InterfaceDnsSnapshot {
                        interface_guid: "{WIFI-GUID-002}".into(),
                        friendly_name: "Wi-Fi".into(),
                        ipv4_name_server: None,
                        ipv6_name_server: Some("fe80::1".into()),
                        ipv4_domain: None,
                    },
                ],
                global_search_list: Some("corp.local".to_string()),
                flush_calls: 0,
                restore_calls: 0,
                restore_access_denied: false,
                flush_fails: false,
            }),
        }
    }
    fn set_restore_access_denied(&self, deny: bool) {
        self.state.lock().unwrap().restore_access_denied = deny;
    }
    fn set_flush_fails(&self, fails: bool) {
        self.state.lock().unwrap().flush_fails = fails;
    }
    fn mutate_for_tun(&self) {
        let mut st = self.state.lock().unwrap();
        st.global_search_list = Some("zastava.tun".to_string());
        for iface in &mut st.interfaces {
            iface.ipv4_name_server = Some("198.18.0.2".to_string());
            iface.ipv6_name_server = Some("::1".to_string());
            iface.ipv4_domain = Some("tun.internal".to_string());
        }
    }
    fn snapshot(&self) -> MockDnsState {
        self.state.lock().unwrap().clone()
    }
}

impl DnsAdapterOps for MockDnsAdapter {
    fn capture_snapshot(&self) -> Result<Vec<InterfaceDnsSnapshot>, TunnelError> {
        Ok(self.state.lock().unwrap().interfaces.clone())
    }
    fn capture_global_search_list(&self) -> Result<Option<String>, TunnelError> {
        Ok(self.state.lock().unwrap().global_search_list.clone())
    }
    fn restore_snapshot(
        &self,
        interfaces: &[InterfaceDnsSnapshot],
        global_search_list: Option<&str>,
    ) -> Result<(), TunnelError> {
        let mut st = self.state.lock().unwrap();
        if st.restore_access_denied {
            return Err(TunnelError::Io(std::io::Error::new(
                ErrorKind::PermissionDenied,
                "RegSetValueExW failed with Win32 error 5",
            )));
        }
        st.interfaces = interfaces.to_vec();
        st.global_search_list = global_search_list.map(ToString::to_string);
        st.restore_calls += 1;
        Ok(())
    }
    fn flush_dns_cache(&self) -> Result<(), TunnelError> {
        let mut st = self.state.lock().unwrap();
        st.flush_calls += 1;
        if st.flush_fails {
            return Err(TunnelError::Io(std::io::Error::other(
                "DnsFlushResolverCache returned 0",
            )));
        }
        Ok(())
    }
}

fn create_test_sidecars(dir: &Path) -> (std::path::PathBuf, std::path::PathBuf, String, String) {
    let mihomo = dir.join("mihomo.exe");
    let wintun = dir.join("wintun.dll");
    fs::write(&mihomo, b"zastava-stage2-mihomo-stub").unwrap();
    fs::write(&wintun, b"zastava-stage2-wintun-stub").unwrap();
    let m_sha = sha256_file_hex(&mihomo).unwrap();
    let w_sha = sha256_file_hex(&wintun).unwrap();
    (mihomo, wintun, m_sha, w_sha)
}

fn sample_node() -> ParsedProxyNode {
    let mut node = ParsedProxyNode::new("NL-Primary", ProxyProtocol::Vless, "185.10.10.1", 443);
    node.security = SecurityKind::Reality;
    node.transport = TransportKind::Tcp;
    node.uuid = Some("11111111-2222-3333-4444-555555555555".to_string());
    node
}

fn sample_tun_config(tun_enabled: bool) -> TunnelConfig {
    TunnelConfig {
        nodes: vec![sample_node()],
        mixed_port: free_loopback_port(),
        controller_port: free_loopback_port(),
        controller_secret: "stage2-secret".to_string(),
        tun_enabled,
        ..TunnelConfig::default()
    }
}

#[tokio::test]
async fn e2e_profile_persistence_across_tunnel_runtime_restart() {
    let dir = tempdir().unwrap();
    let rt_dir = dir.path().join("tunnel");
    let (mihomo, wintun, m_sha, w_sha) = create_test_sidecars(dir.path());
    let state = AppState::new_in_memory();

    let backend1 = Arc::new(
        WinTunBackend::new(mihomo.clone(), wintun.clone(), rt_dir.clone())
            .with_expected_hashes(m_sha.clone(), w_sha.clone())
            .with_elevation_adapter(Arc::new(MockElevation::new(true, true)))
            .with_process_launcher(Arc::new(StubLauncher::default())),
    );
    let rt1 = TunnelRuntime::with_backend(backend1).with_runtime_dir(rt_dir.clone());
    let imported = import_tunnel_profile_core(
        "vless://11111111-2222-3333-4444-555555555555@185.10.10.1:443?type=tcp&security=reality&pbk=PUBKEY#NL-Primary\nvless://22222222-3333-4444-5555-666666666666@185.10.10.2:443?type=xhttp&security=tls#FI-Backup".to_string(),
        &state, &rt1,
    ).await.unwrap();
    assert_eq!(imported.node_count, 2);

    let backend2 = Arc::new(
        WinTunBackend::new(mihomo, wintun, rt_dir.clone())
            .with_expected_hashes(m_sha, w_sha)
            .with_elevation_adapter(Arc::new(MockElevation::new(true, true)))
            .with_process_launcher(Arc::new(StubLauncher::default())),
    );
    let rt2 = TunnelRuntime::with_backend(backend2).with_runtime_dir(rt_dir);
    let dto = get_tunnel_status_core(&state, None, &rt2).await.unwrap();
    assert_eq!(dto.profile_id.as_deref(), Some(imported.id.as_str()));
    assert_eq!(dto.profile_name.as_deref(), Some(imported.name.as_str()));
    assert_eq!(dto.node_count, 2);
    assert_eq!(
        dto.available_nodes,
        vec!["NL-Primary".to_string(), "FI-Backup".to_string()]
    );
}

#[tokio::test]
async fn e2e_wintun_uac_granted_compiles_tun_and_records_dns_journal() {
    let dir = tempdir().unwrap();
    let rt_dir = dir.path().join("tunnel");
    let (mihomo, wintun, m_sha, w_sha) = create_test_sidecars(dir.path());
    let dns_ops = Arc::new(MockDnsAdapter::with_baseline());
    let journal = Arc::new(WindowsDnsJournal::with_ops(rt_dir.clone(), dns_ops.clone()));
    let elevation = Arc::new(MockElevation::new(false, true));
    let launcher = Arc::new(StubLauncher::default());
    let pid_path = rt_dir.join("tunnel-helper.pid");

    let backend = WinTunBackend::new(mihomo, wintun, rt_dir.clone())
        .with_expected_hashes(m_sha, w_sha)
        .with_dns_journal(journal.clone())
        .with_elevation_adapter(elevation.clone())
        .with_process_launcher(launcher.clone())
        .with_pid_liveness_check(Arc::new(move |_| pid_path.exists()));

    assert_eq!(
        backend
            .start_with_fallback(&sample_tun_config(true))
            .await
            .unwrap(),
        WinTunStartOutcome::TunElevated
    );
    assert_eq!(elevation.prompts(), 1);
    assert_eq!(launcher.spawns.load(Ordering::SeqCst), 0);

    let st = backend.status().await.unwrap();
    assert_eq!(st.state, TunnelLifecycleState::Running);
    assert!(st.tun_elevated);
    assert_eq!(st.active_backend, TunnelActiveBackend::TunGated);

    let compiled: Value =
        serde_json::from_str(&backend.last_compiled_config().await.unwrap()).unwrap();
    assert_eq!(compiled["tun"]["enable"], true);
    assert_eq!(compiled["tun"]["auto-route"], true);

    assert!(journal.has_pending_snapshot());
    let snap = journal.read_snapshot().unwrap().unwrap();
    assert_eq!(snap.global_search_list.as_deref(), Some("corp.local"));
    assert_eq!(snap.interfaces.len(), 2);

    dns_ops.mutate_for_tun();
    backend.stop().await.unwrap();
    assert!(!journal.has_pending_snapshot());
    let restored = dns_ops.snapshot();
    assert_eq!(restored.global_search_list.as_deref(), Some("corp.local"));
    assert_eq!(
        restored.interfaces[0].ipv4_name_server.as_deref(),
        Some("192.168.1.1")
    );
    assert_eq!(restored.interfaces[1].ipv4_name_server, None);
    assert_eq!(restored.flush_calls, 1);
}
