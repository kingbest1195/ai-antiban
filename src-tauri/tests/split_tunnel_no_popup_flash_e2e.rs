//! E2E regression tests ensuring `split_tunnel_mode` never flashes `alert-popup`,
//! never emits `PHASE_DETECTING`, and never freezes open gates to `Gate::Pending` when
//! an external TUN (e.g. V2BOX Pro) moves the default UDP route during `ProbeRegular`,
//! while preserving 100% identical detection & freeze behavior when `split_tunnel_mode == false`.

use std::net::SocketAddr;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

use zastava_lib::auditor::geo_matrix::ProviderId;
use zastava_lib::auditor::seams::fakes::{FakeDns, FakeSystem, FakeUdp};
use zastava_lib::auditor::seams::{BoxFuture, HttpProbeOutcome, IpProbe, LookupOutcome};
use zastava_lib::auditor::{AuditEnv, Auditor};
use zastava_lib::proxy::ProxyServer;
use zastava_lib::proxy::guard::{Gate, GuardTestObserver, ProbeFn};
use zastava_lib::proxy::hold_queue::{HoldQueue, PHASE_DETECTING};
use zastava_lib::state::{AppState, InterceptionBehavior};

const FP_BEFORE: &str = "192.168.1.50|192.168.1.50|none|dns:1.1.1.1|if:en0=192.168.1.50|upstream:";
const FP_AFTER_TUN: &str = "10.8.0.2|10.8.0.2|none|dns:1.1.1.1|if:utun4=10.8.0.2|upstream:";

struct StaticExitProbe {
    ip: String,
    cc: String,
    asn: u32,
}

impl IpProbe for StaticExitProbe {
    fn get<'a>(&'a self, url: &'a str, _limit: Duration) -> BoxFuture<'a, HttpProbeOutcome> {
        let (ip, cc, asn) = (self.ip.clone(), self.cc.clone(), self.asn);
        Box::pin(async move {
            if url.contains("cdn-cgi/trace") {
                return HttpProbeOutcome::Response {
                    status: 200,
                    body: format!("ip={ip}\nloc={cc}\n"),
                };
            }
            if url.contains("ipwho.is") {
                return HttpProbeOutcome::Response {
                    status: 200,
                    body: format!(
                        r#"{{"success":true,"ip":"{ip}","country_code":"{cc}","connection":{{"asn":{asn},"org":"RelayNet","isp":"RelayNet"}},"timezone":{{"id":"Europe/Berlin"}}}}"#
                    ),
                };
            }
            HttpProbeOutcome::Response {
                status: 200,
                body: format!("fl=1\nip={ip}\nloc={cc}\ncolo=FRA\n"),
            }
        })
    }
}

async fn spawn_echo_upstream() -> Option<(SocketAddr, Arc<AtomicU64>)> {
    let listener = match TcpListener::bind("127.0.0.1:0").await {
        Ok(l) => l,
        Err(e) if e.kind() == std::io::ErrorKind::PermissionDenied => return None,
        Err(e) => panic!("bind echo: {e}"),
    };
    let addr = listener.local_addr().unwrap();
    let hits = Arc::new(AtomicU64::new(0));
    let hits_clone = Arc::clone(&hits);
    tokio::spawn(async move {
        while let Ok((mut sock, _)) = listener.accept().await {
            hits_clone.fetch_add(1, Ordering::SeqCst);
            tokio::spawn(async move {
                let mut buf = [0u8; 512];
                while let Ok(n) = sock.read(&mut buf).await {
                    if n == 0 || sock.write_all(&buf[..n]).await.is_err() {
                        break;
                    }
                }
            });
        }
    });
    Some((addr, hits))
}

async fn send_connect(addr: SocketAddr, host: &str) -> (TcpStream, String) {
    let mut stream = TcpStream::connect(addr).await.expect("connect proxy");
    let req = format!("CONNECT {host}:443 HTTP/1.1\r\nHost: {host}:443\r\n\r\n");
    stream.write_all(req.as_bytes()).await.unwrap();
    stream.flush().await.unwrap();
    let mut buf = vec![0u8; 2048];
    let n = tokio::time::timeout(Duration::from_secs(4), stream.read(&mut buf))
        .await
        .expect("gateway response timeout")
        .unwrap();
    (stream, String::from_utf8_lossy(&buf[..n]).to_string())
}

fn spawn_gate_recorder(
    mut rx: tokio::sync::watch::Receiver<Gate>,
) -> (Arc<Mutex<Vec<Gate>>>, tokio::task::JoinHandle<()>) {
    let history = Arc::new(Mutex::new(vec![*rx.borrow()]));
    let history_clone = Arc::clone(&history);
    let handle = tokio::spawn(async move {
        while rx.changed().await.is_ok() {
            history_clone.lock().unwrap().push(*rx.borrow());
        }
    });
    (history, handle)
}

fn count_detecting_alerts(observer: &GuardTestObserver) -> usize {
    observer
        .events
        .lock()
        .unwrap()
        .iter()
        .filter(|(ev, payload)| {
            ev == "interceptor://risk-detected"
                && payload.get("phase").and_then(|v| v.as_str()) == Some(PHASE_DETECTING)
        })
        .count()
}

async fn setup_guard_harness(
    split_tunnel: bool,
    upstream_addr: Option<SocketAddr>,
    probe_delay: Duration,
    probe_ip: &'static str,
) -> (
    Arc<ProxyServer>,
    AppState,
    Arc<HoldQueue>,
    Arc<GuardTestObserver>,
    Arc<Mutex<String>>,
) {
    let auditor = Auditor::with_env(AuditEnv {
        dns: Arc::new(FakeDns::new(LookupOutcome::NotFound)),
        probe: Arc::new(StaticExitProbe {
            ip: probe_ip.to_string(),
            cc: "DE".to_string(),
            asn: 24940,
        }),
        udp: Arc::new(FakeUdp::new()),
        system: Arc::new(FakeSystem::healthy()),
    })
    .expect("auditor");

    let state = AppState::new_in_memory();
    state
        .set_interception_behavior(InterceptionBehavior::AskPopup)
        .await
        .unwrap();
    state.set_split_tunnel_mode(split_tunnel).await.unwrap();
    for p in ["openai", "gemini", "antigravity"] {
        state.set_provider_monitoring(p, false).await.unwrap();
    }

    let hold_queue = Arc::new(HoldQueue::new());
    let server = Arc::new(
        ProxyServer::bind_ephemeral(
            auditor.clone(),
            state.clone(),
            hold_queue.clone(),
            upstream_addr,
        )
        .await
        .expect("bind proxy"),
    );

    let fp = Arc::new(Mutex::new(FP_BEFORE.to_string()));
    let fp_reader = Arc::clone(&fp);
    server
        .guard
        .set_route_fingerprint_fn_for_test(Some(Arc::new(move |_| {
            fp_reader.lock().unwrap().clone()
        })));

    let probe: ProbeFn = Arc::new(move || {
        Box::pin(async move {
            tokio::time::sleep(probe_delay).await;
            Some(probe_ip.to_string())
        })
    });
    let observer = Arc::new(GuardTestObserver::default());
    server.guard.start_with_test_env_observed(
        auditor,
        state.clone(),
        hold_queue.clone(),
        Some(probe),
        None,
        Arc::clone(&observer),
    );
    server
        .guard
        .seed_baseline_for_test("185.10.20.30", "DE", None)
        .await;

    (server, state, hold_queue, observer, fp)
}

#[tokio::test]
async fn split_tunnel_ask_popup_udp_route_move_during_regular_probe_never_flashes_or_freezes() {
    zastava_lib::sysproxy::force_os_dry_run();
    let Some((upstream_addr, upstream_hits)) = spawn_echo_upstream().await else {
        return;
    };

    let (server, _state, hold_queue, observer, fp) = setup_guard_harness(
        true,
        Some(upstream_addr),
        Duration::from_millis(420),
        "185.10.20.30",
    )
    .await;
    let srv = Arc::clone(&server);
    tokio::spawn(async move { srv.run().await });

    let (gate_history, recorder_task) =
        spawn_gate_recorder(server.guard.subscribe_for(ProviderId::Anthropic));

    // Move the default UDP route (simulating V2BOX Pro TUN) while `ProbeRegular` is in flight
    // so the 250ms `fp_interval.tick()` inside `check_route_and_tick_with_fp` observes it.
    let fp_mover = Arc::clone(&fp);
    tokio::spawn(async move {
        tokio::time::sleep(Duration::from_millis(90)).await;
        *fp_mover.lock().unwrap() = FP_AFTER_TUN.to_string();
    });

    server.guard.tick_test().await;
    server.guard.wait_probe_settled_for_test().await;
    recorder_task.abort();

    assert_eq!(
        observer.shows.load(Ordering::SeqCst),
        0,
        "split_tunnel_mode must never flash alert-popup on default UDP route movement"
    );
    assert_eq!(
        count_detecting_alerts(&observer),
        0,
        "split_tunnel_mode must never emit PHASE_DETECTING"
    );
    assert!(
        hold_queue.current_alert().is_none(),
        "split_tunnel_mode must not leave an active alert in HoldQueue"
    );
    assert!(!server.guard.any_provider_gate_pending());
    assert_eq!(server.guard.gate_for(ProviderId::Anthropic), Gate::Open);
    assert!(
        !gate_history.lock().unwrap().contains(&Gate::Pending),
        "gate must never transition through Gate::Pending: {:?}",
        *gate_history.lock().unwrap()
    );
    assert!(
        !server.guard.has_route_fingerprint_changed(),
        "split_tunnel_mode must keep last_route_fp synced after UDP route move"
    );

    // Confirm live CONNECT also succeeds with zero `cancel_detecting` popup flash.
    let (mut stream, head) = send_connect(server.bound_addr, "claude.ai").await;
    assert!(head.starts_with("HTTP/1.1 200"), "{head}");
    stream.write_all(b"ping").await.unwrap();
    let mut buf = [0u8; 4];
    stream.read_exact(&mut buf).await.unwrap();
    assert_eq!(&buf, b"ping");
    assert!(upstream_hits.load(Ordering::SeqCst) >= 1);
    assert_eq!(observer.shows.load(Ordering::SeqCst), 0);
    assert_eq!(count_detecting_alerts(&observer), 0);
}

#[tokio::test]
async fn standard_mode_ask_popup_udp_route_move_during_regular_probe_still_freezes_and_detects() {
    zastava_lib::sysproxy::force_os_dry_run();
    let (server, _state, _hold_queue, observer, fp) =
        setup_guard_harness(false, None, Duration::from_millis(420), "95.217.1.1").await;

    let (gate_history, recorder_task) =
        spawn_gate_recorder(server.guard.subscribe_for(ProviderId::Anthropic));

    let fp_mover = Arc::clone(&fp);
    tokio::spawn(async move {
        tokio::time::sleep(Duration::from_millis(90)).await;
        *fp_mover.lock().unwrap() = FP_AFTER_TUN.to_string();
    });

    server.guard.tick_test().await;
    server.guard.wait_probe_settled_for_test().await;
    recorder_task.abort();

    assert!(
        observer.shows.load(Ordering::SeqCst) >= 1,
        "non-split-tunnel AskPopup must still show alert-popup on UDP route move"
    );
    assert!(
        count_detecting_alerts(&observer) >= 1,
        "non-split-tunnel AskPopup must still emit PHASE_DETECTING"
    );
    assert!(
        gate_history.lock().unwrap().contains(&Gate::Pending),
        "non-split-tunnel mode must still freeze open gates to Gate::Pending: {:?}",
        *gate_history.lock().unwrap()
    );
}

#[tokio::test]
async fn split_tunnel_toggled_on_mid_probe_before_udp_move_prevents_popup_flash() {
    zastava_lib::sysproxy::force_os_dry_run();
    let (server, state, hold_queue, observer, fp) =
        setup_guard_harness(false, None, Duration::from_millis(420), "185.10.20.30").await;

    let (gate_history, recorder_task) =
        spawn_gate_recorder(server.guard.subscribe_for(ProviderId::Anthropic));

    let state_toggle = state.clone();
    let fp_mover = Arc::clone(&fp);
    tokio::spawn(async move {
        tokio::time::sleep(Duration::from_millis(40)).await;
        state_toggle.set_split_tunnel_mode(true).await.unwrap();
        tokio::time::sleep(Duration::from_millis(50)).await;
        *fp_mover.lock().unwrap() = FP_AFTER_TUN.to_string();
    });

    server.guard.tick_test().await;
    server.guard.wait_probe_settled_for_test().await;
    recorder_task.abort();

    assert_eq!(observer.shows.load(Ordering::SeqCst), 0);
    assert_eq!(count_detecting_alerts(&observer), 0);
    assert!(hold_queue.current_alert().is_none());
    assert_eq!(server.guard.gate_for(ProviderId::Anthropic), Gate::Open);
    assert!(
        !gate_history.lock().unwrap().contains(&Gate::Pending),
        "gate must never transition through Gate::Pending when split_tunnel_mode is enabled mid-probe"
    );
}
