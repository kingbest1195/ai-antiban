//! E2E tests for Clean Room route availability pre-flight, dead-proxy blocking,
//! Windows default non-CDP flags vs opt-in CDP (`schema_v42`), and V42State persistence.

use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use serde_json::json;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

use zastava_lib::auditor::Auditor;
use zastava_lib::auditor::network::{NetworkTelemetry, current_timestamp};
use zastava_lib::auditor::probes::whoami::{AKAMAI_HOST, GOOGLE_TXT_HOST};
use zastava_lib::auditor::seams::fakes::{FakeSystem, FakeUdp};
use zastava_lib::auditor::seams::{
    AuditEnv, BoxFuture, DnsLookup, HttpProbeOutcome, IpProbe, LookupOutcome, TxtOutcome,
};
use zastava_lib::clean_room::CreateCleanProfileInput;
use zastava_lib::clean_room::browser_sandbox::{
    build_hardened_chromium_args_for_os, should_enable_cdp_tz_with_opt_in,
};
use zastava_lib::clean_room::detector::DetectorEnv;
use zastava_lib::commands::clean_room::{
    check_clean_profile_route_in, create_clean_profile_in, prepare_clean_browser_launch_with_env,
    run_clean_room_audit_with_route_env,
};
use zastava_lib::proxy::hold_queue::HoldQueue;
use zastava_lib::proxy::{ProxyManager, ProxyServer};
use zastava_lib::routing::{Route, parse_route_key};
use zastava_lib::state::AppState;
use zastava_lib::sysproxy::force_os_dry_run;

struct EmptyDetectorEnv;
impl DetectorEnv for EmptyDetectorEnv {
    fn path_exists(&self, _: &Path) -> bool {
        false
    }
    fn running_ai_processes(&self) -> Vec<String> {
        vec![]
    }
    fn browser_profile_dirs(&self) -> Vec<(&'static str, PathBuf)> {
        vec![]
    }
    fn claude_data_dirs(&self) -> Vec<PathBuf> {
        vec![]
    }
    fn chatgpt_data_dirs(&self) -> Vec<PathBuf> {
        vec![]
    }
    fn cursor_data_dirs(&self) -> Vec<PathBuf> {
        vec![]
    }
    fn is_windows(&self) -> bool {
        false
    }
}

struct CleanUsProbe;
impl IpProbe for CleanUsProbe {
    fn get<'a>(&'a self, url: &'a str, _limit: Duration) -> BoxFuture<'a, HttpProbeOutcome> {
        Box::pin(async move {
            if url.contains("ipwho.is") {
                return HttpProbeOutcome::Response {
                    status: 200,
                    body: json!({
                        "success": true,
                        "ip": "198.51.100.42",
                        "country_code": "US",
                        "connection": { "asn": 13335, "org": "Cloudflare", "isp": "Cloudflare" },
                        "timezone": { "id": "America/New_York" },
                    })
                    .to_string(),
                };
            }
            if url.contains("/cdn-cgi/trace") {
                return HttpProbeOutcome::Response {
                    status: 200,
                    body: "fl=1\nip=198.51.100.42\nloc=US\ncolo=EWR\n".to_string(),
                };
            }
            HttpProbeOutcome::Timeout
        })
    }
}

struct CleanUsDns;
impl DnsLookup for CleanUsDns {
    fn lookup<'a>(&'a self, host: &'a str, _limit: Duration) -> BoxFuture<'a, LookupOutcome> {
        Box::pin(async move {
            if host == AKAMAI_HOST {
                return LookupOutcome::Addrs(vec!["198.51.100.42".parse::<IpAddr>().unwrap()]);
            }
            if host.starts_with("42.100.51.198.") {
                return LookupOutcome::NotFound;
            }
            LookupOutcome::Addrs(vec![IpAddr::V4(std::net::Ipv4Addr::new(198, 51, 100, 1))])
        })
    }
    fn lookup_uncached<'a>(
        &'a self,
        host: &'a str,
        limit: Duration,
    ) -> BoxFuture<'a, LookupOutcome> {
        self.lookup(host, limit)
    }
    fn lookup_txt<'a>(&'a self, host: &'a str, _limit: Duration) -> BoxFuture<'a, TxtOutcome> {
        Box::pin(async move {
            if host == GOOGLE_TXT_HOST {
                return TxtOutcome::Records(vec!["\"198.51.100.42\"".to_string()]);
            }
            TxtOutcome::NotFound
        })
    }
}

fn clean_us_auditor() -> Auditor {
    force_os_dry_run();
    Auditor::with_env(AuditEnv {
        dns: Arc::new(CleanUsDns),
        probe: Arc::new(CleanUsProbe),
        udp: Arc::new(FakeUdp::new()),
        system: Arc::new(FakeSystem {
            global_ipv6: Some(true),
            ..FakeSystem::healthy()
        }),
    })
    .unwrap()
}

fn socks_route(id: &str, port: u16) -> Route {
    let mut r = parse_route_key(&format!("socks5://127.0.0.1:{port}"), 0).unwrap();
    r.id = id.to_string();
    r.label = format!("Route {id}");
    r.country = Some("US".to_string());
    r.exit_ip = Some("198.51.100.42".to_string());
    r.enabled = true;
    r
}

async fn closed_port() -> u16 {
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    l.local_addr().unwrap().port()
}

async fn spawn_socks_echo() -> u16 {
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = l.local_addr().unwrap().port();
    tokio::spawn(async move {
        while let Ok((mut s, _)) = l.accept().await {
            tokio::spawn(async move {
                let mut g = [0u8; 2];
                if s.read_exact(&mut g).await.is_err() {
                    return;
                }
                let mut methods = vec![0u8; g[1] as usize];
                if s.read_exact(&mut methods).await.is_err() {
                    return;
                }
                if s.write_all(&[0x05, 0x00]).await.is_err() || s.flush().await.is_err() {
                    return;
                }
                let mut head = [0u8; 4];
                if s.read_exact(&mut head).await.is_err() {
                    return;
                }
                match head[3] {
                    0x01 => {
                        let mut rest = [0u8; 6];
                        if s.read_exact(&mut rest).await.is_err() {
                            return;
                        }
                    }
                    0x03 => {
                        let mut len = [0u8; 1];
                        if s.read_exact(&mut len).await.is_err() {
                            return;
                        }
                        let mut rest = vec![0u8; len[0] as usize + 2];
                        if s.read_exact(&mut rest).await.is_err() {
                            return;
                        }
                    }
                    0x04 => {
                        let mut rest = [0u8; 18];
                        if s.read_exact(&mut rest).await.is_err() {
                            return;
                        }
                    }
                    _ => return,
                }
                if s.write_all(&[0x05, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
                    .await
                    .is_err()
                    || s.flush().await.is_err()
                {
                    return;
                }
                // Keep reading until the client closes so Windows never sends RST
                // (WSAECONNRESET / os error 10054) while unread bytes or pending writes exist.
                let mut buf = [0u8; 512];
                while let Ok(n) = s.read(&mut buf).await {
                    if n == 0 {
                        break;
                    }
                    if s.write_all(&buf[..n]).await.is_err() {
                        break;
                    }
                }
            });
        }
    });
    port
}

#[tokio::test]
async fn preflight_catches_dead_profile_proxy_even_with_cached_telemetry_and_passes_live() {
    let tmp = tempfile::tempdir().unwrap();
    let state = AppState::new_in_memory();
    let auditor = clean_us_auditor();
    let server = Arc::new(
        ProxyServer::bind_ephemeral(
            auditor.clone(),
            state.clone(),
            Arc::new(HoldQueue::new()),
            None,
        )
        .await
        .unwrap(),
    );
    let mgr = ProxyManager::from_server(server);

    // 1. Dead proxy route with cached healthy telemetry MUST still be caught by preflight
    let dead_port = closed_port().await;
    state
        .upsert_route(socks_route("r-dead", dead_port))
        .await
        .unwrap();
    auditor
        .resolver
        .set_cached_for_route(
            Some("r-dead".to_string()),
            NetworkTelemetry {
                ip: "198.51.100.42".into(),
                country_code: "US".into(),
                hostname: None,
                asn: Some(13335),
                org: Some("Cloudflare".into()),
                isp: Some("Cloudflare".into()),
                timezone: Some("America/New_York".into()),
                resolved_at: current_timestamp(),
            },
        )
        .await;
    let dead_prof = create_clean_profile_in(
        CreateCleanProfileInput {
            label: "Dead Proxy".into(),
            provider: "anthropic".into(),
            browser_engine: "chrome".into(),
            bound_route_id: Some("r-dead".into()),
        },
        &state,
    )
    .await
    .unwrap();

    let pre_dead = check_clean_profile_route_in(&dead_prof.id, &state)
        .await
        .unwrap();
    assert!(!pre_dead.reachable);
    let dead_err_msg = pre_dead.error.as_deref().unwrap_or("");
    assert!(
        dead_err_msg.starts_with("Маршрут профиля недоступен:"),
        "{dead_err_msg}"
    );

    let audit_dead = run_clean_room_audit_with_route_env(
        &EmptyDetectorEnv,
        tmp.path(),
        &state,
        &auditor,
        Some(&dead_prof.id),
        None,
    )
    .await
    .unwrap();
    assert!(!audit_dead.ready_to_launch);
    assert_eq!(audit_dead.route_reachable, Some(false));
    assert!(
        audit_dead
            .route_error
            .as_deref()
            .is_some_and(|e| e.starts_with("Маршрут профиля недоступен:"))
    );

    let launch_err = prepare_clean_browser_launch_with_env(
        &EmptyDetectorEnv,
        tmp.path(),
        &dead_prof.id,
        &state,
        &auditor,
        &mgr,
    )
    .await
    .unwrap_err();
    assert!(
        launch_err.starts_with("Маршрут профиля недоступен:"),
        "{launch_err}"
    );

    // 2. Live proxy route passes preflight and launch preparation
    let live_port = spawn_socks_echo().await;
    state
        .upsert_route(socks_route("r-live", live_port))
        .await
        .unwrap();
    auditor
        .resolver
        .set_cached_for_route(
            Some("r-live".to_string()),
            NetworkTelemetry {
                ip: "198.51.100.42".into(),
                country_code: "US".into(),
                hostname: None,
                asn: Some(13335),
                org: Some("Cloudflare".into()),
                isp: Some("Cloudflare".into()),
                timezone: Some("America/New_York".into()),
                resolved_at: current_timestamp(),
            },
        )
        .await;
    let live_prof = create_clean_profile_in(
        CreateCleanProfileInput {
            label: "Live Proxy".into(),
            provider: "anthropic".into(),
            browser_engine: "chrome".into(),
            bound_route_id: Some("r-live".into()),
        },
        &state,
    )
    .await
    .unwrap();

    let pre_live = check_clean_profile_route_in(&live_prof.id, &state)
        .await
        .unwrap();
    assert!(pre_live.reachable);
    assert!(!pre_live.is_direct);
    assert!(pre_live.error.is_none());

    let (_id, _prof, audit_live, _alias_port) = prepare_clean_browser_launch_with_env(
        &EmptyDetectorEnv,
        tmp.path(),
        &live_prof.id,
        &state,
        &auditor,
        &mgr,
    )
    .await
    .expect("live route must pass launch preflight");
    assert!(audit_live.ready_to_launch);
    assert_eq!(audit_live.route_reachable, Some(true));
    mgr.stop_profile_alias(&live_prof.id).await;
}

#[tokio::test]
async fn v42_cdp_tz_fallback_defaults_false_persists_and_gates_windows_args() {
    let tmp = tempfile::tempdir().unwrap();
    let state_path = tmp.path().join("state.json");
    let state = AppState::load_or_default(state_path.clone());
    assert!(!state.get_data().await.v42.clean_room.use_cdp_tz_fallback);

    {
        let mut w = state.write().await;
        w.v42.clean_room.use_cdp_tz_fallback = true;
    }
    state.save_async().await.unwrap();
    let reloaded = AppState::load_or_default(state_path);
    assert!(reloaded.get_data().await.v42.clean_room.use_cdp_tz_fallback);

    let pdir = tmp.path().join("clean-profiles").join("cr-flags");
    let default_cdp =
        should_enable_cdp_tz_with_opt_in(true, Some("America/New_York"), false, false);
    assert!(!default_cdp);
    let args_def = build_hardened_chromium_args_for_os(
        &pdir,
        41111,
        Some("https://claude.ai"),
        "chrome",
        default_cdp,
        true,
    );
    assert!(
        !args_def
            .iter()
            .any(|a| a.starts_with("--remote-debugging-port"))
    );
    assert!(
        !args_def
            .iter()
            .any(|a| a.starts_with("--simulate-outdated-no-au"))
    );

    let opt_in_cdp = should_enable_cdp_tz_with_opt_in(true, Some("America/New_York"), false, true);
    assert!(opt_in_cdp);
    let args_opt = build_hardened_chromium_args_for_os(
        &pdir,
        41111,
        Some("https://claude.ai"),
        "chrome",
        opt_in_cdp,
        true,
    );
    assert!(args_opt.iter().any(|a| a == "--remote-debugging-port=0"));
    assert!(
        !args_opt
            .iter()
            .any(|a| a.starts_with("--simulate-outdated-no-au"))
    );
}
