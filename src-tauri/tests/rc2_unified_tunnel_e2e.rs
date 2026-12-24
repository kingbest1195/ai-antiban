//! RC.2 Unified Tunnel E2E Test Suite covering all 6 RC.2 user scenarios (Rule 7).

use std::collections::{BTreeMap, HashMap};
use std::fs;
use std::path::Path;
use std::sync::Arc;

use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use serde_json::{Value, json};
use tempfile::tempdir;

use zastava_lib::auditor::network::current_timestamp;
use zastava_lib::auditor::{CheckResult, NetworkTelemetry, RiskReport};
use zastava_lib::commands::sysproxy::collect_diagnostic_bundle_with_reports;
use zastava_lib::commands::tunnel::*;
use zastava_lib::core::pro_token::{ProAccessStatus, ProPlan};
use zastava_lib::routing::{Route, RouteSelection, select_route, select_route_id};
use zastava_lib::should_ignore_popover_blur;
use zastava_lib::state::*;
use zastava_lib::tunnel::fakes::FakeTunnelBackend;
use zastava_lib::tunnel::profile_store::set_tunnel_fail_closed;
use zastava_lib::tunnel::*;

static RC2_GLOBAL_LOCK: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

struct MixedPortGuard;
impl Drop for MixedPortGuard {
    fn drop(&mut self) {
        set_active_mixed_port(None);
        set_active_tunnel_node(None);
        set_tunnel_fail_closed(false);
    }
}

fn rt_in(dir: &Path) -> TunnelRuntime {
    TunnelRuntime::with_backend(Arc::new(FakeTunnelBackend::new())).with_runtime_dir(dir.into())
}

fn sub_uri(id: &str, host: &str) -> String {
    let url = format!("https://{id}.example/list");
    let p = json!({
        "v": 2, "id": id, "label": id, "sub_url": url,
        "entry": [{"proto": "https", "host": host, "port": 443, "username": "u", "password": "p"}]
    });
    format!("zastava://{}", URL_SAFE_NO_PAD.encode(p.to_string()))
}

fn vless(octet: u8, name: &str) -> String {
    let uuid = format!("{octet:08}-1111-1111-1111-111111111111");
    format!("vless://{uuid}@185.10.10.{octet}:443?type=tcp&security=reality&pbk=PBK#{name}")
}

fn node(name: &str, octet: u8, exit: Option<&str>) -> ParsedProxyNode {
    let mut n = ParsedProxyNode::new(
        name,
        ProxyProtocol::Vless,
        format!("185.10.10.{octet}"),
        443,
    );
    n.exit_ip = exit.map(ToString::to_string);
    n
}

async fn imp(s: &AppState, rt: &TunnelRuntime, raw: String) -> ImportedTunnelProfileDto {
    import_tunnel_profile_core(raw, s, rt).await.unwrap()
}

fn legacy_route(id: &str, ip: &str, sub_url: Option<&str>) -> Route {
    serde_json::from_value(json!({
        "id": id, "label": id, "country": "SE", "exit_ip": ip, "sub_url": sub_url,
        "entries": [{"proto": "https", "host": ip, "port": 443, "username": "u", "password": "ULTRA_SECRET_PASS_999"}],
        "raw_key": format!("https://u:ULTRA_SECRET_PASS_999@{ip}:443")
    })).unwrap()
}

fn crule(id: &str, rt: RoutingRuleType, pat: &str, act: RoutingRuleAction) -> CustomRoutingRule {
    CustomRoutingRule {
        id: id.into(),
        enabled: true,
        rule_type: rt,
        pattern: pat.into(),
        action: act,
        remark: None,
    }
}

fn green_report(ip: &str) -> RiskReport {
    let ok = serde_json::to_value(CheckResult::ok("IP_TYPE", "Residential")).unwrap();
    let tel = NetworkTelemetry {
        ip: ip.into(),
        country_code: "NL".into(),
        hostname: None,
        asn: Some(20473),
        org: Some("Choopa".into()),
        isp: Some("Choopa".into()),
        timezone: Some("Europe/Amsterdam".into()),
        resolved_at: current_timestamp(),
    };
    serde_json::from_value(json!({
        "provider": "anthropic", "overall_status": "green", "trust_score": 96, "telemetry": tel,
        "geo_result": ok, "pinning_result": ok, "travel_result": ok, "dnsbl_result": ok,
        "dnsbl_clean_count": "4/4", "asn_result": ok, "ipv6_result": ok, "timezone_result": ok,
        "checks": [ok], "applicable_count": 8, "effective_passed_count": 14, "effective_total_count": 14
    })).unwrap()
}

fn compile_rules(nodes: &[ParsedProxyNode], opts: &MihomoCompileOptions) -> (Value, Vec<String>) {
    let c = compile_mihomo(nodes, opts);
    let r = c.value["rules"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|v| v.as_str().map(String::from))
        .collect();
    (c.value, r)
}

#[tokio::test]
async fn scenario1_multi_subscription_library_migration_and_deterministic_merge() {
    let _lock = RC2_GLOBAL_LOCK.lock().await;
    let _guard = MixedPortGuard;

    let mig_dir = tempdir().unwrap();
    let legacy = PersistedTunnelProfile {
        id: "legacy-v4".into(),
        name: "Legacy v4".into(),
        nodes: vec![node("Legacy-NL", 1, None)],
        source_url: Some("https://legacy.example/list".into()),
    };
    save_active_profile(mig_dir.path(), &legacy).unwrap();
    assert!(active_profile_path(mig_dir.path()).is_file());
    assert!(!profiles_library_path(mig_dir.path()).exists());
    let mig = load_profiles_library(mig_dir.path()).unwrap();
    assert!(profiles_library_path(mig_dir.path()).is_file());
    assert_eq!(mig.profiles.len(), 1);
    assert_eq!(mig.profiles[0].id, "legacy-v4");
    assert_eq!(mig.profiles[0].nodes[0].name, "Legacy-NL");
    assert_eq!(
        mig.profiles[0].source_url.as_deref(),
        Some("https://legacy.example/list")
    );

    let dir = tempdir().unwrap();
    let state = AppState::new_in_memory();
    let rt = rt_in(dir.path());
    let raw_a = format!(
        "{}\n{}\n{}",
        sub_uri("sub-a", "185.10.10.10"),
        vless(11, "DE-Frankfurt"),
        vless(12, "NL-Amsterdam")
    );
    let imp_a = imp(&state, &rt, raw_a).await;
    assert_eq!(imp_a.node_count, 3);
    let imp_b = imp(&state, &rt, vless(20, "Standalone-B")).await;
    let raw_c = format!(
        "{}\n{}",
        sub_uri("sub-c", "185.10.10.30"),
        vless(31, "DE-Frankfurt")
    );
    let imp_c = imp(&state, &rt, raw_c).await;
    assert_eq!(imp_c.node_count, 2);
    let st3 = get_tunnel_status_core(&state, None, &rt).await.unwrap();
    assert_eq!((st3.profiles.len(), st3.node_count), (3, 6));

    // Re-import Sub A with same source_url -> updates A in-place, preserves B & C
    let raw_a2 = format!(
        "{}\n{}\n{}",
        sub_uri("sub-a", "185.10.10.40"),
        vless(41, "DE-Frankfurt"),
        vless(42, "FI-Helsinki")
    );
    let reimp_a = imp(&state, &rt, raw_a2).await;
    assert_eq!(reimp_a.id, imp_a.id);
    let st_re = get_tunnel_status_core(&state, None, &rt).await.unwrap();
    assert_eq!(st_re.profiles.len(), 3);
    assert!(st_re.profiles.iter().any(|p| p.id == imp_b.id));
    assert!(st_re.profiles.iter().any(|p| p.id == imp_c.id));

    // Delete B -> A & C intact; merged mihomo config disambiguates duplicate names
    let del = delete_tunnel_profile_core(&imp_b.id, &state, None, &rt)
        .await
        .unwrap();
    assert_eq!((del.profiles.len(), del.node_count), (2, 5));
    let cfg = build_tunnel_config(&state, None, &rt).await;
    let opts = MihomoCompileOptions {
        selected_node: cfg.selected_node.clone(),
        ..Default::default()
    };
    let names = compile_mihomo(&cfg.nodes, &opts).proxy_names;
    assert_eq!(names.len(), 5);
    for exp in ["FI-Helsinki", "DE-Frankfurt", "DE-Frankfurt · sub-c"] {
        assert!(names.contains(&exp.to_string()), "missing {exp}");
    }
}

#[tokio::test]
async fn scenario2_strict_pinning_vless_none_exit_ip_and_decision_a2() {
    let _lock = RC2_GLOBAL_LOCK.lock().await;
    let _guard = MixedPortGuard;

    let dir = tempdir().unwrap();
    let state = AppState::new_in_memory();
    let rt = rt_in(dir.path());
    state.set_strict_pinning_enabled(true).await.unwrap();
    state
        .set_pinned_ip_for("anthropic", Some("70.34.208.239".into()))
        .await
        .unwrap();
    let hist = IpHistoryEntry::new("70.34.208.239", "SE", None, 100);
    state
        .record_ip_history("anthropic::direct", hist)
        .await
        .unwrap();
    imp(
        &state,
        &rt,
        format!("{}\n{}", vless(1, "zVIP"), vless(2, "Backup")),
    )
    .await;
    state.write().await.v50.selected_tunnel_node = Some("zVIP".into());

    // 1. allow_repin=false -> STRICT_PIN_CONFLICT:<json> (never raw English fail-closed guard)
    let err = start_tunnel_core_with_repin(&state, None, &rt, false)
        .await
        .unwrap_err();
    assert!(!err.contains("fail-closed guard active"));
    let parsed: Value =
        serde_json::from_str(err.strip_prefix("STRICT_PIN_CONFLICT:").unwrap()).unwrap();
    assert_eq!(parsed["pinned_ip"], "70.34.208.239");
    assert_eq!(parsed["target_name"], "zVIP");

    // 2. allow_repin=true -> clears stale pin; Manual ZASTAVA_PROXY restricts to primary when pinned
    let started = start_tunnel_core_with_repin(&state, None, &rt, true)
        .await
        .unwrap();
    assert_eq!(started.state, "running");
    assert_eq!(state.get_data().await.pinned_ips.get("anthropic"), None);
    let mut cfg = build_tunnel_config(&state, None, &rt).await;
    let empty = BTreeMap::new();
    let repinned = build_failover_chain_for_config(&cfg, &empty, ProAccessStatus::Free);
    assert_eq!(
        repinned.ordered_proxy_names.first().map(String::as_str),
        Some("zVIP")
    );
    assert_eq!(
        build_failover_proxy_group_json(&repinned)["type"],
        json!("select")
    );
    let pro = ProAccessStatus::ProActive {
        plan: ProPlan::Pro,
        expires_at: u64::MAX,
    };
    let mut auto_unpinned_cfg = cfg.clone();
    auto_unpinned_cfg.failover_policy = FailoverPolicy::AutoFallback;
    auto_unpinned_cfg.is_pro_allowed = true;
    let auto_unpinned = build_failover_chain_for_config(&auto_unpinned_cfg, &empty, pro);
    assert!(!auto_unpinned.strict_pinning_blocked);
    assert!(!auto_unpinned.enabled);
    assert_eq!(auto_unpinned.ordered_proxy_names, vec!["zVIP".to_string()]);
    assert_eq!(
        build_failover_proxy_group_json(&auto_unpinned)["type"],
        json!("select")
    );

    cfg.pinned_ip = Some("198.51.100.10".into());
    let pinned_manual = build_failover_chain_for_config(&cfg, &empty, ProAccessStatus::Free);
    assert_eq!(pinned_manual.ordered_proxy_names, vec!["zVIP".to_string()]);
    assert_eq!(
        build_failover_proxy_group_json(&pinned_manual)["proxies"],
        json!(["zVIP"])
    );

    // 3. AutoFallback + strict_pinning_enabled + known pinned_ip excludes mismatched/unknown backups
    let mut match_n = node("FI-Match", 3, Some("198.51.100.10"));
    match_n.transport = TransportKind::Xhttp;
    let mut unk_n = node("DE-Unk", 5, None);
    unk_n.security = SecurityKind::Reality;
    let bad_n = node("US-Bad", 4, Some("203.0.113.99"));
    let auto_cfg = TunnelConfig {
        nodes: vec![node("zVIP", 1, None), match_n, bad_n, unk_n],
        failover_policy: FailoverPolicy::AutoFallback,
        is_pro_allowed: true,
        strict_pinning_enabled: true,
        pinned_ip: Some("198.51.100.10".into()),
        selected_node: Some("zVIP".into()),
        ..TunnelConfig::default()
    };
    let auto_plan = build_failover_chain_for_config(&auto_cfg, &empty, pro);
    assert!(!auto_plan.strict_pinning_blocked);
    assert_eq!(
        auto_plan.ordered_proxy_names,
        vec!["zVIP".to_string(), "FI-Match".to_string()]
    );
}

#[tokio::test]
async fn scenario3_dual_routing_precedence_with_active_mixed_port_and_clean_room() {
    let _lock = RC2_GLOBAL_LOCK.lock().await;
    let _guard = MixedPortGuard;

    let mut d = AppStateData {
        routes: vec![
            legacy_route("zst_sweden", "70.34.208.239", None),
            legacy_route("r_clean_room", "198.51.100.55", None),
        ],
        default_route_id: Some("zst_sweden".into()),
        ..Default::default()
    };
    d.v50
        .provider_tunnel_nodes
        .insert("anthropic".into(), "zVIP".into());
    d.provider_routes
        .insert("openai".into(), "zst_sweden".into());
    let rid = |st: &AppStateData, p| select_route_id(st, p);

    set_active_mixed_port(Some(18080));
    assert_eq!((rid(&d, "anthropic"), rid(&d, "gemini")), (None, None));
    assert_eq!(select_route(&d, "anthropic"), RouteSelection::Direct);
    assert_eq!(select_route(&d, "gemini"), RouteSelection::Direct);
    assert_eq!(rid(&d, "openai").as_deref(), Some("zst_sweden"));

    d.profile_route_id = Some("r_clean_room".into());
    assert_eq!(rid(&d, "anthropic").as_deref(), Some("r_clean_room"));
    d.profile_route_id = None;

    set_active_mixed_port(None);
    assert_eq!(rid(&d, "anthropic").as_deref(), Some("zst_sweden"));
    assert_eq!(rid(&d, "gemini").as_deref(), Some("zst_sweden"));
}

#[test]
fn scenario4_tray_popover_blur_grace_windows() {
    assert!(!should_ignore_popover_blur(1_000, 0, 0));
    assert!(should_ignore_popover_blur(1_499, 1_000, 0));
    assert!(!should_ignore_popover_blur(1_500, 1_000, 0));
    assert!(should_ignore_popover_blur(2_299, 1_000, 2_000));
    assert!(!should_ignore_popover_blur(2_300, 1_000, 2_000));
}

#[test]
fn scenario5_advanced_routing_rules_precedence_injection_and_geodb_guard() {
    use RoutingRuleAction as A;
    use RoutingRuleType as T;
    let custom_rules: Vec<CustomRoutingRule> = [
        ("c1", T::DomainSuffix, "claude.ai", A::Direct),
        ("c2", T::Domain, "exact.example.org", A::Proxy),
        ("c3", T::DomainKeyword, "tracker", A::Reject),
        ("c4", T::IpCidr, "203.0.113.0/24", A::Direct),
        ("c5", T::IpCidr, "2001:db8::/32", A::Proxy),
        ("c6", T::ProcessName, "CustomApp.exe", A::Proxy),
        ("c7", T::GeoSite, "youtube", A::Proxy),
        ("c8", T::GeoIp, "RU", A::Direct),
    ]
    .into_iter()
    .map(|(id, rt, pat, act)| crule(id, rt, pat, act))
    .collect();
    for r in &custom_rules {
        assert!(validate_custom_rule(r).is_ok());
    }
    for bad in [
        "evil.com,DIRECT",
        "evil.com\nMATCH,DIRECT",
        "evil.com\r\n",
        "a:b",
    ] {
        assert!(validate_custom_rule(&crule("bad", T::DomainSuffix, bad, A::Direct)).is_err());
    }

    let geo_dir = tempdir().unwrap();
    let nodes = vec![node("NL-1", 1, None)];
    let presets = RoutingPresets {
        ru_direct: true,
        social_proxy: true,
        ads_reject: true,
        lan_direct: true,
    };
    let opts = MihomoCompileOptions {
        routing_rules: TunnelRoutingConfig {
            presets,
            custom_rules,
            ..Default::default()
        },
        geo_dir: Some(geo_dir.path().to_path_buf()),
        ..Default::default()
    };

    let (val0, r0) = compile_rules(&nodes, &opts);
    assert!(val0.get("geodata-mode").is_none());
    assert!(
        !r0.iter()
            .any(|r| r.starts_with("GEOSITE,") || r.starts_with("GEOIP,"))
    );
    let idxs: Vec<usize> = [
        "IP-CIDR,127.0.0.0/8,DIRECT,no-resolve",
        "DOMAIN-SUFFIX,ingest.sentry.io,REJECT",
        "DOMAIN-SUFFIX,claude.ai,ZASTAVA_ANTHROPIC",
        "DOMAIN-SUFFIX,claude.ai,DIRECT",
        "DOMAIN,exact.example.org,ZASTAVA_PROXY",
        "DOMAIN-SUFFIX,sberbank.ru,DIRECT",
        "MATCH,DIRECT",
    ]
    .iter()
    .map(|s| r0.iter().position(|r| r == s).unwrap())
    .collect();
    assert!(idxs.windows(2).all(|w| w[0] < w[1]));
    assert!(
        r0.iter()
            .any(|r| r == "IP-CIDR6,2001:db8::/32,ZASTAVA_PROXY,no-resolve")
    );
    assert!(
        r0.iter()
            .any(|r| r == "PROCESS-NAME,CustomApp.exe,ZASTAVA_PROXY")
    );

    let valid_len = (MIN_GEO_DB_BYTES as usize) + 64;
    fs::write(
        geo_dir.path().join(GEOSITE_FILE_NAME),
        vec![b'G'; valid_len],
    )
    .unwrap();
    fs::write(geo_dir.path().join(GEOIP_FILE_NAME), vec![b'I'; valid_len]).unwrap();
    let (val1, r1) = compile_rules(&nodes, &opts);
    assert_eq!(val1["geodata-mode"], json!(true));
    assert_eq!(val1["geodata-loader"], json!("memconservative"));
    for exp in [
        "GEOSITE,youtube,ZASTAVA_PROXY",
        "GEOIP,RU,DIRECT,no-resolve",
        "GEOSITE,category-ru,DIRECT",
        "GEOSITE,category-ads-all,REJECT",
    ] {
        assert!(r1.iter().any(|r| r == exp));
    }
}

#[tokio::test]
async fn scenario6_diagnostics_bundle_completeness_and_secret_redaction() {
    let _lock = RC2_GLOBAL_LOCK.lock().await;
    let _guard = MixedPortGuard;
    zastava_lib::sysproxy::force_os_dry_run();

    let state = AppState::new_in_memory();
    let secret_sub = "https://sub.secret.example/list?token=RAW_TOKEN_SECRET_123";
    {
        let mut w = state.write().await;
        w.strict_pinning_enabled = true;
        w.pinned_ips
            .insert("anthropic".into(), "185.10.10.42".into());
        w.v50.tunnel_profile_id = Some("tun-rc2".into());
        w.v50.selected_tunnel_node = Some("zVIP-NL".into());
        w.v50
            .provider_tunnel_nodes
            .insert("anthropic".into(), "zVIP-NL".into());
        w.routes
            .push(legacy_route("r-sec", "185.10.10.42", Some(secret_sub)));
    }
    zastava_lib::diagnostics::record(
        "tunnel:start",
        &format!("mode=SmartAiTunnel source={secret_sub}"),
    );

    let mut reports = HashMap::new();
    reports.insert("anthropic".into(), Ok(green_report("185.10.10.42")));

    let b = collect_diagnostic_bundle_with_reports(&state, 8899, &reports)
        .await
        .unwrap();
    assert_eq!(b.v50_summary.tunnel_profile_id.as_deref(), Some("tun-rc2"));
    assert_eq!(
        b.v50_summary.selected_tunnel_node.as_deref(),
        Some("zVIP-NL")
    );
    assert_eq!(b.audit_reports["anthropic"].trust_score, Some(96));
    assert_eq!(b.pinned_ips["anthropic"], "xxx.xxx.xxx.xxx");
    assert!(
        b.recent_diagnostics
            .iter()
            .any(|l| l.contains("tunnel:start"))
    );

    let json = serde_json::to_string(&b).unwrap();
    for secret in [
        "https://sub.secret.example",
        "RAW_TOKEN_SECRET_123",
        "ULTRA_SECRET_PASS_999",
        "185.10.10.42",
    ] {
        assert!(!json.contains(secret), "DiagnosticBundle leaked '{secret}'");
    }
}
