//! End-to-end tests for F1: State schema v5.0, universal key/subscription parser,
//! Outline `ss://?prefix=` loopback TCP forwarder, and injection-proof `mihomo` compiler.

use std::collections::{BTreeMap, HashMap, HashSet};

use base64::Engine;
use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

use zastava_lib::core::pro_token::{ProAccessStatus, ProPlan};
use zastava_lib::routing::DIRECT_ROUTE_ID;
use zastava_lib::state::{
    AppStateData, CoreTunnelMode, CoreTunnelTransportMode, FailoverPolicy, V50State,
};
use zastava_lib::tunnel::{
    CompileInputs, MihomoCompileOptions, OutlinePrefixForwarder, ProxyProtocol, SecurityKind,
    TransportKind, TunnelParseError, build_failover_chain, compile_mihomo, parse_profile,
    validate_public_subscription_url,
};

#[test]
fn v50_state_schema_defaults_compat_and_redaction() {
    let legacy_json = r#"{"schema_version":3,"strict_pinning_enabled":true}"#;
    let mut state: AppStateData = serde_json::from_str(legacy_json).expect("legacy state parses");
    assert_eq!(state.v50, V50State::default());
    assert_eq!(state.v50.tunnel_mode, CoreTunnelMode::SmartAiTunnel);
    assert_eq!(state.v50.transport_mode, CoreTunnelTransportMode::Auto);
    assert_eq!(state.v50.failover_policy, FailoverPolicy::Manual);
    assert!(!state.v50.xray_fallback_enabled);

    state.v50.tunnel_mode = CoreTunnelMode::FullVpnExceptRu;
    state.v50.transport_mode = CoreTunnelTransportMode::PacCompat;
    state.v50.failover_policy = FailoverPolicy::AutoFallback;
    state.v50.tunnel_profile_id = Some("prof-1".to_string());
    state.v50.last_sidecar_sha256 = Some("deadbeef".to_string());
    state.v50.xray_fallback_enabled = true;

    let roundtrip: AppStateData =
        serde_json::from_str(&serde_json::to_string(&state).unwrap()).unwrap();
    assert_eq!(roundtrip.v50, state.v50);
    let redacted = state.redacted_for_ui();
    assert_eq!(redacted.v50.tunnel_profile_id.as_deref(), Some("prof-1"));
}

#[test]
fn parses_zastava_vless_reality_xhttp_vmess_trojan_ss_hy2_tuic() {
    let zkey_json = r#"{"v":2,"id":"z-nl-1","label":"NL Gate","entry":[{"proto":"https","host":"185.10.10.2","port":443,"username":"u1","password":"super-secret-zastava-pw","sni":"edge.example.net"}]}"#;
    let zkey = format!("zastava://{}", URL_SAFE_NO_PAD.encode(zkey_json.as_bytes()));

    let vless_reality = "vless://11111111-2222-3333-4444-555555555555@185.10.10.10:443?type=tcp&security=reality&pbk=REALITY_PUB_KEY_SECRET&sid=ab12cd34&spx=%2F&fp=chrome&flow=xtls-rprx-vision&sni=www.microsoft.com&fragment=10-20,10-30,tlshello#DE-Reality";
    let vless_xhttp = "vless://aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee@cdn.example.com:443?type=xhttp&mode=packet-up&path=%2Fxhttp-api&host=cdn.example.com&extra=%7B%22scMaxEachPostBytes%22%3A1000000%7D&security=tls&sni=cdn.example.com#FI-XHTTP";

    let vmess_obj = r#"{"v":"2","ps":"NL-VMess","add":"185.10.10.11","port":"443","id":"99999999-8888-7777-6666-555555555555","aid":0,"scy":"auto","net":"ws","host":"ws.example.com","path":"/ws","tls":"tls","sni":"ws.example.com"}"#;
    let vmess = format!("vmess://{}", STANDARD.encode(vmess_obj.as_bytes()));

    let trojan = "trojan://trojan-pass-987@185.10.10.12:443?type=grpc&serviceName=tunSvc&sni=tr.example.com&alpn=h2,http/1.1#SG-Trojan";
    let ss_userinfo = URL_SAFE_NO_PAD.encode("chacha20-ietf-poly1305:ss-secret-pass");
    let ss_outline =
        format!("ss://{ss_userinfo}@185.10.10.13:8388?prefix=%16%03%01%00%A8#Outline-NL");
    let ss_2022 = "ss://2022-blake3-aes-128-gcm:PSK1SECRET:PSK2SECRET@185.10.10.14:8443#SS2022";
    let hy2 = "hy2://hy2-secret-auth@185.10.10.15:443?obfs=salamander&obfs-password=salam-pw-99&sni=hy.example.com&upmbps=100&downmbps=200#HY2-Node";
    let tuic = "tuic://77777777-6666-5555-4444-333333333333:tuic-pw-555@185.10.10.16:8443?congestion_control=bbr&udp_relay_mode=native&alpn=h3&sni=tuic.example.com#TUIC-Node";

    let multi = [
        zkey,
        vless_reality.to_string(),
        vless_xhttp.to_string(),
        vmess,
        trojan.to_string(),
        ss_outline,
        ss_2022.to_string(),
        hy2.to_string(),
        tuic.to_string(),
    ]
    .join("\n");

    let prof = parse_profile(&multi).expect("multi-line list parses");
    assert_eq!(prof.nodes.len(), 9);
    assert_eq!(prof.nodes[0].protocol, ProxyProtocol::Zastava);
    assert_eq!(prof.nodes[1].protocol, ProxyProtocol::Vless);
    assert_eq!(prof.nodes[1].security, SecurityKind::Reality);
    assert_eq!(prof.nodes[1].flow.as_deref(), Some("xtls-rprx-vision"));
    assert_eq!(
        prof.nodes[1].fragment.as_deref(),
        Some("10-20,10-30,tlshello")
    );
    assert_eq!(
        prof.nodes[1].reality.as_ref().unwrap().public_key,
        "REALITY_PUB_KEY_SECRET"
    );
    assert_eq!(prof.nodes[2].transport, TransportKind::Xhttp);
    assert_eq!(
        prof.nodes[2].xhttp.as_ref().unwrap().mode.as_deref(),
        Some("packet-up")
    );
    assert_eq!(prof.nodes[3].protocol, ProxyProtocol::Vmess);
    assert_eq!(prof.nodes[3].transport, TransportKind::Ws);
    assert_eq!(prof.nodes[4].protocol, ProxyProtocol::Trojan);
    assert_eq!(prof.nodes[4].transport, TransportKind::Grpc);
    assert_eq!(prof.nodes[5].protocol, ProxyProtocol::Shadowsocks);
    assert_eq!(
        prof.nodes[5].outline_prefix.as_deref(),
        Some(&[0x16, 0x03, 0x01, 0x00, 0xA8][..])
    );
    assert_eq!(
        prof.nodes[6].method.as_deref(),
        Some("2022-blake3-aes-128-gcm")
    );
    assert_eq!(prof.nodes[7].protocol, ProxyProtocol::Hysteria2);
    assert_eq!(prof.nodes[7].obfs.as_deref(), Some("salamander"));
    assert_eq!(prof.nodes[7].up_mbps, Some(100));
    assert_eq!(prof.nodes[8].protocol, ProxyProtocol::Tuic);
    assert_eq!(prof.nodes[8].congestion_control.as_deref(), Some("bbr"));

    // Base64-wrapped subscription & happ://add/... unwrap
    let b64_sub = STANDARD.encode(multi.as_bytes());
    assert_eq!(parse_profile(&b64_sub).unwrap().nodes.len(), 9);
    let happ_open = format!("happ://add/{vless_reality}");
    assert_eq!(
        parse_profile(&happ_open).unwrap().nodes[0].name,
        "DE-Reality"
    );
}

#[test]
fn parses_amnezia_wg_conf_clash_yaml_and_singbox_json() {
    let awg_conf = r#"
[Interface]
PrivateKey = PRIV_KEY_SECRET_AWG_12345=
Address = 10.8.1.2/32
DNS = 1.1.1.1
MTU = 1280
Jc = 4
Jmin = 40
Jmax = 70
S1 = 15
S2 = 25
H1 = 111111111
H2 = 222222222
H3 = 333333333
H4 = 444444444
I1 = <b 0xc0000000><rc 16><t>
I2 = <c><t>
I3 = <r 32>
I4 = <b 0x0102>
I5 = <t>

[Peer]
PublicKey = PEER_PUB_KEY_AWG_67890=
PresharedKey = PSK_SECRET_AWG_555=
Endpoint = 185.10.10.20:51820
AllowedIPs = 0.0.0.0/0, ::/0
PersistentKeepalive = 25
"#;
    let awg_prof = parse_profile(awg_conf).expect("AWG conf parses");
    assert_eq!(awg_prof.nodes.len(), 1);
    let awg_node = &awg_prof.nodes[0];
    assert_eq!(awg_node.protocol, ProxyProtocol::AmneziaWg);
    let awg = awg_node.amnezia_wg.as_ref().unwrap();
    assert_eq!(awg.jc, Some(4));
    assert_eq!(awg.h4, Some(444_444_444));
    assert_eq!(awg.i1.as_deref(), Some("<b 0xc0000000><rc 16><t>"));
    assert_eq!(awg.i5.as_deref(), Some("<t>"));

    let clash_yaml = r#"
proxies:
  - name: "Clash-VLESS"
    type: vless
    server: 185.10.10.30
    port: 443
    uuid: clash-uuid-secret
    tls: true
    servername: cdn.example.org
    network: ws
    ws-opts:
      path: /ws
      headers:
        Host: cdn.example.org
rules:
  - IP-CIDR,192.168.0.0/16,DIRECT
  - MATCH,DIRECT
"#;
    let clash_prof = parse_profile(clash_yaml).expect("Clash YAML parses");
    assert_eq!(clash_prof.nodes[0].name, "Clash-VLESS");
    assert_eq!(clash_prof.nodes[0].transport, TransportKind::Ws);

    // Invalid CIDR or loopback host in Clash YAML must fail validation.
    let bad_clash = "proxies:\n  - name: Bad\n    type: vless\n    server: 127.0.0.1\n    port: 443\n    uuid: x\n";
    assert!(parse_profile(bad_clash).is_err());

    let singbox = r#"{
      "outbounds": [
        {"type": "direct", "tag": "direct"},
        {
          "type": "vless",
          "tag": "SB-Reality",
          "server": "185.10.10.40",
          "server_port": 443,
          "uuid": "sb-uuid-secret",
          "flow": "xtls-rprx-vision",
          "tls": {
            "enabled": true,
            "server_name": "apple.com",
            "utls": {"enabled": true, "fingerprint": "chrome"},
            "reality": {"enabled": true, "public_key": "SB_REALITY_PBK", "short_id": "12ab"}
          }
        }
      ]
    }"#;
    let sb_prof = parse_profile(singbox).expect("sing-box JSON parses");
    assert_eq!(sb_prof.nodes.len(), 1);
    assert_eq!(sb_prof.nodes[0].name, "SB-Reality");
    assert_eq!(sb_prof.nodes[0].security, SecurityKind::Reality);
}

#[test]
fn encrypted_happ_links_and_debug_redaction_and_sub_url_safety() {
    for sample in [
        "happ://crypto/ABCDEF123456",
        "HAPP://CRYPT5/secretpayload",
        "happ://crypt3/abc",
        "happ://crypt4/opaque",
        "happ://crypt123456",
        "happ://add/happ://crypt3/abc",
    ] {
        assert_eq!(
            parse_profile(sample),
            Err(TunnelParseError::ProprietaryEncryptedHapp),
            "expected ProprietaryEncryptedHapp for {sample}"
        );
    }

    let mut prof = parse_profile(
        "vless://MY_SUPER_SECRET_UUID@185.10.10.50:443?security=reality&pbk=SECRET_REALITY_PBK&sid=SECRET_SID#Node\nhy2://SECRET_HY2_PASS@185.10.10.51:443?obfs=salamander&obfs-password=SECRET_OBFS_PW#H2",
    )
    .unwrap();
    prof.source_url = Some("https://sub.example.com/api?token=TOP_SECRET_SUB_TOKEN".to_string());
    let dbg = format!("{prof:?}");
    for secret in [
        "MY_SUPER_SECRET_UUID",
        "SECRET_REALITY_PBK",
        "SECRET_SID",
        "SECRET_HY2_PASS",
        "SECRET_OBFS_PW",
        "TOP_SECRET_SUB_TOKEN",
    ] {
        assert!(!dbg.contains(secret), "Debug leaked secret: {secret}");
    }

    // zastava:// v2 key sub_url token must be redacted in Route::Debug as well
    let zkey_sub_json = r#"{"v":2,"id":"z-sub-1","label":"NL Sub","sub_url":"https://sub.example.com/key-meta/ZASTAVA_V2_SUB_TOKEN_999","entry":[{"proto":"https","host":"185.10.10.2","port":443,"username":"u1","password":"pw1"}]}"#;
    let zkey_sub = format!(
        "zastava://{}",
        URL_SAFE_NO_PAD.encode(zkey_sub_json.as_bytes())
    );
    let zprof = parse_profile(&zkey_sub).unwrap();
    let zdbg = format!("{zprof:?}");
    assert!(
        !zdbg.contains("ZASTAVA_V2_SUB_TOKEN_999"),
        "Route::Debug leaked zastava v2 sub_url token: {zdbg}"
    );

    assert!(validate_public_subscription_url("http://sub.example.com/sub").is_err());
    assert!(validate_public_subscription_url("https://127.0.0.1/sub").is_err());
    assert!(validate_public_subscription_url("https://127.1/sub").is_err());
    assert!(validate_public_subscription_url("https://0x7f.1/sub").is_err());
    assert!(validate_public_subscription_url("https://0177.0.0.1/sub").is_err());
    assert!(validate_public_subscription_url("https://2130706433/sub").is_err());
    assert!(validate_public_subscription_url("https://127.1.example.com/sub").is_err());
    assert!(validate_public_subscription_url("https://0x7f.1.example.com/sub").is_err());
    assert!(validate_public_subscription_url("https://10.0.0.5/sub").is_err());
    assert!(validate_public_subscription_url("https://169.254.169.254/latest").is_err());
    assert!(validate_public_subscription_url("https://user:pass@sub.example.com/sub").is_err());
    assert!(validate_public_subscription_url("https://sub.example.com/sub?t=abc").is_ok());

    assert!(parse_profile("vless://11111111-2222-3333-4444-555555555555@127.1:443#bad").is_err());
    assert!(parse_profile("vless://11111111-2222-3333-4444-555555555555@0x7f.1:443#bad").is_err());
}

#[tokio::test]
async fn outline_prefix_forwarder_prepends_exact_bytes_on_loopback() {
    let upstream_listener = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
    let upstream_addr = upstream_listener.local_addr().unwrap();

    let server_task = tokio::spawn(async move {
        let (mut sock, _) = upstream_listener.accept().await.unwrap();
        let mut buf = [0u8; 64];
        let mut total = 0usize;
        while total < 17 {
            let n = sock.read(&mut buf[total..]).await.unwrap();
            if n == 0 {
                break;
            }
            total += n;
        }
        sock.write_all(b"ACK").await.unwrap();
        buf[..total].to_vec()
    });

    let prefix = vec![0x16, 0x03, 0x01, 0x00, 0xA8];
    let forwarder = OutlinePrefixForwarder::start(upstream_addr, prefix.clone())
        .await
        .expect("start loopback forwarder");

    let mut client = tokio::net::TcpStream::connect(forwarder.local_addr())
        .await
        .unwrap();
    client.write_all(b"HELLO_SS_123").await.unwrap();
    let mut reply = [0u8; 3];
    client.read_exact(&mut reply).await.unwrap();
    assert_eq!(&reply, b"ACK");

    let received = server_task.await.unwrap();
    let mut expected = prefix;
    expected.extend_from_slice(b"HELLO_SS_123");
    assert_eq!(received, expected);

    forwarder.shutdown().await;
}

#[test]
fn mihomo_compiler_prevents_yaml_injection_and_rewrites_outline_and_modes() {
    let malicious_name = "evil\nrules:\n  - MATCH,DIRECT\n# 'quoted' \"double\" : injected";
    let mut prof = parse_profile(
        "ss://Y2hhY2hhMjAtaWV0Zi1wb2x5MTMwNTpwYXNz@185.10.10.60:8388?prefix=%16%03%01#safe",
    )
    .unwrap();
    prof.nodes[0].name = malicious_name.to_string();

    let mut outline_loopbacks = BTreeMap::new();
    outline_loopbacks.insert(0, "127.0.0.1:45123".parse().unwrap());

    let opts = MihomoCompileOptions {
        mixed_port: 18080,
        controller_port: 19090,
        controller_secret: "ctrl-sec".to_string(),
        mode: CoreTunnelMode::FullVpnExceptRu,
        tun_enabled: true,
        tun_stack: "system".to_string(),
        failover_policy: FailoverPolicy::AutoFallback,
        outline_loopbacks,
        custom_ai_domains: vec![
            "perplexity.ai".to_string(),
            "evil.com,DIRECT\nMATCH,DIRECT".to_string(),
        ],
        ..Default::default()
    };

    let compiled = compile_mihomo(&prof.nodes, &opts);
    let parsed: serde_yaml_ng::Value =
        serde_yaml_ng::from_str(&compiled.yaml).expect("compiled config parses via serde_yaml_ng");
    let root = parsed.as_mapping().unwrap();

    // Only expected top-level keys exist (malicious name could not inject new keys).
    assert_eq!(root.len(), 17);
    let proxies = root["proxies"].as_sequence().unwrap();
    assert_eq!(proxies[0]["name"].as_str(), Some(malicious_name));
    assert_eq!(proxies[0]["server"].as_str(), Some("127.0.0.1"));
    assert_eq!(proxies[0]["port"].as_u64(), Some(45123));

    let rules: Vec<&str> = root["rules"]
        .as_sequence()
        .unwrap()
        .iter()
        .filter_map(|v| v.as_str())
        .collect();
    assert!(rules.iter().any(|r| r.contains("WindowsApps")));
    assert!(rules.contains(&"DOMAIN-SUFFIX,ru,DIRECT"));
    assert!(rules.contains(&"DOMAIN-SUFFIX,perplexity.ai,ZASTAVA_PROXY"));
    assert!(!rules.iter().any(|r| r.contains("evil.com")));
    assert_eq!(rules.last().copied(), Some("MATCH,ZASTAVA_PROXY"));

    let smart = compile_mihomo(
        &prof.nodes,
        &MihomoCompileOptions {
            mode: CoreTunnelMode::SmartAiTunnel,
            ..Default::default()
        },
    );
    let smart_val: serde_yaml_ng::Value = serde_yaml_ng::from_str(&smart.yaml).unwrap();
    let smart_rules = smart_val["rules"].as_sequence().unwrap();
    assert_eq!(smart_rules.last().unwrap().as_str(), Some("MATCH,DIRECT"));
}

#[test]
fn multi_entry_zastava_extracts_sub_url_pro_token_and_exit_ip_with_pinning() {
    let zjson = r#"{"v":2,"id":"z-multi-1","label":"Zastava Pro","exit_ip":"185.10.10.20","sub_url":"https://sub.example.com/sub/SECRET_SUB_TOK","pro_token":"ZST_PRO_SECRET_TOK","entry":[{"proto":"https","host":"185.10.10.2","port":443,"username":"u1","password":"p1","sni":"edge1.example.net"},{"proto":"socks5","host":"185.10.10.3","port":1080,"username":"u2","password":"p2"}]}"#;
    let zuri = format!("zastava://{}", URL_SAFE_NO_PAD.encode(zjson.as_bytes()));
    let prof = parse_profile(&zuri).expect("multi-entry zastava parses");
    assert_eq!(prof.nodes.len(), 2);
    assert_eq!(
        (prof.nodes[0].server.as_str(), prof.nodes[0].security),
        ("185.10.10.2", SecurityKind::Tls)
    );
    assert_eq!(
        (prof.nodes[1].server.as_str(), prof.nodes[1].security),
        ("185.10.10.3", SecurityKind::None)
    );
    assert_eq!(prof.nodes[0].exit_ip.as_deref(), Some("185.10.10.20"));
    assert_eq!(prof.nodes[1].exit_ip.as_deref(), Some("185.10.10.20"));
    assert_eq!(
        prof.sub_url.as_deref(),
        Some("https://sub.example.com/sub/SECRET_SUB_TOK")
    );
    assert_eq!(prof.pro_token.as_deref(), Some("ZST_PRO_SECRET_TOK"));
    let dbg = format!("{prof:?}");
    assert!(!dbg.contains("SECRET_SUB_TOK") && !dbg.contains("ZST_PRO_SECRET_TOK"));

    let compiled = compile_mihomo(&prof.nodes, &CompileInputs::default());
    let proxies = compiled.value["proxies"].as_array().unwrap();
    assert_eq!(
        (proxies[0]["type"].as_str(), proxies[0]["tls"].as_bool()),
        (Some("http"), Some(true))
    );
    assert_eq!(proxies[1]["type"], "socks5");

    let list = [
        "# exit_ip=185.10.10.20",
        "vless://11111111-2222-3333-4444-555555555555@185.10.10.10:443?security=reality&pbk=PBK#N1",
        "vless://11111111-2222-3333-4444-555555555555@185.10.10.11:443?security=reality&pbk=PBK&exit_ip=185.10.10.50#N2",
        "vless://11111111-2222-3333-4444-555555555555@185.10.10.12:443?security=reality&pbk=PBK&exit_ip=127.0.0.1#BadLoop",
        "# exit_ip=not-an-ip",
        "trojan://pass123@185.10.10.13:443?exit_ip=10.0.0.5#BadPriv",
    ].join("\n");
    let p_exit = parse_profile(&list).unwrap();
    assert_eq!(p_exit.nodes[0].exit_ip.as_deref(), Some("185.10.10.20"));
    assert_eq!(p_exit.nodes[1].exit_ip.as_deref(), Some("185.10.10.50"));
    assert_eq!(
        (&p_exit.nodes[2].exit_ip, &p_exit.nodes[3].exit_ip),
        (&None, &None)
    );

    let pro = ProAccessStatus::ProActive {
        plan: ProPlan::Pro,
        expires_at: u64::MAX,
    };
    let pinned = build_failover_chain(
        &p_exit.nodes,
        pro,
        FailoverPolicy::AutoFallback,
        true,
        Some("185.10.10.20"),
    );
    assert!(pinned.ordered_proxy_names.contains(&"N1".to_string()));
    assert!(!pinned.ordered_proxy_names.contains(&"N2".to_string()));
}

#[test]
fn mihomo_compiler_emits_fragment_process_toggles_provider_groups_and_tun() {
    let prof = parse_profile(
        "vless://11111111-2222-3333-4444-555555555555@185.10.10.10:443?type=tcp&security=reality&pbk=PBK&fragment=10-20,10-30,tlshello#FragNode\ntrojan://pw@185.10.10.11:443#DirectNode",
    ).unwrap();
    let provider_routes = HashMap::from([
        ("anthropic".to_string(), "FragNode".to_string()),
        ("openai".to_string(), DIRECT_ROUTE_ID.to_string()),
    ]);
    let disabled_providers = HashSet::from(["gemini".to_string()]);

    let mut inputs = CompileInputs {
        tun_enabled: true,
        creator_preset_enabled: true,
        proxy_github_oauth: true,
        proxy_x_oauth: true,
        proxy_perplexity: true,
        provider_routes,
        disabled_providers,
        ..Default::default()
    };
    let out = compile_mihomo(&prof.nodes, &inputs);
    let frag = &out.value["proxies"][0]["tls-fragment"];
    assert_eq!(
        (
            frag["enable"].as_bool(),
            frag["packets"].as_str(),
            frag["length"].as_str(),
            frag["interval"].as_str()
        ),
        (Some(true), Some("tlshello"), Some("10-20"), Some("10-30"))
    );

    let rules: Vec<&str> = out.value["rules"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|v| v.as_str())
        .collect();
    for needle in [
        "Codex.exe",
        "WindowsApps",
        "ChatGPT",
        "Claude",
        "language_server",
        "Cursor",
        "Windsurf",
        "JetBrains",
        "DOMAIN-SUFFIX,midjourney.com,ZASTAVA_PROXY",
        "DOMAIN-SUFFIX,higgsfield.ai,ZASTAVA_PROXY",
        "DOMAIN-SUFFIX,suno.com,ZASTAVA_PROXY",
        "DOMAIN-SUFFIX,runwayml.com,ZASTAVA_PROXY",
        "DOMAIN-SUFFIX,klingai.com,ZASTAVA_PROXY",
        "DOMAIN-SUFFIX,github.com,ZASTAVA_PROXY",
        "DOMAIN-SUFFIX,x.com,ZASTAVA_PROXY",
        "DOMAIN-SUFFIX,perplexity.ai,ZASTAVA_PROXY",
    ] {
        assert!(
            rules.iter().any(|r| r.contains(needle)),
            "missing rule: {needle}"
        );
    }

    let groups = out.value["proxy-groups"].as_array().unwrap();
    let find_g = |n: &str| groups.iter().find(|g| g["name"] == n).unwrap();
    assert_eq!(find_g("ANTHROPIC")["proxies"][0], "FragNode");
    assert_eq!(
        find_g("OPENAI")["proxies"],
        serde_json::json!(["DIRECT", "ZASTAVA_PROXY", "FragNode", "DirectNode"])
    );
    assert_eq!(
        find_g("GEMINI")["proxies"],
        serde_json::json!(["DIRECT", "ZASTAVA_PROXY", "FragNode", "DirectNode"])
    );
    assert_eq!(find_g("ANTIGRAVITY")["proxies"][0], "ZASTAVA_PROXY");
    assert_eq!(
        find_g("ANTIGRAVITY")["proxies"]
            .as_array()
            .unwrap()
            .last()
            .unwrap(),
        "DIRECT"
    );

    let tun = &out.value["tun"];
    assert_eq!(
        (
            tun["enable"].as_bool(),
            tun["stack"].as_str(),
            tun["auto-route"].as_bool(),
            tun["auto-detect-interface"].as_bool(),
            tun["strict-route"].as_bool()
        ),
        (
            Some(true),
            Some("system"),
            Some(true),
            Some(true),
            Some(true)
        )
    );
    assert_eq!(tun["mtu"], 1400);
    assert_eq!(tun["endpoint-independent-nat"], true);
    assert_eq!(
        tun["dns-hijack"],
        serde_json::json!(["any:53", "tcp://any:53"])
    );
    let excludes: Vec<&str> = tun["route-exclude-address"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|v| v.as_str())
        .collect();
    for cidr in [
        "127.0.0.0/8",
        "10.0.0.0/8",
        "172.16.0.0/12",
        "192.168.0.0/16",
        "169.254.0.0/16",
        "::1/128",
        "fc00::/7",
        "fe80::/10",
    ] {
        assert!(excludes.contains(&cidr), "missing tun exclude cidr: {cidr}");
    }

    inputs.tun_enabled = false;
    inputs.creator_preset_enabled = false;
    inputs.proxy_github_oauth = false;
    inputs.proxy_x_oauth = false;
    inputs.proxy_perplexity = false;
    let off = compile_mihomo(&prof.nodes, &inputs);
    assert_eq!(off.value["tun"]["enable"], false);
    let off_rules: Vec<&str> = off.value["rules"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|v| v.as_str())
        .collect();
    assert!(
        !off_rules
            .iter()
            .any(|r| r.contains("midjourney.com") || r.contains("perplexity.ai"))
    );
}

#[test]
fn outline_tun_emits_direct_ip_bypass_before_match_and_free_group_is_select() {
    let outline_prof = parse_profile(
        "ss://Y2hhY2hhMjAtaWV0Zi1wb2x5MTMwNTpwYXNz@185.10.10.60:8388?prefix=%16%03%01#OutlineIP\nss://Y2hhY2hhMjAtaWV0Zi1wb2x5MTMwNTpwYXNz@outline.example.com:8388?prefix=%16%03%01#OutlineDomain",
    )
    .unwrap();

    let compiled = compile_mihomo(
        &outline_prof.nodes,
        &MihomoCompileOptions {
            mode: CoreTunnelMode::FullVpnExceptRu,
            tun_enabled: true,
            outline_loopbacks: BTreeMap::from([
                (0, "127.0.0.1:45100".parse().unwrap()),
                (1, "127.0.0.1:45101".parse().unwrap()),
            ]),
            outline_upstream_ips: vec![
                "198.51.100.42".parse().unwrap(),
                "2001:db8::42".parse().unwrap(),
            ],
            ..Default::default()
        },
    );
    let rules: Vec<&str> = compiled.value["rules"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|v| v.as_str())
        .collect();
    let match_pos = rules
        .iter()
        .position(|r| *r == "MATCH,ZASTAVA_PROXY")
        .expect("MATCH,ZASTAVA_PROXY missing");
    for expected in [
        "IP-CIDR,185.10.10.60/32,DIRECT,no-resolve",
        "IP-CIDR,198.51.100.42/32,DIRECT,no-resolve",
        "IP-CIDR6,2001:db8::42/128,DIRECT,no-resolve",
    ] {
        let pos = rules
            .iter()
            .position(|r| *r == expected)
            .unwrap_or_else(|| panic!("missing Outline bypass rule: {expected}"));
        assert!(pos < match_pos, "bypass rule {expected} must precede MATCH");
    }

    // Free user with AutoFallback policy still compiles ZASTAVA_PROXY as `select`
    let free_plan = build_failover_chain(
        &outline_prof.nodes,
        ProAccessStatus::Free,
        FailoverPolicy::AutoFallback,
        false,
        None,
    );
    assert!(!free_plan.enabled);
    assert_eq!(free_plan.group_type, "select");
    let free_group = zastava_lib::tunnel::build_failover_proxy_group_json(&free_plan);
    assert_eq!(free_group["type"], "select");
}

#[cfg(unix)]
#[tokio::test]
async fn free_user_sidecar_start_compiles_select_group_even_with_auto_fallback_policy() {
    use std::os::unix::fs::PermissionsExt;
    use zastava_lib::tunnel::{MihomoSidecarManager, TunnelBackend, TunnelConfig, sha256_file_hex};

    let dir = tempfile::tempdir().unwrap();
    let bin = dir.path().join("mihomo-stub");
    std::fs::write(&bin, "#!/bin/sh\nsleep 30\n").unwrap();
    let mut perms = std::fs::metadata(&bin).unwrap().permissions();
    perms.set_mode(0o755);
    std::fs::set_permissions(&bin, perms).unwrap();
    let sha = sha256_file_hex(&bin).unwrap();

    let rt_dir = dir.path().join("rt");
    let mgr = MihomoSidecarManager::new(bin, rt_dir.clone())
        .with_expected_sha256(sha)
        .with_readiness_check_for_test(false);
    let prof = parse_profile(
        "vless://11111111-2222-3333-4444-555555555555@185.10.10.1:443?type=tcp&security=reality&pbk=PBK#N1\ntrojan://pw@185.10.10.2:443#N2",
    )
    .unwrap();
    let cfg = TunnelConfig {
        nodes: prof.nodes,
        mixed_port: 49391,
        controller_port: 49392,
        controller_secret: "free-select-sec".to_string(),
        failover_policy: FailoverPolicy::AutoFallback,
        is_pro_allowed: false,
        ..TunnelConfig::default()
    };

    mgr.start(&cfg).await.unwrap();
    let runtime_json: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(rt_dir.join("mihomo-runtime.json")).unwrap())
            .unwrap();
    assert_eq!(runtime_json["proxy-groups"][0]["name"], "ZASTAVA_PROXY");
    assert_eq!(runtime_json["proxy-groups"][0]["type"], "select");
    mgr.stop().await.unwrap();
}
