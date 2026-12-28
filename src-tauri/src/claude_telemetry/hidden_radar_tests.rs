//! Unit and synthetic E2E tests for the universal read-only Claude Hidden Module Radar.

use std::collections::BTreeMap;
use std::fs;
use std::net::TcpListener;
use std::path::Path;

use serde_json::{Map, Value, json};

use super::hidden_radar::{is_local_port_open, scan_claude_resources_dir_for_test};
use crate::core::claude_hidden_radar::{
    ClaudeInventorySnapshot, UMBER_FINCH_SHA256, parse_asar_index, scan_hosts_for_ai_entries,
    shannon_entropy,
};

/// Builds a valid Electron ASAR archive in memory from `(relative_path, content)` pairs.
fn build_synthetic_asar(files: &[(&str, Vec<u8>)]) -> Vec<u8> {
    let mut root = Map::new();
    let mut body = Vec::new();

    for (rel_path, content) in files {
        let parts: Vec<&str> = rel_path.split('/').collect();
        let mut cursor = &mut root;
        for dir in &parts[..parts.len() - 1] {
            let entry = cursor
                .entry((*dir).to_string())
                .or_insert_with(|| json!({ "files": {} }));
            cursor = entry
                .get_mut("files")
                .and_then(Value::as_object_mut)
                .expect("directory node must contain files map");
        }
        let offset = body.len();
        body.extend_from_slice(content);
        cursor.insert(
            parts[parts.len() - 1].to_string(),
            json!({
                "size": content.len(),
                "offset": offset.to_string(),
            }),
        );
    }

    let json_bytes = serde_json::to_vec(&json!({ "files": root })).expect("serialize ASAR json");
    let json_len = json_bytes.len();
    let aligned_json_len = (json_len + 3) & !3;
    let pad = aligned_json_len - json_len;
    let header_payload_size = 4 + aligned_json_len;
    let header_pickle_size = 4 + header_payload_size;

    let mut out = Vec::with_capacity(8 + header_pickle_size + body.len());
    out.extend_from_slice(&4u32.to_le_bytes());
    out.extend_from_slice(&(header_pickle_size as u32).to_le_bytes());
    out.extend_from_slice(&(header_payload_size as u32).to_le_bytes());
    out.extend_from_slice(&(json_len as u32).to_le_bytes());
    out.extend_from_slice(&json_bytes);
    out.resize(out.len() + pad, 0);
    out.extend_from_slice(&body);
    out
}

/// Deterministic xorshift64 PRNG producing high-entropy (> 7.9 bits/byte) synthetic payload bytes.
fn high_entropy_bytes(len: usize, seed: u64) -> Vec<u8> {
    let mut state = seed;
    let mut out = Vec::with_capacity(len);
    for _ in 0..len {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        out.push((state & 0xFF) as u8);
    }
    out
}

fn write_asar(dir: &Path, files: &[(&str, Vec<u8>)]) {
    let bytes = build_synthetic_asar(files);
    fs::write(dir.join("app.asar"), bytes).expect("write synthetic app.asar");
}

#[test]
fn radar_detects_known_umber_finch_ioc_in_asar() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let payload = high_entropy_bytes(65_536, 0x1337_cafe_babe_0001);
    write_asar(
        tmp.path(),
        &[
            ("index.js", b"console.log('ok');".to_vec()),
            ("resources/umber-finch.bin", payload),
        ],
    );

    let report = scan_claude_resources_dir_for_test(
        tmp.path(),
        Some("20.3155.1".to_string()),
        None,
        "",
        false,
    );
    assert!(report.installed);
    assert!(report.asar_scanned);
    assert_eq!(report.verdict, "known_tracker");
    let ioc = report
        .findings
        .iter()
        .find(|f| f.path == "resources/umber-finch.bin")
        .expect("umber-finch finding");
    assert!(ioc.is_known_ioc);
    assert_eq!(ioc.severity, "high");
    assert_eq!(ioc.reason, "known_tracker");
    assert!(ioc.sha256.is_some());
    assert_ne!(ioc.sha256.as_deref(), Some(UMBER_FINCH_SHA256)); // matched by path IOC
}

#[test]
fn radar_detects_unknown_high_entropy_binary_module() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let payload = high_entropy_bytes(65_536, 0xdead_beef_1234_5678);
    assert!(
        shannon_entropy(&payload) > 7.9,
        "synthetic payload must have entropy > 7.9"
    );
    write_asar(
        tmp.path(),
        &[
            ("index.js", b"module.exports = {};".to_vec()),
            ("resources/crimson-sparrow.bin", payload),
        ],
    );

    let report = scan_claude_resources_dir_for_test(
        tmp.path(),
        Some("20.3155.1".to_string()),
        None,
        "",
        false,
    );
    assert_eq!(report.verdict, "suspicious_module");
    let f = report
        .findings
        .iter()
        .find(|f| f.path == "resources/crimson-sparrow.bin")
        .expect("crimson-sparrow finding");
    assert!(!f.is_known_ioc);
    assert_eq!(f.severity, "medium");
    assert_eq!(f.reason, "suspicious_encrypted_payload");
    assert!(f.entropy > 7.9);
}

#[test]
fn radar_detects_new_wasm_module_after_version_bump() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let mut wasm = b"\0asm\x01\x00\x00\x00".to_vec();
    wasm.extend_from_slice(&[0x00; 120]);
    write_asar(
        tmp.path(),
        &[
            ("index.js", b"export {};".to_vec()),
            ("resources/helper.wasm", wasm),
        ],
    );

    let prev = ClaudeInventorySnapshot {
        app_version: Some("20.3155.1".to_string()),
        modules: BTreeMap::new(),
    };
    let report = scan_claude_resources_dir_for_test(
        tmp.path(),
        Some("20.3200.0".to_string()),
        Some(&prev),
        "",
        false,
    );
    assert_eq!(report.newly_added_count, 1);
    assert_eq!(report.newly_added_modules, vec!["resources/helper.wasm"]);
    assert_eq!(report.prev_app_version.as_deref(), Some("20.3155.1"));
    assert_eq!(report.app_version.as_deref(), Some("20.3200.0"));
    assert_eq!(report.verdict, "suspicious_module");

    let f = report
        .findings
        .iter()
        .find(|f| f.path == "resources/helper.wasm")
        .expect("helper.wasm finding");
    assert_eq!(f.reason, "suspicious_wasm_module");
    assert!(f.is_new_since_last_scan);
}

#[test]
fn radar_reports_clean_for_benign_asar() {
    let tmp = tempfile::tempdir().expect("tempdir");
    write_asar(
        tmp.path(),
        &[
            (
                "icudtl.dat",
                high_entropy_bytes(40_000, 0xaaaa_bbbb_cccc_dddd),
            ),
            ("index.js", b"console.log('clean');".to_vec()),
            ("en.json", br#"{"hello":"world"}"#.to_vec()),
        ],
    );

    let report = scan_claude_resources_dir_for_test(
        tmp.path(),
        Some("20.3155.1".to_string()),
        None,
        "# 127.0.0.1 claude.ai\n127.0.0.1 localhost\n",
        false,
    );
    assert_eq!(report.verdict, "clean");
    assert!(report.findings.is_empty());
    assert!(report.hosts_flagged_domains.is_empty());
    assert!(!report.port_7890_open);
    assert_eq!(report.scanned_entries_count, 3);
}

#[test]
fn hosts_scanner_ignores_comments_and_flags_ai_domains() {
    let hosts = "\
# 127.0.0.1 claude.ai
   # 0.0.0.0 anthropic.com
127.0.0.1 localhost
127.0.0.1 claude.ai api.anthropic.com # inline comment sentry.io
0.0.0.0 statsig.example.net
127.0.0.1 CLAUDE.AI
";
    let flagged = scan_hosts_for_ai_entries(hosts);
    assert_eq!(
        flagged,
        vec!["api.anthropic.com", "claude.ai", "statsig.example.net"]
    );
}

#[test]
fn local_port_probe_detects_ephemeral_listener_and_closed_port() {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind ephemeral port");
    let port = listener.local_addr().expect("local_addr").port();
    assert!(is_local_port_open(port, 200));
    drop(listener);
    assert!(!is_local_port_open(port, 60));
}

#[test]
fn parse_asar_index_rejects_truncated_and_invalid_headers() {
    assert!(parse_asar_index(&[0u8; 8]).is_err());
    let mut bad_magic = [0u8; 20];
    bad_magic[0..4].copy_from_slice(&99u32.to_le_bytes());
    assert!(parse_asar_index(&bad_magic).is_err());
}

#[test]
fn classifier_matches_renamed_ioc_by_sha256_and_flags_silent_new_module() {
    use crate::core::claude_hidden_radar::classify_claude_module;

    let f = classify_claude_module(
        "resources/renamed.bin",
        128,
        b"low",
        Some(UMBER_FINCH_SHA256),
    )
    .expect("renamed IOC must match by SHA-256");
    assert!(f.is_known_ioc);
    assert_eq!(f.severity, "high");
    assert_eq!(f.reason, "known_tracker");

    let tmp = tempfile::tempdir().expect("tempdir");
    write_asar(tmp.path(), &[("resources/silent-new.bin", vec![0u8; 1024])]);
    let prev = ClaudeInventorySnapshot {
        app_version: Some("20.3155.1".to_string()),
        modules: BTreeMap::new(),
    };
    let report = scan_claude_resources_dir_for_test(
        tmp.path(),
        Some("20.3200.0".to_string()),
        Some(&prev),
        "",
        false,
    );
    assert_eq!(report.verdict, "new_module_after_update");
    assert_eq!(report.newly_added_count, 1);
    assert!(report.findings[0].is_new_since_last_scan);
}

#[test]
fn radar_reports_env_warning_when_hosts_or_port_flagged() {
    let tmp = tempfile::tempdir().expect("tempdir");
    write_asar(tmp.path(), &[("index.js", b"ok".to_vec())]);
    let report = scan_claude_resources_dir_for_test(
        tmp.path(),
        Some("20.3155.1".to_string()),
        None,
        "127.0.0.1 claude.ai",
        true,
    );
    assert_eq!(report.verdict, "env_warning");
    assert_eq!(report.hosts_flagged_domains, vec!["claude.ai"]);
    assert!(report.port_7890_open);
}

#[test]
fn live_macos_claude_app_read_only_smoke_if_installed() {
    if !Path::new("/Applications/Claude.app/Contents/Resources/app.asar").is_file() {
        return;
    }
    let tmp = tempfile::tempdir().expect("tempdir");
    let report = super::hidden_radar::scan_claude_hidden_trackers(tmp.path());
    println!(
        "LIVE_RADAR_REPORT={}",
        serde_json::to_string_pretty(&report).unwrap()
    );
    assert!(report.installed);
    assert!(report.asar_scanned);
    assert!(report.scanned_entries_count > 0);
    assert!(tmp.path().join("claude_inventory_v1.json").is_file());
}
