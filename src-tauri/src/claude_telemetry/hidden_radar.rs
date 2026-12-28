//! Layer 2 read-only scanner for hidden/future Claude Desktop tracker modules.
//! Strictly read-only on Claude Desktop files, Zero-LOLBin, zero new crates.

use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, File};
use std::io::{Read, Seek, SeekFrom};
use std::net::{SocketAddr, TcpStream};
use std::path::{Path, PathBuf};
use std::time::Duration;

use serde::{Deserialize, Serialize};

use crate::core::claude_hidden_radar::{
    AsarFileEntry, ClaudeInventorySnapshot, HiddenModuleFinding, MAX_ASAR_HEADER_BYTES,
    classify_claude_module, diff_inventory, is_tracked_inventory_path, parse_asar_header_sizes,
    parse_asar_index, scan_hosts_for_ai_entries, sha256_hex,
};

pub const INVENTORY_SNAPSHOT_FILE: &str = "claude_inventory_v1.json";
const SAMPLE_BYTES_CAP: usize = 65_536;
const FULL_HASH_BYTES_CAP: u64 = 4 * 1024 * 1024;
const LOCAL_PROXY_PROBE_PORT: u16 = 7890;
const LOCAL_PROXY_PROBE_TIMEOUT_MS: u64 = 60;

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
pub struct ClaudeHiddenRadarReport {
    pub installed: bool,
    pub app_version: Option<String>,
    pub prev_app_version: Option<String>,
    pub resources_dir: Option<String>,
    pub asar_scanned: bool,
    pub scanned_entries_count: usize,
    pub tracked_modules_count: usize,
    pub findings: Vec<HiddenModuleFinding>,
    pub newly_added_modules: Vec<String>,
    pub newly_added_count: usize,
    pub hosts_flagged_domains: Vec<String>,
    pub port_7890_open: bool,
    pub verdict: String,
    pub scan_error: Option<String>,
}

/// Zero-LOLBin TCP loopback probe (`std::net::TcpStream::connect_timeout`).
pub fn is_local_port_open(port: u16, timeout_ms: u64) -> bool {
    let addr = SocketAddr::from(([127, 0, 0, 1], port));
    TcpStream::connect_timeout(&addr, Duration::from_millis(timeout_ms)).is_ok()
}

fn read_hosts_file() -> String {
    #[cfg(target_os = "windows")]
    let path = std::env::var_os("SystemRoot")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from(r"C:\Windows"))
        .join(r"System32\drivers\etc\hosts");
    #[cfg(not(target_os = "windows"))]
    let path = PathBuf::from("/etc/hosts");
    fs::read_to_string(path).unwrap_or_default()
}

#[cfg(target_os = "windows")]
fn parse_version_key(ver: &str) -> Vec<u64> {
    ver.split(['.', '-', '_'])
        .filter_map(|p| p.parse::<u64>().ok())
        .collect()
}

fn locate_claude_resources() -> Option<(PathBuf, Option<String>)> {
    #[cfg(target_os = "macos")]
    {
        let mut candidates = vec![PathBuf::from("/Applications/Claude.app/Contents/Resources")];
        if let Some(home) = std::env::var_os("HOME").map(PathBuf::from) {
            candidates.push(home.join("Applications/Claude.app/Contents/Resources"));
        }
        for dir in candidates {
            if dir.is_dir() {
                let version = dir
                    .parent()
                    .and_then(|p| fs::read_to_string(p.join("Info.plist")).ok())
                    .and_then(|xml| {
                        crate::core::claude_hidden_radar::extract_plist_short_version(&xml)
                    });
                return Some((dir, version));
            }
        }
        None
    }
    #[cfg(target_os = "windows")]
    {
        let root = std::env::var_os("LOCALAPPDATA")
            .map(PathBuf::from)?
            .join("AnthropicClaude");
        let mut best: Option<(Vec<u64>, PathBuf, String)> = None;
        for entry in fs::read_dir(root).ok()?.flatten() {
            let name = entry.file_name().to_string_lossy().into_owned();
            let Some(ver) = name.strip_prefix("app-") else {
                continue;
            };
            let res_dir = entry.path().join("resources");
            if !res_dir.is_dir() {
                continue;
            }
            let key = parse_version_key(ver);
            if best.as_ref().is_none_or(|(bk, _, _)| key > *bk) {
                best = Some((key, res_dir, ver.to_string()));
            }
        }
        best.map(|(_, path, ver)| (path, Some(ver)))
    }
    #[cfg(not(any(target_os = "macos", target_os = "windows")))]
    {
        None
    }
}

fn should_inspect_content(path: &str) -> bool {
    let l = path.to_ascii_lowercase();
    l.contains("umber-finch")
        || [".bin", ".wasm", ".enc", ".dat", ".blob"]
            .iter()
            .any(|e| l.ends_with(e))
}

fn should_compute_full_sha256(path: &str, size: u64) -> bool {
    if size > FULL_HASH_BYTES_CAP {
        return false;
    }
    let l = path.to_ascii_lowercase();
    l.contains("umber-finch") || [".bin", ".wasm", ".enc"].iter().any(|e| l.ends_with(e))
}

fn read_asar_bytes(file: &mut File, abs_offset: u64, size: u64, cap: usize) -> Option<Vec<u8>> {
    if size == 0 || cap == 0 {
        return Some(Vec::new());
    }
    let want = usize::try_from(size.min(cap as u64)).ok()?;
    file.seek(SeekFrom::Start(abs_offset)).ok()?;
    let mut buf = vec![0u8; want];
    file.read_exact(&mut buf).ok()?;
    Some(buf)
}

fn read_file_sample_and_hash(path: &Path, size: u64, hash_full: bool) -> (Vec<u8>, Option<String>) {
    let Ok(mut f) = File::open(path) else {
        return (Vec::new(), None);
    };
    let mut sample = vec![0u8; usize::try_from(size.min(SAMPLE_BYTES_CAP as u64)).unwrap_or(0)];
    let n = f.read(&mut sample).unwrap_or(0);
    sample.truncate(n);
    if !hash_full {
        return (sample, None);
    }
    if size <= SAMPLE_BYTES_CAP as u64 {
        let hex = sha256_hex(&sample);
        return (sample, Some(hex));
    }
    if f.seek(SeekFrom::Start(0)).is_err() {
        return (sample, None);
    }
    let mut full = Vec::with_capacity(usize::try_from(size.min(FULL_HASH_BYTES_CAP)).unwrap_or(0));
    let sha = f
        .take(FULL_HASH_BYTES_CAP)
        .read_to_end(&mut full)
        .ok()
        .map(|_| sha256_hex(&full));
    (sample, sha)
}

fn inspect_asar(
    resources_dir: &Path,
    modules: &mut BTreeMap<String, u64>,
    findings: &mut Vec<HiddenModuleFinding>,
) -> Result<(bool, usize), String> {
    let asar_path = resources_dir.join("app.asar");
    if !asar_path.is_file() {
        return Ok((false, 0));
    }
    let mut file = File::open(&asar_path).map_err(|e| format!("Failed to open app.asar: {e}"))?;
    let mut prefix = [0u8; 16];
    file.read_exact(&mut prefix)
        .map_err(|e| format!("Failed to read ASAR prefix: {e}"))?;
    let (json_len, _) = parse_asar_header_sizes(&prefix)?;
    if json_len > MAX_ASAR_HEADER_BYTES {
        return Err("ASAR header exceeds 8 MiB safety cap".to_string());
    }
    let mut header = vec![0u8; 16 + json_len];
    header[..16].copy_from_slice(&prefix);
    file.read_exact(&mut header[16..])
        .map_err(|e| format!("Failed to read ASAR header: {e}"))?;
    let (base, entries) = parse_asar_index(&header)?;
    let unpacked_root = resources_dir.join("app.asar.unpacked");
    for entry in &entries {
        process_asar_entry(&mut file, base, &unpacked_root, entry, modules, findings);
    }
    Ok((true, entries.len()))
}

fn process_asar_entry(
    file: &mut File,
    base: u64,
    unpacked_root: &Path,
    entry: &AsarFileEntry,
    modules: &mut BTreeMap<String, u64>,
    findings: &mut Vec<HiddenModuleFinding>,
) {
    if is_tracked_inventory_path(&entry.relative_path) {
        modules.insert(entry.relative_path.clone(), entry.size);
    }
    if !should_inspect_content(&entry.relative_path) {
        return;
    }
    let hash_full = should_compute_full_sha256(&entry.relative_path, entry.size);
    let (sample, sha) = if entry.unpacked {
        read_file_sample_and_hash(
            &unpacked_root.join(&entry.relative_path),
            entry.size,
            hash_full,
        )
    } else {
        let Some(abs) = base.checked_add(entry.offset) else {
            return;
        };
        let Some(sample) = read_asar_bytes(file, abs, entry.size, SAMPLE_BYTES_CAP) else {
            return;
        };
        let sha = if hash_full {
            if entry.size <= SAMPLE_BYTES_CAP as u64 {
                Some(sha256_hex(&sample))
            } else {
                let len = usize::try_from(entry.size).unwrap_or(0);
                read_asar_bytes(file, abs, entry.size, len).map(|b| sha256_hex(&b))
            }
        } else {
            None
        };
        (sample, sha)
    };
    if let Some(f) =
        classify_claude_module(&entry.relative_path, entry.size, &sample, sha.as_deref())
    {
        findings.push(f);
    }
}

fn inspect_loose_resources(
    resources_dir: &Path,
    modules: &mut BTreeMap<String, u64>,
    findings: &mut Vec<HiddenModuleFinding>,
) {
    let Ok(rd) = fs::read_dir(resources_dir) else {
        return;
    };
    for entry in rd.flatten() {
        let path = entry.path();
        if !path.is_file() {
            continue;
        }
        let name = entry.file_name().to_string_lossy().into_owned();
        let lower = name.to_ascii_lowercase();
        if ![".bin", ".wasm", ".enc"].iter().any(|e| lower.ends_with(e)) {
            continue;
        }
        let size = entry.metadata().map(|m| m.len()).unwrap_or(0);
        let logical = format!("loose/{name}");
        modules.insert(logical.clone(), size);
        let (sample, sha) =
            read_file_sample_and_hash(&path, size, should_compute_full_sha256(&logical, size));
        if let Some(f) = classify_claude_module(&logical, size, &sample, sha.as_deref()) {
            findings.push(f);
        }
    }
}

fn compute_verdict(r: &ClaudeHiddenRadarReport) -> &'static str {
    if !r.installed {
        "not_installed"
    } else if r.findings.iter().any(|f| f.is_known_ioc) {
        "known_tracker"
    } else if r.findings.iter().any(|f| f.severity == "medium") {
        "suspicious_module"
    } else if !r.newly_added_modules.is_empty() {
        "new_module_after_update"
    } else if !r.hosts_flagged_domains.is_empty() || r.port_7890_open {
        "env_warning"
    } else {
        "clean"
    }
}

fn build_report(
    resources_dir: &Path,
    version: Option<String>,
    prev: Option<&ClaudeInventorySnapshot>,
    hosts_text: &str,
    port_7890_open: bool,
) -> (ClaudeHiddenRadarReport, ClaudeInventorySnapshot) {
    let (mut modules, mut findings) = (BTreeMap::new(), Vec::new());
    let (asar_scanned, scanned_entries_count, scan_error) =
        match inspect_asar(resources_dir, &mut modules, &mut findings) {
            Ok((scanned, count)) => (scanned, count, None),
            Err(err) => (false, 0, Some(err)),
        };
    inspect_loose_resources(resources_dir, &mut modules, &mut findings);

    let curr = ClaudeInventorySnapshot {
        app_version: version.clone(),
        modules,
    };
    let newly_added_modules = prev.map(|p| diff_inventory(p, &curr)).unwrap_or_default();
    let new_set: BTreeSet<&str> = newly_added_modules.iter().map(String::as_str).collect();
    let mut flagged_paths = BTreeSet::new();
    for f in &mut findings {
        f.is_new_since_last_scan = new_set.contains(f.path.as_str());
        flagged_paths.insert(f.path.clone());
    }
    for path in &newly_added_modules {
        if flagged_paths.contains(path) {
            continue;
        }
        findings.push(HiddenModuleFinding {
            path: path.clone(),
            size_bytes: curr.modules.get(path).copied().unwrap_or(0),
            entropy: 0.0,
            sha256: None,
            severity: "low".to_string(),
            reason: "new_module_after_update".to_string(),
            is_known_ioc: false,
            is_new_since_last_scan: true,
        });
    }
    let mut report = ClaudeHiddenRadarReport {
        installed: true,
        app_version: version,
        prev_app_version: prev.and_then(|p| p.app_version.clone()),
        resources_dir: Some(resources_dir.to_string_lossy().into_owned()),
        asar_scanned,
        scanned_entries_count,
        tracked_modules_count: curr.modules.len(),
        findings,
        newly_added_count: newly_added_modules.len(),
        newly_added_modules,
        hosts_flagged_domains: scan_hosts_for_ai_entries(hosts_text),
        port_7890_open,
        verdict: String::new(),
        scan_error,
    };
    report.verdict = compute_verdict(&report).to_string();
    (report, curr)
}

/// Deterministic scan entry point for unit and synthetic E2E tests.
pub fn scan_claude_resources_dir_for_test(
    resources_dir: &Path,
    version: Option<String>,
    prev: Option<&ClaudeInventorySnapshot>,
    hosts_text: &str,
    port_7890_open: bool,
) -> ClaudeHiddenRadarReport {
    build_report(resources_dir, version, prev, hosts_text, port_7890_open).0
}

fn save_snapshot_atomic(path: &Path, snap: &ClaudeInventorySnapshot) -> Result<(), String> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).map_err(|e| format!("create snapshot dir: {e}"))?;
    }
    let tmp = path.with_extension("json.tmp");
    let json = serde_json::to_vec_pretty(snap).map_err(|e| format!("serialize snapshot: {e}"))?;
    fs::write(&tmp, json).map_err(|e| format!("write temp snapshot: {e}"))?;
    fs::rename(&tmp, path).map_err(|e| format!("commit snapshot: {e}"))
}

/// Runs the live read-only Claude Hidden Module Radar and atomically updates inventory state.
pub fn scan_claude_hidden_trackers(data_dir: &Path) -> ClaudeHiddenRadarReport {
    let hosts_text = read_hosts_file();
    let port_7890_open = is_local_port_open(LOCAL_PROXY_PROBE_PORT, LOCAL_PROXY_PROBE_TIMEOUT_MS);
    let Some((resources_dir, version)) = locate_claude_resources() else {
        return ClaudeHiddenRadarReport {
            installed: false,
            hosts_flagged_domains: scan_hosts_for_ai_entries(&hosts_text),
            port_7890_open,
            verdict: "not_installed".to_string(),
            ..ClaudeHiddenRadarReport::default()
        };
    };
    let snap_path = data_dir.join(INVENTORY_SNAPSHOT_FILE);
    let prev = fs::read(&snap_path)
        .ok()
        .and_then(|b| serde_json::from_slice(&b).ok());
    let (report, curr) = build_report(
        &resources_dir,
        version,
        prev.as_ref(),
        &hosts_text,
        port_7890_open,
    );
    if report.asar_scanned {
        let _ = save_snapshot_atomic(&snap_path, &curr);
    }
    report
}
