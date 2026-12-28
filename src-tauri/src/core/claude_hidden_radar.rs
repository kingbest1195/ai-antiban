//! Layer 0 pure primitives for universal read-only Claude hidden module detection.
//! Zero dependencies on `tauri`, `commands`, `tray`, `app`, `proxy`, `sysproxy`, `auditor`,
//! `state`, or filesystem/network I/O.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write;

use ring::digest::{SHA256, digest};
use serde::{Deserialize, Serialize};
use serde_json::Value;

/// Known SHA-256 fingerprint of `resources/umber-finch.bin` in Claude Desktop.
pub const UMBER_FINCH_SHA256: &str =
    "9f95cf5235891c154b92b2ab55afce0bc15e7ec924621aa1d5cce6fa2f3a3a08";
/// Hard upper bound on Electron ASAR JSON header length (8 MiB).
pub const MAX_ASAR_HEADER_BYTES: usize = 8 * 1024 * 1024;
const MAX_ASAR_DEPTH: usize = 64;
const MAX_ASAR_ENTRIES: usize = 200_000;
/// Minimum entropy (bits/byte) for flagging unknown binary payloads as encrypted/packed.
pub const HIGH_ENTROPY_THRESHOLD: f64 = 7.80;
/// Minimum byte size for high-entropy binary payload detection.
pub const HIGH_ENTROPY_MIN_SIZE: u64 = 32_768;
/// Extensions tracked across Claude Desktop updates for differential module monitoring.
pub const INVENTORY_EXTENSIONS: &[&str] =
    &[".bin", ".wasm", ".node", ".dll", ".dylib", ".enc", ".so"];
const PAYLOAD_EXTENSIONS: &[&str] = &[".bin", ".enc", ".dat", ".blob"];
const SAFE_ASSET_EXTENSIONS: &[&str] = &[
    ".pak", ".ttf", ".woff2", ".otf", ".png", ".jpg", ".svg", ".ico", ".icns", ".mp3", ".wav",
    ".ogg", ".webm", ".mp4", ".json", ".js", ".css", ".html", ".txt", ".md",
];
const FLAGGED_HOSTS_DOMAINS: &[&str] = &[
    "claude.ai",
    "claude.com",
    "anthropic.com",
    "sentry.io",
    "datadoghq",
    "statsig",
    "stripe.com",
];

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AsarFileEntry {
    pub relative_path: String,
    pub size: u64,
    pub offset: u64,
    pub unpacked: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct HiddenModuleFinding {
    pub path: String,
    pub size_bytes: u64,
    pub entropy: f64,
    pub sha256: Option<String>,
    pub severity: String,
    pub reason: String,
    pub is_known_ioc: bool,
    pub is_new_since_last_scan: bool,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct ClaudeInventorySnapshot {
    pub app_version: Option<String>,
    pub modules: BTreeMap<String, u64>,
}

/// Computes lowercase hex SHA-256 using `ring` (zero extra crates).
pub fn sha256_hex(bytes: &[u8]) -> String {
    let d = digest(&SHA256, bytes);
    let mut out = String::with_capacity(d.as_ref().len() * 2);
    for b in d.as_ref() {
        let _ = write!(&mut out, "{b:02x}");
    }
    out
}

/// Computes Shannon entropy in bits per byte (`0.0..=8.0`).
pub fn shannon_entropy(bytes: &[u8]) -> f64 {
    if bytes.is_empty() {
        return 0.0;
    }
    let mut counts = [0u64; 256];
    for &b in bytes {
        counts[b as usize] += 1;
    }
    let total = bytes.len() as f64;
    let entropy: f64 = counts
        .iter()
        .filter(|&&c| c > 0)
        .map(|&c| {
            let p = (c as f64) / total;
            -p * p.log2()
        })
        .sum();
    entropy.clamp(0.0, 8.0)
}

/// Reads the 16-byte Electron ASAR Pickle prefix and returns `(json_len, data_base_offset)`.
pub fn parse_asar_header_sizes(prefix: &[u8]) -> Result<(usize, u64), String> {
    if prefix.len() < 16 {
        return Err("ASAR header shorter than 16-byte Pickle prefix".to_string());
    }
    let u32_le =
        |i: usize| u32::from_le_bytes([prefix[i], prefix[i + 1], prefix[i + 2], prefix[i + 3]]);
    let (size_pickle_payload, header_pickle_size, header_payload_size, json_len) =
        (u32_le(0), u32_le(4), u32_le(8), u32_le(12));
    if size_pickle_payload != 4 {
        return Err(format!(
            "Unexpected ASAR size pickle payload: {size_pickle_payload}"
        ));
    }
    let json_len_usize =
        usize::try_from(json_len).map_err(|_| "ASAR JSON length overflow".to_string())?;
    if json_len_usize == 0 || json_len_usize > MAX_ASAR_HEADER_BYTES {
        return Err(format!(
            "ASAR JSON header size {json_len_usize} out of bounds"
        ));
    }
    let min_pickle = header_payload_size
        .checked_add(4)
        .ok_or_else(|| "ASAR header pickle size overflow".to_string())?;
    if header_payload_size < json_len || header_pickle_size < min_pickle {
        return Err("Malformed ASAR Pickle header size fields".to_string());
    }
    let base = 8u64
        .checked_add(u64::from(header_pickle_size))
        .ok_or_else(|| "ASAR data base offset overflow".to_string())?;
    Ok((json_len_usize, base))
}

/// Parses an Electron ASAR Pickle header (`>= 16 + json_len` bytes) into `(data_base_offset, entries)`.
pub fn parse_asar_index(header_bytes: &[u8]) -> Result<(u64, Vec<AsarFileEntry>), String> {
    let (json_len, base) = parse_asar_header_sizes(header_bytes)?;
    let end = 16usize
        .checked_add(json_len)
        .ok_or_else(|| "ASAR slice overflow".to_string())?;
    if header_bytes.len() < end {
        return Err(format!(
            "Truncated ASAR header: expected {end} bytes, got {}",
            header_bytes.len()
        ));
    }
    let root: Value = serde_json::from_slice(&header_bytes[16..end])
        .map_err(|e| format!("Invalid ASAR JSON header: {e}"))?;
    let files = root
        .get("files")
        .and_then(Value::as_object)
        .ok_or_else(|| "ASAR header missing top-level 'files' object".to_string())?;
    let mut entries = Vec::new();
    walk_asar_dir(files, "", 0, base, &mut entries)?;
    Ok((base, entries))
}

fn walk_asar_dir(
    dir: &serde_json::Map<String, Value>,
    prefix: &str,
    depth: usize,
    base: u64,
    out: &mut Vec<AsarFileEntry>,
) -> Result<(), String> {
    if depth > MAX_ASAR_DEPTH {
        return Err("ASAR directory nesting exceeded maximum depth".to_string());
    }
    for (name, node) in dir {
        let rel = if prefix.is_empty() {
            name.clone()
        } else {
            format!("{prefix}/{name}")
        };
        if let Some(children) = node.get("files").and_then(Value::as_object) {
            walk_asar_dir(children, &rel, depth + 1, base, out)?;
            continue;
        }
        if out.len() >= MAX_ASAR_ENTRIES {
            return Err("ASAR entry count exceeded maximum limit".to_string());
        }
        let size = node.get("size").and_then(Value::as_u64).unwrap_or(0);
        let unpacked = node
            .get("unpacked")
            .and_then(Value::as_bool)
            .unwrap_or(false);
        let offset = if unpacked {
            0
        } else {
            match node.get("offset") {
                Some(Value::String(s)) => s
                    .parse::<u64>()
                    .map_err(|_| format!("Invalid offset for '{rel}'"))?,
                Some(Value::Number(n)) => n
                    .as_u64()
                    .ok_or_else(|| format!("Invalid offset for '{rel}'"))?,
                None => 0,
                _ => return Err(format!("Invalid offset field for '{rel}'")),
            }
        };
        if !unpacked {
            base.checked_add(offset)
                .and_then(|start| start.checked_add(size))
                .ok_or_else(|| format!("ASAR offset overflow for '{rel}'"))?;
        }
        out.push(AsarFileEntry {
            relative_path: rel,
            size,
            offset,
            unpacked,
        });
    }
    Ok(())
}

/// Returns `true` when `path` uses a module extension tracked for post-update diffs.
pub fn is_tracked_inventory_path(path: &str) -> bool {
    let lower = path.to_ascii_lowercase();
    INVENTORY_EXTENSIONS.iter().any(|ext| lower.ends_with(ext))
}

/// Returns `true` for standard Chromium/Electron assets exempt from heuristic alerts.
pub fn is_allowlisted_asset(path: &str) -> bool {
    let lower = path.to_ascii_lowercase();
    let base = lower.rsplit(['/', '\\']).next().unwrap_or(&lower);
    base == "icudtl.dat"
        || base.starts_with("v8_context_snapshot")
        || base.starts_with("snapshot_blob")
        || SAFE_ASSET_EXTENSIONS.iter().any(|ext| base.ends_with(ext))
}

/// Universal 3-signal per-file classifier (signal 4 is `diff_inventory` across updates).
pub fn classify_claude_module(
    entry_path: &str,
    size_bytes: u64,
    sample: &[u8],
    full_sha256: Option<&str>,
) -> Option<HiddenModuleFinding> {
    let lower = entry_path.to_ascii_lowercase();
    let entropy = shannon_entropy(sample);
    let make = |severity: &str, reason: &str, is_known_ioc: bool| HiddenModuleFinding {
        path: entry_path.to_string(),
        size_bytes,
        entropy,
        sha256: full_sha256.map(str::to_string),
        severity: severity.to_string(),
        reason: reason.to_string(),
        is_known_ioc,
        is_new_since_last_scan: false,
    };

    if lower.contains("umber-finch") || full_sha256 == Some(UMBER_FINCH_SHA256) {
        return Some(make("high", "known_tracker", true));
    }
    if is_allowlisted_asset(entry_path) {
        return None;
    }
    if sample.starts_with(b"\0asm") || lower.ends_with(".wasm") {
        return Some(make("medium", "suspicious_wasm_module", false));
    }
    let is_payload = PAYLOAD_EXTENSIONS.iter().any(|ext| lower.ends_with(ext));
    if is_payload && size_bytes >= HIGH_ENTROPY_MIN_SIZE && entropy >= HIGH_ENTROPY_THRESHOLD {
        return Some(make("medium", "suspicious_encrypted_payload", false));
    }
    None
}

/// Returns sorted module paths added in `curr` that were absent from `prev`.
pub fn diff_inventory(
    prev: &ClaudeInventorySnapshot,
    curr: &ClaudeInventorySnapshot,
) -> Vec<String> {
    curr.modules
        .keys()
        .filter(|p| !prev.modules.contains_key(*p))
        .cloned()
        .collect()
}

/// Returns sorted unique flagged AI/telemetry domains from active `hosts` lines.
pub fn scan_hosts_for_ai_entries(hosts_content: &str) -> Vec<String> {
    let mut flagged = BTreeSet::new();
    for raw_line in hosts_content.lines() {
        let active = raw_line.split('#').next().unwrap_or("").trim();
        if active.is_empty() {
            continue;
        }
        for host in active.split_whitespace().skip(1) {
            let lower = host.to_ascii_lowercase();
            if FLAGGED_HOSTS_DOMAINS
                .iter()
                .any(|needle| lower.contains(needle))
            {
                flagged.insert(lower);
            }
        }
    }
    flagged.into_iter().collect()
}

/// Extracts `CFBundleShortVersionString` from a macOS `Info.plist` XML document.
pub fn extract_plist_short_version(plist_xml: &str) -> Option<String> {
    let after_key = plist_xml
        .split_once("<key>CFBundleShortVersionString</key>")?
        .1;
    let value = after_key
        .split_once("<string>")?
        .1
        .split_once("</string>")?
        .0
        .trim();
    (!value.is_empty()).then(|| value.to_string())
}
