//! Local Antigravity quota/telemetry parser:
//! - Checks ONLY existence & mtime of `antigravity-oauth-token` (Zero-MITM: NEVER opens/reads token bytes!).
//! - Tail-reads `~/.gemini/antigravity-cli/cli.log` for active model, `authMethod`, `429` / `FAILED_PRECONDITION`.
//! - Optional unauthenticated health probe (`include_network == true` only).

use std::fs;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};

use crate::auditor::geo_matrix::ProviderId;
use crate::auditor::network::{
    NEUTRAL_USER_AGENT, active_chained_proxy, build_chained_probe_client, build_route_client,
};
use crate::proxy::coverage::is_vpn_connected;
use crate::proxy::{Gate, NetworkGuard};
use crate::routing::RouteSelection;

use super::{
    FIVE_HOURS_SECS, TAIL_READ_BYTES, file_mtime_secs, parse_log_line_timestamp,
    read_tail_utf8_lines,
};

pub const DEFAULT_AG_ENDPOINTS: [&str; 2] = [
    "https://cloudcode-pa.googleapis.com",
    "https://daily-cloudcode-pa.googleapis.com",
];

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct AntigravityEndpointProbe {
    pub endpoint: String,
    pub reachable: bool,
    pub status_code: Option<u16>,
    pub latency_ms: Option<u64>,
    pub error: Option<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct OrcaQuotaWindow {
    pub used_pct: f64,
    pub resets_at: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub updated_at: Option<u64>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct AntigravityQuotaStatus {
    pub installed_or_seen: bool,
    pub oauth_token_present: bool,
    pub oauth_token_mtime: Option<u64>,
    pub cli_log_path: Option<String>,
    pub active_model: Option<String>,
    pub auth_method: Option<String>,
    pub rate_limited: bool,
    pub failed_precondition: bool,
    pub last_429_at: Option<u64>,
    pub last_failed_precondition_at: Option<u64>,
    pub recovery_resets_at: Option<u64>,
    pub recovery_remaining_secs: Option<u64>,
    pub source_label: String,
    pub health_probes: Vec<AntigravityEndpointProbe>,
    #[serde(default)]
    pub orca_gemini_5h: Option<OrcaQuotaWindow>,
    #[serde(default)]
    pub orca_gemini_7d: Option<OrcaQuotaWindow>,
    #[serde(default)]
    pub orca_third_party_5h: Option<OrcaQuotaWindow>,
    #[serde(default)]
    pub orca_third_party_7d: Option<OrcaQuotaWindow>,
}

/// Checks ONLY file existence and mtime of `antigravity-oauth-token` via metadata.
/// NEVER opens or reads token contents (Zero-MITM invariant).
fn detect_oauth_token_metadata(home_dir: &Path) -> (bool, Option<u64>) {
    let mut candidates = vec![
        home_dir.join(".gemini").join("antigravity-oauth-token"),
        home_dir
            .join(".gemini")
            .join("antigravity")
            .join("antigravity-oauth-token"),
        home_dir
            .join(".gemini")
            .join("antigravity")
            .join("oauth-token"),
        home_dir
            .join(".gemini")
            .join("antigravity-cli")
            .join("antigravity-oauth-token"),
        home_dir
            .join(".config")
            .join("antigravity")
            .join("antigravity-oauth-token"),
        home_dir
            .join(".config")
            .join("antigravity")
            .join("oauth-token"),
    ];

    for parent in [home_dir.join(".gemini"), home_dir.join(".config")] {
        if let Ok(entries) = fs::read_dir(&parent) {
            for entry in entries.flatten() {
                let name = entry.file_name().to_string_lossy().to_string();
                if name.starts_with("antigravity") {
                    let p = entry.path();
                    if p.is_dir() {
                        candidates.push(p.join("antigravity-oauth-token"));
                    } else if name == "antigravity-oauth-token" {
                        candidates.push(p);
                    }
                }
            }
        }
    }

    #[cfg(target_os = "windows")]
    for env_key in ["APPDATA", "LOCALAPPDATA"] {
        if let Ok(base) = std::env::var(env_key) {
            let p = PathBuf::from(base).join("antigravity");
            candidates.push(p.join("antigravity-oauth-token"));
        }
    }

    for path in candidates {
        if let Ok(meta) = fs::symlink_metadata(&path)
            && !meta.is_dir()
        {
            let resolved_mtime = fs::metadata(&path)
                .map(|m| file_mtime_secs(&m))
                .unwrap_or_else(|_| file_mtime_secs(&meta));
            return (true, Some(resolved_mtime));
        }
    }
    (false, None)
}

fn find_cli_log_path(home_dir: &Path) -> Option<PathBuf> {
    let primary = home_dir
        .join(".gemini")
        .join("antigravity-cli")
        .join("cli.log");
    if fs::metadata(&primary).is_ok_and(|m| m.is_file()) {
        return Some(primary);
    }
    let log_dir = home_dir.join(".gemini").join("antigravity-cli").join("log");
    let entries = fs::read_dir(&log_dir).ok()?;
    let mut logs: Vec<(u64, PathBuf)> = entries
        .flatten()
        .filter_map(|e| {
            let p = e.path();
            let name = e.file_name().to_string_lossy().to_string();
            if name.starts_with("cli-") && name.ends_with(".log") {
                let m = fs::metadata(&p).ok()?;
                if m.is_file() {
                    return Some((file_mtime_secs(&m), p));
                }
            }
            None
        })
        .collect();
    logs.sort_by(|a, b| b.0.cmp(&a.0).then_with(|| b.1.cmp(&a.1)));
    logs.into_iter().next().map(|(_, p)| p)
}

fn extract_quoted_value(line: &str, key: &str) -> Option<String> {
    let idx = line.find(key)?;
    let rest = &line[idx + key.len()..];
    let end = rest.find('"')?;
    let val = rest[..end].trim();
    (!val.is_empty()).then(|| val.to_string())
}

fn extract_token_after(line: &str, prefix: &str) -> Option<String> {
    let idx = line.find(prefix)?;
    let rest = line[idx + prefix.len()..].trim_start();
    let tok: String = rest
        .chars()
        .take_while(|c| !c.is_whitespace() && !matches!(c, ',' | ')' | ']' | '"'))
        .collect();
    (!tok.is_empty()).then_some(tok)
}

fn line_has_http_429(lower: &str) -> bool {
    if lower.contains("resource exhausted") || lower.contains("resource_exhausted") {
        return true;
    }
    for marker in [
        "status=429",
        "status: 429",
        "code=429",
        "code: 429",
        "http 429",
        "error 429",
        "(429)",
        " 429 ",
    ] {
        if lower.contains(marker) {
            return true;
        }
    }
    false
}

/// Scans `antigravity-oauth-token` metadata and `cli.log` tail locally (Zero-MITM, no network).
pub fn scan_antigravity_quota_in(home_dir: &Path, now_secs: u64) -> AntigravityQuotaStatus {
    let (oauth_token_present, oauth_token_mtime) = detect_oauth_token_metadata(home_dir);
    let cli_log_path = find_cli_log_path(home_dir);

    let mut active_model: Option<String> = None;
    let mut auth_method: Option<String> = None;
    let mut last_429_at: Option<u64> = None;
    let mut last_fp_at: Option<u64> = None;

    if let Some(ref log_path) = cli_log_path
        && let Some(lines) = read_tail_utf8_lines(log_path, TAIL_READ_BYTES)
    {
        // Never fall back to file mtime: appending unrelated non-429 lines must not extend a
        // prior 429 / FAILED_PRECONDITION window.
        let mut last_seen_line_ts: Option<u64> = None;
        for line in &lines {
            let line_ts = parse_log_line_timestamp(line, now_secs);
            if let Some(t) = line_ts {
                last_seen_line_ts = Some(last_seen_line_ts.map_or(t, |prev| prev.max(t)));
            }
            if let Some(m) = extract_quoted_value(line, "model=\"")
                .or_else(|| extract_token_after(line, "Resolving model "))
            {
                active_model = Some(m);
            }
            if let Some(am) = extract_token_after(line, "authMethod=") {
                auth_method = Some(am);
            }
            let lower = line.to_ascii_lowercase();
            if line_has_http_429(&lower)
                && let Some(t) = line_ts.or(last_seen_line_ts)
            {
                last_429_at = Some(last_429_at.map_or(t, |prev| prev.max(t)));
            }
            if lower.contains("failed_precondition")
                && let Some(t) = line_ts.or(last_seen_line_ts)
            {
                last_fp_at = Some(last_fp_at.map_or(t, |prev| prev.max(t)));
            }
        }
    }

    let rate_limited =
        last_429_at.is_some_and(|ts| now_secs >= ts && now_secs - ts < FIVE_HOURS_SECS);
    let (recovery_resets_at, recovery_remaining_secs) = if rate_limited {
        let ts = last_429_at.unwrap_or(now_secs);
        let resets = ts.saturating_add(FIVE_HOURS_SECS);
        (Some(resets), Some(resets.saturating_sub(now_secs)))
    } else {
        (None, None)
    };
    let failed_precondition =
        last_fp_at.is_some_and(|ts| now_secs >= ts && now_secs - ts < FIVE_HOURS_SECS);
    let installed_or_seen = oauth_token_present || cli_log_path.is_some();

    let source_label = if rate_limited {
        "По логам / 429-таймер".to_string()
    } else if installed_or_seen {
        "По локальным логам Antigravity".to_string()
    } else {
        "Не обнаружен".to_string()
    };

    let mut status = AntigravityQuotaStatus {
        installed_or_seen,
        oauth_token_present,
        oauth_token_mtime,
        cli_log_path: cli_log_path.map(|p| p.to_string_lossy().into_owned()),
        active_model,
        auth_method,
        rate_limited,
        failed_precondition,
        last_429_at,
        last_failed_precondition_at: last_fp_at,
        recovery_resets_at,
        recovery_remaining_secs,
        source_label,
        health_probes: Vec::new(),
        ..Default::default()
    };
    if let Some(orca) =
        super::orca_cache::read_orca_usage_in_home(home_dir, now_secs).and_then(|r| r.antigravity)
    {
        super::orca_cache::apply_orca_antigravity(&mut status, &orca);
    }
    status
}

fn probe_err(ep: &str, msg: &str) -> AntigravityEndpointProbe {
    AntigravityEndpointProbe {
        endpoint: ep.to_string(),
        reachable: false,
        status_code: None,
        latency_ms: None,
        error: Some(msg.to_string()),
    }
}

/// Optional lightweight unauthenticated health probe (`include_network: true` only, ~2s timeout).
/// Strictly fail-closed: ZERO HTTP requests when `network_blocked`, gate != Open, or route is Missing/Invalid/expired.
pub async fn probe_antigravity_health(
    endpoints: &[&str],
    route_selection: &RouteSelection,
    guard: Option<&NetworkGuard>,
    network_blocked: bool,
    gateway_port: u16,
    now_secs: u64,
) -> Vec<AntigravityEndpointProbe> {
    if endpoints.is_empty() || network_blocked {
        return Vec::new();
    }
    if guard.is_some_and(|g| {
        g.is_manual_killswitch()
            || g.is_paused()
            || g.any_provider_gate_closed()
            || g.gate_for(ProviderId::Antigravity) != Gate::Open
    }) {
        return Vec::new();
    }
    let timeout = Duration::from_secs(2);
    let client = match route_selection {
        RouteSelection::Route(r) => {
            if r.check_usable(now_secs).is_err() {
                return Vec::new();
            }
            match build_route_client(r, gateway_port, timeout).await {
                Ok(c) => c,
                Err(_) => {
                    return endpoints
                        .iter()
                        .map(|ep| probe_err(ep, "Маршрут недоступен"))
                        .collect();
                }
            }
        }
        RouteSelection::Direct => {
            if let Some(cp) = active_chained_proxy(gateway_port) {
                let Some(c) = build_chained_probe_client(&cp, timeout) else {
                    return Vec::new();
                };
                c
            } else if guard.is_some_and(|g| g.gate_for(ProviderId::Antigravity) == Gate::Open)
                && is_vpn_connected()
            {
                match reqwest::Client::builder()
                    .no_proxy()
                    .timeout(timeout)
                    .user_agent(NEUTRAL_USER_AGENT)
                    .build()
                {
                    Ok(c) => c,
                    Err(_) => return Vec::new(),
                }
            } else {
                return Vec::new();
            }
        }
        RouteSelection::Missing(_) | RouteSelection::Invalid(_) => return Vec::new(),
    };

    let mut out = Vec::with_capacity(endpoints.len());
    for ep in endpoints {
        let start = Instant::now();
        match client.get(*ep).send().await {
            Ok(resp) => {
                let code = resp.status().as_u16();
                let ms = u64::try_from(start.elapsed().as_millis()).unwrap_or(u64::MAX);
                let ok = code != 429 && code < 500;
                out.push(AntigravityEndpointProbe {
                    endpoint: (*ep).to_string(),
                    reachable: ok,
                    status_code: Some(code),
                    latency_ms: Some(ms),
                    error: (!ok).then(|| format!("HTTP {code}")),
                });
            }
            Err(_) => {
                out.push(AntigravityEndpointProbe {
                    endpoint: (*ep).to_string(),
                    reachable: false,
                    status_code: None,
                    latency_ms: None,
                    error: Some("Таймаут или ошибка сети".to_string()),
                });
            }
        }
    }
    out
}
