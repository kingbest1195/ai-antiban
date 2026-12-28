//! AI Quota & Account Cockpit (`F2`): local-first telemetry for Codex, Claude Code,
//! Antigravity, plus strictly opt-in Pro balance checks for DeepSeek and OpenRouter.

pub mod antigravity;
pub mod api_balance;
mod api_balance_providers;
pub mod claude;
pub mod claude_agg;
pub mod claude_pricing;
pub mod codex;
pub mod orca_cache;
pub mod reset_radar_tracker;
#[cfg(test)]
mod reset_radar_tracker_tests;
pub mod secret_store;
pub mod snapshot;

use std::fs::{self, File};
use std::io::{Read, Seek, SeekFrom};
use std::path::{Path, PathBuf};
use std::time::UNIX_EPOCH;

use chrono::{DateTime, Datelike, Local, NaiveDate, NaiveDateTime, NaiveTime, TimeZone, Utc};
use serde::{Deserialize, Serialize};

use crate::auditor::claude_exporter::get_home_dir;
use crate::state::QuotaCockpitCacheState;

pub use antigravity::{
    AntigravityEndpointProbe, AntigravityQuotaStatus, OrcaQuotaWindow, probe_antigravity_health,
    scan_antigravity_quota_in,
};
pub use api_balance::{
    ApiBalanceStatus, ProviderBaseUrls, cached_api_balances_blocked_by_killswitch,
    refresh_api_balances,
};
pub use claude::{ClaudeQuotaStatus, scan_claude_quota_in, summarize_claude_from_cache};
pub use codex::{CodexQuotaStatus, scan_codex_quota_in};
pub use secret_store::{QuotaApiKeyStatusView, QuotaApiProvider};
pub use snapshot::{QuotaCockpitEnv, collect_quota_cockpit_snapshot_with_env};

pub const FIVE_HOURS_SECS: u64 = 5 * 3600;
pub const SEVEN_DAYS_SECS: u64 = 7 * 86400;
pub(crate) const TAIL_READ_BYTES: u64 = 256 * 1024;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct QuotaCockpitSnapshot {
    pub collected_at: u64,
    pub pro_allowed: bool,
    pub include_network: bool,
    #[serde(default)]
    pub network_paused: bool,
    pub codex: CodexQuotaStatus,
    pub claude: ClaudeQuotaStatus,
    pub antigravity: AntigravityQuotaStatus,
    pub deepseek: ApiBalanceStatus,
    pub openrouter: ApiBalanceStatus,
    pub tray_summary: Option<String>,
    #[serde(default)]
    pub reset_radar_events: Vec<crate::core::reset_radar::ResetRadarEvent>,
    #[serde(default)]
    pub plan_roi: Vec<crate::core::plan_roi::PlanRoiSummary>,
}

/// Resolves the Codex home directory (`$CODEX_HOME` or `~/.codex`).
pub fn resolve_codex_home(home_dir: &Path) -> PathBuf {
    if let Some(raw) = std::env::var_os("CODEX_HOME") {
        let trimmed = raw.to_string_lossy().trim().to_string();
        if !trimmed.is_empty() {
            return PathBuf::from(trimmed);
        }
    }
    home_dir.join(".codex")
}

/// Resolves the current user's home directory.
pub fn resolve_home_dir() -> Option<PathBuf> {
    get_home_dir()
}

pub(crate) fn file_mtime_secs(meta: &fs::Metadata) -> u64 {
    meta.modified()
        .ok()
        .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
        .map_or(0, |d| d.as_secs())
}

/// Reads up to `max_bytes` from the tail of `path`, aligned to a UTF-8 char boundary
/// and skipping a partial leading line when seeking into the middle of the file.
pub(crate) fn read_tail_utf8_lines(path: &Path, max_bytes: u64) -> Option<Vec<String>> {
    let mut file = File::open(path).ok()?;
    let len = file.metadata().ok()?.len();
    if len == 0 {
        return Some(Vec::new());
    }
    let read_len = len.min(max_bytes) as usize;
    let offset = len.saturating_sub(read_len as u64);
    file.seek(SeekFrom::Start(offset)).ok()?;

    let mut buf = vec![0u8; read_len];
    file.read_exact(&mut buf).ok()?;

    let mut slice = buf.as_slice();
    if offset > 0 {
        // Advance past any UTF-8 continuation bytes so we never split a multi-byte char.
        let mut idx = 0usize;
        while idx < slice.len() && (slice[idx] & 0b1100_0000) == 0b1000_0000 {
            idx += 1;
        }
        slice = &slice[idx..];
        if let Some(nl) = slice.iter().position(|&b| b == b'\n') {
            slice = &slice[nl + 1..];
        } else {
            return Some(Vec::new());
        }
    }
    let text = String::from_utf8_lossy(slice);
    Some(text.lines().map(str::to_string).collect())
}

/// Parses an RFC3339 string or Unix epoch seconds/milliseconds value into Unix seconds.
pub(crate) fn parse_timestamp_value(val: &serde_json::Value) -> Option<u64> {
    match val {
        serde_json::Value::Number(n) => {
            let raw = n.as_u64().or_else(|| n.as_f64().map(|f| f as u64))?;
            Some(normalize_epoch(raw))
        }
        serde_json::Value::String(s) => parse_timestamp_str(s),
        _ => None,
    }
}

pub(crate) fn parse_timestamp_str(raw: &str) -> Option<u64> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    if let Ok(num) = trimmed.parse::<u64>() {
        return Some(normalize_epoch(num));
    }
    if let Ok(dt) = DateTime::parse_from_rfc3339(trimmed) {
        return u64::try_from(dt.timestamp()).ok();
    }
    if let Ok(naive) = NaiveDateTime::parse_from_str(trimmed, "%Y-%m-%d %H:%M:%S") {
        return u64::try_from(naive.and_utc().timestamp()).ok();
    }
    None
}

fn normalize_epoch(raw: u64) -> u64 {
    if raw > 10_000_000_000 {
        raw / 1000
    } else {
        raw
    }
}

/// Parses glog prefix `I1215 17:00:53.442954 ...` or ISO timestamp at line start.
pub(crate) fn parse_log_line_timestamp(line: &str, now_secs: u64) -> Option<u64> {
    let trimmed = line.trim_start();
    if trimmed.len() >= 19
        && (trimmed.as_bytes()[4] == b'-' && trimmed.as_bytes()[7] == b'-')
        && let Some(tok) = trimmed.split_whitespace().next()
        && let Some(ts) = parse_timestamp_str(tok)
    {
        return Some(ts);
    }
    let bytes = trimmed.as_bytes();
    if bytes.len() >= 15 && matches!(bytes[0], b'I' | b'W' | b'E' | b'F') && bytes[5] == b' ' {
        let month: u32 = trimmed.get(1..3)?.parse().ok()?;
        let day: u32 = trimmed.get(3..5)?.parse().ok()?;
        let time_part = trimmed.get(6..14)?;
        let time = NaiveTime::parse_from_str(time_part, "%H:%M:%S").ok()?;
        let now_dt = DateTime::from_timestamp(now_secs as i64, 0)
            .map(|dt| dt.with_timezone(&Local))
            .unwrap_or_else(Local::now);
        let mut year = now_dt.year();
        let make_ts = |y: i32| -> Option<u64> {
            let date = NaiveDate::from_ymd_opt(y, month, day)?;
            let naive = date.and_time(time);
            let dt = Local
                .from_local_datetime(&naive)
                .earliest()
                .map(|d| d.with_timezone(&Utc))
                .unwrap_or_else(|| naive.and_utc());
            u64::try_from(dt.timestamp()).ok()
        };
        if let Some(ts) = make_ts(year) {
            if ts > now_secs.saturating_add(86_400) {
                year -= 1;
                return make_ts(year);
            }
            return Some(ts);
        }
    }
    None
}

/// Builds a human-friendly one-line summary for the tray popover
/// (`"Codex: ост. 84% · Claude: активен · AG: готов"` or `"Codex 16% · Claude 0% · AG 46%"` in used mode).
pub fn build_tray_summary_with_mode(
    codex: &CodexQuotaStatus,
    claude: &ClaudeQuotaStatus,
    ag: &AntigravityQuotaStatus,
    used_mode: bool,
) -> Option<String> {
    let mut parts = Vec::new();
    if codex.installed_or_seen {
        if let Some(rem) = codex.primary_remaining_pct {
            if used_mode {
                let used = codex
                    .primary_used_percent
                    .unwrap_or_else(|| (100.0 - rem).clamp(0.0, 100.0));
                parts.push(format!("Codex {}%", used.round() as u32));
            } else {
                parts.push(format!("Codex: ост. {}%", rem.round() as u32));
            }
        } else {
            parts.push("Codex: готов".to_string());
        }
    }
    if claude.installed_or_seen {
        if let Some(used) = claude.orca_5h_used_pct {
            if used_mode {
                parts.push(format!("Claude {}%", used.clamp(0.0, 100.0).round() as u32));
            } else {
                let rem = (100.0 - used).clamp(0.0, 100.0);
                parts.push(format!("Claude: ост. {}%", rem.round() as u32));
            }
        } else if claude.window_5h_active {
            parts.push("Claude: активен".to_string());
        } else if claude.active_tokens_7d > 0 || claude.tokens_7d.total_tokens() > 0 {
            parts.push("Claude: за 7д".to_string());
        } else {
            parts.push("Claude: готов".to_string());
        }
    }
    if ag.installed_or_seen {
        if ag.rate_limited {
            parts.push("AG: пауза 429".to_string());
        } else if ag.failed_precondition {
            parts.push("AG: ошибка 400".to_string());
        } else if let Some(ref g5) = ag.orca_gemini_5h {
            if used_mode {
                parts.push(format!(
                    "AG {}%",
                    g5.used_pct.clamp(0.0, 100.0).round() as u32
                ));
            } else {
                let rem = (100.0 - g5.used_pct).clamp(0.0, 100.0);
                parts.push(format!("AG: ост. {}%", rem.round() as u32));
            }
        } else {
            parts.push("AG: готов".to_string());
        }
    }
    if parts.is_empty() {
        None
    } else {
        Some(parts.join(" · "))
    }
}

/// Builds a human-friendly one-line summary for the tray popover (`remaining` mode by default).
pub fn build_tray_summary(
    codex: &CodexQuotaStatus,
    claude: &ClaudeQuotaStatus,
    ag: &AntigravityQuotaStatus,
) -> Option<String> {
    build_tray_summary_with_mode(codex, claude, ag, false)
}

/// Fast, non-network local summary for the tray popover (uses cached Claude data + tail reads + Orca cache).
pub fn collect_tray_quota_summary(
    cache: &QuotaCockpitCacheState,
    buckets: &std::collections::BTreeMap<String, crate::state::schema_v43::ClaudeFileBuckets>,
    now_secs: u64,
) -> Option<String> {
    let home = resolve_home_dir()?;
    let codex_home = resolve_codex_home(&home);
    let mut codex = scan_codex_quota_in(&codex_home, now_secs);
    let mut claude = summarize_claude_from_cache(cache, buckets, now_secs);
    let mut ag = scan_antigravity_quota_in(&home, now_secs);
    if let Some(orca) = orca_cache::read_orca_usage_in_home(&home, now_secs) {
        if let Some(ref cx) = orca.codex {
            orca_cache::apply_orca_codex(&mut codex, cx, now_secs);
        }
        if let Some(ref c) = orca.claude {
            orca_cache::apply_orca_claude(&mut claude, c, now_secs);
        }
        if let Some(ref a) = orca.antigravity {
            orca_cache::apply_orca_antigravity(&mut ag, a);
        }
    }
    build_tray_summary(&codex, &claude, &ag)
}
