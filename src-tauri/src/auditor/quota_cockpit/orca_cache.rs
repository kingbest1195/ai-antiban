//! Passive, read-only local reader for Orca Usage cache (`orca-usage-readings.json`).
//! Zero network calls, zero OAuth token reads, zero PII/email retention.

use std::collections::HashMap;
use std::ffi::OsStr;
use std::fs;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use super::antigravity::{AntigravityQuotaStatus, OrcaQuotaWindow};
use super::claude_agg::ClaudeQuotaStatus;
use super::codex::CodexQuotaStatus;
use super::{FIVE_HOURS_SECS, SEVEN_DAYS_SECS};

const MAX_ORCA_BYTES: u64 = 4 * 1024 * 1024;
const PROFILE_FRESH_SECS: u64 = 24 * 3600;
const GLITCH_ZERO_LOOKBACK_SECS: u64 = 30 * 60;
const GLITCH_RESET_TOLERANCE_SECS: u64 = 120;
pub const ORCA_SOURCE_LABEL: &str = "orca-usage-readings.json";

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct OrcaClaudeCache {
    pub pct_5h: Option<f64>,
    pub resets_5h: Option<u64>,
    pub pct_7d: Option<f64>,
    pub resets_7d: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub updated_at: Option<u64>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct OrcaCodexCache {
    pub session: Option<OrcaQuotaWindow>,
    pub weekly: Option<OrcaQuotaWindow>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub updated_at: Option<u64>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct OrcaAntigravityCache {
    pub gemini_5h: Option<OrcaQuotaWindow>,
    pub gemini_7d: Option<OrcaQuotaWindow>,
    pub third_party_5h: Option<OrcaQuotaWindow>,
    pub third_party_7d: Option<OrcaQuotaWindow>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub updated_at: Option<u64>,
}

#[derive(Debug, Clone, Default)]
pub struct OrcaUsageReadings {
    pub codex: Option<OrcaCodexCache>,
    pub claude: Option<OrcaClaudeCache>,
    pub antigravity: Option<OrcaAntigravityCache>,
}

/// Resolves candidate paths for `orca-usage-readings.json` for a given OS (`"macos"`, `"windows"`, etc.).
pub fn resolve_orca_readings_paths_for(
    home_dir: Option<&Path>,
    app_data: Option<&OsStr>,
    target_os: &str,
) -> Vec<PathBuf> {
    let mut out = Vec::new();
    match target_os {
        "macos" => {
            if let Some(h) = home_dir {
                out.push(h.join("Library/Application Support/orca/orca-usage-readings.json"));
            }
        }
        "windows" => {
            if let Some(ad) = app_data.filter(|s| !s.is_empty()) {
                out.push(
                    PathBuf::from(ad)
                        .join("orca")
                        .join("orca-usage-readings.json"),
                );
            }
            if let Some(h) = home_dir {
                let roaming = h
                    .join("AppData")
                    .join("Roaming")
                    .join("orca")
                    .join("orca-usage-readings.json");
                if !out.contains(&roaming) {
                    out.push(roaming);
                }
            }
        }
        _ => {
            if let Some(h) = home_dir {
                out.push(h.join(".config/orca/orca-usage-readings.json"));
            }
        }
    }
    out
}

/// Resolves the existing `orca-usage-readings.json` path relative to `home_dir` (plus `%APPDATA%` on Windows).
pub fn resolve_orca_readings_path(home_dir: &Path) -> Option<PathBuf> {
    let is_real = super::resolve_home_dir().is_some_and(|sys| {
        sys == home_dir
            || fs::canonicalize(&sys)
                .ok()
                .zip(fs::canonicalize(home_dir).ok())
                .is_some_and(|(a, b)| a == b)
    });
    let app_data = (cfg!(target_os = "windows") && is_real)
        .then(|| std::env::var_os("APPDATA"))
        .flatten();
    resolve_orca_readings_paths_for(Some(home_dir), app_data.as_deref(), std::env::consts::OS)
        .into_iter()
        .find(|p| fs::metadata(p).is_ok_and(|m| m.is_file()))
}

fn norm_ts(raw: u64) -> u64 {
    if raw > 10_000_000_000 {
        raw / 1000
    } else {
        raw
    }
}

#[derive(Debug, Clone, Copy)]
struct RawPoint {
    ts: u64,
    used_pct: f64,
    resets_at: Option<u64>,
    window_secs: u64,
}

fn parse_series_latest(val: &serde_json::Value, metric: &str, now_secs: u64) -> Option<RawPoint> {
    let obj = val.as_object()?;
    let window_secs = obj
        .get("windowMinutes")
        .and_then(|v| v.as_u64())
        .map(|m| m.saturating_mul(60))
        .unwrap_or(if metric.contains("weekly") {
            SEVEN_DAYS_SECS
        } else {
            FIVE_HOURS_SECS
        });
    let mut pts = Vec::new();
    let mut best: Option<RawPoint> = None;
    for pt in obj.get("points")?.as_array()? {
        let arr = pt.as_array()?;
        let (Some(ts), Some(used_pct)) = (
            arr.first().and_then(|v| v.as_u64()).map(norm_ts),
            arr.get(1)
                .and_then(|v| v.as_f64())
                .map(|p| p.clamp(0.0, 100.0)),
        ) else {
            continue;
        };
        if ts > now_secs.saturating_add(300) {
            continue;
        }
        let resets_at = arr
            .get(2)
            .and_then(|v| v.as_u64())
            .map(norm_ts)
            .filter(|&r| r > 0);
        let raw = RawPoint {
            ts,
            used_pct,
            resets_at,
            window_secs,
        };
        pts.push(raw);
        if best.is_none_or(|prev| ts >= prev.ts) {
            best = Some(raw);
        }
    }
    let latest = best?;
    if latest.used_pct == 0.0
        && let Some(reset) = latest.resets_at
        && reset > now_secs.saturating_add(3600)
    {
        let same_cycle = |p: &RawPoint| {
            p.resets_at
                .is_some_and(|r| r.abs_diff(reset) < GLITCH_RESET_TOLERANCE_SECS)
        };
        let has_recent_high = pts.iter().any(|p| {
            p.ts <= latest.ts
                && latest.ts.saturating_sub(p.ts) <= GLITCH_ZERO_LOOKBACK_SECS
                && p.used_pct >= 15.0
                && same_cycle(p)
        });
        if has_recent_high {
            let mut fallback: Option<RawPoint> = None;
            for p in pts {
                if p.ts <= latest.ts
                    && p.used_pct > 0.0
                    && same_cycle(&p)
                    && fallback.is_none_or(|prev| p.ts >= prev.ts)
                {
                    fallback = Some(p);
                }
            }
            if let Some(valid) = fallback {
                return Some(valid);
            }
        }
    }
    Some(latest)
}

fn to_window(pt: Option<RawPoint>, latest_ts: u64, now_secs: u64) -> Option<OrcaQuotaWindow> {
    let pt = pt?;
    match pt.resets_at {
        Some(r) if r > now_secs => Some(OrcaQuotaWindow {
            used_pct: pt.used_pct,
            resets_at: Some(r),
            updated_at: Some(pt.ts),
        }),
        Some(r) => (now_secs.saturating_sub(r) <= SEVEN_DAYS_SECS).then_some(OrcaQuotaWindow {
            used_pct: 0.0,
            resets_at: None,
            updated_at: Some(pt.ts),
        }),
        None if pt.used_pct > 0.0 => {
            (now_secs.saturating_sub(pt.ts) <= pt.window_secs).then_some(OrcaQuotaWindow {
                used_pct: pt.used_pct,
                resets_at: None,
                updated_at: Some(pt.ts),
            })
        }
        None => (now_secs.saturating_sub(latest_ts) <= PROFILE_FRESH_SECS
            && now_secs.saturating_sub(pt.ts) <= SEVEN_DAYS_SECS)
            .then_some(OrcaQuotaWindow {
                used_pct: pt.used_pct,
                resets_at: None,
                updated_at: Some(pt.ts),
            }),
    }
}

#[derive(Default)]
struct ProfileRaw {
    max_ts: u64,
    metrics: HashMap<String, RawPoint>,
}

fn extract_session_weekly_profile(
    profiles: &HashMap<String, ProfileRaw>,
    now_secs: u64,
) -> Option<(
    Option<OrcaQuotaWindow>,
    Option<OrcaQuotaWindow>,
    Option<u64>,
)> {
    type BestProfile = (
        u64,
        Option<OrcaQuotaWindow>,
        Option<OrcaQuotaWindow>,
        Option<u64>,
    );
    let mut best: Option<BestProfile> = None;
    for (k, p) in profiles {
        let s = to_window(p.metrics.get("session").copied(), p.max_ts, now_secs);
        let w = to_window(p.metrics.get("weekly").copied(), p.max_ts, now_secs);
        if s.is_none() && w.is_none() {
            continue;
        }
        let updated_at = (p.max_ts > 0).then_some(p.max_ts);
        let rank = if k == "default" { u64::MAX } else { p.max_ts };
        if best.as_ref().is_none_or(|(prev, ..)| rank > *prev) {
            best = Some((rank, s, w, updated_at));
        }
    }
    best.map(|(_, s, w, updated_at)| (s, w, updated_at))
}

fn extract_claude_cache(
    profiles: &HashMap<String, ProfileRaw>,
    now_secs: u64,
) -> Option<OrcaClaudeCache> {
    let (s, w, updated_at) = extract_session_weekly_profile(profiles, now_secs)?;
    Some(OrcaClaudeCache {
        pct_5h: s.as_ref().map(|x| x.used_pct),
        resets_5h: s.as_ref().and_then(|x| x.resets_at),
        pct_7d: w.as_ref().map(|x| x.used_pct),
        resets_7d: w.as_ref().and_then(|x| x.resets_at),
        updated_at,
    })
}

fn extract_codex_cache(
    profiles: &HashMap<String, ProfileRaw>,
    now_secs: u64,
) -> Option<OrcaCodexCache> {
    let (session, weekly, updated_at) = extract_session_weekly_profile(profiles, now_secs)?;
    Some(OrcaCodexCache {
        session,
        weekly,
        updated_at,
    })
}

fn extract_ag_cache(
    profiles: &HashMap<String, ProfileRaw>,
    now_secs: u64,
) -> Option<OrcaAntigravityCache> {
    let mut best: Option<(u64, OrcaAntigravityCache)> = None;
    for p in profiles.values() {
        let g5 = to_window(p.metrics.get("gemini-5h").copied(), p.max_ts, now_secs);
        let g7 = to_window(p.metrics.get("gemini-weekly").copied(), p.max_ts, now_secs);
        let tp5 = to_window(p.metrics.get("3p-5h").copied(), p.max_ts, now_secs);
        let tp7 = to_window(p.metrics.get("3p-weekly").copied(), p.max_ts, now_secs);
        let score = [g5.as_ref(), g7.as_ref(), tp5.as_ref(), tp7.as_ref()]
            .into_iter()
            .flatten()
            .count() as u64;
        if score == 0 {
            continue;
        }
        let updated_at = (p.max_ts > 0).then_some(p.max_ts);
        let rank = p.max_ts.saturating_mul(10).saturating_add(score);
        if best.as_ref().is_none_or(|(prev, _)| rank > *prev) {
            best = Some((
                rank,
                OrcaAntigravityCache {
                    gemini_5h: g5,
                    gemini_7d: g7,
                    third_party_5h: tp5,
                    third_party_7d: tp7,
                    updated_at,
                },
            ));
        }
    }
    best.map(|(_, c)| c)
}

/// Parses `orca-usage-readings.json` at `path` safely without keeping any profile keys or emails.
pub fn read_orca_usage_from_path(path: &Path, now_secs: u64) -> Option<OrcaUsageReadings> {
    let meta = fs::metadata(path).ok()?;
    if !meta.is_file() || meta.len() == 0 || meta.len() > MAX_ORCA_BYTES {
        return None;
    }
    let root: serde_json::Value = serde_json::from_slice(&fs::read(path).ok()?).ok()?;
    let series = root.get("series")?.as_object()?;
    let mut codex_profiles: HashMap<String, ProfileRaw> = HashMap::new();
    let mut claude_profiles: HashMap<String, ProfileRaw> = HashMap::new();
    let mut ag_profiles: HashMap<String, ProfileRaw> = HashMap::new();

    for (key, val) in series {
        let mut parts = key.splitn(4, '|');
        let (_, Some(prov), Some(prof), Some(metric)) =
            (parts.next(), parts.next(), parts.next(), parts.next())
        else {
            continue;
        };
        let target = match prov {
            "codex" if matches!(metric, "session" | "weekly") => &mut codex_profiles,
            "claude" if matches!(metric, "session" | "weekly") => &mut claude_profiles,
            "antigravity"
                if matches!(
                    metric,
                    "gemini-5h" | "gemini-weekly" | "3p-5h" | "3p-weekly"
                ) =>
            {
                &mut ag_profiles
            }
            _ => continue,
        };
        if let Some(pt) = parse_series_latest(val, metric, now_secs) {
            let entry = target.entry(prof.to_string()).or_default();
            entry.max_ts = entry.max_ts.max(pt.ts);
            entry.metrics.insert(metric.to_string(), pt);
        }
    }

    let codex = extract_codex_cache(&codex_profiles, now_secs);
    let claude = extract_claude_cache(&claude_profiles, now_secs);
    let antigravity = extract_ag_cache(&ag_profiles, now_secs);
    (codex.is_some() || claude.is_some() || antigravity.is_some()).then_some(OrcaUsageReadings {
        codex,
        claude,
        antigravity,
    })
}

/// Reads `orca-usage-readings.json` relative to `home_dir` if present and fresh.
pub fn read_orca_usage_in_home(home_dir: &Path, now_secs: u64) -> Option<OrcaUsageReadings> {
    read_orca_usage_from_path(&resolve_orca_readings_path(home_dir)?, now_secs)
}

pub fn apply_orca_codex(status: &mut CodexQuotaStatus, orca: &OrcaCodexCache, now_secs: u64) {
    if orca.session.is_none() && orca.weekly.is_none() {
        return;
    }
    status.installed_or_seen = true;
    let rollout_updated = status.updated_at.unwrap_or(0);
    let orca_updated = orca.updated_at.unwrap_or(0);
    let orca_has_active_session = orca
        .session
        .as_ref()
        .is_some_and(|w| w.resets_at.is_some_and(|r| r > now_secs));
    let orca_has_active_weekly = orca
        .weekly
        .as_ref()
        .is_some_and(|w| w.resets_at.is_some_and(|r| r > now_secs));
    let orca_is_fresh = orca_has_active_session
        || orca_has_active_weekly
        || (orca_updated > 0 && now_secs.saturating_sub(orca_updated) <= PROFILE_FRESH_SECS);
    if !orca_is_fresh {
        return;
    }
    let orca_newer = orca_updated > rollout_updated;
    let primary_missing_or_expired = status.primary_used_percent.is_none()
        || status.window_expired
        || status.primary_resets_at.is_none();
    let secondary_missing_or_expired =
        status.secondary_used_percent.is_none() || status.secondary_resets_at.is_none();

    let mut applied = false;
    if let Some(ref s) = orca.session
        && (orca_newer
            || (primary_missing_or_expired
                && (orca_has_active_session || status.primary_used_percent.is_none())))
    {
        let used = s.used_pct.clamp(0.0, 100.0);
        status.primary_used_percent = Some(used);
        status.primary_remaining_pct = Some((100.0 - used).clamp(0.0, 100.0));
        status.primary_resets_at = s.resets_at;
        status.primary_reset_in_secs = s.resets_at.map(|r| r.saturating_sub(now_secs));
        if status.primary_window_minutes.is_none() {
            status.primary_window_minutes = Some(300);
        }
        status.window_expired = false;
        applied = true;
    }
    if let Some(ref w) = orca.weekly
        && (orca_newer
            || (secondary_missing_or_expired
                && (orca_has_active_weekly || status.secondary_used_percent.is_none())))
    {
        let used = w.used_pct.clamp(0.0, 100.0);
        status.secondary_used_percent = Some(used);
        status.secondary_remaining_pct = Some((100.0 - used).clamp(0.0, 100.0));
        status.secondary_resets_at = w.resets_at;
        status.secondary_reset_in_secs = w.resets_at.map(|r| r.saturating_sub(now_secs));
        if status.secondary_window_minutes.is_none() {
            status.secondary_window_minutes = Some(10080);
        }
        applied = true;
    }
    if applied && let Some(ts) = orca.updated_at {
        status.updated_at = Some(status.updated_at.map_or(ts, |prev| prev.max(ts)));
    }
}

pub fn apply_orca_claude(status: &mut ClaudeQuotaStatus, orca: &OrcaClaudeCache, now_secs: u64) {
    if orca.pct_5h.is_none() && orca.pct_7d.is_none() {
        return;
    }
    status.installed_or_seen = true;
    status.orca_5h_used_pct = orca.pct_5h;
    status.orca_5h_resets_at = orca.resets_5h;
    status.orca_7d_used_pct = orca.pct_7d;
    status.orca_7d_resets_at = orca.resets_7d;
    status.orca_source = Some(ORCA_SOURCE_LABEL.to_string());
    if !status.window_5h_active
        && let Some(r) = orca.resets_5h
        && r > now_secs
    {
        status.window_5h_active = true;
        status.window_5h_resets_at = Some(r);
        status.window_5h_reset_in_secs = Some(r - now_secs);
    }
}

pub fn apply_orca_antigravity(status: &mut AntigravityQuotaStatus, orca: &OrcaAntigravityCache) {
    if orca.gemini_5h.is_none()
        && orca.gemini_7d.is_none()
        && orca.third_party_5h.is_none()
        && orca.third_party_7d.is_none()
    {
        return;
    }
    status.installed_or_seen = true;
    status.orca_gemini_5h = orca.gemini_5h.clone();
    status.orca_gemini_7d = orca.gemini_7d.clone();
    status.orca_third_party_5h = orca.third_party_5h.clone();
    status.orca_third_party_7d = orca.third_party_7d.clone();
    if !status.rate_limited && status.cli_log_path.is_none() && !status.oauth_token_present {
        status.source_label = "По кэшу Orca".to_string();
    }
}
