//! Layer 2 (Claude Desktop honest detector) & Layer 3 (Proof-of-Privacy live process verifier).

use std::path::{Path, PathBuf};

use super::journal::{ClaudeTelemetryJournal, JournalEntryState, TelemetryTarget};
use super::{ClaudePrivacyVerificationStatus, LiveClaudeProcess, env_vars_for_settings};
use crate::auditor::geo_matrix::ProviderId;
use crate::auditor::profile_switcher::resolve_ai_app_data_dirs_for_platform;
use crate::state::ClaudeTelemetryProfile;
use crate::sysproxy::fs::Fs;
use crate::sysproxy::jsonc;
use crate::sysproxy::{Os, SystemProbe};

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ClaudeDesktopDetection {
    pub detected: bool,
    pub dirs: Vec<String>,
    pub config_exists: bool,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ConfigLayerCheck {
    pub all_ok: bool,
    pub unapplied_targets: Vec<String>,
}

/// Layer 2 honest Claude Desktop detector via `resolve_ai_app_data_dirs_for_platform(Anthropic)`.
pub fn detect_claude_desktop(home: Option<&Path>) -> ClaudeDesktopDetection {
    let os = match Os::current() {
        Os::Macos => "macos",
        Os::Windows => "windows",
        Os::Linux => "linux",
    };
    let appdata = std::env::var_os("APPDATA").map(PathBuf::from);
    let local_appdata = std::env::var_os("LOCALAPPDATA").map(PathBuf::from);
    detect_claude_desktop_with(os, home, appdata.as_deref(), local_appdata.as_deref())
}

pub fn detect_claude_desktop_with(
    os: &str,
    home: Option<&Path>,
    appdata: Option<&Path>,
    local_appdata: Option<&Path>,
) -> ClaudeDesktopDetection {
    let dirs = resolve_ai_app_data_dirs_for_platform(
        ProviderId::Anthropic,
        os,
        home,
        appdata,
        local_appdata,
    );
    let existing_dirs: Vec<PathBuf> = dirs.into_iter().filter(|d| d.is_dir()).collect();
    let config_exists = existing_dirs
        .iter()
        .any(|d| d.join("claude_desktop_config.json").is_file());
    ClaudeDesktopDetection {
        detected: !existing_dirs.is_empty(),
        dirs: existing_dirs
            .into_iter()
            .map(|d| d.to_string_lossy().into_owned())
            .collect(),
        config_exists,
    }
}

/// Checks that every target `settings.json` has all required `env` keys and no pending/failed
/// journal entries remain for `profile`.
pub fn verify_config_layer(
    fs: &dyn Fs,
    settings_paths: &[PathBuf],
    profile: ClaudeTelemetryProfile,
    journal: &ClaudeTelemetryJournal,
) -> ConfigLayerCheck {
    if profile == ClaudeTelemetryProfile::Off {
        return ConfigLayerCheck {
            all_ok: true,
            unapplied_targets: Vec::new(),
        };
    }

    let expected = env_vars_for_settings(profile);
    let mut unapplied = Vec::new();

    for path in settings_paths {
        let path_str = path.to_string_lossy().into_owned();
        let has_pending = journal.entries.iter().any(|e| {
            e.state == JournalEntryState::Pending
                && matches!(&e.target, TelemetryTarget::JsonEnvKey { file, .. } if file == &path_str)
        });
        if has_pending {
            unapplied.push(path_str);
            continue;
        }
        let Ok(Some(bytes)) = fs.read(path) else {
            unapplied.push(path_str);
            continue;
        };
        let Ok(text) = String::from_utf8(bytes) else {
            unapplied.push(path_str);
            continue;
        };
        if jsonc::is_blank(&text) {
            unapplied.push(path_str);
            continue;
        }
        let mut ok = true;
        for (k, v) in &expected {
            let found = jsonc::get(&text, &["env", k])
                .ok()
                .flatten()
                .and_then(|f| serde_json::from_str::<serde_json::Value>(f.raw).ok())
                .and_then(|val| val.as_str().map(str::to_string));
            if found.as_deref() != Some(*v) {
                ok = false;
                break;
            }
        }
        if !ok {
            unapplied.push(path_str);
        }
    }

    ConfigLayerCheck {
        all_ok: unapplied.is_empty(),
        unapplied_targets: unapplied,
    }
}

/// Parses BSD/POSIX `ps -o etime=` duration (`mm:ss`, `hh:mm:ss`, or `dd-hh:mm:ss`) into seconds.
pub fn parse_ps_etime_secs(etime: &str) -> Option<u64> {
    let trimmed = etime.trim();
    if trimmed.is_empty() {
        return None;
    }
    let (days, rest) = match trimmed.split_once('-') {
        Some((d, r)) => (d.trim().parse::<u64>().ok()?, r),
        None => (0, trimmed),
    };
    let parts: Vec<u64> = rest
        .split(':')
        .map(|p| p.trim().parse::<u64>().ok())
        .collect::<Option<Vec<_>>>()?;
    let (hours, mins, secs) = match parts.as_slice() {
        [m, s] => (0, *m, *s),
        [h, m, s] => (*h, *m, *s),
        _ => return None,
    };
    Some(
        days.saturating_mul(86_400)
            .saturating_add(hours.saturating_mul(3_600))
            .saturating_add(mins.saturating_mul(60))
            .saturating_add(secs),
    )
}

/// Returns `true` when an executable path or process name belongs to `claude` CLI or `Claude` Desktop.
pub fn is_claude_process_name(raw_name: &str) -> bool {
    let base = raw_name
        .trim()
        .rsplit(['/', '\\'])
        .next()
        .unwrap_or("")
        .trim();
    let lower = base.to_ascii_lowercase();
    let stem = lower.strip_suffix(".exe").unwrap_or(&lower);
    stem == "claude" || stem.starts_with("claude helper")
}

/// Parses `ps -axo pid=,etime=,comm=` output for live `claude` / `Claude` processes.
pub fn parse_ps_claude_processes(output: &str, now_unix: u64) -> Vec<(u32, String, Option<u64>)> {
    let mut out = Vec::new();
    for line in output.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let mut parts = trimmed.splitn(3, char::is_whitespace);
        let Some(pid_str) = parts.next().map(str::trim).filter(|s| !s.is_empty()) else {
            continue;
        };
        let rest = trimmed[pid_str.len()..].trim_start();
        let Some(etime_end) = rest.find(char::is_whitespace) else {
            continue;
        };
        let etime_str = &rest[..etime_end];
        let comm = rest[etime_end..].trim();
        let Ok(pid) = pid_str.parse::<u32>() else {
            continue;
        };
        if !is_claude_process_name(comm) {
            continue;
        }
        let started = parse_ps_etime_secs(etime_str).map(|secs| now_unix.saturating_sub(secs));
        let name = comm.rsplit(['/', '\\']).next().unwrap_or(comm).to_string();
        out.push((pid, name, started));
    }
    out
}

/// Probes live `claude` / `Claude` processes and their start timestamps (Zero-LOLBin on Windows).
pub fn probe_live_claude_processes(
    probe: &dyn SystemProbe,
    os: Os,
    now_unix: u64,
) -> Vec<(u32, String, Option<u64>)> {
    match os {
        Os::Macos | Os::Linux => probe
            .run("ps", &["-axo", "pid=,etime=,comm="])
            .map(|out| parse_ps_claude_processes(&out, now_unix))
            .unwrap_or_default(),
        Os::Windows => {
            if !crate::sysproxy::os_effects_enabled() {
                return Vec::new();
            }
            let Ok(list) = crate::win_native::process::list_processes() else {
                return Vec::new();
            };
            list.into_iter()
                .filter(|p| is_claude_process_name(&p.exe_name))
                .map(|p| {
                    let started = crate::win_native::process::query_process_start_unix(p.pid).ok();
                    (p.pid, p.exe_name, started)
                })
                .collect()
        }
    }
}

/// Computes Proof-of-Privacy status by comparing `applied_at_unix` with live process start times.
pub fn compute_verification_status(
    profile: ClaudeTelemetryProfile,
    applied_at_unix: Option<u64>,
    config_ok: bool,
    gateway_shield_active: bool,
    raw_processes: &[(u32, String, Option<u64>)],
) -> (ClaudePrivacyVerificationStatus, Vec<LiveClaudeProcess>) {
    let live: Vec<LiveClaudeProcess> = raw_processes
        .iter()
        .map(|(pid, name, started)| {
            let needs_restart = profile.is_active()
                && applied_at_unix.is_some_and(|applied| started.is_some_and(|s| s < applied));
            LiveClaudeProcess {
                pid: *pid,
                name: name.clone(),
                started_at_unix: *started,
                needs_restart,
            }
        })
        .collect();

    if !profile.is_active() {
        return (ClaudePrivacyVerificationStatus::Off, live);
    }
    if !config_ok {
        return (ClaudePrivacyVerificationStatus::PartialConfigOnly, live);
    }
    if live.iter().any(|p| p.needs_restart) {
        return (ClaudePrivacyVerificationStatus::PartialRestartNeeded, live);
    }
    if !gateway_shield_active {
        return (ClaudePrivacyVerificationStatus::PartialConfigOnly, live);
    }
    (ClaudePrivacyVerificationStatus::Protected, live)
}
