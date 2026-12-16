//! Agent Environment Hygiene Shield (`F4`):
//! - Read-only hook & settings scanner (`hooks.rs`, Free)
//! - Read-only hidden Unicode injector scanner (`unicode.rs`, Free)
//! - Safe 1-click remediation with private backup & rollback (`remediate.rs`, Free)
//! - Config integrity pinning & tamper verification (`pinning.rs`, Pro)

pub mod backup;
pub mod hooks;
pub mod pinning;
pub mod remediate;
pub mod unicode;

#[cfg(test)]
mod tests;

use std::collections::HashSet;
use std::fs;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use crate::bunker::project_discover::{discover_teleport_projects_in, is_macos_tcc_protected_dir};
use crate::licensing::resolve_pro_access_from_state;
use crate::state::AppState;

pub use hooks::{HookDisableResult, HookFinding, HygieneSeverity, scan_hooks_in};
pub use pinning::{
    PinEnvironmentResult, PinVerificationEntry, PinVerificationSummary, PinVerifyStatus,
    compute_file_sha256, discover_pin_targets, pin_agent_configs_in, verify_agent_pins,
};
pub use remediate::{
    HygieneBackupEntry, HygieneFixAllResult, HygieneFixResult, HygieneRestoreResult,
    clean_unicode_file_in, disable_problematic_hook_in, fix_all_agent_hygiene_in,
    fix_enable_all_mcp_in, restore_agent_hygiene_backup_in,
};
pub use unicode::{UnicodeFinding, scan_file_for_unicode, scan_unicode_in};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AgentHygieneReport {
    pub checked_at: u64,
    pub pro_allowed: bool,
    pub overall_status: HygieneSeverity,
    pub scanned_project_dirs: Vec<String>,
    pub hook_findings: Vec<HookFinding>,
    pub unicode_findings: Vec<UnicodeFinding>,
    pub pin_verifications: Vec<PinVerificationEntry>,
    pub discovered_pin_targets: Vec<String>,
    pub pins_count: usize,
    pub tamper_detected: bool,
    pub alert_dispatched: bool,
    pub summary: String,
}

fn push_unique_dir(p: &Path, seen: &mut HashSet<PathBuf>, dirs: &mut Vec<PathBuf>) {
    if !p.is_dir() {
        return;
    }
    let key = fs::canonicalize(p).unwrap_or_else(|_| p.to_path_buf());
    if seen.insert(key.clone()) {
        dirs.push(key);
    }
}

/// Resolves project directories to inspect: explicit `project_dir` (if provided) plus
/// real projects listed in `~/.claude.json` and common workspace folders (deduplicated, <= 8,
/// excluding `home_dir` so `~/.claude` is never double-scanned as a project).
/// On macOS, `~/.claude.json` entries inside `~/Documents`, `~/Desktop`, or `~/Downloads` are
/// skipped unless the user explicitly provided that `project_dir`.
pub fn resolve_hygiene_project_dirs(
    home_dir: &Path,
    explicit_project_dir: Option<&Path>,
) -> Vec<PathBuf> {
    resolve_hygiene_project_dirs_with(home_dir, explicit_project_dir, cfg!(target_os = "macos"))
}

pub(crate) fn resolve_hygiene_project_dirs_with(
    home_dir: &Path,
    explicit_project_dir: Option<&Path>,
    filter_macos_tcc: bool,
) -> Vec<PathBuf> {
    let mut dirs = Vec::new();
    let mut seen = HashSet::new();
    let home_key = fs::canonicalize(home_dir).unwrap_or_else(|_| home_dir.to_path_buf());
    seen.insert(home_key);

    if let Some(explicit) = explicit_project_dir {
        push_unique_dir(explicit, &mut seen, &mut dirs);
    }

    let claude_json = home_dir.join(".claude.json");
    if let Ok(raw) = fs::read_to_string(&claude_json)
        && let Ok(val) = serde_json::from_str::<serde_json::Value>(&raw)
        && let Some(obj) = val.get("projects").and_then(|v| v.as_object())
    {
        let mut keys: Vec<&String> = obj.keys().collect();
        keys.sort();
        for k in keys {
            if dirs.len() >= 8 {
                break;
            }
            let p = Path::new(k);
            if filter_macos_tcc && is_macos_tcc_protected_dir(home_dir, p) {
                continue;
            }
            push_unique_dir(p, &mut seen, &mut dirs);
        }
    }

    if dirs.is_empty() {
        for disc in discover_teleport_projects_in(home_dir, &[]) {
            if dirs.len() >= 8 {
                break;
            }
            let p = Path::new(&disc.path);
            if filter_macos_tcc && is_macos_tcc_protected_dir(home_dir, p) {
                continue;
            }
            push_unique_dir(p, &mut seen, &mut dirs);
        }
    }

    dirs
}

fn compute_overall_status(
    hooks: &[HookFinding],
    unicode: &[UnicodeFinding],
    tamper_detected: bool,
) -> HygieneSeverity {
    if tamper_detected
        || hooks
            .iter()
            .any(|h| h.severity == HygieneSeverity::Critical)
        || unicode
            .iter()
            .any(|u| u.severity == HygieneSeverity::Critical)
    {
        return HygieneSeverity::Critical;
    }
    if hooks.iter().any(|h| h.severity == HygieneSeverity::Warning)
        || unicode
            .iter()
            .any(|u| u.severity == HygieneSeverity::Warning)
    {
        return HygieneSeverity::Warning;
    }
    HygieneSeverity::Ok
}

fn build_hygiene_summary(
    hooks: &[HookFinding],
    unicode: &[UnicodeFinding],
    tamper_detected: bool,
    pins_count: usize,
) -> String {
    if tamper_detected {
        return "Файл настроек изменился без вашего подтверждения.".to_string();
    }
    let actionable_hooks = hooks
        .iter()
        .filter(|h| {
            matches!(
                h.severity,
                HygieneSeverity::Warning | HygieneSeverity::Critical
            )
        })
        .count();
    if actionable_hooks == 0 && unicode.is_empty() {
        return if pins_count > 0 {
            format!("Всё в порядке · защищено файлов настроек: {pins_count}.")
        } else {
            "Всё в порядке: мешающих скриптов и скрытых символов не найдено.".to_string()
        };
    }
    format!(
        "Нужна проверка: скрипты и настройки — {actionable_hooks}, скрытые символы — {}.",
        unicode.len()
    )
}

/// Runs a full read-only Agent Hygiene audit (hooks + Unicode + SHA-256 pin verification).
/// Never modifies or deletes any user files.
pub async fn run_agent_hygiene_scan_in(
    state: &AppState,
    home_dir: &Path,
    explicit_project_dir: Option<&Path>,
    now_secs: u64,
) -> Result<(AgentHygieneReport, usize), String> {
    let data = state.get_data().await;
    let pro_allowed =
        resolve_pro_access_from_state(&data.v43.pro_entitlement, now_secs).is_pro_allowed();
    let pins = data.v43.agent_hygiene_pins.clone();
    let pins_count = pins.len();

    let home = home_dir.to_path_buf();
    let explicit = explicit_project_dir.map(Path::to_path_buf);

    let (proj_dirs, hook_findings, unicode_findings, pin_summary, pin_targets) =
        tokio::task::spawn_blocking(move || {
            let proj_dirs = resolve_hygiene_project_dirs(&home, explicit.as_deref());
            let hook_findings = scan_hooks_in(&home, &proj_dirs);
            let unicode_findings = scan_unicode_in(&home, &proj_dirs);
            let pin_summary = verify_agent_pins(&pins);
            let pin_targets = discover_pin_targets(&home, &proj_dirs);
            (
                proj_dirs,
                hook_findings,
                unicode_findings,
                pin_summary,
                pin_targets,
            )
        })
        .await
        .map_err(|e| format!("Agent hygiene scan task failed: {e}"))?;

    let overall_status = compute_overall_status(
        &hook_findings,
        &unicode_findings,
        pin_summary.tamper_detected,
    );
    let summary = build_hygiene_summary(
        &hook_findings,
        &unicode_findings,
        pin_summary.tamper_detected,
        pins_count,
    );

    let report = AgentHygieneReport {
        checked_at: now_secs,
        pro_allowed,
        overall_status,
        scanned_project_dirs: proj_dirs
            .into_iter()
            .map(|p| p.to_string_lossy().into_owned())
            .collect(),
        hook_findings,
        unicode_findings,
        pin_verifications: pin_summary.entries,
        discovered_pin_targets: pin_targets
            .into_iter()
            .map(|p| p.to_string_lossy().into_owned())
            .collect(),
        pins_count,
        tamper_detected: pin_summary.tamper_detected,
        alert_dispatched: false,
        summary,
    };

    Ok((report, pin_summary.tampered_count))
}
