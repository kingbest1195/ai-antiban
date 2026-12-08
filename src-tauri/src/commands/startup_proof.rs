//! "Startup Proof": proves to the user that protection was switched on before the AI desktop
//! apps started talking to the network - or honestly says it was not.
//!
//! Verdicts compare the app's own main-process start with `protection_on_ms` (NOT with the start of
//! the Zastava process, otherwise a Zastava restart would produce a false verdict).

use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use super::error_fmt::{cmd_err, cmd_task_err};
use crate::cowork_guard::proc_start::{AiAppStart, running_ai_app_starts};
use crate::diagnostics::{StartupTimeline, startup_log_path, timeline_snapshot};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum StartupVerdict {
    /// App started after protection was on: all of its traffic went through Zastava.
    AfterProtection,
    /// App started earlier: it must be restarted for its whole traffic to be protected.
    BeforeProtection,
    /// Protection not yet on, or the app start time is unavailable.
    Unknown,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StartupProofApp {
    pub name: String,
    pub started_at_ms: Option<u64>,
    pub verdict: StartupVerdict,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StartupProof {
    pub process_started_ms: u64,
    pub proxy_bound_ms: Option<u64>,
    pub protection_on_ms: Option<u64>,
    pub protection_delay_ms: Option<u64>,
    pub apps: Vec<StartupProofApp>,
    pub log_path: Option<String>,
}

/// Verdict for one app: `app_started_ms >= protection_on_ms` means the app began after protection.
pub fn startup_verdict(
    app_started_ms: Option<u64>,
    protection_on_ms: Option<u64>,
) -> StartupVerdict {
    match (app_started_ms, protection_on_ms) {
        (Some(app), Some(on)) if app >= on => StartupVerdict::AfterProtection,
        (Some(_), Some(_)) => StartupVerdict::BeforeProtection,
        _ => StartupVerdict::Unknown,
    }
}

/// Pure assembly of the proof payload from the timeline and a process snapshot.
pub fn build_startup_proof(
    timeline: &StartupTimeline,
    apps: &[AiAppStart],
    log_path: Option<&Path>,
) -> StartupProof {
    StartupProof {
        process_started_ms: timeline.process_started_ms,
        proxy_bound_ms: timeline.proxy_bound_ms,
        protection_on_ms: timeline.protection_on_ms,
        protection_delay_ms: timeline.protection_delay_ms(),
        apps: apps
            .iter()
            .map(|a| StartupProofApp {
                name: a.name.to_string(),
                started_at_ms: Some(a.started_at_ms),
                verdict: startup_verdict(Some(a.started_at_ms), timeline.protection_on_ms),
            })
            .collect(),
        log_path: log_path.map(|p| p.to_string_lossy().into_owned()),
    }
}

#[tauri::command]
pub async fn get_startup_proof() -> Result<StartupProof, String> {
    let timeline = timeline_snapshot();
    let log_path = startup_log_path();
    // Read-only OS probe; skipped in dry-run so tests never touch the real process table.
    let apps = if crate::sysproxy::os_effects_enabled() {
        tokio::task::spawn_blocking(running_ai_app_starts)
            .await
            .map_err(|e| cmd_task_err("Startup proof", e))?
    } else {
        Vec::new()
    };
    Ok(build_startup_proof(&timeline, &apps, log_path.as_deref()))
}

/// Folder to open for `log` (its parent), creating it so the opener never fails on a fresh install.
fn log_folder(log: &Path) -> Result<PathBuf, String> {
    let dir = log
        .parent()
        .ok_or_else(|| "Некорректный путь к журналу запуска.".to_string())?;
    std::fs::create_dir_all(dir).map_err(|e| {
        cmd_err(
            "OS_PERMISSION_DENIED",
            format!("Не удалось создать папку журнала: {e}"),
        )
    })?;
    Ok(dir.to_path_buf())
}

#[tauri::command]
pub async fn open_startup_log() -> Result<(), String> {
    let log =
        startup_log_path().ok_or_else(|| "Путь к журналу запуска ещё не определён.".to_string())?;
    let folder = log_folder(&log)?;
    if !crate::sysproxy::os_effects_enabled() {
        return Ok(());
    }

    #[cfg(target_os = "windows")]
    {
        let _ = &log;
        crate::win_native::shell::open_path(&folder)
    }
    #[cfg(not(target_os = "windows"))]
    {
        let mut cmd = crate::sysproxy::silent_command(if cfg!(target_os = "macos") {
            "open"
        } else {
            "xdg-open"
        });
        if cfg!(target_os = "macos") && log.is_file() {
            cmd.arg("-R").arg(&log); // reveal the file itself in Finder
        } else {
            cmd.arg(&folder);
        }
        cmd.spawn().map(|_| ()).map_err(|e| {
            cmd_err(
                "OS_SETTINGS_OPEN_FAILED",
                format!("Не удалось открыть журнал запуска: {e}"),
            )
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tl(started: u64, on: Option<u64>) -> StartupTimeline {
        StartupTimeline {
            process_started_ms: started,
            proxy_bound_ms: Some(started + 40),
            protection_on_ms: on,
        }
    }

    #[test]
    fn verdict_before_after_unknown() {
        assert_eq!(
            startup_verdict(Some(2_000), Some(1_000)),
            StartupVerdict::AfterProtection
        );
        assert_eq!(
            startup_verdict(Some(1_000), Some(1_000)),
            StartupVerdict::AfterProtection
        );
        assert_eq!(
            startup_verdict(Some(999), Some(1_000)),
            StartupVerdict::BeforeProtection
        );
        assert_eq!(startup_verdict(None, Some(1_000)), StartupVerdict::Unknown);
        assert_eq!(startup_verdict(Some(5), None), StartupVerdict::Unknown);
        assert_eq!(startup_verdict(None, None), StartupVerdict::Unknown);
    }

    #[test]
    fn zastava_restart_compares_against_protection_on_not_process_start() {
        // App started at 5_000. Zastava was (re)started at 9_000 and enabled protection at 9_300:
        // the app predates protection -> before.
        let apps = [AiAppStart {
            name: "Claude",
            started_at_ms: 5_000,
        }];
        let p = build_startup_proof(&tl(9_000, Some(9_300)), &apps, None);
        assert_eq!(p.apps[0].verdict, StartupVerdict::BeforeProtection);
        // App started between Zastava start (9_000) and protection_on (9_300): still BEFORE protection.
        let apps = [AiAppStart {
            name: "Claude",
            started_at_ms: 9_100,
        }];
        let p = build_startup_proof(&tl(9_000, Some(9_300)), &apps, None);
        assert_eq!(p.apps[0].verdict, StartupVerdict::BeforeProtection);
        // App started after protection -> ok.
        let apps = [AiAppStart {
            name: "Claude",
            started_at_ms: 9_301,
        }];
        let p = build_startup_proof(&tl(9_000, Some(9_300)), &apps, None);
        assert_eq!(p.apps[0].verdict, StartupVerdict::AfterProtection);
    }

    #[test]
    fn json_contract_has_exact_field_names() {
        let apps = [
            AiAppStart {
                name: "ChatGPT",
                started_at_ms: 2_000,
            },
            AiAppStart {
                name: "Cursor",
                started_at_ms: 500,
            },
        ];
        let p = build_startup_proof(&tl(1_000, Some(1_400)), &apps, Some(Path::new("/l/a.log")));
        let v = serde_json::to_value(&p).expect("json");
        assert_eq!(v["process_started_ms"], 1_000);
        assert_eq!(v["proxy_bound_ms"], 1_040);
        assert_eq!(v["protection_on_ms"], 1_400);
        assert_eq!(v["protection_delay_ms"], 400);
        assert_eq!(v["log_path"], "/l/a.log");
        assert_eq!(v["apps"][0]["name"], "ChatGPT");
        assert_eq!(v["apps"][0]["started_at_ms"], 2_000);
        assert_eq!(v["apps"][0]["verdict"], "after_protection");
        assert_eq!(v["apps"][1]["verdict"], "before_protection");
    }

    #[test]
    fn protection_not_on_yields_unknown_and_null_delay() {
        let apps = [AiAppStart {
            name: "Claude",
            started_at_ms: 2_000,
        }];
        let p = build_startup_proof(&tl(1_000, None), &apps, None);
        assert_eq!(p.protection_delay_ms, None);
        assert_eq!(p.apps[0].verdict, StartupVerdict::Unknown);
        let v = serde_json::to_value(&p).expect("json");
        assert!(v["protection_on_ms"].is_null() && v["log_path"].is_null());
        assert_eq!(v["apps"][0]["verdict"], "unknown");
    }
}
