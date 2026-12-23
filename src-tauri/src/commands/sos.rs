//! Tauri commands for the proactive Persona Risk Index and behavioral self-check toggles.

use tauri::Manager;

use super::AppContext;
use super::error_fmt::{cmd_err, cmd_task_err};
use crate::auditor::Auditor;
use crate::auditor::RiskReport;
use crate::auditor::geo_matrix::ProviderId;
use crate::auditor::network::current_timestamp;
use crate::auditor::persona_risk::{
    PersonaRiskInput, PersonaRiskReport, PersonaSelfCheckPatch, evaluate_persona_risk,
};
use crate::clean_room::detector_env::{DetectorEnv, RealDetectorEnv};
use crate::state::{AppStateData, CleanProfileStatus};

fn has_active_clean_room_profile(state_data: &AppStateData) -> bool {
    state_data
        .clean_room
        .profiles
        .iter()
        .any(|p| p.status != CleanProfileStatus::Tainted)
}

pub(crate) fn evaluate_persona_risk_for_sos(
    state_data: &AppStateData,
    risk_report: Option<&RiskReport>,
    sysproxy_active: bool,
    os_tz: Option<&str>,
    browser_traces_on_disk: bool,
    has_desktop_traces: bool,
    now_secs: u64,
) -> PersonaRiskReport {
    let clean_room_isolated = has_active_clean_room_profile(state_data);
    let effective_browser_traces = browser_traces_on_disk && !clean_room_isolated;

    let mut report = evaluate_persona_risk(&PersonaRiskInput {
        state_data,
        risk_report,
        sysproxy_active,
        os_tz,
        has_personal_browser_traces: effective_browser_traces,
        has_desktop_traces,
        now_secs,
    });

    if clean_room_isolated
        && browser_traces_on_disk
        && sysproxy_active
        && !has_desktop_traces
        && let Some(factor) = report
            .factors
            .iter_mut()
            .find(|f| f.id == "tech_unprotected_browser_traces")
    {
        factor.detail =
            "Работаете через Чистую комнату — обычный браузер на диске не учитывается.".to_string();
    }

    report
}

async fn build_persona_risk_report(
    app: &tauri::AppHandle,
    state: &AppContext,
    auditor: &Auditor,
) -> PersonaRiskReport {
    let state_data = state.get_data().await;
    let risk_report = auditor
        .evaluate_all(ProviderId::Anthropic, state, false)
        .await
        .ok();
    let data_dir = app.path().app_data_dir().ok();

    let (sysproxy_active, os_tz, has_personal_browser_traces, has_desktop_traces) =
        tokio::task::spawn_blocking(move || {
            let sysproxy_active = crate::sysproxy::is_sysproxy_active();
            let os_tz = data_dir
                .as_deref()
                .and_then(|d| crate::os_tz::get_os_timezone_sync_status(d).ok())
                .and_then(|s| s.current_os_tz);
            let env = RealDetectorEnv;
            let browser_traces = env
                .browser_profile_dirs()
                .into_iter()
                .any(|(_, p)| env.path_exists(&p));
            let desktop_traces = env
                .claude_data_dirs()
                .into_iter()
                .chain(env.chatgpt_data_dirs())
                .any(|d| {
                    env.path_exists(&d.join("Cookies")) || env.path_exists(&d.join("Local Storage"))
                });
            (sysproxy_active, os_tz, browser_traces, desktop_traces)
        })
        .await
        .unwrap_or((false, None, false, false));

    evaluate_persona_risk_for_sos(
        &state_data,
        risk_report.as_ref(),
        sysproxy_active,
        os_tz.as_deref(),
        has_personal_browser_traces,
        has_desktop_traces,
        current_timestamp(),
    )
}

#[tauri::command]
pub async fn get_persona_risk_report(
    app: tauri::AppHandle,
    state: tauri::State<'_, AppContext>,
    auditor: tauri::State<'_, Auditor>,
) -> Result<PersonaRiskReport, String> {
    Ok(build_persona_risk_report(&app, &state, &auditor).await)
}

#[tauri::command]
pub async fn update_persona_self_check(
    patch: PersonaSelfCheckPatch,
    app: tauri::AppHandle,
    state: tauri::State<'_, AppContext>,
    auditor: tauri::State<'_, Auditor>,
) -> Result<PersonaRiskReport, String> {
    {
        let mut w = state.write().await;
        patch.apply_to(&mut w.persona_self_check);
    }
    state
        .save_async()
        .await
        .map_err(|e| cmd_err("UNKNOWN_ERROR", e))?;
    Ok(build_persona_risk_report(&app, &state, &auditor).await)
}

#[tauri::command]
pub async fn clean_antigravity_auth_cache(
    app: tauri::AppHandle,
) -> Result<crate::auditor::cache_cleaner::CleanResult, String> {
    let backup_root = app.path().app_data_dir().ok().map(|d| d.join("backups"));
    tokio::task::spawn_blocking(move || {
        crate::auditor::cache_cleaner::clean_antigravity_auth_cache_with_backup_root(
            backup_root.as_deref(),
        )
    })
    .await
    .map_err(|e| cmd_task_err("Clean Antigravity auth cache", e))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::state::CleanRoomProfile;

    fn sample_profile(status: CleanProfileStatus) -> CleanRoomProfile {
        CleanRoomProfile {
            id: "cr-1".to_string(),
            label: "Main".to_string(),
            provider: "anthropic".to_string(),
            browser_engine: "chrome".to_string(),
            bound_route_id: None,
            last_exit_ip: None,
            last_exit_country: None,
            status,
            created_at: 1_700_000_000,
            last_opened_at: None,
            warmup_started_at: None,
            launchpad_step: 1,
            completed_checklist: Vec::new(),
            post_payment_quarantine: None,
        }
    }

    #[test]
    fn clean_room_profile_suppresses_personal_browser_penalty() {
        for status in [
            CleanProfileStatus::Active,
            CleanProfileStatus::WarmingUp,
            CleanProfileStatus::Ready,
        ] {
            let mut state = AppStateData::default();
            state.clean_room.profiles.push(sample_profile(status));

            let report = evaluate_persona_risk_for_sos(
                &state,
                None,
                true,
                Some("America/New_York"),
                true,
                false,
                1_700_000_100,
            );

            assert_eq!(report.score, 0);
            let factor = report
                .factors
                .iter()
                .find(|f| f.id == "tech_unprotected_browser_traces")
                .expect("browser trace factor present");
            assert!(!factor.active);
            assert!(factor.detail.contains("Работаете через Чистую комнату"));
        }
    }

    #[test]
    fn tainted_or_missing_clean_room_keeps_browser_penalty() {
        let mut tainted_state = AppStateData::default();
        tainted_state
            .clean_room
            .profiles
            .push(sample_profile(CleanProfileStatus::Tainted));

        let tainted_report = evaluate_persona_risk_for_sos(
            &tainted_state,
            None,
            true,
            Some("America/New_York"),
            true,
            false,
            1_700_000_100,
        );
        assert_eq!(tainted_report.score, 15);
        assert!(
            tainted_report
                .factors
                .iter()
                .find(|f| f.id == "tech_unprotected_browser_traces")
                .expect("browser trace factor present")
                .active
        );

        let empty_state = AppStateData::default();
        let empty_report = evaluate_persona_risk_for_sos(
            &empty_state,
            None,
            true,
            Some("America/New_York"),
            true,
            false,
            1_700_000_100,
        );
        assert_eq!(empty_report.score, 15);
    }
}
