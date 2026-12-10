//! Safe 1-click Pre-Flight Auto-Fix & Rollback (`preflight_rollback.json`, §10.2).
//!
//! Zero-Regression: NEVER kills external VPN processes (Step 4 stays `NeedsUserAction`),
//! and Step 5 strictly applies `ClaudeTelemetryProfile::Safe` ("Безопасная тишина").

use std::fs;
use std::path::Path;

use crate::auditor::Auditor;
use crate::auditor::network::current_timestamp;
use crate::auditor::os_env::is_russian_or_belarusian_timezone;
use crate::core::preflight::{
    PREFLIGHT_ROLLBACK_FILE, PreflightRollbackResult, PreflightRollbackSnapshot,
    PreflightStepResult, PreflightStepStatus, PreflightTargetAi,
};
use crate::core::sanitize::write_private_file;
use crate::os_tz;
use crate::routing::RouteSelection;
use crate::state::{AppState, ClaudeTelemetryProfile, ClaudeTelemetryState};

use super::PreflightEnv;

pub struct PreflightCtx<'a> {
    pub target: PreflightTargetAi,
    pub sync_os_tz: bool,
    pub pac_url: Option<&'a str>,
    pub exit_tz: Option<&'a str>,
    pub exit_country: Option<&'a str>,
    pub now_unix: u64,
}

fn rollback_path(data_dir: &Path) -> std::path::PathBuf {
    data_dir.join(PREFLIGHT_ROLLBACK_FILE)
}

pub fn has_preflight_rollback(data_dir: &Path) -> bool {
    rollback_path(data_dir).is_file()
}

fn profile_to_str(p: ClaudeTelemetryProfile) -> &'static str {
    match p {
        ClaudeTelemetryProfile::Off => "off",
        ClaudeTelemetryProfile::Safe => "safe",
        ClaudeTelemetryProfile::Strict => "strict",
    }
}

fn str_to_profile(s: &str) -> ClaudeTelemetryProfile {
    match s {
        "safe" => ClaudeTelemetryProfile::Safe,
        "strict" => ClaudeTelemetryProfile::Strict,
        _ => ClaudeTelemetryProfile::Off,
    }
}

/// Applies safe, reversible auto-fixes for steps 1, 2, 3, and 5; persists `preflight_rollback.json`.
pub async fn apply_preflight_autofixes(
    env: &dyn PreflightEnv,
    ctx: &PreflightCtx<'_>,
    data_dir: &Path,
    state: &AppState,
    auditor: &Auditor,
    steps: &mut [PreflightStepResult],
) -> bool {
    let data = state.get_data().await;
    let provider_key = ctx.target.provider_key();
    let prev_tz = env
        .get_tz_status(data_dir, ctx.exit_tz)
        .ok()
        .and_then(|s| s.current_os_tz);

    let mut snap = PreflightRollbackSnapshot {
        created_at: ctx.now_unix,
        target: ctx.target,
        prev_tz,
        tz_synced_by_preflight: false,
        prev_proxy_enabled: env.is_sysproxy_active(),
        proxy_enabled_by_preflight: false,
        prev_route_id: data.provider_routes.get(provider_key).cloned(),
        route_provider_changed: None,
        prev_claude_env_slice: Some(profile_to_str(data.v4.claude_telemetry.profile).to_string()),
        prev_claude_include_shell_env: Some(data.v4.claude_telemetry.include_shell_env),
        claude_telemetry_changed: false,
        prev_sync_ai_tz_enabled: None,
        prev_synced_ai_timezone: data.synced_ai_timezone.clone(),
        claude_autostart_rollback: None,
    };

    // Step 1: bind usable route if missing / blocked, and enable sysproxy if needed.
    if let Some(s1) = steps.iter_mut().find(|s| s.step == 1)
        && matches!(
            s1.status,
            PreflightStepStatus::Blocked | PreflightStepStatus::Warning
        )
    {
        let mut fixed_any = false;
        let sel = state.route_selection(provider_key).await;
        if !matches!(sel, RouteSelection::Route(ref r) if r.check_usable(ctx.now_unix).is_ok()) {
            let candidate = data
                .default_route_id
                .as_deref()
                .and_then(|id| {
                    data.routes
                        .iter()
                        .find(|r| r.id == id && r.enabled && r.check_usable(ctx.now_unix).is_ok())
                })
                .or_else(|| {
                    data.routes
                        .iter()
                        .find(|r| r.enabled && r.check_usable(ctx.now_unix).is_ok())
                });
            if let Some(route) = candidate
                && state
                    .bind_provider_route(provider_key, Some(&route.id))
                    .await
                    .is_ok()
            {
                snap.route_provider_changed = Some(provider_key.to_string());
                auditor.resolver.invalidate_route(&route.id).await;
                fixed_any = true;
            }
        }
        if !snap.prev_proxy_enabled
            && let Some(pac) = ctx.pac_url
            && env.enable_sysproxy(pac).is_ok()
        {
            snap.proxy_enabled_by_preflight = true;
            fixed_any = true;
        }
        if fixed_any && env.is_sysproxy_active() {
            s1.status = PreflightStepStatus::Fixed;
            s1.auto_fixed = true;
            s1.action_hint = None;
            s1.summary = format!(
                "{} переведён на активный защищённый маршрут.",
                ctx.target.display_name()
            );
        }
    }

    // Step 2: if sysproxy was just enabled or route bound, reflect DNS/WebRTC protection fixed.
    if (snap.proxy_enabled_by_preflight || snap.route_provider_changed.is_some())
        && let Some(s2) = steps.iter_mut().find(|s| s.step == 2)
        && s2.status != PreflightStepStatus::Ok
    {
        s2.status = PreflightStepStatus::Fixed;
        s2.auto_fixed = true;
        s2.action_hint = None;
        s2.summary = "Защита DNS (DoH/маршрут) и браузерных политик включена.".to_string();
    }

    // Step 3: sync timezone when permitted & non-RU target TZ is available.
    if ctx.sync_os_tz
        && let Some(s3) = steps.iter_mut().find(|s| s.step == 3)
        && s3.status != PreflightStepStatus::Ok
    {
        let target_tz = ctx
            .exit_tz
            .map(str::trim)
            .filter(|z| !z.is_empty() && !is_russian_or_belarusian_timezone(z))
            .map(str::to_string)
            .or_else(|| (ctx.exit_country == Some("US")).then(|| "America/New_York".to_string()))
            .or_else(|| {
                (ctx.exit_country.is_some_and(|c| c != "RU" && c != "BY"))
                    .then(|| "Europe/Amsterdam".to_string())
            });
        if let Some(tz) = target_tz
            && os_tz::validate_iana_tz(&tz).is_ok()
            && env.sync_os_timezone(data_dir, &tz).is_ok()
        {
            snap.prev_sync_ai_tz_enabled = Some(data.sync_ai_tz_enabled);
            let _ = state.set_sync_ai_tz_enabled(true).await;
            let _ = state.set_synced_ai_timezone(Some(tz.clone())).await;
            snap.tz_synced_by_preflight = true;
            s3.status = PreflightStepStatus::Fixed;
            s3.auto_fixed = true;
            s3.action_hint = None;
            s3.summary = format!("Часовой пояс синхронизирован: {tz}.");
        }
    }

    // Step 4: NEVER auto-kill 3rd-party VPN processes (`NeedsUserAction` stays untouched).

    // Step 5: apply Claude Telemetry "Safe" ("Безопасная тишина") and disable Claude autostart
    // on Windows when reversible (strictly for `target == Claude`, never overriding policy locks).
    if let Some(s5) = steps.iter_mut().find(|s| s.step == 5)
        && s5.status != PreflightStepStatus::Ok
    {
        let mut telemetry_fixed = false;
        let include_shell = data.v4.claude_telemetry.include_shell_env;
        let cur_privacy = env.inspect_claude_privacy(
            data_dir,
            &data.v4.claude_telemetry,
            env.is_sysproxy_active(),
            ctx.now_unix,
        );
        let telemetry_already_ok = matches!(
            cur_privacy.verification,
            crate::claude_telemetry::ClaudePrivacyVerificationStatus::Protected
                | crate::claude_telemetry::ClaudePrivacyVerificationStatus::PartialRestartNeeded
        ) && cur_privacy.profile.is_active();

        if !telemetry_already_ok
            && let Ok(report) = env.apply_claude_privacy(
                data_dir,
                ClaudeTelemetryProfile::Safe,
                include_shell,
                ctx.now_unix,
            )
        {
            let next_cfg = ClaudeTelemetryState {
                profile: report.profile,
                applied_at_unix: report.applied_at_unix,
                strict_mode: false,
                include_shell_env: include_shell,
            };
            let _ = state.set_claude_telemetry_state(next_cfg).await;
            snap.claude_telemetry_changed = true;
            telemetry_fixed = true;
        }

        let mut autostart_fixed = false;
        let mut autostart_still_warn = false;
        let mut autostart_policy_locked = false;
        let ca = (ctx.target == PreflightTargetAi::Claude).then(|| env.inspect_claude_autostart());
        if super::steps::should_warn_claude_autostart(ctx.target, ca.as_ref()) {
            let ca_ref = ca
                .as_ref()
                .expect("checked in should_warn_claude_autostart");
            if ca_ref.can_disable_one_click {
                if let Ok(rb_opt) = env.disable_claude_autostart() {
                    snap.claude_autostart_rollback = rb_opt;
                    autostart_fixed = true;
                } else {
                    autostart_still_warn = true;
                }
            } else {
                autostart_still_warn = true;
                autostart_policy_locked = ca_ref.policy_locked;
            }
        }

        let telemetry_now_ok = telemetry_already_ok || telemetry_fixed;
        if telemetry_now_ok && !autostart_still_warn {
            s5.status = PreflightStepStatus::Fixed;
            s5.auto_fixed = true;
            s5.action_hint = None;
            s5.summary = if autostart_fixed {
                "«Безопасная тишина» включена, автозапуск Claude Desktop отключён (с сохранением отката)."
                    .to_string()
            } else {
                "Включена «Безопасная тишина» в settings.json (Remote Control и кэш сохранены)."
                    .to_string()
            };
        } else if telemetry_now_ok && autostart_still_warn {
            s5.auto_fixed = telemetry_fixed;
            s5.status = PreflightStepStatus::Warning;
            s5.summary = if autostart_policy_locked {
                "«Безопасная тишина» включена, но автозапуск Claude задан системной политикой."
                    .to_string()
            } else {
                "«Безопасная тишина» включена, но автозапуск Claude отключить не удалось."
                    .to_string()
            };
        }
    }

    if snap.has_changes()
        && let Ok(json) = serde_json::to_vec_pretty(&snap)
    {
        let _ = write_private_file(&rollback_path(data_dir), &json);
        return true;
    }
    false
}

/// Restores all settings mutated by the last Pre-Flight auto-fix from `preflight_rollback.json`.
pub async fn rollback_last_preflight_with_env(
    env: &dyn PreflightEnv,
    data_dir: &Path,
    state: &AppState,
) -> Result<PreflightRollbackResult, String> {
    let path = rollback_path(data_dir);
    if !path.is_file() {
        return Err("Снимок автонастройки для отката не найден.".to_string());
    }
    let raw = fs::read_to_string(&path)
        .map_err(|e| format!("Не удалось прочитать снимок отката Pre-Flight: {e}"))?;
    let snap: PreflightRollbackSnapshot =
        serde_json::from_str(&raw).map_err(|e| format!("Повреждён файл отката Pre-Flight: {e}"))?;

    let mut restored_items = Vec::new();
    if snap.tz_synced_by_preflight {
        env.restore_os_timezone(data_dir)?;
        if let Some(prev_en) = snap.prev_sync_ai_tz_enabled {
            let _ = state.set_sync_ai_tz_enabled(prev_en).await;
        }
        let _ = state
            .set_synced_ai_timezone(snap.prev_synced_ai_timezone.clone())
            .await;
        restored_items.push("Часовой пояс системы".to_string());
    }

    if snap.claude_telemetry_changed {
        let prev_profile = snap
            .prev_claude_env_slice
            .as_deref()
            .map(str_to_profile)
            .unwrap_or(ClaudeTelemetryProfile::Off);
        let include_shell = snap.prev_claude_include_shell_env.unwrap_or(true);
        let report =
            env.apply_claude_privacy(data_dir, prev_profile, include_shell, current_timestamp())?;
        let next_cfg = ClaudeTelemetryState {
            profile: report.profile,
            applied_at_unix: report.applied_at_unix,
            strict_mode: report.profile == ClaudeTelemetryProfile::Strict,
            include_shell_env: include_shell,
        };
        let _ = state.set_claude_telemetry_state(next_cfg).await;
        restored_items.push("Настройки приватности Claude (settings.json)".to_string());
    }

    if let Some(ref ca_rb) = snap.claude_autostart_rollback
        && !ca_rb.is_empty()
    {
        env.restore_claude_autostart(ca_rb)?;
        restored_items.push("Автозапуск Claude Desktop".to_string());
    }

    if let Some(provider) = snap.route_provider_changed.as_deref() {
        state
            .bind_provider_route(provider, snap.prev_route_id.as_deref())
            .await
            .map_err(|e| e.to_string())?;
        restored_items.push(format!("Маршрут провайдера {provider}"));
    }

    if snap.proxy_enabled_by_preflight && !snap.prev_proxy_enabled {
        env.disable_sysproxy()?;
        restored_items.push("Системный прокси".to_string());
    }

    let _ = fs::remove_file(&path);
    Ok(PreflightRollbackResult {
        restored: true,
        summary: if restored_items.is_empty() {
            "Изменения отсутствовали.".to_string()
        } else {
            format!(
                "Возвращены в исходное состояние: {}.",
                restored_items.join(", ")
            )
        },
        restored_items,
    })
}
