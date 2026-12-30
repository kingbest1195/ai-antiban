//! Parallel 5-step Pre-Flight Guard runner (`<= 3s` bounded timeout, never blocks startup).

use std::path::Path;
use std::sync::Arc;
use std::time::{Duration, Instant};

use crate::auditor::geo_matrix::{CheckResult, ProviderId, UnknownReason, evaluate_provider_geo};
use crate::auditor::leaks::{IPV6_CHECK_URL, check_dns_leak_with, check_ipv6_leak_with_route};
use crate::auditor::network::current_timestamp;
use crate::auditor::os_env::evaluate_locale_env_hygiene_with;
use crate::auditor::probes::stun;
use crate::auditor::{Auditor, run_check};
use crate::core::preflight::{
    PREFLIGHT_TIMEOUT_MS, PreflightReport, PreflightTargetAi, compute_green_light,
};
use crate::routing::RouteSelection;
use crate::state::AppState;

use super::PreflightEnv;
use super::autofix::{PreflightCtx, apply_preflight_autofixes, has_preflight_rollback};
use super::steps::{build_step1, build_step2, build_step3, build_step4, build_step5};

const STEP_TIMEOUT: Duration = Duration::from_millis(2200);

fn timeout_check(label: &str) -> CheckResult {
    CheckResult::unknown(
        "PREFLIGHT_TIMEOUT",
        format!("Проверка {label} не успела за 2.8 с."),
        UnknownReason::Timeout,
    )
}

/// Executes all 5 Pre-Flight checks in parallel (`tokio::join!`) within `PREFLIGHT_TIMEOUT_MS`.
#[allow(clippy::too_many_arguments)]
pub async fn run_preflight_guard_with_env(
    env: &dyn PreflightEnv,
    target: PreflightTargetAi,
    auto_fix: bool,
    sync_os_tz: bool,
    pac_url: Option<&str>,
    data_dir: &Path,
    state: &AppState,
    auditor: &Auditor,
) -> PreflightReport {
    let started = Instant::now();
    let now = current_timestamp();
    let provider_key = target.provider_key();
    let pid = ProviderId::from_id(provider_key).unwrap_or(ProviderId::Anthropic);
    let data = state.get_data().await;
    let selection = state.route_selection(provider_key).await;
    let matrix = Arc::new(auditor.rules.provider_matrix.read().await.clone());
    let asns = Arc::new(auditor.rules.dangerous_asns.read().await.clone());
    let sysproxy_on = env.is_sysproxy_active();
    let tunnel_active = env.is_tunnel_active();
    let tun_elevated = tunnel_active && env.is_tunnel_tun_elevated();
    let codex_desktop_installed =
        target == PreflightTargetAi::Codex && env.is_codex_desktop_installed();
    let via_key = tunnel_active
        || matches!(&selection, RouteSelection::Route(r) if r.check_usable(now).is_ok());

    let tel_and_tz_fut = async {
        let tel_opt = tokio::time::timeout(
            STEP_TIMEOUT,
            auditor.resolve_for_selection(pid, state, &selection, false),
        )
        .await
        .ok()
        .and_then(Result::ok);
        let exit_tz = tel_opt.as_ref().and_then(|t| t.timezone.clone());
        let tz_status = tokio::time::timeout(
            Duration::from_millis(1200),
            env.get_tz_status_bounded(data_dir, exit_tz.as_deref()),
        )
        .await
        .unwrap_or_else(|_| Err("Превышено время чтения часового пояса ОС.".to_string()));
        (tel_opt, tz_status)
    };
    let stun_fut = tokio::time::timeout(
        STEP_TIMEOUT,
        stun::probe_servers(&*auditor.env.udp, Duration::from_millis(1200)),
    );
    let dns_fut = run_check::blocking_check({
        let sys = auditor.env.system.clone();
        let kw = asns.russian_isp_keywords.clone();
        move || check_dns_leak_with(&*sys, "", &kw)
    });
    let ipv6_fut = check_ipv6_leak_with_route(
        &*auditor.env.probe,
        &*auditor.env.system,
        IPV6_CHECK_URL,
        Duration::from_millis(800),
        "",
        &matrix.global_blocked_countries,
        data.split_tunnel_mode,
        via_key,
    );
    let has_chained = env.has_chained_proxy();
    let vpn_fut = async {
        if has_chained {
            None
        } else {
            env.detect_third_party_vpn_bounded().await
        }
    };
    let autostart_fut = async {
        if target == PreflightTargetAi::Claude {
            Some(env.inspect_claude_autostart_bounded().await)
        } else {
            None
        }
    };

    let ((tel_opt, tz_status), stun_res, dns_res, ipv6_res, vpn_conflict, claude_autostart) =
        match tokio::time::timeout(Duration::from_millis(PREFLIGHT_TIMEOUT_MS), async {
            tokio::join!(
                tel_and_tz_fut,
                stun_fut,
                dns_fut,
                ipv6_fut,
                vpn_fut,
                autostart_fut
            )
        })
        .await
        {
            Ok(tuple) => tuple,
            Err(_) => (
                (
                    None,
                    Err("Превышено время чтения часового пояса ОС.".to_string()),
                ),
                Ok(Vec::new()),
                timeout_check("DNS"),
                timeout_check("IPv6"),
                None,
                None,
            ),
        };

    let exit_cc = tel_opt
        .as_ref()
        .map(|t| t.country_code.clone())
        .unwrap_or_default();
    let exit_ip = tel_opt.as_ref().map(|t| t.ip.clone()).unwrap_or_default();
    let exit_tz = tel_opt.as_ref().and_then(|t| t.timezone.clone());
    let geo = (!exit_cc.is_empty()).then(|| evaluate_provider_geo(&matrix, pid, &exit_cc));

    let locale_res =
        evaluate_locale_env_hygiene_with(&*auditor.env.system, data.effective_sync_tz().as_deref());
    let claude_status = env.inspect_claude_privacy(
        data_dir,
        &data.v4.claude_telemetry,
        sysproxy_on || tunnel_active,
        now,
    );

    let geo_ok = geo.as_ref().is_some_and(|g| g.status.is_ok());
    let mut steps = vec![
        build_step1(
            target,
            sysproxy_on,
            tunnel_active,
            &selection,
            geo.as_ref(),
            &exit_cc,
            codex_desktop_installed,
            tun_elevated,
        ),
        build_step2(
            sysproxy_on || tunnel_active,
            via_key,
            &dns_res,
            &ipv6_res,
            stun_res.ok().as_deref(),
            &exit_ip,
        ),
        build_step3(&tz_status, &locale_res, exit_tz.as_deref()),
        build_step4(via_key, geo_ok, vpn_conflict.as_deref()),
        build_step5(target, &claude_status, claude_autostart.as_ref()),
    ];

    let auto_fix_applied = if auto_fix {
        let ctx = PreflightCtx {
            target,
            sync_os_tz,
            pac_url,
            exit_tz: exit_tz.as_deref(),
            exit_country: (!exit_cc.is_empty()).then_some(exit_cc.as_str()),
            now_unix: now,
        };
        apply_preflight_autofixes(env, &ctx, data_dir, state, auditor, &mut steps).await
    } else {
        false
    };

    PreflightReport {
        target,
        checked_at: now,
        duration_ms: started.elapsed().as_millis() as u64,
        green_light: compute_green_light(&steps),
        auto_fix_applied,
        can_rollback: has_preflight_rollback(data_dir),
        steps,
    }
}
