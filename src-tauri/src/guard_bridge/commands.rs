//! Execution of all 9 remote Telegram Guard commands (`GuardCommandKind`).

use std::future::Future;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::{Path, PathBuf};
use std::pin::Pin;

use crate::auditor::Auditor;
use crate::auditor::network::current_timestamp;
use crate::proxy::NetworkGuard;
use crate::routing::{DIRECT_ROUTE_ID, RouteSelection};
use crate::state::{AppState, AppStateData, KNOWN_PROVIDERS};

use super::commands_ops::{
    handle_create_bunker_backup, handle_export_teleport_prompt, handle_gateway_feed,
    handle_preflight_check,
};
use super::contract::{GuardAckPayload, GuardCommandKind, GuardPolledCommand};
use super::sanitize::sanitize_safe_short_text;
use super::status::build_ack_result;

pub type GuardBoxFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

/// Layer-3 host hooks injected at startup (`app::mod`) so `guard_bridge` stays strictly Layer 2.
pub trait GuardBridgeHostOps: Send + Sync {
    fn app_data_dir(&self) -> Option<PathBuf>;
    fn home_dir(&self) -> Option<PathBuf> {
        None
    }
    fn auditor(&self) -> Option<Auditor>;
    fn restart_ai_app(
        &self,
        app_id: &str,
        gateway: Option<SocketAddr>,
    ) -> GuardBoxFuture<'_, Result<String, String>>;
}

pub struct GuardBridgeExecCtx<'a> {
    pub state: &'a AppState,
    pub guard: &'a NetworkGuard,
    pub uptime_seconds: Option<u64>,
    pub gateway_port: u16,
    pub data_dir: Option<&'a Path>,
    pub auditor: Option<&'a Auditor>,
    pub host_ops: Option<&'a dyn GuardBridgeHostOps>,
}

pub(super) fn make_ack(
    cmd_id: u64,
    ok: bool,
    status_text: &str,
    data: &AppStateData,
    ctx: &GuardBridgeExecCtx<'_>,
) -> GuardAckPayload {
    GuardAckPayload {
        command_id: cmd_id,
        ok,
        status_text: sanitize_safe_short_text(status_text, 256),
        result: Some(build_ack_result(
            data,
            ctx.guard,
            ctx.state.route_health(),
            ctx.uptime_seconds,
        )),
    }
}

fn map_service_to_provider_key(raw: &str) -> Option<(&'static str, &'static str)> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "claude" | "anthropic" => Some(("anthropic", "Claude")),
        "cursor" => Some(("anthropic", "Cursor")),
        "chatgpt" | "openai" => Some(("openai", "ChatGPT")),
        "codex" => Some(("openai", "Codex")),
        "antigravity" => Some(("antigravity", "Antigravity")),
        "gemini" => Some(("gemini", "Gemini")),
        _ => None,
    }
}

fn canonical_restart_app_display(raw: &str) -> Option<&'static str> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "claude" => Some("Claude"),
        "cursor" => Some("Cursor"),
        "codex" => Some("Codex"),
        "antigravity" => Some("Antigravity"),
        _ => None,
    }
}

fn pick_best_zastava_route_id(state: &AppState, data: &AppStateData) -> Option<String> {
    let now = current_timestamp();
    let health = state.route_health();
    if let Some(def_id) = data
        .default_route_id
        .as_deref()
        .filter(|id| *id != DIRECT_ROUTE_ID)
        && let Some(r) = data.routes.iter().find(|r| r.id == def_id)
        && r.check_usable(now).is_ok()
        && health.get(&r.id).is_none_or(|h| h.reachable != Some(false))
    {
        return Some(r.id.clone());
    }
    data.routes
        .iter()
        .find(|r| {
            r.id != DIRECT_ROUTE_ID
                && r.check_usable(now).is_ok()
                && health.get(&r.id).is_none_or(|h| h.reachable != Some(false))
        })
        .or_else(|| {
            data.routes
                .iter()
                .find(|r| r.id != DIRECT_ROUTE_ID && r.check_usable(now).is_ok())
        })
        .map(|r| r.id.clone())
}

async fn handle_switch_route(
    cmd_id: u64,
    route_id: Option<&str>,
    ctx: &GuardBridgeExecCtx<'_>,
) -> GuardAckPayload {
    let data = ctx.state.get_data().await;
    let chosen_id = match route_id {
        Some(explicit) => {
            let trusted = !explicit.is_empty()
                && explicit != DIRECT_ROUTE_ID
                && data
                    .routes
                    .iter()
                    .any(|r| r.id == explicit && r.enabled && !r.entries.is_empty());
            if !trusted {
                return make_ack(
                    cmd_id,
                    false,
                    "Указанный маршрут не найден или отключён.",
                    &data,
                    ctx,
                );
            }
            explicit.to_string()
        }
        None => {
            let now = current_timestamp();
            let cur = data.default_route_id.as_deref();
            let health = ctx.state.route_health();
            let backup = data
                .routes
                .iter()
                .find(|r| {
                    r.id != DIRECT_ROUTE_ID
                        && Some(r.id.as_str()) != cur
                        && r.check_usable(now).is_ok()
                        && health.get(&r.id).is_none_or(|h| h.reachable != Some(false))
                })
                .or_else(|| {
                    data.routes.iter().find(|r| {
                        r.id != DIRECT_ROUTE_ID
                            && Some(r.id.as_str()) != cur
                            && r.check_usable(now).is_ok()
                    })
                });
            let Some(route) = backup else {
                return make_ack(
                    cmd_id,
                    false,
                    "Нет доступного запасного маршрута.",
                    &data,
                    ctx,
                );
            };
            route.id.clone()
        }
    };
    if let Err(e) = ctx.state.set_default_route(Some(&chosen_id)).await {
        let msg = sanitize_safe_short_text(&e.to_string(), 256)
            .unwrap_or_else(|| "Не удалось переключить маршрут.".to_string());
        return make_ack(cmd_id, false, &msg, &ctx.state.get_data().await, ctx);
    }
    if !ctx.guard.is_manual_killswitch() && !ctx.state.is_manual_killswitch_saved().await {
        let routed = ctx.state.routed_providers().await;
        for p in &routed {
            let _ = ctx.state.unblock_provider(p).await;
        }
        ctx.guard.open_routed_providers(&routed);
    }
    for provider in KNOWN_PROVIDERS {
        let is_routed = matches!(
            ctx.state.route_selection(provider).await,
            RouteSelection::Route(_)
        );
        ctx.guard.sync_provider_route_change(provider, is_routed);
    }
    make_ack(
        cmd_id,
        true,
        "Переключено на запасной маршрут",
        &ctx.state.get_data().await,
        ctx,
    )
}

async fn handle_switch_provider_route(
    cmd_id: u64,
    provider_raw: &str,
    route_raw: &str,
    ctx: &GuardBridgeExecCtx<'_>,
) -> GuardAckPayload {
    let data = ctx.state.get_data().await;
    let Some((canonical_provider, display_name)) = map_service_to_provider_key(provider_raw) else {
        return make_ack(
            cmd_id,
            false,
            "Неизвестный ИИ-сервис для маршрутизации.",
            &data,
            ctx,
        );
    };
    let route_mode = route_raw.trim().to_ascii_lowercase();
    let target_route_id: String = match route_mode.as_str() {
        "system_vpn" | "direct" => DIRECT_ROUTE_ID.to_string(),
        "zastava_route" => {
            let Some(rid) = pick_best_zastava_route_id(ctx.state, &data) else {
                return make_ack(
                    cmd_id,
                    false,
                    "Нет активного ключа Заставы для переключения.",
                    &data,
                    ctx,
                );
            };
            rid
        }
        other if !other.is_empty() => {
            let now = current_timestamp();
            let exists = data
                .routes
                .iter()
                .any(|r| r.id == route_raw.trim() && r.check_usable(now).is_ok());
            if !exists {
                return make_ack(
                    cmd_id,
                    false,
                    "Указанный маршрут не найден или отключён.",
                    &data,
                    ctx,
                );
            }
            route_raw.trim().to_string()
        }
        _ => return make_ack(cmd_id, false, "Не указан целевой маршрут.", &data, ctx),
    };

    if let Err(e) = ctx
        .state
        .bind_provider_route(canonical_provider, Some(&target_route_id))
        .await
    {
        let msg = sanitize_safe_short_text(&e.to_string(), 256)
            .unwrap_or_else(|| "Не удалось обновить маршрут сервиса.".to_string());
        return make_ack(cmd_id, false, &msg, &ctx.state.get_data().await, ctx);
    }
    let is_routed = matches!(
        ctx.state.route_selection(canonical_provider).await,
        RouteSelection::Route(_)
    );
    if is_routed
        && !ctx.guard.is_manual_killswitch()
        && !ctx.state.is_manual_killswitch_saved().await
    {
        let _ = ctx.state.unblock_provider(canonical_provider).await;
        ctx.guard.open_routed_providers(&[canonical_provider]);
    }
    ctx.guard
        .sync_provider_route_change(canonical_provider, is_routed);
    let msg = if target_route_id == DIRECT_ROUTE_ID {
        format!("{display_name} переключён на ваш системный VPN")
    } else {
        format!("{display_name} переключён на маршрут Заставы")
    };
    make_ack(cmd_id, true, &msg, &ctx.state.get_data().await, ctx)
}

async fn handle_restart_ai_app(
    cmd_id: u64,
    app_raw: &str,
    ctx: &GuardBridgeExecCtx<'_>,
) -> GuardAckPayload {
    let data = ctx.state.get_data().await;
    let Some(display_name) = canonical_restart_app_display(app_raw) else {
        return make_ack(
            cmd_id,
            false,
            "Перезапуск этого приложения не поддерживается.",
            &data,
            ctx,
        );
    };
    let gw = (ctx.gateway_port > 0)
        .then(|| SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), ctx.gateway_port));

    let res = if let Some(ops) = ctx.host_ops {
        ops.restart_ai_app(app_raw, gw).await
    } else if !crate::sysproxy::os_effects_enabled() {
        Ok(display_name.to_string())
    } else {
        Err("Сервис перезапуска приложений недоступен.".to_string())
    };

    match res {
        Ok(restarted_name) => {
            let mut ack = make_ack(
                cmd_id,
                true,
                &format!("Приложение {restarted_name} перезапущено"),
                &data,
                ctx,
            );
            if let Some(ref mut r) = ack.result {
                r.restarted_app = sanitize_safe_short_text(&restarted_name, 128);
            }
            ack
        }
        Err(err) => {
            let msg = sanitize_safe_short_text(&err, 256)
                .unwrap_or_else(|| "Не удалось перезапустить приложение.".to_string());
            make_ack(cmd_id, false, &msg, &data, ctx)
        }
    }
}

pub async fn execute_command_with_ctx(
    cmd: &GuardPolledCommand,
    ctx: &GuardBridgeExecCtx<'_>,
) -> GuardAckPayload {
    match &cmd.kind {
        GuardCommandKind::SwitchRoute { route_id } => {
            handle_switch_route(cmd.id, route_id.as_deref(), ctx).await
        }
        GuardCommandKind::SwitchProviderRoute { provider, route } => {
            handle_switch_provider_route(cmd.id, provider, route, ctx).await
        }
        GuardCommandKind::EnableKillswitch => {
            ctx.guard.set_manual_killswitch(true, ctx.state).await;
            make_ack(
                cmd.id,
                true,
                "Сеть на компьютере заблокирована",
                &ctx.state.get_data().await,
                ctx,
            )
        }
        GuardCommandKind::StatusSnapshot => {
            let data = ctx.state.get_data().await;
            let text = if ctx.guard.is_manual_killswitch() || ctx.guard.any_provider_gate_blocked()
            {
                "Сеть на паузе (защита активна)"
            } else {
                "Защита активна"
            };
            make_ack(cmd.id, true, text, &data, ctx)
        }
        GuardCommandKind::RestartAiApp { app } => handle_restart_ai_app(cmd.id, app, ctx).await,
        GuardCommandKind::CreateBunkerBackup => handle_create_bunker_backup(cmd.id, ctx).await,
        GuardCommandKind::ExportTeleportPrompt => handle_export_teleport_prompt(cmd.id, ctx).await,
        GuardCommandKind::GatewayFeed => handle_gateway_feed(cmd.id, ctx).await,
        GuardCommandKind::PreflightCheck => handle_preflight_check(cmd.id, ctx).await,
    }
}
