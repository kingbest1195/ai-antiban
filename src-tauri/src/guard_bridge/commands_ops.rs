//! Remote Telegram Guard ops handlers (Bunker backup, Context Teleport, Gateway Feed, Preflight).

use std::path::{Path, PathBuf};

use chrono::{DateTime, Local};

use crate::auditor::preflight::{RealPreflightEnv, run_preflight_guard_with_env};
use crate::bunker::run_bunker_backup_in;
use crate::bunker::teleport::run_context_teleport_in;
use crate::core::context_teleport::TeleportTarget;
use crate::core::preflight::PreflightTargetAi;

use super::commands::{GuardBridgeExecCtx, make_ack};
use super::contract::GuardAckPayload;
use super::sanitize::{sanitize_safe_short_text, scrub_to_safe_multiline_text};

fn resolve_data_dir<'a>(ctx: &'a GuardBridgeExecCtx<'a>) -> Option<PathBuf> {
    ctx.data_dir
        .map(Path::to_path_buf)
        .or_else(|| ctx.host_ops.and_then(|h| h.app_data_dir()))
}

fn resolve_home_dir(ctx: &GuardBridgeExecCtx<'_>) -> Option<PathBuf> {
    ctx.host_ops
        .and_then(|h| h.home_dir())
        .or_else(crate::auditor::claude_exporter::get_home_dir)
}

pub(super) async fn handle_create_bunker_backup(
    cmd_id: u64,
    ctx: &GuardBridgeExecCtx<'_>,
) -> GuardAckPayload {
    let data = ctx.state.get_data().await;
    let Some(data_dir) = resolve_data_dir(ctx) else {
        return make_ack(cmd_id, false, "Каталог Бункера недоступен.", &data, ctx);
    };
    let Some(home_dir) = resolve_home_dir(ctx) else {
        return make_ack(
            cmd_id,
            false,
            "Домашний каталог пользователя не найден.",
            &data,
            ctx,
        );
    };
    let settings = data.bunker.clone();
    let res = tokio::task::spawn_blocking(move || {
        run_bunker_backup_in(&data_dir, &home_dir, &settings, "telegram_guard", None)
    })
    .await;

    match res {
        Ok(Ok(backup)) => {
            {
                let mut w = ctx.state.write().await;
                w.bunker.last_backup_at = Some(backup.snapshot.created_at);
                w.bunker.last_backup_size_bytes = Some(backup.snapshot.total_bytes);
            }
            let _ = ctx.state.save_async().await;
            let label = Path::new(&backup.snapshot.snapshot_dir)
                .file_name()
                .and_then(|n| n.to_str())
                .filter(|s| !s.trim().is_empty())
                .unwrap_or(&backup.snapshot.id);
            let updated_data = ctx.state.get_data().await;
            let mut ack = make_ack(
                cmd_id,
                true,
                "Резервная копия в Бункере создана",
                &updated_data,
                ctx,
            );
            if let Some(ref mut r) = ack.result {
                r.backup_path_label = sanitize_safe_short_text(label, 128);
            }
            ack
        }
        Ok(Err(err)) => {
            let msg = sanitize_safe_short_text(&err, 256)
                .unwrap_or_else(|| "Не удалось создать копию в Бункере.".to_string());
            make_ack(cmd_id, false, &msg, &data, ctx)
        }
        Err(_) => make_ack(
            cmd_id,
            false,
            "Фоновая задача Бункера прервана.",
            &data,
            ctx,
        ),
    }
}

pub(super) async fn handle_export_teleport_prompt(
    cmd_id: u64,
    ctx: &GuardBridgeExecCtx<'_>,
) -> GuardAckPayload {
    let data = ctx.state.get_data().await;
    let Some(data_dir) = resolve_data_dir(ctx) else {
        return make_ack(
            cmd_id,
            false,
            "Каталог Бункера для переноса недоступен.",
            &data,
            ctx,
        );
    };
    let Some(home_dir) = resolve_home_dir(ctx) else {
        return make_ack(
            cmd_id,
            false,
            "Домашний каталог пользователя не найден.",
            &data,
            ctx,
        );
    };
    let res = tokio::task::spawn_blocking(move || {
        run_context_teleport_in(
            &data_dir,
            &home_dir,
            TeleportTarget::Universal,
            None,
            Some(true),
        )
    })
    .await;

    match res {
        Ok(Ok(teleport)) => {
            if crate::sysproxy::os_effects_enabled()
                && !teleport.primary_paste_text.trim().is_empty()
            {
                let clip = teleport.primary_paste_text.clone();
                let _ = tokio::task::spawn_blocking(move || {
                    crate::sysproxy::platform::write_text_to_clipboard(&clip)
                })
                .await;
            }
            let safe_summary = scrub_to_safe_multiline_text(&teleport.primary_paste_text, 1024)
                .unwrap_or_else(|| {
                    "Контекст перенесён (без секретов и локальных путей).".to_string()
                });
            let mut ack = make_ack(cmd_id, true, "Контекст переноса подготовлен", &data, ctx);
            if let Some(ref mut r) = ack.result {
                r.teleport_summary = Some(safe_summary);
            }
            ack
        }
        Ok(Err(err)) => {
            let msg = sanitize_safe_short_text(&err, 256)
                .unwrap_or_else(|| "Не удалось собрать контекст переноса.".to_string());
            make_ack(cmd_id, false, &msg, &data, ctx)
        }
        Err(_) => make_ack(
            cmd_id,
            false,
            "Задача переноса контекста прервана.",
            &data,
            ctx,
        ),
    }
}

pub(super) async fn handle_gateway_feed(
    cmd_id: u64,
    ctx: &GuardBridgeExecCtx<'_>,
) -> GuardAckPayload {
    let data = ctx.state.get_data().await;
    let snap = ctx.state.stats().snapshot_sync();
    let lines: Vec<String> = snap
        .recent_events
        .iter()
        .rev()
        .take(12)
        .map(|ev| {
            let hhmm = DateTime::from_timestamp(ev.timestamp as i64, 0)
                .map(|dt| dt.with_timezone(&Local).format("%H:%M").to_string())
                .unwrap_or_else(|| "--:--".to_string());
            format!("{hhmm} · {} · {} ({})", ev.action, ev.host, ev.country)
        })
        .collect();
    let feed_text = if lines.is_empty() {
        "Событий шлюза пока нет.".to_string()
    } else {
        scrub_to_safe_multiline_text(&lines.join("\n"), 1024)
            .unwrap_or_else(|| "События шлюза скрыты фильтром безопасности.".to_string())
    };
    let mut ack = make_ack(cmd_id, true, "Лента шлюза обновлена", &data, ctx);
    if let Some(ref mut r) = ack.result {
        r.gateway_feed_lines = Some(feed_text);
    }
    ack
}

pub(super) async fn handle_preflight_check(
    cmd_id: u64,
    ctx: &GuardBridgeExecCtx<'_>,
) -> GuardAckPayload {
    let data = ctx.state.get_data().await;
    let data_dir = resolve_data_dir(ctx);
    let owned_auditor = ctx
        .auditor
        .cloned()
        .or_else(|| ctx.host_ops.and_then(|h| h.auditor()));
    let (ok, verdict) =
        if let (Some(dir), Some(aud)) = (data_dir.as_deref(), owned_auditor.as_ref()) {
            let pac_url = (ctx.gateway_port > 0)
                .then(|| format!("http://127.0.0.1:{}/proxy.pac", ctx.gateway_port));
            let report = run_preflight_guard_with_env(
                &RealPreflightEnv,
                PreflightTargetAi::Claude,
                false,
                false,
                pac_url.as_deref(),
                dir,
                ctx.state,
                aud,
            )
            .await;
            let total = report.steps.len();
            let passed = report.steps.iter().filter(|s| s.status.is_green()).count();
            let text = if report.green_light {
                format!("Зелёный свет ({passed}/{total} шагов)")
            } else {
                format!("Нужно внимание ({passed}/{total} шагов)")
            };
            (true, text)
        } else {
            let score = super::status::compute_guard_protection_score(&data);
            (true, format!("Базовая готовность (защита {score}/100)"))
        };
    let mut ack = make_ack(cmd_id, ok, &verdict, &data, ctx);
    if let Some(ref mut r) = ack.result {
        r.preflight_verdict = sanitize_safe_short_text(&verdict, 128);
    }
    ack
}
