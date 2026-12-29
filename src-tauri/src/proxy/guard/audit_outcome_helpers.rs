use std::sync::Arc;
use std::time::Instant;

use super::audit_summary::AuditSummary;
use super::types::{Baseline, Env, Inner, NetworkGuard};

impl NetworkGuard {
    #[allow(clippy::too_many_arguments)]
    pub(super) async fn dispatch_network_alert_locked(
        self: &Arc<Self>,
        env: &Env,
        inner: &mut Inner,
        old_baseline: Option<&Baseline>,
        new_ip: String,
        existing_alert_emitted: bool,
        existing_id: Option<String>,
        has_newly_report: bool,
        pause_cleared: bool,
        summary: &AuditSummary,
        already_blocked: &[&'static str],
        newly_affected: &[&'static str],
        cooldown_reason: Option<&str>,
        t0: Instant,
    ) {
        if existing_alert_emitted && let Some(ref alert_id) = existing_id {
            if has_newly_report {
                self.enrich_ready_alert_locked(
                    env,
                    inner,
                    old_baseline,
                    new_ip,
                    alert_id,
                    summary,
                    already_blocked,
                    newly_affected,
                    cooldown_reason,
                    t0,
                )
                .await;
                if pause_cleared {
                    self.emit_pause_status();
                }
            } else {
                self.enrich_failed_alert_locked(
                    env,
                    inner,
                    old_baseline,
                    new_ip,
                    alert_id,
                    already_blocked,
                    newly_affected,
                    &summary.healthy_providers,
                    t0,
                )
                .await;
            }
        } else if has_newly_report {
            self.emit_ready_network_alert_locked(
                env,
                inner,
                old_baseline,
                new_ip,
                summary,
                already_blocked,
                newly_affected,
                existing_id,
                None,
                cooldown_reason,
                t0,
            )
            .await;
        } else {
            self.emit_failed_network_alert_locked(
                env,
                inner,
                old_baseline,
                new_ip,
                already_blocked,
                newly_affected,
                &summary.healthy_providers,
                existing_id,
                t0,
            )
            .await;
        }
    }
}
