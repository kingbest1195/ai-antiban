use std::collections::HashSet;
use std::sync::Arc;
use std::time::Instant;

use uuid::Uuid;

use crate::auditor::geo_matrix::ProviderId;
use crate::proxy::hold_queue::{PHASE_DETECTING, build_gate_reason};

use super::audit_summary::audit_enabled;
use super::policy::network_change;
use super::types::{Baseline, Env, Inner, NetworkGuard, Pending};

impl NetworkGuard {
    #[allow(clippy::too_many_arguments)]
    pub(super) async fn alert_first_locked(
        self: &Arc<Self>,
        env: &Env,
        inner: &mut Inner,
        new_ip: String,
        old_baseline: &Option<Baseline>,
        enabled_unrouted: &[&'static str],
        non_blocked: &[&'static str],
        already_blocked: &[&'static str],
        popup_already_visible: bool,
        t0: Instant,
    ) {
        if self.is_manual_killswitch() {
            self.hide_popup(env);
            return;
        }
        inner.handled_ip = Some(new_ip.clone());
        inner.needs_reaudit = false;

        let clear_old_state = self.clear_old_if_ip_changed(env, old_baseline.as_ref(), &new_ip);
        let provider = non_blocked
            .iter()
            .find_map(|p| ProviderId::from_id(p))
            .unwrap_or(ProviderId::Anthropic);
        let net_change = network_change(old_baseline.as_ref(), Some(new_ip.clone()), None);
        let reason = build_gate_reason(None, Some(&net_change), false);
        let (id, epoch) = self
            .register_and_emit_network_alert_locked(
                env,
                inner,
                super::alerts::NetworkAlertSpec {
                    existing_id: None,
                    target_ip: new_ip.clone(),
                    tel: None,
                    clear_old_state,
                    affected_providers: non_blocked,
                    already_blocked_providers: already_blocked,
                    healthy_providers: &[],
                    provider,
                    report: None,
                    network_change: net_change,
                    phase: PHASE_DETECTING,
                    gate_reason: reason,
                    timing_label: "risk_detected_emitted",
                    emit_pause_status: true,
                    emit_network_changed: false,
                    popup_already_visible,
                    t0,
                },
            )
            .await;

        let st = env.state.get_data().await;
        self.spawn_background_audit_task(
            env,
            inner,
            id,
            epoch,
            new_ip,
            enabled_unrouted.to_vec(),
            st.disabled_providers,
            t0,
        );
    }

    #[allow(clippy::too_many_arguments)]
    pub(super) async fn spawn_silent_audit_locked(
        self: &Arc<Self>,
        env: &Env,
        inner: &mut Inner,
        new_ip: String,
        st: &crate::state::AppStateData,
        enabled_unrouted: &[&'static str],
        non_blocked: &[&'static str],
        already_blocked: &[&'static str],
        all_pinned: bool,
        t0: Instant,
    ) {
        inner.needs_reaudit = false;
        let id = Uuid::new_v4().to_string();
        let epoch = inner.epoch;
        let clear_old_state = self.clear_old_if_ip_changed(env, inner.baseline.as_ref(), &new_ip);
        inner.pending = Some(Pending {
            id: id.clone(),
            epoch,
            target_ip: new_ip.clone(),
            tel: None,
            clear_old_state,
            affected_providers: non_blocked.to_vec(),
            already_blocked_providers: already_blocked.to_vec(),
            healthy_providers: Vec::new(),
            alert_emitted: false,
        });

        if !non_blocked.is_empty() {
            if !all_pinned {
                let msg = match st.interception_behavior {
                    crate::state::InterceptionBehavior::AutoLockSilent => {
                        "Смена сети — трафик приостановлен на время проверки"
                    }
                    crate::state::InterceptionBehavior::AutoAllowTrusted
                    | crate::state::InterceptionBehavior::AskPopup => {
                        "Смена сети — проверяем безопасность подключения"
                    }
                };
                self.set_gate_reason(Some(msg.to_string()));
            }
            self.emit_pause_status();
        }

        self.spawn_background_audit_task(
            env,
            inner,
            id,
            epoch,
            new_ip,
            enabled_unrouted.to_vec(),
            st.disabled_providers.clone(),
            t0,
        );
    }

    #[allow(clippy::too_many_arguments)]
    pub(super) fn spawn_background_audit_task(
        self: &Arc<Self>,
        env: &Env,
        inner: &mut Inner,
        id: String,
        epoch: u64,
        new_ip: String,
        enabled_unrouted: Vec<&'static str>,
        disabled: HashSet<String>,
        t0: Instant,
    ) {
        let audit_env = env.clone();
        let audit = tokio::spawn(async move { audit_enabled(&audit_env.audit, &disabled).await });
        let audit_abort = audit.abort_handle();
        inner.audit_abort = Some(audit_abort.clone());

        let guard = Arc::clone(self);
        let env2 = env.clone();
        tokio::spawn(async move {
            let results = match tokio::time::timeout(env2.audit_timeout, audit).await {
                Ok(Ok(results)) => Some(results),
                Ok(Err(e)) => {
                    if !e.is_cancelled() {
                        eprintln!("Network guard: audit task ended abnormally: {e}");
                    }
                    None
                }
                Err(_) => {
                    audit_abort.abort();
                    eprintln!("Network guard: audit of the new network timed out");
                    None
                }
            };
            guard
                .finish_audit(&env2, &id, epoch, new_ip, &enabled_unrouted, results, t0)
                .await;
        });
    }
}
