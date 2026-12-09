use tauri::Emitter;
use tokio::net::TcpStream;

use crate::auditor::RiskReport;
use crate::auditor::geo_matrix::ProviderId;

use super::ProxyServer;
use super::responses::send_forbidden;

pub(super) struct DetectingHold {
    pub(super) id: String,
    pub(super) rx: tokio::sync::oneshot::Receiver<crate::proxy::hold_queue::HoldResolution>,
    pub(super) is_leader: bool,
}

impl ProxyServer {
    pub(super) async fn start_unrouted_detecting_hold_if_needed(
        &self,
        host: &str,
        provider: ProviderId,
        is_canary: bool,
    ) -> Option<DetectingHold> {
        if is_canary
            || (!self.guard.has_route_fingerprint_changed()
                && !self.guard.any_provider_gate_pending())
        {
            return None;
        }
        let dh = self.maybe_start_detecting_hold(host, provider).await;
        if dh.is_some() {
            self.guard.wake_immediate_probe().await;
        }
        dh
    }

    pub(super) async fn maybe_start_detecting_hold(
        &self,
        host: &str,
        provider: ProviderId,
    ) -> Option<DetectingHold> {
        if self.guard.is_manual_killswitch() || self.guard.is_paused() {
            return None;
        }
        let st = self.state.get_data().await;
        if st.interception_behavior != crate::state::InterceptionBehavior::AskPopup {
            return None;
        }
        let (hold_id, rx, is_leader) = self
            .hold_queue
            .register_or_coalesce_provider(uuid::Uuid::new_v4().to_string(), provider.as_str())
            .await;
        if is_leader {
            let reason = crate::proxy::hold_queue::build_gate_reason(None, None, false);
            let detected_at_ms = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_millis() as u64)
                .unwrap_or(0);
            let payload = crate::proxy::hold_queue::RiskInterceptPayload {
                id: hold_id.clone(),
                provider,
                host: host.to_string(),
                report: None,
                ttl_seconds: crate::proxy::hold_queue::DEFAULT_HOLD_TTL_SECS,
                scope: "provider".to_string(),
                network_change: None,
                is_simulation: false,
                detected_at_ms,
                phase: crate::proxy::hold_queue::PHASE_DETECTING.to_string(),
                gate_reason: Some(reason),
                checkout_risk: None,
                affected_providers: vec![provider],
            };
            self.hold_queue.set_alert(payload.clone());
            if let Some(app) = &self.app_handle {
                let _ = app.emit("interceptor://risk-detected", &payload);
                crate::proxy::popup_port::show_alert_popup(app, None);
            }
        }
        Some(DetectingHold {
            id: hold_id,
            rx,
            is_leader,
        })
    }

    pub(super) async fn should_hide_on_dismiss_detecting_hold(&self, is_leader: bool) -> bool {
        is_leader
            && self.hold_queue.current_alert().is_none()
            && self.guard.current_pending_alert_snapshot().await.is_none()
    }

    pub(super) async fn dismiss_detecting_hold(&self, dh: DetectingHold) {
        self.hold_queue.remove(&dh.id).await;
        if self
            .should_hide_on_dismiss_detecting_hold(dh.is_leader)
            .await
            && let Some(app) = &self.app_handle
        {
            crate::proxy::popup_port::hide_alert_popup(app);
            let _ = app.emit("interceptor://resolved", "");
        }
    }

    pub(super) async fn dismiss_detecting_hold_opt(&self, dh: &mut Option<DetectingHold>) {
        if let Some(hold) = dh.take() {
            self.dismiss_detecting_hold(hold).await;
        }
    }

    pub(super) async fn handle_auto_lock_connect(
        &self,
        client: &mut TcpStream,
        host: &str,
        provider: ProviderId,
        report: &RiskReport,
        detecting_hold: &mut Option<DetectingHold>,
    ) -> Result<(), std::io::Error> {
        self.dismiss_detecting_hold_opt(detecting_hold).await;
        self.state.stats().record_intercepted(
            host,
            provider.as_str(),
            "BLOCKED",
            &report.telemetry.country_code,
        );
        self.ai_dna.record_intercepted_leak(host);
        let _ = self.state.block_provider(provider.as_str()).await;
        let reason = crate::proxy::hold_queue::build_gate_reason(Some(report), None, false);
        self.guard
            .lock_provider_with_reason(&self.state, reason)
            .await;
        if let Some(app) = &self.app_handle {
            if !self.guard.is_env_installed() {
                let _ = app.emit("guard://pause-status-changed", &self.guard.pause_status());
            }
            let _ = app.emit("network://changed", report);
        }
        send_forbidden(client, "Auto-locked by Zastava rule").await
    }
}
