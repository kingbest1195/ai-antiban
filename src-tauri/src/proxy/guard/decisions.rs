use std::collections::HashSet;
use std::sync::Arc;
use std::sync::atomic::Ordering;

use crate::auditor::geo_matrix::ProviderId;
use crate::auditor::{NetworkTelemetry, OverallStatus, RiskReport};
use crate::proxy::allow_error::{AllowError, AllowErrorCode};
use crate::proxy::hold_queue::HoldResolution;
use crate::state::{AppState, IpHistoryEntry};

use super::policy::{is_ip_pinned_for_state, report_no_critical_and_geo_ok};
use super::types::{ALL_PROVIDERS, Baseline, Env, Gate, Inner, NetworkGuard, PauseMode};

impl NetworkGuard {
    /// Confirms the current network as the new trusted baseline and resumes traffic.
    pub(super) async fn accept_locked(
        self: &Arc<Self>,
        env: &Env,
        inner: &mut Inner,
        ip: &str,
        tel: &NetworkTelemetry,
    ) {
        self.restore_epoch.fetch_add(1, Ordering::SeqCst);
        inner.baseline = Some(Baseline {
            ip: ip.to_string(),
            country: Some(tel.country_code.clone()),
            trusted: true,
        });
        inner.handled_ip = None;
        inner.needs_reaudit = false;
        inner.last_popup_reason_key = None;
        inner.last_popup_shown_at = None;
        inner.reset_transient_pinned_backoff();
        self.clear_wake_grace();
        self.clear_until_network_change_locked(inner);
        if !self.is_manual_killswitch() {
            self.set_gate_reason(None);
        }
        if let Some(p) = inner.invalidate_alert() {
            env.hold_queue.remove(&p.id).await;
        }
        env.hold_queue.cancel_all_superseded().await;

        // Only enabled unrouted providers record Direct IP history.
        let now = crate::auditor::network::current_timestamp();
        for p in env.state.enabled_unrouted_providers().await {
            let entry = IpHistoryEntry::new(tel.ip.clone(), tel.country_code.clone(), tel.asn, now);
            let _ = env
                .state
                .record_ip_history_for_selection(p, &crate::routing::RouteSelection::Direct, entry)
                .await;
        }

        if !self.is_manual_killswitch() {
            let _ = env.state.clear_blocked_providers().await;
            let st_after = env.state.get_data().await;
            if super::policy::all_pinned_or_excepted_for(
                &st_after,
                &st_after.enabled_unrouted_providers(),
                ip,
            ) && !super::policy::is_blocked_geo_code(&tel.country_code)
            {
                env.auditor
                    .resolver
                    .record_verified_pinned_country(ip, &tel.country_code)
                    .await;
            }
            self.sync_gates_with_state_and_pending(&st_after, None);
        } else {
            self.set_gate(Gate::Blocked);
        }
        self.hide_popup(env);
        env.emit("network://changed", &());
        self.spawn_refresh_tray(env);
    }

    /// Automatically unblocks any blocked unrouted provider whose fresh direct audit report for the
    /// current `exit_ip` is Green (`!incomplete`, no critical checks, allowed geo) and matches
    /// the provider's pinned IP (§7.4 invariant). Synchronizes guard gates, clears
    /// `UntilNetworkChange` / `handled_ip` and closes stale `alert-popup` when all blocks clear.
    pub(super) async fn try_auto_unblock_pinned_providers_locked(
        self: &Arc<Self>,
        state: &AppState,
        inner: &mut Inner,
        reports: &[RiskReport],
    ) -> bool {
        if self.is_manual_killswitch() || self.pause_mode() == PauseMode::Manual {
            return false;
        }
        let st = state.get_data().await;
        if st.blocked_providers.is_empty() {
            return false;
        }
        let mut unblocked = Vec::new();
        for report in reports {
            let pname = report.provider.as_str();
            if !st.blocked_providers.contains(pname) {
                continue;
            }
            if crate::routing::select_route_id(&st, pname).is_some() {
                continue;
            }
            if report.incomplete || report.overall_status != OverallStatus::Green {
                continue;
            }
            if !is_ip_pinned_for_state(&st, report.provider, &report.telemetry.ip) {
                continue;
            }
            let has_tor_or_vpn_check = matches!(
                report.asn_result.detail.as_ref().and_then(|d| d.ip_type),
                Some(crate::auditor::IpType::Tor | crate::auditor::IpType::Vpn)
            ) || report.checks.iter().any(|c| {
                matches!(
                    c.detail.as_ref().and_then(|d| d.ip_type),
                    Some(crate::auditor::IpType::Tor | crate::auditor::IpType::Vpn)
                )
            });
            if !report_no_critical_and_geo_ok(report)
                || has_tor_or_vpn_check
                || report.dnsbl_result.status.is_critical()
                || report.asn_result.status.is_critical()
                || report.ipv6_result.status.is_critical()
                || report.pinning_result.status.is_critical()
            {
                continue;
            }
            if state.unblock_provider(pname).await.is_ok() {
                unblocked.push(pname);
                if let Some(env) = self.env.get() {
                    env.auditor
                        .resolver
                        .record_verified_pinned_country(
                            &report.telemetry.ip,
                            &report.telemetry.country_code,
                        )
                        .await;
                }
            }
        }
        if unblocked.is_empty() {
            return false;
        }
        if let Some(env) = self.env.get() {
            for p in &unblocked {
                env.hold_queue
                    .resolve_all_for_provider(p, HoldResolution::Superseded)
                    .await;
            }
        }
        let st_after = state.get_data().await;
        if st_after.blocked_providers.is_empty() {
            self.clear_until_network_change_locked(inner);
            inner.handled_ip = None;
            inner.needs_reaudit = false;
            self.set_gate_reason(None);
            if let Some(p) = inner.invalidate_alert()
                && let Some(env) = self.env.get()
            {
                env.hold_queue.remove(&p.id).await;
            }
            if let Some(env) = self.env.get() {
                self.hide_popup(env);
                env.emit("network://changed", &());
            }
        }
        self.sync_gates_with_state_and_pending(&st_after, inner.pending.as_ref());
        if st_after.blocked_providers.is_empty()
            && let Some(env) = self.env.get()
        {
            self.spawn_refresh_tray(env);
        }
        true
    }

    /// Opens the guard gate (when not under a manual kill-switch) after a single provider was
    /// verified and unblocked, without touching remaining entries in `blocked_providers`.
    pub async fn ensure_open_for_verified(self: &Arc<Self>, tel: &NetworkTelemetry) {
        if self.is_manual_killswitch() {
            return;
        }
        let mut inner = self.inner.lock().await;
        inner.handled_ip = None;
        inner.needs_reaudit = false;
        self.clear_wake_grace();
        self.clear_until_network_change_locked(&mut inner);
        self.set_gate_reason(None);
        inner.observed_ip = Some(tel.ip.clone());
        inner.baseline = Some(Baseline {
            ip: tel.ip.clone(),
            country: Some(tel.country_code.clone()),
            trusted: true,
        });
        let Some(env) = self.env.get() else {
            if let Some(p) = inner.invalidate_alert() {
                let _ = p;
            }
            self.set_gate(Gate::Open);
            return;
        };
        if let Some(p) = inner.invalidate_alert() {
            env.hold_queue.remove(&p.id).await;
        }
        let st = env.state.get_data().await;
        self.sync_gates_with_state_and_pending(&st, None);
        if !self.any_provider_gate_closed() && st.blocked_providers.is_empty() {
            self.restore_epoch.fetch_add(1, Ordering::SeqCst);
            env.hold_queue.cancel_all_superseded().await;
        }
        self.hide_popup(env);
        env.emit("network://changed", &());
        self.spawn_refresh_tray(env);
    }

    /// The previous (trusted) or fully healthy/excepted network is active: resume traffic.
    pub(super) async fn restore_locked(self: &Arc<Self>, env: &Env, inner: &mut Inner) {
        let was_paused_or_closed = self.is_paused() || self.any_provider_gate_closed();
        let blocked_before = env.state.get_data().await.blocked_providers.len();
        self.restore_epoch.fetch_add(1, Ordering::SeqCst);
        if let Some(p) = inner.invalidate_alert() {
            env.hold_queue.remove(&p.id).await;
        }
        env.hold_queue.cancel_all_superseded().await;
        inner.handled_ip = None;
        inner.needs_reaudit = false;
        inner.last_popup_reason_key = None;
        inner.last_popup_shown_at = None;
        inner.reset_transient_pinned_backoff();
        self.clear_wake_grace();
        self.clear_until_network_change_locked(inner);
        if !self.is_manual_killswitch() {
            self.set_gate_reason(None);
        }
        env.auditor.resolver.invalidate_direct_cache().await;
        let mut recovered_state = None;
        if !self.is_manual_killswitch() {
            let _ = env.state.clear_blocked_providers().await;
            let st_after = env.state.get_data().await;
            self.sync_gates_with_state_and_pending(&st_after, None);
            recovered_state = Some(st_after);
        } else {
            self.set_gate(Gate::Blocked);
        }
        self.hide_popup(env);
        if (was_paused_or_closed || blocked_before > 0)
            && let Some(ref st_after) = recovered_state
            && let Some(ref b) = inner.baseline
            && b.trusted
        {
            self.notify_recovered_to_trusted(
                env,
                st_after,
                &b.ip,
                b.country.as_deref(),
                blocked_before.max(usize::from(was_paused_or_closed)),
            );
        }
        env.emit("network://changed", &());
        self.spawn_refresh_tray(env);
    }

    /// Manual override from the main window ("Разблокировать и разрешить доступ").
    /// If the current network cannot be resolved, nothing is opened: the gate stays as it is
    /// (an unverifiable network is never confirmed by a side effect).
    pub async fn accept_current(self: &Arc<Self>) {
        let Some(env) = self.env.get() else {
            return;
        };
        // Only the explicit toggle lifts the manual kill-switch.
        if self.is_manual_killswitch() {
            return;
        }
        let mut inner = self.inner.lock().await;
        if !self.any_provider_gate_closed() {
            return;
        }
        match env.resolve_telemetry().await {
            Ok(tel) => {
                let ip = tel.ip.trim().to_string();
                self.accept_locked(env, &mut inner, &ip, &tel).await;
            }
            Err(e) => {
                eprintln!("Network guard: cannot confirm the network, gate stays closed: {e}")
            }
        }
    }

    /// The user's "allow" for the network alert `id` (command layer). Accepted only while that
    /// alert is still the current one (same id and epoch) AND its audit finished (`phase ==
    /// "ready"` and `alert_emitted == true`); otherwise nothing is opened or written and an error
    /// goes back to the window. Grants ephemeral session access by default; writes `(provider,
    /// tel.ip)` to `trusted_exceptions` ONLY when `persist_exception == true`. Preserves unrelated
    /// `already_blocked_providers` and opens only the allowed providers.
    pub async fn allow_network_alert(
        self: &Arc<Self>,
        id: &str,
        providers: &[String],
    ) -> Result<(), AllowError> {
        self.allow_network_alert_with(id, providers, false).await
    }

    pub async fn allow_network_alert_with(
        self: &Arc<Self>,
        id: &str,
        providers: &[String],
        persist_exception: bool,
    ) -> Result<(), AllowError> {
        let env = self.env.get().ok_or_else(|| {
            AllowError::new(
                AllowErrorCode::GuardNotRunning,
                "network guard is not running",
            )
        })?;
        if self.is_manual_killswitch() {
            return Err(AllowError::new(
                AllowErrorCode::BlockedByManualKillswitch,
                "manual kill-switch is engaged",
            ));
        }
        let mut inner = self.inner.lock().await;
        let epoch = inner.epoch;
        let same_ip_epoch_advanced = inner.pending.as_ref().is_some_and(|p| {
            let target_ip = p.target_ip.trim();
            let observed_matches = !target_ip.is_empty()
                && inner
                    .observed_ip
                    .as_deref()
                    .map(str::trim)
                    .is_none_or(|obs| obs == target_ip);
            let alert_matches = p.id == id
                || env.hold_queue.current_alert().is_some_and(|a| {
                    a.id == id
                        && a.report
                            .as_ref()
                            .is_some_and(|r| r.telemetry.ip.trim() == target_ip)
                });
            observed_matches && alert_matches && p.alert_emitted && p.tel.is_some()
        });
        if !inner.is_current(id, epoch) && !same_ip_epoch_advanced {
            return Err(AllowError::new(
                AllowErrorCode::AlertStale,
                "this alert is no longer current",
            ));
        }
        let Some(tel) = inner
            .pending
            .as_ref()
            .filter(|p| p.alert_emitted)
            .and_then(|p| p.tel.clone())
        else {
            return Err(AllowError::new(
                AllowErrorCode::AuditPending,
                "the network audit is not finished",
            ));
        };
        if let Some(clear) = inner
            .pending
            .as_mut()
            .and_then(|p| p.clear_old_state.take())
        {
            let _ = clear.await;
        }
        let ip = tel.ip.trim().to_string();
        let st_before = env.state.get_data().await;
        let targets: Vec<String> = {
            let pending_affected = inner
                .pending
                .as_ref()
                .map(|p| p.affected_providers.clone())
                .unwrap_or_default();
            if providers.is_empty() || providers.iter().any(|p| p == ALL_PROVIDERS) {
                pending_affected
                    .into_iter()
                    .map(|p| p.to_string())
                    .collect()
            } else {
                let mut seen = HashSet::new();
                let mut list = Vec::new();
                for raw in providers {
                    let canonical = ProviderId::from_id(raw)
                        .map(|p| p.as_str().to_string())
                        .unwrap_or_else(|| raw.clone());
                    if !st_before.is_provider_disabled(&canonical) && seen.insert(canonical.clone())
                    {
                        list.push(canonical);
                    }
                }
                list
            }
        };

        let now = crate::auditor::network::current_timestamp();
        for p in &targets {
            env.state
                .allow_provider_for_session(p)
                .await
                .map_err(|e| AllowError::new(AllowErrorCode::Internal, e.to_string()))?;
            if persist_exception && !ip.is_empty() {
                env.state
                    .add_trusted_exception(p, &ip)
                    .await
                    .map_err(|e| AllowError::new(AllowErrorCode::Internal, e.to_string()))?;
            }
            env.state
                .unblock_provider(p)
                .await
                .map_err(|e| AllowError::new(AllowErrorCode::Internal, e.to_string()))?;
            let entry = IpHistoryEntry::new(tel.ip.clone(), tel.country_code.clone(), tel.asn, now);
            let _ = env
                .state
                .record_ip_history_for_selection(p, &crate::routing::RouteSelection::Direct, entry)
                .await;
        }

        let target_set: HashSet<&str> = targets.iter().map(String::as_str).collect();
        let (remaining_affected, already_blocked) = if let Some(p) = inner.pending.as_mut() {
            p.affected_providers.retain(|x| !target_set.contains(*x));
            p.already_blocked_providers
                .retain(|x| !target_set.contains(*x));
            (
                p.affected_providers.clone(),
                p.already_blocked_providers.clone(),
            )
        } else {
            (Vec::new(), Vec::new())
        };

        if remaining_affected.is_empty() {
            let st_now = env.state.get_data().await;
            let has_remaining_blocks = !already_blocked.is_empty()
                || st_now
                    .enabled_unrouted_providers()
                    .iter()
                    .any(|p| st_now.blocked_providers.contains(*p));
            if !has_remaining_blocks {
                self.accept_locked(env, &mut inner, &ip, &tel).await;
            } else {
                if let Some(p) = inner.invalidate_alert() {
                    env.hold_queue.remove(&p.id).await;
                }
                for p in &already_blocked {
                    if !st_now.blocked_providers.contains(*p) {
                        let _ = env.state.block_provider(p).await;
                    }
                }
                inner.baseline = Some(Baseline {
                    ip,
                    country: Some(tel.country_code.clone()),
                    trusted: true,
                });
                inner.handled_ip = None;
                inner.needs_reaudit = false;
                self.clear_until_network_change_locked(&mut inner);
                self.set_gate_reason(None);
                let st_after = env.state.get_data().await;
                self.sync_gates_with_state_and_pending(&st_after, None);
                self.hide_popup(env);
                env.emit("network://changed", &());
                self.spawn_refresh_tray(env);
            }
        } else {
            let st_after = env.state.get_data().await;
            self.sync_gates_with_state_and_pending(&st_after, inner.pending.as_ref());
            self.spawn_refresh_tray(env);
        }
        Ok(())
    }
    /// Seeds `observed_ip` when it is currently `None` so `PauseMode::UntilNetworkChange`
    /// can bind `paused_ip` from alert telemetry instead of clearing immediately on the next tick.
    pub async fn seed_observed_ip_if_none(&self, ip: &str) {
        let trimmed = ip.trim();
        if trimmed.is_empty() {
            return;
        }
        let mut inner = self.inner.lock().await;
        if inner.observed_ip.is_none() {
            inner.observed_ip = Some(trimmed.to_string());
        }
    }
}

/// Public helper for auto-unblocking pinned unrouted providers upon a fresh Green direct audit
/// (called from `baseline_restore`, `audit_outcome`, `audit_connection`, and `watchers`).
pub async fn try_auto_unblock_pinned_providers(
    state: &AppState,
    guard: &Arc<NetworkGuard>,
    reports: &[RiskReport],
) -> bool {
    if guard.is_manual_killswitch() || guard.pause_mode() == PauseMode::Manual {
        return false;
    }
    let mut inner = guard.inner.lock().await;
    guard
        .try_auto_unblock_pinned_providers_locked(state, &mut inner, reports)
        .await
}
