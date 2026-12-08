use std::sync::Arc;
use std::sync::atomic::Ordering;

use crate::auditor::NetworkTelemetry;
use crate::auditor::geo_matrix::ProviderId;

use super::types::{Baseline, Gate, NetworkGuard};

impl NetworkGuard {
    /// Scoped per-provider confirmation after explicit user override ("Разрешить принудительно" /
    /// `allow_provider_session` / single-provider `AllowSession`).
    /// Never leaks across other unrelated blocked/pending providers and cleanly sets
    /// `baseline.trusted = true` even when telemetry could not be resolved externally.
    pub async fn confirm_provider_session(
        self: &Arc<Self>,
        provider: &str,
        tel: Option<&NetworkTelemetry>,
    ) {
        if self.is_manual_killswitch() {
            return;
        }
        let canonical = ProviderId::from_id(provider)
            .map(|p| p.as_str())
            .unwrap_or(provider);
        if let Some(env) = self.env.get() {
            let st = env.state.get_data().await;
            let is_direct_enabled = !st.is_provider_disabled(canonical)
                && crate::routing::select_route_id(&st, canonical).is_none();
            let has_enabled_unrouted = !st.enabled_unrouted_providers().is_empty();
            // Resolve telemetry and probe OUTSIDE `self.inner.lock()` so network latency never
            // blocks pause/interception lock callers.
            let (resolved, probed_opt) = if is_direct_enabled && has_enabled_unrouted {
                let resolved = match tel {
                    Some(t) => Some(t.clone()),
                    None => env.resolve_telemetry().await.ok(),
                };
                let probed = if let Some(ref t) = resolved {
                    let is_v6 =
                        t.ip.trim()
                            .parse::<std::net::IpAddr>()
                            .is_ok_and(|a| a.is_ipv6());
                    let need_probe = is_v6 || {
                        let inner = self.inner.lock().await;
                        inner
                            .observed_ip
                            .as_deref()
                            .is_some_and(|obs| !super::policy::same_ip_family(obs, &t.ip))
                    };
                    if need_probe {
                        self.probe(env).await
                    } else {
                        None
                    }
                } else {
                    None
                };
                (resolved, probed)
            } else {
                (None, None)
            };

            let mut inner = self.inner.lock().await;
            if self.is_manual_killswitch() {
                return;
            }
            // Never fall back to direct egress telemetry (or mark an untrusted direct baseline
            // as trusted) when the confirmed provider is routed/disabled or all providers are routed.
            if is_direct_enabled && has_enabled_unrouted {
                if let Some(t) = resolved {
                    let probe_ip = probed_opt
                        .or_else(|| inner.observed_ip.clone())
                        .or_else(|| inner.pending.as_ref().map(|p| p.target_ip.clone()))
                        .or_else(|| inner.baseline.as_ref().map(|b| b.ip.clone()))
                        .unwrap_or_default();
                    let ip = super::policy::canonical_probe_ip(&probe_ip, &t.ip);
                    inner.observed_ip = Some(ip.clone());
                    inner.baseline = Some(Baseline {
                        ip,
                        country: Some(t.country_code.clone()),
                        trusted: true,
                    });
                } else if let Some(b) = inner.baseline.as_mut() {
                    b.trusted = true;
                }
                inner.needs_reaudit = false;
                self.clear_until_network_change_locked(&mut inner);
            }
            if let Some(p) = inner.pending.as_mut() {
                p.affected_providers.retain(|x| *x != canonical);
                p.already_blocked_providers.retain(|x| *x != canonical);
                if p.affected_providers.is_empty() {
                    let old_id = p.id.clone();
                    inner.invalidate_alert();
                    env.hold_queue.remove(&old_id).await;
                }
            }
            self.sync_gates_with_state_and_pending(&st, inner.pending.as_ref());
            if !self.any_provider_gate_closed() {
                self.restore_epoch.fetch_add(1, Ordering::SeqCst);
                env.hold_queue.cancel_all_superseded().await;
                inner.handled_ip = None;
                inner.needs_reaudit = false;
                self.clear_until_network_change_locked(&mut inner);
                self.set_gate_reason(None);
                self.hide_popup(env);
            } else if st.blocked_providers.is_empty() {
                self.set_gate_reason(None);
            }
            self.spawn_refresh_tray(env);
            return;
        }

        let mut inner = self.inner.lock().await;
        if let Some(t) = tel {
            let probe_ip = inner.observed_ip.as_deref().unwrap_or("");
            let ip = super::policy::canonical_probe_ip(probe_ip, &t.ip);
            inner.observed_ip = Some(ip.clone());
            inner.baseline = Some(Baseline {
                ip,
                country: Some(t.country_code.clone()),
                trusted: true,
            });
        } else if let Some(b) = inner.baseline.as_mut() {
            b.trusted = true;
        }
        if let Some(pid) = ProviderId::from_id(canonical)
            && let Some(tx) = self.provider_gates.get(&pid)
        {
            let _g = self.gate_lock.lock().unwrap_or_else(|p| p.into_inner());
            if !*self.kill_tx.borrow() {
                tx.send_replace(Gate::Open);
                if self
                    .provider_gates
                    .values()
                    .all(|g| *g.borrow() == Gate::Open)
                {
                    self.gate_tx.send_replace(Gate::Open);
                    inner.handled_ip = None;
                }
            }
        }
    }

    /// Confirms the current network as a trusted baseline after explicit user confirmation in the
    /// main window (`allow_provider_session` / `unblock_provider_cmd`). Unlike `accept_current`,
    /// this also updates `baseline.trusted = true` when the gate is already `Gate::Open` (e.g.
    /// startup on a warning/untrusted network) so subsequent regular probes on the same IP do not
    /// re-freeze or block traffic. Never lifts a manual kill-switch or opens a closed gate without
    /// resolved telemetry.
    pub async fn confirm_current_session(self: &Arc<Self>, tel: Option<&NetworkTelemetry>) {
        if self.is_manual_killswitch() {
            return;
        }
        if let Some(env) = self.env.get() {
            let resolved = match tel {
                Some(t) => Ok(t.clone()),
                None => env.resolve_telemetry().await,
            };
            let mut inner = self.inner.lock().await;
            if self.is_manual_killswitch() {
                return;
            }
            match resolved {
                Ok(t) => {
                    let ip = inner.observed_ip.clone().unwrap_or_else(|| t.ip.clone());
                    let st = env.state.get_data().await;
                    if self.any_provider_gate_closed() && st.blocked_providers.is_empty() {
                        self.accept_locked(env, &mut inner, &ip, &t).await;
                    } else {
                        if let Some(p) = inner.invalidate_alert() {
                            env.hold_queue.remove(&p.id).await;
                        }
                        if st.blocked_providers.is_empty() {
                            self.restore_epoch.fetch_add(1, Ordering::SeqCst);
                            env.hold_queue.cancel_all_superseded().await;
                        }
                        inner.baseline = Some(Baseline {
                            ip,
                            country: Some(t.country_code.clone()),
                            trusted: true,
                        });
                        inner.handled_ip = None;
                        inner.needs_reaudit = false;
                        self.clear_until_network_change_locked(&mut inner);
                        self.set_gate_reason(None);
                        self.sync_gates_with_state_and_pending(&st, None);
                        self.hide_popup(env);
                    }
                }
                Err(e) => {
                    if !self.any_provider_gate_closed() {
                        if let Some(b) = inner.baseline.as_mut() {
                            b.trusted = true;
                        }
                        inner.handled_ip = None;
                    } else {
                        eprintln!(
                            "Network guard: cannot confirm the network, gate stays closed: {e}"
                        );
                    }
                }
            }
            return;
        }

        let mut inner = self.inner.lock().await;
        if let Some(t) = tel {
            inner.invalidate_alert();
            inner.baseline = Some(Baseline {
                ip: t.ip.clone(),
                country: Some(t.country_code.clone()),
                trusted: true,
            });
            inner.handled_ip = None;
            self.set_gate(Gate::Open);
        } else if !self.any_provider_gate_closed() {
            if let Some(b) = inner.baseline.as_mut() {
                b.trusted = true;
            }
            inner.handled_ip = None;
        }
    }
}
