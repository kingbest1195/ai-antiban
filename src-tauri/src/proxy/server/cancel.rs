use std::future::Future;
use std::time::Duration;

use tokio::net::TcpStream;
use tokio::sync::watch;

use crate::auditor::RiskReport;
use crate::auditor::geo_matrix::ProviderId;
use crate::auditor::network::current_timestamp;
use crate::proxy::guard::{Gate, NetworkGuard, shutdown_aborted};
use crate::proxy::route_watch::RouteWatch;
use crate::proxy::upstream::UpstreamStream;
use crate::routing::{Route, RouteSelection};
use crate::state::{AppState, AppStateData};

use super::ProxyServer;
use super::responses::{
    KILLSWITCH_MESSAGE, killswitch_engaged, send_canary_intercepted, send_forbidden,
    send_routing_changed, send_status,
};
use super::route_audit::RoutedAuditOutcome;

pub(super) use super::cancel_detecting::DetectingHold;

const KILLSWITCH_CONNECT_DENIED_MSG: &str = "Network kill-switch is engaged in Zastava.";
const GATE_ABORTED_MSG: &str =
    "Network change blocked by Zastava Risk Auditor: connection interrupted during check.";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum ConnectAbort {
    RouteChanged,
    GateAborted,
    KillSwitch,
    Shutdown,
}

pub(super) struct CancelSignals {
    abort_rx: watch::Receiver<u64>,
    kill_rx: watch::Receiver<bool>,
    shutdown_rx: watch::Receiver<bool>,
    watch_abort: bool,
    watch_kill: bool,
}

impl CancelSignals {
    pub(super) fn new(guard: &NetworkGuard, watch_abort: bool, watch_kill: bool) -> Self {
        Self {
            abort_rx: guard.subscribe_tunnel_abort(),
            kill_rx: guard.subscribe_killswitch(),
            shutdown_rx: guard.subscribe_shutdown_abort(),
            watch_abort,
            watch_kill,
        }
    }

    fn pre_abort(&mut self) -> Option<ConnectAbort> {
        if *self.shutdown_rx.borrow_and_update() {
            Some(ConnectAbort::Shutdown)
        } else if self.watch_kill && *self.kill_rx.borrow_and_update() {
            Some(ConnectAbort::KillSwitch)
        } else {
            None
        }
    }

    pub(super) async fn race_kill<T, Fut>(&mut self, fut: Fut) -> Result<T, ConnectAbort>
    where
        Fut: Future<Output = T>,
    {
        self.race(std::future::pending(), fut).await
    }

    pub(super) async fn race<T, Fut, Stale>(
        &mut self,
        stale: Stale,
        fut: Fut,
    ) -> Result<T, ConnectAbort>
    where
        Fut: Future<Output = T>,
        Stale: Future<Output = ()>,
    {
        if let Some(abort) = self.pre_abort() {
            return Err(abort);
        }
        let mut pinned_fut = Box::pin(fut);
        tokio::select! {
            res = &mut pinned_fut => {
                if let Some(abort) = self.pre_abort() {
                    Err(abort)
                } else if self.watch_abort && self.abort_rx.has_changed().unwrap_or(false) {
                    Err(ConnectAbort::GateAborted)
                } else {
                    Ok(res)
                }
            }
            _ = self.abort_rx.changed(), if self.watch_abort => Err(ConnectAbort::GateAborted),
            _ = killswitch_engaged(&mut self.kill_rx), if self.watch_kill => Err(ConnectAbort::KillSwitch),
            _ = shutdown_aborted(&mut self.shutdown_rx) => Err(ConnectAbort::Shutdown),
            _ = stale => Err(ConnectAbort::RouteChanged),
        }
    }
}

pub(super) async fn wait_optional_stop(rx: &mut Option<watch::Receiver<bool>>) {
    let Some(rx) = rx.as_mut() else {
        std::future::pending::<()>().await;
        return;
    };
    loop {
        if *rx.borrow_and_update() || rx.changed().await.is_err() {
            return;
        }
    }
}

async fn wait_optional_route_stale(watch: Option<&mut RouteWatch>) {
    match watch {
        Some(w) => w.stale().await,
        None => std::future::pending::<()>().await,
    }
}

pub(super) fn alias_route_changed() -> std::io::Error {
    std::io::Error::new(
        std::io::ErrorKind::ConnectionReset,
        "alias tunnel aborted: bound route changed or disabled",
    )
}

pub(super) async fn alias_route_is_stale(state: &AppState, expected: &Route) -> bool {
    let Some(current) = state.get_route(&expected.id).await else {
        return true;
    };
    !crate::proxy::route_watch::same_transport_identity(expected, &current)
        || current.check_usable(current_timestamp()).is_err()
}

pub(super) async fn wait_alias_route_stale(
    state: &AppState,
    expected: &Route,
    rx: &mut watch::Receiver<u64>,
) {
    if alias_route_is_stale(state, expected).await {
        return;
    }
    loop {
        tokio::select! {
            changed = rx.changed() => {
                if changed.is_err() {
                    std::future::pending::<()>().await;
                }
                if alias_route_is_stale(state, expected).await {
                    return;
                }
            }
            _ = tokio::time::sleep(Duration::from_secs(30)) => {
                if alias_route_is_stale(state, expected).await {
                    return;
                }
            }
        }
    }
}

pub(super) async fn wait_optional_alias_route_stale(
    state: &AppState,
    expected: Option<&Route>,
    rx: &mut watch::Receiver<u64>,
) {
    match expected {
        Some(r) => wait_alias_route_stale(state, r, rx).await,
        None => std::future::pending::<()>().await,
    }
}

async fn wait_alias_direct_stale(server: &ProxyServer, rx: &mut watch::Receiver<u64>) {
    while matches!(
        server.resolve_alias_selection().await,
        Ok(RouteSelection::Direct)
    ) {
        if rx.changed().await.is_err() {
            std::future::pending::<()>().await;
        }
    }
}

async fn send_abort_response(
    client: &mut TcpStream,
    abort: ConnectAbort,
    is_canary: bool,
    kill_as_503: bool,
) -> Result<(), std::io::Error> {
    if is_canary {
        return send_canary_intercepted(client).await;
    }
    match abort {
        ConnectAbort::RouteChanged => send_routing_changed(client).await,
        ConnectAbort::Shutdown => {
            send_status(client, "503 Service Unavailable", KILLSWITCH_MESSAGE).await
        }
        ConnectAbort::KillSwitch if kill_as_503 => {
            send_status(client, "503 Service Unavailable", KILLSWITCH_MESSAGE).await
        }
        ConnectAbort::KillSwitch => send_forbidden(client, KILLSWITCH_CONNECT_DENIED_MSG).await,
        ConnectAbort::GateAborted => send_forbidden(client, GATE_ABORTED_MSG).await,
    }
}

impl ProxyServer {
    fn record_connect_abort_stats(&self, host: &str, provider: ProviderId, abort: ConnectAbort) {
        if matches!(abort, ConnectAbort::KillSwitch | ConnectAbort::GateAborted) {
            self.state
                .stats()
                .record_intercepted(host, provider.as_str(), "BLOCKED", "??");
            self.ai_dna.record_intercepted_leak(host);
        }
    }

    pub(super) async fn await_pending_decision(
        &self,
        client: &mut TcpStream,
        provider: ProviderId,
        selection: &RouteSelection,
    ) -> Result<Option<Gate>, std::io::Error> {
        let mut watch = RouteWatch::new(&self.state, provider, selection.clone());
        let mut sig = CancelSignals::new(&self.guard, false, false);
        if watch.is_stale().await {
            send_routing_changed(client).await?;
            return Ok(None);
        }
        match sig
            .race(
                watch.stale(),
                Box::pin(self.guard.await_decision_for(provider)),
            )
            .await
        {
            Ok(g) => Ok(Some(g)),
            Err(abort) => {
                send_abort_response(client, abort, false, true).await?;
                Ok(None)
            }
        }
    }

    pub(super) async fn run_routed_step3_audit(
        &self,
        client: &mut TcpStream,
        host: &str,
        provider: ProviderId,
        route: &Route,
        selection: &RouteSelection,
        is_canary: bool,
    ) -> Result<Option<Result<RoutedAuditOutcome, String>>, std::io::Error> {
        let mut watch = RouteWatch::new(&self.state, provider, selection.clone());
        let mut sig = CancelSignals::new(&self.guard, false, true);
        let res = if watch.is_stale().await {
            Err(ConnectAbort::RouteChanged)
        } else {
            sig.race(
                watch.stale(),
                Box::pin(self.route_reports.get_or_evaluate(
                    &self.auditor,
                    &self.state,
                    provider,
                    route,
                    selection,
                )),
            )
            .await
        };
        match res {
            Ok(out) => Ok(Some(out)),
            Err(abort) => {
                self.record_connect_abort_stats(host, provider, abort);
                send_abort_response(client, abort, is_canary, false).await?;
                Ok(None)
            }
        }
    }

    pub(super) async fn run_unrouted_step3_audit(
        &self,
        client: &mut TcpStream,
        host: &str,
        provider: ProviderId,
        selection: &RouteSelection,
        is_canary: bool,
    ) -> Result<Option<(RiskReport, AppStateData, Option<DetectingHold>)>, std::io::Error> {
        let mut sig = CancelSignals::new(&self.guard, true, true);
        let mut watch = RouteWatch::new(&self.state, provider, selection.clone());
        let pre = sig.pre_abort().or_else(|| {
            (self.guard.gate_for(provider) != Gate::Open).then_some(ConnectAbort::GateAborted)
        });
        if let Some(abort) = pre {
            self.record_connect_abort_stats(host, provider, abort);
            send_abort_response(client, abort, is_canary, false).await?;
            return Ok(None);
        }
        if watch.is_stale().await {
            send_abort_response(client, ConnectAbort::RouteChanged, is_canary, false).await?;
            return Ok(None);
        }
        let mut detecting_hold = self
            .start_unrouted_detecting_hold_if_needed(host, provider, is_canary)
            .await;

        let force_direct_refresh = match sig
            .race(
                watch.stale(),
                self.guard
                    .prepare_direct_audit_refresh(&self.auditor.resolver),
            )
            .await
        {
            Ok(r) => r,
            Err(abort) => {
                self.dismiss_detecting_hold_opt(&mut detecting_hold).await;
                self.record_connect_abort_stats(host, provider, abort);
                send_abort_response(client, abort, is_canary, false).await?;
                return Ok(None);
            }
        };

        let mut attempt = 0u8;
        loop {
            let pre_audit_epoch = self.guard.restore_epoch();
            let eval_res = match sig
                .race(
                    watch.stale(),
                    Box::pin(self.auditor.evaluate_all_with(
                        provider,
                        &self.state,
                        selection,
                        force_direct_refresh,
                    )),
                )
                .await
            {
                Ok(r) => r,
                Err(abort) => {
                    self.dismiss_detecting_hold_opt(&mut detecting_hold).await;
                    self.record_connect_abort_stats(host, provider, abort);
                    send_abort_response(client, abort, is_canary, false).await?;
                    return Ok(None);
                }
            };
            match eval_res {
                Ok(r) => {
                    let st_now = self.state.get_data().await;
                    if attempt == 0
                        && self.guard.restore_epoch() != pre_audit_epoch
                        && !crate::proxy::guard::report_allowed_for_state(&r, &st_now, false)
                    {
                        attempt += 1;
                        continue;
                    }
                    return Ok(Some((r, st_now, detecting_hold)));
                }
                Err(e) => {
                    if attempt == 0 && self.guard.restore_epoch() != pre_audit_epoch {
                        attempt += 1;
                        continue;
                    }
                    self.dismiss_detecting_hold_opt(&mut detecting_hold).await;
                    eprintln!("Auditor evaluation failed: {e}");
                    self.guard.wake_immediate_probe().await;
                    self.state
                        .stats()
                        .record_intercepted(host, provider.as_str(), "ERROR", "??");
                    self.ai_dna.record_intercepted_leak(host);
                    if is_canary {
                        send_canary_intercepted(client).await?;
                    } else {
                        send_forbidden(client, &format!("Audit error: {e}")).await?;
                    }
                    return Ok(None);
                }
            }
        }
    }

    pub(super) async fn race_transit_connect<F>(
        &self,
        client: &mut TcpStream,
        guard_kill: bool,
        fut: F,
    ) -> Result<Option<Result<UpstreamStream, std::io::Error>>, std::io::Error>
    where
        F: Future<Output = Result<UpstreamStream, std::io::Error>>,
    {
        let mut sig = CancelSignals::new(&self.guard, false, guard_kill);
        match sig.race(std::future::pending(), fut).await {
            Ok(res) => Ok(Some(res)),
            Err(abort) => {
                send_abort_response(client, abort, false, true).await?;
                Ok(None)
            }
        }
    }

    pub(super) async fn race_routed_connect<F>(
        &self,
        client: &mut TcpStream,
        watch: &mut Option<RouteWatch>,
        fut: F,
    ) -> Result<Option<Result<UpstreamStream, std::io::Error>>, std::io::Error>
    where
        F: Future<Output = Result<UpstreamStream, std::io::Error>>,
    {
        let mut sig = CancelSignals::new(&self.guard, false, true);
        match sig
            .race(wait_optional_route_stale(watch.as_mut()), fut)
            .await
        {
            Ok(res) => Ok(Some(res)),
            Err(abort) => {
                send_abort_response(client, abort, false, false).await?;
                Ok(None)
            }
        }
    }

    pub(super) async fn race_unrouted_ai_connect<F>(
        &self,
        client: &mut TcpStream,
        provider: Option<ProviderId>,
        watch: &mut Option<RouteWatch>,
        fut: F,
    ) -> Result<Option<Result<UpstreamStream, std::io::Error>>, std::io::Error>
    where
        F: Future<Output = Result<UpstreamStream, std::io::Error>>,
    {
        let mut sig = CancelSignals::new(&self.guard, true, true);
        let gate_open = match provider {
            Some(p) => self.guard.gate_for(p) == Gate::Open,
            None => self.guard.gate() == Gate::Open,
        };
        if let Some(w) = watch.as_ref()
            && w.is_stale().await
        {
            send_abort_response(client, ConnectAbort::RouteChanged, false, false).await?;
            return Ok(None);
        }
        if !gate_open {
            send_abort_response(client, ConnectAbort::GateAborted, false, false).await?;
            return Ok(None);
        }
        match sig
            .race(wait_optional_route_stale(watch.as_mut()), fut)
            .await
        {
            Ok(res) => Ok(Some(res)),
            Err(abort) => {
                send_abort_response(client, abort, false, false).await?;
                Ok(None)
            }
        }
    }

    #[allow(clippy::too_many_arguments)]
    pub(super) async fn race_alias_connect<F>(
        &self,
        client: &mut TcpStream,
        route: Option<&Route>,
        routing_rx: &mut watch::Receiver<u64>,
        stop_rx: &mut Option<watch::Receiver<bool>>,
        is_canary: bool,
        kill_as_503: bool,
        fut: F,
    ) -> Result<Option<Result<UpstreamStream, std::io::Error>>, std::io::Error>
    where
        F: Future<Output = Result<UpstreamStream, std::io::Error>>,
    {
        let mut sig = CancelSignals::new(&self.guard, route.is_none(), true);
        let stale = async {
            tokio::select! {
                _ = async {
                    match route {
                        Some(r) => wait_alias_route_stale(&self.state, r, routing_rx).await,
                        None => wait_alias_direct_stale(self, routing_rx).await,
                    }
                } => {}
                _ = wait_optional_stop(stop_rx) => {}
            }
        };
        match sig.race(stale, fut).await {
            Ok(res) => Ok(Some(res)),
            Err(abort) => {
                send_abort_response(client, abort, is_canary, kill_as_503).await?;
                Ok(None)
            }
        }
    }
}
