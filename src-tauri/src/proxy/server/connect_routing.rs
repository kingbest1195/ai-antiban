use crate::auditor::geo_matrix::{
    ProviderId, is_creator_preset_host, is_custom_ai_host, is_github_oauth_host,
    is_perplexity_host, is_shared_companion_host, is_shared_google_auth_host, is_x_oauth_host,
};
use crate::routing::{
    DIRECT_ROUTE_ID, INVALID_PROFILE_ROUTE_ID, RouteSelection, select_any_active_route,
    select_route,
};
use crate::state::{AppState, AppStateData, KNOWN_PROVIDERS};

pub(super) async fn active_payment_route_selection(
    state: &AppState,
    snapshot: &AppStateData,
) -> Option<(ProviderId, RouteSelection)> {
    let mut fallback_non_direct = None;
    for provider in [
        ProviderId::Anthropic,
        ProviderId::Openai,
        ProviderId::Gemini,
        ProviderId::Antigravity,
    ] {
        if snapshot.is_provider_disabled(provider.as_str()) {
            continue;
        }
        let sel = state.route_selection(provider.as_str()).await;
        match sel {
            RouteSelection::Route(_) => return Some((provider, sel)),
            RouteSelection::Direct => {}
            other => {
                if fallback_non_direct.is_none() {
                    fallback_non_direct = Some((provider, other));
                }
            }
        }
    }
    if fallback_non_direct.is_none() {
        if let RouteSelection::Route(r) = select_any_active_route(snapshot) {
            return Some((
                active_route_provider(snapshot).unwrap_or(ProviderId::Anthropic),
                RouteSelection::Route(r),
            ));
        }
        if !KNOWN_PROVIDERS
            .iter()
            .any(|p| !snapshot.is_provider_disabled(p))
            && let Some(id) = snapshot
                .default_route_id
                .as_deref()
                .filter(|id| *id != DIRECT_ROUTE_ID)
        {
            let sel = if id == INVALID_PROFILE_ROUTE_ID {
                RouteSelection::Invalid(snapshot.profile_route_invalid.clone().unwrap_or_default())
            } else {
                match snapshot.routes.iter().find(|r| r.id == id) {
                    Some(r) => RouteSelection::Route(r.clone()),
                    None => RouteSelection::Missing(id.to_string()),
                }
            };
            return Some((ProviderId::Anthropic, sel));
        }
    }
    fallback_non_direct
}

fn active_route_provider(st: &AppStateData) -> Option<ProviderId> {
    let RouteSelection::Route(target) = select_any_active_route(st) else {
        return None;
    };
    let all = [
        ProviderId::Anthropic,
        ProviderId::Openai,
        ProviderId::Gemini,
        ProviderId::Antigravity,
    ];
    all.into_iter()
        .find(|p| {
            !st.is_provider_disabled(p.as_str())
                && matches!(select_route(st, p.as_str()), RouteSelection::Route(ref r) if r.id == target.id)
        })
        .or_else(|| {
            all.into_iter().find(|p| {
                matches!(select_route(st, p.as_str()), RouteSelection::Route(ref r) if r.id == target.id)
            })
        })
}

fn pick_routed_or_enabled(
    st: &AppStateData,
    preferred: &[ProviderId],
    fallback_any_enabled: bool,
) -> Option<ProviderId> {
    if let Some(&pid) = preferred.iter().find(|p| {
        !st.is_provider_disabled(p.as_str())
            && matches!(select_route(st, p.as_str()), RouteSelection::Route(_))
    }) {
        return Some(pid);
    }
    if let Some(pid) = active_route_provider(st) {
        return Some(pid);
    }
    preferred
        .iter()
        .copied()
        .find(|p| !st.is_provider_disabled(p.as_str()))
        .or_else(|| {
            fallback_any_enabled
                .then(|| {
                    st.enabled_providers()
                        .into_iter()
                        .find_map(ProviderId::from_id)
                })
                .flatten()
        })
}

pub(super) fn is_creator_or_custom_host(host: &str, st: &AppStateData) -> bool {
    (st.v43.creator_preset_enabled && is_creator_preset_host(host))
        || (ProviderId::from_host(host).is_none() && is_custom_ai_host(host, &st.custom_ai_domains))
}

impl super::ProxyServer {
    /// Routes AI-Creator preset and user `custom_ai_domains` through `select_any_active_route`
    /// (`Route` or `Direct`), decoupled from OpenAI/Anthropic `NetworkGuard` gates and blocked
    /// only by an explicit manual kill-switch.
    #[allow(clippy::too_many_arguments)]
    pub(super) async fn handle_creator_or_custom_connect(
        &self,
        client: &mut tokio::net::TcpStream,
        host: &str,
        port: u16,
        provider_opt: Option<ProviderId>,
        st_snapshot: &AppStateData,
        peer_port: u16,
        ua_for_dna: Option<String>,
    ) -> Result<(), std::io::Error> {
        self.coverage.record_incoming(
            peer_port,
            ua_for_dna.clone(),
            crate::proxy::coverage::TrafficKind::AiRequest,
        );
        let provider_tag = provider_opt.map_or("creator", |p| p.as_str());
        if self.guard.is_manual_killswitch() {
            self.state
                .stats()
                .record_intercepted(host, provider_tag, "BLOCKED", "??");
            self.ai_dna.record_intercepted_leak(host);
            return super::responses::send_forbidden(
                client,
                "Network kill-switch is engaged in Zastava: all AI traffic is stopped.",
            )
            .await;
        }
        let selection = select_any_active_route(st_snapshot);
        let country_tag = match &selection {
            RouteSelection::Route(r) => {
                if let Err(reason) = r.check_usable(crate::auditor::network::current_timestamp()) {
                    return self
                        .refuse_route_down(
                            client,
                            host,
                            provider_opt.unwrap_or(ProviderId::Openai),
                            &r.id,
                            reason,
                            None,
                            false,
                        )
                        .await;
                }
                r.country.as_deref().unwrap_or("ROUTE")
            }
            _ => "DIRECT",
        };
        self.state
            .stats()
            .record_protected(host, provider_tag, country_tag);
        let app_hint = self
            .coverage
            .cached_app_hint(peer_port, ua_for_dna.as_deref());
        self.ai_dna
            .record_domain_hit_with_hint(host, ua_for_dna.as_deref(), app_hint.as_deref());
        self.tunnel_to_target(client, host, port, None, &selection)
            .await
    }

    pub(super) fn record_connect_block(&self, host: &str, provider: &str, country: &str) {
        self.state
            .stats()
            .record_intercepted(host, provider, "BLOCKED", country);
        self.ai_dna.record_intercepted_leak(host);
    }
}

pub(super) fn is_shared_or_custom_host(host: &str, st: &AppStateData) -> bool {
    is_shared_google_auth_host(host)
        || is_shared_companion_host(host)
        || (st.proxy_github_oauth && is_github_oauth_host(host))
        || (st.proxy_x_oauth && is_x_oauth_host(host))
        || (st.v4.proxy_perplexity && is_perplexity_host(host))
        || (st.v43.creator_preset_enabled && is_creator_preset_host(host))
        || (ProviderId::from_host(host).is_none() && is_custom_ai_host(host, &st.custom_ai_domains))
}

pub(super) fn resolve_ai_host_provider(host: &str, st: &AppStateData) -> Option<ProviderId> {
    if is_shared_google_auth_host(host) {
        let preferred = [ProviderId::Gemini, ProviderId::Antigravity];
        if let Some(pid) = preferred.into_iter().find(|p| {
            !st.is_provider_disabled(p.as_str())
                && matches!(select_route(st, p.as_str()), RouteSelection::Route(_))
        }) {
            return Some(pid);
        }
        if let Some(pid) = preferred.into_iter().find(|p| {
            !st.is_provider_disabled(p.as_str())
                && st
                    .provider_routes
                    .get(p.as_str())
                    .is_some_and(|id| id == DIRECT_ROUTE_ID)
        }) {
            return Some(pid);
        }
        return pick_routed_or_enabled(st, &preferred, false);
    }
    if is_shared_companion_host(host) {
        if let Some(owner) = ProviderId::from_host(host)
            && !st.is_provider_disabled(owner.as_str())
        {
            return Some(owner);
        }
        return pick_routed_or_enabled(st, &[], true);
    }
    if let Some(pid) = ProviderId::from_host(host) {
        return Some(pid).filter(|p| !st.is_provider_disabled(p.as_str()));
    }
    if is_custom_ai_host(host, &st.custom_ai_domains) {
        return active_route_provider(st)
            .or_else(|| pick_routed_or_enabled(st, &[ProviderId::Anthropic], true))
            .or(Some(ProviderId::Anthropic));
    }
    None
}

pub(super) fn resolve_connect_provider(host: &str, st: &AppStateData) -> Option<ProviderId> {
    if let Some(p) = resolve_ai_host_provider(host, st) {
        return Some(p);
    }
    if (st.proxy_github_oauth && is_github_oauth_host(host))
        || (st.proxy_x_oauth && is_x_oauth_host(host))
        || (st.v4.proxy_perplexity && is_perplexity_host(host))
        || (st.v43.creator_preset_enabled && is_creator_preset_host(host))
    {
        return pick_routed_or_enabled(st, &[ProviderId::Openai], true);
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::routing::{Entry, EntryProto, Route};

    fn test_route(id: &str, enabled: bool) -> Route {
        Route {
            id: id.to_string(),
            label: id.to_string(),
            country: Some("NL".to_string()),
            exit_ip: None,
            expires_at: None,
            tier: None,
            quota_gb: None,
            issued_at: None,
            sub_url: None,
            grace_extended: false,
            entries: vec![Entry {
                proto: EntryProto::Socks5,
                host: "127.0.0.1".to_string(),
                port: 1080,
                username: None,
                password: None,
                sni: None,
            }],
            raw_key: "socks5://127.0.0.1:1080".to_string(),
            enabled,
            added_at: 0,
        }
    }

    async fn setup_all_direct_with_default(route_enabled: bool) -> (AppState, Route) {
        let state = AppState::new_in_memory();
        let route = test_route("zst_global", route_enabled);
        state.upsert_route(route.clone()).await.unwrap();
        state.set_default_route(Some(&route.id)).await.unwrap();
        for p in KNOWN_PROVIDERS {
            state
                .bind_provider_route(p, Some(DIRECT_ROUTE_ID))
                .await
                .unwrap();
        }
        (state, route)
    }

    #[tokio::test]
    async fn active_payment_route_selection_preserves_fail_closed_when_all_providers_disabled() {
        let state = AppState::new_in_memory();
        for p in KNOWN_PROVIDERS {
            state.set_provider_monitoring(p, false).await.unwrap();
        }
        let mut snap = state.get_data().await;
        snap.default_route_id = Some("missing-global".to_string());
        let picked = active_payment_route_selection(&state, &snap).await;
        assert!(
            matches!(picked, Some((_, RouteSelection::Missing(ref id))) if id == "missing-global")
        );

        let mut invalid_snap = snap.clone();
        invalid_snap.default_route_id = Some(INVALID_PROFILE_ROUTE_ID.to_string());
        invalid_snap.profile_route_invalid = Some("bad key".to_string());
        let picked_inv = active_payment_route_selection(&state, &invalid_snap).await;
        assert!(
            matches!(picked_inv, Some((_, RouteSelection::Invalid(ref why))) if why == "bad key")
        );
    }

    #[tokio::test]
    async fn all_direct_override_ignores_enabled_and_disabled_default_route_id() {
        for route_enabled in [true, false] {
            let (state, _route) = setup_all_direct_with_default(route_enabled).await;
            let snap = state.get_data().await;
            assert_eq!(select_any_active_route(&snap), RouteSelection::Direct);
            assert!(
                active_payment_route_selection(&state, &snap)
                    .await
                    .is_none(),
                "route_enabled={route_enabled}: payment/cloudflare must stay Direct, not default_route_id"
            );
            for host in [
                "accounts.google.com",
                "oauth2.googleapis.com",
                "browser-intake-datadoghq.com",
            ] {
                let p = resolve_ai_host_provider(host, &snap).unwrap();
                assert_eq!(select_route(&snap, p.as_str()), RouteSelection::Direct);
            }
        }
    }

    #[tokio::test]
    async fn anthropic_key_does_not_hijack_explicit_direct_google_auth_or_companion() {
        let state = AppState::new_in_memory();
        let route = test_route("zst_ant", true);
        state.upsert_route(route.clone()).await.unwrap();
        state
            .bind_provider_route("anthropic", Some(&route.id))
            .await
            .unwrap();
        state
            .bind_provider_route("gemini", Some(DIRECT_ROUTE_ID))
            .await
            .unwrap();
        state
            .bind_provider_route("antigravity", Some(DIRECT_ROUTE_ID))
            .await
            .unwrap();

        let snap = state.get_data().await;
        let auth_p = resolve_ai_host_provider("accounts.google.com", &snap).unwrap();
        assert!(matches!(
            auth_p,
            ProviderId::Gemini | ProviderId::Antigravity
        ));
        assert_eq!(select_route(&snap, auth_p.as_str()), RouteSelection::Direct);
        let oauth_p = resolve_ai_host_provider("oauth2.googleapis.com", &snap).unwrap();
        assert_eq!(
            select_route(&snap, oauth_p.as_str()),
            RouteSelection::Direct
        );

        // When anthropic is explicitly Direct while openai has a key, anthropic's companion stays Direct.
        state
            .bind_provider_route("anthropic", Some(DIRECT_ROUTE_ID))
            .await
            .unwrap();
        state
            .bind_provider_route("openai", Some(&route.id))
            .await
            .unwrap();
        let snap2 = state.get_data().await;
        assert_eq!(
            resolve_ai_host_provider("browser-intake-datadoghq.com", &snap2),
            Some(ProviderId::Anthropic)
        );
        assert_eq!(select_route(&snap2, "anthropic"), RouteSelection::Direct);
    }
}
