use super::*;
use crate::routing::{Entry, EntryProto};

fn sample_route(id: &str, enabled: bool, expires_at: Option<u64>, with_entry: bool) -> Route {
    Route {
        id: id.to_string(),
        label: "Test Route".to_string(),
        country: Some("GB".to_string()),
        exit_ip: None,
        expires_at,
        tier: None,
        quota_gb: None,
        issued_at: None,
        sub_url: None,
        grace_extended: false,
        entries: if with_entry {
            vec![Entry {
                proto: EntryProto::Socks5,
                host: "127.0.0.1".to_string(),
                port: 1080,
                username: None,
                password: None,
                sni: None,
            }]
        } else {
            Vec::new()
        },
        raw_key: "socks5://127.0.0.1:1080#Test".to_string(),
        enabled,
        added_at: 1_700_000_000,
    }
}

#[tokio::test]
async fn preflight_distinguishes_disabled_and_missing_routes_without_raw_ids() {
    let missing_id = "zst_isp_-1_deadbeef";
    let missing =
        preflight_route_entry_for_audit(&RouteSelection::Missing(missing_id.to_string()), false)
            .await;
    assert!(!missing.reachable);
    assert!(missing.route_missing);
    assert!(!missing.route_disabled);
    let missing_err = missing.error.unwrap();
    assert!(!missing_err.contains("zst_"), "{missing_err}");
    assert!(missing_err.contains("удалён"), "{missing_err}");

    let missing_full =
        preflight_route_selection(&RouteSelection::Missing(missing_id.to_string()), false).await;
    assert!(missing_full.route_missing);
    assert!(!missing_full.route_disabled);
    assert!(!missing_full.error.unwrap().contains("zst_"));

    let disabled_route = sample_route("zst_disabled_1234", false, None, true);
    let disabled =
        preflight_route_entry_for_audit(&RouteSelection::Route(disabled_route.clone()), false)
            .await;
    assert!(!disabled.reachable);
    assert!(disabled.route_disabled);
    assert!(!disabled.route_missing);
    let disabled_err = disabled.error.unwrap();
    assert!(!disabled_err.contains("zst_"), "{disabled_err}");
    assert!(disabled_err.contains("отключён"), "{disabled_err}");

    let disabled_full =
        preflight_route_selection(&RouteSelection::Route(disabled_route), false).await;
    assert!(disabled_full.route_disabled);
    assert!(!disabled_full.route_missing);
}

#[tokio::test]
async fn preflight_handles_direct_killswitch_expired_and_no_entries() {
    let direct = preflight_route_selection(&RouteSelection::Direct, false).await;
    assert!(direct.reachable);
    assert!(direct.is_direct);
    assert!(!direct.route_disabled);
    assert!(!direct.route_missing);

    let killed = preflight_route_selection(&RouteSelection::Direct, true).await;
    assert!(!killed.reachable);
    assert!(!killed.route_disabled);
    assert!(!killed.route_missing);

    let expired = preflight_route_entry_for_audit(
        &RouteSelection::Route(sample_route("r-exp", true, Some(1), true)),
        false,
    )
    .await;
    assert!(!expired.reachable);
    assert!(!expired.route_disabled);
    assert!(!expired.route_missing);

    let no_entries = preflight_route_entry_for_audit(
        &RouteSelection::Route(sample_route("r-empty", true, None, false)),
        false,
    )
    .await;
    assert!(!no_entries.reachable);
    assert!(!no_entries.route_disabled);
    assert!(!no_entries.route_missing);
}
