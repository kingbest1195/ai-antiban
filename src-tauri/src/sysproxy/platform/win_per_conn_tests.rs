use super::*;

#[test]
fn per_conn_set_enable_preserves_proxy_server_flag_and_sets_autoconfig_url() {
    let cur = PerConnSnapshot {
        flags: PROXY_TYPE_DIRECT | PROXY_TYPE_PROXY,
        autoconfig_url: None,
    };
    let pac = "http://127.0.0.1:8899/proxy.pac";
    let u1 = plan_per_conn_update_for_inet_set("AutoConfigURL", &RegValue::sz(pac), &cur)
        .expect("AutoConfigURL update expected");
    assert_eq!(
        u1.flags,
        PROXY_TYPE_DIRECT | PROXY_TYPE_PROXY | PROXY_TYPE_AUTO_PROXY_URL
    );
    assert_eq!(u1.autoconfig_url.as_deref(), Some(pac));

    let after_pac = PerConnSnapshot {
        flags: u1.flags,
        autoconfig_url: u1.autoconfig_url.clone(),
    };
    let u2 = plan_per_conn_update_for_inet_set("ProxyEnable", &RegValue::dword(0), &after_pac)
        .expect("ProxyEnable=0 should clear PROXY_TYPE_PROXY");
    assert_eq!(u2.flags, PROXY_TYPE_DIRECT | PROXY_TYPE_AUTO_PROXY_URL);
    assert_eq!(u2.autoconfig_url, None);
}

#[test]
fn per_conn_delete_and_blank_restore_preserve_foreign_corporate_pac() {
    let foreign = PerConnSnapshot {
        flags: PROXY_TYPE_DIRECT | PROXY_TYPE_AUTO_PROXY_URL | PROXY_TYPE_PROXY,
        autoconfig_url: Some("http://corp.example/proxy.pac".to_string()),
    };
    assert_eq!(
        plan_per_conn_update_for_inet_delete("AutoConfigURL", &foreign),
        None
    );
    assert_eq!(
        plan_per_conn_update_for_inet_set("AutoConfigURL", &RegValue::sz(""), &foreign),
        None
    );
    assert_eq!(plan_per_conn_sweep_orphaned(&foreign), None);
}

#[test]
fn per_conn_delete_and_sweep_clear_only_zastava_loopback_pac_and_preserve_happ_proxy_flag() {
    for url in [
        "http://127.0.0.1:8899/proxy.pac",
        "http://localhost:54321/proxy.pac/",
        "HTTP://127.0.0.1:49152/Proxy.Pac?v=2",
    ] {
        let cur = PerConnSnapshot {
            flags: PROXY_TYPE_DIRECT | PROXY_TYPE_PROXY | PROXY_TYPE_AUTO_PROXY_URL,
            autoconfig_url: Some(url.to_string()),
        };
        let del = plan_per_conn_update_for_inet_delete("AutoConfigURL", &cur)
            .expect("Zastava PAC must be cleared");
        assert_eq!(del.flags, PROXY_TYPE_DIRECT | PROXY_TYPE_PROXY);
        assert_eq!(del.autoconfig_url.as_deref(), Some(""));

        let swept = plan_per_conn_sweep_orphaned(&cur).expect("Zastava PAC must be swept");
        assert_eq!(swept.flags, PROXY_TYPE_DIRECT | PROXY_TYPE_PROXY);
        assert_eq!(swept.autoconfig_url.as_deref(), Some(""));
    }

    // Restoring ProxyEnable=1 restores PROXY_TYPE_PROXY while leaving corporate PAC alone.
    let corp_pac = PerConnSnapshot {
        flags: PROXY_TYPE_DIRECT | PROXY_TYPE_AUTO_PROXY_URL,
        autoconfig_url: Some("http://corp.example/proxy.pac".to_string()),
    };
    let u = plan_per_conn_update_for_inet_set("ProxyEnable", &RegValue::dword(1), &corp_pac)
        .expect("ProxyEnable=1 should restore PROXY_TYPE_PROXY");
    assert_eq!(
        u.flags,
        PROXY_TYPE_DIRECT | PROXY_TYPE_AUTO_PROXY_URL | PROXY_TYPE_PROXY
    );
    assert_eq!(u.autoconfig_url, None);
}

#[test]
fn sweep_orphaned_per_conn_handles_lan_and_ras_while_preserving_foreign_entries() {
    use std::cell::RefCell;
    use std::collections::BTreeMap;

    let store: RefCell<BTreeMap<Option<String>, PerConnSnapshot>> = RefCell::new(BTreeMap::from([
        (
            None,
            PerConnSnapshot {
                flags: PROXY_TYPE_DIRECT | PROXY_TYPE_AUTO_PROXY_URL,
                autoconfig_url: Some("http://127.0.0.1:8899/proxy.pac".to_string()),
            },
        ),
        (
            Some("CorpVPN".to_string()),
            PerConnSnapshot {
                flags: PROXY_TYPE_DIRECT | PROXY_TYPE_AUTO_PROXY_URL,
                autoconfig_url: Some("http://corp.example/proxy.pac".to_string()),
            },
        ),
        (
            Some("HomePPPoE".to_string()),
            PerConnSnapshot {
                flags: PROXY_TYPE_DIRECT | PROXY_TYPE_AUTO_PROXY_URL,
                autoconfig_url: Some("http://localhost:8900/proxy.pac/".to_string()),
            },
        ),
    ]));
    let mut refreshed = 0usize;
    let cleaned = sweep_orphaned_per_conn_with(
        || {
            vec![
                "DefaultConnectionSettings".to_string(),
                "SavedLegacySettings".to_string(),
                "WinHttpSettings".to_string(),
                "CorpVPN".to_string(),
                "HomePPPoE".to_string(),
                "corpvpn".to_string(),
            ]
        },
        |conn| store.borrow().get(&conn.map(str::to_string)).cloned(),
        |conn, upd| {
            let mut map = store.borrow_mut();
            let entry = map.get_mut(&conn.map(str::to_string)).unwrap();
            entry.flags = upd.flags;
            if let Some(url) = &upd.autoconfig_url {
                entry.autoconfig_url = if url.is_empty() {
                    None
                } else {
                    Some(url.clone())
                };
            }
            true
        },
        || refreshed += 1,
    );

    assert_eq!(cleaned, 2);
    assert_eq!(refreshed, 1);
    let map = store.borrow();
    assert_eq!(
        map.get(&None).unwrap(),
        &PerConnSnapshot {
            flags: PROXY_TYPE_DIRECT,
            autoconfig_url: None,
        }
    );
    assert_eq!(
        map.get(&Some("CorpVPN".to_string())).unwrap(),
        &PerConnSnapshot {
            flags: PROXY_TYPE_DIRECT | PROXY_TYPE_AUTO_PROXY_URL,
            autoconfig_url: Some("http://corp.example/proxy.pac".to_string()),
        }
    );
    assert_eq!(
        map.get(&Some("HomePPPoE".to_string())).unwrap(),
        &PerConnSnapshot {
            flags: PROXY_TYPE_DIRECT,
            autoconfig_url: None,
        }
    );
}

#[test]
fn self_write_suppression_window_logic_suppresses_recent_and_allows_later() {
    assert!(!should_suppress_sysproxy_changed(0, 1000, 1500));
    assert!(should_suppress_sysproxy_changed(1000, 1000, 1500));
    assert!(should_suppress_sysproxy_changed(1000, 2500, 1500));
    assert!(!should_suppress_sysproxy_changed(1000, 2501, 1500));

    reset_wininet_self_write_for_test();
    assert!(!is_wininet_self_write_recent());
    note_wininet_self_write();
    assert!(is_wininet_self_write_recent());
    reset_wininet_self_write_for_test();
}
