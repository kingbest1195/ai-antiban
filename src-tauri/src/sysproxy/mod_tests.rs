use super::*;

#[test]
fn no_proxy_covers_loopback_bonjour_and_every_private_range() {
    assert_eq!(
        NO_PROXY_VALUE,
        "localhost,127.0.0.1,127.0.0.0/8,::1,[::1],.localhost,*.localhost,.local,*.local,10.0.0.0/8,172.16.0.0/12,192.168.0.0/16,169.254.0.0/16"
    );
    let items: Vec<&str> = NO_PROXY_VALUE.split(',').collect();
    for must in [
        "localhost",
        "127.0.0.1",
        "127.0.0.0/8",
        "::1",
        "[::1]",
        ".localhost",
        "*.localhost",
        ".local",
        "*.local",
        "10.0.0.0/8",
        "172.16.0.0/12",
        "192.168.0.0/16",
        "169.254.0.0/16",
    ] {
        assert!(items.contains(&must), "{must}");
    }
}

#[test]
fn both_generations_of_no_proxy_are_known_and_nothing_else() {
    assert!(is_known_no_proxy_value(NO_PROXY_VALUE));
    assert!(is_known_no_proxy_value(NO_PROXY_VALUE_2_0));
    assert!(is_known_no_proxy_value(
        "  localhost,127.0.0.1,::1,.local \n"
    ));
    assert_eq!(NO_PROXY_VALUE_2_0, "localhost,127.0.0.1,::1,.local");
    assert!(!is_known_no_proxy_value("localhost,corp.example"));
    assert!(!is_known_no_proxy_value(""));
}

#[test]
fn app_identifier_matches_tauri_conf() {
    let conf = include_str!("../../tauri.conf.json");
    assert!(conf.contains(&format!("\"identifier\": \"{APP_IDENTIFIER}\"")));
}

#[test]
fn recovery_entry_point_is_a_no_op_in_dry_run() {
    let before = dry_run_blocked_calls();
    let dir = std::env::temp_dir().join("zastava-never-created-by-dry-run");
    let r = recover_ownership_on_start(&dir).unwrap();
    assert!(r.skipped_dry_run && r.items.is_empty());
    assert!(
        !dir.exists(),
        "dry-run recovery must not even create the directory"
    );
    assert!(dry_run_blocked_calls() > before);
}

#[test]
fn enable_in_dry_run_changes_no_system_setting_and_reports_no_service() {
    let before = dry_run_blocked_calls();
    let st = enable_sysproxy("http://127.0.0.1:8899/proxy.pac").unwrap();
    assert!(st.enabled && st.services_configured.is_empty());
    assert!(is_sysproxy_active());
    assert!(!refresh_if_services_changed(), "nothing to heal in dry-run");
    assert!(dry_run_blocked_calls() > before);
    let _ = cleanup_all_persistent_settings();
    assert!(!is_sysproxy_active());
}

#[test]
fn journal_failure_texts_are_russian_and_carry_no_values() {
    use journal::JournalError as E;
    for e in [
        E::Locked,
        E::Corrupt,
        E::UnknownSchema(7),
        E::Io("write", std::io::ErrorKind::PermissionDenied),
        E::KindMismatch,
    ] {
        let t = journal_failure_text(&e);
        assert!(t.starts_with("Защита не включена"), "{t}");
        assert!(t.contains("Системные настройки не менялись"));
    }
}

#[test]
fn dry_run_is_always_on_in_unit_tests() {
    assert!(!os_effects_enabled());
}

#[test]
fn dry_run_silent_command_never_starts_the_requested_program() {
    let before = dry_run_blocked_calls();
    let marker = "zastava-definitely-not-a-real-program";
    // A real spawn of this name would fail with NotFound; the no-op replacement succeeds.
    let status = silent_command(marker)
        .arg("--whatever")
        .status()
        .expect("no-op spawn");
    assert!(status.success());
    assert!(dry_run_blocked_calls() > before);
    assert!(dry_run_blocked_programs().iter().any(|p| p == marker));
}

#[test]
fn dry_run_home_is_a_scratch_dir_not_the_real_home() {
    let home = user_home_dir().expect("dry-run home");
    assert!(home.is_dir());
    assert!(home.starts_with(std::env::temp_dir()));
    assert_eq!(
        user_home_dir(),
        Some(home),
        "the dry-run home is stable per process"
    );
}

#[test]
fn dry_run_cli_protection_changes_no_file_and_reports_no_target() {
    let before = dry_run_blocked_calls();
    let before_programs = dry_run_blocked_programs().len();
    let report = enable_cli_and_ide_protection("127.0.0.1:8899");
    assert!(report.enabled);
    assert!(
        report.configured_targets.is_empty(),
        "nothing is written in dry-run, so nothing is configured"
    );
    // The journal gate blocked the file layer: the scratch home stays empty.
    let home = user_home_dir().unwrap();
    assert!(!home.join(".zshrc").exists());
    assert!(!home.join(".claude").exists());
    assert!(dry_run_blocked_calls() > before);
    // No `launchctl setenv` / registry write for the GUI session, with or without a timezone sync.
    let with_tz = enable_cli_and_ide_protection_with(
        "127.0.0.1:8899",
        crate::state::CliMode::AiOnly,
        Some("Europe/Berlin"),
    );
    assert!(with_tz.enabled);
    let new_programs = dry_run_blocked_programs();
    let recent = new_programs.get(before_programs..).unwrap_or(&[]);
    assert!(
        !recent
            .iter()
            .any(|w| w.contains("launchctl") || w == "user_env:set" || w == "user_env:unset"),
        "the GUI session stays clean: {:?}",
        recent
    );
    let report = disable_cli_protection();
    assert!(report.skipped_dry_run || !report.has_failures());
    assert!(!state().cli_protection_active());
    state().set_cli_tz(None);
}

#[test]
fn test_parse_networksetup_webproxy_output() {
    let active_output =
        "Enabled: Yes\nServer: 127.0.0.1\nPort: 10808\nAuthenticated Proxy Enabled: 0\n";
    let parsed = parse_networksetup_webproxy_output(active_output);
    assert_eq!(parsed, Some(("127.0.0.1".to_string(), 10808)));

    // Test loop prevention on Zastava's gateway
    assert!(!is_gateway_target("127.0.0.1", 10808, Some(8899)));
    assert!(is_gateway_target("127.0.0.1", 8899, Some(8899)));
    assert!(is_gateway_target("localhost", 8899, None));
    assert!(is_gateway_target("127.0.0.1", 8900, None));
    assert!(is_gateway_target("127.0.0.1", 0, None));

    let disabled_output = "Enabled: No\nServer: amrika-panel.nomadnocode.com\nPort: 11443\nAuthenticated Proxy Enabled: 0\n";
    assert_eq!(parse_networksetup_webproxy_output(disabled_output), None);

    let empty_output = "";
    assert_eq!(parse_networksetup_webproxy_output(empty_output), None);
}

#[test]
fn test_parse_windows_proxy_server_and_loop_prevention() {
    // Plain format -> http://
    assert_eq!(
        parse_windows_proxy_server("127.0.0.1:10808", Some(8899)),
        Some("http://127.0.0.1:10808".to_string())
    );

    // Protocol formats
    assert_eq!(
        parse_windows_proxy_server("http=127.0.0.1:10808;https=127.0.0.1:10808", Some(8899)),
        Some("http://127.0.0.1:10808".to_string())
    );
    assert_eq!(
        parse_windows_proxy_server("http=127.0.0.1:10808;https=127.0.0.1:2080", Some(8899)),
        Some("http://127.0.0.1:2080".to_string())
    );
    assert_eq!(
        parse_windows_proxy_server("socks=127.0.0.1:10808", Some(8899)),
        Some("socks5://127.0.0.1:10808".to_string())
    );

    // Loop prevention: Zastava's active gateway port or default ports
    assert_eq!(
        parse_windows_proxy_server("127.0.0.1:8899", Some(8899)),
        None
    );
    assert_eq!(
        parse_windows_proxy_server("http=127.0.0.1:8899;https=127.0.0.1:8899", Some(8899)),
        None
    );
    assert_eq!(parse_windows_proxy_server("localhost:8900", None), None);
    assert_eq!(parse_windows_proxy_server("", Some(8899)), None);
}

#[test]
fn test_parse_reg_dword_and_sz() {
    let dword_sample = "HKEY_CURRENT_USER\\Software\\Microsoft\\Windows\\CurrentVersion\\Internet Settings\n    ProxyEnable    REG_DWORD    0x1\n";
    assert_eq!(parse_reg_dword(dword_sample, "ProxyEnable"), Some(1));

    let sz_sample = "HKEY_CURRENT_USER\\Software\\Microsoft\\Windows\\CurrentVersion\\Internet Settings\n    ProxyServer    REG_SZ    http=127.0.0.1:10808;https=127.0.0.1:10808\n";
    assert_eq!(
        parse_reg_sz(sz_sample, "ProxyServer"),
        Some("http=127.0.0.1:10808;https=127.0.0.1:10808".to_string())
    );
}

#[test]
fn test_get_set_chained_proxy_loop_guard() {
    // A context of its own: no other test can change it.
    let st = SysState::new();
    st.set_chained_proxy(Some("127.0.0.1:10808".to_string()));
    assert_eq!(st.chained_proxy(), Some("127.0.0.1:10808".to_string()));

    // Setting Zastava default port should be rejected by loop guard
    st.set_chained_proxy(Some("127.0.0.1:8899".to_string()));
    assert_eq!(st.chained_proxy(), Some("127.0.0.1:10808".to_string()));

    // The gateway port of the PAC last enabled is refused too.
    st.set_last_pac_url(Some("http://127.0.0.1:9123/proxy.pac".to_string()));
    assert_eq!(st.gateway_port(), Some(9123));
    st.set_chained_proxy(Some("127.0.0.1:9123".to_string()));
    assert_eq!(st.chained_proxy(), Some("127.0.0.1:10808".to_string()));

    st.set_chained_proxy(None);
    assert_eq!(st.chained_proxy(), None);
}

#[test]
fn sys_state_instances_are_independent_and_reset_clears_everything() {
    let a = SysState::new();
    let b = SysState::new();
    a.set_sys_proxy_active(true);
    a.set_cli_protection_active(true);
    a.set_last_pac_url(Some("http://127.0.0.1:8899/proxy.pac".into()));
    a.set_chained_proxy(Some("127.0.0.1:10808".into()));
    assert!(!b.sys_proxy_active() && !b.cli_protection_active());
    assert_eq!(b.last_pac_url(), None);
    a.reset();
    assert!(!a.sys_proxy_active() && !a.cli_protection_active());
    assert_eq!((a.last_pac_url(), a.chained_proxy()), (None, None));
}

#[test]
fn file_context_is_built_from_what_it_is_given_not_from_the_environment() {
    let fs = fs::FakeFs::new();
    let ctx = FileCtx::new(
        Arc::new(fs),
        PathBuf::from("/h"),
        vec![PathBuf::from("/h/root")],
    );
    assert_eq!(
        ctx.claude_settings(),
        PathBuf::from("/h/.claude/settings.json")
    );
    assert_eq!(
        ctx.gemini_settings(),
        PathBuf::from("/h/.gemini/settings.json")
    );
    assert!(
        ctx.powershell_profiles()
            .iter()
            .all(|p| p.starts_with("/h/Documents"))
    );
}

#[test]
fn test_parse_gateway_port_from_pac_url() {
    assert_eq!(
        parse_gateway_port_from_pac_url("http://127.0.0.1:8899/proxy.pac"),
        Some(8899)
    );
    assert_eq!(
        parse_gateway_port_from_pac_url("http://127.0.0.1:8900/pac.js"),
        Some(8900)
    );
    assert_eq!(
        parse_gateway_port_from_pac_url("127.0.0.1:8899"),
        Some(8899)
    );
}

#[cfg(test)]
#[path = "mod_wp26_tests.rs"]
mod wp26;
