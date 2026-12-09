use super::*;
use crate::proxy::guard::PauseMode;
use auditor::OverallStatus as S;

fn report_view(s: S, pinned: bool, blocked: bool) -> TrayView {
    TrayView::from_report(s, "NL", "1.2.3.4", pinned, blocked, 5, 2, false, 0)
}

fn incomplete_view(s: S, blocked: bool, unknown: u8) -> TrayView {
    TrayView::from_report(
        s,
        "NL",
        "1.2.3.4",
        false,
        blocked,
        5,
        2,
        unknown > 0,
        unknown,
    )
}

#[test]
fn green_pinned_shows_pin_mark() {
    let v = report_view(S::Green, true, false);
    assert_eq!(v.icon, Some(TrayColor::Green));
    assert_eq!(v.title.as_deref(), Some(" Защита · NL · Закреплён"));
    assert_eq!(v.killswitch, Some((KS_FREEZE_TEXT, TrayColor::Red)));
    let v = report_view(S::Green, false, false);
    assert_eq!(v.title.as_deref(), Some(" Защита · NL"));
}

#[test]
fn yellow_and_red_by_report() {
    let y = report_view(S::Yellow, true, false);
    assert_eq!(y.icon, Some(TrayColor::Yellow));
    assert_eq!(y.title.as_deref(), Some(" Внимание · NL"));
    let r = report_view(S::Red, false, false);
    assert_eq!(r.icon, Some(TrayColor::Red));
    assert_eq!(r.title.as_deref(), Some(STOP_TITLE));
}

#[test]
fn blocked_overrides_green_report() {
    let v = report_view(S::Green, true, true);
    assert_eq!(v.icon, Some(TrayColor::Red));
    assert_eq!(v.title.as_deref(), Some(STOP_TITLE));
    assert_eq!(v.killswitch, Some((KS_UNFREEZE_TEXT, TrayColor::Green)));
    assert!(v.header.unwrap().0.ends_with("СТОП СЕТИ"));
}

#[test]
fn checking_state_is_never_green_and_never_an_error() {
    let v = TrayView::checking();
    assert_eq!(v.icon, Some(TrayColor::Yellow));
    assert_eq!(v.title.as_deref(), Some(" Проверяем…"));
    assert!(!v.title.as_deref().unwrap().contains("Нет данных"));
    let header = v.header.unwrap();
    assert!(header.0.ends_with("Проверяем…") && !header.0.contains("Шлюз активен"));
    assert_eq!(header.1, TrayColor::Yellow);
    // A later real state overrides it (merge keeps the newer fields).
    let merged = TrayView::checking().merged_with(report_view(S::Green, false, false));
    assert_eq!(merged.icon, Some(TrayColor::Green));
    assert_eq!(merged.title.as_deref(), Some(" Защита · NL"));
}

#[test]
fn tooltip_and_stats_text() {
    let v = report_view(S::Green, false, false);
    assert_eq!(
        v.tooltip.as_deref(),
        Some("Застава · IP: 1.2.3.4 (NL) · Защищено запросов: 5 · Отражено сбоев: 2")
    );
    assert_eq!(
        v.stats_text.as_deref(),
        Some("Защищено запросов: 5 · Отражено сбоев: 2")
    );
}

#[test]
fn unknown_status_is_never_green() {
    for name in ["", "GREEN", "purple", "unknown", "grey"] {
        let v = TrayView::from_status(name, None);
        assert_ne!(v.icon, Some(TrayColor::Green), "{name}");
        assert_eq!(v.icon, Some(TrayColor::Yellow));
    }
    assert_eq!(
        TrayView::from_status("green", None).icon,
        Some(TrayColor::Green)
    );
    assert_eq!(
        TrayView::from_status("red", None).icon,
        Some(TrayColor::Red)
    );
}

#[test]
fn status_title_override_and_tooltip() {
    let v = TrayView::from_status("green", Some("Профиль: X"));
    assert_eq!(v.title.as_deref(), Some("Профиль: X"));
    assert_eq!(v.tooltip.as_deref(), Some("Застава · Профиль: X"));
    assert!(v.stats_text.is_none() && v.header.is_none() && v.killswitch.is_none());
}

#[test]
fn merge_keeps_newest_and_preserves_untouched() {
    let old = report_view(S::Green, false, false);
    let newer = TrayView::from_status("red", Some("x"));
    let m = old.clone().merged_with(newer);
    assert_eq!(m.icon, Some(TrayColor::Red));
    assert_eq!(m.title.as_deref(), Some("x"));
    assert_eq!(m.stats_text, old.stats_text);
    assert_eq!(m.killswitch, old.killswitch);
    let m = m.merged_with(TrayView::from_killswitch(true));
    assert_eq!(m.killswitch, Some((KS_UNFREEZE_TEXT, TrayColor::Green)));
    assert_eq!(m.icon, Some(TrayColor::Red));
}

#[test]
fn incomplete_green_report_is_yellow_and_partial() {
    let v = incomplete_view(S::Green, false, 3);
    assert_eq!(v.icon, Some(TrayColor::Yellow));
    assert_eq!(v.title.as_deref(), Some(" Проверено частично · NL"));
    assert!(
        v.tooltip
            .as_deref()
            .unwrap()
            .contains("3 проверки не удалось выполнить")
    );
    assert!(v.header.unwrap().0.ends_with("Проверено частично"));
    // The complete report keeps its green state.
    assert_eq!(
        report_view(S::Green, false, false).icon,
        Some(TrayColor::Green)
    );
}

#[test]
fn incomplete_never_hides_red_or_a_block() {
    let r = incomplete_view(S::Red, false, 2);
    assert_eq!(r.icon, Some(TrayColor::Red));
    assert_eq!(r.title.as_deref(), Some(STOP_TITLE));
    let b = incomplete_view(S::Green, true, 2);
    assert_eq!(b.icon, Some(TrayColor::Red));
    // Warnings keep their own wording, the count is still in the tooltip.
    let y = incomplete_view(S::Yellow, false, 1);
    assert_eq!(y.title.as_deref(), Some(" Внимание · NL"));
    assert!(
        y.tooltip
            .unwrap()
            .contains("1 проверку не удалось выполнить")
    );
}

#[test]
fn unfinished_checks_plural_forms() {
    assert_eq!(unfinished_checks_text(1), "1 проверку не удалось выполнить");
    assert_eq!(unfinished_checks_text(2), "2 проверки не удалось выполнить");
    assert_eq!(unfinished_checks_text(5), "5 проверок не удалось выполнить");
    assert_eq!(
        unfinished_checks_text(11),
        "11 проверок не удалось выполнить"
    );
    assert_eq!(
        unfinished_checks_text(21),
        "21 проверку не удалось выполнить"
    );
}

#[test]
fn audit_error_is_yellow_with_time_of_last_check() {
    let v = TrayView::from_audit_error(Some("14:32"));
    assert_eq!(v.icon, Some(TrayColor::Yellow));
    assert_eq!(v.title.as_deref(), Some(" Нет данных, проверено 14:32"));
    assert!(v.tooltip.as_deref().unwrap().contains("проверено 14:32"));
    assert!(v.stats_text.is_none() && v.killswitch.is_none());
    let never = TrayView::from_audit_error(None);
    assert_eq!(never.title.as_deref(), Some(" Нет данных"));
    assert_eq!(never.icon, Some(TrayColor::Yellow));
    // It replaces a previous green state when merged.
    let m = report_view(S::Green, false, false).merged_with(v);
    assert_eq!(m.icon, Some(TrayColor::Yellow));
    assert_eq!(m.killswitch, Some((KS_FREEZE_TEXT, TrayColor::Red)));
}

#[test]
fn gray_state_represents_protection_off_and_embeds_valid_png() {
    assert!(!TRAY_ICON_GRAY.is_empty());
    assert_eq!(TrayColor::from_name("gray"), TrayColor::Gray);
    assert_eq!(TrayColor::Gray.bytes(), TRAY_ICON_GRAY);

    let off = TrayView::protection_off();
    assert_eq!(off.icon, Some(TrayColor::Gray));
    assert_eq!(off.title.as_deref(), Some(" Защита выключена"));
    assert_eq!(off.header.as_ref().map(|h| h.1), Some(TrayColor::Gray));

    let from_st = TrayView::from_status("gray", None);
    assert_eq!(from_st.icon, Some(TrayColor::Gray));
    assert_eq!(from_st.title.as_deref(), Some(" Защита выключена"));

    // Merging protection_off replaces previous green icon with gray.
    let merged = report_view(S::Green, false, false).merged_with(off);
    assert_eq!(merged.icon, Some(TrayColor::Gray));
}

#[test]
fn guard_status_drives_instant_tray_transitions_without_waiting_for_audit() {
    let ver = env!("CARGO_PKG_VERSION");

    // 1. Detecting / Pending -> Yellow "Проверяем…" + header + killswitch.
    let pending = GuardPauseStatus {
        paused: false,
        mode: PauseMode::None,
        gate: "pending".to_string(),
        gate_reason: Some("Смена сети — проверяем безопасность подключения".to_string()),
        manual_killswitch: false,
        pending_providers: vec!["anthropic".to_string()],
        blocked_providers: vec![],
        has_active_risk_alert: false,
    };
    let v_pending = TrayView::from_guard_status(&pending, true, true);
    assert_eq!(v_pending.icon, Some(TrayColor::Yellow));
    assert_eq!(v_pending.title.as_deref(), Some(CHECKING_TITLE));
    assert_eq!(
        v_pending.header,
        Some((
            format!("Застава v{ver} — {CHECKING_HEADER}"),
            TrayColor::Yellow
        ))
    );
    assert_eq!(v_pending.killswitch, Some((KS_FREEZE_TEXT, TrayColor::Red)));

    // 2. Paused until network change -> Gray "Пауза" + unfreeze action + gate_reason tooltip.
    let paused = GuardPauseStatus {
        paused: true,
        mode: PauseMode::UntilNetworkChange,
        gate: "blocked".to_string(),
        gate_reason: Some("Пауза до следующей смены сети".to_string()),
        manual_killswitch: false,
        pending_providers: vec![],
        blocked_providers: vec!["anthropic".to_string()],
        has_active_risk_alert: false,
    };
    let v_paused = TrayView::from_guard_status(&paused, true, false);
    assert_eq!(v_paused.icon, Some(TrayColor::Gray));
    assert_eq!(v_paused.title.as_deref(), Some(PAUSED_TITLE));
    assert_eq!(
        v_paused.header,
        Some((
            format!("Застава v{ver} — Пауза до смены сети"),
            TrayColor::Gray
        ))
    );
    assert_eq!(
        v_paused.killswitch,
        Some((KS_UNFREEZE_TEXT, TrayColor::Green))
    );
    assert!(
        v_paused
            .tooltip
            .as_deref()
            .unwrap()
            .contains("Пауза до следующей смены сети")
    );

    // 3. Manual kill-switch -> Red "СТОП СЕТИ" + unfreeze action.
    let manual = GuardPauseStatus {
        paused: true,
        mode: PauseMode::Manual,
        gate: "blocked".to_string(),
        gate_reason: None,
        manual_killswitch: true,
        pending_providers: vec![],
        blocked_providers: vec!["anthropic".to_string(), "openai".to_string()],
        has_active_risk_alert: false,
    };
    let v_manual = TrayView::from_guard_status(&manual, true, false);
    assert_eq!(v_manual.icon, Some(TrayColor::Red));
    assert_eq!(v_manual.title.as_deref(), Some(STOP_TITLE));
    assert_eq!(
        v_manual.header,
        Some((format!("Застава v{ver} — СТОП СЕТИ"), TrayColor::Red))
    );
    assert_eq!(
        v_manual.killswitch,
        Some((KS_UNFREEZE_TEXT, TrayColor::Green))
    );

    // 4. Open recovery from non-green -> Green "Защита" + freeze action.
    let open = GuardPauseStatus {
        paused: false,
        mode: PauseMode::None,
        gate: "open".to_string(),
        gate_reason: None,
        manual_killswitch: false,
        pending_providers: vec![],
        blocked_providers: vec![],
        has_active_risk_alert: false,
    };
    let v_open_from_red = TrayView::from_guard_status(&open, true, false);
    assert_eq!(v_open_from_red.icon, Some(TrayColor::Green));
    assert_eq!(v_open_from_red.title.as_deref(), Some(" Защита"));
    assert_eq!(
        v_open_from_red.killswitch,
        Some((KS_FREEZE_TEXT, TrayColor::Red))
    );

    // 5. Open steady-state when already green -> preserves country/pin title and only syncs killswitch.
    let v_open_steady = TrayView::from_guard_status(&open, true, true);
    assert!(v_open_steady.icon.is_none());
    assert!(v_open_steady.title.is_none());
    assert_eq!(
        v_open_steady.killswitch,
        Some((KS_FREEZE_TEXT, TrayColor::Red))
    );

    // 6. Open when sysproxy is OFF -> Gray protection_off.
    let v_off = TrayView::from_guard_status(&open, false, true);
    assert_eq!(v_off.icon, Some(TrayColor::Gray));
    assert_eq!(v_off.title.as_deref(), Some(" Защита выключена"));

    // 7. Strict 6-level priority: manual_killswitch > UntilNetworkChange > pending > blocked > !sysproxy > report.
    let paused_and_pending = GuardPauseStatus {
        paused: true,
        mode: PauseMode::UntilNetworkChange,
        gate: "pending".to_string(),
        gate_reason: Some("Пауза".to_string()),
        manual_killswitch: false,
        pending_providers: vec!["anthropic".to_string()],
        blocked_providers: vec!["openai".to_string()],
        has_active_risk_alert: false,
    };
    let p_view = TrayView::resolve_guard_priority(&paused_and_pending, true, false, true)
        .expect("paused must win");
    assert_eq!(p_view.icon, Some(TrayColor::Gray));
    assert_eq!(p_view.title.as_deref(), Some(PAUSED_TITLE));

    // Pending wins over blocked_in_state and !sysproxy_active (never flashes СТОП СЕТИ over Checking).
    let pending_and_blocked = GuardPauseStatus {
        paused: false,
        mode: PauseMode::None,
        gate: "open".to_string(),
        gate_reason: None,
        manual_killswitch: false,
        pending_providers: vec!["anthropic".to_string()],
        blocked_providers: vec!["openai".to_string()],
        has_active_risk_alert: false,
    };
    let pend_view = TrayView::resolve_guard_priority(&pending_and_blocked, true, false, true)
        .expect("pending must win");
    assert_eq!(pend_view.icon, Some(TrayColor::Yellow));
    assert_eq!(pend_view.title.as_deref(), Some(CHECKING_TITLE));

    // Blocked in state wins over !sysproxy_active.
    let blk_view =
        TrayView::resolve_guard_priority(&open, true, false, true).expect("blocked must win");
    assert_eq!(blk_view.icon, Some(TrayColor::Red));
    assert_eq!(blk_view.title.as_deref(), Some(STOP_TITLE));

    // Before startup_ready, !sysproxy_active does not prematurely flash "Защита выключена".
    assert!(TrayView::resolve_guard_priority(&open, false, false, false).is_none());

    // Manual killswitch wins over !sysproxy_active and pending.
    let manual_ks = GuardPauseStatus {
        paused: true,
        mode: PauseMode::Manual,
        gate: "blocked".to_string(),
        gate_reason: None,
        manual_killswitch: true,
        pending_providers: vec!["anthropic".to_string()],
        blocked_providers: vec![],
        has_active_risk_alert: false,
    };
    let ks_view = TrayView::resolve_guard_priority(&manual_ks, false, false, true)
        .expect("manual killswitch must win");
    assert_eq!(ks_view.icon, Some(TrayColor::Red));
    assert_eq!(ks_view.title.as_deref(), Some(STOP_TITLE));

    // Active ready/failed risk alert (even with pending_providers or open sibling providers) -> Red "СТОП СЕТИ".
    let risk_alert_active = GuardPauseStatus {
        paused: false,
        mode: PauseMode::None,
        gate: "open".to_string(),
        gate_reason: Some("PINNED_IP_MISMATCH".to_string()),
        manual_killswitch: false,
        pending_providers: vec!["anthropic".to_string()],
        blocked_providers: vec![],
        has_active_risk_alert: true,
    };
    let alert_view = TrayView::resolve_guard_priority(&risk_alert_active, false, true, true)
        .expect("active risk alert must win");
    assert_eq!(alert_view.icon, Some(TrayColor::Red));
    assert_eq!(alert_view.title.as_deref(), Some(STOP_TITLE));
}

#[test]
fn exempt_dns_unknown_keeps_tray_green_when_report_is_not_incomplete() {
    let mut checks = vec![auditor::CheckResult::ok("GEO_ALLOWED", "ok"); 14];
    checks[6] = auditor::CheckResult::unknown(
        "DNS_WHOAMI_TIMEOUT",
        "timeout",
        auditor::UnknownReason::Timeout,
    );
    let verdict = auditor::score_checks(&checks, false);
    assert_eq!(verdict.overall_status, S::Green);
    assert_eq!(verdict.unknown_count, 1);
    assert!(!verdict.incomplete);

    let view = TrayView::from_report(
        verdict.overall_status,
        "NL",
        "1.2.3.4",
        false,
        false,
        5,
        2,
        verdict.incomplete,
        verdict.unknown_count,
    );
    assert_eq!(view.icon, Some(TrayColor::Green));
    assert_eq!(view.title.as_deref(), Some(" Защита · NL"));
    assert!(view.header.as_ref().unwrap().0.ends_with("Шлюз активен"));
    assert!(
        !view
            .tooltip
            .as_deref()
            .unwrap()
            .contains("не удалось выполнить")
    );
    assert_eq!(view.report_backed, Some(true));

    // Non-exempt unknown marks report incomplete -> Yellow "Проверено частично · NL".
    checks[6] = auditor::CheckResult::unknown(
        "DNS_WHOAMI_FAKE_IP",
        "fake ip",
        auditor::UnknownReason::InternalError,
    );
    let non_exempt = auditor::score_checks(&checks, false);
    assert!(non_exempt.incomplete);
    let partial = TrayView::from_report(
        non_exempt.overall_status,
        "NL",
        "1.2.3.4",
        false,
        false,
        5,
        2,
        non_exempt.incomplete,
        non_exempt.unknown_count,
    );
    assert_eq!(partial.icon, Some(TrayColor::Yellow));
    assert_eq!(partial.title.as_deref(), Some(" Проверено частично · NL"));
    assert_eq!(partial.report_backed, Some(true));
}

#[test]
fn from_guard_status_preserves_report_backed_yellow_and_only_recovers_non_report_states() {
    let open = GuardPauseStatus {
        paused: false,
        mode: PauseMode::None,
        gate: "open".to_string(),
        gate_reason: None,
        manual_killswitch: false,
        pending_providers: vec![],
        blocked_providers: vec![],
        has_active_risk_alert: false,
    };

    // Report-backed Yellow ("Внимание · NL") and incomplete Yellow ("Проверено частично · NL")
    // must NOT be clobbered with bare " Защита" when guard emits Open.
    for yellow_report in [
        report_view(S::Yellow, false, false),
        incomplete_view(S::Green, false, 1),
    ] {
        let with_tooltip = yellow_report
            .clone()
            .merged_with(TrayView::from_tooltip("Застава · tooltip".to_string()));
        assert_eq!(with_tooltip.report_backed, Some(true));

        let guard_open =
            TrayView::from_guard_status(&open, true, with_tooltip.report_backed == Some(true));
        assert!(guard_open.icon.is_none());
        assert!(guard_open.title.is_none());
        let merged = with_tooltip.merged_with(guard_open);
        assert_eq!(merged.icon, Some(TrayColor::Yellow));
        assert_eq!(merged.title, yellow_report.title);
        assert_eq!(merged.report_backed, Some(true));
    }

    // Non-report states (Red / Gray / startup Checking) clear report_backed -> Open emits bare " Защита".
    for non_report in [
        TrayView::checking(),
        TrayView::protection_off(),
        report_view(S::Red, false, false),
        report_view(S::Green, false, true),
    ] {
        assert_eq!(non_report.report_backed, Some(false));
        let recovered =
            TrayView::from_guard_status(&open, true, non_report.report_backed == Some(true));
        assert_eq!(recovered.icon, Some(TrayColor::Green));
        assert_eq!(recovered.title.as_deref(), Some(" Защита"));
        assert_eq!(recovered.report_backed, Some(false));
    }
}

#[test]
fn os_pac_deferred_never_shows_protection_off_in_tray() {
    let open = crate::proxy::guard::GuardPauseStatus {
        paused: false,
        mode: PauseMode::None,
        gate: "open".to_string(),
        gate_reason: None,
        manual_killswitch: false,
        pending_providers: vec![],
        blocked_providers: vec![],
        has_active_risk_alert: false,
    };

    let deferred_view =
        TrayView::resolve_guard_priority_with_deferred(&open, false, false, true, true).unwrap();
    assert_eq!(deferred_view.icon, Some(TrayColor::Yellow));
    assert!(
        !deferred_view
            .title
            .as_deref()
            .unwrap()
            .contains("Защита выключена")
    );
    assert!(
        deferred_view
            .title
            .as_deref()
            .unwrap()
            .contains("Прокси ОС активен")
    );

    let off_view =
        TrayView::resolve_guard_priority_with_deferred(&open, false, false, true, false).unwrap();
    assert_eq!(off_view.icon, Some(TrayColor::Gray));
    assert_eq!(off_view.title.as_deref(), Some(" Защита выключена"));
}

#[test]
fn tray_time_suppressed_when_not_synced_and_shown_when_synced() {
    let base = report_view(S::Green, false, false);
    assert!(!base.tz_synced);
    assert_eq!(base.effective_macos_title(), None);
    assert_eq!(
        base.effective_tooltip().as_deref(),
        Some("Застава · IP: 1.2.3.4 (NL) · Защищено запросов: 5 · Отражено сбоев: 2")
    );

    // Passing Some(...) with tz_synced = false must still suppress all time fields.
    let unsynced =
        TrayView::from_time(false, Some("17:19".into()), Some("Москва".into()), Some(17));
    assert!(!unsynced.tz_synced);
    assert!(unsynced.time_title.is_none());
    assert!(unsynced.home_tz_label.is_none());
    assert!(unsynced.hour.is_none());

    // Syncing TZ exposes macOS title and 2-line tooltip; partial killswitch merge preserves time.
    let synced = base.merged_with(TrayView::from_time(
        true,
        Some("17:19".into()),
        Some("Москва".into()),
        Some(17),
    ));
    assert_eq!(synced.effective_macos_title().as_deref(), Some("17:19"));
    assert_eq!(
        synced.effective_tooltip().as_deref(),
        Some("Застава — защита активна\nВаше время 17:19 · Москва")
    );
    let after_ks = synced.merged_with(TrayView::from_killswitch(true));
    assert!(after_ks.tz_synced);
    assert_eq!(after_ks.effective_macos_title().as_deref(), Some("17:19"));

    // Restoring TZ (tz_synced = false) clears macOS title and reverts to standard tooltip.
    let restored = after_ks.merged_with(TrayView::from_time(false, None, None, None));
    assert!(!restored.tz_synced);
    assert_eq!(restored.effective_macos_title(), None);
    assert_eq!(
        restored.effective_tooltip().as_deref(),
        Some("Застава · IP: 1.2.3.4 (NL) · Защищено запросов: 5 · Отражено сбоев: 2")
    );
}

#[test]
fn synced_tooltip_formats_all_states_and_city_labels() {
    let blocked = report_view(S::Red, false, true).merged_with(TrayView::from_time(
        true,
        Some("09:05".into()),
        Some("Екатеринбург".into()),
        Some(9),
    ));
    assert_eq!(
        blocked.effective_tooltip().as_deref(),
        Some("Застава — трафик к ИИ остановлен\nВаше время 09:05 · Екатеринбург")
    );

    let off = TrayView::protection_off().merged_with(TrayView::from_time(
        true,
        Some("23:59".into()),
        Some("Москва".into()),
        Some(23),
    ));
    assert_eq!(
        off.effective_tooltip().as_deref(),
        Some("Застава — защита выключена\nВаше время 23:59 · Москва")
    );
    assert_eq!(time_badge::tz_city_label("Europe/Moscow"), "Москва");
    assert_eq!(
        time_badge::tz_city_label("Asia/Yekaterinburg"),
        "Екатеринбург"
    );
}

#[test]
fn win_hour_badge_icons_cover_24x3_and_require_tz_synced() {
    const PNG_SIG: &[u8] = b"\x89PNG\r\n\x1a\n";
    for color in [TrayColor::Green, TrayColor::Gray, TrayColor::Red] {
        // Without tz_synced, falls back to base unbadged icon.
        assert_eq!(
            win_icons::select_icon_bytes(color, false, Some(17)),
            color.bytes()
        );
        assert_eq!(
            win_icons::select_icon_bytes(color, true, None),
            color.bytes()
        );
        assert_eq!(
            win_icons::select_icon_bytes(color, true, Some(24)),
            color.bytes()
        );

        let mut seen = std::collections::HashSet::new();
        for h in 0..24u8 {
            let bytes = win_icons::select_icon_bytes(color, true, Some(h));
            assert!(
                bytes.starts_with(PNG_SIG),
                "invalid PNG for {color:?} {h:02}"
            );
            assert_ne!(bytes, color.bytes());
            assert!(seen.insert(bytes), "duplicate badge for {color:?} {h:02}");
        }
    }
    let synced_view = report_view(S::Green, false, false).merged_with(TrayView::from_time(
        true,
        Some("17:19".into()),
        Some("Москва".into()),
        Some(17),
    ));
    assert_eq!(
        synced_view.effective_win_icon_key(),
        Some((TrayColor::Green, true, Some(17)))
    );
}

#[test]
fn resize_tray_popover_skips_when_hidden_or_error() {
    assert!(!super::events::should_resize_tray_popover(Ok(false)));
    assert!(!super::events::should_resize_tray_popover(Err(
        tauri::Error::WindowNotFound
    )));
    assert!(super::events::should_resize_tray_popover(Ok(true)));
}
