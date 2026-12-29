use super::*;

#[test]
fn skipped_services_diagnostic_is_deduplicated_across_self_heal_passes() {
    crate::diagnostics::clear_for_test();
    LAST_SKIPPED_NOTE
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .clear();

    let first = vec!["Thunderbolt Bridge(bridge0)".to_string()];
    note_skipped_services(&first);
    note_skipped_services(&first);
    note_skipped_services(&first);

    let count_first = crate::diagnostics::dump()
        .iter()
        .filter(|l| l.contains("skipped inactive/virtual services: Thunderbolt Bridge(bridge0)"))
        .count();
    assert_eq!(count_first, 1);

    let second = vec!["USB Ethernet(en7)".to_string()];
    note_skipped_services(&second);
    note_skipped_services(&second);
    let count_second = crate::diagnostics::dump()
        .iter()
        .filter(|l| l.contains("skipped inactive/virtual services: USB Ethernet(en7)"))
        .count();
    assert_eq!(count_second, 1);

    // Clearing when empty allows recording the same skipped service if it later drops again.
    note_skipped_services(&[]);
    note_skipped_services(&second);
    let count_after_reset = crate::diagnostics::dump()
        .iter()
        .filter(|l| l.contains("skipped inactive/virtual services: USB Ethernet(en7)"))
        .count();
    assert_eq!(count_after_reset, 2);
}
