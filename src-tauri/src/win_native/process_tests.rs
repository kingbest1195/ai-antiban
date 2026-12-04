use super::*;
use std::cell::{Cell, RefCell};
use std::collections::HashSet;

#[test]
fn graceful_close_skips_terminate_when_windows_exit_on_wm_close() {
    let live: RefCell<HashSet<u32>> = RefCell::new([101, 102].into_iter().collect());
    let events: RefCell<Vec<String>> = RefCell::new(Vec::new());
    let polls = Cell::new(0usize);
    let closed = graceful_close_or_terminate_with(
        &[0, 101, 102, 101],
        1200,
        100,
        |batch| events.borrow_mut().push(format!("wm_close:{batch:?}")),
        |pid| live.borrow().contains(&pid),
        |pid| events.borrow_mut().push(format!("terminate:{pid}")),
        |_| {
            let next = polls.get() + 1;
            polls.set(next);
            if next == 2 {
                live.borrow_mut().clear();
            }
        },
    );
    assert_eq!(closed, 2);
    assert_eq!(polls.get(), 2);
    assert_eq!(*events.borrow(), vec!["wm_close:[101, 102]"]);
}

#[test]
fn graceful_close_falls_back_to_terminate_only_for_stubborn_pids() {
    let live: RefCell<HashSet<u32>> = RefCell::new([201, 202].into_iter().collect());
    let events: RefCell<Vec<String>> = RefCell::new(Vec::new());
    let polls = Cell::new(0usize);
    let closed = graceful_close_or_terminate_with(
        &[201, 202],
        500,
        100,
        |batch| events.borrow_mut().push(format!("wm_close:{batch:?}")),
        |pid| live.borrow().contains(&pid),
        |pid| {
            events.borrow_mut().push(format!("terminate:{pid}"));
            live.borrow_mut().remove(&pid);
        },
        |_| {
            let next = polls.get() + 1;
            polls.set(next);
            if next == 1 {
                live.borrow_mut().remove(&201);
            }
        },
    );
    assert_eq!(closed, 2);
    assert_eq!(
        *events.borrow(),
        vec!["wm_close:[201, 202]", "terminate:202"]
    );
}

#[test]
fn chromium_descendant_verification_isolates_sandbox_tree_from_personal_browsers() {
    let mk = |pid: u32, parent_pid: u32, exe_name: &str| ProcessEntry {
        pid,
        parent_pid,
        exe_name: exe_name.to_string(),
    };
    let entries = vec![
        mk(100, 1, "explorer.exe"),
        mk(200, 100, "chrome.exe"),
        mk(201, 200, "chrome.exe"),
        mk(202, 201, "chrome.exe"),
        mk(203, 200, "notepad.exe"),
        mk(300, 100, "msedge.exe"),
        mk(301, 300, "msedge.exe"),
        mk(400, 1, "svchost.exe"),
    ];

    assert_eq!(
        collect_descendant_pids_matching(&entries, &[200], 9999, is_chromium_exe_name),
        vec![200, 201, 202]
    );
    assert!(is_pid_chromium_descendant_in(
        &entries,
        201,
        Some(200),
        9999
    ));
    assert!(!is_pid_chromium_descendant_in(
        &entries,
        301,
        Some(200),
        9999
    ));
    assert!(!is_pid_chromium_descendant_in(
        &entries,
        203,
        Some(200),
        9999
    ));
    assert!(!is_pid_chromium_descendant_in(
        &entries,
        400,
        Some(200),
        9999
    ));
    assert!(!is_pid_chromium_descendant_in(
        &entries,
        201,
        Some(200),
        201
    ));
}
