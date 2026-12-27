//! Cross-platform DNS resolver cache flush and read-only stale `dns_journal.json` recovery.
//!
//! Strictly Zero-LOLBin: on Windows uses `dnsapi.dll!DnsFlushResolverCache` and unprivileged
//! read-only `HKLM` Registry checks via `DnsAdapterOps` so already-clean stale journals are
//! deleted silently without triggering an unsolicited startup UAC prompt.

use std::path::Path;
#[cfg(not(test))]
use std::sync::atomic::{AtomicBool, Ordering};

use super::backend::{TunnelDnsJournalPort, TunnelError};
use super::win_dns_journal::{
    DnsAdapterOps, DnsJournalSnapshot, InterfaceDnsSnapshot, Win32DnsAdapterOps, WindowsDnsJournal,
    dns_journal_path, read_snapshot_file,
};

#[cfg(not(test))]
static STARTUP_DNS_UAC_DECLINED: AtomicBool = AtomicBool::new(false);

#[cfg(test)]
thread_local! {
    static TEST_STARTUP_DNS_UAC_DECLINED: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}

/// Calls native `dnsapi.dll!DnsFlushResolverCache()` on Windows (Zero-LOLBin). No-op elsewhere.
pub fn flush_dns_resolver_cache_best_effort() {
    #[cfg(target_os = "windows")]
    {
        #[link(name = "dnsapi")]
        unsafe extern "system" {
            fn DnsFlushResolverCache() -> i32;
        }
        // SAFETY: `DnsFlushResolverCache` takes no arguments and returns Win32 `BOOL`.
        let ok = unsafe { DnsFlushResolverCache() };
        if ok == 0 {
            eprintln!("[zastava] non-fatal warning: DnsFlushResolverCache returned 0");
        }
    }
}

fn opt_dns_eq(lhs: Option<&str>, rhs: Option<&str>) -> bool {
    lhs.map(str::trim).filter(|s| !s.is_empty()) == rhs.map(str::trim).filter(|s| !s.is_empty())
}

/// Compares a recorded `dns_journal.json` snapshot against actual current OS DNS values.
/// Returns `false` when DNS is already clean/restored (allowing silent removal without UAC).
pub fn journal_needs_rollback(
    snapshot: &DnsJournalSnapshot,
    current_interfaces: &[InterfaceDnsSnapshot],
    current_search_list: Option<&str>,
) -> bool {
    if !opt_dns_eq(snapshot.global_search_list.as_deref(), current_search_list) {
        return true;
    }
    for expected in &snapshot.interfaces {
        let exp_guid = expected.interface_guid.trim();
        if exp_guid.is_empty() {
            continue;
        }
        let Some(actual) = current_interfaces
            .iter()
            .find(|i| i.interface_guid.trim().eq_ignore_ascii_case(exp_guid))
        else {
            // Adapter is absent/unplugged; do not trigger UAC for a missing interface.
            continue;
        };
        if !opt_dns_eq(
            expected.ipv4_name_server.as_deref(),
            actual.ipv4_name_server.as_deref(),
        ) || !opt_dns_eq(
            expected.ipv6_name_server.as_deref(),
            actual.ipv6_name_server.as_deref(),
        ) || !opt_dns_eq(
            expected.ipv4_domain.as_deref(),
            actual.ipv4_domain.as_deref(),
        ) {
            return true;
        }
    }
    false
}

/// Pure guard helper deciding whether startup recovery may trigger a UAC prompt.
pub fn should_prompt_startup_dns_uac(already_declined: bool) -> bool {
    !already_declined
}

pub fn is_startup_dns_uac_declined() -> bool {
    #[cfg(not(test))]
    return STARTUP_DNS_UAC_DECLINED.load(Ordering::Acquire);
    #[cfg(test)]
    TEST_STARTUP_DNS_UAC_DECLINED.with(|c| c.get())
}

pub fn mark_startup_dns_uac_declined() {
    #[cfg(not(test))]
    STARTUP_DNS_UAC_DECLINED.store(true, Ordering::Release);
    #[cfg(test)]
    TEST_STARTUP_DNS_UAC_DECLINED.with(|c| c.set(true));
}

#[cfg(test)]
pub(super) fn reset_startup_dns_uac_declined_for_test() {
    TEST_STARTUP_DNS_UAC_DECLINED.with(|c| c.set(false));
}

fn read_current_dns_readonly(
    ops: &dyn DnsAdapterOps,
) -> Option<(Vec<InterfaceDnsSnapshot>, Option<String>)> {
    let ifaces = ops.capture_snapshot().ok()?;
    let search_list = ops.capture_global_search_list().ok()?;
    Some((ifaces, search_list))
}

/// Smart startup recovery for stale `dns_journal.json`: skips active helpers, silently deletes
/// stale journals when read-only DNS state already matches the snapshot (zero UAC), and stops
/// re-prompting in a loop if the user declines UAC.
pub fn recover_stale_dns_journal_on_start(app_data_dir: &Path) {
    let journal = WindowsDnsJournal::from_app_data_dir(app_data_dir);
    let ro_ops = Win32DnsAdapterOps;
    recover_stale_dns_journal_smart_with(
        app_data_dir,
        &journal,
        Some(&ro_ops),
        super::profile_store::is_helper_pid_alive_os,
    );
}

pub fn recover_stale_dns_journal_smart_with<F>(
    app_data_dir: &Path,
    journal: &dyn TunnelDnsJournalPort,
    current_ops: Option<&dyn DnsAdapterOps>,
    is_pid_alive: F,
) where
    F: Fn(u32) -> bool,
{
    let tunnel_dir = app_data_dir.join("tunnel");
    let journal_path = dns_journal_path(&tunnel_dir);
    if !journal_path.is_file() {
        return;
    }
    let pid_file = tunnel_dir.join(super::profile_store::HELPER_PID_FILE_NAME);
    if let Some(meta) = super::wintun_helper_cli::read_helper_pid_metadata(&pid_file)
        && is_pid_alive(meta.helper_pid)
    {
        return;
    }
    super::profile_store::terminate_orphaned_mihomo_in_dir(&tunnel_dir);
    let _ = std::fs::remove_file(tunnel_dir.join(super::profile_store::RUNTIME_CONFIG_FILE_NAME));
    super::profile_store::cleanup_helper_runtime_files(&tunnel_dir);

    if let Some(ops) = current_ops
        && let Ok(Some(snapshot)) = read_snapshot_file(&journal_path)
        && let Some((current_ifaces, current_search)) = read_current_dns_readonly(ops)
        && !journal_needs_rollback(&snapshot, &current_ifaces, current_search.as_deref())
    {
        let _ = std::fs::remove_file(&journal_path);
        return;
    }

    if !should_prompt_startup_dns_uac(is_startup_dns_uac_declined()) {
        return;
    }
    if let Err(TunnelError::ElevationDeclined(_)) = journal.rollback() {
        mark_startup_dns_uac_declined();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Mutex;
    use tempfile::tempdir;

    fn sample_snapshot() -> DnsJournalSnapshot {
        DnsJournalSnapshot {
            version: 1,
            tag: "wintun".into(),
            recorded_at_unix: 1,
            global_search_list: Some("corp.local".into()),
            interfaces: vec![InterfaceDnsSnapshot {
                interface_guid: "{ETH-001}".into(),
                friendly_name: "Ethernet".into(),
                ipv4_name_server: Some("192.168.1.1".into()),
                ipv6_name_server: None,
                ipv4_domain: Some("".into()),
            }],
        }
    }

    struct StubOps {
        ifaces: Vec<InterfaceDnsSnapshot>,
        search: Option<String>,
    }
    impl DnsAdapterOps for StubOps {
        fn capture_snapshot(&self) -> Result<Vec<InterfaceDnsSnapshot>, TunnelError> {
            Ok(self.ifaces.clone())
        }
        fn capture_global_search_list(&self) -> Result<Option<String>, TunnelError> {
            Ok(self.search.clone())
        }
        fn restore_snapshot(
            &self,
            _: &[InterfaceDnsSnapshot],
            _: Option<&str>,
        ) -> Result<(), TunnelError> {
            Ok(())
        }
        fn flush_dns_cache(&self) -> Result<(), TunnelError> {
            Ok(())
        }
    }

    struct CountingJournal {
        calls: Mutex<usize>,
        decline: bool,
    }
    impl TunnelDnsJournalPort for CountingJournal {
        fn record_dns_override(&self, _: &str) -> Result<(), TunnelError> {
            Ok(())
        }
        fn rollback(&self) -> Result<(), TunnelError> {
            *self.calls.lock().unwrap() += 1;
            if self.decline {
                Err(TunnelError::ElevationDeclined("declined".into()))
            } else {
                Ok(())
            }
        }
    }

    #[test]
    fn journal_needs_rollback_detects_clean_vs_mutated_dns() {
        let snap = sample_snapshot();
        let clean = vec![InterfaceDnsSnapshot {
            interface_guid: "{eth-001}".into(),
            friendly_name: "Ethernet".into(),
            ipv4_name_server: Some("192.168.1.1".into()),
            ipv6_name_server: Some("".into()),
            ipv4_domain: None,
        }];
        assert!(!journal_needs_rollback(&snap, &clean, Some("corp.local")));
        assert!(!journal_needs_rollback(&snap, &[], Some("corp.local")));
        assert!(journal_needs_rollback(&snap, &clean, Some("zastava.tun")));

        let mut dirty_v4 = clean.clone();
        dirty_v4[0].ipv4_name_server = Some("198.18.0.2".into());
        assert!(journal_needs_rollback(&snap, &dirty_v4, Some("corp.local")));

        let mut dirty_v6 = clean;
        dirty_v6[0].ipv6_name_server = Some("::1".into());
        assert!(journal_needs_rollback(&snap, &dirty_v6, Some("corp.local")));
    }

    #[test]
    fn clean_stale_journal_deleted_silently_and_declined_uac_never_loops() {
        reset_startup_dns_uac_declined_for_test();
        assert!(should_prompt_startup_dns_uac(false));
        assert!(!should_prompt_startup_dns_uac(true));

        let dir = tempdir().unwrap();
        let rt_dir = dir.path().join("tunnel");
        std::fs::create_dir_all(&rt_dir).unwrap();
        let jpath = dns_journal_path(&rt_dir);
        let snap = sample_snapshot();
        std::fs::write(&jpath, serde_json::to_string(&snap).unwrap()).unwrap();

        let clean_ops = StubOps {
            ifaces: snap.interfaces.clone(),
            search: snap.global_search_list.clone(),
        };
        let journal = CountingJournal {
            calls: Mutex::new(0),
            decline: false,
        };
        recover_stale_dns_journal_smart_with(dir.path(), &journal, Some(&clean_ops), |_| false);
        assert!(!jpath.exists(), "clean stale journal must be removed");
        assert_eq!(*journal.calls.lock().unwrap(), 0, "must not trigger UAC");

        std::fs::write(&jpath, serde_json::to_string(&snap).unwrap()).unwrap();
        let dirty_ops = StubOps {
            ifaces: snap.interfaces.clone(),
            search: Some("zastava.tun".into()),
        };
        let decline_journal = CountingJournal {
            calls: Mutex::new(0),
            decline: true,
        };
        recover_stale_dns_journal_smart_with(
            dir.path(),
            &decline_journal,
            Some(&dirty_ops),
            |_| false,
        );
        assert_eq!(*decline_journal.calls.lock().unwrap(), 1);
        assert!(is_startup_dns_uac_declined());

        // Second attempt must NOT re-prompt UAC in a loop.
        recover_stale_dns_journal_smart_with(
            dir.path(),
            &decline_journal,
            Some(&dirty_ops),
            |_| false,
        );
        assert_eq!(*decline_journal.calls.lock().unwrap(), 1);
        reset_startup_dns_uac_declined_for_test();
    }
}
