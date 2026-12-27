//! Native crash-safe Windows DNS journal (`<app_data_dir>/tunnel/dns_journal.json`).
//!
//! Persists pre-TUN interface DNS servers and global `SearchList` atomically before any
//! TUN route/DNS mutation, restores them strictly via native Win32 Registry / IP Helper +
//! `DnsFlushResolverCache` (Zero-LOLBin: zero `netsh`, `ipconfig`, or shell calls), and
//! removes the journal once rollback succeeds.

use std::fs::{self, OpenOptions};
use std::io::{ErrorKind, Write};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};

use super::backend::{TunnelDnsJournalPort, TunnelError};
use super::wintun_backend::{ElevationAdapter, ElevationOutcome};

pub const DNS_JOURNAL_FILE_NAME: &str = "dns_journal.json";

pub fn dns_journal_path(runtime_dir: &Path) -> PathBuf {
    runtime_dir.join(DNS_JOURNAL_FILE_NAME)
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct InterfaceDnsSnapshot {
    pub interface_guid: String,
    #[serde(default)]
    pub friendly_name: String,
    pub ipv4_name_server: Option<String>,
    pub ipv6_name_server: Option<String>,
    #[serde(default)]
    pub ipv4_domain: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
pub struct DnsJournalSnapshot {
    pub version: u32,
    pub tag: String,
    pub recorded_at_unix: u64,
    pub global_search_list: Option<String>,
    pub interfaces: Vec<InterfaceDnsSnapshot>,
}

/// Injectable OS DNS capture/restore abstraction for deterministic cross-platform testing.
pub trait DnsAdapterOps: Send + Sync {
    fn capture_snapshot(&self) -> Result<Vec<InterfaceDnsSnapshot>, TunnelError>;
    fn capture_global_search_list(&self) -> Result<Option<String>, TunnelError> {
        Ok(None)
    }
    fn restore_snapshot(
        &self,
        interfaces: &[InterfaceDnsSnapshot],
        global_search_list: Option<&str>,
    ) -> Result<(), TunnelError>;
    fn flush_dns_cache(&self) -> Result<(), TunnelError>;
}

/// Production Windows DNS adapter backend using native `iphlpapi`, `advapi32` (`win_reg`),
/// and `dnsapi.dll` (`DnsFlushResolverCache`).
#[derive(Debug, Default)]
pub struct Win32DnsAdapterOps;

#[cfg(target_os = "windows")]
mod win {
    use super::InterfaceDnsSnapshot;
    use crate::tunnel::TunnelError;
    use crate::win_native::network::get_adapters_addresses;
    use crate::win_reg::{RootKey, delete_value, get_string, set_sz};
    use std::collections::BTreeSet;

    const TCPIP_PARAMS_KEY: &str = r"SYSTEM\CurrentControlSet\Services\Tcpip\Parameters";
    const TCPIP_IFACES_PREFIX: &str =
        r"SYSTEM\CurrentControlSet\Services\Tcpip\Parameters\Interfaces";
    const TCPIP6_IFACES_PREFIX: &str =
        r"SYSTEM\CurrentControlSet\Services\Tcpip6\Parameters\Interfaces";

    #[link(name = "dnsapi")]
    unsafe extern "system" {
        fn DnsFlushResolverCache() -> i32;
    }

    fn io_err(msg: String) -> TunnelError {
        if super::is_win32_error_5_msg(&msg) {
            TunnelError::Io(std::io::Error::new(
                std::io::ErrorKind::PermissionDenied,
                msg,
            ))
        } else {
            TunnelError::Io(std::io::Error::other(msg))
        }
    }

    fn restore_opt_sz(
        subkey: &str,
        value_name: &str,
        desired: Option<&str>,
    ) -> Result<(), TunnelError> {
        let current = get_string(RootKey::HkeyLocalMachine, subkey, value_name).map_err(io_err)?;
        if current.as_deref() == desired {
            return Ok(());
        }
        match desired {
            Some(val) => set_sz(RootKey::HkeyLocalMachine, subkey, value_name, val).map_err(io_err),
            None => delete_value(RootKey::HkeyLocalMachine, subkey, value_name).map_err(io_err),
        }
    }

    pub fn capture_snapshot() -> Result<Vec<InterfaceDnsSnapshot>, TunnelError> {
        let adapters = get_adapters_addresses().map_err(io_err)?;
        let mut seen = BTreeSet::new();
        let mut out = Vec::new();
        for adapter in adapters {
            let guid = adapter.adapter_name.trim().to_string();
            if guid.is_empty() || !seen.insert(guid.clone()) {
                continue;
            }
            let v4_key = format!(r"{TCPIP_IFACES_PREFIX}\{guid}");
            let v6_key = format!(r"{TCPIP6_IFACES_PREFIX}\{guid}");
            let ipv4_name_server =
                get_string(RootKey::HkeyLocalMachine, &v4_key, "NameServer").map_err(io_err)?;
            let ipv4_domain =
                get_string(RootKey::HkeyLocalMachine, &v4_key, "Domain").map_err(io_err)?;
            let ipv6_name_server =
                get_string(RootKey::HkeyLocalMachine, &v6_key, "NameServer").map_err(io_err)?;
            out.push(InterfaceDnsSnapshot {
                interface_guid: guid,
                friendly_name: adapter.friendly_name,
                ipv4_name_server,
                ipv6_name_server,
                ipv4_domain,
            });
        }
        Ok(out)
    }

    pub fn capture_global_search_list() -> Result<Option<String>, TunnelError> {
        get_string(RootKey::HkeyLocalMachine, TCPIP_PARAMS_KEY, "SearchList").map_err(io_err)
    }

    pub fn restore_snapshot(
        interfaces: &[InterfaceDnsSnapshot],
        global_search_list: Option<&str>,
    ) -> Result<(), TunnelError> {
        restore_opt_sz(TCPIP_PARAMS_KEY, "SearchList", global_search_list)?;
        for iface in interfaces {
            let guid = iface.interface_guid.trim();
            if guid.is_empty() {
                continue;
            }
            let v4_key = format!(r"{TCPIP_IFACES_PREFIX}\{guid}");
            let v6_key = format!(r"{TCPIP6_IFACES_PREFIX}\{guid}");
            restore_opt_sz(&v4_key, "NameServer", iface.ipv4_name_server.as_deref())?;
            restore_opt_sz(&v4_key, "Domain", iface.ipv4_domain.as_deref())?;
            restore_opt_sz(&v6_key, "NameServer", iface.ipv6_name_server.as_deref())?;
        }
        Ok(())
    }

    pub fn flush_dns_cache() -> Result<(), TunnelError> {
        // SAFETY: `DnsFlushResolverCache` takes no arguments and returns Win32 `BOOL`.
        let ok = unsafe { DnsFlushResolverCache() };
        if ok == 0 {
            return Err(io_err("DnsFlushResolverCache returned 0".to_string()));
        }
        Ok(())
    }
}

impl DnsAdapterOps for Win32DnsAdapterOps {
    fn capture_snapshot(&self) -> Result<Vec<InterfaceDnsSnapshot>, TunnelError> {
        #[cfg(target_os = "windows")]
        {
            win::capture_snapshot()
        }
        #[cfg(not(target_os = "windows"))]
        {
            Ok(Vec::new())
        }
    }

    fn capture_global_search_list(&self) -> Result<Option<String>, TunnelError> {
        #[cfg(target_os = "windows")]
        {
            win::capture_global_search_list()
        }
        #[cfg(not(target_os = "windows"))]
        {
            Ok(None)
        }
    }

    fn restore_snapshot(
        &self,
        interfaces: &[InterfaceDnsSnapshot],
        global_search_list: Option<&str>,
    ) -> Result<(), TunnelError> {
        #[cfg(target_os = "windows")]
        {
            win::restore_snapshot(interfaces, global_search_list)
        }
        #[cfg(not(target_os = "windows"))]
        {
            let _ = (interfaces, global_search_list);
            Ok(())
        }
    }

    fn flush_dns_cache(&self) -> Result<(), TunnelError> {
        #[cfg(target_os = "windows")]
        {
            win::flush_dns_cache()
        }
        #[cfg(not(target_os = "windows"))]
        {
            Ok(())
        }
    }
}

/// Crash-safe Windows DNS snapshot journal persisted atomically to `<runtime_dir>/dns_journal.json`.
pub struct WindowsDnsJournal {
    runtime_dir: PathBuf,
    journal_path: PathBuf,
    ops: Arc<dyn DnsAdapterOps>,
    elevation: Option<Arc<dyn ElevationAdapter>>,
    lock: Mutex<()>,
}

impl WindowsDnsJournal {
    pub fn new(runtime_dir: PathBuf) -> Self {
        #[allow(unused_mut)]
        let mut journal = Self::with_ops(runtime_dir, Arc::new(Win32DnsAdapterOps));
        #[cfg(target_os = "windows")]
        {
            journal.elevation = Some(Arc::new(super::wintun_backend::Win32ElevationAdapter));
        }
        journal
    }

    pub fn from_app_data_dir(app_data_dir: &Path) -> Self {
        Self::new(app_data_dir.join("tunnel"))
    }

    pub fn for_journal_path(journal_path: PathBuf) -> Self {
        Self::for_journal_path_with_ops(journal_path, Arc::new(Win32DnsAdapterOps))
    }

    pub fn for_journal_path_with_ops(journal_path: PathBuf, ops: Arc<dyn DnsAdapterOps>) -> Self {
        let runtime_dir = journal_path
            .parent()
            .map(Path::to_path_buf)
            .unwrap_or_else(|| PathBuf::from("."));
        Self {
            runtime_dir,
            journal_path,
            ops,
            elevation: None,
            lock: Mutex::new(()),
        }
    }

    pub fn with_ops(runtime_dir: PathBuf, ops: Arc<dyn DnsAdapterOps>) -> Self {
        let journal_path = dns_journal_path(&runtime_dir);
        Self {
            runtime_dir,
            journal_path,
            ops,
            elevation: None,
            lock: Mutex::new(()),
        }
    }

    pub fn with_elevation_adapter(mut self, elevation: Arc<dyn ElevationAdapter>) -> Self {
        self.elevation = Some(elevation);
        self
    }

    pub fn default_runtime() -> Self {
        let dir = crate::sysproxy::default_app_data_dir()
            .map(|d| d.join("tunnel"))
            .unwrap_or_else(|| std::env::temp_dir().join("zastava-tunnel"));
        Self::new(dir)
    }

    pub fn journal_path(&self) -> &Path {
        &self.journal_path
    }

    pub fn has_pending_snapshot(&self) -> bool {
        self.journal_path.is_file()
    }

    pub fn read_snapshot(&self) -> Result<Option<DnsJournalSnapshot>, TunnelError> {
        let _guard = self.lock.lock().unwrap_or_else(|e| e.into_inner());
        read_snapshot_file(&self.journal_path)
    }
}
pub(super) fn read_snapshot_file(path: &Path) -> Result<Option<DnsJournalSnapshot>, TunnelError> {
    let raw = match fs::read_to_string(path) {
        Ok(s) => s,
        Err(e) if e.kind() == ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(TunnelError::Io(e)),
    };
    let parsed: DnsJournalSnapshot = serde_json::from_str(&raw)
        .map_err(|e| TunnelError::InvalidConfig(format!("invalid dns_journal.json: {e}")))?;
    Ok(Some(parsed))
}

fn write_snapshot_atomic(
    runtime_dir: &Path,
    final_path: &Path,
    snapshot: &DnsJournalSnapshot,
) -> Result<(), TunnelError> {
    fs::create_dir_all(runtime_dir)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(runtime_dir, fs::Permissions::from_mode(0o700));
    }

    let tmp_path = runtime_dir.join(format!(
        ".dns_journal.tmp.{}",
        uuid::Uuid::new_v4().simple()
    ));
    let bytes = serde_json::to_vec_pretty(snapshot)
        .map_err(|e| TunnelError::InvalidConfig(format!("failed to serialize dns_journal: {e}")))?;

    let write_res = (|| -> std::io::Result<()> {
        let mut opts = OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }
        let mut file = opts.open(&tmp_path)?;
        file.write_all(&bytes)?;
        file.sync_all()?;
        drop(file);
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&tmp_path, fs::Permissions::from_mode(0o600))?;
        }
        fs::rename(&tmp_path, final_path)?;
        Ok(())
    })();

    if let Err(err) = write_res {
        let _ = fs::remove_file(&tmp_path);
        return Err(TunnelError::Io(err));
    }
    Ok(())
}

impl TunnelDnsJournalPort for WindowsDnsJournal {
    fn record_dns_override(&self, tag: &str) -> Result<(), TunnelError> {
        let _guard = self.lock.lock().unwrap_or_else(|e| e.into_inner());
        // Preserve an existing unrecovered pre-TUN baseline snapshot across crash/restart.
        if let Ok(Some(_)) = read_snapshot_file(&self.journal_path) {
            return Ok(());
        }
        let interfaces = self.ops.capture_snapshot()?;
        let global_search_list = self.ops.capture_global_search_list()?;
        let recorded_at_unix = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);
        let snapshot = DnsJournalSnapshot {
            version: 1,
            tag: tag.to_string(),
            recorded_at_unix,
            global_search_list,
            interfaces,
        };
        write_snapshot_atomic(&self.runtime_dir, &self.journal_path, &snapshot)
    }

    fn rollback(&self) -> Result<(), TunnelError> {
        let _guard = self.lock.lock().unwrap_or_else(|e| e.into_inner());
        let Some(snapshot) = read_snapshot_file(&self.journal_path)? else {
            return Ok(());
        };
        if let Err(err) = self
            .ops
            .restore_snapshot(&snapshot.interfaces, snapshot.global_search_list.as_deref())
        {
            if is_access_denied_error(&err)
                && let Some(ref elev) = self.elevation
                && !elev.is_elevated()
            {
                let exe = std::env::current_exe().map_err(TunnelError::Io)?;
                let params = build_rollback_dns_journal_params(&self.journal_path);
                return match elev.request_elevation_and_wait(
                    &exe,
                    &params,
                    Duration::from_secs(15),
                )? {
                    ElevationOutcome::DeclinedByUser => Err(TunnelError::ElevationDeclined(
                        "Пользователь отклонил запрос UAC для отката DNS-настроек".to_string(),
                    )),
                    ElevationOutcome::AlreadyElevated | ElevationOutcome::ElevatedGranted => Ok(()),
                };
            }
            return Err(err);
        }
        if let Err(err) = self.ops.flush_dns_cache() {
            eprintln!("[zastava] non-fatal DNS cache flush warning during rollback: {err}");
        }
        match fs::remove_file(&self.journal_path) {
            Ok(()) => Ok(()),
            Err(e) if e.kind() == ErrorKind::NotFound => Ok(()),
            Err(e) => Err(TunnelError::Io(e)),
        }
    }
}

fn is_win32_error_5_msg(msg: &str) -> bool {
    msg.contains("ERROR_ACCESS_DENIED")
        || msg.ends_with("Win32 error 5")
        || msg.contains("Win32 error 5 ")
}

/// Returns `true` when `err` indicates Win32 `ERROR_ACCESS_DENIED` (`5`) / `PermissionDenied`.
pub fn is_access_denied_error(err: &TunnelError) -> bool {
    match err {
        TunnelError::Io(io_err) => {
            io_err.kind() == ErrorKind::PermissionDenied
                || io_err.raw_os_error() == Some(5)
                || is_win32_error_5_msg(&io_err.to_string())
        }
        _ => false,
    }
}

pub fn build_rollback_dns_journal_params(journal_path: &Path) -> String {
    format!(
        "--rollback-dns-journal --journal {}",
        super::wintun_helper_ops::quote_windows_arg(&journal_path.to_string_lossy())
    )
}

pub fn parse_rollback_dns_journal_cli_args(args: &[String]) -> Option<Result<PathBuf, String>> {
    if !args.iter().any(|a| a == "--rollback-dns-journal") {
        return None;
    }
    let mut journal: Option<PathBuf> = None;
    let mut i = 0;
    while i < args.len() {
        let arg = args[i].as_str();
        if arg == "--journal" {
            i += 1;
            let Some(val) = args.get(i) else {
                return Some(Err("missing path after --journal".to_string()));
            };
            journal = Some(PathBuf::from(val));
        } else if let Some(val) = arg.strip_prefix("--journal=") {
            journal = Some(PathBuf::from(val));
        }
        i += 1;
    }
    match journal {
        Some(p) if !p.as_os_str().is_empty() => Some(Ok(p)),
        _ => Some(Err(
            "--rollback-dns-journal requires --journal <path>".to_string()
        )),
    }
}

pub fn run_rollback_dns_journal_cli_with_ops(
    journal_path: &Path,
    ops: Arc<dyn DnsAdapterOps>,
) -> i32 {
    let journal = WindowsDnsJournal::for_journal_path_with_ops(journal_path.to_path_buf(), ops);
    match journal.rollback() {
        Ok(()) => 0,
        Err(err) => {
            eprintln!("[zastava] --rollback-dns-journal failed: {err}");
            1
        }
    }
}

pub fn run_rollback_dns_journal_cli(args: &[String]) -> Option<i32> {
    match parse_rollback_dns_journal_cli_args(args)? {
        Ok(path) => Some(run_rollback_dns_journal_cli_with_ops(
            &path,
            Arc::new(Win32DnsAdapterOps),
        )),
        Err(msg) => {
            eprintln!("[zastava] {msg}");
            Some(2)
        }
    }
}
