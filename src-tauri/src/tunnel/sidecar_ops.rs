//! Cached SHA-256 verification and dynamic platform TUN capabilities helpers for [`super::sidecar`].

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::{Mutex, OnceLock};
use std::time::SystemTime;

use super::backend::{TunnelCapabilities, TunnelDnsJournalPort, TunnelError};
#[cfg(target_os = "windows")]
use super::integrity::{EMBEDDED_MIHOMO_SHA256, EMBEDDED_WINTUN_SHA256};
use super::integrity::{normalize_sha256_hex, sha256_file_hex};

#[derive(Clone, PartialEq, Eq)]
struct CachedFileHash {
    len: u64,
    modified: SystemTime,
    sha256: String,
}

static CAPABILITIES_HASH_CACHE: OnceLock<Mutex<HashMap<PathBuf, CachedFileHash>>> = OnceLock::new();
#[cfg(any(test, feature = "test-support"))]
static CAPABILITIES_HASH_COMPUTE_COUNT: std::sync::atomic::AtomicUsize =
    std::sync::atomic::AtomicUsize::new(0);

#[cfg(any(test, feature = "test-support"))]
pub fn capabilities_hash_compute_count() -> usize {
    CAPABILITIES_HASH_COMPUTE_COUNT.load(std::sync::atomic::Ordering::SeqCst)
}

pub(in crate::tunnel) fn verify_file_sha256_cached(
    path: &Path,
    expected_hex: &str,
) -> Result<String, TunnelError> {
    let expected = normalize_sha256_hex(expected_hex)?;
    let meta = std::fs::metadata(path).map_err(|err| {
        if let Some(c) = CAPABILITIES_HASH_CACHE.get() {
            c.lock().unwrap_or_else(|e| e.into_inner()).remove(path);
        }
        match err.kind() {
            std::io::ErrorKind::NotFound | std::io::ErrorKind::PermissionDenied => {
                TunnelError::SidecarQuarantined(format!("sidecar unavailable: {}", path.display()))
            }
            _ => TunnelError::Io(err),
        }
    })?;
    if !meta.is_file() {
        return Err(TunnelError::SidecarQuarantined(format!(
            "not a file: {}",
            path.display()
        )));
    }
    let (len, modified) = (meta.len(), meta.modified().ok());
    let actual = if let Some(mtime) = modified {
        let cache = CAPABILITIES_HASH_CACHE.get_or_init(|| Mutex::new(HashMap::new()));
        let hit = cache
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .get(path)
            .filter(|e| e.len == len && e.modified == mtime)
            .map(|e| e.sha256.clone());
        match hit {
            Some(sha) => sha,
            None => {
                #[cfg(any(test, feature = "test-support"))]
                CAPABILITIES_HASH_COMPUTE_COUNT.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                let sha = sha256_file_hex(path)?;
                let mut g = cache.lock().unwrap_or_else(|e| e.into_inner());
                if g.len() >= 64 {
                    g.clear();
                }
                g.insert(
                    path.to_path_buf(),
                    CachedFileHash {
                        len,
                        modified: mtime,
                        sha256: sha.clone(),
                    },
                );
                sha
            }
        }
    } else {
        #[cfg(any(test, feature = "test-support"))]
        CAPABILITIES_HASH_COMPUTE_COUNT.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        sha256_file_hex(path)?
    };
    if actual != expected {
        return Err(TunnelError::IntegrityFailed(format!(
            "SHA-256 mismatch for {}",
            path.display()
        )));
    }
    Ok(actual)
}

fn blocked_caps(reason: &str) -> TunnelCapabilities {
    TunnelCapabilities {
        supports_tun: false,
        supports_mixed_port: true,
        signing_gate_reason: Some(reason.to_string()),
    }
}

/// Evaluates Windows TUN capabilities in `exe_dir` against explicit `mihomo.exe` and
/// `wintun.dll` SHA-256 digests (`EMBEDDED_MIHOMO_SHA256` / `EMBEDDED_WINTUN_SHA256` in prod).
/// Uses a `(file_len, modified_time)` cache so repeated UI status polling does not re-hash `mihomo.exe`.
pub fn windows_tun_capabilities_in_dir_with_hashes(
    exe_dir: &Path,
    expected_mihomo_sha256: Option<&str>,
    expected_wintun_sha256: Option<&str>,
) -> TunnelCapabilities {
    let mihomo_path = exe_dir.join("mihomo.exe");
    let wintun_path = exe_dir.join("wintun.dll");

    let (Some(mihomo_sha), Some(wintun_sha)) = (
        expected_mihomo_sha256
            .map(str::trim)
            .filter(|s| !s.is_empty()),
        expected_wintun_sha256
            .map(str::trim)
            .filter(|s| !s.is_empty()),
    ) else {
        return blocked_caps(
            "Windows: контрольные суммы SHA-256 для mihomo.exe и wintun.dll не заданы в сборке",
        );
    };

    if !mihomo_path.is_file() || !wintun_path.is_file() {
        return blocked_caps(
            "Windows: отсутствуют mihomo.exe или wintun.dll (возможно, заблокированы антивирусом)",
        );
    }

    match verify_file_sha256_cached(&mihomo_path, mihomo_sha)
        .and_then(|_| verify_file_sha256_cached(&wintun_path, wintun_sha))
    {
        Ok(_) => TunnelCapabilities {
            supports_tun: true,
            supports_mixed_port: true,
            signing_gate_reason: None,
        },
        Err(TunnelError::SidecarQuarantined(_)) => {
            blocked_caps("Windows: mihomo.exe или wintun.dll недоступны или помещены в карантин")
        }
        Err(_) => blocked_caps(
            "Windows: несовпадение контрольной суммы SHA-256 для mihomo.exe или wintun.dll",
        ),
    }
}

/// Returns dynamic platform TUN capabilities by inspecting sidecars inside `exe_dir`.
pub fn platform_tun_capabilities_in_dir(exe_dir: &Path) -> TunnelCapabilities {
    #[cfg(target_os = "windows")]
    {
        windows_tun_capabilities_in_dir_with_hashes(
            exe_dir,
            EMBEDDED_MIHOMO_SHA256,
            EMBEDDED_WINTUN_SHA256,
        )
    }
    #[cfg(target_os = "macos")]
    {
        super::macos_signing_gate::macos_tun_capabilities_in_dir(exe_dir)
    }
    #[cfg(not(any(target_os = "windows", target_os = "macos")))]
    {
        let _ = exe_dir;
        blocked_caps("TUN-режим недоступен на данной платформе; используется локальный mixed-port")
    }
}

/// Returns dynamic platform TUN capabilities for the current executable directory.
pub fn platform_tun_capabilities() -> TunnelCapabilities {
    let exe_dir = std::env::current_exe()
        .ok()
        .and_then(|p| p.parent().map(|d| d.to_path_buf()))
        .unwrap_or_default();
    platform_tun_capabilities_in_dir(&exe_dir)
}

/// Recovers a stale `dns_journal.json` on startup when no live elevated helper remains.
pub fn recover_stale_dns_journal_on_start(app_data_dir: &Path) {
    recover_stale_dns_journal_with(
        app_data_dir,
        &super::win_dns_journal::WindowsDnsJournal::from_app_data_dir(app_data_dir),
        super::profile_store::is_helper_pid_alive_os,
    );
}

pub fn recover_stale_dns_journal_with<F>(
    app_data_dir: &Path,
    journal: &dyn TunnelDnsJournalPort,
    is_pid_alive: F,
) where
    F: Fn(u32) -> bool,
{
    let tunnel_dir = app_data_dir.join("tunnel");
    if !super::win_dns_journal::dns_journal_path(&tunnel_dir).is_file() {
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
    let _ = journal.rollback();
}
