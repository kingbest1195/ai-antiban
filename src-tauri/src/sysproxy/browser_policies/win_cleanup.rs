//! Windows-specific stale `ProxyMode`/`ProxyPacUrl` cleanup and `HKLM` conflict checks.

use super::{
    KEY_PROXY_MODE, KEY_PROXY_PAC_URL, PROXY_MODE_PAC_SCRIPT, PolicyStore, PolicyValue,
    chromium::WINDOWS_CHROMIUM_DOMAIN_NAMES,
};
use crate::sysproxy::journal::{Journal, Outcome, Resource};
use crate::sysproxy::platform::Platform;

/// Returns `true` iff `url` is a Zastava-owned loopback PAC address
/// (`http://127.0.0.1:<port>/proxy.pac` or `http://localhost:<port>/proxy.pac`, non-zero port).
pub fn is_zastava_loopback_pac_url(url: &str) -> bool {
    let lower = url.trim().to_ascii_lowercase();
    let rest = lower
        .strip_prefix("http://127.0.0.1:")
        .or_else(|| lower.strip_prefix("http://localhost:"));
    let Some(rest) = rest else {
        return false;
    };
    let Some((port_str, tail)) = rest.split_once('/') else {
        return false;
    };
    let Ok(port) = port_str.parse::<u16>() else {
        return false;
    };
    if port == 0 {
        return false;
    }
    let path_only = tail.split('?').next().unwrap_or("");
    path_only.trim_end_matches('/') == "proxy.pac"
}

fn is_windows_chromium_domain(domain: &str) -> bool {
    WINDOWS_CHROMIUM_DOMAIN_NAMES.contains(&domain)
}

/// Removes stale Zastava-owned `ProxyMode` (`"pac_script"`) and `ProxyPacUrl` (loopback
/// `/proxy.pac`) values from Windows Chromium policy domains without touching corporate policies.
/// Returns the number of cleaned domains.
pub fn cleanup_stale_windows_proxy_policies(store: &dyn PolicyStore) -> usize {
    let mut cleaned = 0usize;
    for domain in WINDOWS_CHROMIUM_DOMAIN_NAMES {
        let Ok(Some(PolicyValue::Sz(url))) = store.read(domain, KEY_PROXY_PAC_URL) else {
            continue;
        };
        if !is_zastava_loopback_pac_url(&url) {
            continue;
        }
        let mut domain_cleaned = false;
        if store.delete(domain, KEY_PROXY_PAC_URL).is_ok() {
            domain_cleaned = true;
        }
        if let Ok(Some(PolicyValue::Sz(mode))) = store.read(domain, KEY_PROXY_MODE)
            && mode.trim().eq_ignore_ascii_case(PROXY_MODE_PAC_SCRIPT)
            && store.delete(domain, KEY_PROXY_MODE).is_ok()
        {
            domain_cleaned = true;
        }
        if domain_cleaned {
            cleaned += 1;
        }
    }
    cleaned
}

/// Restores any journaled Windows `ProxyMode`/`ProxyPacUrl` entries first (preserving pre-existing
/// corporate baselines), then sweeps any remaining unjournaled Zastava loopback PAC policies.
pub fn cleanup_stale_windows_proxy_policies_with_journal(
    j: &mut Journal,
    p: &dyn Platform,
) -> usize {
    let has_legacy_proxy_policy = j.entries().iter().any(|e| {
        matches!(
            &e.resource,
            Resource::BrowserPolicy { domain, key }
                if is_windows_chromium_domain(domain)
                    && (key == KEY_PROXY_MODE || key == KEY_PROXY_PAC_URL)
        )
    });
    let mut cleaned = 0usize;
    if has_legacy_proxy_policy {
        let rec = j.restore_where(p, |r| {
            matches!(
                r,
                Resource::BrowserPolicy { domain, key }
                    if is_windows_chromium_domain(domain)
                        && (key == KEY_PROXY_MODE || key == KEY_PROXY_PAC_URL)
            )
        });
        cleaned += rec
            .items
            .iter()
            .filter(|i| matches!(i.outcome, Outcome::Restored))
            .count();
    }
    let store = j.policy_store_arc();
    cleaned + cleanup_stale_windows_proxy_policies(&*store)
}

/// Checks whether `HKLM\<domain>\<key>` is set with a non-empty machine policy value on Windows.
pub(super) fn has_windows_machine_policy(domain: &str, key: &str) -> bool {
    #[cfg(target_os = "windows")]
    {
        use crate::win_reg::{ERROR_SUCCESS, REG_SZ, RootKey, decode_utf16_le_string, read_raw};
        let raw = read_raw(RootKey::HkeyLocalMachine, domain, key);
        if raw.status != ERROR_SUCCESS {
            return false;
        }
        if raw.kind == REG_SZ {
            return decode_utf16_le_string(&raw.data)
                .map(|s| !s.trim().is_empty())
                .unwrap_or(true);
        }
        true
    }
    #[cfg(not(target_os = "windows"))]
    {
        let _ = (domain, key);
        false
    }
}
