//! macOS exit & OS-PAC-retention notices (`#388215` Amnezia exit warning and `TEMP_DNS_DEFERRED`
//! tray/UI retention state).

use std::sync::atomic::{AtomicBool, Ordering};

static OS_PAC_RETAINED_BY_VPN_DNS: AtomicBool = AtomicBool::new(false);

pub(crate) fn set_os_pac_retained_by_vpn_dns(retained: bool) {
    OS_PAC_RETAINED_BY_VPN_DNS.store(retained, Ordering::SeqCst);
}

pub(crate) fn is_os_pac_retained_by_vpn_dns() -> bool {
    OS_PAC_RETAINED_BY_VPN_DNS.load(Ordering::SeqCst)
}

/// Shown ONLY on macOS (`#388215`) when exiting Zastava while `AmneziaVPN` (`amneziawg-go`) is
/// still running with an active `utun` and temporary DNS overrides (never on Windows / Happ).
pub const AMNEZIA_EXIT_WARNING_TEXT: &str = "AmneziaVPN всё ещё активен и удерживает временные настройки DNS. Если после выхода из Заставы пропадёт интернет, отключите или закройте AmneziaVPN.";

/// Pure predicate for `#388215`: true ONLY on macOS when OS PAC restore itself was NOT deferred,
/// temporary DNS is still active alongside a live kernel `utun`, and `amneziawg-go`/`AmneziaVPN`
/// is running.
pub fn should_warn_amnezia_exit_with(
    is_macos: bool,
    restore_deferred: bool,
    temp_dns: bool,
    has_kernel_tunnel: bool,
    ps_output: Option<&str>,
) -> bool {
    if !is_macos || restore_deferred || !temp_dns || !has_kernel_tunnel {
        return false;
    }
    ps_output.is_some_and(|out| {
        let lower = out.to_ascii_lowercase();
        lower.contains("amneziawg-go") || lower.contains("amneziavpn")
    })
}

/// macOS-only exit warning (`#388215`) when `amneziawg-go` still holds temporary DNS at exit.
pub fn notify_amnezia_exit_warning_if_needed(restore_deferred: bool) {
    #[cfg(target_os = "macos")]
    {
        if restore_deferred || !super::os_effects_enabled() {
            return;
        }
        use super::platform::{Platform, RealPlatform};
        use super::{RealProbe, SystemProbe, silent_command};
        let temp_dns = matches!(RealPlatform.temp_dns_overrides(), Ok(true));
        let has_tunnel = temp_dns && RealPlatform.has_active_kernel_tunnel_interface();
        let ps = if has_tunnel {
            RealProbe.run("ps", &["-axo", "args="])
        } else {
            None
        };
        if should_warn_amnezia_exit_with(
            true,
            restore_deferred,
            temp_dns,
            has_tunnel,
            ps.as_deref(),
        ) {
            static AMNEZIA_TOLD: AtomicBool = AtomicBool::new(false);
            if !AMNEZIA_TOLD.swap(true, Ordering::SeqCst) {
                let script = format!(
                    "display dialog \"{AMNEZIA_EXIT_WARNING_TEXT}\" with title \"Застава\" buttons {{\"OK\"}} default button \"OK\" with icon caution giving up after 60"
                );
                let _ = silent_command("osascript").args(["-e", &script]).spawn();
            }
        }
    }
    #[cfg(not(target_os = "macos"))]
    {
        let _ = restore_deferred;
    }
}
