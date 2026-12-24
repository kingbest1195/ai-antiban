//! Native fail-closed macOS signing gate for Stage 3 (`NEPacketTunnelProvider`) System Extension.
//! Evaluates Apple Developer ID signing probe (`macos_signing_ffi`) + cached `(len, mtime)` `mihomo` SHA-256.

use std::path::{Path, PathBuf};

use super::backend::{TunnelCapabilities, TunnelError};
use super::integrity::EMBEDDED_MIHOMO_SHA256;
use super::sidecar::verify_file_sha256_cached;

pub const MACOS_APP_BUNDLE_ID: &str = "io.zastava.desktop";
pub const MACOS_SYSEXT_BUNDLE_ID: &str = "io.zastava.desktop.packet-tunnel";

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct MacOsSigningProbe {
    pub app_bundle_path: Option<PathBuf>,
    pub in_applications: bool,
    pub app_provision_profile_present: bool,
    pub sysext_bundle_path: Option<PathBuf>,
    pub sysext_provision_profile_present: bool,
    pub app_signature_valid: bool,
    pub app_is_adhoc: bool,
    pub app_team_id: Option<String>,
    pub app_has_sysext_install_entitlement: bool,
    pub app_has_packet_tunnel_entitlement: bool,
    pub sysext_signature_valid: bool,
    pub sysext_is_adhoc: bool,
    pub sysext_team_id: Option<String>,
    pub sysext_has_packet_tunnel_entitlement: bool,
    pub ne_host_dylib_present: bool,
    pub ne_host_dylib_signature_valid: bool,
    pub ne_host_dylib_is_adhoc: bool,
    pub ne_host_dylib_team_id: Option<String>,
    pub sidecar_verified: bool,
    pub sidecar_error: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MacOsGateBlockReason {
    SigningPending,
    NotInApplications,
    SysextMissing,
    NeHostDylibMissing,
    ProvisioningProfileMissing,
    EntitlementsMissing,
    TeamIdMismatch,
    SidecarIntegrity(String),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MacOsSigningGateDecision {
    Unlocked {
        team_id: String,
        sysext_bundle_path: PathBuf,
    },
    Locked {
        reason: MacOsGateBlockReason,
        user_message: String,
    },
}

fn norm_team(team: &Option<String>) -> Option<String> {
    team.as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
}

fn locked(reason: MacOsGateBlockReason, msg: impl Into<String>) -> MacOsSigningGateDecision {
    MacOsSigningGateDecision::Locked {
        reason,
        user_message: msg.into(),
    }
}

/// Evaluates [`MacOsSigningProbe`] strictly fail-closed: `Unlocked` only when all checks pass.
pub fn evaluate_macos_signing_probe(probe: &MacOsSigningProbe) -> MacOsSigningGateDecision {
    const PENDING: &str = "macOS: системный режим ожидает подпись Apple Developer ID — сейчас работает встроенный локальный шлюз";
    let Some(app_team) =
        norm_team(&probe.app_team_id).filter(|_| probe.app_signature_valid && !probe.app_is_adhoc)
    else {
        return locked(MacOsGateBlockReason::SigningPending, PENDING);
    };
    if !probe.in_applications || probe.app_bundle_path.is_none() {
        return locked(
            MacOsGateBlockReason::NotInApplications,
            "macOS: переместите Заставу в папку «Программы» (/Applications), чтобы включить системный режим",
        );
    }
    let Some(sysext_path) = probe.sysext_bundle_path.clone() else {
        return locked(
            MacOsGateBlockReason::SysextMissing,
            "macOS: системное расширение NetworkExtension (.systemextension) не найдено в пакете приложения",
        );
    };
    let Some(sysext_team) = norm_team(&probe.sysext_team_id)
        .filter(|_| probe.sysext_signature_valid && !probe.sysext_is_adhoc)
    else {
        return locked(MacOsGateBlockReason::SigningPending, PENDING);
    };
    if app_team != sysext_team {
        return locked(
            MacOsGateBlockReason::TeamIdMismatch,
            format!(
                "macOS: несовпадение Apple Team ID приложения ({app_team}) и System Extension ({sysext_team})"
            ),
        );
    }
    if !probe.ne_host_dylib_present {
        return locked(
            MacOsGateBlockReason::NeHostDylibMissing,
            "macOS: отсутствует библиотека libzastava_ne_host.dylib в Contents/Frameworks",
        );
    }
    let Some(dylib_team) = norm_team(&probe.ne_host_dylib_team_id)
        .filter(|_| probe.ne_host_dylib_signature_valid && !probe.ne_host_dylib_is_adhoc)
    else {
        return locked(MacOsGateBlockReason::SigningPending, PENDING);
    };
    if app_team != dylib_team {
        return locked(
            MacOsGateBlockReason::TeamIdMismatch,
            format!(
                "macOS: несовпадение Apple Team ID приложения ({app_team}) и libzastava_ne_host.dylib ({dylib_team})"
            ),
        );
    }
    if !probe.app_provision_profile_present || !probe.sysext_provision_profile_present {
        return locked(
            MacOsGateBlockReason::ProvisioningProfileMissing,
            "macOS: отсутствует embedded.provisionprofile для приложения или System Extension",
        );
    }
    if !probe.app_has_sysext_install_entitlement
        || !probe.app_has_packet_tunnel_entitlement
        || !probe.sysext_has_packet_tunnel_entitlement
    {
        return locked(
            MacOsGateBlockReason::EntitlementsMissing,
            "macOS: отсутствуют требуемые entitlements (system-extension.install / packet-tunnel-provider-systemextension)",
        );
    }
    if !probe.sidecar_verified {
        let detail = probe
            .sidecar_error
            .clone()
            .unwrap_or_else(|| "SHA-256 проверка sidecar mihomo не пройдена".to_string());
        let user_msg = if detail.starts_with("macOS:") {
            detail.clone()
        } else {
            format!("macOS: {detail}")
        };
        return locked(MacOsGateBlockReason::SidecarIntegrity(detail), user_msg);
    }
    MacOsSigningGateDecision::Unlocked {
        team_id: app_team,
        sysext_bundle_path: sysext_path,
    }
}

/// Resolves `mihomo` inside `exe_dir` (`Contents/MacOS/mihomo` or `Contents/Resources/mihomo`).
pub fn resolve_macos_sidecar_path(exe_dir: &Path) -> PathBuf {
    let direct = exe_dir.join("mihomo");
    if direct.is_file() {
        return direct;
    }
    exe_dir
        .parent()
        .map(|p| p.join("Resources").join("mihomo"))
        .filter(|p| p.is_file())
        .unwrap_or(direct)
}

fn verify_macos_sidecar_cached(
    sidecar_dir: &Path,
    expected_sha256: Option<&str>,
) -> (bool, Option<String>) {
    let Some(expected) = expected_sha256.map(str::trim).filter(|s| !s.is_empty()) else {
        return (
            false,
            Some("контрольная сумма SHA-256 для mihomo не задана в сборке".to_string()),
        );
    };
    let path = resolve_macos_sidecar_path(sidecar_dir);
    match verify_file_sha256_cached(&path, expected) {
        Ok(_) => (true, None),
        Err(TunnelError::SidecarQuarantined(_)) => (
            false,
            Some(format!(
                "sidecar mihomo отсутствует или заблокирован ({})",
                path.display()
            )),
        ),
        Err(_) => (
            false,
            Some(format!(
                "несовпадение SHA-256 для sidecar mihomo ({})",
                path.display()
            )),
        ),
    }
}

pub fn probe_current_macos_bundle(sidecar_dir: &Path) -> MacOsSigningProbe {
    probe_macos_bundle_with_hash(sidecar_dir, EMBEDDED_MIHOMO_SHA256)
}

fn probe_macos_bundle_with_hash(
    sidecar_dir: &Path,
    expected_sha256: Option<&str>,
) -> MacOsSigningProbe {
    let (sidecar_verified, sidecar_error) =
        verify_macos_sidecar_cached(sidecar_dir, expected_sha256);
    #[cfg(target_os = "macos")]
    {
        let mut probe = super::macos_signing_ffi::probe_host_bundles(sidecar_dir);
        probe.sidecar_verified = sidecar_verified;
        probe.sidecar_error = sidecar_error;
        probe
    }
    #[cfg(not(target_os = "macos"))]
    {
        MacOsSigningProbe {
            sidecar_verified,
            sidecar_error,
            ..Default::default()
        }
    }
}

/// Evaluates macOS TUN capabilities using native Security.framework inspection + cached sidecar SHA-256.
pub fn macos_tun_capabilities_in_dir(sidecar_dir: &Path) -> TunnelCapabilities {
    match evaluate_macos_signing_probe(&probe_current_macos_bundle(sidecar_dir)) {
        MacOsSigningGateDecision::Unlocked { .. } => TunnelCapabilities {
            supports_tun: true,
            supports_mixed_port: true,
            signing_gate_reason: None,
        },
        MacOsSigningGateDecision::Locked { user_message, .. } => TunnelCapabilities {
            supports_tun: false,
            supports_mixed_port: true,
            signing_gate_reason: Some(user_message),
        },
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::tunnel::integrity::sha256_file_hex;

    fn valid_probe() -> MacOsSigningProbe {
        MacOsSigningProbe {
            app_bundle_path: Some(PathBuf::from("/Applications/Zastava.app")),
            in_applications: true,
            app_provision_profile_present: true,
            sysext_provision_profile_present: true,
            sysext_bundle_path: Some(PathBuf::from(
                "/Applications/Zastava.app/Contents/Library/SystemExtensions/io.zastava.desktop.packet-tunnel.systemextension",
            )),
            app_signature_valid: true,
            app_team_id: Some("TEAM123456".into()),
            app_has_sysext_install_entitlement: true,
            app_has_packet_tunnel_entitlement: true,
            sysext_signature_valid: true,
            sysext_team_id: Some("TEAM123456".into()),
            sysext_has_packet_tunnel_entitlement: true,
            ne_host_dylib_present: true,
            ne_host_dylib_signature_valid: true,
            ne_host_dylib_team_id: Some("TEAM123456".into()),
            sidecar_verified: true,
            ..Default::default()
        }
    }

    #[test]
    fn gate_decision_covers_all_fail_closed_and_unlocked_branches() {
        assert!(MACOS_SYSEXT_BUNDLE_ID.starts_with(&format!("{MACOS_APP_BUNDLE_ID}.")));
        assert_eq!(
            evaluate_macos_signing_probe(&valid_probe()),
            MacOsSigningGateDecision::Unlocked {
                team_id: "TEAM123456".into(),
                sysext_bundle_path: PathBuf::from(
                    "/Applications/Zastava.app/Contents/Library/SystemExtensions/io.zastava.desktop.packet-tunnel.systemextension"
                ),
            }
        );
        use MacOsGateBlockReason as R;
        type Case = (fn(&mut MacOsSigningProbe), MacOsGateBlockReason);
        let cases: [Case; 16] = [
            (|p| p.app_is_adhoc = true, R::SigningPending),
            (|p| p.app_signature_valid = false, R::SigningPending),
            (|p| p.app_team_id = Some("  ".into()), R::SigningPending),
            (|p| p.sysext_is_adhoc = true, R::SigningPending),
            (|p| p.in_applications = false, R::NotInApplications),
            (|p| p.sysext_bundle_path = None, R::SysextMissing),
            (|p| p.ne_host_dylib_present = false, R::NeHostDylibMissing),
            (
                |p| p.ne_host_dylib_signature_valid = false,
                R::SigningPending,
            ),
            (|p| p.ne_host_dylib_is_adhoc = true, R::SigningPending),
            (
                |p| p.ne_host_dylib_team_id = Some("OTHER99999".into()),
                R::TeamIdMismatch,
            ),
            (
                |p| p.sysext_team_id = Some("OTHER99999".into()),
                R::TeamIdMismatch,
            ),
            (
                |p| p.app_provision_profile_present = false,
                R::ProvisioningProfileMissing,
            ),
            (
                |p| p.sysext_provision_profile_present = false,
                R::ProvisioningProfileMissing,
            ),
            (
                |p| p.app_has_sysext_install_entitlement = false,
                R::EntitlementsMissing,
            ),
            (
                |p| p.sysext_has_packet_tunnel_entitlement = false,
                R::EntitlementsMissing,
            ),
            (
                |p| {
                    p.sidecar_verified = false;
                    p.sidecar_error = Some("bad sha".into());
                },
                R::SidecarIntegrity("bad sha".into()),
            ),
        ];
        for (mutate, expected) in cases {
            let mut p = valid_probe();
            mutate(&mut p);
            match evaluate_macos_signing_probe(&p) {
                MacOsSigningGateDecision::Locked {
                    reason,
                    user_message,
                } => {
                    assert_eq!(reason, expected);
                    assert!(!user_message.is_empty());
                }
                other => panic!("expected Locked({expected:?}), got {other:?}"),
            }
        }
    }

    #[test]
    fn resolve_sidecar_and_cached_sha256_verification() {
        let dir = tempfile::tempdir().unwrap();
        let (macos, resources) = (
            dir.path().join("Zastava.app/Contents/MacOS"),
            dir.path().join("Zastava.app/Contents/Resources"),
        );
        std::fs::create_dir_all(&macos).unwrap();
        std::fs::create_dir_all(&resources).unwrap();
        assert_eq!(resolve_macos_sidecar_path(&macos), macos.join("mihomo"));
        std::fs::write(resources.join("mihomo"), b"res-mihomo").unwrap();
        assert_eq!(resolve_macos_sidecar_path(&macos), resources.join("mihomo"));
        let sha = sha256_file_hex(&resources.join("mihomo")).unwrap();
        assert_eq!(
            verify_macos_sidecar_cached(&macos, Some(&sha)),
            (true, None)
        );
        assert!(!verify_macos_sidecar_cached(&macos, Some(&"0".repeat(64))).0);
        std::fs::write(macos.join("mihomo"), b"bin-mihomo").unwrap();
        assert_eq!(resolve_macos_sidecar_path(&macos), macos.join("mihomo"));
    }

    #[test]
    fn probe_current_macos_bundle_live_smoke_returns_signing_pending() {
        let dir = tempfile::tempdir().unwrap();
        match evaluate_macos_signing_probe(&probe_current_macos_bundle(dir.path())) {
            MacOsSigningGateDecision::Locked {
                reason: MacOsGateBlockReason::SigningPending,
                user_message,
            } => assert!(user_message.contains("Apple Developer ID")),
            other => {
                panic!("expected Locked(SigningPending) on unsigned test binary, got {other:?}")
            }
        }
        let caps = macos_tun_capabilities_in_dir(dir.path());
        assert!(!caps.supports_tun && caps.supports_mixed_port);
        assert!(
            caps.signing_gate_reason
                .as_deref()
                .is_some_and(|m| m.contains("Apple Developer ID"))
        );
    }
}
