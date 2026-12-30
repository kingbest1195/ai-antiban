use serde_json::Value;

const RELEASE_WORKFLOW: &str = include_str!("../../.github/workflows/release.yml");
const SCOOP_TEMPLATE: &str = include_str!("../../packaging/scoop/zastava.json");
const HOMEBREW_CASK_TEMPLATE: &str = include_str!("../../packaging/homebrew/zastava.rb");

fn normalized_workflow() -> String {
    RELEASE_WORKFLOW.replace("\r\n", "\n")
}

#[test]
fn release_workflow_packages_windows_portable_zip_after_signing() {
    let workflow = normalized_workflow();
    let signpath_installers_pos = workflow
        .find("Sign Windows installers via SignPath.io OSS")
        .expect("SignPath installers step missing");
    let resign_pos = workflow
        .find("Re-sign minisign & refresh Windows draft assets after signing")
        .expect("Re-sign minisign step missing");
    let portable_pos = workflow
        .find("Package Windows portable archive & compute SHA-256")
        .expect("Windows portable zip packaging step missing");
    let upload_pos = workflow
        .find("Upload Windows portable archive to GitHub Release")
        .expect("Windows portable zip upload step missing");
    let attest_win_pos = workflow
        .find("Attest build provenance (Windows)")
        .expect("Windows provenance attestation step missing");

    assert!(signpath_installers_pos < resign_pos);
    assert!(
        resign_pos < portable_pos,
        "portable .zip must be packaged AFTER SignPath signing & installer refresh"
    );
    assert!(portable_pos < upload_pos);
    assert!(upload_pos < attest_win_pos);

    assert!(workflow.contains("Zastava_${ver}_windows-x64-portable.zip"));
    assert!(workflow.contains("Get-FileHash -Path $zipPath -Algorithm SHA256"));
    assert!(workflow.contains("Get-AuthenticodeSignature $exePath"));
    assert!(workflow.contains("windows-portable/*.zip"));
    assert!(workflow.contains(".ci-tunnel-resources"));
    assert!(
        workflow.contains(
            "THIRD_PARTY_LICENSES\\mihomo-GPLv3.txt (https://github.com/MetaCubeX/mihomo)"
        )
    );
}

#[test]
fn release_workflow_keeps_latest_json_pointing_windows_to_nsis_exe() {
    let workflow = normalized_workflow();
    assert!(workflow.contains("\"windows-x86_64\": exeEntry"));
    assert!(workflow.contains("\"windows-x86_64-nsis\": exeEntry"));
    assert!(workflow.contains("\"windows-x86_64-msi\": msiEntry"));
    assert!(!workflow.contains("windows-x64-portable.zip\",\n"));
}

#[test]
fn release_workflow_has_guarded_post_publish_distribution_jobs() {
    let workflow = normalized_workflow();
    for (idx, line) in workflow.lines().enumerate() {
        let trimmed = line.trim_start();
        if trimmed.starts_with("if:") || trimmed.starts_with("- if:") {
            assert!(
                !trimmed.contains("secrets."),
                "GitHub Actions forbids `secrets.*` in `if:` expressions (line {}): {}",
                idx + 1,
                trimmed
            );
        }
    }

    let publish_pos = workflow
        .find("\n  publish:\n")
        .expect("publish job missing");
    let post_publish = &workflow[publish_pos..];

    let scoop_pos = post_publish
        .find("\n  distribute-scoop:\n")
        .expect("distribute-scoop job missing");
    let winget_pos = post_publish
        .find("\n  distribute-winget:\n")
        .expect("distribute-winget job missing");
    let homebrew_pos = post_publish
        .find("\n  distribute-homebrew:\n")
        .expect("distribute-homebrew job missing");
    assert!(scoop_pos < winget_pos && winget_pos < homebrew_pos);

    let scoop_job = &post_publish[scoop_pos..winget_pos];
    let winget_job = &post_publish[winget_pos..homebrew_pos];
    let homebrew_job = &post_publish[homebrew_pos..];

    // Scoop (kingbest1195/scoop-zastava)
    assert!(scoop_job.contains("needs: publish"));
    assert!(scoop_job.contains("kingbest1195/scoop-zastava"));
    assert!(scoop_job.contains("id: gate"));
    assert!(scoop_job.contains("TOKEN: ${{ secrets.SCOOP_TAP_TOKEN }}"));
    assert!(scoop_job.contains("steps.gate.outputs.enabled == 'true'"));
    assert!(scoop_job.contains("packaging/scoop/zastava.json"));

    // Winget (microsoft/winget-pkgs via vedantmgoyal9/winget-releaser)
    assert!(winget_job.contains("needs: publish"));
    assert!(winget_job.contains("vedantmgoyal9/winget-releaser"));
    assert!(winget_job.contains("id: gate"));
    assert!(winget_job.contains("TOKEN: ${{ secrets.WINGET_TOKEN }}"));
    assert!(winget_job.contains("ENABLED: ${{ vars.ENABLE_WINGET_PUBLISH }}"));
    assert!(winget_job.contains("steps.gate.outputs.enabled == 'true'"));

    // Homebrew (kingbest1195/homebrew-zastava; official Homebrew/homebrew-cask follows Goal #1 notarization)
    assert!(homebrew_job.contains("needs: publish"));
    assert!(homebrew_job.contains("kingbest1195/homebrew-zastava"));
    assert!(homebrew_job.contains("id: gate"));
    assert!(homebrew_job.contains("TOKEN: ${{ secrets.HOMEBREW_TAP_TOKEN }}"));
    assert!(homebrew_job.contains("steps.gate.outputs.enabled == 'true'"));
    assert!(homebrew_job.contains("Casks/zastava.rb"));
    assert!(post_publish.contains("Homebrew/homebrew-cask"));
    assert!(post_publish.contains("notarization"));

    // Stable tags only (no -rc prereleases)
    assert!(scoop_job.contains("!contains(github.ref_name, '-')"));
    assert!(winget_job.contains("!contains(github.ref_name, '-')"));
    assert!(homebrew_job.contains("!contains(github.ref_name, '-')"));
}

#[test]
fn packaging_templates_have_required_fields() {
    let scoop: Value = serde_json::from_str(SCOOP_TEMPLATE)
        .expect("packaging/scoop/zastava.json must be valid JSON");
    assert_eq!(scoop["bin"].as_str(), Some("zastava.exe"));
    assert!(scoop.get("version").and_then(Value::as_str).is_some());
    assert!(scoop.get("persist").is_some());
    assert!(
        scoop["checkver"]["github"]
            .as_str()
            .is_some_and(|s| s.contains("kingbest1195/ai-antiban"))
    );
    let scoop_url = scoop["architecture"]["64bit"]["url"]
        .as_str()
        .expect("scoop 64bit url missing");
    assert!(scoop_url.ends_with("_windows-x64-portable.zip"));
    assert!(scoop["architecture"]["64bit"]["hash"].as_str().is_some());
    let autoupdate_url = scoop["autoupdate"]["architecture"]["64bit"]["url"]
        .as_str()
        .expect("scoop autoupdate url missing");
    assert!(
        autoupdate_url.contains("$version")
            && autoupdate_url.ends_with("_windows-x64-portable.zip")
    );

    assert!(HOMEBREW_CASK_TEMPLATE.contains("cask \"zastava\" do"));
    assert!(HOMEBREW_CASK_TEMPLATE.contains("Zastava_#{version}_universal.dmg"));
    assert!(HOMEBREW_CASK_TEMPLATE.contains("app \"Zastava.app\""));
    assert!(HOMEBREW_CASK_TEMPLATE.contains("Homebrew/homebrew-cask"));
    assert!(HOMEBREW_CASK_TEMPLATE.contains("Stage 3 notarized DMG"));
}

#[test]
fn release_workflow_prepares_macos_sidecar_and_inside_out_sysext_signing() {
    let workflow = normalized_workflow();
    let prep_sign_pos = workflow
        .find("Prepare macOS Apple signing & notarization")
        .expect("Prepare macOS Apple signing step missing");
    let fetch_macos_pos = workflow
        .find("Prepare macOS tunnel sidecar dependencies")
        .expect("Prepare macOS tunnel sidecar step missing");
    let tauri_build_pos = workflow
        .find("Build Tauri release artifacts")
        .expect("Build Tauri release artifacts step missing");
    let pre_sha_pos = workflow
        .find("Verify bundled mihomo SHA-256 on macOS (pre-signing)")
        .expect("Pre-signing mihomo SHA-256 check missing");
    let inside_out_pos = workflow
        .find("Embed System Extension & inside-out sign macOS")
        .expect("Embed System Extension & inside-out signing step missing");
    let notarize_pos = workflow
        .find("Notarize, staple & upload macOS release assets")
        .expect("Notarize, staple & upload macOS release assets step missing");
    let verify_macos_pos = workflow
        .find("Verify macOS code signature, Gatekeeper & stapled notarization")
        .expect("macOS signature verification step missing");
    let cleanup_macos_pos = workflow
        .find("Cleanup temporary macOS signing & tunnel files")
        .expect("macOS cleanup step missing");

    assert!(prep_sign_pos < fetch_macos_pos);
    assert!(fetch_macos_pos < tauri_build_pos);
    assert!(tauri_build_pos < pre_sha_pos);
    assert!(pre_sha_pos < inside_out_pos);
    assert!(inside_out_pos < notarize_pos);
    assert!(notarize_pos < verify_macos_pos);
    assert!(verify_macos_pos < cleanup_macos_pos);

    let prep_step = &workflow[prep_sign_pos..fetch_macos_pos];
    assert!(prep_step.contains("ZASTAVA_APPLE_SIGNING_IDENTITY"));
    assert!(prep_step.contains("ZASTAVA_APPLE_TEAM_ID"));
    assert!(prep_step.contains("openssl x509 -noout -subject"));
    assert!(!prep_step.contains("append_env \"APPLE_SIGNING_IDENTITY\""));

    let fetch_step = &workflow[fetch_macos_pos..tauri_build_pos];
    assert!(fetch_step.contains("scripts/fetch-macos-tunnel-deps.mjs"));
    assert!(fetch_step.contains("--arch universal"));
    assert!(fetch_step.contains(".ci-macos-tunnel-resources"));
    assert!(fetch_step.contains("THIRD_PARTY_LICENSES/mihomo-GPLv3.txt"));
    assert!(fetch_step.contains("ZASTAVA_APPLE_SIGNING_IDENTITY"));

    let inside_out_step = &workflow[inside_out_pos..notarize_pos];
    assert!(inside_out_step.contains("scripts/build-macos-sysext.sh"));
    assert!(inside_out_step.contains("ZASTAVA_APPLE_SIGNING_IDENTITY"));
    assert!(inside_out_step.contains("io.zastava.desktop.packet-tunnel.systemextension"));
    assert!(inside_out_step.contains("Contents/Frameworks/libzastava_ne_host.dylib"));
    assert!(inside_out_step.contains("[ ! -e \"$app_path/Contents/MacOS/zastava-ne-host\" ]"));
    assert!(!inside_out_step.contains("[ -x \"$app_path/Contents/MacOS/zastava-ne-host\" ]"));
    assert!(!inside_out_step.contains(
        "codesign --verify --strict --verbose=2 \"$app_path/Contents/MacOS/zastava-ne-host\""
    ));
    assert!(inside_out_step.contains("APPLE_PROVISIONING_PROFILE_APP_B64"));
    assert!(inside_out_step.contains("APPLE_PROVISIONING_PROFILE_SYSEXT_B64"));
    assert!(inside_out_step.contains("::warning::APPLE_PROVISIONING_PROFILE_APP_B64"));
    assert!(inside_out_step.contains("::warning::APPLE_PROVISIONING_PROFILE_SYSEXT_B64"));
    assert!(inside_out_step.contains("ZastavaApp.entitlements"));
    assert!(inside_out_step.contains("ZASTAVA_APPLE_TEAM_ID"));
    assert!(inside_out_step.contains("com.apple.application-identifier"));
    assert!(inside_out_step.contains("com.apple.developer.team-identifier"));
    assert!(inside_out_step.contains("${ZASTAVA_APPLE_TEAM_ID}.io.zastava.desktop"));
    assert!(inside_out_step.contains("codesign -d --entitlements - \"$app_path\""));
    assert!(inside_out_step.contains("shasum -a 256 \"$app_path/Contents/Resources/mihomo\""));
    assert!(inside_out_step.contains("ZASTAVA_MIHOMO_SHA256"));
    assert!(
        !inside_out_step.contains("codesign --force --options runtime --timestamp --deep"),
        "inside-out signing must NEVER pass --deep (would overwrite mihomo and break ZASTAVA_MIHOMO_SHA256)"
    );

    let notarize_step = &workflow[notarize_pos..verify_macos_pos];
    assert!(notarize_step.contains("timeout-minutes: 45"));
    assert!(notarize_step.contains("run_with_timeout()"));
    assert!(notarize_step.contains("submit_timeout_sec="));
    assert!(notarize_step.contains("info_timeout_sec="));
    assert!(notarize_step.contains("max_submit_attempts=3"));
    assert!(notarize_step.contains("Zastava_universal.app.tar.gz"));
    assert!(
        notarize_step.contains("run_with_timeout \"$submit_timeout_sec\" xcrun notarytool submit")
    );
    assert!(notarize_step.contains("run_with_timeout \"$info_timeout_sec\" xcrun notarytool info"));
    assert!(notarize_step.contains("run_with_timeout \"$info_timeout_sec\" xcrun notarytool log"));
    assert!(notarize_step.contains("xcrun stapler staple"));

    let cleanup_step = &workflow[cleanup_macos_pos..];
    assert!(cleanup_step.contains(".ci-macos-tunnel-resources"));
}

#[test]
fn macos_sysext_manifest_and_entitlements_match_sandbox_and_ipc_contract() {
    let plist = include_str!("../macos/ZastavaPacketTunnel/Info.plist").replace("\r\n", "\n");
    let sysext_ent = include_str!("../macos/ZastavaPacketTunnel/ZastavaPacketTunnel.entitlements")
        .replace("\r\n", "\n");
    let app_ent =
        include_str!("../macos/ZastavaPacketTunnel/ZastavaApp.entitlements").replace("\r\n", "\n");
    let swift = include_str!("../macos/ZastavaPacketTunnel/PacketTunnelProvider.swift")
        .replace("\r\n", "\n");
    let ne_host_swift = include_str!("../macos/ZastavaNeHost/main.swift").replace("\r\n", "\n");
    let info_plist = include_str!("../Info.plist").replace("\r\n", "\n");
    let build_sysext_sh = include_str!("../../scripts/build-macos-sysext.sh").replace("\r\n", "\n");

    assert!(plist.contains("io.zastava.desktop.packet-tunnel"));
    assert!(plist.contains("<string>SYSX</string>"));
    assert!(plist.contains("<key>NetworkExtension</key>"));
    assert!(plist.contains("<key>NEProviderClasses</key>"));
    assert!(plist.contains("com.apple.networkextension.packet-tunnel"));
    assert!(plist.contains("$(PRODUCT_MODULE_NAME).PacketTunnelProvider"));
    assert!(plist.contains("NSSystemExtensionUsageDescription"));
    assert!(!plist.contains("NEMachServiceName"));
    assert!(!plist.contains("NSExtensionPointIdentifier"));
    assert!(!plist.contains("NSExtensionPrincipalClass"));
    assert!(!plist.contains("dev.zastava.app.packet-tunnel"));

    assert!(sysext_ent.contains("<key>com.apple.security.app-sandbox</key>\n\t<true/>"));
    assert!(sysext_ent.contains("<key>com.apple.security.network.client</key>\n\t<true/>"));
    assert!(sysext_ent.contains("<key>com.apple.security.network.server</key>\n\t<true/>"));
    assert!(sysext_ent.contains("packet-tunnel-provider-systemextension"));
    assert!(!sysext_ent.contains("com.apple.application-identifier"));
    assert!(!sysext_ent.contains("com.apple.developer.team-identifier"));
    assert!(!app_ent.contains("com.apple.security.app-sandbox"));
    assert!(app_ent.contains("com.apple.developer.system-extension.install"));
    assert!(app_ent.contains("packet-tunnel-provider-systemextension"));

    assert!(swift.contains("NEPacketTunnelNetworkSettings(tunnelRemoteAddress: \"198.19.0.2\")"));
    assert!(!swift.contains("NEPacketTunnelNetworkSettings(tunnelRemoteAddress: \"127.0.0.1\")"));
    assert!(swift.contains("NEProxySettings"));
    assert!(swift.contains("198.18.0.1"));
    assert!(swift.contains("198.19.0.1"));
    assert!(swift.contains("198.19.0.2"));
    assert!(swift.contains("handleAppMessage"));
    assert!(swift.contains("startTunnel"));
    assert!(swift.contains("zastava_tun_start"));
    assert!(swift.contains("zastava_tun_push_packet"));
    assert!(swift.contains("zastava_tun_stop"));
    assert!(swift.contains("usesL3Tun"));
    assert!(swift.contains("tunnelMode == \"full_vpn_except_ru\" && dnsPort > 0"));
    assert!(swift.contains("if config.usesL3Tun {"));
    assert!(swift.contains("NEIPv4Route.default()"));
    assert!(swift.contains("ipv4.excludedRoutes = excludedV4"));
    assert!(swift.contains("isLoopbackIPv4(route.destinationAddress)"));
    assert!(swift.contains("isLoopbackIPv6(route.destinationAddress)"));
    assert!(swift.contains("isFakeIPv4(route.destinationAddress)"));
    assert!(swift.contains("0xFFFE_0000"));
    assert!(swift.contains("0xC612_0000"));
    assert!(swift.contains("import os"));
    assert!(swift.contains(
        "os.Logger(subsystem: \"io.zastava.desktop.packet-tunnel\", category: \"tunnel\")"
    ));
    assert!(swift.contains("privacy: .public"));
    assert!(
        !swift.contains("NSLog("),
        "PacketTunnelProvider.swift must use os.Logger instead of NSLog"
    );

    let mandatory_v4_start = swift
        .find("private static let mandatoryExcludedCidrs")
        .expect("mandatoryExcludedCidrs missing");
    let mandatory_v6_start = swift
        .find("private static let mandatoryExcludedV6Cidrs")
        .expect("mandatoryExcludedV6Cidrs missing");
    let full_vpn_exc_start = swift
        .find("private static let fullVpnExceptionList")
        .expect("fullVpnExceptionList missing");
    let smart_ai_start = swift
        .find("private static let smartAiMatchDomains")
        .expect("smartAiMatchDomains missing");

    let mandatory_v4 = &swift[mandatory_v4_start..mandatory_v6_start];
    let mandatory_v6 = &swift[mandatory_v6_start..full_vpn_exc_start];
    let full_vpn_exc = &swift[full_vpn_exc_start..smart_ai_start];

    assert!(
        !mandatory_v4.contains("127.0.0.0/8"),
        "mandatoryExcludedCidrs must not contain loopback 127.0.0.0/8"
    );
    assert!(mandatory_v4.contains("10.0.0.0/8"));
    assert!(mandatory_v4.contains("172.16.0.0/12"));
    assert!(mandatory_v4.contains("192.168.0.0/16"));
    assert!(mandatory_v4.contains("169.254.0.0/16"));
    assert!(swift.contains("NEIPv6Settings"));
    assert!(swift.contains("fd00:198:19::1"));
    assert!(swift.contains("NEIPv6Route.default()"));
    assert!(swift.contains("ipv6.excludedRoutes = buildExcludedV6Routes"));
    assert!(
        !mandatory_v6.contains("::1/128"),
        "mandatoryExcludedV6Cidrs must not contain loopback ::1/128"
    );
    assert!(mandatory_v6.contains("fe80::/10"));
    assert!(mandatory_v6.contains("fc00::/7"));
    assert!(full_vpn_exc.contains("\"127.0.0.0/8\""));
    assert!(full_vpn_exc.contains("\"127.0.0.1\""));
    assert!(full_vpn_exc.contains("\"::1\""));
    assert!(!swift.contains("ne-control.sock"));
    assert!(!swift.contains("homeDirectoryForCurrentUser"));

    assert!(ne_host_swift.contains("OSSystemExtensionManager"));
    assert!(ne_host_swift.contains("NETunnelProviderManager"));
    assert!(ne_host_swift.contains("sendProviderMessage"));
    assert!(ne_host_swift.contains("proto.serverAddress = \"198.19.0.2\""));
    assert!(!ne_host_swift.contains("proto.serverAddress = \"127.0.0.1\""));
    assert!(ne_host_swift.contains("existingProto?.providerBundleIdentifier != kSysextBundleID"));
    assert!(ne_host_swift.contains("existingProto?.serverAddress != \"198.19.0.2\""));
    assert!(ne_host_swift.contains("existingProto?.excludeLocalNetworks != true"));
    assert!(ne_host_swift.contains("existingProto?.excludeAPNs == true"));
    assert!(ne_host_swift.contains("manager.localizedDescription != kTunnelDescription"));
    assert!(ne_host_swift.contains("!manager.isEnabled"));
    assert!(ne_host_swift.contains("if !needsSave {"));
    assert!(ne_host_swift.contains("import os"));
    assert!(
        ne_host_swift
            .contains("os.Logger(subsystem: \"io.zastava.desktop.ne-host\", category: \"host\")")
    );
    assert!(ne_host_swift.contains("privacy: .public"));
    assert!(
        !ne_host_swift.contains("NSLog("),
        "ZastavaNeHost/main.swift must use os.Logger instead of NSLog"
    );
    assert!(!ne_host_swift.contains("catch {}"));
    assert!(ne_host_swift.contains("io.zastava.desktop.packet-tunnel"));
    assert!(ne_host_swift.contains("zastava_ne_request_json"));
    assert!(ne_host_swift.contains("zastava_ne_free_string"));
    assert!(ne_host_swift.contains("NSLock"));
    assert!(!ne_host_swift.contains("dispatchMain()"));
    assert!(!ne_host_swift.contains("exit(0)"));

    assert!(info_plist.contains("NSSystemExtensionUsageDescription"));
    assert!(build_sysext_sh.contains("Contents/Frameworks/libzastava_ne_host.dylib"));
    assert!(build_sysext_sh.contains("@rpath/libzastava_ne_host.dylib"));
    assert!(build_sysext_sh.contains("com.apple.application-identifier"));
    assert!(build_sysext_sh.contains("com.apple.developer.team-identifier"));
    assert!(!build_sysext_sh.contains("NEMachServiceName"));
    assert!(
        !build_sysext_sh
            .contains("cp -f \"$HOST_BIN\" \"$APP_BUNDLE/Contents/MacOS/zastava-ne-host\"")
    );
}

#[test]
fn release_workflow_signs_windows_mihomo_before_tauri_build_on_azure() {
    let workflow = normalized_workflow();
    let prep_win_pos = workflow
        .find("Prepare Windows tunnel sidecar dependencies")
        .expect("Prepare Windows tunnel sidecar step missing");
    let azure_login_pos = workflow
        .find("Azure Login (OIDC)")
        .expect("Azure Login (OIDC) step missing");
    let sign_mihomo_pos = workflow
        .find("Sign Windows sidecar (mihomo.exe) via Azure Artifact Signing")
        .expect("Sign Windows mihomo.exe step missing");
    let verify_mihomo_pos = workflow
        .find("Verify signed Windows mihomo.exe & update ZASTAVA_MIHOMO_SHA256")
        .expect("Verify signed Windows mihomo.exe step missing");
    let build_exe_pos = workflow
        .find("Build Windows binary before signing (--no-bundle)")
        .expect("Build Windows binary before signing step missing");

    assert!(prep_win_pos < azure_login_pos);
    assert!(azure_login_pos < sign_mihomo_pos);
    assert!(sign_mihomo_pos < verify_mihomo_pos);
    assert!(verify_mihomo_pos < build_exe_pos);
}
