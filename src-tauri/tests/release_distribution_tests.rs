use serde_json::Value;

const RELEASE_WORKFLOW: &str = include_str!("../../.github/workflows/release.yml");
const SCOOP_TEMPLATE: &str = include_str!("../../packaging/scoop/zastava.json");
const HOMEBREW_CASK_TEMPLATE: &str = include_str!("../../packaging/homebrew/zastava.rb");

#[test]
fn release_workflow_packages_windows_portable_zip_after_signing() {
    let signpath_installers_pos = RELEASE_WORKFLOW
        .find("Sign Windows installers via SignPath.io OSS")
        .expect("SignPath installers step missing");
    let resign_pos = RELEASE_WORKFLOW
        .find("Re-sign minisign & refresh Windows draft assets after SignPath")
        .expect("Re-sign minisign step missing");
    let portable_pos = RELEASE_WORKFLOW
        .find("Package Windows portable archive & compute SHA-256")
        .expect("Windows portable zip packaging step missing");
    let upload_pos = RELEASE_WORKFLOW
        .find("Upload Windows portable archive to GitHub Release")
        .expect("Windows portable zip upload step missing");
    let attest_win_pos = RELEASE_WORKFLOW
        .find("Attest build provenance (Windows)")
        .expect("Windows provenance attestation step missing");

    assert!(signpath_installers_pos < resign_pos);
    assert!(
        resign_pos < portable_pos,
        "portable .zip must be packaged AFTER SignPath signing & installer refresh"
    );
    assert!(portable_pos < upload_pos);
    assert!(upload_pos < attest_win_pos);

    assert!(RELEASE_WORKFLOW.contains("Zastava_${ver}_windows-x64-portable.zip"));
    assert!(RELEASE_WORKFLOW.contains("Get-FileHash -Path $zipPath -Algorithm SHA256"));
    assert!(RELEASE_WORKFLOW.contains("Get-AuthenticodeSignature $exePath"));
    assert!(RELEASE_WORKFLOW.contains("windows-portable/*.zip"));
}

#[test]
fn release_workflow_keeps_latest_json_pointing_windows_to_nsis_exe() {
    assert!(RELEASE_WORKFLOW.contains("\"windows-x86_64\": exeEntry"));
    assert!(RELEASE_WORKFLOW.contains("\"windows-x86_64-nsis\": exeEntry"));
    assert!(RELEASE_WORKFLOW.contains("\"windows-x86_64-msi\": msiEntry"));
    assert!(!RELEASE_WORKFLOW.contains("windows-x64-portable.zip\",\n"));
}

#[test]
fn release_workflow_has_guarded_post_publish_distribution_jobs() {
    let publish_pos = RELEASE_WORKFLOW
        .find("\n  publish:\n")
        .expect("publish job missing");
    let post_publish = &RELEASE_WORKFLOW[publish_pos..];

    // Scoop (kingbest1195/scoop-zastava)
    assert!(post_publish.contains("distribute-scoop:"));
    assert!(post_publish.contains("needs: publish"));
    assert!(post_publish.contains("kingbest1195/scoop-zastava"));
    assert!(post_publish.contains("secrets.SCOOP_TAP_TOKEN != ''"));
    assert!(post_publish.contains("packaging/scoop/zastava.json"));

    // Winget (microsoft/winget-pkgs via vedantmgoyal9/winget-releaser)
    assert!(post_publish.contains("distribute-winget:"));
    assert!(post_publish.contains("vedantmgoyal9/winget-releaser"));
    assert!(post_publish.contains("secrets.WINGET_TOKEN != ''"));
    assert!(post_publish.contains("vars.ENABLE_WINGET_PUBLISH"));

    // Homebrew (kingbest1195/homebrew-zastava; official Homebrew/homebrew-cask follows Goal #1 notarization)
    assert!(post_publish.contains("distribute-homebrew:"));
    assert!(post_publish.contains("kingbest1195/homebrew-zastava"));
    assert!(post_publish.contains("secrets.HOMEBREW_TAP_TOKEN != ''"));
    assert!(post_publish.contains("Casks/zastava.rb"));
    assert!(post_publish.contains("Homebrew/homebrew-cask"));
    assert!(post_publish.contains("notarization"));

    // Stable tags only (no -rc prereleases)
    assert!(post_publish.contains("!contains(github.ref_name, '-')"));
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
}
