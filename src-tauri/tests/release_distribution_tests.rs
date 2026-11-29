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
        .find("Re-sign minisign & refresh Windows draft assets after SignPath")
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
}
