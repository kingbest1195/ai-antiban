# Code Signing Policy

Free code signing provided by SignPath.io, certificate by SignPath Foundation.

This document describes the code signing, build provenance, verification, and uninstallation policies for **Zastava** ([`kingbest1195/ai-antiban`](https://github.com/kingbest1195/ai-antiban)), a free, MIT-licensed, non-commercial open-source desktop utility for macOS and Windows.

---

## 1. Team Roles & Approval Controls

| Role | Responsibility | Assigned Account(s) |
| :--- | :--- | :--- |
| **Authors / Committers** | Author source code changes and submit pull requests to the repository. | Repository contributors and maintainers |
| **Reviewers** | Review pull requests, verify test/build checks, and audit release tags prior to signing. | `@kingbest1195` |
| **Approvers** | Manually review and approve every individual SignPath signing request before a signature is issued. | `@kingbest1195` |

* **Mandatory 2FA:** The Approver GitHub account (`@kingbest1195`) is protected by mandatory Two-Factor Authentication (2FA).
* **Manual Approval:** Automated signing without human review is disabled; every SignPath signing request requires explicit manual approval by an Approver.

---

## 2. Build & Provenance

* **Exclusive CI Builds:** Official release artifacts are built exclusively via public **GitHub Actions** ([`.github/workflows/release.yml`](.github/workflows/release.yml)) from tagged commits on `main`. Local developer builds are never submitted for release signing.
* **SLSA Build Provenance:** Release builds generate cryptographic **GitHub Artifact Attestations** (`actions/attest-build-provenance`) linking every binary and installer directly to its source commit and CI workflow run.
* **Updater Signatures:** In-app update packages are additionally signed with **minisign** (`*.sig`) and verified against the pinned public key before installation.

---

## 3. Exact Signing Scope

* **Project-Built Artifacts Only:** Only binaries and installers compiled directly from source in this repository are submitted for code signing:
  * **Windows Authenticode** (`zastava.exe`, `*-setup.exe` NSIS installer, `*.msi` Windows Installer package)
  * **macOS Apple Developer ID & Notarization** (`Zastava.app`, `Zastava_universal.app.tar.gz`, `*_universal.dmg`)
* **Third-Party Components:** Any third-party upstream open-source components or DLLs bundled in future releases are verified against upstream SHA-256 checksums and are **never re-signed** via SignPath or other signing providers.

---

## 4. macOS Apple Developer ID & Notarization

When `APPLE_SIGNING_ENABLED=true` is configured in repository variables, [`.github/workflows/release.yml`](.github/workflows/release.yml) signs and notarizes the universal macOS artifacts:

* **Developer ID Signing:** The release job imports the `.p12` Developer ID Application certificate (`APPLE_CERTIFICATE` / `APPLE_CERTIFICATE_PASSWORD`, plus optional `APPLE_SIGNING_IDENTITY`) into an ephemeral CI keychain and overrides the local ad-hoc `"signingIdentity": "-"` at CI build time via a temporary `--config` overlay (`$RUNNER_TEMP/tauri-macos-sign.json`), leaving `src-tauri/tauri.conf.json` unchanged for local unsigned builds.
* **Notarization:** Submitted to Apple Notary Service using an App Store Connect API Key (`APPLE_API_KEY`, `APPLE_API_ISSUER`, `APPLE_API_KEY_CONTENT` materialized ephemerally as `AuthKey_<ID>.p8` with `chmod 600` and removed in `always()` cleanup) or fallback Apple ID app-specific credentials (`APPLE_ID`, `APPLE_PASSWORD`, `APPLE_TEAM_ID`).
* **Post-Build CI Verification:** Every signed macOS release build is verified on the CI runner before upload:
  * `codesign --verify --deep --strict --verbose=2 <Zastava.app>`
  * `spctl --assess --type execute --verbose=4 <Zastava.app>`
  * `xcrun stapler validate <Zastava_<version>_universal.dmg>`

---

## 5. Alternative Windows Cloud HSM Providers

While the SignPath Foundation OSS policy (Section 1) remains active and unchanged for OSS signing requests, the release pipeline also supports switching the Windows Authenticode provider via the repository variable `WINDOWS_SIGNING_PROVIDER` (`signpath` | `azure` | `esigner` | `none`; if unset, falls back to `signpath` when `SIGNPATH_ENABLED=true`):

| Provider | Configuration (`WINDOWS_SIGNING_PROVIDER`) | Authentication & Key Custody | Required Secrets / Variables |
| :--- | :--- | :--- | :--- |
| **SignPath.io Foundation OSS** | `signpath` (or legacy `SIGNPATH_ENABLED=true`) | Human Approver review + mandatory 2FA; HSM-backed OSS certificate | `SIGNPATH_API_TOKEN`, `SIGNPATH_ORGANIZATION_ID`, `SIGNPATH_PROJECT_SLUG`, `SIGNPATH_SIGNING_POLICY_SLUG` |
| **Microsoft Azure Artifact Signing** | `azure` | GitHub Actions OIDC (`id-token: write` via `azure/login@v2`) + Cloud HSM (`azure/artifact-signing-action@v2`, SHA-256 + RFC 3161 Microsoft TSA) | `AZURE_CLIENT_ID`, `AZURE_TENANT_ID`, `AZURE_SUBSCRIPTION_ID`, `AZURE_SIGNING_ENDPOINT`, `AZURE_SIGNING_ACCOUNT_NAME`, `AZURE_SIGNING_CERT_PROFILE` |
| **SSL.com eSigner** | `esigner` | Cloud HSM with OAuth + automated TOTP (`sslcom/esigner-codesign@develop`) | `ESIGNER_USERNAME`, `ESIGNER_PASSWORD`, `ESIGNER_CREDENTIAL_ID`, `ESIGNER_TOTP_SECRET` |

Regardless of the active Windows provider, the pipeline signs `zastava.exe` prior to bundling (`--no-binary-patching`), verifies Authenticode validity before and after bundling, signs all NSIS/MSI installers, re-signs **minisign** (`.sig`) updater payloads after Authenticode signing, and validates `Get-AuthenticodeSignature` (`Status == Valid`) before publishing.

---

## 6. Signature & Provenance Verification

On **Windows**, verify the Authenticode signature of any downloaded binary or installer using PowerShell:

```powershell
Get-AuthenticodeSignature "Zastava_4.3.0_x64-setup.exe" | Format-List Status, SignerCertificate, TimeStamperCertificate
```

A valid signed artifact reports `Status : Valid`.

On **macOS**, verify the Developer ID signature, Gatekeeper assessment, and stapled notarization ticket:

```bash
codesign --verify --deep --strict --verbose=2 "/Applications/Zastava.app"
spctl --assess --type execute --verbose=4 "/Applications/Zastava.app"
xcrun stapler validate "Zastava_4.3.0_universal.dmg"
```

You can also verify the GitHub SLSA Build Provenance attestation using the GitHub CLI:

```bash
gh attestation verify "Zastava_4.3.0_x64-setup.exe" --repo kingbest1195/ai-antiban
```

---

## 7. Uninstallation

Zastava provides standard OS uninstallation and restores any system network/proxy settings it managed upon clean exit:

* **Windows:**
  1. Quit Zastava from the system tray so it automatically reverts any active system proxy configuration recorded in its ownership journal.
  2. Open **Windows Settings → Apps → Installed apps** (or **Control Panel → Programs → Add or Remove Programs**), select **Zastava**, and click **Uninstall**.
  3. *(Optional)* Remove remaining local configuration files in `%APPDATA%\io.zastava.desktop\`.
* **macOS:**
  1. Quit Zastava from the menu bar/tray so it automatically restores OS proxy settings.
  2. Move `/Applications/Zastava.app` to the Trash (or run `brew uninstall --cask zastava` if installed via Homebrew).
  3. *(Optional)* Remove remaining local configuration files in `~/Library/Application Support/io.zastava.desktop/`.

---

## 8. Privacy & Security

Zastava operates with **zero author telemetry**, zero analytics SDKs, and zero TLS/HTTPS interception (Zero-MITM). Network traffic is routed strictly to user-configured destinations and explicitly documented endpoints.

* See [Privacy Policy](./PRIVACY.md) for the complete inventory of local storage and outbound network requests.
* See [Security Policy](./SECURITY.md) for the threat model and vulnerability disclosure process.
* Licensed under the [MIT License](./LICENSE).
