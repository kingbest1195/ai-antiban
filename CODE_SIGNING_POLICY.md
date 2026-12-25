# Code Signing Policy

This document describes the code signing, build provenance, verification, and uninstallation policies for **Zastava** ([`kingbest1195/ai-antiban`](https://github.com/kingbest1195/ai-antiban)), a free, MIT-licensed, non-commercial open-source desktop utility for macOS and Windows (with an isolated GPLv3 `mihomo` sidecar).

Windows releases use **Microsoft Azure Artifact Signing** (with SignPath Foundation OSS and SSL.com eSigner supported in CI), and macOS releases use **Apple Developer ID Application** signing and **Apple Notarization**.

---

## 1. Team Roles & Approval Controls

| Role | Responsibility | Assigned Account(s) |
| :--- | :--- | :--- |
| **Authors / Committers** | Author source code changes and submit pull requests to the repository. | Repository contributors and maintainers |
| **Reviewers** | Review pull requests, verify test/build checks, and audit release tags prior to signing. | `@kingbest1195` |
| **Approvers** | Protect release tags, secrets, and (when using SignPath) manually approve every individual signing request before a signature is issued. | `@kingbest1195` |

* **Mandatory 2FA:** The Approver GitHub account (`@kingbest1195`) is protected by mandatory Two-Factor Authentication (2FA).
* **Tag-Gated Release Signing:** Release signing credentials are bound to the public [`.github/workflows/release.yml`](.github/workflows/release.yml) pipeline. When `WINDOWS_SIGNING_PROVIDER=signpath` is active, automated signing without human review is disabled and every SignPath request requires explicit manual approval.

---

## 2. Build & Provenance

* **Exclusive CI Builds:** Official release artifacts are built exclusively via public **GitHub Actions** ([`.github/workflows/release.yml`](.github/workflows/release.yml)) from tagged commits on `main`. Local developer builds are never submitted for release signing.
* **SLSA Build Provenance:** Release builds generate cryptographic **GitHub Artifact Attestations** (`actions/attest-build-provenance`) linking every binary and installer directly to its source commit and CI workflow run.
* **Updater Signatures:** In-app update packages are additionally signed with **minisign** (`*.sig`) after OS Authenticode / Apple signing and verified against the pinned public key before installation.

---

## 3. Exact Signing Scope

* **First-Party & Bundled Sidecar Signing Scope:**
  * **Windows Authenticode** (`zastava.exe`, bundled `mihomo.exe` sidecar when `WINDOWS_SIGNING_PROVIDER=azure`, `*-setup.exe` NSIS installer, `*.msi` Windows Installer package)
  * **macOS Apple Developer ID & Notarization** (`Zastava.app`, embedded `io.zastava.desktop.packet-tunnel.systemextension`, `libzastava_ne_host.dylib`, bundled `mihomo` sidecar, `Zastava_universal.app.tar.gz`, `*_universal.dmg`)
* **SHA-256 Integrity & Upstream WHQL Drivers:**
  * On **Windows**, the upstream `wintun.dll` driver retains its original **WHQL Authenticode signature** (`Get-AuthenticodeSignature` validated as `Valid` in CI without modification) and is pinned by SHA-256 at runtime; when `mihomo.exe` is signed via Azure Artifact Signing, `ZASTAVA_MIHOMO_SHA256` is recomputed post-signing and embedded into `zastava.exe`.
  * On **macOS**, `mihomo` is signed with the release Developer ID before bundling so `ZASTAVA_MIHOMO_SHA256` matches the final binary, and inside-out signing of `Zastava.app` intentionally omits `--deep` so `Contents/Resources/mihomo` preserves its exact SHA-256 digest.

---

## 4. macOS Apple Developer ID & Notarization

When `APPLE_SIGNING_ENABLED=true` is configured in repository variables, [`.github/workflows/release.yml`](.github/workflows/release.yml) signs and notarizes the universal macOS artifacts:

* **Developer ID Signing (Inside-Out):** The release job imports the `.p12` Developer ID Application certificate (`APPLE_CERTIFICATE` / `APPLE_CERTIFICATE_PASSWORD`, plus optional `APPLE_SIGNING_IDENTITY`) into an ephemeral CI keychain, signs `mihomo` and builds/signs `io.zastava.desktop.packet-tunnel.systemextension` + `libzastava_ne_host.dylib` (`scripts/build-macos-sysext.sh`), embeds provisioning profiles when configured, and performs strict inside-out signing of `Zastava.app` without `--deep`.
* **Notarization & Stapling:** Submits the signed `.dmg` to Apple Notary Service (`xcrun notarytool`) using an App Store Connect API Key (`APPLE_API_KEY`, `APPLE_API_ISSUER`, `APPLE_API_KEY_CONTENT` materialized ephemerally as `AuthKey_<ID>.p8` with `chmod 600` and deleted in `always()` cleanup) or Apple ID app-specific credentials, then staples tickets onto both the `.dmg` and `.app` (`xcrun stapler staple`).
* **Post-Build CI Verification:** Every signed macOS release build is verified on the CI runner before upload:
  * `codesign --verify --deep --strict --verbose=2 <Zastava.app>`
  * `spctl --assess --type execute --verbose=4 <Zastava.app>`
  * `xcrun stapler validate <Zastava_<version>_universal.dmg>`
  * Final `shasum -a 256` verification of `Contents/Resources/mihomo` against `ZASTAVA_MIHOMO_SHA256`.

---

## 5. Windows Cloud HSM Signing Providers

The Windows release job resolves the active Authenticode provider from `WINDOWS_SIGNING_PROVIDER` (`azure` | `signpath` | `esigner` | `none`; falls back to `signpath` if unset and `SIGNPATH_ENABLED=true`):

| Provider | Configuration (`WINDOWS_SIGNING_PROVIDER`) | Authentication & Key Custody | Signed Artifacts & Required Secrets / Variables |
| :--- | :--- | :--- | :--- |
| **Microsoft Azure Artifact Signing** *(active release provider)* | `azure` | GitHub Actions OIDC (`id-token: write` via `azure/login@v3`) + Cloud HSM (`azure/artifact-signing-action@v2`, SHA-256 + RFC 3161 `http://timestamp.acs.microsoft.com`) | `mihomo.exe`, `zastava.exe`, NSIS `*-setup.exe`, `*.msi`<br>`AZURE_CLIENT_ID`, `AZURE_TENANT_ID`, `AZURE_SUBSCRIPTION_ID`, `AZURE_SIGNING_ENDPOINT`, `AZURE_SIGNING_ACCOUNT_NAME`, `AZURE_SIGNING_CERT_PROFILE` |
| **SignPath.io Foundation OSS** *(supported alternative)* | `signpath` (or `SIGNPATH_ENABLED=true`) | Human Approver review + mandatory 2FA; HSM-backed OSS certificate | `zastava.exe`, NSIS `*-setup.exe`, `*.msi`<br>`SIGNPATH_API_TOKEN`, `SIGNPATH_ORGANIZATION_ID`, `SIGNPATH_PROJECT_SLUG`, `SIGNPATH_SIGNING_POLICY_SLUG` |
| **SSL.com eSigner** *(supported alternative)* | `esigner` | Cloud HSM with OAuth + automated TOTP (`sslcom/esigner-codesign@develop`) | `zastava.exe`, NSIS `*-setup.exe`, `*.msi`<br>`ESIGNER_USERNAME`, `ESIGNER_PASSWORD`, `ESIGNER_CREDENTIAL_ID`, `ESIGNER_TOTP_SECRET` |

Regardless of the active provider, the pipeline verifies `wintun.dll` WHQL Authenticode status, signs `zastava.exe` prior to bundling (`--no-binary-patching`), verifies Authenticode validity before and after bundling, signs all NSIS/MSI installers, re-signs **minisign** (`.sig`) updater payloads after Authenticode signing, and validates `Get-AuthenticodeSignature` (`Status == Valid`) before publishing.

---

## 6. Signature & Provenance Verification

On **Windows**, verify the Authenticode signature of any downloaded binary or installer using PowerShell:

```powershell
Get-AuthenticodeSignature "Zastava_5.0.0_x64-setup.exe" | Format-List Status, SignerCertificate, TimeStamperCertificate
```

A valid signed artifact reports `Status : Valid`.

On **macOS**, verify the Developer ID signature, Gatekeeper assessment, and stapled notarization ticket:

```bash
codesign --verify --deep --strict --verbose=2 "/Applications/Zastava.app"
spctl --assess --type execute --verbose=4 "/Applications/Zastava.app"
xcrun stapler validate "Zastava_5.0.0_universal.dmg"
```

You can also verify the GitHub SLSA Build Provenance attestation using the GitHub CLI:

```bash
gh attestation verify "Zastava_5.0.0_x64-setup.exe" --repo kingbest1195/ai-antiban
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
* Licensed under the [MIT License](./LICENSE) (with isolated `mihomo` sidecar under GPLv3 in `THIRD_PARTY_LICENSES/`).
