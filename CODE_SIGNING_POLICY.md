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

* **Project-Built Artifacts Only:** Only Windows binaries and installers compiled directly from source in this repository are submitted to SignPath for Authenticode signing:
  * `zastava.exe` (application executable, also packaged in portable `.zip` releases)
  * `*-setup.exe` (NSIS installer)
  * `*.msi` (Windows Installer package)
* **Third-Party Components:** Any third-party upstream open-source components or DLLs bundled in future releases are verified against upstream SHA-256 checksums and are **never re-signed** via SignPath.

---

## 4. Signature & Provenance Verification

On **Windows**, verify the Authenticode signature of any downloaded binary or installer using PowerShell:

```powershell
Get-AuthenticodeSignature "Zastava_4.3.0_x64-setup.exe" | Format-List Status, SignerCertificate, TimeStamperCertificate
```

A valid signed artifact reports `Status : Valid`.

You can also verify the GitHub SLSA Build Provenance attestation using the GitHub CLI:

```bash
gh attestation verify "Zastava_4.3.0_x64-setup.exe" --repo kingbest1195/ai-antiban
```

---

## 5. Uninstallation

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

## 6. Privacy & Security

Zastava operates with **zero author telemetry**, zero analytics SDKs, and zero TLS/HTTPS interception (Zero-MITM). Network traffic is routed strictly to user-configured destinations and explicitly documented endpoints.

* See [Privacy Policy](./PRIVACY.md) for the complete inventory of local storage and outbound network requests.
* See [Security Policy](./SECURITY.md) for the threat model and vulnerability disclosure process.
* Licensed under the [MIT License](./LICENSE).
