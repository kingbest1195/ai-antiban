# Packaging Templates & CI Distribution

Templates here are used by `.github/workflows/release.yml` after the `publish` job completes for stable `v*` releases (never for `-rc` prereleases). All distribution steps are guarded by repository secrets so forks and dry runs succeed without tokens configured.

## Scoop (`kingbest1195/scoop-zastava` & `ScoopInstaller/Extras`)

- Template: [`packaging/scoop/zastava.json`](scoop/zastava.json)
- Secret: `SCOOP_TAP_TOKEN` (PAT with `contents:write` on `kingbest1195/scoop-zastava`)
- When opening a PR to `ScoopInstaller/Extras`, copy the latest published `zastava.json` (with the real SHA-256 of `Zastava_<version>_windows-x64-portable.zip`) into `bucket/zastava.json` of your `ScoopInstaller/Extras` fork.

## Winget (`microsoft/winget-pkgs`)

- Action: `vedantmgoyal9/winget-releaser@v2` (`identifier: Zastava.Zastava`)
- Secret / Variable: `WINGET_TOKEN` (required to run), optional `ENABLE_WINGET_PUBLISH` (`!= 'false'`)
- Targets only the signed Windows installers (`_x64-setup.exe` and `_x64_en-US.msi`).

## Homebrew (`kingbest1195/homebrew-zastava`)

- Template: [`packaging/homebrew/zastava.rb`](homebrew/zastava.rb)
- Secret: `HOMEBREW_TAP_TOKEN` (PAT with `contents:write` on `kingbest1195/homebrew-zastava`)
- Users install via `brew install --cask kingbest1195/zastava/zastava`.
- Official `Homebrew/homebrew-cask` submission follows Goal #1 notarization (`Apple Developer ID` + `xcrun notarytool`, required by Homebrew 5.0 policy for new casks).
