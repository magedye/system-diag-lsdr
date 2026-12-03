# LSDR 0.2.0-rc.4 qualification and custody

This release candidate (`0.2.0-rc.4`, `LSDR Toolkit 0.2.0` / `Windows Inspector 1.1.0`) standardizes English-only runtime interfaces, console banners, Dashboard findings, and generated reports across LSDR and Windows Inspector while preserving localized OS source evidence and separate `README-AR.html` documentation. It inherits the RC3 read-only diagnostic, native network, historical, and project-attribution baseline under effective `AllSigned` on Windows PowerShell 5.1; unqualified remediation (`LSDR.REM.ClearWindowsUpdateDownloadCache` and standalone rollback) remains disabled pending isolated Windows VM qualification, and `NetUsageMonitor` remains excluded.

| Artifact | Exact local source | SHA-256 |
| --- | --- | --- |
| Signed 0.2.0-rc.4 ZIP | 5d600fdbb569399eb7765f2973c4a995f7f91294 | 44a6280d3e6eabe57953383aede9efd20d7c55af3eae1c69996d664a04807059 |
| RC4 unsigned source ZIP used for signing | 5d600fdbb569399eb7765f2973c4a995f7f91294 | d2868968effbc1ca48e05660a9c66446fab9deb613eac922479e6281e5acda69 |
| RC4 unsigned base manifest (`LSDR-0.2.0.manifest.json`) | 5d600fdbb569399eb7765f2973c4a995f7f91294 | f4ca7f689ea914fcfb9cec5ef258187bba8f28cc2d414f2a50c4b754ec9e1555 |
| RC4 release manifest (`LSDR-0.2.0.manifest.json`) | 5d600fdbb569399eb7765f2973c4a995f7f91294 | d60952b2dcb5c58a55a016f0e4d38ccff3d4726cbaee0150bd7f6570e68ca752 |
| RC4 base payload manifest (`PACKAGE-MANIFEST.json`) | 5d600fdbb569399eb7765f2973c4a995f7f91294 | 4bb9ccaac474eb3e2bdf4148c93006ffcad3434564f600aa6f1c331261e9a8ea |
| RC4 signed payload manifest (`SIGNED-MANIFEST.json`) | 5d600fdbb569399eb7765f2973c4a995f7f91294 | b0ea747c052628078be08cea93f028396dea649cf676daa080982b19691c313a |
| Prior 0.2.0-rc.3 ZIP (historical) | 86a425b00073bf1f34b9a0cd69403adf389fbd91 | 80fc9a2a84f003d21d4fb91c91fa39081d57b5ad1ffdf95e157cec43f420b3fa |

The signed RC4 package (`455,006` bytes) was built cleanly from a detached `git worktree` of `5d600fdbb569399eb7765f2973c4a995f7f91294` (`sourceTreeDirty: false`) and contains `125` files, with all `70` PowerShell files Authenticode-signed using certificate thumbprint `64151D531E7D16326C56788BA665C7B413563AC4`. Verification was executed from a fresh extraction under `dist/LSDR-0.2.0-rc.4`.

## Evidence observed

- **English-only standardization, static, and automated verification (at `5d600fd`):**
  - Runtime/product Arabic string scan: `Remaining Arabic hits in runtime/product files: 0` (excluding intentional synthetic OS fixture tests and separate `README-AR.html`).
  - `Tools\Invoke-LsdrStaticAnalysis.ps1`: `Analyzed 9 product path(s). Total issues: 0`.
  - `Tests\Inspector\Run-Tests.ps1 -Quiet`: `ParsedFiles: 74, Passed: 262, Failed: 0` on both `Windows PowerShell 5.1.26100.9711` and `PowerShell 7.6.4`.
  - Targeted Pester (`Tests\Unit\UI.Tests.ps1`, `Tests\Unit\Reporting.Tests.ps1`, `Tests\Unit\DiagnosticsEngine.Tests.ps1`, `Tests\Contract`, `Tests\Safety`): `Passed: 89, Failed: 0, Skipped: 0` in `8.12s`.
- **Extracted signed RC4 under effective `AllSigned` (host persistent policies unchanged):**
  - `PS51-AllSigned-PackageCheck`: ExitCode `0` (`6.327s`), `isValid: true`, `hashStatus: Passed`, `signatureStatus: Passed`, `allSignedReady: true`.
  - `PS51-AllSigned-PackagedHarness` (`Tests\Inspector\Run-Tests.ps1 -Quiet`): ExitCode `0` (`23.235s`).
  - `PS51-AllSigned-Dashboard` (`Inspect-Windows.ps1 -Mode Dashboard -NoSave`): ExitCode `0` (`121.785s`), `executionStatus: Partial`, `findingsCount: 9`, `arabicFindingsCount: 0`, `htmlEnglishLtrHeader: true`, `htmlHeaderArabic: false`, `csvBytes: 327684`.
  - `PS51-AllSigned-Readiness`: ExitCode `0` (`8.325s`).
  - `PS51-AllSigned-LSDR-Doctor`: ExitCode `0` (`1.488s`).
  - `PS51-AllSigned-LSDR-Snapshot`: ExitCode `0` (`4.901s`).
  - `PS7-AllSigned-Readiness`: ExitCode `0` (`9.884s`).
- **Inherited RC3 baseline:** Full read-only Scan/Projects/Network/History/Resources/SRUM/QuickScan coverage and performance measurements from `0.2.0-rc.3` (`86a425b`, `Docs/Qualification/LSDR-0.2.0-rc.3.md`), with documented limitations unchanged.

## Custody record fingerprints (`dist/LSDR-0.2.0-rc.4`)

| Record | SHA-256 |
| --- | --- |
| QUALIFICATION.json | 6708f502de53766352f924a9ba437268a4666c4f6361133e1a9a473e694e1338 |
| PACKAGE-VERIFICATION.json | d6a89fcc853e5ea7a609debf4f47396fd348191d4350cd338ddcab579e9f185a |
| LSDR-0.2.0.manifest.json | d60952b2dcb5c58a55a016f0e4d38ccff3d4726cbaee0150bd7f6570e68ca752 |
| PACKAGE-MANIFEST.json | 4bb9ccaac474eb3e2bdf4148c93006ffcad3434564f600aa6f1c331261e9a8ea |
| SIGNED-MANIFEST.json | b0ea747c052628078be08cea93f028396dea649cf676daa080982b19691c313a |
