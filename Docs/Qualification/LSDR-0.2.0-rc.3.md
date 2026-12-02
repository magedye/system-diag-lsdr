# LSDR 0.2.0-rc.3 qualification and custody

This release candidate is qualified for local-first read-only investigation and effective `AllSigned` execution on Windows PowerShell 5.1. Live state-mutating remediation remains deferred for isolated disposable Windows VM qualification (`LSDR.REM.ClearWindowsUpdateDownloadCache` and standalone rollback stay disabled). `NetUsageMonitor` is explicitly excluded per Owner decision.

| Artifact | Exact local source | SHA-256 |
| --- | --- | --- |
| Signed 0.2.0-rc.3 ZIP | 86a425b00073bf1f34b9a0cd69403adf389fbd91 | 80fc9a2a84f003d21d4fb91c91fa39081d57b5ad1ffdf95e157cec43f420b3fa |
| RC3 unsigned source ZIP used for signing | 86a425b00073bf1f34b9a0cd69403adf389fbd91 | 2237730b0896822e64042a529695d0d2144fda038d6fb2e0cf108f5e1a58dd69 |
| RC3 release manifest (`LSDR-0.2.0.manifest.json`) | 86a425b00073bf1f34b9a0cd69403adf389fbd91 | e3664932a697dfa331a789123f077a60dfb249d759fef242a9a50e34be279e47 |
| RC3 base payload manifest (`PACKAGE-MANIFEST.json`) | 86a425b00073bf1f34b9a0cd69403adf389fbd91 | fe9c6ed1dd964b199c9423367e258147769784b08836e5d5c3d456b041ca20f1 |
| RC3 signed payload manifest (`SIGNED-MANIFEST.json`) | 86a425b00073bf1f34b9a0cd69403adf389fbd91 | b5b793255f8d548e13a5b9ed31af30157b2702f7c3abe85e87585dc97c9eceae |
| Prior 0.2.0-rc.2 ZIP (historical) | 51fc4d748ed22ec2c6c9d272e9e191852c475d4a | e4a1c3f87a6ace8f985ba155c35aa8e0edc9d8afcc591fe9729b3ba117cdb109 |

The signed RC3 package (`454,982` bytes) was built cleanly from a detached `git worktree` of `86a425b00073bf1f34b9a0cd69403adf389fbd91` (`sourceTreeDirty: false`) and contains `125` files, with all `70` PowerShell files Authenticode-signed using certificate thumbprint `64151D531E7D16326C56788BA665C7B413563AC4`. Verification was executed from a fresh extraction under `dist/LSDR-0.2.0-rc.3`.

## Evidence observed

- **Static and automated verification (at `86a425b`):**
  - `Tools\Invoke-LsdrStaticAnalysis.ps1`: `Analyzed 9 product path(s). Total issues: 0`.
  - `Tests\Inspector\Run-Tests.ps1`: `Passed: 260, Failed: 0` on both `Windows PowerShell 5.1.26100.9711` and `PowerShell 7.6.4` (including 12 synthetic acceptance artifacts covering `CUA Driver`, `Cloudflare WARP`, project-to-port attribution, historical Boot/Application/Task/SCM timelines, and `MainWindowObservation`).
  - Targeted Pester (`Tests\Safety`, `Tests\Contract`, `Tests\Unit\DiagnosticModules.Tests.ps1`): `Passed: 75, Failed: 0` in `4.17s` (complementing the prior comprehensive 5-suite Pester run `259/260` where the single string-token finding in `Core\InspectorNetwork.psm1` was resolved and re-verified).
- **Extracted signed RC3 under effective `AllSigned` (host persistent policies unchanged):**
  - `Test-WindowsInspectorPackage.ps1 -RequireSignatures -ExpectedThumbprint 64151D531E7D16326C56788BA665C7B413563AC4`: `isValid: true`, `hashStatus: Passed`, `signatureStatus: Passed`, `allSignedReady: true`.
  - `Test-WindowsInspectorOnWindows.ps1 -RequireSignatures` (`Windows PowerShell 5.1 -ExecutionPolicy AllSigned`, `238.886s`): `status: EvidenceCollected`, packaged harness `Passed: 249, Failed: 0`, and all 6 live modes produced `contractValid: true` (`Readiness` `4.421s`, `Scan` `75.637s` / `1,751` records, `History` `24h` `11.074s` / `142` records, `Projects` `56.116s` / `819` records, `Network` `30.787s` / `529` records, `Resources` `30.590s` / `458` records).
  - `Dashboard` (`PS 5.1 AllSigned` with HTML/CSV/JSON export): `1,736` records, `18` attributed projects, `2` project-to-port relationships, `24` referenced Evidence records (`DurationMs: 26430`; standalone `-NoSave` wall time `58.075s` vs `125.19s` in RC2; `Scan Quick -NoSave` wall time `74.833s` vs `132.35s` in RC2 and `36.63s` on PS 7).
  - Native `Network` coverage on `PS 5.1 AllSigned`: `Network.Adapters` (`20`), `Network.Interfaces` (`15`), `Network.IPConfiguration` (`7`), `Network.Routes` (`51`), `Network.DNS` (`18`), `Network.DoH` (`10`), `Network.DnsCache` (`0`), `Network.InterfaceCounters` (`5`), `Network.Connections` (`352` = `326 NetworkConnection` + `26 NetworkDestination`), `Network.Events` (`50`, `Partial`), and `Network.LivePerProcessBytes` (`Unavailable`, `ReliablePerProcessMeasurementUnavailable`).
  - `Srum` fixture (`Completed/Complete` in `5.642s` on PS 5.1 and `17.214s` on PS 7), `lsdr.ps1 -Action Doctor` (`1.810s`), `lsdr.ps1 -Action Scan -Profile Quick` (`51.271s`), and blocked remediation check (`ClearWindowsUpdateDownloadCache`, exit `4`, `enabled: false`) all verified under `AllSigned`.
  - Under `PowerShell 7.6.4 -ExecutionPolicy AllSigned`: `Readiness` (`12.449s`), `Srum` (`17.214s`), and `lsdr.ps1 -Action Scan -Profile Custom -ModuleIds LSDR.DIAG.Snapshot` (`8.658s`) succeeded cleanly; built-in OS CIM/network modules in `System32` failed under PS 7 `AllSigned` when their Microsoft signer was not in `TrustedPublisher` (`Network` reported `ProviderFailure` explicitly without crashing).

## Custody record fingerprints (`dist/LSDR-0.2.0-rc.3`)

| Record | SHA-256 |
| --- | --- |
| QUALIFICATION.json | 66887772f6cabadfe9265db85b606e894f7b1a63e23e438f9adc154d1c560274 |
| ACCEPTANCE.json | 5958edd563d1d2b52b99438e08ff7d37e447cfa552b1537182c2914249937bb8 |
| PACKAGE-VERIFICATION.json | 4e1444ccf605c640084990f2fe5c99a0b4e95d4ef190cd16ca86c42f976171ec |
| LSDR-0.2.0.manifest.json | e3664932a697dfa331a789123f077a60dfb249d759fef242a9a50e34be279e47 |
| PACKAGE-MANIFEST.json | fe9c6ed1dd964b199c9423367e258147769784b08836e5d5c3d456b041ca20f1 |
| SIGNED-MANIFEST.json | b5b793255f8d548e13a5b9ed31af30157b2702f7c3abe85e87585dc97c9eceae |
