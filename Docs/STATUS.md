# LSDR Toolkit - Build Status

Last updated: 2026-07-29. Product version: 0.1.0.

## Phase status

| Phase | Description | Status |
|---|---|---|
| 1 | Repository foundation (structure, schemas, Legacy quarantine, config) | Complete |
| 2 | Core engine (13 Core modules + lsdr.ps1 + tests) | Complete (see "Phase 2/3 corrections" below) |
| 3 | 11 diagnostic modules (D01-D11) + tests | Complete |
| 4 | Profiles and scenarios | Complete |
| 5 | 7 atomic remediations (R01-R07) | Complete |
| 6 | CLI/TUI and reports | Complete |
| 7 | Verification and packaging | Complete for what can run in this environment; see NotExecuted below |

## Verification results

- **Pester:** 212/212 passed, 0 failed, 0 skipped (Tests/Unit, Tests/Safety, Tests/Contract) after the
  diagnosis-to-remediation workflow pass below. Run via Pester 6.0.1 under
  pwsh 7 for speed (only Pester 3.4.0 - too old for this suite's `Describe`/`Context`/`It`/`BeforeAll` +
  `New-PesterConfiguration` usage - is installed for the real Windows PowerShell 5.1 in this environment);
  the CLI itself was additionally smoke-tested under real Windows PowerShell 5.1 (`powershell.exe`), which
  is the actual target runtime.
- **PSScriptAnalyzer** (`PSScriptAnalyzerSettings.psd1`): 0 Errors, 8 Warnings across `Core/`, `Modules/`,
  and `lsdr.ps1`. All 8 warnings are existing `New-`/`Remove-` verb `ShouldProcess` advisories. The two
  quarantined legacy scripts still carry their own pre-existing issues (12 Errors, hundreds
  of warnings) - expected, and out of scope by design (`Legacy/**` and `Reference/**` are reference-only,
  never production; both are excluded from this count).
- **Live execution:** ran `-Action Doctor`, `-Action Scan` (Quick, Standard, and Custom profiles - including
  a Custom scan explicitly listing all 11 diagnostic module IDs, and a Custom scan pointed at a remediation
  ID to confirm it is rejected), `-Action Remediate -WhatIf`, `-Action History`, `-Action Baseline`,
  `-Action Compare` (both default and named-baseline modes), and `-Action Report` (Text format) for real
  against an isolated `-DataPath`, under real Windows PowerShell 5.1, on this machine. All completed cleanly
  with correct output, real findings/correlations, and a verified hash-chained audit trail.
- **Preview smoke after feedback-loop implementation:** real Windows PowerShell 5.1 ran
  `-Action Remediate -RemediationId LSDR.REM.ClearDnsCache -Mode ReadOnly -WhatIf` against an isolated
  `-DataPath`; it returned `Previewed` with exit code 0, persisted the remediation preview result, and
  wrote the hash-chained audit entry without invoking the remediation child process.
- **TUI smoke:** real Windows PowerShell 5.1 no-argument launch rendered all 13 menu options and exited
  through option 13 with exit code 0. Additional redirected-input smokes removed Quick from the default
  favorites and added a catalog item. The current smoke also opened both new resource presets, rendered
  their Quick/Standard/Deep/Custom choices, reviewed a stored CPU result, displayed process/application/
  path rows, and reached the diagnosis follow-up menu with exit code 0.
- **Resource investigation smoke:** real Windows PowerShell 5.1 ran a 5-second HighCpu investigation and
  a one-module 5-second MemoryPressure investigation with explicit path collection. Both completed with
  contract-valid stored output. CPU returned 10 interval-usage rows (7 paths available); memory returned
  20 working-set rows (17 paths available). Protected paths were reported as unavailable rather than
  failing either module. A second Windows PowerShell 5.1 module run verified the resource-only
  `ProcessService` scope returned 3 process metrics with 0 service metrics/findings. A third run observed
  8 stopped automatic services while `stoppedServiceFindingLimit=0` retained the aggregate metric and
  emitted 0 per-service findings.
- **Port investigation smoke:** real Windows PowerShell 5.1 enumerated 92 local listener rows (43 TCP,
  49 UDP in the observed run), mapped available paths, owners, services, and parent chains, and excluded
  Session-0/system-service listeners from non-system exposure findings. A second query selected a port
  discovered at runtime, returned only matching rows, and found an unused port inside a runtime-supplied
  range. The Favorites review rendered one row per endpoint under Windows PowerShell 5.1.
- **Release package:** `Tools/Build-Release.ps1` produces `dist/LSDR-<version>.zip` +
  `dist/LSDR-<version>.manifest.json` (SHA-256, file count, included paths). Re-verifies the two Legacy
  quarantine/prohibited-command safety checks at package time. Last build: see `dist/`.

## Diagnosis-to-remediation feedback loop (2026-07-29)

- No-argument launch now opens a compact 13-option console TUI. Option 1 is a persistent
  **Favorites and commonly used** manager.
- Favorites start with eight common workflows, including CPU, RAM, and generic port/connection
  investigations, support add/remove, persist atomically under
  `UI/favorites.json`, and accept only IDs resolved from the trusted preset/profile/scenario/module/action
  catalog—never arbitrary commands or script paths.
- `Rules/remediation-links.json` is the single declarative mapping from actual finding rule IDs to the
  seven trusted atomic remediations and their targeted verification modules.
- Findings without an approved action remain explicit guidance. No auto-fix, generic rollback, driver,
  Defender, firewall, port, process-kill, or arbitrary-service action was added.
- Recommendation availability is computed as `Available`, `PreviewOnly`, `RequiresElevation`, or
  `Unavailable`, with the reason displayed.
- DHCP renewal now requires an exact adapter `SettingID` GUID and never falls back to wildcard description
  matching or all adapters. Stopped automatic services now produce one exact-target finding per bounded
  service; only configured allowlist members become executable recommendations.
- Remediation preview is available in ReadOnly mode. Non-interactive execution now requires exact
  `-ApproveRisk`; Medium risk also requires `-Target`.
- Actual executions write a pre-execution audit record, execute once, run package verification, write the
  final audit record, persist the result under `remediations/<ExecutionId>.json`, and run the mapped
  diagnostic modules again. A source finding is reported as `Resolved`, `Persistent`, or `Unknown` using
  `ruleId + targetKey`.
- Removed `-ExecutionPolicy Bypass` from both diagnostic and remediation child-process launchers.
- Console and stored-run reports now include recommended next actions; static HTML values are HTML-encoded.

## CPU/RAM Favorites investigations (2026-07-29)

- Favorites now begin with **CPU usage, processes, applications, and paths** and **RAM usage, processes,
  applications, and paths**. Existing non-empty version-1 selections migrate once; intentionally empty
  selections remain empty.
- Each preset offers Quick (8s/top 10), Standard (60s/top 20), Deep (120s/top 30), Custom (5–120s with
  a user-selected 5–30 rows), and review-latest choices.
- `CpuKernel` now calculates each process's normalized CPU percentage from CPU-time delta during the
  actual scan window. It no longer presents accumulated lifetime CPU seconds as current consumption.
- `CpuKernel`, `MemoryPressure`, and `ProcessService` can collect application description, executable path,
  UTC process start time, and a stable `PID|startTime` identity. Path collection is explicit, is marked
  `Moderate`, and reports protected/inaccessible paths as unavailable.
- The result view prints host CPU/memory summary values and ranked consumers, then safe manual handling
  guidance and the existing diagnosis-linked remediation/guidance engine. There is no process kill,
  priority change, generic optimizer, or auto-fix; those remain prohibited and outside the closed MVP.
- Resource favorites now request the compact console summary before rendering their focused process view,
  so the full findings/recommendations are not printed twice. Console reporting supports display-only
  `Summary`/`Detailed` views and independent finding/recommendation limits; the persisted run remains
  complete.
- `HighCpu` and `HighMemory` now apply scenario-level module parameters that suppress unrelated stopped
  automatic-service collection. `HighCpu` retains service crash-loop history because repeated
  failure/restart activity can contribute load; `HighMemory` excludes it. General service-health scans
  retain their previous default scope.
- The CLI exposes the same bounded behavior through `-IncludeProcessPaths`,
  `-ResourceSampleSeconds 5..120`, `-ResourceTopConsumers 5..30`,
  `-StoppedServiceFindingLimit 0..100`, and explicit `-IncludeStoppedServiceHealth`. Trusted caller
  overrides merge after both profile and scenario values and are covered by unit tests. Console shape and
  length use `-ConsoleView`, `-ConsoleFindingLimit`, and `-ConsoleRecommendationLimit`.

## Parameterized port and connection investigation (2026-07-29)

- `LSDR.DIAG.PortsConnections` now supports TCP/UDP/Both, Listening/Established/All, and optional runtime
  filters for local port, remote TCP port, or owning PID. No target port has a default.
- Optional context includes process/application/path, owner, associated Windows services, UTC start time,
  stable `PID|startTime` identity, Session ID, and a bounded parent chain. Process command lines are not
  persisted because they can contain credentials or tokens.
- Available-port discovery requires an explicit start/end range and protocol scope. It enumerates current
  local endpoint state once, returns the first unused port, and clearly states that it does not reserve it.
- Exposure findings no longer depend on a hardcoded “well-known” or “suspicious” port list. They require a
  wildcard listener plus non-system process/session/service context; port number alone is not a risk
  signal.
- Favorites includes a dedicated **Port detection, connections, applications, and paths** workflow with
  eight query/review choices and JSON/Security Concern/repeat-scan follow-up.
- Supplied process-kill, stop-by-port, taskkill, firewall-change, and active web-probe examples remain
  excluded by the closed MVP safety policy.
- During the new no-finding filter smoke, an older storage defect surfaced: piping an empty array into
  `ConvertTo-Json` produced an empty `findings.json`. Atomic JSON persistence now writes literal `[]`, and
  a regression test covers clean-run review.

## Phase 2/3 corrections found during verification

Re-checking the codebase (not just trusting the "Complete" label) surfaced gaps that were fixed as part of
this pass, since Phase 5's remediations depend on a correct contract:

- `Core/TrustedModules.psd1` was never loaded - `ModuleRegistry` accepted any `module.json` it found,
  trusted or not. Now enforced via `Test-LsdrModuleTrusted`/`Get-LsdrTrustedModuleIds`.
- `configurationHash`/`trustedRegistryHash` in every run manifest were hardcoded `''`. Now computed via
  the (already-existing but unused) `Get-LsdrConfigHash`/`Get-LsdrTrustedRegistryHash`.
- `Test-LsdrExecutionResult` existed but nothing called it - module output was accepted after a JSON parse
  and size check only. Now validated before acceptance in `ModuleRunner`.
- `RemediationEngine`'s result objects (`status: 'Blocked'/'Simulated'/'Declined'`) did not match
  `remediation-result.schema.json` at all (wrong/missing required fields, invalid enum values). Rewrote
  around new `New-LsdrRemediationResult`/`Test-LsdrRemediationResult` constructors in `Contracts.psm1`, and
  replaced its direct `Write-Host`/`Read-Host` with the existing `UI.psm1` interaction layer.
  `ModuleRegistry`'s `timeoutSeconds` validation also capped remediations at 600s like diagnostics, when
  `remediation-manifest.schema.json` allows up to 7200s (needed for `RepairSystemFiles`); fixed to be
  kind-aware.
- `Profiles/*.json` and `Scenarios/scenarios.json` existed but `DiagnosticsEngine` used hardcoded duplicate
  module lists instead of reading them, and per-module `parameters` from a profile were never threaded
  through to module execution - so Quick/Standard/Full always ran every module with the same internal
  defaults. Rewired `Get-LsdrProfileModules`/`Get-LsdrScenarioModules` to read the JSON files, added
  `Get-LsdrProfileModuleParameters`, and threaded per-module parameters through
  `Invoke-LsdrModuleSet`/`Invoke-LsdrModule`. Verified live: Quick profile samples CPU for ~20s, and the
  Full profile's declared `sampleSeconds: 120` / `windowDays: 30` are genuinely honored (fixed
  `MemoryPressure` and `EventCrash` to actually consume the parameters their own `module.json` already
  declared).
- `Save-LsdrModuleResult` existed but was never called - per-module execution results were computed by
  `Invoke-LsdrScan` and then discarded. Now persisted to `Runs/<...>/<RunId>/modules/<ModuleId>.json`.
- CLI `Compare`/`Baseline`/`Report` actions were stubs that only listed runs without acting. Now call
  `Compare-LsdrRun`/`Save-LsdrBaseline`/`Export-LsdrReport` against real stored run data, via two new
  parameters (`-RunId`, `-BaselineName`).
- Bugs caught only by running the real entry point under real Windows PowerShell 5.1 (none of these
  surfaced under Pester on pwsh 7, which is what earlier verification apparently used):
  - `Bootstrap.psm1` read `$PSVersionTable.Platform`, which does not exist on Windows PowerShell 5.1
    (introduced in PS6+); under `Set-StrictMode -Version Latest` this threw on every single invocation.
  - `Invoke-LsdrDoctor` ignored `-DataPath` entirely and always checked `%LOCALAPPDATA%\LSDR`.
  - `DiagnosticsEngine`'s run summary called `.Count` on unwrapped `Where-Object` pipeline output -
    PowerShell unwraps single-item pipeline results to a scalar, so this threw intermittently, only when a
    findings/failure count was exactly 1.
  - A string-interpolation bug (`"Scan:$Profile:$Scenario"` parses as a drive-qualified variable
    reference) broke every scenario-driven scan.
- `PSScriptAnalyzerSettings.psd1`'s `PSAvoidUsingWriteHost.ExcludeFiles` setting is not a real
  PSScriptAnalyzer feature and silently did nothing; `lsdr.ps1` and `UI.psm1` are now correctly exempted
  via `[Diagnostics.CodeAnalysis.SuppressMessageAttribute(...)]`.
- **False tamper alarms in the audit chain, PowerShell-version-dependent.** `Test-LsdrAuditChain`
  recomputes each entry's hash by reading the entry back with `ConvertFrom-Json` and re-serializing it. On
  PowerShell 7+ (not Windows PowerShell 5.1), `ConvertFrom-Json` auto-detects ISO-8601 strings and parses
  `timestampUtc` into a `[DateTime]`; re-serializing it loses fixed-width millisecond padding (`.980Z`
  becomes `.98Z`), so the recomputed hash silently mismatches the stored one - a genuine entry gets
  reported as "may be tampered" - on roughly 1 in 5-10 entries (whenever the millisecond value ends in a
  zero). This is invisible under the real 5.1 runtime (confirmed: `ConvertFrom-Json` keeps the field a
  plain string there) but would misfire for real if anyone ever inspects/validates an audit log with
  pwsh 7+ tooling. Found via a genuinely intermittent (~1-in-3-runs) Pester failure that turned out to
  reproduce deterministically in a 100-iteration loop; root-caused rather than dismissed as flaky. Fixed in
  `Test-LsdrAuditChain` by normalizing `timestampUtc` back to the exact write-time string format before
  hashing, with a regression test (`Audit.Tests.ps1`) that reproduces it deterministically rather than
  relying on the live clock landing on a trailing-zero millisecond.

## Diagnostic Accuracy Hardening (2026-07-25)

Requested explicitly as a hardening cycle to run *before* any new feature work: fix Custom Scan and its
success/failure reporting, stop operations with errors from being logged as `Completed`, correct CPU
analysis (exclude System Idle Process), classify network adapters before applying Gateway/DNS rules,
improve service logic (Trigger-Start detection), make correlations target-aware and time-aware, test
against varied/real data, measure false-positive rate per module, reduce Quick Scan time, and hold off on
production remediation work until diagnostic accuracy stabilizes. Each item below maps to one of those asks.
No `Modules/Remediations/**` code was touched in this pass (see "Remediation-gating policy" at the end).

### Custom Scan was completely non-functional; fixing it exposed three deeper bugs

`-Profile Custom` had never actually worked: `lsdr.ps1` declared a `-ModuleIds` parameter but never passed
it to `Invoke-LsdrScan`, so every Custom scan silently ran zero modules and (see next item) reported
`Completed`. Fixed in `lsdr.ps1`: `-ModuleIds` is now threaded through, deduplicated, blank entries dropped,
and `-Profile Custom` with no IDs now fails fast with a clear error instead of a vacuous success.

Wiring it up for the first time immediately surfaced bugs that could never previously be reached, because
no prior code path ever ran a diagnostic scan with (a) exactly one module or (b) an empty per-module
parameter set - both are unremarkable for Quick/Standard/Full (9-11 modules, always profile-supplied
parameters) but are exactly what a one-module Custom scan produces:

1. **A Custom scan could execute a remediation.** `Get-LsdrModuleById`/`Invoke-LsdrModuleSet` resolved
   module IDs against the *combined* Diagnostic+Remediation registry with no kind check, so
   `-Profile Custom -ModuleIds LSDR.REM.RestartAllowedService` would have run that remediation's `Invoke.ps1`
   directly - completely bypassing `Invoke-LsdrRemediation`'s preview/approval/risk/audit gating. Fixed with
   a defense-in-depth check in `Invoke-LsdrModuleSet` (`ModuleRunner.psm1`) itself: any resolved registration
   whose `Kind -ne 'Diagnostic'` is rejected with a `NotADiagnosticModule` error before it can run, protecting
   every caller regardless of how the module list was built. Verified live: pointing a Custom scan at
   `LSDR.REM.ClearDnsCache` now reports that module `Failed`/`NotADiagnosticModule` and the DNS cache is
   never touched.
2. **A one-module result array silently collapsed to a scalar.** `$moduleResults = Invoke-LsdrModuleSet ...`
   (no `@()`) hits PowerShell's standard single-item pipeline-unwrapping behavior when the module set has
   exactly one entry; the very next line, `$moduleResults.Count`, then throws
   `PropertyNotFoundException` on the bare object. `@()`-wrapped now (same fix applied to
   `$correlationFindings = Invoke-LsdrCorrelation ...` defensively, for the case of exactly one correlation
   finding).
3. **Every diagnostic module crashes when given an empty parameter set - which is exactly what Custom scans
   give them.** This is the significant one; see its own section below.

### `.PSObject.Properties.Name -contains` throws on a zero-property object under StrictMode - a systemic bug across 9 modules and 5 Core validators

`$obj.PSObject.Properties.Name -contains 'fieldName'` is this codebase's standard idiom (used ~50 times) for
"does this deserialized-JSON object have field X". It is safe when `$obj` has *some* properties and is
merely missing the one being checked. It **throws** `PropertyNotFoundStrict` under `Set-StrictMode -Version
Latest` when `$obj` has **zero** properties - a distinct, much narrower case that every existing call site
happened to never hit, because every object previously checked this way (`$inputData`, `$Result`,
`$Manifest`, `$Config`, `$RuntimeContext`, threshold sub-objects) always has several required fields in
practice.

`$inputData.parameters` breaks that assumption: `Get-LsdrProfileModuleParameters` returns an *empty* map for
`-Profile Custom` (by design - Custom scans have no profile-declared per-module tuning), which
`ModuleRunner.psm1` serializes as literal `{}`. Every diagnostic module that reads even one parameter
(`sampleSeconds`, `topConsumers`, `windowDays`, `summaryOnly`, ...) via this pattern threw on the first
Custom scan that ever reached it - i.e., every one of them, 100% of the time, as soon as Custom scan was
wired up. Confirmed with a deterministic repro (`Set-StrictMode -Version Latest; ([PSCustomObject]@{}).PSObject.Properties.Name`
throws; `.PSObject.Properties['x']` does not) before touching any module code.

Fixed by replacing the unsafe form with the indexer form (`$null -ne $obj.PSObject.Properties['fieldName']`,
which is StrictMode-safe regardless of property count) everywhere it was checking a value that can
legitimately be a bare `{}`:

- **9 diagnostic modules' own parameter reads**: `CpuKernel`, `MemoryPressure`, `NetworkDns`,
  `ProcessService`, `PortsConnections`, `DriverPnp`, `SecurityPosture`, `WindowsUpdate`, `EventCrash` (the
  last had four separate checks via a local `$moduleParams` alias).
- **5 Core validator functions**, for the same reason but a different trigger (a misbehaving module writing
  literal `{}` as its entire output, or a corrupted `module.json`/config file) - the exact malformed input
  these functions exist to reject *gracefully*, not crash on: `Test-LsdrExecutionResult`, `Test-LsdrFinding`,
  `Test-LsdrRemediationResult` (`Contracts.psm1`), `Test-LsdrModuleManifest` (`ModuleRegistry.psm1`),
  `Test-LsdrConfig` (`Config.psm1`).
- **This session's own new code**: `lsdr.ps1`'s Remediate-result verification-status guard, and
  `Get-LsdrFindingObservedUtc`'s `temporalContext`/evidence checks (`DiagnosticsEngine.psm1`) - written with
  the (then still-undiscovered) unsafe pattern and fixed the same way once the gotcha was found via a
  different symptom (see "Remediate CLI crash" below).

`Merge-LsdrConfig`'s two occurrences were deliberately left alone: they check `$merged`, which is always a
copy of the always-fully-populated default config, never genuinely empty in practice, so converting them
would be defensive noise rather than a fix.

**Verification**: a live Custom scan explicitly listing all 11 diagnostic module IDs now completes with
`Status: Completed`, all 11 modules `Completed`, 32 real findings including live correlations - see
Docs/STATUS.md's "Verification results" Pester count and the transcript excerpt kept in this section's
history. A fast static regression guard (`DiagnosticModules.Tests.ps1`) asserts no diagnostic module
reintroduces the unsafe `.Name -contains` form for its own parameters; targeted unit tests
(`Contracts.Tests.ps1`, `ModuleRegistry.Tests.ps1`, `Config.Tests.ps1`, `DiagnosticsEngine.Tests.ps1`) assert
each fixed validator/helper does not throw on a literal `[PSCustomObject]@{}`.

### Run status could report `Completed` with errors present

`Invoke-LsdrScan` unconditionally set `$runManifest.status = 'Completed'` regardless of module outcomes, and
separately only counted `executionStatus -eq 'Failed'` toward `modulesFailed` (missing `TimedOut`
entirely). Extracted into a new pure, unit-tested function `Get-LsdrRunStatus -ModuleResults`: `Failed` if
zero modules ran or every module failed/timed out; `Partial` if any module failed, timed out, or ran
degraded (`Partial`); `Completed` only when every module completed cleanly - matching
`run-manifest.schema.json`'s actual `status` enum (`Running/Completed/Partial/Failed/Cancelled/Aborted`).
Verified live: a Custom scan with one working and one nonexistent module now reports `Status: Partial,
Modules Run: 2, Modules Failed: 1` instead of `Completed`.

### CPU/memory analysis polluted by System Idle Process, and fragile per-process property reads could abort a whole module

- **System Idle Process (PID 0)** was included in `Get-Process | Sort-Object CPU`/`Sort-Object WorkingSet64`
  in both `CpuKernel` and `MemoryPressure`. Its `.CPU` value is accumulated idle time since boot (not work),
  which dwarfs every real process's CPU-seconds and would dominate the "top consumer" list and, in
  `ProcessService`'s CIM-based equivalent, inflate the cumulative-CPU-time denominator used for the
  `PROC.HighCpu` percentage. Excluded (`ProcessId -ne 0` / `Id -ne 0`) in all three modules.
- **`Get-Process.CPU` (and, for a process that exits mid-enumeration, even `.ProcessName`/`.Id`) can throw**
  - `.CPU` is a PowerShell script property backed by `TotalProcessorTime`, which throws for protected/
  inaccessible processes without elevation; sorting directly on it let one such process abort the *entire*
  module (`dataQuality: Partial`, zero top-consumer metrics, zero findings - even ones the live CPU-percent
  data would otherwise have supported). Found via live reproduction (100% reproducible with a 20-second
  sample window on this development machine), not a hypothetical: fixed by reading `Id`/`ProcessName`/
  `CPU` (or `WorkingSet64`) together in one guarded per-process try/catch immediately after enumeration,
  skipping only the one inaccessible/since-exited process rather than the whole module. Applied to both
  `CpuKernel` and `MemoryPressure` (the latter also feeds the new `MEM.ProcessDominant` finding below).

### Network adapters are now classified before Gateway/DNS rules are applied

`NetworkDns` treated every `IPEnabled=TRUE` adapter as a real, user-facing NIC, so any Hyper-V vSwitch, VPN,
WSL, VMware/VirtualBox host-only, or tunnel adapter with no gateway/DNS configured (normal for all of
those) produced a false `NET.Gateway.Missing`/`NET.DNS.Missing` finding. Now joins to `Win32_NetworkAdapter`
(by `Index`) for `PhysicalAdapter`/`NetConnectionStatus`, plus a name-pattern fallback for common virtual
families, and only evaluates Gateway/DNS findings for adapters classified `Physical` and connected;
`NET.NoActiveAdapter` is now based on the physical/connected count, not the raw IP-enabled count. Each
adapter's classification is recorded as a `network.adapter.<n>.type` metric for transparency.

**Concrete live evidence** (this development machine, unprompted - not a constructed test case): it has two
VMware virtual adapters and a Cloudflare WARP VPN tunnel adapter alongside its one real Wi-Fi NIC. Before
this fix, all three virtual adapters would have produced false Gateway/DNS findings; after the fix, all
three are correctly classified `Virtual`, the real adapter `Physical`, and `Gateway/DNS-missing findings: 0`
on a scan that otherwise found 32 real findings elsewhere.

### Trigger-Start services no longer flagged as failed

`ProcessService`'s `SVC.AutoStopped` finding flagged any `StartMode='Auto'` service found `Stopped`, but WMI's
`StartMode` cannot distinguish trigger-start services (registered to start only on their trigger event,
correctly `Stopped` the rest of the time) from plain automatic ones. Now checks for the presence of a
`HKLM:\SYSTEM\CurrentControlSet\Services\<Name>\TriggerInfo` registry key (the structured signal SCM itself
uses) and excludes trigger-start services from the finding, in addition to the pre-existing
WSearch/SysMain exclusion.

### Correlation rules (C001-C010) are now target-aware and time-aware

Previously, several rules correlated *any* finding sharing a category with *any* finding in another
category, regardless of whether the two were actually causally related:

- **Target-aware**: C001 (CPU x Process) required only "some `ProcessService` finding exists" - including
  `SVC.AutoStopped`, which has nothing to do with CPU saturation. Now requires the specific `PROC.HighCpu`
  ruleId. C003 (Memory x Process) had the same problem and, worse, there was no per-process memory finding
  to correlate against at all; added one (`MEM.ProcessDominant` in `MemoryPressure`, mirroring
  `PROC.HighCpu`'s design: flags a single process holding >=25% of physical memory) so the correlation has
  real evidence to name an actual growing consumer. C004 (Memory x Disk) matched *any* Disk finding,
  including low-capacity findings that have no relationship to paging amplification; narrowed to disk
  *latency* findings specifically (and gave `DiskHealth` a `DISK.Latency.Medium` finding to go with the
  existing `.High` one - a declared-but-unused `mediumLatencyMs` threshold was found in the same pass).
  C009/C010 used *any* `ProcessService` finding (including `PROC.HighCpu`, irrelevant to Update/Security
  posture); narrowed to `SVC.AutoStopped`/`SVC.CrashLoop` specifically. C006 (multiple network layers) fired
  on any 2 Network findings even if both were the same layer (e.g. two separate failed DNS lookups); now
  requires findings from >=2 distinct layers (Gateway/DNS/Adapter-presence).
- **Time-aware**: C007/C008 (crash x resource/driver) could pair a crash event from up to 30 days ago (the
  Full profile's `EventCrash` window) with a resource-pressure reading captured in the same instant - a
  month apart is not "correlated". Added `Get-LsdrFindingObservedUtc`/`Test-LsdrFindingIsRecent` and a
  72-hour default recency window (`Invoke-LsdrCorrelation -RecentEvidenceWindowHours`, overridable, mainly
  for deterministic testing); only crash findings within the window are eligible for C007/C008. This
  required `EventCrash`/`DriverPnp` to actually stamp `temporalContext`/evidence with the real latest event
  timestamp instead of the module's own start time (previously every finding claimed to be "observed" at
  scan time regardless of how old the underlying event actually was).
- Findings with no resolvable timestamp fail open (treated as recent) rather than being silently excluded,
  since most modules report live/instantaneous state and were never retrofitted with `temporalContext`.

Verified with both targeted unit tests (unrelated-category pairs asserted to *not* correlate; genuinely
related pairs asserted to correlate; stale vs. recent crash findings) and live data (C007 correctly fired
for a recent crash cluster alongside live disk pressure on this machine).

### Quick Scan timing

- `CpuKernel`/`MemoryPressure` `sampleSeconds` cut from 20 to 8 in `Profiles/quick.json` (the module-manifest
  floor is 5); `config.default.json`'s parallel (and, confirmed by grep, entirely dead/unread)
  `profiles.quick.cpuSampleSeconds`/`memorySampleSeconds` copy was kept in sync rather than left stale.
- `CpuKernel`'s separate DPC and Interrupt `Get-Counter` calls (3s each = 6s) merged into one call sampling
  both counter paths together (3s total) - this benefits Standard/Full too, not just Quick.
- `SecurityPosture`/`WindowsUpdate` had a `summaryOnly` parameter declared in `Profiles/quick.json` since
  the profiles work but never read by either module - Quick always ran their full (slower) checks anyway.
  Wired up: `WindowsUpdate` skips the WindowsUpdateClient event-log history query and cache-size filesystem
  walk; `SecurityPosture` skips Firewall/BitLocker/local-admin-enumeration/Defender-exclusion checks,
  keeping AV/Defender signature age, real-time-protection status, and UAC (cheap, kept unconditionally).
- Measured impact on this machine: `CpuKernel` ~26s to ~12s, `MemoryPressure` ~20s to ~9-11s,
  `SecurityPosture` ~2s to under 1s, `WindowsUpdate` ~3s to ~1s. Total Quick Scan wall-clock time is real
  and improved (runs since this change: 41-47s vs. an unpatched CPU+Memory sampling cost alone of ~46s) but
  is now dominated by per-module child-process spawn overhead (9 isolated `powershell.exe` launches per
  Quick scan) inherent to the closed `ChildProcess` module-isolation architecture (see CLAUDE.md) - not
  something this pass changed or was in scope to change.

### Remediate CLI crash (found via testing the ReadOnly-mode block path, not a constructed case)

`lsdr.ps1`'s Remediate branch had two stale/fragile issues independent of each other:

1. Read `$result.status`, which does not exist on `RemediationEngine`'s actual result shape
   (`executionStatus`) - `-Action Remediate` crashed on every invocation. Fixed to `$result.executionStatus`.
2. After that fix, `$result.verification.status` still crashed - `New-LsdrRemediationResult`'s default
   `-Verification` value is a literal `[PSCustomObject]@{}` (used whenever a remediation never reaches
   verification: blocked, previewed, cancelled), and this is the exact same zero-property StrictMode gotcha
   described above, in code this session had already touched once and still got wrong the first time. Fixed
   with the indexer pattern (`.PSObject.Properties['status']`).

Verified live end to end: `-Action Remediate -RemediationId LSDR.REM.ClearDnsCache -WhatIf` (no `-Mode`,
which correctly defaults to `ReadOnly` and blocks the remediation - `Test-LsdrRemediationAllowed`'s intended
behavior, not a bug) now prints `Remediation Result: Failed` cleanly instead of crashing.

### Remediation-gating policy

Per explicit instruction, no code under `Modules/Remediations/**` or `RemediationEngine.psm1`'s execution
logic was added to or changed in this pass beyond the two `lsdr.ps1`-side display-crash fixes above (which
touch how a result is *printed*, not how a remediation *runs*). This reinforces the existing "NotExecuted"
disclosure below: remediations remain implemented and contract-valid but execution-unverified, and should
not be treated as production-ready or exercised for real until a further hardening pass gives them the same
live-data scrutiny this pass gave the diagnostic modules.

## CLI usability fix

`-Action` was `[Parameter(Mandatory)]`, so running `.\lsdr.ps1` with no arguments (e.g. by habit, or from a
shortcut) dropped the user into PowerShell's interactive "Supply values for the following parameters:
Action:" prompt with no indication of what values were valid - confusing, and it fails outright in any
non-interactive context. `-Action` is now optional; omitting it prints a usage/help screen (actions,
one-line descriptions, examples) and exits 0. `ValidateSet` still rejects invalid `-Action` values exactly
as before.

## Workspace reorganization

The original spec/handoff inputs and the as-received legacy reference scripts (`LSDR_Technical_
Documentation_v1.0.zip`, `LSDR_Agent_Handoff_v1.3.zip`, `System-Diagnostics(1)(1).ps1`,
`SystemResourceDiagnostic_v6(1).ps1`, `full-scripts-name-description/`, `prompt.md`) were moved from the
repo root into `Reference/` to separate them from the product. This is distinct from
`Legacy/Incoming/2026-07-24/Aggregate/`, the formal hash-verified quarantine, which was not touched and
still governs the "never import/execute" rule. No code referenced the old root-level paths (only
`AGENTS.md`/`CLAUDE.md` did, in prose); both were updated to point at `Reference/`.

## Scope note: remediation R01-R07 naming

The handoff task list named `R07` as `ClearEventLog`. The remediation scope and IDs were already closed in
`Core/TrustedModules.psd1` (part of "complete" Phase 2), and that set does not include an event-log
remediation - its seventh entry is `LSDR.REM.RepairSystemFiles`. Implemented the 7 IDs actually in the
trusted registry (`ClearDnsCache`, `RenewDhcpLease`, `RestartAllowedService`, `ClearSafeTempFiles`,
`RepairWindowsUpdateServices`, `ClearWindowsUpdateDownloadCache`, `RepairSystemFiles`) rather than expanding
the closed remediation scope.

## NotExecuted / known gaps (do not claim these as verified)

- **No remediation was actually executed against live system state.** `R01`-`R07` were verified via: manifest/contract
  schema compliance, static safety checks (allowlist gating, no path traversal, no prohibited commands),
  and code review - not by actually flushing DNS, restarting a service, deleting temp files, resetting the
  Windows Update cache, or running `sfc /scannow` for real. Diagnostics (read-only by architecture) were
  run for real; remediations (state-changing) were deliberately not, to avoid changing this machine's state
  as a side effect of a verification pass.
- `Tests/Integration/`, `Tests/Performance/`, and `Tests/Fixtures/` remain empty - these test layers named
  in `AGENTS.md` are still unbuilt.
- `RemediationEngine`'s interactive-approval path (`Show-LsdrRemediationPreview`/`Confirm-LsdrAction`) is
  wired but not exercised by any test or this session's live run (would require interactive stdin).
- `Templates/DiagnosticModule` and `Templates/RemediationModule` scaffolds are still empty.
- `DiskHealth`'s `quickMode`/`deepAnalysis` parameters remain accepted-but-unused (passing them is
  harmless - modules ignore properties they don't read - but they don't yet change behavior). Corrected from
  an earlier version of this note: `ProcessService`'s `topConsumers` *is* read and does control the
  top-consumer list length; it was previously listed here in error.
- No disposable Windows VM evidence exists for this run; "Production Ready" is not claimed.
- **"Diverse real machines" (hardening-cycle ask) and per-module false-positive-rate measurement were not
  literally done** - this environment has exactly one real Windows machine available. In its place: (a) the
  one real machine available was used as a genuine, unscripted data source rather than a constructed fixture
  - its actual VMware/WARP virtual adapters, actual trigger-start-eligible stopped services, actual low-disk
  drives, and actual crash/PnP event history are what the network-classification, correlation, and
  Idle-exclusion fixes above were verified against, and each fix was driven by a real anomaly this machine
  produced, not a hypothetical; (b) `Tests/Unit/DiagnosticsEngine.Tests.ps1` covers varied *synthetic*
  finding combinations (unrelated-category pairs, stale vs. recent evidence, single- vs. multi-layer network
  issues) as a fast, repeatable proxy for the false-positive/false-negative behavior a fleet of machines
  would otherwise be needed to exercise. Neither substitutes for running the toolkit against a genuinely
  diverse fleet (different OEMs, VPN/AV/EDR stacks, domain-joined configurations, laptops on battery, etc.) -
  that remains a real gap, and closing it further would be the next reasonable step in this direction.
