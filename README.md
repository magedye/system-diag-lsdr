# LSDR Toolkit

LSDR (Local System Diagnostic and Remediation Toolkit) is a local-first Windows
PowerShell toolkit for collecting structured system diagnostics, correlating
related findings, storing scan history, generating reports, and running a small
allowlisted set of atomic remediations.

> **Current status:** engineering MVP `0.1.0`. The diagnostic path is implemented
> and has been exercised on Windows PowerShell 5.1. The project is **not yet
> production-ready**: live remediation validation, disposable-VM evidence,
> integration/performance test layers, and several implementation gaps listed
> below remain outstanding.

## What is implemented

- A thin CLI entry point plus a 13-option console TUI when no action is
  supplied, with scans, symptom scenarios, findings/history review,
  recommendation-driven remediation, comparisons, reports, and Doctor.
- Two first-class Favorites investigations for CPU and RAM usage. Each offers
  Quick/Standard/Deep/Custom sampling, ranks the related processes and
  applications, records PID + start-time identity, and optionally exposes the
  executable path with unavailable/protected data handled explicitly.
- A parameterized port/connection Favorite for TCP/UDP discovery, local or
  remote port and PID filters, process/owner/service/parent mapping, and
  user-supplied available-port ranges. It has no fixed target port.
- 11 read-only diagnostic modules and 7 low/medium-risk remediation modules.
- Quick, Standard, Full, and Custom profiles, plus 10 symptom scenarios.
- Fresh `powershell.exe` child-process isolation for every module, with timeouts,
  JSON file input/output, output-size checks, and contract validation.
- Fixed correlation rules C001-C010, including target-aware and time-aware
  correlation. A single threshold cannot produce a `Confirmed` conclusion.
- Local JSON/JSONL persistence, per-module results, named baselines, comparison,
  Console/JSON/Text/HTML reports, and hash-chained monthly audit logs.
- A declarative feedback loop in `Rules/remediation-links.json`: finding →
  applicable atomic action or manual guidance → preview/approval → built-in
  verification → targeted diagnostic rescan.
- A trusted built-in module registry and explicit rejection of all `Legacy/**`
  paths.
- No resident service, GUI, telemetry, remote management, or required network
  service. Online network tests are disabled by default.

## Requirements

- x64 Windows 10 22H2 (build 19045 or later) or Windows 11.
- Windows PowerShell 5.1 (`powershell.exe`) for the supported runtime.
- Permission to write to `%LOCALAPPDATA%\LSDR`, or to a directory supplied with
  `-DataPath`.
- Administrator elevation is optional for diagnostics. Modules should degrade
  when protected data is unavailable.
- Administrator elevation is required by five of the seven remediation
  manifests.

PowerShell 7 is useful for development and currently hosts the Pester 6 test
suite, but it is not the product's target runtime.

## Getting started

Use either the source tree or extract the currently packaged
`dist/LSDR-0.1.0.zip`. Open **Windows PowerShell 5.1** in the product directory:

```powershell
# Open the interactive console menu
.\lsdr.ps1

# Verify the local environment
.\lsdr.ps1 -Action Doctor

# Run the default read-only triage scan
.\lsdr.ps1 -Action Scan -Profile Quick -Mode ReadOnly

# Choose a scan interactively
.\lsdr.ps1 -Action Scan -Guided

# Store data outside the default location
.\lsdr.ps1 -Action Scan -Profile Quick -Mode ReadOnly -DataPath 'D:\LSDR-Data'

# Scripted CPU investigation with paths, a 15-second sample, and 12 process rows
.\lsdr.ps1 -Action Scan -Profile Quick -Scenario HighCpu -Mode ReadOnly `
  -IncludeProcessPaths -ResourceSampleSeconds 15 -ResourceTopConsumers 12

# General service-health scan: keep the aggregate count but show at most 5 services
.\lsdr.ps1 -Action Scan -Profile Standard -Mode ReadOnly `
  -StoppedServiceFindingLimit 5

# Compact console output (all evidence is still stored)
.\lsdr.ps1 -Action Scan -Profile Quick -Mode ReadOnly -ConsoleView Summary

# Detailed console output capped independently by section
.\lsdr.ps1 -Action Report -ReportFormat Console -ConsoleView Detailed `
  -ConsoleFindingLimit 10 -ConsoleRecommendationLimit 5
```

`HighCpu` and `HighMemory` suppress stopped automatic-service findings because a
stopped service does not consume CPU or memory. `HighCpu` still retains repeated
service-crash history because a restart loop can contribute to load. Use
`-IncludeStoppedServiceHealth` only when that wider context is intentionally
required. `-StoppedServiceFindingLimit 0` keeps aggregate service metrics without
creating one finding/recommendation per service.

The CPU/RAM favorites use the compact scan summary and then render their
resource-focused process view, avoiding the previous duplicate full report.
Console limits affect presentation only and never discard stored findings.

Choose the Standard ZIP for environments that permit its unsigned scripts. RemoteSigned can block Internet-marked unsigned files. Choose the optional Signed ZIP for managed AllSigned environments with an approved, trusted publisher. The product respects the host policy. See [distribution notices](NOTICE.md) for the profile and verification details.

## CLI actions

| Action | Current behavior |
|---|---|
| `Doctor` | Checks the Windows build/architecture, PowerShell version, elevation, data-directory write access, and required Core files. |
| `Scan` | Runs `Quick`, `Standard`, `Full`, or `Custom`; `-Guided` starts the interactive selector. |
| `Scenario` | Runs the modules assigned to a known symptom scenario, using Standard-profile parameters plus symptom-specific scope controls. |
| `Modules` | Lists the 18 trusted diagnostic and remediation packages discovered from their manifests. |
| `History` | Shows up to 50 stored scan manifests, newest first. |
| `Baseline` | Copies the selected or latest run into a timestamped named baseline. |
| `Compare` | Compares the selected/latest run with the previous run or a named baseline. |
| `Report` | Regenerates a Console, JSON, Text, or HTML report from the selected/latest stored run. |
| `Remediate` | Previews or dispatches one trusted remediation. Interactive execution requires exact `Yes` confirmation. `-NonInteractive` requires matching `-ApproveRisk`; Medium risk also requires `-Target`. Completed actions run built-in verification and a targeted diagnostic rescan. |
| `Maintenance` | **Placeholder only:** currently prints completion but does not enforce retention or remove old data. |

Useful examples:

```powershell
# List the exact registered IDs
.\lsdr.ps1 -Action Modules

# Run selected diagnostic modules
.\lsdr.ps1 -Action Scan -Profile Custom -Mode ReadOnly `
  -ModuleIds LSDR.DIAG.Snapshot,LSDR.DIAG.DiskHealth

# Run a symptom-focused scan
.\lsdr.ps1 -Action Scenario -Scenario SlowComputer -Mode ReadOnly

# Work with stored runs
.\lsdr.ps1 -Action History
.\lsdr.ps1 -Action Baseline -BaselineName Healthy
.\lsdr.ps1 -Action Compare -BaselineName Healthy
.\lsdr.ps1 -Action Report -ReportFormat Html
```

Use `-RunId <guid>` with `Baseline`, `Compare`, or `Report` to select a run
instead of using the latest one. Use `Get-Help .\lsdr.ps1 -Full` for the complete
parameter help.

## Interactive workflow

Launching `.\lsdr.ps1` opens this workflow:

1. Open **Favorites and commonly used**, or choose a normal workflow directly.
2. Run Quick, Standard, Full, symptom-based, or Custom diagnostics.
3. Review findings from a stored run.
4. Review registered remediation choices separately from manual guidance.
5. Inspect the exact target, risk, changes, duration, administrator need,
   restart possibility, reversibility, and verification method.
6. Preview one action without changing system state.
7. In Operator/Developer mode, explicitly approve that one action.
8. Save the remediation result, run its package verification, and rerun only
   the relevant diagnostic modules.
9. Mark the selected `ruleId + targetKey` as `Resolved`, `Persistent`, or
   `Unknown` when a source finding was supplied.

`ReadOnly` mode allows previews but blocks execution. Security, driver,
firewall, Defender, arbitrary process/service, port, and other out-of-scope
findings remain guidance; the TUI does not manufacture a “Fix” for them.

### Favorites and commonly used

Main-menu option 1 opens a persistent favorites list. Its initial commonly
used items are CPU usage/processes/paths, RAM usage/processes/paths, port and
connection discovery, Quick scan, Slow Computer, Network/DNS, latest findings,
and the recommended remediation center.

- `Add an item to favorites` selects from trusted profiles, all 10 scenarios,
  registered diagnostic modules, reports, comparison, module catalog, Doctor,
  and the remediation center.
- `Remove an item from favorites` removes any current entry; an intentionally
  empty list remains empty.
- Duplicate IDs are removed and unknown/invalid IDs are ignored.
- Arbitrary commands, script paths, and untrusted module IDs cannot be added.

The selection is stored atomically in
`%LOCALAPPDATA%\LSDR\UI\favorites.json`, or under the selected `-DataPath`.
Existing non-empty version-1 favorite selections are migrated once to add the
resource investigations. Version-2 selections receive the generic port
investigation once; an intentionally empty list remains empty.

### CPU and RAM favorite investigations

The two resource favorites provide these scan choices:

| Choice | Sample | Process limit |
|---|---:|---:|
| Quick | 8 seconds | 10 |
| Standard | 60 seconds | 20 |
| Deep | 120 seconds | 30 |
| Custom | 5–120 seconds | 20 |

CPU process percentages are calculated from CPU-time change during the scan
window and normalized by logical processor count; they are not cumulative
seconds since process startup. RAM uses a point-in-time working-set ranking.
Each result shows application description, process name, PID, UTC start time,
and executable path. Protected, exited, or inaccessible processes remain in the
result with path quality reported as unavailable.

Executable paths may contain user-specific directory names. The favorite
therefore warns before collecting them, marks those metrics `Moderate`, and
stores them only under the local LSDR data root. After each scan the TUI shows:

- safe manual handling choices;
- diagnosis-linked remediation previews and registered atomic actions, when
  applicable;
- manual guidance for findings that have no approved remediation;
- JSON export or another scan for verification.

LSDR deliberately does not kill processes, change process priority, or invent
an automatic CPU/RAM “optimizer.” Known applications can be closed or repaired
through their own UI after saving work; protected or unknown processes remain
guidance for further driver/security investigation.

### Port detection and process mapping

The third Favorites preset is a read-only network endpoint investigation. It
offers:

- listening TCP and UDP endpoints;
- established or all-state TCP connections;
- a local port supplied at runtime;
- a remote TCP port supplied at runtime;
- an owning PID supplied at runtime;
- the first unused local port inside a range and protocol scope supplied at
  runtime;
- review of the latest stored port investigation.

Endpoint results can include the application, process, PID + UTC start-time
identity, executable path, owner, associated Windows services, session context,
and a parent chain bounded to eight levels. Command lines are deliberately not
stored because they may contain credentials or tokens.

No target port or “suspicious port” list is embedded in the diagnostic logic.
Low-severity review findings use wildcard exposure plus process/session/service
context; a port number alone never determines risk. Available-port discovery is
a local snapshot and does not reserve the returned port.

The same capability is available non-interactively:

```powershell
# Ask the operator instead of embedding a port number
$localPort = [int](Read-Host 'Local port')
.\lsdr.ps1 -Action Scan -Profile Custom -Mode ReadOnly `
  -ModuleIds LSDR.DIAG.PortsConnections `
  -PortProtocol Both -PortConnectionScope All `
  -LocalPortFilter $localPort `
  -IncludePortProcessDetails -IncludePortOwner -IncludePortParentChain

# Inspect a user-supplied range; no default range is assumed
$rangeStart = [int](Read-Host 'Range start')
$rangeEnd = [int](Read-Host 'Range end')
.\lsdr.ps1 -Action Scan -Profile Custom -Mode ReadOnly `
  -ModuleIds LSDR.DIAG.PortsConnections `
  -PortProtocol TCP -FindAvailablePort `
  -PortRangeStart $rangeStart -PortRangeEnd $rangeEnd
```

Process termination, stop-by-port, `taskkill`, firewall changes, and active web
probing from the supplied command reference were not incorporated. They
conflict with the closed MVP safety policy. The UI instead directs the operator
to the application's supported binding configuration and offers a broader
Security Concern diagnostic followed by a repeat scan.

## Scan profiles

| Profile | Modules | Current profile parameters | Declared target |
|---|---:|---|---:|
| Quick | 9 | 8-second CPU/memory samples, 24-hour event window, summary security/update checks; skips Ports/Connections and Driver/PnP | 60 seconds |
| Standard | 11 | 60-second CPU/memory samples, 7-day event window, full local checks | 5 minutes |
| Full | 11 | 120-second CPU/memory samples, 30-day event window, expanded result limits | 10 minutes |
| Custom | User-selected | No profile-specific parameters; `-ModuleIds` is required | Not fixed |

Target durations are profile metadata, not hard guarantees. Modules execute
serially in isolated Windows PowerShell processes.

## Symptom scenarios

The implemented scenario IDs are:

| ID | Focus |
|---|---|
| `SlowComputer` | CPU, memory, disk, services, events, and update context |
| `HighCpu` | Process workload versus kernel/driver or repeated service-crash activity; unrelated stopped services are excluded |
| `HighMemory` | Process dominance, commit pressure, paging, and disk context; unrelated stopped services are excluded |
| `DiskSlowOrFull` | Capacity, latency, reliability, and update context |
| `NetworkOrDns` | Adapter, gateway, DNS, listening-port, and security context |
| `AppCrashOrHang` | Crash/hang events and resource pressure |
| `UnexpectedRestartOrBsod` | Bugcheck, power, driver, disk, and update context |
| `DriverOrDeviceProblem` | PnP/driver state and recent events/updates |
| `WindowsUpdateFailure` | Update services, cache indicators, capacity, and events |
| `SecurityConcern` | Local security posture, ports, processes, events, and drivers |

## Diagnostic catalog

All diagnostic manifests currently declare `requiresAdmin: false` and
`requiresInternet: false`.

| Module ID | Purpose |
|---|---|
| `LSDR.DIAG.Snapshot` | OS, hardware, uptime, reboot, page-file, disk, adapter, and top-level memory context |
| `LSDR.DIAG.CpuKernel` | Sustained CPU, interval process load, stable PID/start identities, optional application paths, interrupt, and DPC indicators |
| `LSDR.DIAG.MemoryPressure` | Available memory, commit, paging, dominant consumers, stable identities, and optional application paths |
| `LSDR.DIAG.DiskHealth` | Capacity, latency, active time, queue, I/O consumers, and reliability events |
| `LSDR.DIAG.NetworkDns` | Adapter/configuration, gateway, DNS, and configured target checks |
| `LSDR.DIAG.ProcessService` | Resource-heavy processes plus independently scoped stopped-service health and crash-loop history |
| `LSDR.DIAG.PortsConnections` | Parameterized TCP/UDP endpoint discovery, local/remote port or PID filters, process/owner/service/parent mapping, and user-supplied available-port ranges; no fixed target or state change |
| `LSDR.DIAG.EventCrash` | Application errors/hangs, WER, bugchecks, power events, and crash clusters |
| `LSDR.DIAG.DriverPnp` | Problem devices, abnormal drivers, PnP failures, and driver-event context |
| `LSDR.DIAG.SecurityPosture` | Read-only Defender, Firewall, BitLocker, UAC, admin, and exclusion inspection |
| `LSDR.DIAG.WindowsUpdate` | Service state, pending reboot, update history/cache indicators, and update age |

Unavailable counters, protected properties, or unsupported local interfaces are
reported as reduced/unavailable data quality rather than automatically treated
as a health failure.

## Remediation catalog and warning

| Remediation ID | Risk | Admin | Current action |
|---|---|---:|---|
| `LSDR.REM.ClearDnsCache` | Low | No | Flushes the local DNS client cache |
| `LSDR.REM.ClearSafeTempFiles` | Low | No | Deletes old files only under the current user's resolved temp directory |
| `LSDR.REM.RenewDhcpLease` | Medium | Yes | Releases and renews one exact DHCP-enabled interface GUID; never all adapters by default |
| `LSDR.REM.RestartAllowedService` | Medium | Yes | Restarts one configured allowlisted service |
| `LSDR.REM.RepairWindowsUpdateServices` | Medium | Yes | Restarts Windows Update, BITS, and Cryptographic Services in a fixed order |
| `LSDR.REM.ClearWindowsUpdateDownloadCache` | Medium | Yes | Renames the update download cache to a timestamped backup and recreates it; this is the only package with a rollback script |
| `LSDR.REM.RepairSystemFiles` | Medium | Yes | Runs `sfc.exe /scannow`; a restart is marked possible |

The default `ReadOnly` mode blocks execution but permits a read-only preview:

```powershell
.\lsdr.ps1 -Action Remediate `
  -RemediationId LSDR.REM.ClearDnsCache `
  -Mode ReadOnly -WhatIf
```

For scripted execution, approval is explicit and exact:

```powershell
.\lsdr.ps1 -Action Remediate `
  -RemediationId LSDR.REM.RenewDhcpLease `
  -Mode Operator -NonInteractive `
  -ApproveRisk Medium `
  -Target '<exact-interface-guid>'
```

Do **not** execute these remediations on production systems yet. Their
manifests, contracts, and static safety properties are tested, but none of the
seven has been executed against live system state during the recorded
verification cycle. The interactive approval path is also untested.

## Architecture

```text
lsdr.ps1
  └─ Core engine (13 trusted .psm1 modules)
      ├─ manifest-only registry and trusted allowlists
      ├─ diagnostics/remediation orchestration
      ├─ child powershell.exe process per package
      │   └─ JSON input → Invoke.ps1 → validated JSON output
      ├─ C001-C010 correlation
      └─ storage, audit, comparison, reporting, and CLI UI

Modules/
  ├─ Diagnostics/<Module>/module.json + Invoke.ps1
  └─ Remediations/<Module>/module.json + Invoke.ps1 + Verify.ps1
```

The runner contains module failure so one failed or timed-out diagnostic does
not crash the whole scan. Run status is `Completed` only when all selected
modules complete cleanly, `Partial` when some are failed/timed out/degraded, and
`Failed` when none run successfully.

## Data and configuration

The default data root is `%LOCALAPPDATA%\LSDR`; `-DataPath` overrides it.

```text
%LOCALAPPDATA%\LSDR\
  ├─ config.user.json
  ├─ UI\favorites.json
  ├─ Runs\YYYY\MM\<RunId>\
  │   ├─ run.json
  │   ├─ findings.json
  │   ├─ metrics.json
  │   ├─ modules\<ModuleId>.json
  │   └─ remediations\<ExecutionId>.json
  ├─ Audit\audit-YYYY-MM.jsonl
  ├─ Baselines\<Name>-<timestamp>\
  ├─ Reports\
  └─ Temp\<RunId>\
```

Defaults come from [`config.default.json`](config.default.json). An optional
`config.user.json` under the selected data root is deep-merged over those
defaults and then validated. It can override thresholds, network test targets,
privacy settings, the service allowlist, and other declared values.

Important current behavior:

- Scan results and module output are persisted as local JSON; completed scan
  temp data is removed.
- Audit entries are appended to monthly JSONL files and linked by SHA-256 hashes.
- Comparison matches findings by `ruleId` and metrics by
  `metricId + targetKey`.
- The configured retention limits are not enforced because `Maintenance` is not
  implemented.
- Treat stored data and exported reports as sensitive. Privacy masking helpers
  exist, but the current persistence/report paths do not apply them.

## Development and verification

Development tools are not runtime dependencies.

```powershell
# Pester 5+ (all current test layers)
.\Tools\Run-Tests.ps1 -TestPath .\Tests

# A single test file
Invoke-Pester -Path .\Tests\Unit\DiagnosticsEngine.Tests.ps1

# Static analysis of product and test code (excluding quarantined/reference code)
$targets = '.\Core', '.\Modules', '.\lsdr.ps1', '.\Tests', '.\Tools'
$targets | ForEach-Object {
    Invoke-ScriptAnalyzer -Path $_ -Recurse `
      -Settings .\PSScriptAnalyzerSettings.psd1
}

# Build the distributable ZIP and SHA-256 manifest
.\Tools\Build-Release.ps1
```

Latest verification performed on 2026-07-29:

- Pester 6.0.1 on PowerShell 7: **212 passed, 0 failed, 0 skipped** across 13
  Unit, 3 Contract, and 1 Safety test files.
- PSScriptAnalyzer over `Core`, `Modules`, and `lsdr.ps1`: **0 errors, 8
  warnings**. The warnings are the existing verb/`ShouldProcess` advisories.
- Real Windows PowerShell 5.1: `Doctor` passed, and a `ReadOnly -WhatIf`
  DNS-cache remediation preview completed with exit code 0, wrote its
  hash-chained audit record and remediation result, and executed no
  state-changing remediation command. A no-argument TUI smoke opened the
  13-option menu and exited through option 13 with exit code 0. Separate
  Windows PowerShell 5.1 smokes added and removed favorites and verified their
  persisted JSON state. Additional live scans verified 10 CPU process rows
  (7 executable paths available) and 20 RAM process rows (17 paths available),
  plus the new Favorites scan-depth and follow-up menus.

See [`Docs/STATUS.md`](Docs/STATUS.md) for the longer implementation and
historical verification record.

## Known limitations

- No live remediation execution or disposable Windows VM safety evidence.
- No Integration, Performance, or fixture-based test suites; those directories
  are not implemented.
- `Maintenance` is a no-op, so configured run/audit/raw retention is not
  automatic.
- `Developer` mode currently does not load the configured external developer
  module path; in practice it has no distinct module-discovery behavior.
- `DiskHealth` accepts `quickMode`/`deepAnalysis`, but those parameters do not
  currently change its collection behavior.
- General privacy masking is not wired into storage or report export.
  Executable-path collection is therefore opt-in at the CLI, explicit in the
  two Favorites, locally stored, and marked Moderate-sensitivity.
- The TUI and non-destructive preview were exercised on this workspace, but not
  yet across the required disposable Windows VM matrix.
- `Templates/DiagnosticModule` and `Templates/RemediationModule` are empty.
- The current release ZIP predates this README and intentionally excludes
  repository/development documentation.

## Legacy quarantine

The two legacy monoliths under
`Legacy/Incoming/2026-07-24/Aggregate/` are provenance-only inputs. They are
hash-recorded in `quarantine-manifest.json` and must never be imported,
dot-sourced, discovered, or executed. Production discovery explicitly rejects
`Legacy/**`, and the Safety tests recheck the recorded hashes and prohibited
references.

The authoritative source specifications and handoff material are retained
separately under [`Reference/`](Reference/). They describe the intended product;
this README describes what the current code actually does.

## License

The owner-controlled LSDR Toolkit and Windows Inspector source is available under the [MIT License](LICENSE). Archived references and quarantined input remain subject to their own rights. See [distribution notices](NOTICE.md) for package exclusions and signing trust requirements.
