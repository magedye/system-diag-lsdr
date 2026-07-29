# CLAUDE.md

This file provides guidance to Claude Code (claude.ai/code) when working with code in this repository.

## What this repository is

The **LSDR Toolkit** (Local System Diagnostic and Remediation Toolkit): a production-quality,
local-first, **Windows PowerShell 5.1** diagnostics-and-remediation product. Engineering MVP `0.1.0`.
No resident service, no GUI, no network dependency — a single-process orchestrator that launches
isolated child-process modules and persists everything as JSON/JSONL.

Current build state: `Core/` engine, all 11 diagnostic modules (D01–D11), and all 7 remediation modules
(R01–R07) are implemented, wired end-to-end (trust registry, contract validation, profile/scenario
parameter threading, per-module result persistence), and smoke-tested live against real Windows
PowerShell 5.1. `Tools/Build-Release.ps1` packages a distributable ZIP into `dist/`. See
[Docs/STATUS.md](Docs/STATUS.md) for the current verification results and known gaps (e.g.
`Templates/DiagnosticModule` and `Templates/RemediationModule` scaffolds, and `Tests/Integration`/
`Tests/Performance`, are still empty).

The original spec/handoff inputs and the legacy reference scripts, as received, now live under
`Reference/` (moved out of the repo root to separate them from the product) — this is distinct from
`Legacy/Incoming/2026-07-24/Aggregate/`, the formal hash-verified quarantine described below.

## Reading the authoritative specification

The binding spec lives inside two ZIPs under `Reference/`, not as loose files. Extract before consulting:

```powershell
Expand-Archive -Path .\Reference\LSDR_Technical_Documentation_v1.0.zip -DestinationPath $env:TEMP\lsdr_docs -Force
Expand-Archive -Path .\Reference\LSDR_Agent_Handoff_v1.3.zip           -DestinationPath $env:TEMP\lsdr_handoff -Force
```

**Precedence when documents conflict** (highest first):

1. `LSDR_Agent_Handoff_v1.3/02_Production_Implementation_Agent_Request_v1.3.md`
2. `LSDR_Agent_Handoff_v1.3/01_Authoritative_Aggregate_Source_Review_v1.3.md`
3. `LSDR_Technical_Documentation_v1.0/LSDR_Technical_Specification_v1.0.md`
4. Other files in `LSDR_Technical_Documentation_v1.0/` (docs `00`–`19`, `schemas/`, `examples/`)
5. The two aggregate PowerShell scripts under `Legacy/` — quarantined reference only, never authoritative

Product, architecture, scope, storage, module count, remediation scope, and roadmap decisions are
**closed**. Do not re-litigate them and do not expand the MVP with roadmap (Document 13) features.

## Commands

The runtime targets **Windows PowerShell 5.1** (`powershell.exe`), even though this workspace's default
shell is PowerShell 7 (`pwsh.exe`). Test on 5.1 where possible.

```powershell
# Run all Pester tests (Pester 5.x)
Invoke-Pester -Path .\Tests
# or via the wrapper (defaults to .\Tests\Unit)
.\Tools\Run-Tests.ps1 -TestPath .\Tests

# Run a single test file or a single test by name
Invoke-Pester -Path .\Tests\Unit\<Name>.Tests.ps1
Invoke-Pester -Path .\Tests\Unit\<Name>.Tests.ps1 -FullNameFilter '*<describe or it text>*'

# Static analysis (must be Error-free with no unapproved suppressions)
Invoke-ScriptAnalyzer -Path . -Recurse -Settings .\PSScriptAnalyzerSettings.psd1

# Run the toolkit
.\lsdr.ps1 -Action Doctor
.\lsdr.ps1 -Action Scan -Profile Quick -Mode ReadOnly
.\lsdr.ps1 -Action Scenario -Scenario SlowComputer
.\lsdr.ps1 -Action Remediate -RemediationId LSDR.REM.ClearDnsCache -WhatIf   # preview only
.\lsdr.ps1 -Action Modules   # list the registered module catalog
.\lsdr.ps1 -Action History   # list past runs from %LOCALAPPDATA%\LSDR
```

Test layers to keep green: Unit, Contract (every module manifest/IO/timeout/size), Integration, **Safety**
(read-only baseline unchanged, no reparse-point traversal, allowlist-only service restart), Security
(injection/JSON-bomb/tamper), and Performance. Windows-only tests that cannot run in the current environment
must be marked `NotExecuted` — **never claim an unexecuted test passed**, and do not claim "Production Ready"
without the specified disposable Windows VM evidence.

## Architecture

`lsdr.ps1` is a thin entry point only: it parses `-Action` (`Doctor|Scan|Scenario|Remediate|Compare|
Baseline|Report|Modules|History|Maintenance`), imports every `Core/*.psm1` module, builds a runtime
context, and dispatches to the matching Core function. It contains no diagnostic or remediation logic —
put that logic in `Core/` or in a module package, never in `lsdr.ps1`.

**`Core/` engine** (PowerShell modules, `.psm1`):

- `Bootstrap` — detects OS family/build/architecture, validates the platform is supported
  (Windows 11 or Windows 10 22H2/build 19045+, x64 only), checks elevation, builds the runtime context
  object that every other Core module and dispatch branch consumes.
- `Config` — loads `config.default.json` merged with user overrides into the effective config
  (`Get-LsdrEffectiveConfig`).
- `Contracts` — the canonical schema/shape definitions for run manifests, module I/O, findings,
  metrics, and results; validated against `Schemas/*.schema.json`.
- `ModuleRegistry` — discovers `module.json` manifests under `Modules/Diagnostics/*` and
  `Modules/Remediations/*` **without executing module code**, and resolves them against
  `Core/TrustedModules.psd1`. Discovery must reject every path under `Legacy/**`.
- `ModuleRunner` — launches each module in a fresh `powershell.exe -NoProfile -NonInteractive` child
  process, writes a JSON input file and reads a JSON output file, enforces `timeoutSeconds` from the
  module manifest, captures stdout/stderr and exit code, and validates/size-caps the output before
  accepting it (`Invoke-LsdrModule`, `Invoke-LsdrModuleSet`). A module failure or timeout produces a
  well-formed `Failed`/`TimedOut`/`Partial` result object rather than crashing the run
  (failure containment) — see `Core/ModuleRunner.psm1`.
- `DiagnosticsEngine` — orchestrates a scan (`Invoke-LsdrScan`): resolves the module list for a
  profile/scenario, runs them via `ModuleRunner`, aggregates findings/metrics, and applies the fixed
  correlation rules C001–C010. A single threshold breach can never alone produce a `Confirmed`
  conclusion — confidence requires corroborating evidence from more than one signal.
- `RemediationEngine` — the equivalent orchestrator for `-Action Remediate`; currently has no
  remediation packages under `Modules/Remediations/` to execute.
- `Storage` — writes/reads the on-disk JSON/JSONL layout under `%LOCALAPPDATA%\LSDR` (or
  `-DataPath` override): `Runs\YYYY\MM\<RunId>\`, `Baselines\`, `Reports\`, `Temp\<RunId>\`.
- `Audit` — appends hash-chained entries to `Audit\audit-YYYY-MM.jsonl` for every action.
- `Comparison` — two-run diffing for `-Action Compare`.
- `Reporting` — renders a completed scan result to Console/Json/Text/Html (`Export-LsdrReport`).
- `Security` — input/path validation, traversal rejection, JSON size/depth enforcement.
- `UI` — the only Core module permitted to use `Write-Host` (interaction layer); everything else
  returns structured objects and leaves formatting to `UI`/`Reporting`.

**Module packages** — `Modules/Diagnostics/<ModuleId>/` (e.g. `CpuKernel`, `DiskHealth`, `DriverPnp`,
`EventCrash`, `MemoryPressure`, `NetworkDns`, `PortsConnections`, `ProcessService`, `SecurityPosture`,
`Snapshot`, `WindowsUpdate`) and the not-yet-populated `Modules/Remediations/<RemediationId>/`. Each
package is: a sidecar `module.json` manifest (schema in `Schemas/module-manifest.schema.json` /
`remediation-manifest.schema.json`), an `Invoke.ps1` entry point taking `-InputPath`/`-OutputPath`
(remediations additionally get `Verify.ps1`/`Rollback.ps1`), a `README.md`, and `Tests/`. `module.json`
carries the module's own thresholds/timeouts/trust metadata and must be discoverable by
`ModuleRegistry` **without running any code in the package**. Trusted module IDs are the allowlist in
`Core/TrustedModules.psd1` — a manifest not listed there is not trusted regardless of what's on disk.

**Config layering**: `config.default.json` (runtime/paths/profile sample windows/thresholds/privacy/
retention/remediation defaults) is the base; `Profiles/{quick,standard,full}.json` selects which modules
and sample durations a profile runs; `Rules/thresholds.default.json`, `Rules/service-allowlist.json`,
`Rules/port-context.json`, and `Rules/privacy-patterns.json` hold the fixed rule tables consumed by
`DiagnosticsEngine` and `Security`; `Scenarios/scenarios.json` maps symptom scenarios (e.g.
`SlowComputer`) to a module subset.

**Scope of the MVP**: 11 diagnostic modules (D01–D11), 7 atomic low/medium-risk remediations (R01–R07),
Quick/Standard/Full/Custom profiles plus 10 scenarios, three modes (ReadOnly / Operator / Developer),
and JSON/JSONL storage with history, baseline, two-run comparison, audit chain, and reports.

Build order (from spec Document 12): repository/governance → bootstrap/config/contracts/storage → trust
+ registry + isolated runner → D01–D11 → profiles/scenarios/correlation → reporting/history/baseline/
compare → R01–R07 remediations → CLI/TUI + release hardening. All of these are implemented; remaining
work is the disposable-Windows-VM evidence and the still-empty `Tests/Integration`/`Tests/Performance`
layers (see [Docs/STATUS.md](Docs/STATUS.md)). **Do not start by converting the legacy monolith.**

## Legacy quarantine — hard rule

- `Legacy/Incoming/2026-07-24/Aggregate/` holds the two aggregate scripts byte-for-byte under their
  original filenames, plus `quarantine-manifest.json` recording SHA-256, size, source date, role, and
  `QuarantinedReferenceOnly` disposition. Verify hashes on any further intake; if either differs, stop
  and report — do not substitute:
  - `System-Diagnostics(1).ps1` → `67833a5498fdaea62ce563225b8c6d8800587200ce2d1c7a45d20a10f5273267`
  - `SystemResourceDiagnostic_v6.ps1` → `afd0a716a3e1baff8c3214c1d6adb5c705dbe95a6608bde0f90ab5132799556b`
- **Never** import, dot-source, discover, or execute legacy scripts (or the `Reference/`-held copies —
  `Reference/System-Diagnostics(1)(1).ps1`, `Reference/SystemResourceDiagnostic_v6(1).ps1`, or
  `Reference/full-scripts-name-description/` wrapper examples) from production, tests, onboarding, or
  demos. `ModuleRegistry` discovery must reject every path under `Legacy/**`.
  `Reference/full-scripts-name-description/` illustrates legacy per-symptom wrapper scripts that
  dot-source the monolith — reference for naming/description only, not the pattern to build.
- Adapt only the minimum reviewed **read-only** algorithms from the legacy scripts; separate collection
  from analysis and Windows adapters from pure rule logic. Do not lift a function that mixes collection,
  rendering, persistence, prompts, or state change.
- Two required static safety checks (see `Tests/Safety/LegacyQuarantine.Tests.ps1`): (1) no production
  file imports/references `Legacy/**`; (2) prohibited commands (below) do not appear in diagnostic/
  remediation packages.

## Coding conventions specific to this project

- Windows PowerShell 5.1 syntax only; avoid PS7-only operators/APIs. English identifiers, help, enums,
  and contract fields. UTF-8 source. `#requires -Version 5.1`; do **not** use
  `#requires -RunAsAdministrator` for diagnostics that can degrade gracefully.
- `Set-StrictMode -Version Latest`; no global mutable state — pass a read-only runtime context
  explicitly.
- Approved `Verb-Noun` names, `[CmdletBinding()]`, typed/validated parameters and parameter sets at
  public boundaries. Remediation entry points use `SupportsShouldProcess`. Never accept `ScriptBlock`
  from config/user.
- Return structured objects; formatting belongs to `UI`/`Reporting`. Core/business logic uses structured
  logging, not `Write-Host` (only `Core/UI.psm1` and `lsdr.ps1` are exempt in
  `PSScriptAnalyzerSettings.psd1`). No implicit output from helpers (assign / `Out-Null` / explicit
  return).
- Prefer structured Windows interfaces (CIM, Event Log fields, exit codes) over locale-sensitive text
  parsing. Treat unavailable SMART/counters/protected properties as `DataQuality=Unavailable`, not a
  health failure. Never bury errors with `SilentlyContinue`.
- UTC ISO-8601 timestamps (`yyyy-MM-ddTHH:mm:ss.fffZ`), invariant numeric serialization, enforced max
  JSON depth/size (module output capped at 5 MiB, see `ModuleRunner`), deterministic IDs (PID + process
  start time for sampled process identity). Never serialize credentials, keys, tokens, or secure
  strings.
- Filesystem: canonicalize paths, use `-LiteralPath`, reject traversal outside approved roots, avoid
  reparse-point traversal, and write atomically (temp file in same dir + rename).

## Prohibited in all project code (not even hidden/experimental)

`Invoke-Expression`, `-EncodedCommand`/encoded commands, execution-policy changes/bypass, remoting,
download-and-execute or dynamic code loading, unmanaged P/Invoke, plaintext credentials, and broad
`catch` blocks that falsely report success. Also forbidden as features: generic "Fix All"/auto-fix,
generic rollback, arbitrary process kill, service stop/disable/startup change, port/firewall changes,
any Defender change, driver install/update/rollback, full network-stack reset, restart scheduling,
power-plan/disk optimization, registry repair, forced Explorer/browser restart, audit-policy changes,
scheduled-task persistence, internet download/speed tests, SQLite (post-MVP), GUI, and remote
management.
