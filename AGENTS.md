# AGENTS.md

This file provides guidance to Qoder (qoder.com) when working with code in this repository.

## What this repository is

This is the **LSDR Toolkit** (Local System Diagnostic and Remediation Toolkit) project. The project started with local-first Windows PowerShell 5.1 engineering MVP 0.1.0 and is evolving under the post-MVP scope below.

The original inputs (now collected under `Reference/`, separate from the product):

- `Reference/LSDR_Technical_Documentation_v1.0.zip` — the authoritative, closed specification (20 numbered
  docs, JSON schemas, and non-executable examples).
- `Reference/LSDR_Agent_Handoff_v1.3.zip` — the binding implementation request, source review, source
  inventory (with expected SHA-256 hashes), and the aggregate-source-to-product mapping.
- `Reference/System-Diagnostics(1)(1).ps1` and `Reference/SystemResourceDiagnostic_v6(1).ps1` — the
  original, as-received copies of the **quarantined legacy monolith reference scripts**, kept here for
  provenance. The actual quarantine (with recorded SHA-256, byte-for-byte, original filenames) lives under
  `Legacy/Incoming/2026-07-24/Aggregate/` — see "Legacy quarantine" below. Algorithm references only;
  never the target architecture.
- `Reference/full-scripts-name-description/` — legacy wrapper examples that dot-call a monolithic
  `System-Diagnostics.ps1`. These illustrate legacy behavior and are **not** the pattern to build; the MVP
  must not recreate a monolith.
- `Reference/prompt.md` — the top-level implementation instruction.

**`Core/`, `lsdr.ps1`, and the module catalog now exist** — see "Target architecture" below. This section
records what the original inputs were and where they now live, not the current build state.


## Owner-authorized post-MVP scope

The Owner's 2026-12-02 Architecture, Scope and Execution Authorization opens the previous MVP scope for the Windows Inspector and Network and Data Activity milestones. See [Post-MVP integration plan and acceptance map](Docs/Post-MVP-Integration.md) for the binding scope delta, compatibility decisions and acceptance evidence requirements. The original ZIPs remain the record of the MVP and apply where compatible with this decision.

Preserve the LSDR CLI and use one shared core, evidence model, and governed remediation engine. The Windows Inspector console and its structured automation interface add bounded local discovery, history, terminal and project attribution, comparison, and reporting. The Network and Data Activity milestone starts with local offline SRUM imports. Live SRUM, VSS, per-process measurements and third-party telemetry require separately established feasibility and applicable authority. Windows PowerShell 5.1 remains mandatory; verify PowerShell 7 compatibility where supported.

### Distribution trust policy

Standard builds and development require no signing certificate. Every profile retains SHA-256 inventory verification, safe local paths, trusted module registration and output validation. Standard verification treats Authenticode as optional. Signed profiles enforce it and retain separate AllSigned qualification. Launchers and child hosts inherit the effective Windows PowerShell policy. Do not set or bypass it, install certificates, modify trust stores or remove downloaded-file markers automatically.

The project remains local-first and defaults to read-only. Keep the existing security controls, legacy quarantine, unsupported mutation prohibitions, qualification evidence requirements, and separate release acceptance. Explicitly scoped local candidate commits are authorized; remote delivery and deployment require their applicable Owner authorization.
## Reading the authoritative specification

The specs live inside the ZIPs, not as loose files. Extract them to a scratch location (do not commit the
extraction) before implementing:

```powershell
Expand-Archive -Path .\Reference\LSDR_Technical_Documentation_v1.0.zip -DestinationPath $env:TEMP\lsdr_docs -Force
Expand-Archive -Path .\Reference\LSDR_Agent_Handoff_v1.3.zip           -DestinationPath $env:TEMP\lsdr_handoff -Force
```

**Precedence when documents conflict** (highest first):

1. `LSDR_Agent_Handoff_v1.3/02_Production_Implementation_Agent_Request_v1.3.md`
2. `LSDR_Agent_Handoff_v1.3/01_Authoritative_Aggregate_Source_Review_v1.3.md`
3. `LSDR_Technical_Documentation_v1.0/LSDR_Technical_Specification_v1.0.md`
4. Other files in `LSDR_Technical_Documentation_v1.0/` (docs `00`–`19`, `schemas/`, `examples/`)
5. The two aggregate PowerShell scripts — quarantined reference only

The original MVP decisions apply except for the documented Owner-authorized post-MVP scope delta. Unrelated roadmap features remain out of scope.

## Target architecture (big picture)

Modular single-process orchestrator with **isolated child-process modules** and **file-based JSON/JSONL
persistence**. No resident service, no GUI, no network dependency.

- `lsdr.ps1` — thin entry point: parse params, import trusted Core, build runtime context, dispatch an
  action. Contains no diagnostic/remediation logic.
- `Core/` — the engine as PowerShell modules (`.psm1`): `Bootstrap`, `Config`, `Contracts`,
  `ModuleRegistry`, `ModuleRunner`, `DiagnosticsEngine`, `RemediationEngine`, `Storage`, `Audit`,
  `Comparison`, `Reporting`, `Security`, `UI`, plus `TrustedModules.psd1`.
- `Modules/Diagnostics/<ModuleId>/` and `Modules/Remediations/<RemediationId>/` — each package has a
  sidecar `module.json` manifest, `Invoke.ps1` (and `Verify.ps1`/`Rollback.ps1` for remediations),
  `README.md`, and `Tests/`. **Manifests are discovered without executing module code.**
- **ModuleRunner** launches every module in a fresh `powershell.exe -NoProfile` (`-NonInteractive` for
  non-interactive runs), passes a JSON input path and JSON output path, enforces a timeout, captures
  stdout/stderr and exit code, and **validates the output contract before accepting it**. Raw output is
  masked before storage and disabled by default.
- **DiagnosticsEngine** applies only the fixed correlation rules (C001–C010). A single threshold can never
  produce a `Confirmed` conclusion — confidence requires corroborating evidence.
- Runtime data lives under `%LOCALAPPDATA%\LSDR` (overridable via `-DataPath`): `Runs\YYYY\MM\<RunId>\`,
  `Audit\audit-YYYY-MM.jsonl` (hash-chained), `Baselines\`, `Reports\`, `Temp\<RunId>\`.

**Original MVP compatibility scope:** 11 diagnostic modules (D01–D11), 7 atomic low/medium-risk remediations (R01–R07),
Quick/Standard/Full/Custom profiles plus 10 scenarios, three modes (ReadOnly / Operator / Developer), and
JSON/JSONL storage with history, baseline, two-run comparison, audit chain, and reports.

Build order (from Document 12): repository/governance → bootstrap/config/contracts/storage → trust +
registry + isolated runner → D01–D11 → profiles/scenarios/correlation → reporting/history/baseline/compare
→ R01–R07 remediations → CLI/TUI + release hardening. **Do not start by converting the legacy monolith.**

## Legacy quarantine — hard rule

- Preserve both aggregate scripts byte-for-byte under `Legacy/Incoming/2026-07-24/Aggregate/`, keep original
  filenames, and record SHA-256, size, source date, role, and `QuarantinedReferenceOnly` disposition.
- Expected hashes (verify on intake; if either differs, stop and report — do not substitute):
  - `System-Diagnostics(1).ps1` → `67833a5498fdaea62ce563225b8c6d8800587200ce2d1c7a45d20a10f5273267`
  - `SystemResourceDiagnostic_v6.ps1` → `afd0a716a3e1baff8c3214c1d6adb5c705dbe95a6608bde0f90ab5132799556b`
- **Never** import, dot-source, discover, or execute legacy scripts from production, tests, onboarding, or
  demos. Module/remediation discovery must reject every path under `Legacy/**`.
- Adapt only the minimum reviewed **read-only** algorithms; separate collection from analysis and Windows
  adapters from pure rule logic. Do not lift a function that mixes collection, rendering, persistence,
  prompts, or state change.

## Commands (development-only tooling — none is a runtime dependency)

The runtime targets **Windows PowerShell 5.1** (`powershell.exe`), even though this workspace's default
shell is PowerShell 7 (`pwsh.exe`). Test on 5.1 where possible.

```powershell
# Run all Pester tests (Pester 5.x)
Invoke-Pester -Path .\Tests

# Run a single test file or a single test by name
Invoke-Pester -Path .\Tests\Unit\<Name>.Tests.ps1
Invoke-Pester -Path .\Tests\Unit\<Name>.Tests.ps1 -FullNameFilter '*<describe or it text>*'

# Static analysis (must be Error-free with no unapproved suppressions)
# The wrapper analyzes product code only and excludes Legacy/Reference/dist.
.\Tools\Invoke-LsdrStaticAnalysis.ps1

# Build a clean release package (requires a clean Git tree and records the commit SHA)
.\Tools\Build-Release.ps1

# Run the toolkit once it exists
.\lsdr.ps1 -Action Doctor
.\lsdr.ps1 -Action Scan -Profile Quick -Mode ReadOnly
.\lsdr.ps1 -Action Scenario -Scenario SlowComputer
.\lsdr.ps1 -Action Remediate -RemediationId LSDR.REM.ClearDnsCache -WhatIf   # preview only
.\lsdr.ps1 -Action Maintenance   # apply retention policy
```

Test layers to keep green: Unit, Contract (every module manifest/IO/timeout/size), Integration, **Safety**
(read-only baseline unchanged, no reparse-point traversal, allowlist-only service restart), Security
(injection/JSON-bomb/tamper), and Performance. Windows-only tests that cannot run in the current environment
must be marked `NotExecuted` — **never claim an unexecuted test passed**, and do not claim "Production Ready"
without the specified disposable Windows VM evidence.

## Coding conventions specific to this project

- Windows PowerShell 5.1 syntax only; avoid PS7-only operators/APIs. English-only runtime interfaces and outputs:
  all interactive menus, prompts, Dashboard labels, findings, warnings, errors, recommendations, console
  tables, and HTML/JSON/CSV/text reports must use clear, consistent English (while preserving original OS
  messages, application names, file paths, and source evidence in their original language when required;
  separate localized documentation such as `README-AR.html` may remain outside runtime code). English
  identifiers, help, enums, and contract fields. UTF-8 source. `#requires -Version 5.1`; do **not** use
  `#requires -RunAsAdministrator` for diagnostics that can degrade gracefully.
- `Set-StrictMode -Version Latest`; no global mutable state — pass a read-only runtime context explicitly.
- Approved `Verb-Noun` names, `[CmdletBinding()]`, typed/validated parameters and parameter sets at public
  boundaries. Remediation entry points use `SupportsShouldProcess`. Never accept `ScriptBlock` from config/user.
- Return structured objects; formatting belongs to UI/Reporting. Core/business logic uses structured logging,
  not `Write-Host` (UI may use it for interaction only). No implicit output from helpers (assign / `Out-Null`
  / explicit return).
- Prefer structured Windows interfaces (CIM, Event Log fields, exit codes) over locale-sensitive text
  parsing. Treat unavailable SMART/counters/protected properties as `DataQuality=Unavailable`, not a health
  failure. Never bury errors with `SilentlyContinue`.
- UTC ISO-8601 timestamps, invariant numeric serialization, enforced max JSON depth/size, deterministic IDs
  (PID + process start time for sampled process identity). Never serialize credentials, keys, tokens, or
  secure strings.
- Filesystem: canonicalize paths, use `-LiteralPath`, reject traversal outside approved roots, avoid
  reparse-point traversal, and write atomically (temp file in same dir + rename).

## Prohibited in all project code (not even hidden/experimental)

`Invoke-Expression`, `-EncodedCommand`/encoded commands, execution-policy changes/bypass, remoting,
download-and-execute or dynamic code loading, unmanaged P/Invoke, plaintext credentials, and broad
`catch` blocks that falsely report success. Also forbidden as features: generic "Fix All"/auto-fix,
generic rollback, arbitrary process kill, service stop/disable/startup change, port/firewall changes,
any Defender change, driver install/update/rollback, full network-stack reset, restart scheduling,
power-plan/disk optimization, registry repair, forced Explorer/browser restart, audit-policy changes,
scheduled-task persistence, internet download/speed tests, SQLite (post-MVP), GUI, and remote management.

Two required static safety checks: (1) no production file imports/references `Legacy/**`; (2) prohibited
commands do not appear in diagnostic/remediation packages.

## Execution Efficiency and Stall Prevention

- Run unattended commands in non-interactive mode.
- Apply explicit, proportionate timeouts to external processes, tests, builds, and benchmarks.
- Detect stalled processes, unexpected interactive prompts, and tasks without meaningful progress.
- Do not wait indefinitely for background operations.
- Investigate the cause of a timeout before retrying.
- Bound retries and avoid repeating unsuccessful operations without a material change.
- Track child processes and safely terminate only task-owned processes when necessary.
- Reuse valid verification evidence and prefer targeted regression tests during implementation.
- Reserve comprehensive verification for material changes and final qualification.
- Report timeouts, incomplete execution, and evidence gaps accurately.
- Once acceptance criteria are satisfied, stop. Do not introduce unnecessary work or verification cycles.
