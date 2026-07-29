# Ranked English Script Extraction

This folder contains the 12 actual PowerShell script blocks extracted from
`Reference/all-scripts-one-one.md`. The separate examples-only code block was
not treated as a script.

Ranking favors broadly useful, frequently run, read-only diagnostics. Specialized
and state-changing tools appear later even when their incident impact is high.

| Rank | File | Ranking rationale |
|---:|---|---|
| 1 | `01-System-ProcessMonitor.ps1` | Core, high-frequency CPU, memory, and process triage. |
| 2 | `02-System-Hardware.ps1` | Foundational inventory used to establish host context. |
| 3 | `03-System-Network.ps1` | Frequent connectivity, DNS, latency, MTU, and throughput diagnostics. |
| 4 | `04-System-Security.ps1` | Routine security posture and local forensic triage. |
| 5 | `05-System-CrashAnalysis.ps1` | High-value event-log analysis for crashes, hangs, and bug checks. |
| 6 | `06-System-Baseline.ps1` | Recurring before-and-after measurements and drift comparison. |
| 7 | `07-System-HTMLReport.ps1` | Common reporting layer for communicating diagnostic results. |
| 8 | `08-System-UpdateRepair.ps1` | Important but issue-specific and state-changing update recovery. |
| 9 | `09-System-Repair.ps1` | General state-changing remediation used only after diagnosis. |
| 10 | `10-System-KernelAnalysis.ps1` | Advanced specialist analysis for DPC, interrupts, and cyclic CPU issues. |
| 11 | `11-System-WiFiAdvanced.ps1` | Specialized wireless diagnostics beyond common network triage. |
| 12 | `12-System-ForensicsAdvanced.ps1` | Deep specialist evidence collection, typically used less frequently. |

## Important

- These files are extracted reference scripts, not LSDR production modules.
- The source Markdown contained syntax errors in Process Monitor, Repair, Update
  Repair, and HTML Report. Those errors were corrected during extraction.
- All source comments, help text, user-facing text, and filenames are English.
- Review every state-changing script and use `-WhatIf` where supported before
  running it. Update Repair requires elevation and changes Windows Update state.
- Extraction and parser validation do not prove runtime safety or correctness.

