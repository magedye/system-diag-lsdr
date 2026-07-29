# Ranked English Script Extraction - V2

This folder contains all 36 PowerShell script blocks extracted from
`Reference/all-scripts-one-one-v2.md`.

The ranking is editorial rather than telemetry-derived. It favors broadly useful,
frequently run diagnostics, then incident-specific and specialist tools, and
places state-changing or incomplete tools near the end.

| Rank | File | Ranking rationale |
|---:|---|---|
| 1 | `01-Diagnose-InstantSystemSnapshot.ps1` | Fast, broad first-look diagnostic for routine triage. |
| 2 | `02-Diagnose-FullSystemHealthScan.ps1` | Broad system health scan covering the most common support domains. |
| 3 | `03-Test-SystemPerformance.ps1` | Frequently used CPU, memory, and process performance check. |
| 4 | `04-Get-SystemHardwareInventory.ps1` | Foundational hardware and operating-system context. |
| 5 | `05-Analyze-CpuProcessAndKernelLoad.ps1` | High-frequency CPU and process bottleneck analysis. |
| 6 | `06-Analyze-MemoryPressureAndCompression.ps1` | High-frequency memory, commit, compression, and paging analysis. |
| 7 | `07-Analyze-DiskLatencyAndReliabilityIndex.ps1` | Common disk capacity, latency, reliability, and startup analysis. |
| 8 | `08-Test-NetworkConnectivity.ps1` | Common first-line connectivity and DNS validation. |
| 9 | `09-Diagnose-NetworkQualityAndBufferbloat.ps1` | Common latency, loss, Wi-Fi, MTU, and bufferbloat analysis. |
| 10 | `10-Manage-SystemHealth.ps1` | Consolidated service, driver, and update health inspection. |
| 11 | `11-Audit-SecurityPosture.ps1` | Routine local security posture review. |
| 12 | `12-Analyze-HistoricalSystemEventsAndCrashes.ps1` | High-value historical event and failure review. |
| 13 | `13-Analyze-SystemCrashesAndHangs.ps1` | Targeted crash, bug-check, and application-hang analysis. |
| 14 | `14-Analyze-DeviceDriversAndPnpEvents.ps1` | Common driver, device, and PnP failure analysis. |
| 15 | `15-Manage-DiagnosticBaseline.ps1` | Useful recurring baseline creation and drift comparison. |
| 16 | `16-Export-DiagnosticReport.ps1` | General report export for communicating diagnostic results. |
| 17 | `17-Monitor-ApplicationPerformance.ps1` | Application-focused performance monitoring for recurring cases. |
| 18 | `18-Monitor-RealtimeMemoryAndHandleLeaks.ps1` | Focused resource-growth monitoring for suspected leaks. |
| 19 | `19-Manage-WindowsUpdateHealthAndRepair.ps1` | Important but issue-specific Windows Update diagnosis and repair. |
| 20 | `20-Analyze-DeepNetworkPathAndDnsBenchmark.ps1` | Advanced path, DNS, HTTP timing, and adapter analysis. |
| 21 | `21-Measure-NetworkThroughputAndBandwidth.ps1` | Issue-specific throughput and bandwidth investigation. |
| 22 | `22-Diagnose-AdvancedKernelTimeSeries.ps1` | Specialist kernel, DPC, interrupt, and time-series analysis. |
| 23 | `23-Manage-ListeningPortsAndConnections.ps1` | Specialized local port and connection ownership review. |
| 24 | `24-Audit-SecurityPostureAndDefender.ps1` | Expanded elevated security and Defender posture audit. |
| 25 | `25-Invoke-ForensicAnalysis.ps1` | Incident-focused forensic and event artifact analysis. |
| 26 | `26-Collect-ForensicArtifactsAndPersistence.ps1` | Deep persistence and forensic artifact collection. |
| 27 | `27-Watch-TransientProcessesAndThreats.ps1` | Specialist real-time threat and transient-process monitoring. |
| 28 | `28-Manage-BackgroundWindowsServices.ps1` | Elevated service review used for selected support cases. |
| 29 | `29-Manage-KnownDevelopmentRuntimes.ps1` | Environment-specific development runtime inspection. |
| 30 | `30-Monitor-ChromePerformanceAndCache.ps1` | Application-specific Chrome monitoring and cache operations. |
| 31 | `31-Invoke-SafeRemediation.ps1` | State-changing remediation used only after diagnosis. |
| 32 | `32-Invoke-ConservativeSystemAutoFix.ps1` | Multi-action elevated remediation with lower routine usage. |
| 33 | `33-Invoke-SystemRemediationRollback.ps1` | Recovery tool tied to prior remediation records. |
| 34 | `34-Manage-WindowsDefenderExclusions.ps1` | High-impact Defender exclusion management for narrow cases. |
| 35 | `35-Repair-ExplorerHandleLeaksAndShellExts.ps1` | Specialized state-changing Explorer repair. |
| 36 | `36-Manage-SqliteHistoryAndComparisons.ps1` | Optional incomplete SQLite management wrapper with an external dependency. |

## Important

- These are extracted reference scripts, not LSDR production modules.
- The source contained syntax errors in Defender Exclusions and the real-time
  memory/handle monitor. Those syntax errors were corrected during extraction.
- All script filenames, comments, help, and user-facing text are English/ASCII.
- Parser validation does not prove runtime safety or correctness.
- Scripts requiring elevation or changing services, files, Defender settings,
  processes, caches, or update state must be reviewed before use.
- No extracted script was executed during validation.

