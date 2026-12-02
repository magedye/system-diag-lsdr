# LSDR 0.2 release candidate

The original LSDR commands and JSON contract remain supported on Windows PowerShell 5.1. The new Inspector console, automation and reports share the same module runner, trusted package inventory and evidence model. See the [integration plan](../Post-MVP-Integration.md) for acceptance items.

| Task | Command |
| --- | --- |
| Open the console | .\Inspect-Windows.ps1 |
| Check telemetry and available permissions | .\Inspect-Windows.ps1 -Mode Readiness -NoSave |
| Query available history | .\Inspect-Windows.ps1 -Mode History -Window Last30Minutes -MaxEvents 2000 -NoSave |
| Group processes by evidence-backed project | .\Inspect-Windows.ps1 -Mode Projects -ProjectRoots D:\APP -Format Object -NoSave |
| Inspect passive network context & telemetry capability | .\Inspect-Windows.ps1 -Mode Network -NoSave |
| Import parsed SRUM | .\Inspect-Windows.ps1 -Mode Srum -SrumCsvPath D:\Cases\NetworkUsage.csv -NoSave |
| Check extracted package contents | .\Inspect-Windows.ps1 -Mode Package |
| Run legacy-compatible LSDR diagnostics | .\lsdr.ps1 -Action Scan -Profile Quick -Mode ReadOnly |

## Interactive discovery

The main menu and the system-discovery submenu open before collecting inventory. Select a category to collect its sources. Processes and terminal attribution share one observation in the submenu. Choose R to refresh the active observation. Search all sources starts a fresh search. Filter observation restricts the already collected rows. Each report reflects its actual source scope, and comparable snapshots require matching host, scope and provider coverage. The full Quick dashboard and automation Scan retain their normal sources.

## Automation and provenance

The noninteractive default is one JSON object. Use -Format Object for local PowerShell consumers. The execution envelope remains v1.0 and carries the Inspector versioned extension. Completed and Partial queries use exit code 0. Failure, timeout and cancellation use a nonzero exit. Validate executionStatus, dataQuality and the extension's source coverage before using records. Scheduled-task inventory records configuration. Use Search with a literal task name or Inspect with its exact record ID to retrieve bounded last-run details. An unavailable provider or incomplete time window should never be interpreted as a negative observation. Automatic query mode is read-only with respect to Windows configuration. -NoSave uses a temporary data exchange, skipping durable result storage. -OutputDirectory explicitly writes a sanitized HTML, JSON and CSV export.

Inspect decodes supported command payloads in memory and exposes bounded metadata about decoding. Standard output omits command/script content and search values. Stored reports can still identify hosts, account paths, IP addresses and process metadata; share only when authorized. Provider messages distinguish access denial, missing logging, bounded queries and attribution uncertainty.

## Offline SRUM

Import a UTF-8 comma-separated Network Usage table exported by a compatible parser. Supported columns are BytesSent and BytesReceived/BytesRecvd, plus ExeInfo/App/ApplicationName or AppId/ApplicationId. Optional Timestamp values should carry an offset. If the source is known to use UTC without a suffix, supply -SrumTimeBasis UTC. Otherwise those rows still contribute to unfiltered totals and are excluded from UTC summaries. Use -StartUtc and -EndUtc to select half-open comparable periods. Byte counts use invariant integer strings to retain exact digits across JSON parsers. Each result records the exact source SHA-256, units, counts, rejected and untimed rows, reported applications and unresolved IDs. Application, daily and hourly rows are separate aggregations over the same input and must not be added together.

The importer accepts up to 8 MiB, 20,000 rows and 6,000 aggregation buckets. It needs no installed parser once the CSV exists. It does not collect a live SRUM database or enable VSS, ETW, continual monitoring or third-party telemetry. Network endpoints, interface counters and SRUM totals measure different scopes. A connection snapshot does not establish transferred bytes or file contents.

## Source and artifact custody

The canonical Git repository is shared by the original checkout at D:\APP\LSDR\lsdr and the authorized integration worktree at D:\APP\LSDR\lsdr-post-mvp. The latter checks out feature/inspector-integration and is the source for candidate builds. The local main checkout preserves the Owner's existing edits. Release artifacts are written under the canonical checkout's dist directory. The manifest identifies the exact source commit. Signing stages an extracted distribution and produces separately verified post-signing bytes.

## Release and signing

Build from a clean task commit into a fresh output directory with Tools/Build-Release.ps1. Package integrity is recorded in PACKAGE-MANIFEST.json and in the sibling ZIP manifest. Validate a clean extracted copy before signing. The signer selects an existing code-signing certificate by exact thumbprint and writes separate integrity evidence over signed bytes. Use an already authorized signer and an existing trusted execution environment. Only an actual signed run under effective AllSigned qualifies that requirement.

Windows Update cache remediation is shown as unavailable until exact-service control, dependencies and run-specific recovery can be qualified on a disposable Windows target. Existing backups require separately authorized recovery. Read-only inspection and other approved LSDR modules remain available subject to their normal mode, privilege and verification checks.
