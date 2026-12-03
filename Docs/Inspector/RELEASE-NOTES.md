# Release notes for LSDR 0.2 candidate

- Added the Windows Inspector console and automation entry point using the shared LSDR core. Includes bounded current discovery, history, project attribution, passive network context and sanitized reports.
- Added offline SRUM network usage CSV import with exact byte totals, UTC time buckets when known, unresolved application IDs and source hashing.
- Replaced generated diagnostic runner code with a static signable host. The installed registry binds approved IDs to local package paths, and parent-side validation checks identity, size and child outcome.
- Preserved the original release inputs and fixed the committed quarantine bytes to match the existing verified originals.
- Made the Windows Update download-cache remediation and standalone automatic rollback unavailable pending an authorized recovery design and disposable Windows qualification.
- The candidate supports verification and local signing; see the supplied qualification record for actual environment evidence and limitations.

## RC2 qualification changes

- The system-discovery menu opens before collection, loads each category on demand, and reuses the selected observation until refreshed.
- Inspector serializes module output once and enforces the byte limit over the same UTF-8 bytes written to storage.
- Report sanitization and evidence lookup reuse prevalidated field rules and indexed evidence without dropping source rows.
- Snapshot analysis carries the original collection scope and refuses comparability when imported scope is missing.
- Investigation and remediation have separate readiness determinations. See the candidate qualification record for measurements, application-specific evidence and signing status.

## RC3 qualification changes

- Resolved Quick Scan and Dashboard performance bottlenecks through focused CIM queries, direct `.NET` registry key reads, shared path/directory memoization, pre-indexed historical tree correlation, compiled regex redaction, and referenced-ID evidence reuse.
- Expanded project awareness (`-Mode Projects`) with safe CLI directory flags (`-C`, `--dir`, `--prefix`, `--app-dir`, `--manifest-path`), leading-flag interpreter entry-script scanning, project-local runtime hints, process-family enrichment, working-directory provenance, and chronology-checked project-to-port attribution.
- Expanded native Windows network investigation (`-Mode Network` and `LSDR.DIAG.NetworkDns`) using `Get-NetTCPConnection`, `Get-NetUDPEndpoint`, `Get-NetAdapterStatistics`, `Get-NetIPConfiguration`, `Get-NetRoute`, `Get-DnsClientServerAddress`, `Get-DnsClientCache` (hint-only), `Win32_NetworkAdapter` physical/tunnel classification, and readable network event channels alongside qualified offline SRUM support (`-Mode Srum`).
- Added explicit live per-process network byte capability evaluation (`Network.LivePerProcessBytes = Unavailable`) documenting evaluated Windows ETW/API/privilege constraints without inferring per-process byte totals from socket snapshots or interface counters.
- Expanded historical timeline investigation with extended boot/power (`System`) and application crash/hang (`Application`) log parsing, bounded live `MainWindowObservation` for terminal handles (keeping historical visibility explicitly `Unknown`), and PowerShell 7 `AllSigned` readiness fallback when `Security.types.ps1xml` is rejected.
- Removed `NetUsageMonitor` as a required dependency or acceptance target while preserving qualified remediation gating (`LSDR.REM.ClearWindowsUpdateDownloadCache` remains disabled).

## RC4 English-only runtime standardization

- Standardized all LSDR and Windows Inspector runtime diagnostic findings, HTML/CSV/JSON report labels, and console version banners (`WINDOWS INSPECTOR 1.1.0 · LSDR CORE 0.2.0`) to consistent English while preserving original OS event text and source evidence.
- Preserved separate Arabic reference documentation (`README-AR.html`) outside runtime code and added automated English-only runtime regression checks.

## RC5 licensing and release custody

- Added the MIT license and a distribution notice for owner-controlled LSDR and Inspector source. The qualified RC4 runtime, module contracts, and readiness boundaries carry forward.
- The signing certificate is self-issued. See NOTICE.md for publisher prerequisites.
- Windows PowerShell 5.1 AllSigned is the qualified runtime. PowerShell 7 AllSigned support is partial. Evidence can be partial, live per-process network byte totals are unavailable, and NetUsageMonitor is excluded. Windows Update cache remediation and unqualified restoration remain unavailable.


## RC6 distribution profiles

- Standard distribution and development require no project signing certificate. Package validation retains exact file hashes, membership and safe-path verification.
- Optional Signed packages enforce Authenticode during signed-manifest verification. Use the Signed profile when required by an existing AllSigned policy and when its publisher is already trusted.
- RemoteSigned and downloaded-file zone markers remain under Windows policy. Read-only investigation scope and remediation restrictions are unchanged.
