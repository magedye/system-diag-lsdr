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