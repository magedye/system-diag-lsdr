# Post-MVP integration plan and acceptance map

## Authority and baseline

The Owner's Architecture, Scope and Execution Authorization supersedes the closed MVP scope for this assignment. The original ZIP specifications are preserved as historical and compatibility references. The scoped branch starts at 5396ac86759ddc4ecdc390177e68e837ec23197a, including the two existing local commits. The original workspace and its existing .gitignore edit are outside the task branch. Local commits for the candidate are authorized. Remote delivery, production changes, and release acceptance require separate authority.

| Reference input | SHA-256 | Assessment |
| --- | --- | --- |
| WindowsInspector-v1.1.0.zip | 537BB759E3BE35A85C891D3738984077E370A2D0EC458504567A2313C0960C71 | 128 payload hashes and membership match the internal manifest. The manifest identifies an unsigned build. The portable report records 224 passes on Unix; Windows provider, Windows PowerShell 5.1 and AllSigned qualification were not executed. |
| SRUM-Toolkit-v2.1.zip | DC40467774945C6283A547ECAB1182F7554C82A3DAECC368BF94282FC02072CC | Five ZIP entries including the package directory. The scripts illustrate supported CSV mapping and live acquisition using ESE/VSS. The external parser is absent. |

Initial static baseline at the local source commit passed with zero reported issues. The original host execution policy was RemoteSigned, not AllSigned. Baseline and candidate results are recorded separately in the qualification record.

## Architecture decisions

1. Keep the current LSDR public CLI, JSON contracts, correlation engine, audit, approved remediation library, and storage behavior. Use the existing Inspector console as a second entry point on the same core and a bounded diagnostic module for investigations. The module execution envelope remains v1.0 with a separately validated Inspector extension.
2. Replace the diagnostic runner's generated script with a static, signable host. Resolve executable identities using the installed registry and fail closed on ambiguity. Child processes provide lifetime, error and timeout containment; they have the same OS access as the caller and are not a sandbox. Installed source integrity and Authenticode are separate controls.
3. Keep the reference additions that have a documented product use. Of 87 shared files, 80 match after normalizing line endings. Retain local Contracts, DiagnosticsEngine, Storage and CLI changes. Preserve the registry's Windows PowerShell 5.1 array behavior and add the new ID explicitly. Review and adapt the changed runner; do not move release records and development handoff scripts into the product.
4. Keep evidence collection, normalization and reporting separate. Bind process relationships to creation identity and distinguish missing permission, missing history, incomplete coverage and unresolved attribution. Bound input, query, result and retained data sizes. Preserve raw input only where required for transient module transport. Use source hashes, explicit observation windows, source references and centralized redaction before output. Local file storage is sufficient for bounded on-demand queries; database or continuous ingestion is outside this scope.
5. The prior R06 catalog authorizes temporary control of named Windows Update services within the atomic cache action. The repository prohibition continues to apply to generic service stop control. Review exact allowlists, dependent services, safe paths and recovery before enabling any changed behavior; keep live mutation qualification isolated.
6. Keep an audited runtime entry point for offline SRUM CSV and avoid automatic live acquisition. Printed totals represent the supplied rows and declared units. Provenance records the source hash, parser format and observed time bounds. Rows with unknown application IDs are retained and included in counts and byte totals. Live acquisition, VSS, ETW, per-process network bytes and optional external telemetry each need independent feasibility and authorization.

## Acceptance map

| Milestone | Capabilities and scenarios | Verification |
| --- | --- | --- |
| 1 | Readiness, discovery, terminals, historical timeline, service and task evidence; HP Audio Analytics, Hermes Gateway, CUA Driver, SQLChat BGE-M3, LM Studio, OpenVPN, WARP and NextDNS | Both PowerShell versions where supported, using bounded existing providers. Record each live outcome, including unavailable components. Fixtures verify absent historical evidence cases. Process creation does not establish window visibility. |
| 1 | Project attribution and shared runtimes, historical PID reuse, missing permissions/logs | Deterministic reference fixtures and Windows smoke tests for accessible providers. Reject unresolved identity and cross-project inheritance as direct attribution. |
| 1 | Automation and console parity, snapshots, reports and redaction | Check structured result shape and predictable errors, parity and safe export, unknown-versus-absent evidence, comparable scope, canaries and command decoding without execution. |
| 1 | Existing LSDR behavior and governed management | Run existing contract, unit, safety, integration and performance tests. Cover refused mutation paths and the static launcher. Real mutation checks require eligible disposable Windows targets. |
| 1 | AllSigned and package integrity | Verify the extracted artifact and signatures under the existing policy, with exact certificate selection and hashes after signing. Document environment and unexecuted cases. |
| 2 | SRUM offline import, summaries, unresolved identities and provenance | Deliver the public invocation through Inspector, test byte units, invalid and ambiguous fields, time bounds, unresolved identities, aggregation, file/hash limits, redaction and reports. |
| 2 | Passive live networking and optional providers | Test connection versus interface counter semantics and attribution. No unsupported per-process volume, double counting, or inference of transferred file contents. Document provider feasibility and mark missing data explicitly. |

## Sequence and release custody

1. Freeze the baseline evidence and adopt the static diagnostic host with registry and isolation regression checks.
2. Register Inspector and wire the console and automation to existing contracts. Run portable fixtures and live Windows smoke tests. Record milestone 1 independently.
3. Implement and verify offline SRUM through the same Inspector entry point and report model. Review optional provider feasibility and record milestone 2 independently.
4. Review consequential changes independently; resolve attributable failures. Build from a clean task commit into a unique local output directory, excluding references, runtime data, credentials and unrelated files. Verify packaged contents and hashes from fresh extraction. Keep source and signed manifests distinct and record release limitations.
