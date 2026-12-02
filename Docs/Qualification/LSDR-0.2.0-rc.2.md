# LSDR 0.2.0-rc.2 qualification and custody

The candidate is partially qualified. The recorded platform ran the signed, extracted distribution under RemoteSigned. AllSigned execution remains unverified. Live remediation remains unqualified without an isolated Windows mutation target. The Windows Update cache and standalone rollback paths remain unavailable.

| Artifact | Exact local source | SHA-256 |
| --- | --- | --- |
| Signed 0.2.0-rc.2 ZIP | 51fc4d748ed22ec2c6c9d272e9e191852c475d4a | e4a1c3f87a6ace8f985ba155c35aa8e0edc9d8afcc591fe9729b3ba117cdb109 |
| Retained 0.2.0-rc.1 ZIP | d1bede68330b24dd7703c3afc69ad156055f4568 | 4204ebbc4ded0a9b481f1c144ca9d8eaa2a3de17dc3851c8fd3b333ae22da435 |
| RC2 unsigned source ZIP used for signing | 51fc4d748ed22ec2c6c9d272e9e191852c475d4a | 4bceb7b0d2c3524cf52fd4343e2d84bd95388d9b816281cc1b0168064a6d8e15 |
| RC2 base payload manifest | 51fc4d748ed22ec2c6c9d272e9e191852c475d4a | 1a67acc7c60c0e3f3e939c36850f27950d5b6ecae0865a4477a389267f9a0695 |
| RC2 signed payload manifest | 51fc4d748ed22ec2c6c9d272e9e191852c475d4a | 8c047adfa8ffa36f528ef04db14180d166722e3054b03771ad3b3c1dcbab6108 |

The RC2 ZIP contains 126 files. All 70 PowerShell signatures passed verification after extraction. The archive and original provider receipts are kept in the canonical local checkout under dist/LSDR-0.2.0-rc.2.

The public implementation checkpoint is 923e546228dfcc9d7d605efe236f4c8c801eff64. It preserves the exact signed-source bytes for all project paths. The original, locally archived source ancestry also contains unrelated reference material kept locally under Reference/UnrelatedArtifacts. The public history excludes that directory and the qualification receipt is a documentation-only addition after the implementation checkpoint. The archive above was built from the exact local source commit, which remains under archive/lsdr-0.2.0-rc.2-source in the canonical local repository.

## Evidence observed

- On Windows, extracted RC2 readiness and synthetic offline SRUM export checks passed on Windows PowerShell 5.1.26100.9711 and PowerShell 7.6.4. This receipt records aggregate observations and fingerprints. Original operational reports are retained locally.
- The Inspector harness passed 233 checks on each shell. A separate targeted Pester run passed 33 checks. Static analysis reported zero issues. Scoped independent review covered the material RC2 changes. These separate runs preserve their original coverage boundaries.
- The comparable extracted Quick scan measured 160.36 seconds for RC1 and 132.35 seconds for RC2 with nine sources represented in each observation. The RC2 console and discovery submenu opened in 1.85 seconds. Dashboard collection remained a separate 125.19-second observation.
- Signed extraction exercised application navigation and filtering, snapshot comparison against a deterministic fixture, and live port ownership against an independently sampled PID. Existing event access and retention limited the historical investigation. The targeted live project observation left ownership unresolved, with deterministic fixtures covering grouping and attribution behavior.
- Offline SRUM report checks verified exact integer byte totals, UTC normalization, source hashes, and unresolved identifiers. NetUsageMonitor was assessed at the schema level using an immutable read, with measurement semantics and WAL freshness still unqualified. Live VSS acquisition, per-process byte measures, and external telemetry remain deferred.

## Original evidence fingerprints

The following fingerprints identify the locally retained verification records.

| Record | SHA-256 |
| --- | --- |
| QUALIFICATION.json | 0f4a8282f612373c3532df0d2d6f5049056f1dbaacf81787a69841f70e7969d4 |
| PACKAGE-VERIFICATION.json | ef2365e71dfa17c9f536f7bdbedb2f963db8d28ad48f8d53243377b5455c7924 |
| ACCEPTANCE.json | 5f60bbc5900e7a6b85910e0620b3fd8a850452d2784dc27e4c7dd0a1324d486e |
| PROJECT-VERIFICATION.json | 546b018ab7d2745a7019e8c4df06d7a79855e54f7d5eb9c808dbc994cf822bfa |
| RUNTIME-ATTRIBUTION.json | 33753243fa9e8b3adcbf2cbc2f55f15ff48308fd12dae3a7e36f6b02b9777789 |
| BGE-STAGE-VERIFICATION.json | eed15a0964c4d0ffb15790f54a61a450f632f746467963105c778fa4a44966b5 |
