Implement LSDR Toolkit engineering MVP 0.1.0 as a production-quality local Windows PowerShell 5.1 product.

Attached inputs:

1. LSDR_Technical_Documentation_v1.0.zip
2. System-Diagnostics(1).ps1
3. SystemResourceDiagnostic_v6.ps1
4. LSDR_Agent_Handoff_v1.3.zip

Extract and read every file in the documentation and handoff packages before changing or generating code.

The binding instruction is:

LSDR_Agent_Handoff_v1.3/
02_Production_Implementation_Agent_Request_v1.3.md

The authoritative source review is:

LSDR_Agent_Handoff_v1.3/
01_Authoritative_Aggregate_Source_Review_v1.3.md

The authoritative source inventory and exact SHA-256 hashes are:

LSDR_Agent_Handoff_v1.3/
03_Authoritative_Source_Inventory_v1.3.json

The product mapping is:

LSDR_Agent_Handoff_v1.3/
04_Aggregate_Source_to_Product_Mapping_v1.3.csv

The two PowerShell scripts are complete aggregate legacy source references. Preserve them byte-for-byte under Legacy/Incoming/2026-07-24/Aggregate, verify their hashes, mark them QuarantinedReferenceOnly, and never import, dot-source, discover, or execute them from production or during source onboarding.

Do not recreate a monolithic System-Diagnostics.ps1. Do not return only a plan. Implement the clean modular repository, isolated module runner, 11 diagnostic modules, ten scenarios, JSON/JSONL storage, reports, audit chain, and seven approved atomic remediations defined in the attached specification.

Do not implement broad auto-fix, generic rollback, process killing, service disabling, port closure, Defender changes, driver changes, full network reset, Explorer/Chrome restart, audit-policy changes, scheduled execution, persistent monitoring, public download tests, GUI, remote management, SQLite MVP storage, or cloud features.

Execute every test supported by the environment and report results truthfully. Required Windows-only tests that cannot be executed must be marked NotExecuted. Do not claim Production Ready without the specified disposable Windows 11 VM evidence.

Begin implementation now.