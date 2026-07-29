# LSDR.REM.RestartAllowedService

Restarts exactly one Windows service named by `-Target`. This is the
safety-critical remediation: the target must be an **exact, case-insensitive**
match against `config.default.json`'s `remediation.allowedServices`
(`Spooler`, `BITS`, `wuauserv`, `CryptSvc` by default; see
`Rules/service-allowlist.json`). Any other target — including substrings or
services that merely sound similar — is refused before any service is
touched.

- **Risk:** Medium. **Requires admin:** Yes. **Reversibility:** None (stopping
  the service back down is not offered as a "rollback": generic service
  stop/disable is a prohibited feature for this toolkit).
- **Target:** required. Exact service name.
- **Preconditions:** target is non-empty, exactly matches the allowlist, and
  exists on the host.
- **Verification:** re-applies the same allowlist gate, then confirms the
  service is `Running`.
