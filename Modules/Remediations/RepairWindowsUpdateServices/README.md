# LSDR.REM.RepairWindowsUpdateServices

Restarts `wuauserv`, `BITS`, and `CryptSvc` in that order to recover a stuck
or failing Windows Update pipeline.

- **Risk:** Medium. **Requires admin:** Yes. **Reversibility:** None (as with
  R03, stopping the services back down is not offered — generic service
  stop/disable is a prohibited feature).
- **Target:** none; the service set is fixed. Each service name is still
  checked against the configured allowlist before being touched.
- **Verification:** confirms all three services end up `Running`.
- **Related:** for a corrupted download cache rather than stuck services, see
  `LSDR.REM.ClearWindowsUpdateDownloadCache`.
