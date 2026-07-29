# LSDR.REM.ClearWindowsUpdateDownloadCache

Resets a corrupted Windows Update download cache: stops `wuauserv`/`BITS`,
**renames** (never deletes) `%WINDIR%\SoftwareDistribution\Download` to a
timestamped `Download.old-<UTC timestamp>` backup, restarts the services so
Windows recreates a fresh `Download` folder on next use.

- **Risk:** Medium. **Requires admin:** Yes. **Reversibility:** Partial — the
  renamed backup can be restored with `Rollback.ps1`, but only for as long as
  the backup folder exists on disk (nothing prunes it automatically; that is
  a manual/administrator concern, not part of this MVP).
- **Target:** none; the service/path set is fixed.
- **Rollback.ps1** runs standalone: it discovers the newest
  `Download.old-*` folder itself, stops the services, swaps the current
  `Download` folder out for the backup, and restarts the services. It is not
  auto-chained by the CLI — run it manually if a reset needs to be undone.
- **Verification:** confirms both services are `Running` and that a
  `Download` folder exists again.
