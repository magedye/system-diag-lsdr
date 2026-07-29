# LSDR.REM.ClearSafeTempFiles

Deletes files older than `remediation.safeTempMinimumAgeHours` (default 24h,
`config.default.json`) from the current user's temp directory (`%TEMP%`)
only.

- **Risk:** Low. **Requires admin:** No. **Reversibility:** None (deleted
  files cannot be restored — this is why only files past the safe-age
  threshold are eligible).
- **Target:** ignored. The deletion root is always the canonicalized
  `%TEMP%` for the running user; `-Target` cannot redirect it elsewhere.
- **Traversal safety:** recurses manually (not via `-Recurse`) so it can skip
  reparse points (junctions/symlinks) at every level instead of following
  them. Files currently in use are skipped and reported as warnings, never
  forced.
- **Verification:** confirms the temp directory is still accessible and
  reports how many files past the age threshold remain (non-zero usually
  just means those files were locked).
