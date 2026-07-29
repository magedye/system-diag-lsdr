# LSDR.REM.RepairSystemFiles

Runs the built-in System File Checker (`sfc.exe /scannow`) to verify and
repair protected system files from the Windows component store.

- **Risk:** Medium. **Requires admin:** Yes. **Reversibility:** None (there
  is no meaningful "undo" for restoring file integrity).
- **Target:** none.
- **Duration:** `sfc /scannow` commonly takes 10-20+ minutes. `timeoutSeconds`
  is set to 1800 (30 min) — the highest of any module in this toolkit,
  within the 7200s ceiling `remediation-manifest.schema.json` allows for
  remediations (diagnostics are capped at 600s).
- **No text parsing:** `sfc.exe` has no structured API and its console
  output is locale-sensitive, so this module never parses that text for a
  verdict. Only the numeric process exit code is authoritative — a nonzero
  exit is surfaced as a warning (execution still completed; the exit code
  doesn't reliably distinguish "found and fixed" from "found and could not
  fix" across Windows versions without parsing text).
- **Verification** runs the faster, read-only `sfc.exe /verifyonly` and uses
  its exit code the same way.
- **Known limitation:** if the orchestrator kills this module's host process
  after `timeoutSeconds`, a still-running `sfc.exe` child is not guaranteed
  to be terminated with it — there is no Job Object involved, since
  unmanaged P/Invoke is prohibited in this project. Pick a generous timeout.
