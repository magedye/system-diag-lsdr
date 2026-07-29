# LSDR.REM.ClearDnsCache

Flushes the local DNS client resolver cache (`Clear-DnsClientCache`).

- **Risk:** Low. **Requires admin:** No. **Reversibility:** None (a cleared cache
  simply repopulates through normal name resolution; there is nothing to roll
  back to).
- **Preconditions:** the `Dnscache` service must be `Running`.
- **Verification:** confirms the `Dnscache` service is still `Running` after
  the flush. Does not assert the cache is empty, since normal traffic can
  repopulate entries within milliseconds.
- **Target:** none (host-wide action; the `-Target` parameter is ignored).
