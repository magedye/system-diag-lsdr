# LSDR.REM.RenewDhcpLease

Releases and renews the DHCP lease on DHCP-enabled network adapters via the
structured `Win32_NetworkAdapterConfiguration` CIM class (`ReleaseDHCPLease`
then `RenewDHCPLease`) — no parsing of `ipconfig` text output.

- **Risk:** Medium (brief network interruption). **Requires admin:** Yes.
  **Reversibility:** None.
- **Target:** optional. Matched against `InterfaceIndex`, `Description`
  (substring), or `SettingID`. When omitted, every DHCP-enabled adapter is
  renewed.
- **Preconditions:** at least one DHCP-enabled adapter exists (and, if
  `-Target` was given, that it actually matches one).
- **Verification:** confirms each matched adapter holds a valid, non-APIPA
  (not `169.254.x.x`) IPv4 address after renewal.
