# Listening Ports and Connections

`LSDR.DIAG.PortsConnections` is the read-only network endpoint discovery module.
It replaces fixed-port examples with runtime parameters and structured output.

## Included capabilities

- TCP listening, established, or all-state enumeration.
- UDP endpoint enumeration.
- Optional local-port, remote-port, or owning-PID filter.
- Process name, application description, executable path, UTC start time, and
  stable `PID|startTime` identity.
- Optional process owner, associated Windows services, and a bounded parent
  process chain.
- First unused local port in a user-supplied range. This is a snapshot, not a
  reservation.
- JSON report export through the normal LSDR reporting path.

No port number is embedded as the target. A port number alone is never treated
as suspicious; wildcard exposure and process/service ownership provide the
diagnostic context.

## Deliberately excluded

- Process termination, `taskkill`, or stop-by-port.
- Firewall or socket changes.
- Active HTTP/service probing.
- Command-line persistence, because command lines may contain credentials,
  tokens, or other secrets.
- Generic “suspicious ports” lists based only on port numbers.

These exclusions are required by the LSDR safety policy and closed MVP scope.
Use application-supported configuration and rerun the diagnostic to verify any
manual change.
