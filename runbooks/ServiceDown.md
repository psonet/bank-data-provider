# ServiceDown

**Severity:** critical
**Service:** Psonet Bank Data Provider

> Deployment-neutral. Each provider runs as its own binary reading its own top-level key from the
> HOCON config passed with `-c` (`mock`, `yapily`, `plaid`, `teller`), so "the service" below means
> the one that alerted. Substitute your own commands for reading logs, restarting, and reaching
> endpoints. Two endpoints are referenced throughout, both from the management interface
> (`management { enabled = true, port = 9090 }` by default): `GET /metrics` and `GET /health`.

## What this alert means

The scrape target for this service has been down for 2 minutes — the `/metrics` endpoint is
unreachable, so either the process is not running or its management interface is not answering.

## Cause

- The process exited, or is restarting in a loop.
- The process is running but the management interface never started — `management.enabled = false`,
  or `management.port` collides with the gRPC port.
- The process is alive but wedged before it could serve: most often it cannot reach its store, which
  is opened at startup.
- The process is reachable, but not from where your metrics collector runs.

## Impact

All bank data sync operations are unavailable. No account or transaction data can be fetched from the
upstream provider, and no consent operation needing a provider call can complete.

## Investigation / Remediation

`GET /health` establishes both whether the process is alive and whether it is serving:

```
GET http://<service-host>:9090/health
```

### If `/health` answers but the collector still reports the target down

The service is fine; the problem is between it and your metrics collector — wrong host or port in the
scrape target, a firewall on the management port, or a collector-side misconfiguration. Compare
`management.port` in the *active* config against what the collector scrapes. Nothing to fix in the
service.

### If `/health` refuses the connection while the process is running

The management interface is not up. In the active config:

- `management.enabled` must be `true`. With it `false`, no HTTP server is spawned **and no metrics are
  collected at all**.
- `management.port` must differ from the gRPC port.

Correct and restart. Note that a config passed with `-c` overrides the embedded defaults, so a
deployment-specific file can disable the interface without anyone noticing.

### If the process is not running, or restarts repeatedly

Read the logs from the last start. The usual startup failures:

- **Store unreachable.** The SQL backend is opened during startup, so a wrong
  `store.connection_string`, an unreachable database host, or exhausted connections stops the service
  coming up. Verify the database is reachable *from where the service runs*, using the same
  connection string.
- **Missing or invalid config.** A required provider credential absent (`api_key` / `api_secret` for
  Yapily, `client_id` / `secret` for Plaid) or malformed HOCON fails the load.
- **Killed by the runtime** — out of memory, or a resource limit. Raise the limit and restart;
  commitment work is the memory-hungry path, so cross-check
  [CommitmentProofSlow](CommitmentProofSlow.md) if it recurs.

Fix the cause before restarting: a restart loop against an unreachable store simply continues.

## Metrics to chart

`up` for this target, plus the process gauges the service exports, for restart and resource
correlation: `process_uptime_seconds` (resets on restart), `process_resident_memory_bytes`,
`process_cpu_seconds_total`, `process_open_fds`.

## Escalation

Whoever operates this deployment. Escalate immediately -- full service outage.
