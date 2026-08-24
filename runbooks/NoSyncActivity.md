# NoSyncActivity

**Severity:** critical
**Service:** Psonet Bank Data Provider

> Deployment-neutral. Each provider runs as its own binary reading its own top-level key from the
> HOCON config passed with `-c` (`mock`, `yapily`, `plaid`, `teller`), so "the service" below means
> the one that alerted. Substitute your own commands for reading logs, restarting, and reaching
> endpoints. Two endpoints are referenced throughout, both from the management interface
> (`management { enabled = true, port = 9090 }` by default): `GET /metrics` and `GET /health`.

## What this alert means

No sync session has completed within the alert window:

```promql
increase(orchestrator_syncs_total[<window>]) == 0
```

`orchestrator_syncs_total` is incremented once per *completed* `load_transactions` call, so a sync that
starts and fails never reaches it. Pick the window from how often your deployment drives syncs — a
little longer than the sync interval, so a single skipped cycle does not page.

This service does not schedule its own work: something else calls it over gRPC. Zero syncs is therefore
expected whenever there is nothing to sync, and an alert on this metric alone will fire on any idle
deployment. Gate it on whatever signal the component driving syncs exposes for having live consents, so
the alert means "there is work and it is not happening" rather than "there is no work".

## Cause

- Nothing is calling this service: the component that drives syncs is down, not scheduling, or not
  configured to reach this provider.
- Calls are arriving but cannot connect — the gRPC listener is not reachable from the caller.
- Syncs are attempted and fail before completing, so the counter never advances. Auth resolution or
  aggregator errors are the usual reason.
- There is legitimately nothing to sync, and the alert is not gated on consent activity.

## Impact

Bank data goes stale. Consumers see no recent transactions or balances for consents that should be
syncing.

## Investigation / Remediation

Distinguish "syncs are failing" from "no sync is arriving" — everything else follows from that:

```
GET http://<service-host>:9090/metrics
# orchestrator_syncs_total, orchestrator_auth_total, provider_api_calls_total,
# provider_api_errors_total
```

### If `orchestrator_auth_total` or `provider_api_errors_total` are advancing

Syncs are arriving and failing before they complete, so this alert is a symptom rather than the fault.
Fix the failure itself: [OrchestratorAuthFailures](OrchestratorAuthFailures.md) for auth resolution,
[ProviderAuthFailures](ProviderAuthFailures.md) for rejected credentials, or
[ProviderServerErrors](ProviderServerErrors.md) / [ProviderClientErrors](ProviderClientErrors.md) for
aggregator errors. Each branches on its own cause.

### If nothing is advancing at all — no sync is reaching this service

Confirm the service is up and serving, which separates "not called" from "not reachable":

```
GET http://<service-host>:9090/health
```

- **Healthy** → the caller is not calling. Nothing in this service can fix that; the schedule lives in
  the component that drives syncs. Check its logs for scheduling errors, and check it is configured
  with this provider's gRPC address. **Escalate to the operators of the consent service driving this
  deployment.** Example claim: *"the bank data provider has completed 0 syncs in `<window>` while its
  process is healthy and serving. No sync requests are arriving. Please confirm sync scheduling is
  running and points at `<this service's gRPC address>`."*
- **Not answering** → follow [ServiceDown](ServiceDown.md) first; that alert should also be firing.
- **Healthy but the caller reports connection errors** → the gRPC listener is bound somewhere the
  caller cannot reach. Check the `grpc.host` binding in the active config: the shipped default binds to
  loopback, and container images override it to all interfaces. A service bound to loopback answers its
  own health check while refusing every external call.

### If everything is healthy and there is no work

The alert is not gated on consent activity and fired on an idle deployment. Add the gate rather than
raising the window — a longer window delays a real outage by exactly as much as it suppresses the false
positive.

### If everything is healthy and work exists

Restart to clear stuck state, but only after ruling out the branches above: a restart hides a
scheduling or connectivity fault instead of fixing it, and the alert will return on the next window.

## Metrics to chart

`orchestrator_syncs_total` as a rate, with `orchestrator_sync_duration_seconds` and
`orchestrator_transactions_total` for throughput. Keep `orchestrator_auth_total{outcome="failure"}` and
`provider_api_errors_total` on the same panel — that is what separates "failing" from "not arriving" at
a glance.

## Escalation

Whoever operates this deployment. Escalate to the operators of the consent service if it is scheduling
syncs that never arrive, or to whoever owns the network path if this service is healthy and still
unreachable.
