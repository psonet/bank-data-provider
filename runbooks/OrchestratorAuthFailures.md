# OrchestratorAuthFailures

**Severity:** critical
**Service:** Psonet Bank Data Provider

> Deployment-neutral. Each provider runs as its own binary reading its own top-level key from the
> HOCON config passed with `-c` (`mock`, `yapily`, `plaid`, `teller`), so "the service" below means
> the one that alerted. Substitute your own commands for reading logs, restarting, and reaching
> endpoints. Two endpoints are referenced throughout, both from the management interface
> (`management { enabled = true, port = 9090 }` by default): `GET /metrics` and `GET /health`.

## What this alert means

More than 20% of consent auth resolutions have failed over 5 minutes:

```promql
sum(rate(orchestrator_auth_total{outcome="failure"}[5m])) / sum(rate(orchestrator_auth_total[5m])) > 0.1
```

The orchestrator resolves a consent's auth material before it can fetch account or transaction data,
so this is the stage between "a sync was requested" and "the aggregator was called".

## Cause

- The consent is not in a state that can be resolved — never authorized, already revoked, or expired.
- The consent's auth material expired and could not be renewed; where the aggregator supports
  extension, [ConsentExtendFailures](ConsentExtendFailures.md) usually fires alongside.
- The consent exists in the caller's records but not in this service's store, or vice versa — the two
  have diverged.
- The aggregator rejects the stored auth material, in which case
  [ProviderAuthFailures](ProviderAuthFailures.md) usually fires too.

## Impact

Sync sessions fail before reaching the aggregator, so consents affected by this receive no updated
bank data. Sessions for unaffected consents continue normally, which is why the alert is a rate rather
than a count.

## Investigation / Remediation

Read the logs around a failed resolution — the reason is logged with the consent id:

```
grep -i "auth\|resolution\|consent\|orchestrat"   # in however you collect this service's logs
```

Then check whether the aggregator is also rejecting auth, which tells you which side is at fault:

```
GET http://<service-host>:9090/metrics
# orchestrator_auth_total by outcome, provider_auth_failures_total
```

### If `provider_auth_failures_total` is also climbing

The failure is at the aggregator, not in consent state. Follow
[ProviderAuthFailures](ProviderAuthFailures.md); this alert is the downstream symptom and will clear
when that does.

### If the logs name consents in a non-authorized state

The caller is asking this service to sync consents that cannot be synced. Query the store directly
using `store.connection_string` from the active config to see the distribution:

```sql
SELECT status, count(*) FROM consents GROUP BY status;
```

A population dominated by revoked or expired consents means the consent lifecycle upstream is not
being reflected in what gets scheduled. This is not fixable in this service: the component that drives
syncs decides which consents to sync. **Escalate to the operators of the consent service driving this
deployment.** Example claim: *"the bank data provider is failing >20% of auth resolutions; the
consents being submitted are in `<status>` rather than authorized. Please confirm which consents are
being scheduled for sync and why terminated ones are included."*

### If the logs show consents unknown to this service

The caller's records and this service's store have diverged — a consent was created against a
different store, or the store was restored from a backup or reset. Compare a failing consent id
against the `consents` table. Where the store is authoritative for this service, the consent must be
re-authorized; there is no way to reconstruct auth material this service never held.

### If resolution fails for consents that look valid

Restart the service to drop stale in-memory auth state, and re-check. If it persists against consents
the store reports as authorized and the aggregator accepts elsewhere, that is a defect worth an issue
against this repository, with the consent id and the logged failure.

## Metrics to chart

`orchestrator_auth_total` split by `outcome`, as a ratio; alongside `provider_auth_failures_total` and
`orchestrator_syncs_total` to see whether failures block syncs entirely.

## Escalation

Whoever operates this deployment. If the consent service driving syncs is the root cause, escalate to
its operators.
