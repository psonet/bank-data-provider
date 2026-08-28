# ProviderClientErrors

**Severity:** warning
**Service:** Psonet Bank Data Provider

> Deployment-neutral. Each provider runs as its own binary reading its own top-level key from the
> HOCON config passed with `-c` (`mock`, `yapily`, `plaid`, `teller`), so "the service" below means
> the one that alerted. Substitute your own commands for reading logs, restarting, and reaching
> endpoints. Two endpoints are referenced throughout, both from the management interface
> (`management { enabled = true, port = 9090 }` by default): `GET /metrics` and `GET /health`.

## What this alert means

More than 10% of upstream API calls have returned 4xx for 10 minutes:

```promql
sum(rate(provider_api_errors_total{status_class="4xx"}[5m])) / sum(rate(provider_api_calls_total[5m])) > 0.1
```

Some 4xx traffic is normal — a consent not found, a parameter the aggregator rejects. The threshold
exists to catch a rate well above that baseline, so treat this as "the mix changed", not "something
broke".

## Cause

The specific status code is the cause, and they have little in common:

- **400** — this service sent something the aggregator will not accept: a contract change on their
  side, or a defect on ours.
- **401 / 403** — credentials rejected. [ProviderAuthFailures](ProviderAuthFailures.md) covers this
  and usually fires alongside.
- **404** — the resource is gone: a consent deleted at the aggregator, or an account that no longer
  exists.
- **429** — rate limited: request volume rose, sync cadence tightened, or duplicate syncs are being
  scheduled.

## Impact

Some bank data operations fail. Which consents are affected depends on the code — 429 spreads across
everything, 404 is confined to the stale resources.

## Investigation / Remediation

Get the code distribution first; nothing below applies until you know which code dominates:

```
GET http://<service-host>:9090/metrics
# provider_api_errors_total by operation, provider_api_calls_total by operation
```

```
grep -i "4xx\|400\|403\|404\|429"    # in however you collect this service's logs
```

### If 429 dominates

The aggregator is rate limiting. Reduce how often syncs are requested — that cadence is set by
whatever drives this service, not by the service itself — or find out why volume rose. Check for
duplicate sync requests for the same consent, which is the usual cause of a sudden step change.
**Escalate to the operators of the component scheduling syncs.** Example claim: *"the aggregator is
rate limiting the bank data provider; 4xx is `<n>`% of calls, predominantly 429, since `<time>`.
Please confirm the sync schedule and check for duplicate requests per consent."*

### If 400 dominates

Either the aggregator changed its contract or this service is building a bad request. Check the
aggregator's changelog around when the rate rose, and whether the failures started with a deploy of
this service. If the request looks correct against the aggregator's current API documentation, that is
a defect worth an issue against this repository, with the operation and the aggregator's response.

### If 404 dominates

Resources this service holds references to no longer exist at the aggregator — consents deleted or
revoked there, or accounts closed. The service cannot recreate them. Confirm the affected consents
against the store using `store.connection_string`, then have them re-authorized. If 404s keep
appearing for consents the store believes are live, the two sides have diverged and the aggregator's
state is authoritative.

### If 401 / 403 dominates

Follow [ProviderAuthFailures](ProviderAuthFailures.md) — this is the same fault seen through a
different metric.

## Metrics to chart

`provider_api_errors_total{status_class="4xx"}` by `operation` against `provider_api_calls_total`, as a
ratio. Keep the 4xx and 5xx ratios on the same panel: a rise in both at once is an aggregator incident
rather than a client-side problem.

## Escalation

Whoever operates this deployment.
