# ProviderServerErrors

**Severity:** critical
**Service:** Psonet Bank Data Provider

> Deployment-neutral. Each provider runs as its own binary reading its own top-level key from the
> HOCON config passed with `-c` (`mock`, `yapily`, `plaid`, `teller`), so "the service" below means
> the one that alerted. Substitute your own commands for reading logs, restarting, and reaching
> endpoints. Two endpoints are referenced throughout, both from the management interface
> (`management { enabled = true, port = 9090 }` by default): `GET /metrics` and `GET /health`.

## What this alert means

More than 10% of upstream API calls have returned 5xx for 5 minutes:

```promql
sum(rate(provider_api_errors_total{status_class="5xx"}[5m])) / sum(rate(provider_api_calls_total[5m])) > 0.1
```

A 5xx is the aggregator failing, not this service — the request was well-formed and accepted.

## Cause

- The aggregator is having an incident, partial or total.
- One downstream bank behind the aggregator is failing, and the aggregator surfaces that as 5xx. The
  overall rate then tracks how much of your traffic touches that institution.
- A single operation is affected — a newly used endpoint, or one the aggregator has degraded.
- The aggregator is shedding load, which some return as 5xx rather than 429.

## Impact

Bank data fetches fail. Syncs retry, so short bursts self-heal, but a sustained rate means synced data
goes stale for as long as it lasts.

## Investigation / Remediation

Establish the blast radius first — whether this is everything or one operation:

```
GET http://<service-host>:9090/metrics
# provider_api_errors_total and provider_api_calls_total, both by operation
```

Then read the logs for what the aggregator actually returned:

```
grep -i "5xx\|500\|502\|503\|error"    # in however you collect this service's logs
```

### If errors span every operation

The aggregator is broadly down. Confirm on its status page, then wait — the service retries and will
recover on its own. Nothing to change here. If the outage is long enough to matter to your consumers,
that is a communication task, not a remediation one.

### If errors are confined to one operation

Either the aggregator has degraded that endpoint, or this service is calling it in a way that now
fails. Check the aggregator's changelog for a change to that endpoint around when the rate rose, and
compare the failing operation against the version of this service you are running. A newly introduced
call that fails immediately is a defect worth an issue against this repository, with the operation
name and the aggregator's response body.

### If errors correlate with specific institutions

A single bank behind the aggregator is failing and the aggregator reports it as its own 5xx. The
service cannot route around it. Confirm by correlating failures against the institutions in the
affected consents, then raise it with the aggregator — only they can see the bank-side fault.
**Contact the aggregator's support.** Example message: *"since `<time>` we see `<status>` responses
from `<operation>` confined to institution `<institution id>`; other institutions on the same
credentials succeed. Please confirm whether that institution's connection is degraded."*

### If errors persist after the aggregator recovers

Restart the service to drop connections pinned to failed upstreams. Do this only after the aggregator
reports recovery — restarting during an outage achieves nothing and loses in-flight retries.

## Metrics to chart

`provider_api_errors_total{status_class="5xx"}` and `provider_api_calls_total`, both by `operation`, as
a rate and as a ratio. `provider_api_latency_seconds` alongside them shows whether the aggregator is
failing fast or timing out.

## Escalation

Whoever operates this deployment. If the aggregator API is down, also notify the aggregator's support
channel — for institution-specific failures they are the only party who can see the cause.
