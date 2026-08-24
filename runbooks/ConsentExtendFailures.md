# ConsentExtendFailures

**Severity:** critical
**Service:** Psonet Bank Data Provider

> Deployment-neutral. Each provider runs as its own binary reading its own top-level key from the
> HOCON config passed with `-c` (`mock`, `yapily`, `plaid`, `teller`), so "the service" below means
> the one that alerted. Substitute your own commands for reading logs, restarting, and reaching
> endpoints. Two endpoints are referenced throughout, both from the management interface
> (`management { enabled = true, port = 9090 }` by default): `GET /metrics` and `GET /health`.

## What this alert means

Consent extensions have been failing for 10 minutes, while extensions are still being attempted:

```promql
sum(rate(consent_extend_failures_total[10m])) > 0 and rate(consent_extend_total[10m]) > 0
```

Extension prolongs an already-authorized consent at the aggregator, so the user does not have to
re-authorize. The second term matters: without attempts there is nothing to fail, so this only fires
when extension is actively being used.

## Cause

- The aggregator does not support extension for this consent, or for this market. Not every aggregator
  or bank offers it.
- The consent is no longer in a state that can be extended — already expired, or revoked.
- The extension window has not opened, or has closed: aggregators commonly accept extension only
  within a period before expiry.
- The aggregator rejects the call for auth reasons, in which case
  [ProviderAuthFailures](ProviderAuthFailures.md) usually fires alongside.
- The aggregator changed its extension API.

## Impact

Consents approaching expiry will not be extended, and each one that lapses forces the user to
re-authorize. The urgency is proportional to how many consents expire soon, which is why this is
critical despite nothing being broken right now.

## Investigation / Remediation

Read what the aggregator returned for a failed extension — that response is the branch key:

```
grep -i "extend" | grep -i "response\|status\|error"    # in however you collect this service's logs
```

Then check the attempt-to-failure ratio and whether auth is also failing:

```
GET http://<service-host>:9090/metrics
# consent_extend_total, consent_extend_failures_total, consent_extend_duration_seconds,
# provider_auth_failures_total
```

### If every extension fails and the aggregator says unsupported

Extension is not available for this aggregator or market and the attempts are pointless. The fix is in
whatever schedules extensions, not here: stop attempting extension for this provider. Until that
changes, this alert will fire continuously — suppress it for this provider rather than leaving a known
false positive paging.

### If `provider_auth_failures_total` is also climbing

The extension call is failing for the same reason every other call is. Follow
[ProviderAuthFailures](ProviderAuthFailures.md); this clears when that does.

### If the failures name expired or revoked consents

They cannot be extended — expiry is terminal, and the affected users must re-authorize. Confirm the
states in the store using `store.connection_string` from the active config:

```sql
SELECT status, count(*) FROM consents GROUP BY status;
```

If extension is being attempted on consents that are already terminal, whatever schedules extensions
is working from stale state. **Escalate to the operators of the component driving extension.** Example
claim: *"the bank data provider is failing consent extensions because the consents submitted are
`<status>`, not authorized. Please confirm which consents are selected for extension and how expiry is
tracked."*

### If the failures name consents that look extendable

Check the timing window: aggregators typically accept extension only within a defined period before
expiry, so attempts that are too early are rejected as firmly as those that are too late. Compare a
failing consent's expiry against when the attempt was made. If the timing is right and the aggregator
still refuses, check its changelog for a change to the extension API — and if the call looks correct
against current documentation, raise an issue against this repository with the consent id and the
aggregator's response.

## Metrics to chart

`consent_extend_total` and `consent_extend_failures_total` as rates on one panel, so an all-failing
state is distinguishable from an occasional rejection. Add `consent_extend_duration_seconds` for
timeouts, and `provider_auth_failures_total` to catch the shared-auth-cause case.

## Escalation

Whoever operates this deployment. Non-urgent unless a large number of consents are about to expire.
