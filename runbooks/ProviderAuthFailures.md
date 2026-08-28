# ProviderAuthFailures

**Severity:** critical
**Service:** Psonet Bank Data Provider

> Deployment-neutral. Each provider runs as its own binary reading its own top-level key from the
> HOCON config passed with `-c` (`mock`, `yapily`, `plaid`, `teller`), so "the service" below means
> the one that alerted. Substitute your own commands for reading logs, restarting, and reaching
> endpoints. Two endpoints are referenced throughout, both from the management interface
> (`management { enabled = true, port = 9090 }` by default): `GET /metrics` and `GET /health`.

## What this alert means

`provider_auth_failures_total` has been incrementing for 5 minutes — the service cannot authenticate
with the upstream bank aggregator's API.

## Cause

- Credentials are wrong, empty, or were rotated at the aggregator without updating this service's
  config: `api_key` / `api_secret` (Yapily), `client_id` / `secret` (Plaid).
- Credentials are valid but for the wrong aggregator environment — sandbox against production, or the
  reverse.
- The credentials were revoked, or the account holding them was suspended.
- Token refresh is failing, so a session that started valid can no longer be renewed.
- The aggregator is rejecting everything during an incident, surfacing as auth failure rather than a
  clean error.

## Impact

No new bank data can be fetched and synced data goes stale. Consent flows needing a provider API call
will fail.

## Investigation / Remediation

Read the logs for the failure and note what the aggregator returned — the status is the branch key:

```
grep -i "auth\|401\|403\|credential\|token"    # in however you collect this service's logs
```

Then check whether *anything* is reaching the aggregator, which separates bad credentials from a
provider-wide outage:

```
GET http://<service-host>:9090/metrics
# provider_auth_failures_total, provider_api_calls_total, provider_api_errors_total
```

### If the aggregator returns 401 / 403

The credentials are being rejected. Verify the values the process actually loaded — an empty string is
the shipped default, so an unset credential starts up looking normal:

- Yapily: `api_key`, `api_secret`
- Plaid: `client_id`, `secret`

Confirm they match a currently active credential pair in the aggregator's own dashboard, and that the
pair belongs to the environment this service points at. Obtain a fresh pair from the aggregator if
needed, put it wherever your deployment keeps this service's config or secrets, and restart so it
reloads.

If the values are correct and still rejected, they have been revoked or the account is suspended —
an account problem, not a deployment one. **Contact the aggregator's support.** Example message:
*"our client `<client identifier>` has been receiving `<401/403>` on all API calls since `<time>`
using credentials we believe are current for the `<environment>` environment. Please confirm whether
these credentials are still active and whether the account is in good standing."*

### If the logs show token refresh failing rather than an initial rejection

The stored credentials are valid but renewal is not completing — commonly clock skew, an egress path
blocked to the token endpoint specifically, or an aggregator-side change to the refresh flow. Verify
the token endpoint is reachable from where the service runs, then restart to clear stale in-memory
auth state. If refresh keeps failing against a reachable endpoint, check the aggregator's changelog
for an auth-flow change.

### If `provider_api_calls_total` is flat — nothing reaches the aggregator

Requests are not leaving the host: blocked egress, failing DNS, or an outbound proxy refusing the
connection. Test reachability to the aggregator's API host from where the service runs. This is an
infrastructure fault, not a credential one.

### If the aggregator is in a declared incident

Wait for recovery; the service retries. Confirm on the aggregator's status page before spending time
on credentials.

## Metrics to chart

`provider_auth_failures_total` (rate), alongside `provider_api_calls_total` and
`provider_api_errors_total` by `status_class`, to separate "rejected" from "never attempted".

## Escalation

Whoever operates this deployment. If the aggregator API is down or the account is suspended, also
notify the aggregator's support channel.
