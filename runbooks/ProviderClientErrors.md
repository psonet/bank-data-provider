# ProviderClientErrors

**Severity:** warning
**Service:** Psonet Bank Data Provider

## What this alert means

The `provider_api_errors_total{status_class="4xx"}` rate exceeds 10% of total API calls for 10 minutes. The upstream bank API (Yapily/Plaid) is rejecting requests at an elevated rate.

## Impact

Some bank data operations are failing. Some 4xx errors are expected during normal operation (e.g. consent not found, invalid parameters). This alert fires when the rate is significantly above baseline.

## Investigation

1. Check pod logs for client error details:
   ```bash
   kubectl -n $NAMESPACE logs -l app=psonet-bank-data-provider --tail=200 | grep -i "4xx\|400\|403\|404\|429"
   ```
2. Check the Grafana dashboard (SRA > Psonet Bank Data Provider) for error rate trends and which operations are failing.
3. Determine the specific HTTP status codes:
   - **400**: Bad request — may indicate a code bug or API contract change.
   - **401/403**: Auth failure — covered by the ProviderAuthFailures alert, check credentials.
   - **404**: Resource not found — may indicate stale consent tokens or deleted accounts.
   - **429**: Rate limited — check if request volume has increased.

## Remediation

1. If rate-limited (429), reduce sync frequency or check for duplicate sync requests.
2. If bad requests (400), check for recent code changes or provider API changelog.
3. If auth errors dominate, see the ProviderAuthFailures runbook.
4. If not-found errors dominate, check if consent tokens are being properly refreshed.

## Escalation

Platform team.
