# ProviderServerErrors

**Severity:** critical
**Service:** Psonet Bank Data Provider

## What this alert means

The `provider_api_errors_total{status_class="5xx"}` rate exceeds 10% of total API calls for 5 minutes. The upstream bank API (Yapily/Plaid) is returning server errors.

## Impact

Bank data fetches are failing. Syncs will retry but continued 5xx errors indicate a provider-side outage. Existing synced data becomes stale.

## Investigation

1. Check pod logs for provider errors:
   ```bash
   kubectl -n $NAMESPACE logs -l app=psonet-bank-data-provider --tail=200 | grep -i "5xx\|500\|502\|503\|error"
   ```
2. Check the provider API status page:
   - Yapily: https://status.yapily.com
   - Plaid: https://status.plaid.com
3. Check the Grafana dashboard (SRA > Psonet Bank Data Provider) for error rate trends and which operations are failing.
4. Check if the issue is isolated to specific operations (load_batch, list_accounts) or affects all API calls.

## Remediation

1. If the provider API is experiencing an outage, wait for recovery and monitor the status page.
2. If errors are intermittent, check if a specific bank institution is causing failures.
3. If errors persist after provider recovery, restart the BDP pods to clear any stale connections.

## Escalation

Platform team. If the provider API is down, also notify the provider's support channel.
