# ProviderAuthFailures

**Severity:** critical
**Service:** Psonet Bank Data Provider

## What this alert means

The `provider_auth_failures_total` counter has been incrementing for 5 minutes. The BDP cannot authenticate with the upstream bank API (Yapily/Plaid).

## Impact

No new bank data can be fetched. Existing synced data becomes stale. Consent flows that require provider API calls will fail.

## Investigation

1. Check pod logs for auth-related errors:
   ```bash
   kubectl -n $NAMESPACE logs -l app=psonet-bank-data-provider --tail=200 | grep -i "auth\|401\|403\|credential\|token"
   ```
2. Verify API credential env vars are set:
   ```bash
   kubectl -n $NAMESPACE get deployment psonet-bank-data-provider -o jsonpath='{.spec.template.spec.containers[0].env[*].name}' | tr ' ' '\n' | grep -i "yapily\|plaid\|api_key\|secret"
   ```
3. Check provider API status page (e.g., https://api.yapily.com or Plaid status).
4. Check network egress to provider API:
   ```bash
   kubectl -n $NAMESPACE exec -it <pod-name> -- curl -s -o /dev/null -w "%{http_code}" https://api.yapily.com/health
   ```
5. Check if credentials were recently rotated in the secret store.

## Remediation

1. If credentials are invalid or rotated, update the relevant Kubernetes Secret and restart the pod.
2. If the provider API is down, wait for recovery and monitor the status page.
3. If network egress is blocked, check NetworkPolicies and firewall rules.
4. If token refresh logic is failing, check logs for refresh-specific errors and consider a pod restart.

## Escalation

Platform team. If the provider API is down, also notify the provider's support channel.
