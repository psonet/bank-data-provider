# OrchestratorAuthFailures

**Severity:** critical
**Service:** Psonet Bank Data Provider

## What this alert means

The orchestrator's consent auth resolution failure rate exceeds 20% for 5 minutes. The orchestrator resolves consent auth tokens before syncing account/transaction data.

## Impact

Sync sessions fail at the auth resolution stage. Users with affected consents will not receive updated bank data.

## Investigation

1. Check pod logs for auth resolution errors:
   ```bash
   kubectl -n $NAMESPACE logs -l app=psonet-bank-data-provider --tail=200 | grep -i "auth\|resolution\|consent\|orchestrat"
   ```
2. Check consent states in the database -- are consents in AUTHORIZED state?
   ```bash
   kubectl -n $NAMESPACE exec -it <pod-name> -- psql -c "SELECT status, count(*) FROM consents GROUP BY status;"
   ```
3. Check if consent tokens have expired (look for expiry-related log messages).
4. Check consent-service health:
   ```bash
   kubectl -n $NAMESPACE get pods -l app=consent-service
   kubectl -n $NAMESPACE logs -l app=consent-service --tail=100 | grep -i error
   ```

## Remediation

1. If consents are stuck in a non-AUTHORIZED state, investigate why the consent flow is failing in consent-service.
2. If consent tokens expired, trigger re-authorization or check if automatic token refresh is working.
3. If consent-service is down, address that service first (see its runbooks).
4. Restart the BDP pod if it is holding stale auth state.

## Escalation

Platform team. If consent-service is the root cause, escalate to the team owning that service.
