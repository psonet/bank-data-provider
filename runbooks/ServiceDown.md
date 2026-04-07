# ServiceDown

**Severity:** critical
**Service:** Psonet Bank Data Provider

## What this alert means

The Prometheus `up` metric for Psonet Bank Data Provider has been 0 for 2 minutes. The service is unreachable or not scraping.

## Impact

All bank data sync operations are unavailable. No account or transaction data can be fetched from upstream providers.

## Investigation

1. Check pod status:
   ```bash
   kubectl -n $NAMESPACE get pods -l app=psonet-bank-data-provider
   ```
2. Check pod events for OOM kills, crash loops, or scheduling failures:
   ```bash
   kubectl -n $NAMESPACE describe pod -l app=psonet-bank-data-provider
   ```
3. Check recent logs:
   ```bash
   kubectl -n $NAMESPACE logs -l app=psonet-bank-data-provider --tail=200
   ```
4. Check DB connectivity (PostgreSQL):
   ```bash
   kubectl -n $NAMESPACE logs -l app=psonet-bank-data-provider --tail=200 | grep -i "database\|postgres\|connection"
   ```
5. Check node health where the pod is scheduled:
   ```bash
   kubectl get node <node-name> -o wide
   kubectl describe node <node-name> | grep -A10 Conditions
   ```

## Remediation

1. If OOMKilled, increase memory limits in the deployment spec and redeploy.
2. If CrashLoopBackOff, check logs for the root cause (DB unreachable, missing config, etc.).
3. If the pod is Pending, check for resource pressure or node issues.
4. If DB is unreachable, verify the PostgreSQL instance is healthy and network policies allow access.

## Escalation

Platform team. Escalate immediately -- full service outage.
