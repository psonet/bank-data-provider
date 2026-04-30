# NoSyncActivity

**Severity:** warning
**Service:** Psonet Bank Data Provider

## What this alert means

No sync sessions have been observed within the configured alert window. The BDP is not syncing any account or transaction data. The window is configured per provider via `no_sync_alert_window` in the environment values (e.g. `7h` for providers syncing every 6 hours, `25h` for daily syncs).

## Impact

Bank data becomes stale. Users will not see recent transactions or balance updates.

## Investigation

1. Check if any authorized consents exist:
   ```bash
   kubectl -n $NAMESPACE logs -l app=psonet-bank-data-provider --tail=200 | grep -i "consent\|authorized\|schedule"
   ```
2. Check if the BDP gRPC server is accepting connections:
   ```bash
   kubectl -n $NAMESPACE get endpoints psonet-bank-data-provider
   ```
3. Check consent-service health (it schedules syncs):
   ```bash
   kubectl -n $NAMESPACE get pods -l app=consent-service
   kubectl -n $NAMESPACE logs -l app=consent-service --tail=100 | grep -i "schedule\|sync\|error"
   ```
4. Check BDP pod status and recent restarts:
   ```bash
   kubectl -n $NAMESPACE get pods -l app=psonet-bank-data-provider -o wide
   ```

## Remediation

1. If no authorized consents exist, this may be expected in low-traffic environments -- verify with the team.
2. If consent-service is not scheduling syncs, investigate that service.
3. If the gRPC server has no endpoints, check the Service selector matches pod labels and the pod is Ready.
4. If the pod is running but idle, restart it to clear any stuck state.

## Escalation

Platform team. Check with product if zero sync activity is expected for this environment before escalating.
