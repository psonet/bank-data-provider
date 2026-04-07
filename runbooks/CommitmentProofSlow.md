# CommitmentProofSlow

**Severity:** warning
**Service:** Psonet Bank Data Provider

## What this alert means

The Verkle tree commitment load p95 latency exceeds 10 seconds for 5 minutes. Commitment computation is taking longer than expected.

## Impact

Sync sessions are slower. Proof generation delays may cause timeouts in downstream consumers waiting for commitment proofs.

## Investigation

1. Check CPU and memory pressure on the pod:
   ```bash
   kubectl -n $NAMESPACE top pod -l app=psonet-bank-data-provider
   ```
2. Check the tree size metric:
   ```bash
   kubectl -n $NAMESPACE port-forward svc/psonet-bank-data-provider 9090:9090 &
   curl -s localhost:9090/metrics | grep commitment_tree_size
   ```
3. Check DB latency for store reads:
   ```bash
   kubectl -n $NAMESPACE logs -l app=psonet-bank-data-provider --tail=200 | grep -i "slow\|latency\|timeout\|store"
   ```
4. Check if the pod is being throttled:
   ```bash
   kubectl -n $NAMESPACE describe pod -l app=psonet-bank-data-provider | grep -A3 "Limits\|Requests"
   ```

## Remediation

1. If CPU is saturated, increase CPU limits/requests and redeploy.
2. If the tree has grown significantly, evaluate whether pruning or compaction is needed.
3. If DB latency is high, check PostgreSQL performance (connections, locks, slow queries).
4. If memory pressure is causing GC/swap, increase memory limits.

## Escalation

Platform team. Non-urgent unless latency causes downstream timeouts.
