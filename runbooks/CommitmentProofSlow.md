# CommitmentProofSlow

**Severity:** warning
**Service:** Psonet Bank Data Provider

> Deployment-neutral. Each provider runs as its own binary reading its own top-level key from the
> HOCON config passed with `-c` (`mock`, `yapily`, `plaid`, `teller`), so "the service" below means
> the one that alerted. Substitute your own commands for reading logs, restarting, and reaching
> endpoints. Two endpoints are referenced throughout, both from the management interface
> (`management { enabled = true, port = 9090 }` by default): `GET /metrics` and `GET /health`.

## What this alert means

Commitment load p95 has exceeded 10 seconds for 5 minutes:

```promql
histogram_quantile(0.95, rate(commitment_load_duration_seconds_bucket[5m])) > 10
```

Loading a commitment reads the tree from the store and computes over it, so the latency is a mix of
store read time and CPU.

## Cause

- The tree has grown, so each load reads and computes over more data. `commitment_tree_size` shows
  whether this is gradual growth rather than a step change.
- The store is slow — connection contention, lock waits, or a database under load from elsewhere.
- The service is CPU-starved: the host is saturated, or a CPU limit is throttling the process.
- Memory pressure is forcing the host to swap, which turns CPU-bound work into IO-bound work.

## Impact

Sync sessions take longer. Consumers waiting on commitment proofs may time out, so a sustained
regression can surface as failures elsewhere even though nothing here errors.

## Investigation / Remediation

Separate store time from compute time. Tree size and process CPU together answer it:

```
GET http://<service-host>:9090/metrics
# commitment_tree_size, commitment_load_duration_seconds, process_cpu_seconds_total,
# process_resident_memory_bytes
```

```
grep -i "slow\|latency\|timeout\|store"    # in however you collect this service's logs
```

### If `commitment_tree_size` has grown in step with the latency

This is load, not a fault. The work per load scales with the tree, so the options are to give the
process more CPU or to reduce what it holds. Evaluate whether the retained history is still needed
before scaling up — growth that continues unbounded will return this alert at any CPU allocation.

### If tree size is flat but latency rose

The slowdown is outside the commitment path. Check the store first, since loads read from it: look for
lock waits, connection saturation against `store.connection_string`'s target, and slow-query records
on the database itself. A database serving other workloads is the common cause of a step change with
no tree growth.

### If `process_cpu_seconds_total` is pinned at its ceiling

The process is CPU-bound and being throttled. Raise the CPU allocation for the process and re-measure.
If the host itself is saturated by other work, the fix is placement rather than limits.

### If resident memory is at the host's limit

Swapping is making compute look like IO. Raise the memory allocation; do not raise CPU, which will not
help while the host is paging.

### If the logs show store timeouts

Loads are failing rather than merely slow, and the latency figure understates the problem. Treat the
store as the incident and check its availability from where the service runs.

## Metrics to chart

`commitment_load_duration_seconds` (p95 and p99) against `commitment_tree_size` on one panel — the
relationship between them is the diagnosis. Add `process_cpu_seconds_total` and
`process_resident_memory_bytes`, plus `commitment_batches_total` for throughput context.

## Escalation

Whoever operates this deployment. Non-urgent unless latency causes downstream timeouts.
