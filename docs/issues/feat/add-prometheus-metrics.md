# Issue Summary: Add Prometheus Metrics and Management HTTP Interface

**Task:** feat/add-prometheus-metrics
**Type:** feature
**Branch:** feat/add-prometheus-metrics
**Date:** 2026-03-05

---

## Overview

Added comprehensive Prometheus metrics collection across the BDP sync pipeline (adapter, commitment, prover, orchestrator stages), provider integrations (Yapily, Plaid, Fake), and process-level runtime health (memory, threads, file descriptors, CPU, uptime). Metrics are exposed via a new management HTTP interface on a dedicated port (default 9090) with two endpoints: `GET /metrics` in OpenMetrics format and `GET /health` returning JSON. A new `bdp-metrics` workspace crate provides the shared `Metrics` struct and `ManagementConfig`. All three server binaries (fake, yapily, plaid) wire the management server and pass `Arc<Metrics>` through the full pipeline. No changes were made to the gRPC service contract.

## Solution

The `bdp-metrics` crate defines a single `Metrics` struct that owns a `prometheus_client::Registry` and all 26 metric fields. Each pipeline stage receives `Arc<Metrics>` in its constructor and increments the relevant counters, observes histograms, and sets gauges during `load_changes`. The management HTTP server is spawned as a separate Tokio task on startup and calls `Metrics::update_runtime_metrics()` on each `/metrics` scrape to refresh process-level gauges from procfs (Linux) or `num_threads` (fallback).

Key architectural decisions and data flows are summarized below.

### Architecture

```mermaid
graph TD
    PA[Provider API] --> AI[TransactionIntegration]
    AI --> AD[TransactionSyncAdapter]
    AD --> CM[TransactionSyncCommitment]
    CM --> PR[TransactionSyncProver]
    PR --> OR[TransactionSyncOrchestrator]

    AD --> M[Arc Metrics]
    CM --> M
    PR --> M
    OR --> M
    AI --> M

    M --> MS[Management HTTP Server port 9090]
    MS --> EP1[GET /metrics OpenMetrics format]
    MS --> EP2[GET /health JSON status]

    SB1[bdp-fake binary] --> MS
    SB2[bdp-yapily binary] --> MS
    SB3[bdp-plaid binary] --> MS
```

### Key Design Decisions

| Decision | Choice | Rationale |
|---|---|---|
| HTTP framework | volo-http | Already in workspace dependencies; consistent with existing consent page and callback servers |
| Metric name prefix | No `bdp_` prefix | Dedicated management port makes namespace unnecessary; simpler query names |
| Config section name | `management` (not `metrics`) | Server exposes both `/metrics` and `/health`; name reflects full scope |
| Runtime metrics backend | procfs on Linux, num_threads fallback | procfs is standard for Prometheus process exporters; num_threads provides cross-platform thread count |
| Label strategy | Bounded enum values only | Prevents cardinality explosion; ensures no PII/PFI leaks into metric labels |

## Affected Files

| File | Change | Description |
|---|---|---|
| `crates/bdp-metrics/Cargo.toml` | Create | New crate manifest; dependencies: prometheus-client 0.24, volo-http, procfs 0.13 (Linux), num_threads 0.1, serde_json |
| `crates/bdp-metrics/src/lib.rs` | Create | Module exports and re-exports |
| `crates/bdp-metrics/src/metrics.rs` | Create | `Metrics` struct with 26 fields, 4 label types, runtime metrics collection; 8 unit tests |
| `crates/bdp-metrics/src/config.rs` | Create | `ManagementConfig` struct (enabled, port); 5 unit tests |
| `crates/bdp-metrics/src/server.rs` | Create | Management HTTP server with `/metrics` and `/health` handlers; 4 unit tests |
| `Cargo.toml` | Modify | Added `bdp-metrics` workspace member and prometheus-client/procfs/num_threads dependencies |
| `Cargo.lock` | Modify | Updated for new dependencies |
| `crates/bdp-sync-adapter/Cargo.toml` | Modify | Added bdp-metrics dependency |
| `crates/bdp-sync-adapter/src/adapter.rs` | Modify | Added `metrics: Arc<Metrics>` field; instrument batch counts, change counts by type, load duration; 3 tests |
| `crates/bdp-sync-commitment/Cargo.toml` | Modify | Added bdp-metrics dependency |
| `crates/bdp-sync-commitment/src/commitment.rs` | Modify | Added `metrics: Arc<Metrics>` field; instrument batch counts, root transitions, load duration, tree size |
| `crates/bdp-sync-commitment/tests/commitment_guard.rs` | Modify | Added 2 tests for commitment metrics (batches total, roots transitions, tree size) |
| `crates/bdp-sync-prover/Cargo.toml` | Modify | Added bdp-metrics dependency |
| `crates/bdp-sync-prover/src/prover.rs` | Modify | Added `metrics: Arc<Metrics>` field; instrument signatures, signature duration, attestation outcomes and duration; 3 tests |
| `crates/bdp-core/Cargo.toml` | Modify | Added bdp-metrics dependency |
| `crates/bdp-core/src/transaction.rs` | Modify | Added `metrics: Arc<Metrics>` field; instrument sync totals, transaction counts, auth outcomes, sync duration; 4 tests |
| `implementations/bdp-fake/Cargo.toml` | Modify | Added bdp-metrics dependency |
| `implementations/bdp-fake/src/config.rs` | Modify | Added `management: ManagementConfig` field |
| `implementations/bdp-fake/src/lib.rs` | Modify | Added `metrics: Arc<Metrics>` to FakeIntegration; instrumented API calls, latency, cursor transitions |
| `implementations/bdp-fake/src/bin/fake-server.rs` | Modify | Wired `Arc<Metrics>` through pipeline; called `start_management_server` |
| `implementations/bdp-fake/resources/default.conf` | Modify | Added `management { enabled = true, port = 9090 }` section |
| `implementations/bdp-fake/config.example.conf` | Modify | Added documented `management` config section |
| `implementations/bdp-yapily/Cargo.toml` | Modify | Added bdp-metrics dependency |
| `implementations/bdp-yapily/src/config.rs` | Modify | Added `management: ManagementConfig` field |
| `implementations/bdp-yapily/src/integration.rs` | Modify | Added `metrics: Arc<Metrics>` to YapilyIntegration; instrumented API calls, latency, auth failures, cursor transitions |
| `implementations/bdp-yapily/src/lib.rs` | Modify | Updated YapilyIntegration constructor to accept metrics |
| `implementations/bdp-yapily/src/bin/yapily-server.rs` | Modify | Wired `Arc<Metrics>` through pipeline; called `start_management_server` |
| `implementations/bdp-yapily/resources/default.conf` | Modify | Added `management { enabled = true, port = 9090 }` section |
| `implementations/bdp-yapily/config.example.conf` | Modify | Added documented `management` config section |
| `implementations/bdp-plaid/Cargo.toml` | Modify | Added bdp-metrics dependency |
| `implementations/bdp-plaid/src/config.rs` | Modify | Added `management: ManagementConfig` field |
| `implementations/bdp-plaid/src/integration.rs` | Modify | Added `metrics: Arc<Metrics>` to PlaidIntegration; instrumented API calls, latency, auth failures, cursor transitions |
| `implementations/bdp-plaid/src/bin/plaid-server.rs` | Modify | Wired `Arc<Metrics>` through pipeline; called `start_management_server` |
| `implementations/bdp-plaid/resources/default.conf` | Modify | Added `management { enabled = true, port = 9090 }` section |
| `implementations/bdp-plaid/config.example.conf` | Modify | Added documented `management` config section |

## Security

Overall risk assessment: LOW. No PII or PFI can appear in metrics by design — all labels use bounded string values derived from fixed enums. The management port is separate from the gRPC port, so a DoS against `/metrics` cannot affect transaction processing. The registry is immutable after initialization and all metric operations use atomic primitives.

| Threat | Severity | Status |
|---|---|---|
| PII/PFI exposure in metric labels | High (if triggered) | Mitigated — bounded labels only; no consent_id, account_id, transaction amounts, or account details |
| Cardinality explosion causing memory exhaustion | Medium | Mitigated — bounded enum labels; max ~100 label combinations (~15KB memory) |
| DoS on `/metrics` endpoint | Low | Mitigated — separate port from gRPC; fast O(1) encode; can be disabled entirely |
| Secrets (keys, tokens) in metric values | Critical (if triggered) | Mitigated — metrics contain counts and durations only; no key material ever entered |
| Network exposure of management port | Operational | Accepted — operators must restrict port 9090 to private network via firewall or Kubernetes NetworkPolicy |
| Dependency vulnerabilities (prometheus-client, procfs) | Low | Accepted — well-maintained crates with no known CVEs; pinned in Cargo.lock |

## DevOps

**New dependencies:**
- `prometheus-client 0.24` — Prometheus metrics collection and encoding
- `procfs 0.13` — Linux /proc introspection for process metrics (Linux-only, conditional compilation)
- `num_threads 0.1` — Cross-platform thread count fallback

**New crate:** `bdp-metrics` added as a workspace member. All pipeline stage crates and all three implementation crates depend on it.

**Configuration changes:** A `management` section is added to all six HOCON config files (three `resources/default.conf` and three `config.example.conf`):

```hocon
management {
    enabled = true
    port = 9090
}
```

The management interface can be disabled per deployment by setting `management.enabled = false`. The port is independently configurable to avoid conflicts with other services.

**Runtime impact:** The management HTTP server runs as a separate Tokio task and does not share resources with the gRPC server. Runtime metrics are refreshed on each `/metrics` scrape (~1ms overhead). No impact on gRPC request latency.

## Legal

All new dependencies are permissively licensed and compatible with the project's GPL 3.0 license:

| Dependency | License | Compatible |
|---|---|---|
| prometheus-client | Apache 2.0 | Yes |
| procfs | MIT / Apache 2.0 | Yes |
| num_threads | MIT | Yes |

**GDPR**: Compliant. Metrics contain no personal data — only aggregate counts and durations. The bounded-label design (provider, operation, outcome) ensures metrics cannot be linked to individuals.

**CCPA**: Compliant. No consumer personal information collected.

**PSD2**: Compliant. Metrics do not interfere with payment security, SCA, or consent management requirements.

**Data residency**: Not applicable. Metrics contain no personal data and are jurisdiction-neutral.

## Test Coverage

| Module | Tests | Coverage notes |
|---|---|---|
| `bdp-metrics/src/metrics.rs` | 8 tests | Initialization, default, runtime update no-panic, counter increment, family label increment, histogram observe, gauge set, registry encoding |
| `bdp-metrics/src/config.rs` | 5 tests | Default values, socket_addr format, JSON deserialization, partial deserialization uses defaults, empty deserialization uses defaults |
| `bdp-metrics/src/server.rs` | 4 tests | Disabled returns None, enabled returns Some, encoding produces non-empty output, router constructs without panic |
| `bdp-sync-adapter/src/adapter.rs` | 3 tests | `adapter_batches_total` incremented, `adapter_changes_total{added}` incremented, `adapter_changes_total{removed}` incremented |
| `bdp-sync-commitment/tests/commitment_guard.rs` | 2 tests | `commitment_batches_total` and `commitment_roots_transitions_total` on Finished batch, `commitment_tree_size` after added changes |
| `bdp-sync-prover/src/prover.rs` | 3 tests | `prover_signatures_total` single change, `prover_signatures_total` multiple changes, `prover_attestations_total{success}` incremented |
| `bdp-core/src/transaction.rs` | 4 tests | `orchestrator_syncs_total`, `orchestrator_transactions_total`, `orchestrator_auth_total{failure}` on missing token, `orchestrator_auth_total{success}` |

**Total new tests:** 29 (plus pre-existing tests in modified files). Final workspace test count: 386 passing, 0 failures.

## Review Result

**Verdict:** PASS

Three formal review attempts were conducted.

**Attempt 1** identified 8 blocking issues: zero test coverage in server.rs, adapter.rs, prover.rs, and transaction.rs; commitment guard tests with no metric assertions; missing `process_uptime_seconds` and `process_cpu_seconds_total` fields; incorrect `/health` response format (`{"status":"ok"}`); and Yapily/Plaid provider metrics not instrumented. All 8 were resolved before attempt 2.

**Attempt 2** found 2 remaining blocking issues: the `commitment_roots_transitions_total` assertion was missing from the commitment guard tests (B5-R), and Plaid was not instrumented (B8-R). Both were resolved before attempt 3.

**Attempt 3** confirmed all blocking issues resolved. Verdict: **PASS**. 70 checks passed, 0 failed. 5 non-blocking warnings (W1–W5) acknowledged: internal field naming (W1), histogram bucket approximation (W2), pre-existing clippy warning (W3), health component keys (W4), attestation failure path untested (W5).

**Final build verification:** 386 tests passing, `cargo fmt --all -- --check` PASS, `cargo check --workspace` PASS, `cargo clippy --workspace` PASS with no new warnings.

## Open Items

| Item | Priority | Notes |
|---|---|---|
| Observability documentation guide (`docs/observability.md`) | Could | Deferred from RFC Phase 4. Should describe all available metrics, their meanings, and example Prometheus queries. |
| Prometheus scrape configuration examples | Could | Example `prometheus.yml` scrape config and alerting rules not yet written. |
| Grafana dashboard templates | Could | Pre-built dashboards for pipeline throughput, latency, and provider reliability deferred. |
| Attestation failure path test | Should | `MockEnclave::generate_attestation` always succeeds, so `prover_attestations_total{outcome=failure}` has no dedicated test. A mock that can be configured to fail would enable this path. |
| `/health` dynamic component checks | Could | Components are statically hardcoded to `"ready"`. Actual store connectivity and gRPC readiness checks would make the endpoint useful for Kubernetes readiness probes. |

## References

Design artifacts were produced during development in the `.work/`
directory (gitignored, not committed). All relevant information from
those artifacts is summarized in the sections above. This document is
the committed record of design decisions, assessments, and review
results.
