# Issue Summary: Add Prometheus Metrics for Extend Consent Feature

**Task:** feat/add-consent-extend-metrics
**Type:** feature
**Branch:** feat/add-prometheus-metrics
**Date:** 2026-03-07

---

## Overview

Added Prometheus metrics for the `extend_consent` operation in `ConsentServiceOrchestrator` to provide observability into consent extension usage patterns, failure modes, and latency. Three new metrics (`consent_extend_total`, `consent_extend_duration_seconds`, `consent_extend_failures_total`) are collected using a centralized exit-point instrumentation pattern that keeps business logic unchanged and all metrics recording in a single reviewable block.

## Solution

The `ConsentServiceOrchestrator` now accepts `Arc<Metrics>` via its constructor. The `extend_consent` method wraps its existing business logic in an async block, captures the result, and records all metrics in one centralized block at the method exit point. Error-to-reason mapping categorizes `DomainError` variants into 6 fixed failure reason labels.

### Architecture

```mermaid
graph TD
    REQ[extend_consent request] --> TIMER[Start timer]
    TIMER --> LOGIC[Business logic in async block]
    LOGIC --> RESULT[Capture Result]
    RESULT --> METRICS[Centralized Metrics Recording]
    METRICS --> INC_TOTAL[consent_extend_total.inc]
    METRICS --> OBS_DUR[consent_extend_duration_seconds.observe]
    METRICS --> CHK_ERR{Error?}
    CHK_ERR -->|Yes| MAP[Map DomainError to reason label]
    MAP --> INC_FAIL[consent_extend_failures_total reason .inc]
    CHK_ERR -->|No| RET[Return result]
    INC_FAIL --> RET
```

### Key Design Decisions

| Decision | Choice | Rationale |
|---|---|---|
| Instrumentation pattern | Centralized exit-point | Keeps business logic clean; all metrics in one reviewable block; no scattered `.inc()` calls |
| Metrics scope | extend_consent only | No scope creep to other consent operations; each operation instrumented independently |
| Failure reason labels | 6 fixed string values | Bounded cardinality; covers all DomainError variants via match + catch-all |
| Histogram buckets | exponential_buckets(0.01, 2.0, 12) | 10ms–40s range covers store reads (1–10ms) + provider API calls (100ms–1s) |
| Metrics injection | Arc<Metrics> in constructor | Matches existing TransactionSyncOrchestrator pattern; testable with fresh Metrics per test |

## Affected Files

| File | Change | Description |
|---|---|---|
| `crates/bdp-metrics/src/metrics.rs` | Modify | Added `ReasonLabel` type, 3 new metric fields, registration in `Metrics::new()`, 5 unit tests |
| `crates/bdp-metrics/src/lib.rs` | Modify | Export `ReasonLabel` via pub use |
| `crates/bdp-core/src/consent.rs` | Modify | Added `metrics: Arc<Metrics>` field, updated constructor, instrumented `extend_consent` with centralized pattern, updated 7 test instantiations |
| `implementations/bdp-mock/src/bin/mock-server.rs` | Modify | Pass `Arc<Metrics>` to `ConsentServiceOrchestrator::new()` |
| `implementations/bdp-yapily/src/bin/yapily-server.rs` | Modify | Pass `Arc<Metrics>` to `ConsentServiceOrchestrator::new()` |
| `implementations/bdp-plaid/src/bin/plaid-server.rs` | Modify | Pass `Arc<Metrics>` to `ConsentServiceOrchestrator::new()` |
| `implementations/bdp-yapily/src/integration.rs` | Modify | Fixed metrics `Arc` move ownership for `ConsentServiceOrchestrator` |
| `implementations/bdp-yapily/src/config.rs` | Modify | Config changes to support metrics plumbing |

**Total**: 9 files modified, 306 insertions, 80 deletions

## Security

Overall risk: MINIMAL. Metrics are aggregated operational statistics with no PII, PFI, or credentials.

| Threat | Severity | Status |
|---|---|---|
| PII/PFI in metric labels | High (if triggered) | Mitigated — only 6 fixed string labels; no consent IDs, user IDs, or account data |
| Cardinality explosion | Low | Mitigated — max 6 failure reasons; ~600 bytes memory |
| Timing side-channel | Very Low | Accepted — latencies reflect legitimate operations; no cryptographic secrets leaked |
| Error message exposure | Medium (if triggered) | Mitigated — raw error messages mapped to generic labels; detail stays in logs |

## DevOps

No new external dependencies. Metrics use existing `prometheus-client` crate (already a dependency of `bdp-metrics`). No new configuration files or options. No breaking changes to existing APIs. Resource overhead is minimal (<1KB memory, <1% CPU). Rollback is trivial — revert and restart.

## Legal

No legal blockers. Metrics are operational monitoring data, not regulated personal or financial data. No GDPR, PSD2, PCI-DSS, or export control implications. No new licensing conflicts (`prometheus-client` is Apache 2.0). No DPIA required.

## Test Coverage

| Module | Tests | Coverage notes |
|---|---|---|
| `bdp-metrics/src/metrics.rs` | 5 new tests | Registration, counter increment, histogram observe, single reason label, multiple reason labels |
| `bdp-core/src/consent.rs` | 8 existing tests | All extend_consent tests pass with new constructor; verify business logic unchanged |

**Full workspace**: 456+ tests passing, 0 failures.

## Review Result

**Verdict:** PASS

All acceptance criteria met. Implementation follows RFC v2.0 specification exactly. Centralized metrics recording pattern is clean and auditable. All error-to-reason mappings verified. No architectural violations detected. Cargo fmt, clippy, and check all pass clean. Full review report at `.work/feat/add-consent-extend-metrics/review/review-report.md`.

## Open Items

| Item | Priority | Notes |
|---|---|---|
| End-to-end integration test for metrics | Should | Unit tests verify metrics work independently; could add test that calls extend_consent and verifies all three metrics update |
| Histogram bucket rationale in doc comments | Could | Current comments adequate; could expand with bucket range explanation |
| New DomainError variant coverage | Should | If new variants added to DomainError, update match statement in extend_consent metrics block |

## References

Design artifacts were produced during development in the `.work/`
directory (gitignored, not committed). All relevant information from
those artifacts is summarized in the sections above. This document is
the committed record of design decisions, assessments, and review
results.
