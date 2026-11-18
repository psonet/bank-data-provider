# Issue Summary: Plaid Date Range Enforcement

**Task:** feat-plaid-date-range-enforcement
**Type:** feat
**Branch:** feat/add-plaid-provider
**Date:** 2026-03-03
**Superseded by:** RFC-0020 (the re-call cursor positioning is gone)

---

## Overview

Implements hybrid two-layer date-range enforcement for Plaid's
`/transactions/sync` API, which has no native date filtering. Layer 1
(`PlaidDateRangeFilter`) filters transactions at the provider level and
uses a re-call approach for cursor positioning at date boundaries.
Layer 2 (commitment guard) skips `Modified`/`Removed` changes for
transactions never committed to the Verkle tree and proves an `Added` for
a transaction already committed as `Modified`. Also fixes the
`[0u8; 32]` zero-key bug in `CommitmentSupport::key()` for `Removed`
by pre-computing `id_hash` at construction time.

## Solution

The solution adds a new pipeline stage (`PlaidDateRangeFilter`) that
wraps `PlaidClient` directly, and a guard in the commitment processing
loop. The `TransactionChange::Removed` variant gains `id_hash: [u8; 32]`
to align with `Added`/`Modified` key computation.

### Architecture

```mermaid
graph LR
    A[PlaidDateRangeFilter] --> B[TransactionSyncCommitment]
    B --> C[TransactionSyncProver]
    C --> D[TransactionSyncOrchestrator]
```

### Key Design Decisions

| Decision | Choice | Rationale |
|---|---|---|
| Date filtering location | Provider-level (`PlaidDateRangeFilter`) + commitment guard | Provider handles date logic; commitment guard is provider-agnostic safety net |
| Cursor positioning | Re-call with reduced `count` parameter | Plaid cursors are opaque; re-call is the only way to obtain a cursor at a specific position |
| `Removed` date handling | Pass through unconditionally | Plaid's `RemovedTransaction` has no date or `account_id` fields |
| `id_hash` computation | Pre-computed on `Removed` variant at construction | Avoids SHA-256 in `CommitmentSupport::key()`; matches `Transaction::new` pattern |
| `PlaidDateRangeFilter` wraps `PlaidClient` | Direct client access (not `PlaidIntegration`) | Re-call needs raw Plaid response for accurate `boundary_count` |
| `boundary_count` overflow | `saturating_sub` + `debug_assert!` | Prevents underflow; assertion catches logic bugs in debug builds |

## Affected Files

| File | Change | Description |
|---|---|---|
| `crates/bdp-integration/src/transaction.rs` | Modify | Add `id_hash: [u8; 32]` to `Removed` variant with doc comments |
| `crates/bdp-sync-adapter/src/snapshot.rs` | Modify | Update 2 `Removed` construction sites + 4 destructure patterns |
| `crates/bdp-sync-adapter/Cargo.toml` | Modify | Add `sha2.workspace = true` |
| `crates/bdp-sync-commitment/src/lib.rs` | Modify | Fix `CommitmentSupport::key()` for `Removed` → `*id_hash` |
| `crates/bdp-sync-commitment/src/commitment.rs` | Modify | Add commitment guard (skip uncommitted `Modified`/`Removed`) |
| `crates/bdp-sync-commitment/tests/commitment_guard.rs` | Create | 4 integration tests for commitment guard |
| `crates/bdp-sync-prover/src/signing.rs` | Modify | Update `signing_payload()` for `Removed` + test fixture |
| `crates/bdp-grpc/src/transaction_service.rs` | Modify | Update `Removed` destructure pattern |
| `implementations/bdp-plaid/src/date_filter.rs` | Create | `PlaidDateRangeFilter`, `FilterBatchInfo`, re-call algorithm, date helpers |
| `implementations/bdp-plaid/src/integration.rs` | Modify | `pub(crate)` visibility for shared functions; `Removed` construction with `id_hash` |
| `implementations/bdp-plaid/src/lib.rs` | Modify | Add `mod date_filter` + re-export `PlaidDateRangeFilter` |
| `implementations/bdp-plaid/src/bin/plaid-server.rs` | Modify | Wire `PlaidDateRangeFilter` into pipeline |
| `docs/data-flow-and-classification.md` | Modify | Reflect `Removed { id, id_hash }` and filter pipeline |
| `docs/rfc/0002-delta-sync-response.md` | Modify | Update pipeline, types, implementation checklist |

## Security

All security requirements from the assessment are implemented and verified.

| Threat | Severity | Status |
|---|---|---|
| Zero-key collision (`[0u8; 32]` for all `Removed`) | High | Mitigated — `CommitmentSupport::key()` returns `*id_hash` |
| Phantom tree entries from uncommitted keys | High | Mitigated — commitment guard checks `tree.prove(key)` |
| PII in logs (raw transaction ID) | Medium | Mitigated — the guard's `debug!` logs `hex::encode(tree_key)` |
| `boundary_count` integer underflow | Low | Mitigated — `saturating_sub` + `debug_assert!` |
| Re-call doubles Plaid API calls | Low | Accepted — only at date boundaries with `has_more=true` |

## DevOps

- **Dependencies:** `sha2` added to `bdp-sync-adapter` (already a workspace dep — zero binary size increase)
- **Configuration:** No new config keys. No wire format changes (protobuf, cursors, commitments)
- **Network:** Up to 2× Plaid API calls at date boundaries (rare in steady-state)
- **Rollback:** Revert binary; no config rollback needed. Corrupted zero-key entries age out via 21-day retention TTL
- **Deployment order:** All binaries must be built from same commit (cross-crate breaking type change)

## Legal

- **Compliance risk:** Low. No new PII collected or stored
- **Plaid terms:** Re-call approach complies with API usage terms; monitor rate limits
- **GDPR:** `id_hash` is a one-way SHA-256 hash — not reversible to transaction ID
- **Dependencies:** `sha2` (MIT/Apache-2.0) — no licensing issues

## Test Coverage

| Module | Tests | Coverage notes |
|---|---|---|
| `bdp-sync-commitment/src/lib.rs` | 2 new | `test_removed_key_matches_added_key`, `test_signing_payload...` (Phase 1 security tests) |
| `bdp-sync-commitment/tests/commitment_guard.rs` | 4 new | Guard skip/process for Modified, Removed, Added |
| `bdp-sync-prover/src/signing.rs` | 1 new | `test_signing_payload_removed_uses_precomputed_id_hash` |
| `bdp-plaid/src/date_filter.rs` | 13 new | `is_past_end` (4), `is_before_start` (5), `FilterBatchInfo` (4) |
| `bdp-sync-adapter/src/snapshot.rs` | 5 existing (updated) | Destructure patterns updated to `{ id, .. }` |
| **Total** | **20 new + 5 updated** | 357 workspace tests pass |

## Review Result

**Verdict:** PASS (after fixes)

Initial review (attempt 1) found 3 blocking issues: zero test coverage
for `date_filter.rs` and `commitment.rs`, plus `cargo fmt` failure.
All resolved: 17 tests added (13 date filter + 4 commitment guard),
formatting fixed, clippy warnings addressed (`is_some_and`,
`#[allow(clippy::cast_possible_wrap)]`), Mermaid diagram in module doc.

All 9 security requirements verified. All 10 DevOps action items
confirmed. Design conformance: 15/16 pass (1 minor warning — `warn!`
used instead of `debug!` for re-call log, acceptable).

## Open Items

| Item | Priority | Notes |
|---|---|---|
| Wiremock integration tests for `PlaidDateRangeFilter::load_changes` | Should | Unit tests cover helpers and `FilterBatchInfo`; full `load_changes` flow requires mocked `PlaidClient` via wiremock |
| Metrics counters for date filter and commitment guard | Could | Currently using structured logs (`debug!`/`warn!`); promote to counters if operational experience warrants |
| Dashboard panels for filter effectiveness and re-call rate | Could | Recommended in metrics analysis; not blocking |
| Corrupted zero-key tree entries | N/A | Self-healing via 21-day retention TTL; no manual migration needed |

## References

- Solution RFC: `.work/feat-plaid-date-range-enforcement/design/solution-rfc.md`
- Security Assessment: `.work/feat-plaid-date-range-enforcement/design/security-assessment.md`
- Deployment Analysis: `.work/feat-plaid-date-range-enforcement/design/deployment.md`
- Metrics Analysis: `.work/feat-plaid-date-range-enforcement/design/metrics.md`
- Legal Assessment: `.work/feat-plaid-date-range-enforcement/design/legal-assessment.md`
- Implementation Plan: `.work/feat-plaid-date-range-enforcement/implementation-plan.md`
- Review Report: `.work/feat-plaid-date-range-enforcement/review/review-report.md`
