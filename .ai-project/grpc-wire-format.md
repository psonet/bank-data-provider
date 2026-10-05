---
description: BDP-specific gRPC interface design, DomainError codespace, error detail typing, observability
alwaysApply: true
---

# gRPC, Wire Format & Observability

Project-specific gRPC and wire format rules for the BDP system.
Generic protobuf evolution rules in `ai-rules/api-resilience-principles.md` (AR-6).
Generic input validation in AR-1.

---

## Interface Design

### REQ-I2: Minimum surface area `[CONVENTION]`

Traits should expose the minimum surface area needed. If a stage depends
on a trait with N methods but only uses M < N, consider splitting into a
narrower trait.

Current audit:
- `ConsentOperations`: 5 methods. The orchestrator only uses
  `get_auth_token`. Consider a narrower `AuthTokenProvider`.
- `SnapshotStore`: 2 methods (load/store). Already minimal.
- `SyncCommitmentStore`: 2 methods (load/store). Already minimal.

### REQ-I5: Error codespace `[NOT ENFORCED]`

Each `DomainError` variant should map to a stable numeric code for
programmatic consumption:

| Variant | Code | gRPC Status |
|---------|------|-------------|
| `PendingConsentExists` | 1002 | `ALREADY_EXISTS` |
| `ConsentNotFound` | 1003 | `NOT_FOUND` |
| `InvalidConsentStatus` | 1004 | `FAILED_PRECONDITION` |
| `ConsentTokenUnavailable` | 1005 | `FAILED_PRECONDITION` |
| `InvalidCursor` | 2001 | `INVALID_ARGUMENT` |
| `InvalidRequest` | 2002 | `INVALID_ARGUMENT` |
| `ProviderError` | 3001 | `UNAVAILABLE` |
| `CommitmentError` | 4001 | `INTERNAL` |
| `Internal` | 5001 | `INTERNAL` |

---

## BDP-specific Wire Format Rules

### REQ-PB5: Error detail typing `[CONVENTION]`

> Extends AR-6

gRPC errors must include typed error detail messages packed as
`google.protobuf.Any` in the `details` of a `google.rpc.Status` carried by
the `grpc-status-details-bin` trailer, whose `code` equals the gRPC status code.
Error types are declared via `method_errors` option annotations on
service RPCs.

---

## Observability

> **Deferred** until metrics gathering infrastructure is implemented.

### REQ-O1: Structured stage events `[NOT ENFORCED]`

Each pipeline stage should emit structured log events for:

- Stage entry/exit with `consent_id`, `account_id`, batch number.
- Change counts by type (`added`, `modified`, `removed`) per batch.
- Commitment root transitions (`prev_root` → `curr_root`).
- Attestation generation success/failure.
- Store latency (load/store durations).

Events are informational and must not affect pipeline behavior or
commitment computation.

---

## Enforcement Summary

| Status | Count | Rules |
|--------|-------|-------|
| `[CONVENTION]` | 2 | REQ-I2, REQ-PB5 |
| `[NOT ENFORCED]` | 2 | REQ-I5, REQ-O1 |
