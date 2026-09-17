---
description: Crypto path determinism, canonical serialization, no floating point in commitment/signing
alwaysApply: true
---

# Determinism & Serialization

---

### REQ-DS1: Determinism boundary `[CONVENTION]`

All code in the sync pipeline path (from
`TransactionIntegration.load_batch` through
`TransactionSyncProver.load_changes`) that affects the commitment root
or signing payload **must be deterministic given the same inputs**:

- Content hash computation: field-order-deterministic.
- Tree insert/remove ordering: sequential per-change.
- Serialization for store persistence: deterministic (bincode).
- Wall-clock time: only in cursor construction (RFC-0005) and in the
  `SyncCommitment.sync_timestamp` the SYNC_COMMITMENT signature covers
  (RFC-0008: the enclave states when it committed, and signs the statement);
  never in a commitment root, proof or content hash.

### REQ-DS2: Canonical serialization for crypto paths `[CONVENTION]`

Any data entering a cryptographic computation (content hash, signing
payload, commitment key/value) must use canonically deterministic
serialization:

- Content hash: fixed field order with length prefixes.
- Signing payload: fixed field order with length prefixes.
- Tree state serialization: identical bytes for identical tree contents
  regardless of insertion order.
- **Never** use `HashMap` serialization directly in crypto paths
  (iteration order is non-deterministic).

### REQ-DS3: No floating point in crypto paths `[CONVENTION]`

No floating point arithmetic in any code path that contributes to
commitment computation or signing payload construction. All monetary
values use the `Money` type (integer `units` + integer `atto`).

---

## Enforcement Summary

| Status | Count | Rules |
|--------|-------|-------|
| `[CONVENTION]` | 3 | REQ-DS1, REQ-DS2, REQ-DS3 |
