# bdp-sync-commitment

Trait definitions and shared types for the sync commitment layer (RFC-0003).

This crate defines the abstract interface for authenticated key-value
commitments used during transaction sync. Concrete implementations
(e.g. `VerkleSyncCommitment` using KZG over BLS12-381) live in separate
crates.

## Architecture

```mermaid
graph TD
    TSC["TransactionSyncCommitment<br/><i>bdp-sync-adapter</i>"]
    TRAIT["SyncCommitment trait<br/><i>bdp-sync-commitment</i>"]
    STATE["SyncCommitmentState trait<br/><i>bdp-sync-commitment</i>"]
    STORE["SyncCommitmentStore trait<br/><i>bdp-sync-commitment</i>"]
    VERKLE["VerkleSyncCommitment<br/><i>bdp-sync-commitment-verkle</i>"]
    VALIDATOR["Proof Verifier<br/><i>bdp-sync-validator</i>"]
    KV["KvStore-backed adapter<br/><i>bdp-store</i>"]

    TSC --> TRAIT
    TSC --> STATE
    TSC --> STORE
    TRAIT -.->|"implemented by"| VERKLE
    STATE -.->|"implemented by"| VERKLE
    STORE -.->|"implemented by"| KV
    TRAIT -.->|"verified by"| VALIDATOR

    style TRAIT fill:#e1f5fe,stroke:#0288d1
    style STATE fill:#e1f5fe,stroke:#0288d1
    style STORE fill:#e1f5fe,stroke:#0288d1
```

## Core Traits

| Trait | Purpose |
|-------|---------|
| `SyncCommitment` | Authenticated key-value commitment with insert, remove, prove, verify |
| `SyncCommitmentState` | Serialize/deserialize commitment state for persistence |
| `SyncCommitmentStore<S>` | Persistence for tree state keyed to `(consent_id, account_id, cursor)`. Retention is handled by the storage backend's TTL -- implementors do not perform manual eviction |
| `CommitmentSupport<F>` | Domain types that can be inserted into a commitment (provides `key()` and `value()`) |

### `SyncCommitment`

The primary trait. Uses two associated types:

- **`F: PrimeField`** — field element type for values (e.g. BLS12-381 scalar)
- **`Commitment`** — opaque root commitment, serializable to/from bytes
  via `AsRef<[u8]>` and `TryFrom<&[u8]>`

Downstream code depends only on this trait, never on a specific
cryptographic scheme.

### `CommitmentSupport<F>`

Implemented by domain types (`Transaction`, `TransactionChange`) to
provide deterministic keys and field-element values for the commitment.
Used throughout the stack from low-level operations to the gRPC layer.

## Shared Types

| Type | Purpose |
|------|---------|
| `CommitmentProof` | Opaque serialized proof bytes (e.g. KZG multi-point opening) |
| `CommitmentChange<C>` | A change `C` with optional pre-mutation proof and post-mutation proof. `prev_proof` is `None` when the key path does not exist in the tree (e.g. initial sync) |
| `BatchCommitment<R>` | Commitment roots + cursor + transaction count after a sync session |
| `SyncCommitmentError` | Error type for deserialization and proof generation failures |

## Dependencies

| Dependency | Purpose |
|------------|---------|
| `ark-ff` | `PrimeField` trait bound |
| `thiserror` | `SyncCommitmentError` derive |
