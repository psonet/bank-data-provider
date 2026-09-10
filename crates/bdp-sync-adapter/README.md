# bdp-sync-adapter

Composable transaction sync pipeline with automatic pagination, snapshot
diff, and commitment proofs (RFC-0002, RFC-0003).

This crate provides a layered pipeline architecture where each stage
implements `TransactionSyncIntegration` with progressively richer change
types. The stages compose via wrapping.

## Architecture

```mermaid
graph TD
    GRPC["gRPC streaming<br/><i>bdp-grpc</i>"]
    TSO["TransactionSyncOrchestrator<br/><i>consent + pagination + streaming</i>"]
    TSC["TransactionSyncCommitment<br/><i>enriches with proofs</i>"]
    TSA["TransactionSyncAdapter<br/><i>raw batches → TransactionChange</i>"]
    INT["Provider Integration<br/><i>Yapily / Plaid / Fake</i>"]
    SS["SnapshotStore<br/><i>content hashes</i>"]
    CMS["SyncCommitmentStore<br/><i>tree state</i>"]
    KV["KvStore backends<br/><i>bdp-kv-store</i>"]

    GRPC --> TSO
    TSO --> TSC
    TSC --> TSA
    TSA --> INT
    TSA --> SS
    TSC --> CMS
    SS --> KV
    CMS --> KV

    style TSO fill:#e1f5fe,stroke:#0288d1
    style TSC fill:#e1f5fe,stroke:#0288d1
    style TSA fill:#e1f5fe,stroke:#0288d1
```

### Pipeline stages

```
TransactionSyncAdapter               (raw bank API -> TransactionChange)
  -> TransactionSyncCommitment       (enriches with commitment proofs -> CommitmentChange)
    -> TransactionSyncFingerprinter  (deduplication fingerprint per claimed record)
      -> TransactionSyncProver       (Ed25519 signature + TEE attestation)
        -> TransactionSyncOrchestrator  (consent + pagination + streaming -> gRPC)
```

## Primary Types

### `TransactionSyncOrchestrator<C, P>`

Generic pagination orchestrator. Resolves authentication once via
`ConsentOperations`, then runs the pagination loop over any
`TransactionSyncIntegration` pipeline, streaming each change through a
bounded channel with backpressure.

The orchestrator does **not** know about commitment trees, proofs, or
attestation — those are handled by the pipeline it wraps.

Type parameters:

| Parameter | Trait Bound | Purpose |
|-----------|-------------|---------|
| `C` | `ConsentOperations` | Resolves consent auth tokens |
| `P` | `TransactionSyncIntegration` | Composed pipeline that produces changes |

Returns a `SyncHandle<P::Change>` with:
- `changes: mpsc::Receiver<P::Change>` — change stream with backpressure
- `completion: JoinHandle<Result<String, DomainError>>` — resolves to the final cursor string

### `TransactionSyncCommitment<B, SS, T>`

Commitment enrichment pipeline stage. Wraps any
`TransactionSyncIntegration<Change = TransactionChange>` and attaches
pre-/post-mutation commitment proofs to each change. Implements
`TransactionSyncIntegration<Change = ProvedChange<TransactionChange>>`.

Tree state is managed per sync session (keyed by `consent_id` +
`account_id`). On the first `load_changes` call for a session the
previous tree state is loaded from the `SyncCommitmentStore`. On the
final batch the updated state is persisted.

Type parameters:

| Parameter | Trait Bound | Purpose |
|-----------|-------------|---------|
| `B` | `TransactionSyncIntegration<Change = TransactionChange>` | Inner pipeline stage (e.g. `TransactionSyncAdapter`) |
| `SS` | `SyncCommitmentStore` | Persists serialized commitment state |
| `T` | `SyncCommitment + SyncCommitmentState` | Authenticated commitment for proofs |

After the pagination loop completes, call `take_summary` to retrieve the
`BatchCommitment` (roots + transaction count) for the session.

### `SyncHandle<C>`

Handle returned from `TransactionSyncOrchestrator::load_transactions`.
Generic over the change type `C`, which depends on the pipeline stage
(e.g. `ProvedChange<TransactionChange>` when using `TransactionSyncCommitment`).

| Field | Type | Purpose |
|-------|------|---------|
| `changes` | `mpsc::Receiver<C>` | Bounded change stream |
| `completion` | `JoinHandle<Result<String, DomainError>>` | Final cursor on success |

### `TransactionSyncAdapter<I, SS>`

Bridges `TransactionIntegration` (raw date-range batches) to
`TransactionSyncIntegration` (change batches) via snapshot diff.
Used by date-range providers (e.g. Yapily) that don't natively
support delta sync.

### Snapshot Diff

| Function | Purpose |
|----------|---------|
| `diff(prev, curr)` | Full snapshot diff: computes added, modified, removed |
| `diff_page(prev, page)` | Incremental diff for a single page of transactions |
| `diff_removed(prev, seen)` | Finds transactions in previous snapshot not seen in current sync |

## Key Domain Types (from `bdp-core`)

| Type | Purpose |
|------|---------|
| `ChangeBatch<C, BI>` | A batch of changes `C` with pagination state `BatchLoadingState<BI>` |
| `TransactionSyncIntegration` | Trait for pipeline stages: `load_changes` returns `ChangeBatch<Self::Change, Self::BatchInfo>` |
| `BatchInfo` | Provider-specific pagination state (associated type on `TransactionSyncIntegration`) |

## Dependencies

| Dependency | Purpose |
|------------|---------|
| `bdp-core` | Domain types (`Transaction`, `TransactionChange`, `ChangeBatch`), store traits, `TransactionSyncIntegration` |
| `bdp-sync-commitment` | `SyncCommitment`, `CommitmentSupport`, `ProvedChange`, `BatchCommitment` |
| `ark-ff` | `PrimeField` trait bound for `CommitmentSupport<T::F>` |
| `dashmap` | Concurrent per-session commitment state in `TransactionSyncCommitment` |
| `tokio` | Async runtime, channels, task spawning |
| `tracing` | Structured logging |
| `chrono` | Timestamp handling |
