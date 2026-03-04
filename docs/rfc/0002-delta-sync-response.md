# RFC-0002: Delta Sync — Added / Modified / Removed Transaction Changes

- **Status**: Implemented
- **Created**: 2026-02-22
- **Depends on**: None

## Problem Statement

The current `ListTransactions` RPC returns a flat stream of `Transaction` messages
with no indication of what changed since the caller's last sync. Every transaction
in the mutable window (pending/recently booked) is re-sent verbatim, and the client
must diff the new set against its local copy to determine what was added, modified,
or removed.

This has several downsides:

1. **Client complexity** — every consumer must implement its own diff logic,
   comparing transactions by ID and hashing field values to detect modifications.
2. **No removal signal** — if a transaction disappears (bank reversed a pending
   charge), the client can only detect this by noticing an ID is absent from the
   new set. This requires the client to remember the full previous set.
3. **No foundation for provable change tracking** — without explicit change
   types in the protocol, there is no structured changeset for a server to
   cryptographically commit to.

### Current Flow

```mermaid
sequenceDiagram
    participant Client
    participant gRPC as TransactionService
    participant Provider as Bank API

    Client->>gRPC: ListTransactions(cursor)
    gRPC->>Provider: Fetch mutable + new immutable txns
    Provider-->>gRPC: Raw transactions
    loop For each transaction
        gRPC-->>Client: Transaction (node)
    end
    gRPC-->>Client: next_cursor

    Note over Client: Client must diff against<br/>its local state to find<br/>adds/changes/removals
```

## Proposed Solution

Introduce a `TransactionChange` wrapper that tags each streamed item with a
`ChangeType`. The orchestration layer produces changes regardless of how the
underlying provider works — whether it computes the diff server-side from
date-range fetches, or receives pre-computed deltas from a provider with
native sync support.

### Design Constraint: No PII/PFI at Rest

The bank data provider must **not** store any Personally Identifiable
Information (PII) or Personal Financial Information (PFI). All
transaction data is processed **in-flight only** — it is fetched from
the bank API, diffed, streamed to the client, and discarded.

The only data persisted between syncs is the **snapshot**: a mapping
from mutable transaction IDs to their opaque SHA-256 content hashes.
The content hash is a one-way function — the original transaction data
(names, amounts, dates, etc.) cannot be recovered from the hash. This
means:

- `Modified` changes carry only the **current** transaction state
  (the previous state is not available from the hash-only snapshot).
- `Removed` changes carry only the **transaction ID and its pre-computed
  SHA-256 hash** (no other fields are available from the hash-only
  snapshot). The hash is computed once at the integration boundary and
  is used as the commitment tree key.
- The downstream transaction processor is responsible for maintaining
  its own state if it needs to compute amendment deltas.

This design ensures the bank data provider remains a pure data
conduit — it processes sensitive financial data but never retains it.

## Provider Capabilities

Bank data aggregators fall into two categories based on their sync model:

| Capability | Date-Range Provider | Native Sync Provider |
|---|---|---|
| **API style** | Query by date range, get full transaction list ([example](https://docs.yapily.com/api/reference/#operation/getTransactions)) | Call sync endpoint, get added/updated/removed ([example](https://plaid.com/docs/api/products/transactions/#transactionssync)) |
| **Delta computation** | Server must diff against snapshot | Provider returns deltas directly |
| **Mutable tracking** | Server maintains snapshot of mutable IDs | Provider tracks state internally |
| **Sync cursor** | Server-generated (date + mutable window) | Provider-issued opaque cursor |

Both produce the same output: a stream of `TransactionChange` items.

### Trait Layering

The orchestration layer works with a single trait:
`TransactionSyncIntegration`. This trait returns `TransactionChange`
items — the orchestration layer is **blind** to whether the changes were
computed from a snapshot diff or received directly from a native sync
endpoint.

```rust
/// Trait for loading tracked transaction changes.
///
/// The orchestration layer (`TransactionSyncService`) depends only on this
/// trait. It does not know or care how changes are produced — whether
/// from a snapshot diff (date-range providers) or from a native sync
/// endpoint.
pub trait TransactionSyncIntegration: Send + Sync {
    /// Provider-specific pagination / batch state.
    type BatchInfo: BatchInfo;

    /// Load a batch of transaction changes for a given consent and account.
    fn load_changes(
        &self,
        consent_id: &str,
        account_id: &str,
        consent_token: &str,
        options: LoadingOptions<Self::BatchInfo>,
    ) -> impl Future<Output = Result<ChangeBatch<Self::BatchInfo>, DomainError>> + Send;
}

/// A batch of transaction changes with pagination state.
pub struct ChangeBatch<BI: BatchInfo> {
    pub changes: Vec<TransactionChange>,
    pub state: BatchLoadingState<BI>,
}
```

**Two ways to satisfy this trait:**

1. **Date-range providers** — implement `TransactionIntegration` (returns
   raw transactions). The core crate provides a **default wrapper**
   (`TransactionSyncAdapter`) that implements
   `TransactionSyncIntegration` by diffing against a snapshot.

2. **Native sync providers** — implement `TransactionSyncIntegration`
   **directly**, mapping the provider's sync response to `TransactionChange`.

### Orchestration vs Provider Boundary

```mermaid
flowchart TB
    subgraph Provider["Provider Layer — implement once per integration"]
        direction TB
        subgraph DateRange["Date-range providers"]
            TI["TransactionIntegration\n(load_batch → raw transactions)"]
            Wrapper["TransactionSyncAdapter\n(default wrapper in core crate)"]
            TI --> Wrapper
        end
        subgraph NativeSync["Native sync providers"]
            TTI["TransactionSyncIntegration\n(load_changes → TransactionChange)"]
        end
    end

    subgraph Orchestration["Orchestration Layer — generic, shared by all providers"]
        direction TB
        PagSvc["TransactionSyncService\n(pagination + streaming)"]
        GRPC["gRPC Streaming"]
    end

    Wrapper -->|"TransactionSyncIntegration"| PagSvc
    TTI -->|"TransactionSyncIntegration"| PagSvc
    PagSvc --> GRPC
```

A provider implements **one** trait:
- `TransactionIntegration` (date-range) — raw batches; the core crate
  wraps it automatically with snapshot diff
- `TransactionSyncIntegration` (native sync) — change batches directly

Everything below the provider layer is orchestration code that never
changes when a new provider is added.

### Strategy A: Date-Range Providers

Providers that only support fetching transactions by date range
([example API](https://docs.yapily.com/api/reference/#operation/getTransactions))
require server-side diff computation. The provider implements
`TransactionIntegration` (raw batches), and the core crate's
`TransactionSyncAdapter` wraps it to produce `TransactionChange` items
by diffing against a persisted snapshot.

```mermaid
sequenceDiagram
    participant Client
    participant gRPC as TransactionService
    participant Pag as TransactionSyncService
    participant Wrapper as TransactionSyncAdapter
    participant Snapshot as SnapshotStore
    participant Provider as Bank API

    Client->>gRPC: ListTransactions(cursor)
    gRPC->>Pag: load_transactions(after, end)
    Pag->>Wrapper: load_changes(...)
    Wrapper->>Snapshot: Load previous snapshot (mutable tx IDs → content hashes only, no PII)

    loop For each page
        Wrapper->>Provider: Fetch transactions (date range)
        Provider-->>Wrapper: Raw transactions
        Wrapper->>Wrapper: diff_page(): detect ADDED + MODIFIED<br/>(track seen_ids, build new_snapshot)
        Wrapper-->>Pag: ChangeBatch(Added/Modified changes, HasMore)
        Pag-->>gRPC: stream TransactionChange items
    end

    Note over Wrapper: Final page
    Wrapper->>Wrapper: diff_removed(): IDs in previous snapshot<br/>not seen across any page → REMOVED
    Wrapper->>Snapshot: Store new snapshot keyed to outgoing cursor
    Wrapper-->>Pag: ChangeBatch(Added/Modified/Removed, Finished(cursor))
    Pag-->>gRPC: stream remaining changes + next_cursor
    gRPC-->>Client: stream of TransactionChange + next_cursor
```

### Strategy B: Native Sync Providers

Providers with a native sync endpoint
([example API](https://plaid.com/docs/api/products/transactions/#transactionssync))
return pre-categorized changes (added, modified, removed) since the last
sync cursor. The provider implements `TransactionSyncIntegration`
**directly**, mapping its sync response to `TransactionChange`. No
snapshot is needed.

```mermaid
sequenceDiagram
    participant Client
    participant gRPC as TransactionService
    participant Pag as TransactionSyncService
    participant Provider as Bank API

    Client->>gRPC: ListTransactions(cursor)
    gRPC->>Pag: load_transactions(after, end)
    Pag->>Provider: load_changes(provider_cursor)
    Provider-->>Pag: ChangeBatch(Vec<TransactionChange>, state)

    loop For each change
        Pag-->>gRPC: TransactionChange
    end
    Pag-->>gRPC: next_cursor
    gRPC-->>Client: stream of TransactionChange + next_cursor
```

**Why no snapshot for native sync providers:**

The provider itself tracks state between syncs. The server doesn't need to
remember what was mutable — the provider tells it exactly what changed. The
content hash is still computed for each transaction (needed by the
commitment layer in RFC-0003), but it is not used for diff computation.

**Mutability in native sync providers:**

Native sync providers don't expose a `transactionMutability` field. Instead,
every transaction returned via the sync endpoint is implicitly mutable until
the provider stops returning it in future syncs. From the tree perspective:

- `added` transactions get a new tree leaf
- `modified` transactions update their existing tree leaf
- `removed` transactions delete their tree leaf
- Transactions not mentioned in the sync response are unchanged — their
  tree leaves remain untouched

This aligns with the date-range strategy's behavior: both produce the same
tree state transitions per change type.

### Change Detection: Date-Range Strategy Detail

The diff for date-range providers is driven from the **previous snapshot**
(which contains only mutable transaction IDs and their opaque content
hashes — no PII or PFI data). Immutable transactions cannot change by
definition, so they are never checked.

**Step 1: Check previous mutable IDs against current fetch**

Iterate over every transaction ID in the previous snapshot and look it up in
the current mutable-window fetch:

| Previous snapshot (mutable only) | Current mutable fetch | ChangeType |
|---|---|---|
| ID present, hash H₁ | ID present, hash H₂ (H₁ ≠ H₂) | `MODIFIED` |
| ID present | ID absent from current fetch | `REMOVED` |
| ID present, hash H | ID present, hash H | Not emitted (unchanged) |

**Step 2: Detect new transactions**

Any transaction in the current fetch whose ID is **not** in the previous
snapshot is `ADDED`. This includes:
- New transactions in the mutable window (e.g. new pending charges)
- Transactions in the newly immutable range (beyond previous `end_timestamp`)
  — these are always `ADDED`

**Why immutable transactions are excluded from diff:**

A transaction marked as immutable by the bank (e.g. booked status with an
explicit immutability flag) is guaranteed to never change. Once emitted as
`ADDED` and excluded from the snapshot, it is frozen in the tree and never
re-checked. This is safe because:
- The bank guarantees immutability
- The tree leaf for an immutable transaction is never updated or removed
- Re-checking immutable transactions would be wasted work

### Downstream Consumer: Transaction Processor

The bank data provider does **not** compute the transaction fingerprint.
It provides the raw fields needed for fingerprinting — BIC, amount,
currency, and datetime — and signs each transaction change so the
downstream consumer can verify the data origin.

The **transaction processor** (downstream consumer) computes the
fingerprint itself from the signed transaction data:

```
fingerprint = SHA-256(
    bic             ||   // Bank Identifier Code (ISO 9362), e.g. "BCEELU21"
    amount.currency ||   // i32 LE (ISO 4217)
    amount.units    ||   // u64 LE
    amount.atto     ||   // u64 LE
    datetime             // i64 LE seconds UTC (initiation_date or settlement_date)
)
```

The transaction processor stores only **`(id, fingerprint, amount)`** —
no additional transaction details. This keeps the storage compliant.

- **Deduplication**: same fingerprint from multiple SRAs → same
  underlying transaction. The processor detects duplicates and ignores
  the redundant SRA.
- **Amendment tracking**: the processor uses the provider-issued `id`
  to track changes. When a `MODIFIED` change arrives, the processor
  receives the current `TransactionChange` — it compares against its
  own stored state (previous fingerprint/amount) to determine the
  amendment delta (e.g. refund or additional consumption). Once
  RFC-0004 is implemented, the change will also carry an enclave
  signature for verification.
- **Proof verification** (future, RFC-0004): the `SignedChange` will cover
  the full transaction data (including BIC, amount, currency, datetime)
  via the enclave signature. The processor will verify the signature
  before computing the fingerprint, ensuring the fingerprint inputs
  came from an attested source.

The bank data provider's responsibility is to provide **all fields
the transaction processor needs** for fingerprinting, and to **sign
each change** so the processor can trust the data. The fingerprint
computation is a transaction processor concern — not a bank data
provider concern.

### Content Hash

The content hash covers all fields of a `Transaction` that define its
content identity. It is used for snapshot diff detection (detecting
`Modified` changes) and will also be used for tree leaf values
(RFC-0003). The `is_mutable` flag is intentionally excluded — it is a
tracking concern, not content. The content hash includes all fields the
transaction processor needs for fingerprinting (BIC, amount, currency,
datetime) alongside the remaining transaction fields.

```
content_hash = SHA-256(
    id              ||
    bic             ||   // Bank Identifier Code (ISO 9362)
    name            ||
    status          ||   // u8 discriminant
    amount.currency ||   // i32 LE
    amount.units    ||   // u64 LE
    amount.atto     ||   // u64 LE
    init_timestamp  ||   // i64 LE seconds, 0 if absent
    settle_timestamp||   // i64 LE seconds, 0 if absent
    is_consumption       // u8 (0 or 1)
)
```

The hash is deterministic and order-independent for the fields (they are
concatenated in a fixed order with length prefixes to avoid ambiguity).

## Changes Required

### 1. Proto Definition (`transaction.proto`)

Add `bic` field to `Transaction`, add `ChangeType` enum and
`TransactionChange` message:

```protobuf
message Transaction {
  string id = 1;
  // Bank Identifier Code (ISO 9362) of the originating institution.
  // The transaction processor uses this field (along with amount,
  // currency, and datetime) to compute the fingerprint for cross-SRA
  // deduplication. The fingerprint is NOT computed by the bank data
  // provider — it is a downstream concern.
  string bic = 6;
  string name = 2;
  optional google.protobuf.Timestamp initialization_timestamp = 3;
  optional google.protobuf.Timestamp settlement_timestamp = 4;
  TransactionStatus status = 5;
  net.pso.sra.provider.common.v1.Money amount = 10;
  bool is_consumption = 100;
}

enum ChangeType {
  CHANGE_TYPE_UNSPECIFIED = 0;
  CHANGE_TYPE_ADDED = 1;
  CHANGE_TYPE_MODIFIED = 2;
  CHANGE_TYPE_REMOVED = 3;
}

message TransactionChange {
  // What happened to this transaction since the last cursor.
  ChangeType change_type = 1;

  // The current transaction data.
  // For ADDED: the full new transaction.
  // For MODIFIED: the full current (updated) transaction.
  // For REMOVED: contains only the `id` field.
  //
  // The bank data provider does not store any PII or PFI data —
  // it only processes transaction data in-flight. The snapshot
  // stores only opaque content hashes, so the previous transaction
  // state is not available.  The downstream transaction processor
  // maintains its own state for amendment delta computation.
  Transaction transaction = 2;
}
```

### 2. Proto Definition (`transaction_service.proto`)

Update `ListTransactionsResponseItem` to use `TransactionChange`:

```protobuf
message ListTransactionsResponseItem {
  oneof result {
    // A transaction change since the previous cursor.
    TransactionChange change = 1;
    // Final message with the cursor for next sync.
    string next_cursor = 2;
  }
}
```

**Backward compatibility**: Field number changes from `node = 1` (Transaction)
to `change = 1` (TransactionChange). This is a **breaking change** — both server
and client must be updated together. This is acceptable because the system is
pre-production.

For the **initial sync** (using `start_timestamp` instead of `cursor`), all
transactions are emitted as `ADDED` since there is no previous state.

### 3. TransactionSyncIntegration Trait (`crates/bdp-core/src/integration/transaction.rs`)

The orchestration layer works with `TransactionSyncIntegration`,
which returns `TransactionChange` items. The existing
`TransactionIntegration` trait (raw batches) remains unchanged —
date-range providers still implement it. A default wrapper in the core
crate bridges the two.

Both traits live in the same module (`integration/transaction.rs`)
alongside `BatchInfo`, `BatchLoadingState`, `DataBatch`, `LoadingOptions`,
and `ChangeBatch`.

```rust
/// A batch of transaction changes with pagination state.
pub struct ChangeBatch<BI: BatchInfo> {
    pub changes: Vec<TransactionChange>,
    pub state: BatchLoadingState<BI>,
}

/// Trait for loading tracked transaction changes.
///
/// The orchestration layer (`TransactionSyncService`) depends only on this
/// trait. Providers satisfy it in one of two ways:
///
/// 1. Implement `TransactionIntegration` (raw batches) and wrap
///    with `TransactionSyncAdapter` (provided by the core crate).
/// 2. Implement `TransactionSyncIntegration` directly (native
///    sync providers that return pre-computed changes).
pub trait TransactionSyncIntegration: Send + Sync {
    type BatchInfo: BatchInfo;

    fn load_changes(
        &self,
        consent_id: &str,
        account_id: &str,
        consent_token: &str,
        options: LoadingOptions<Self::BatchInfo>,
    ) -> impl Future<Output = Result<ChangeBatch<Self::BatchInfo>, DomainError>> + Send;
}
```

### 3a. TransactionSyncAdapter — Default Wrapper for Date-Range Providers (`crates/bdp-core/src/transaction.rs`)

The core crate provides `TransactionSyncAdapter<T, S>` that wraps any
`TransactionIntegration` and implements `TransactionSyncIntegration`
by diffing against a snapshot.

Changes are streamed per-page rather than buffered until the end:
- `Added` and `Modified` changes are emitted as each page arrives via `diff_page()`.
- `Removed` changes are computed after the final page via `diff_removed()`.

This is achieved via `TrackedBatchInfo<BI>`, which wraps the inner
provider's `BatchInfo` and carries streaming diff state across pages:

```rust
/// Augmented batch info that carries streaming diff state across
/// pagination pages.
pub struct TrackedBatchInfo<BI: BatchInfo> {
    pub(crate) inner: BI,
    /// Cursor from the client's `After` — identifies which previous
    /// snapshot to load. For initial sync, this is `NO_CURSOR`.
    pub(crate) incoming_cursor: String,
    /// Previous snapshot (loaded on first page, carried across pages).
    pub(crate) previous_snapshot: Snapshot,
    /// IDs seen across all pages (for Removed detection).
    pub(crate) seen_ids: HashSet<String>,
    /// New snapshot being built incrementally.
    pub(crate) new_snapshot: Snapshot,
}

/// Wraps a `TransactionIntegration` (raw batches) to produce
/// `TransactionChange` items by diffing against a snapshot.
///
/// This is the default path for date-range providers. The provider
/// only implements `TransactionIntegration::load_batch` — the
/// snapshot management and diff logic are handled here.
///
/// Changes are streamed per-page:
/// - `Added` and `Modified` are emitted as each page arrives.
/// - `Removed` are emitted after the final page.
pub struct TransactionSyncAdapter<T, S> {
    inner: Arc<T>,
    snapshot_store: Arc<S>,
}

impl<T, S> TransactionSyncIntegration for TransactionSyncAdapter<T, S>
where
    T: TransactionIntegration + 'static,
    S: SnapshotStore + 'static,
{
    type BatchInfo = TrackedBatchInfo<T::BatchInfo>;

    async fn load_changes(
        &self,
        consent_id: &str,
        account_id: &str,
        consent_token: &str,
        options: LoadingOptions<Self::BatchInfo>,
    ) -> Result<ChangeBatch<Self::BatchInfo>, DomainError> {
        let mut tracked_info = options.batch_info;

        // Load previous snapshot on first page (when seen_ids is empty).
        // Subsequent pages reuse the snapshot already in TrackedBatchInfo.
        if tracked_info.seen_ids.is_empty() {
            tracked_info.previous_snapshot = self.snapshot_store
                .load(consent_id, account_id, &tracked_info.incoming_cursor)
                .await?
                .unwrap_or_default();
        }

        // Load raw batch from inner integration
        let batch = self.inner.load_batch(
            consent_id, account_id, consent_token,
            LoadingOptions {
                batch_info: tracked_info.inner,
                end_timestamp: options.end_timestamp,
            },
        ).await?;

        // Compute per-page diff (Added + Modified only)
        let changes = diff_page(
            &tracked_info.previous_snapshot,
            batch.transactions,
            &mut tracked_info.seen_ids,
            &mut tracked_info.new_snapshot,
        );

        match batch.state {
            BatchLoadingState::HasMore(next_bi) => {
                // More pages — emit this page's Added/Modified changes
                Ok(ChangeBatch {
                    changes,
                    state: BatchLoadingState::HasMore(TrackedBatchInfo {
                        inner: next_bi,
                        incoming_cursor: tracked_info.incoming_cursor,
                        previous_snapshot: tracked_info.previous_snapshot,
                        seen_ids: tracked_info.seen_ids,
                        new_snapshot: tracked_info.new_snapshot,
                    }),
                })
            }
            BatchLoadingState::Finished(cursor) => {
                // Final page — compute Removed changes
                let removed = diff_removed(
                    &tracked_info.previous_snapshot,
                    &tracked_info.seen_ids,
                );

                let mut merged_changes = changes;
                merged_changes.extend(removed);

                // Store snapshot keyed to the outgoing cursor
                self.snapshot_store
                    .store(consent_id, account_id, &cursor,
                           &tracked_info.new_snapshot)
                    .await?;

                Ok(ChangeBatch {
                    changes: merged_changes,
                    state: BatchLoadingState::Finished(cursor),
                })
            }
        }
    }
}
```

The `TransactionSyncService` sees only `ChangeBatch` — it never knows raw
transactions existed.

### 4. Snapshot Store Trait (`crates/bdp-core/src/store.rs`)

Trait for persisting mutable-window snapshots. Only used by date-range
providers — native sync providers skip snapshot storage entirely.

Each snapshot is scoped to a `(consent_id, account_id, cursor)` triple.
The cursor parameter ties the snapshot to the pagination position that
produced it, enabling correct diffs when a client replays a previous
cursor. For the initial sync (no prior cursor), the `NO_CURSOR` sentinel
is used.

The snapshot type and content hash type are defined in `transaction.rs`:

```rust
/// Opaque content hash of a transaction's fields (SHA-256).
pub type ContentHash = [u8; 32];

/// Snapshot of the mutable window: maps transaction IDs to their
/// opaque content hashes.
///
/// The snapshot stores **only opaque hashes** — no PII or PFI data
/// is persisted.  Transaction data is processed in-flight during
/// diff computation but never stored.
pub type Snapshot = HashMap<String, ContentHash>;
```

The store trait lives in `store.rs` alongside `ConsentStore`:

```rust
/// Persistence layer for mutable-window snapshots.
///
/// Each snapshot is scoped to a `(consent_id, account_id, cursor)` triple.
/// The cursor parameter ties the snapshot to the pagination position that
/// produced it, enabling correct diffs when a client replays a previous
/// cursor.
///
/// For the initial sync (no prior cursor), use the `NO_CURSOR` sentinel
/// from `crate::transaction`.
///
/// Only used by date-range providers (via `TransactionSyncAdapter`).
/// Native sync providers skip snapshot storage entirely.
pub trait SnapshotStore: Send + Sync {
    /// Load the snapshot for a previous cursor.
    ///
    /// Returns `None` when no snapshot exists for this cursor (e.g.
    /// initial sync with `NO_CURSOR`).
    fn load(
        &self,
        consent_id: &str,
        account_id: &str,
        cursor: &str,
    ) -> impl Future<Output = Result<Option<Snapshot>, DomainError>> + Send;

    /// Store a snapshot keyed to the outgoing cursor.
    ///
    /// The cursor is the one returned by `BatchLoadingState::Finished` —
    /// it represents the position *after* this sync completed.
    fn store(
        &self,
        consent_id: &str,
        account_id: &str,
        cursor: &str,
        snapshot: &Snapshot,
    ) -> impl Future<Output = Result<(), DomainError>> + Send;
}
```

Implementations:
- **`SnapshotStoreKv<S: KvStore>`** (`bdp-store`) — generic adapter over any
  `KvStore` backend. Key format: `{consent_id}:{account_id}:{cursor}`, value:
  bincode-serialized `Snapshot`.
- **In-memory backend**: `InMemoryBackend` (`bdp-kv-store-inmemory`) —
  suitable for development, testing, and single-instance deployments.
- **RocksDB backend**: `RocksDbBackend` (`bdp-kv-store-rocksdb`) — persists
  snapshots in a dedicated column family with optional TTL.
- **Production (future)**: backed by `SealedKvStore` (RFC-0004) — the
  snapshot is sealed (encrypted) inside the enclave before storage.

### 5. Content Hashing (`crates/bdp-core/src/transaction.rs`)

Content hash is always computed — both strategies need it for the
commitment layer (RFC-0003). For native sync providers the hash is
computed when the change arrives; for date-range providers it is also
used during diff.

The content hash includes all fields the transaction processor needs
for fingerprinting (BIC, amount, currency, datetime). Since the
enclave signature (RFC-0004) covers the content hash, the transaction
processor can verify that the fingerprint inputs came from an attested
source — even though the bank data provider does not compute the
fingerprint itself.

```rust
use sha2::{Sha256, Digest};

/// Compute deterministic content hash for a domain Transaction.
///
/// The hash covers all transaction fields including those the
/// transaction processor uses for fingerprinting (BIC, amount,
/// currency, datetime). The enclave signature over the signed
/// change (RFC-0004) binds this hash — and by extension the
/// fingerprint inputs — to the attested enclave identity.
pub fn content_hash(tx: &Transaction) -> ContentHash {
    let mut hasher = Sha256::new();

    // Length-prefix each field to prevent ambiguity
    hash_str(&mut hasher, &tx.id);
    hash_str(&mut hasher, &tx.bic);
    hash_str(&mut hasher, &tx.name);
    hasher.update(&[tx.status.clone() as u8]);
    hasher.update(&(tx.amount.currency as u16).to_le_bytes());
    hasher.update(&tx.amount.base.to_le_bytes());
    hasher.update(&tx.amount.atto.to_le_bytes());
    hasher.update(&tx.initiation_date.map_or(0i64, |d| d.timestamp()).to_le_bytes());
    hasher.update(&tx.settlement_date.map_or(0i64, |d| d.timestamp()).to_le_bytes());
    hasher.update(&[tx.is_consumption as u8]);

    hasher.finalize().into()
}

fn hash_str(hasher: &mut Sha256, s: &str) {
    hasher.update(&(s.len() as u32).to_le_bytes());
    hasher.update(s.as_bytes());
}
```

### 6. Diff Logic — Date-Range Strategy (`crates/bdp-core/src/transaction.rs`)

This logic is only executed for date-range providers. Native sync providers
bypass it entirely — their changes come pre-computed from the provider.

Two implementations exist — a batch version (`diff()`) and a streaming
version (`diff_page()` + `diff_removed()`). Both produce identical results;
the streaming version is used by `TransactionSyncAdapter` to emit
changes as each page arrives, while the batch version is useful for testing.

#### Batch diff — `diff()`

Processes all transactions at once. Returns the list of changes and a new
snapshot.

```rust
pub fn diff(
    previous: &Snapshot,
    current_transactions: &[Transaction],
) -> (Vec<TransactionChange>, Snapshot) {
    let mut new_snapshot = Snapshot::new();
    let mut changes = Vec::new();

    // Index current fetch by ID for O(1) lookup
    let current_by_id: HashMap<&str, (&Transaction, ContentHash)> = current_transactions
        .iter()
        .map(|tx| (tx.id.as_str(), (tx, content_hash(tx))))
        .collect();

    // Step 1: Check each previous mutable ID against current fetch.
    // This detects MODIFIED and REMOVED.
    for (prev_id, prev_hash) in previous.iter() {
        match current_by_id.get(prev_id.as_str()) {
            Some((tx, curr_hash)) if *curr_hash != *prev_hash => {
                changes.push(TransactionChange::Modified((*tx).clone()));
            }
            None => {
                let id = prev_id.clone();
                let id_hash = Sha256::digest(id.as_bytes()).into();
                changes.push(TransactionChange::Removed { id, id_hash });
            }
            Some(_) => {} // Unchanged
        }
    }

    // Step 2: Find new transactions (IDs not in previous snapshot).
    for tx in current_transactions {
        let hash = content_hash(tx);
        if !previous.contains_key(&tx.id) {
            changes.push(TransactionChange::Added(tx.clone()));
        }
        if tx.is_mutable {
            new_snapshot.insert(tx.id.clone(), hash);
        }
    }

    (changes, new_snapshot)
}
```

#### Streaming diff — `diff_page()` + `diff_removed()`

Processes transactions one page at a time. The caller maintains `seen_ids`
and `new_snapshot` across pages. `Added` and `Modified` are emitted per
page; `Removed` are computed after all pages.

```rust
/// Incrementally diff a page of transactions against the previous snapshot.
/// Emits only Added and Modified changes.
pub fn diff_page(
    previous: &Snapshot,
    page_transactions: Vec<Transaction>,
    seen_ids: &mut HashSet<String>,
    new_snapshot: &mut Snapshot,
) -> Vec<TransactionChange> { /* ... */ }

/// Compute Removed changes after all pages have been processed.
/// Any ID in the previous snapshot that was never seen is Removed.
pub fn diff_removed(
    previous: &Snapshot,
    seen_ids: &HashSet<String>,
) -> Vec<TransactionChange> { /* ... */ }
```

### 7. Domain Types (`crates/bdp-core/src/transaction.rs`)

Add a `TransactionChange` enum to the domain model:

```rust
/// A change to a transaction detected during sync.
///
/// The bank data provider does **not** store any PII or PFI data —
/// it only processes transaction data in-flight.  The snapshot stores
/// only opaque content hashes, so `Modified` carries only the current
/// state (the previous state is not available from the hash-only
/// snapshot).
#[derive(Debug, Clone)]
pub enum TransactionChange {
    /// New transaction not present in previous sync.
    Added(Transaction),
    /// Transaction exists but its content hash changed since the last
    /// sync. Carries only the current state — the snapshot stores
    /// hashes, not full transaction data, so the previous state is
    /// not available.
    Modified(Transaction),
    /// Transaction was present in previous sync but is now absent.
    /// Only the transaction ID and its pre-computed SHA-256 hash are
    /// available (the snapshot stores hashes, not full transaction data).
    /// `id_hash` is `SHA-256(id)` — the same key used in the commitment
    /// tree for `Added`/`Modified` of the same transaction.
    Removed { id: String, id_hash: [u8; 32] },
}
```

`LoadHandle` provides a bounded channel of `TransactionChange` items
with backpressure, and a `JoinHandle` that resolves to the next cursor:

```rust
/// Handle returned from `load_transactions` — allows the caller to
/// consume the transaction change stream and await the final cursor.
pub struct LoadHandle {
    pub changes: mpsc::Receiver<TransactionChange>,
    pub cursor_handle: JoinHandle<Result<Cursor, DomainError>>,
}
```

> **Future extension (RFC-0003/0004)**: When tree commitment and
> attestation are added, `LoadHandle` will be extended to yield
> `SignedChange` (proved change + enclave signature) and a
> `SyncCommitment` via the cursor handle.

### 8. TransactionSyncService — Streaming Orchestration (`crates/bdp-core/src/transaction.rs`)

`TransactionSyncService` handles authentication, pagination, and streaming.
It depends **only** on `TransactionSyncIntegration` — it is blind
to whether changes come from a snapshot diff or a native sync endpoint.

```rust
/// Streaming transaction change loader with automatic pagination.
///
/// Wraps a `TransactionSyncIntegration` and `ConsentOperations`
/// to page through bank API results and emit transaction changes through
/// a bounded channel with backpressure.
pub struct TransactionSyncService<C, B> {
    consent_operations: Arc<C>,
    transaction_integration: Arc<B>,
}
```

The `load_transactions` method:

```rust
pub async fn load_transactions(
    self: &Arc<Self>,
    consent_id: &str,
    account_id: &str,
    after: After,
    end_timestamp: DateTime<Utc>,
) -> Result<LoadHandle, DomainError> {
    // 1. Resolve auth once before the pagination loop
    let consent_token = self.consent_operations
        .get_auth_token(consent_id).await?
        .ok_or_else(|| DomainError::ConsentTokenUnavailable { .. })?;

    let (tx, rx) = mpsc::channel(CHANNEL_BUFFER);

    // 2. Spawn pagination loop
    let cursor_handle = spawn(async move {
        let mut batch_info = B::BatchInfo::try_from_after(after)?;

        loop {
            let batch = api.load_changes(
                consent_id, account_id, &consent_token,
                LoadingOptions { batch_info, end_timestamp },
            ).await?;

            // Emit changes through the channel (backpressure)
            for change in batch.changes {
                tx.send(change).await?;
            }

            match batch.state {
                BatchLoadingState::HasMore(next) => { batch_info = next; }
                BatchLoadingState::Finished(cursor) => { return Ok(cursor); }
            }
        }
    });

    Ok(LoadHandle { changes: rx, cursor_handle })
}
```

**Key design points**:

- `TransactionSyncService` is completely generic — it never knows whether
  the changes came from a date-range diff or a native sync endpoint.
- Changes are streamed via a bounded MPSC channel with backpressure —
  the bank API is only queried when the client consumes from the channel.
- The `TransactionSyncIntegration` trait is the **only** provider
  contract the orchestration layer depends on.

> **Future extension (RFC-0003/0004)**: `TransactionSyncService` will be
> extended into a `SyncService` that adds tree commitment and attestation
> to the pagination loop. Each change will be proved against a Merkle
> tree and signed by the enclave before streaming.

### 9. gRPC Service Layer (`crates/bdp-grpc/src/transaction_service.rs`)

The gRPC layer is identical for both strategies — it receives
`TransactionChange` from the `LoadHandle` channel regardless of source:

```rust
while let Some(change) = change_rx.recv().await {
    let (change_type, proto_tx) = match &change {
        DomainTransactionChange::Added(tx) => {
            (ProtoChangeType::CHANGE_TYPE_ADDED, domain_tx_to_proto(tx))
        }
        DomainTransactionChange::Modified(tx) => {
            (ProtoChangeType::CHANGE_TYPE_MODIFIED, domain_tx_to_proto(tx))
        }
        DomainTransactionChange::Removed { id, .. } => (
            ProtoChangeType::CHANGE_TYPE_REMOVED,
            ProtoTransaction { id: id.clone().into(), ..Default::default() },
        ),
    };

    let item = ListTransactionsResponseItem {
        result: Some(list_transactions_response_item::Result::Change(
            ProtoTransactionChange {
                change_type,
                transaction: Some(proto_tx),
                ..Default::default()
            },
        )),
        ..Default::default()
    };
    stream_tx.send(Ok(item)).await;
}

// After all changes, send the cursor
match cursor_handle.await {
    Ok(Ok(cursor)) => {
        let item = ListTransactionsResponseItem {
            result: Some(list_transactions_response_item::Result::NextCursor(
                cursor.into(),
            )),
            ..Default::default()
        };
        stream_tx.send(Ok(item)).await;
    }
    // ... error handling
}
```

> **Future extension (RFC-0003/0004)**: When tree proofs and attestation
> are added, `TransactionChange` in the proto will be extended with
> `prev_proof`, `curr_proof`, and `signature` fields. A final
> `SyncCommitment` message will follow the change stream.

## Snapshot Scope and Lifecycle (Date-Range Strategy Only)

The snapshot is only used by date-range providers (Strategy A). Native sync
providers (Strategy B) skip snapshot storage entirely — the provider tracks
state internally.

The snapshot contains **only mutable transaction IDs and their opaque
content hashes** — no PII or PFI data is persisted. Transaction data is
processed in-flight during diff computation but never stored. Immutable
transactions are excluded — they were already emitted as `Added` and are
guaranteed by the bank to never change. On the next sync, the diff
algorithm iterates over the snapshot's IDs and compares their stored
hashes against freshly computed hashes from the re-fetched transactions
to detect modifications and removals, without re-checking any immutable
transactions.

### What the snapshot tracks

```mermaid
flowchart LR
    subgraph Snapshot["Snapshot (persisted between syncs)"]
        direction TB
        S1["tx_abc → H₁ (PENDING)"]
        S2["tx_def → H₂ (PENDING)"]
        S3["tx_ghi → H₃ (BOOKED, mutable)"]
    end

    subgraph NotInSnapshot["NOT in snapshot"]
        direction TB
        N1["tx_001 (BOOKED, Immutable)"]
        N2["tx_002 (BOOKED, Immutable)"]
        N3["... thousands of settled txns"]
    end

    Snapshot -. "Only these IDs are\nchecked on next sync" .-> NextSync["Next sync:\nre-fetch & diff"]
    NotInSnapshot -. "Never re-checked\n(bank guarantees immutability)" .-> Frozen["Frozen in tree"]
```

### Transaction lifecycle through the snapshot

A transaction moves through three phases. The snapshot only tracks
transactions in the "mutable" phase:

```mermaid
stateDiagram-v2
    [*] --> New: Bank returns new transaction
    New --> Mutable: is_mutable = true
    New --> Immutable: is_mutable = false

    state "Mutable (in snapshot)" as Mutable {
        [*] --> Tracked: ID + content_hash stored
        Tracked --> Tracked: Re-fetched each sync\n(check for changes)
    }

    state "Immutable (not in snapshot)" as Immutable {
        [*] --> Frozen: Leaf frozen in tree
        Frozen --> Frozen: Never re-checked
    }

    Mutable --> Immutable: Status changes to\nBOOKED + Immutable\n→ emitted as MODIFIED\n→ removed from snapshot

    Mutable --> Removed: Disappears from\nbank re-fetch\n→ emitted as REMOVED\n→ removed from snapshot\n→ leaf removed from tree
    Removed --> [*]
```

### Sync-to-sync example

```mermaid
sequenceDiagram
    participant Snapshot as Snapshot Store
    participant Sync as Sync Process
    participant Bank as Bank API

    Note over Snapshot: Sync 1 (initial)
    Sync->>Bank: Fetch all from start_date
    Bank-->>Sync: tx_A (PENDING), tx_B (PENDING), tx_C (BOOKED+Immutable)
    Sync->>Sync: All ADDED (no previous snapshot)
    Sync->>Snapshot: Store: {tx_A→H_A, tx_B→H_B}<br/>(tx_C excluded — immutable)

    Note over Snapshot: Sync 2
    Sync->>Snapshot: Load: {tx_A→H_A, tx_B→H_B}
    Sync->>Bank: Re-fetch mutable window
    Bank-->>Sync: tx_A (BOOKED+Immutable, changed), tx_D (PENDING, new)
    Note over Sync: tx_B missing → REMOVED<br/>tx_A hash changed → MODIFIED<br/>tx_D not in snapshot → ADDED
    Sync->>Snapshot: Store: {tx_D→H_D}<br/>(tx_A now immutable — excluded)

    Note over Snapshot: Sync 3
    Sync->>Snapshot: Load: {tx_D→H_D}
    Sync->>Bank: Re-fetch mutable window
    Bank-->>Sync: tx_D (PENDING, unchanged)
    Note over Sync: tx_D hash unchanged → no changes emitted
    Sync->>Snapshot: Store: {tx_D→H_D}
```

### Lifecycle summary

- **Created** on first sync — initial snapshot is empty, every transaction
  is `ADDED`
- **Updated** on each subsequent sync — replaced with the current mutable set
- **Shrinks** as transactions become immutable — they leave the snapshot
  and their tree leaf is frozen
- **Deleted** when consent is revoked (cleanup)

## Implementation Order

All items below are implemented:

1. ✅ **Proto changes** — added `ChangeType`, `TransactionChange`, updated
   `ListTransactionsResponseItem` to use `TransactionChange` instead of
   raw `Transaction`.
2. ✅ **Domain types** — `TransactionChange` enum, `ContentHash` type,
   `Snapshot` type alias, `After` enum, `Cursor` type, `LoadHandle`.
   All in `crates/bdp-core/src/transaction.rs`.
3. ✅ **Content hashing** — `content_hash()` function with 9 unit tests
   covering determinism, field sensitivity, and `is_mutable` exclusion.
4. ✅ **Snapshot store trait** — `SnapshotStore` trait in `store.rs` with
   `(consent_id, account_id, cursor)` triple. In-memory and RocksDB
   implementations in `bdp-store`.
5. ✅ **Diff logic** — batch `diff()` and streaming `diff_page()` +
   `diff_removed()`. 14 unit tests including equivalence tests between
   the two implementations.
6. ✅ **`TransactionSyncIntegration` trait** — defined in
   `integration/transaction.rs` alongside `TransactionIntegration`.
7. ✅ **`TransactionSyncAdapter`** — streaming wrapper with
   `TrackedBatchInfo` for incremental per-page diffing. In
   `transaction.rs`.
8. ✅ **`TransactionSyncService`** — orchestration with bounded MPSC channel
   streaming and backpressure. In `transaction.rs`.
9. ✅ **gRPC service** — `TransactionGrpcApi` streams `TransactionChange`
   items followed by `next_cursor`. In `transaction_service.rs`.

### Plaid Implementation (Strategy B — Native Sync)

Plaid implements Strategy B via `bdp-plaid`. The pipeline uses a
hybrid two-layer approach for date-range enforcement:

- **Layer 1 — `PlaidDateRangeFilter`** (`bdp-plaid` crate): Calls
  `PlaidClient::transactions_sync` directly. Filters `Added`/`Modified`
  changes by `[start_date, end_timestamp]` and uses a re-call approach
  for cursor positioning at date boundaries. `Removed` changes pass
  through unconditionally. Replaces `PlaidIntegration` in the
  transaction sync role.
- **Layer 2 — Commitment Guard** (`bdp-sync-commitment` crate): Before
  processing a `Modified` or `Removed` change, checks whether the key
  exists in the commitment tree via `tree.prove()`. Skips uncommitted
  keys with a `warn!` log (hex-encoded key). Prevents phantom entries
  for transactions filtered by Layer 1.

The pipeline composition is:

```mermaid
graph LR
    A[PlaidDateRangeFilter] --> B[TransactionSyncCommitment]
    B --> C[TransactionSyncProver]
    C --> D[TransactionSyncOrchestrator]
```

`PlaidIntegration` continues to implement `ConsentIntegration` and
`AccountIntegration`. Only the `TransactionSyncIntegration` role is
handled by `PlaidDateRangeFilter`. No `TransactionSyncAdapter` or
`SnapshotStore` is involved.

10. ✅ **PlaidClient** — high-level HTTP client wrapping the generated
    OpenAPI client. Exponential backoff on HTTP 429, HMAC-SHA256 cursor
    signing. 7 public methods: `create_link_token`, `link_token_get`,
    `exchange_public_token`, `transactions_sync`, `accounts_get`,
    `item_get`, `item_remove`. 20 wiremock tests.
11. ✅ **PlaidIntegration** — implements `ConsentIntegration` (Hosted Link
    flow with callback handler) and `AccountIntegration`. Maps Plaid's
    `added`/`modified`/`removed` arrays to `TransactionChange` variants
    (used internally; `PlaidDateRangeFilter` handles the transaction sync
    pipeline role).
12. ✅ **Cursor encoding** — HMAC-SHA256 signed Base64 cursor wrapping
    Plaid's opaque `next_cursor` with `(consent_id, account_id)` scope
    validation. 5 unit tests.
13. ✅ **Consent callback handler** — HTTP handler for Hosted Link redirect.
    Exchanges `public_token` for `access_token`, populates available
    accounts, resolves BIC from institution mapping. 7 integration tests.
14. ✅ **Configuration** — HOCON config with HTTPS validation for
    production callback/webhook URLs. `PlaidEnvironment` enum with
    derived base URLs. 19 unit tests.
15. ✅ **PlaidDateRangeFilter** — implements `TransactionSyncIntegration`
    with date-range enforcement. Filters by `[start_date, end_timestamp]`
    using settlement date. Uses re-call approach to position the cursor
    before post-end-date transactions. `FilterBatchInfo` carries Plaid
    cursor, scope hash, and optional start date.
16. ✅ **`TransactionChange::Removed` gains `id_hash`** — pre-computed
    `SHA-256(id)` field added to the `Removed` variant. Fixes
    `CommitmentSupport::key()` which previously returned `[0u8; 32]` for
    all removals. All construction sites updated across the workspace.
17. ✅ **Commitment guard** — `TransactionSyncCommitment` checks
    `tree.prove(key).is_err()` before processing `Modified`/`Removed`
    changes. Uncommitted keys are skipped with a `warn!` log.

**Not yet implemented** (deferred to RFC-0003/0004):
- Enclave attestation and `SignedChange`
- `SyncCommitment` message

## Testing Strategy

All tests are in `crates/bdp-core/src/transaction.rs`
(`mod tests`) and `crates/bdp-store/src/` (inmemory +
rocksdb modules).

### Content Hash Tests (9 tests)

- ✅ `test_content_hash_deterministic` — same transaction → same hash
- ✅ `test_content_hash_different_id` — different ID → different hash
- ✅ `test_content_hash_different_name` — different name → different hash
- ✅ `test_content_hash_different_amount` — different amount → different hash
- ✅ `test_content_hash_different_bic` — different BIC → different hash
- ✅ `test_content_hash_different_status` — different status → different hash
- ✅ `test_content_hash_different_dates` — different dates → different hash
- ✅ `test_content_hash_different_is_consumption` — different flag → different hash
- ✅ `test_content_hash_ignores_is_mutable` — `is_mutable` does NOT affect hash

### Batch Diff Tests (7 tests)

- ✅ `test_diff_initial_sync_all_added` — empty snapshot → all `Added`
- ✅ `test_diff_empty_current_all_removed` — empty fetch → all `Removed`
- ✅ `test_diff_unchanged_no_changes` — same data → no changes
- ✅ `test_diff_mixed_changes` — modified + removed + added in one diff
- ✅ `test_diff_mutable_to_immutable_transition` — tx leaves snapshot
- ✅ `test_diff_modified_carries_current_only` — Modified has current state
- ✅ `test_diff_removed_carries_id_only` — Removed has only the ID

### Streaming Diff Tests (5 tests)

- ✅ `test_diff_page_initial_sync_all_added` — first page, empty snapshot
- ✅ `test_diff_page_detects_modified` — hash change detected per page
- ✅ `test_diff_page_unchanged_no_changes` — unchanged tx, no emission
- ✅ `test_diff_removed_finds_absent_ids` — IDs not seen → Removed
- ✅ `test_diff_removed_empty_when_all_seen` — all seen → no removals
- ✅ `test_diff_page_multi_page_streaming` — multi-page with mixed changes

### Equivalence Tests: `diff()` vs `diff_page()` + `diff_removed()` (5 tests)

- ✅ `test_equivalence_initial_sync`
- ✅ `test_equivalence_all_removed`
- ✅ `test_equivalence_mixed_changes`
- ✅ `test_equivalence_mutable_to_immutable`
- ✅ `test_equivalence_unchanged`

### Snapshot Store Tests (`bdp-store`)

In-memory and RocksDB implementations share equivalent test suites:

- ✅ Load empty returns `None`
- ✅ Store and load round-trip
- ✅ Store replaces previous at same cursor
- ✅ Separate cursors return separate snapshots
- ✅ Separate accounts return separate snapshots
- ✅ `NO_CURSOR` sentinel works correctly

## Alternatives Considered

### 1. Client-side diff

Let the client compute the diff by remembering previous transactions. Rejected
because:
- Duplicates logic across every client
- Server already has the data needed to compute the diff
- Prevents future server-side cryptographic commitments

### 2. Event sourcing / changelog

Store every change as an immutable event and replay from a sequence number.
Rejected because:
- Requires persistent event storage with unbounded growth
- Overkill for the current use case where re-fetching the mutable window is
  cheap
- Can be added later as an optimization if needed

### 3. Version numbers per transaction

Stamp each transaction with a monotonic version. Rejected because:
- Banks don't provide version numbers
- Would require server-side state per transaction (similar cost to snapshot,
  but more complex)
- Doesn't naturally handle removals

### 4. Separate orchestration paths per provider type

Have completely independent pipelines for date-range vs native sync providers.
Rejected because:
- Duplicates the tree commitment and attestation layers
- Makes the gRPC service aware of provider internals
- Both strategies produce the same output type (`TransactionChange`), so a
  single downstream pipeline is natural
