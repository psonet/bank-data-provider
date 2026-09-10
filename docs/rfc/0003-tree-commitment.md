# RFC-0003: Tree Commitment for Sync Integrity

- **Status**: Implemented
- **Created**: 2026-02-22
- **Updated**: 2026-02-25
- **Depends on**: RFC-0002 (delta sync response)

## Problem Statement

RFC-0002 introduces server-computed deltas (Added / Modified / Removed), but
the client must **trust the server** that the deltas are correct and complete.
A malicious or compromised server operator could:

1. **Omit transactions** — silently drop a transaction from the response
2. **Fabricate transactions** — inject transactions that the bank never issued
3. **Forge modifications** — claim a transaction changed when it didn't, or
   hide a real change
4. **Deny removals** — pretend a removed transaction still exists

Without cryptographic commitment, the client has no way to verify the integrity
or completeness of the sync response.

### Threat Model

The adversary is the **server operator** (or anyone who compromises the server).
The bank API is trusted (it is the source of truth). The goal is to prove to a
third-party **verifier** that:

- The transaction set committed to by the server **exactly matches** what the
  bank API returned
- The delta between two syncs is **correct and complete** — every addition,
  modification, and removal is accounted for

This RFC addresses the commitment layer. Code integrity and data provenance
are separate concerns addressed independently.

## Proposed Solution

Attach a **Verkle Tree** root to each sync response. The tree commits to the
full set of transactions for a given (consent, account) scope. The server
provides the root and, for each change, a compact membership or non-membership
proof against both the previous and current roots.

### Why a Verkle Tree

| Property | Standard Merkle | Sparse Merkle Tree | Verkle Tree |
|---|---|---|---|
| Membership proof | Yes | Yes | Yes |
| Non-membership proof | No | Yes | Yes |
| Deterministic structure | No | Yes | Yes |
| Key-value mapping | No | Yes | Yes |
| Proof size (10K items) | ~log₂(n) hashes ≈ 430 B | ~log₂(n) hashes ≈ 430 B | O(log n) field elements ≈ 100–150 B |
| Proof aggregation | No | No | Yes (multi-proofs) |

The Verkle Tree provides the same properties as an SMT (membership,
non-membership, deterministic structure) with substantially **shorter
proofs**. This matters because every `TransactionChange` in the gRPC
stream carries two proofs (prev + curr), so smaller proofs reduce
bandwidth overhead per change.

Additionally, Verkle Trees support **multi-proof aggregation**: proofs
for multiple keys can be compressed into a single compact proof. This
could be used to batch all delta proofs into one proof per sync, further
reducing overhead for syncs with many changes.

### Architecture

The sync pipeline is built as a **composable chain of
`TransactionSyncIntegration` stages**. Each stage wraps the previous
one, enriching the change item type. The `SyncCommitment` and
`SyncCommitmentState` traits live in the `bdp-sync-commitment` crate;
the `VerkleSyncCommitment` implementation lives in the
`bdp-sync-commitment-verkle` crate. Providers do not interact with the
tree.

The pipeline is composed at wiring time:

1. **`TransactionSyncAdapter`** (`TransactionSyncIntegration<Change = TransactionChange>`)
   — wraps a date-range `TransactionIntegration` with snapshot diff, or
   a native sync provider implements `TransactionSyncIntegration` directly.
2. **`TransactionSyncCommitment`** (`TransactionSyncIntegration<Change = ProvedChange<TransactionChange>>`)
   — wraps any `TransactionSyncIntegration<Change = TransactionChange>`
   and enriches each change with commitment proofs (lives in
   `crates/bdp-sync-adapter/src/commitment.rs`).
3. **`TransactionSyncOrchestrator`** — handles consent resolution,
   pagination loop, and channel streaming. Generic over any
   `TransactionSyncIntegration` pipeline.
4. **`TransactionGrpcApi`** — maps to proto messages. Takes two
   parameters: the orchestrator (for the change stream) and the
   commitment wrapper (for `take_summary()` after the stream completes).

```mermaid
flowchart LR
    TI["TransactionIntegration\n(raw batches)"] --> TSA["TransactionSyncAdapter\n(snapshot diff)"]
    TSA --> TSI["TransactionSyncIntegration\n<Change = TransactionChange>"]
    NativeProv["Native Sync Provider"] --> TSI
    TSI --> TSC["TransactionSyncCommitment\n(insert/remove/prove)"]
    TSC --> TSI2["TransactionSyncIntegration\n<Change = ProvedChange>"]
    TSI2 --> TSO["TransactionSyncOrchestrator\n(pagination + streaming)"]
    TSC --> Summary["take_summary()\n→ BatchCommitment"]
    TSO --> gRPC["TransactionGrpcApi\n(proto mapping)"]
    Summary --> gRPC
```

### Tree Structure

**Key**: `SHA-256(transaction_id)` — 256-bit, deterministic position in tree

**Value**: `content_hash(transaction)` — the same SHA-256 content hash from
RFC-0002 (`crates/bdp-sync-adapter/src/snapshot.rs:content_hash()`)

**Branching factor**: 256-ary — each internal node has up to 256 children.
The tree is a variable-depth *stem tree* (RFC-0011): a leaf commits its
31-byte stem (`key[..31]`) and 256 value slots indexed by `key[31]`, and
sits as high as its stem is unique; a leaf whose prefix another stem shares
is pushed down under a new internal node. Every key therefore has its own
slot, and every key has a proof, of membership or of absence.

**Commitment scheme**: KZG polynomial commitments over the BLS12-381 pairing
curve. Each internal node stores a polynomial whose evaluations represent the
children's commitments, and a KZG commitment to that polynomial. Proof
verification uses a single pairing check (O(1) verification), providing
constant-size proofs regardless of tree depth.

**Root commitment**: a compressed BLS12-381 G1 point (48 bytes). This is
larger than a 32-byte hash root but carries the algebraic structure needed
for pairing-based proof verification.

**Empty slot**: zero — an internal slot with no child opens to zero, which
is one of the three forms of an absence proof.

Storage is O(n) where n is the number of transactions; with SHA-256 keys
leaves sit at depth 2 or 3 for any realistic account.

### Immutable Leaf Freezing

The tree contains **all** transactions (both mutable and immutable), but only
the mutable subset is re-checked between syncs (per RFC-0002). Immutable
leaves are frozen in the tree — they are never updated or removed.

This aligns with the current implementation where `Transaction.is_mutable`
controls snapshot tracking: only mutable transactions appear in the
`Snapshot` (content-hash map), while immutable transactions are emitted as
`Added` once and never revisited.

This means:
- **Non-membership proofs** are only needed for transactions being `REMOVED`
  from the current tree — and only mutable transactions can be removed
- **Membership proofs** against the previous root are only needed for
  transactions being `MODIFIED` or `REMOVED` — again, only mutable ones
- Immutable leaves contribute to the root commitment but are never the
  subject of delta proofs

### Sync Algorithm with Commitment Tree

The commitment layer is **strategy-agnostic**: it receives a stream of
`TransactionChange` from the existing orchestration (whether computed via
`TransactionSyncAdapter`'s snapshot diff for date-range providers, or
received from a native `TransactionSyncIntegration`) and attaches proofs
to each change.

The current `TransactionChange` enum carries only the current state for
`Modified` changes. This is sufficient for tree commitment: the
`prev_proof` already encodes the old leaf value (`content_hash` of the
previous transaction), and the `curr_proof` encodes the new leaf value.
A verifier checks that the tree transitioned correctly without needing
the full previous transaction data. No changes to `TransactionChange`
are required.

```
// Load previous state
state: VerkleSyncCommitment = load_previous_tree()
prev_root = state.root()

// Receive changes from TransactionSyncIntegration (either strategy)
changes: Stream<TransactionChange> = integration.load_changes(...)

for each change in changes:
    match change:
        ADDED(tx):
            key = SHA-256(tx.id)
            prev_proof = state.prove(key).ok()      // None on initial sync (key path absent)
            state.insert(key, content_hash(tx))
            curr_proof = state.prove(key)?          // must succeed after insert
            yield ProvedChange { change, prev_proof, curr_proof }

        MODIFIED(tx):
            key = SHA-256(tx.id)
            prev_proof = state.prove(key).ok()      // membership proof (old value)
            state.insert(key, content_hash(tx))     // update leaf
            curr_proof = state.prove(key)?          // membership proof (new value)
            yield ProvedChange { change, prev_proof, curr_proof }

        REMOVED { id }:
            key = SHA-256(id)
            prev_proof = state.prove(key).ok()      // membership proof
            state.remove(key)
            curr_proof = state.prove(key)?          // non-membership proof
            yield ProvedChange { change, prev_proof, curr_proof }

new_root = state.root()

// Each proved change is then signed by the enclave (RFC-0004)
```

> **Implementation note (RFC-0010).** The wire carries only the sync's two
> roots, so the implementation does not interleave proving and mutation as
> the sketch above does: it holds the inner pages back, takes every
> `prev_proof` against the previous tree, applies all mutations, then takes
> every `curr_proof` against the final tree. Every `prev_proof` therefore
> opens `prev_commitment_root` and every `curr_proof` opens
> `commitment_root`, which is what the streaming verification below checks.
> Pages before the last one return no changes.

This separates concerns cleanly: the existing `TransactionSyncIntegration`
+ `TransactionSyncAdapter` layer decides *what* changed, RFC-0003 proves
*that* it changed, RFC-0004 signs *who* produced it. Adding a new provider
strategy requires no modifications to this layer.

Each `insert` or `remove` touches the nodes on the key's path (two to four
for realistic accounts, at most 31). Proof generation is one multiproof
over an opening at each level plus the leaf's stem and value openings.

Memory: O(n) for n transactions in the tree. The `VerkleSyncCommitment`
(`bdp-sync-commitment-verkle`) stores a `Vec<([u8; 32], [u8; 32])>` of
all key-value pairs (for serialization via `SyncCommitmentState`) plus
the underlying `VerkleTree` structure with KZG commitments at each node.
The `VerkleTree` itself tracks `live_count` for `len()` without
duplicating entry data.

**Key property**: Proofs are only generated for transactions that changed.
Immutable leaves (from previous syncs, never revisited) are untouched and
generate no proofs. The proof workload is proportional to the changeset
size, not the total transaction count.

### Proof Types

#### Membership Proof

Proves that a leaf with key K and value V exists in the tree with root C.

Structure: a KZG multi-point opening proof serialized as `CommitmentProof`
(opaque bytes). The proof contains the verification hint, sorted
commitments along the proof path, and the opening proof itself.

The verifier deserializes the proof, reconstructs the root commitment
from the 48-byte compressed BLS12-381 G1 point, and performs a
pairing check to validate the opening.

```
verify(root, key, value, proof) → bool
```

#### Non-Membership Proof

Proves that no leaf with key K exists in the tree with root C.

Structure: the same `CommitmentProof` format, but verified against a zero
value (`[0u8; 32]`). The Verkle tree implements removal by inserting
a zero value, so a removed key is represented as `key → 0` in the tree.
A key the tree never held is proven absent by the path ending in an empty
slot or in a leaf whose committed stem differs from the key's (RFC-0011).
The verifier calls `verify(root, key, None, proof)` which accepts any of
the three forms and rejects a membership proof.

```
verify(root, key, None, proof) → bool
```

### Delta Proofs

For each `TransactionChange` emitted by the server, the accompanying proofs
allow a verifier to confirm the change is legitimate. Only mutable
transactions (from the previous snapshot) and new transactions generate
proofs — immutable leaves in the tree are untouched:

| ChangeType | Source | Proof against `prev_root` (`prev_proof`) | Proof against `curr_root` (`curr_proof`) |
|---|---|---|---|
| `ADDED` | New tx or new in mutable window | Non-membership proof (tx absent under `prev_root`, including under the empty root of an initial sync) | Membership proof (tx present with value V) |
| `MODIFIED` | Previous mutable tx with changed hash | Membership proof (tx present with old value V₁) | Membership proof (tx present with new value V₂ = `content_hash(current)`) |
| `REMOVED` | Previous mutable tx absent from re-fetch | Membership proof (tx present with value V) | Non-membership proof (tx absent) |

`prev_proof` is `Option<CommitmentProof>` on the wire for compatibility
with provers before RFC-0011, which sent none for an `ADDED` key without a
leaf. A current prover always sends it; a verifier treats an `ADDED`
change without one as unable to show the key was new. The signing payload
uses zero-length proof bytes when `prev_proof` is absent.

For `MODIFIED` changes, only the current transaction is included. The
`prev_proof` encodes the old leaf value V₁ directly — the verifier
confirms the tree transitioned from V₁ to V₂ without needing the full
previous transaction. Amendment delta computation is the responsibility
of the transaction processor, which tracks transaction states across
syncs (see RFC-0004).

The verifier checks:
1. All proofs validate against the claimed roots
2. The old root matches `prev_root` from the `SyncCommitment`
3. The new root matches `curr_root` from the `SyncCommitment`
4. Applying all changes to `prev_root` produces `curr_root` (global consistency)
5. Per-change enclave signatures verify against the enclave's public key
   (RFC-0004) — this allows independent verification of individual changes
   without replaying the full sync

Note: immutable transactions are already committed as leaves in the tree.
They are never subjects of delta proofs because the bank guarantees they
cannot change. The root commitment still reflects all transactions (mutable
and immutable), so completeness is maintained.

### Verification Algorithm

A verifier receiving the stream can perform **streaming verification**:

```
prev_root = commitment.prev_root  // from previous sync, or identity for initial
changes = []

for each SignedChange in stream:
    // Verify enclave signature (RFC-0004)
    verify change.signature against enclave_public_key

    // Verify tree proofs
    verify change.prev_proof against prev_root
    verify change.curr_proof against curr_root

    // For MODIFIED: verify current transaction matches new tree leaf
    if change.type == MODIFIED:
        assert curr_proof.leaf_value == content_hash(change.transaction)
        assert prev_proof.leaf_value != curr_proof.leaf_value  // value actually changed

    collect change

// After stream ends:
assert commitment.curr_root == curr_root
assert applying all changes to prev_root yields curr_root
```

The final assertion (replaying changes against the previous tree) is the
**completeness check** — it ensures the server didn't silently omit any
changes. If any transaction changed in the tree but wasn't reported as a
delta, the replayed root won't match.

### Independent Change Verification

Each `SignedChange` is **self-contained**: a 3rd party can verify a single
change independently without replaying the full sync. This is critical
for the transaction processor, which receives individual changes and needs
to:

1. Verify the change originated from an attested bank data provider
   (check signature → enclave public key → attestation → measurement)
2. Verify the current transaction data is authentic (check
   `content_hash(transaction)` matches the signed tree proof)
3. Forward the `SignedChange` as proof-carrying evidence to downstream
   systems (e.g. spending unit accumulation, refund processing)
4. For amendments: the transaction processor tracks previous states
   across syncs and computes deltas from its own accumulated history

## Changes Required

### 1. SyncCommitment Traits (`crates/bdp-sync-commitment/`) and VerkleSyncCommitment (`crates/bdp-sync-commitment-verkle/`)

The commitment tree abstraction is split across two crates:

- **`bdp-sync-commitment`** — defines the `SyncCommitment` trait (pure
  tree operations) and `SyncCommitmentState` trait (persistence), plus
  shared types (`CommitmentProof`, `ProvedChange`, `BatchCommitment`,
  `SyncCommitmentError`). No dependency on `verkle-tree`
  or `bdp-core`.
- **`bdp-sync-commitment-verkle`** — provides the concrete
  `VerkleSyncCommitment` implementation using KZG over BLS12-381.
  Implements both `SyncCommitment` and `SyncCommitmentState`.

```rust
// crates/bdp-sync-commitment/src/lib.rs

/// Trait for authenticated key-value trees (pure tree operations).
///
/// The commitment wrapper (TransactionSyncCommitment) depends only on this
/// trait, not on a specific tree implementation. The VerkleSyncCommitment
/// provides the concrete implementation using KZG over BLS12-381.
pub trait SyncCommitment: Send + Sync {
    type F: PrimeField;
    type Commitment: AsRef<[u8]> + for<'a> TryFrom<&'a [u8]> + Clone + Debug + Send + Sync;

    /// Create a new empty tree.
    fn new() -> Self where Self: Sized;

    /// Insert or update a leaf.
    fn insert(&mut self, key: [u8; 32], value: Self::F);

    /// Insert an element that implements CommitmentSupport.
    fn insert_element(&mut self, element: &impl CommitmentSupport<Self::F>);

    /// Remove a leaf (insert zero value).
    fn remove(&mut self, key: [u8; 32]);

    /// Remove an element that implements CommitmentSupport.
    fn remove_element(&mut self, element: &impl CommitmentSupport<Self::F>);

    /// Return the root commitment.
    fn root(&self) -> Self::Commitment;

    /// Generate a membership/non-membership proof for a key.
    /// Returns Err(SyncCommitmentError::ProofFailed) if the key's path
    /// does not exist in the tree (expected for new keys on initial sync).
    fn prove(&self, key: [u8; 32]) -> Result<CommitmentProof, SyncCommitmentError>;

    /// Verify a proof against a root. Pass value = None for non-membership.
    fn verify(
        root: &Self::Commitment,
        key: &[u8; 32],
        value: Option<&Self::F>,
        proof: &CommitmentProof,
    ) -> bool
    where Self: Sized;

    /// Number of live (non-zero) entries.
    fn len(&self) -> usize;
    fn is_empty(&self) -> bool { self.len() == 0 }
}

/// Trait for commitment tree state persistence (separate from tree ops).
///
/// Allows serializing and deserializing the full tree state for
/// persistence across sync sessions.
pub trait SyncCommitmentState: Send + Sync {
    /// Serialize the full tree state for persistence.
    fn serialize_state(&self) -> Vec<u8>;

    /// Reconstruct from previously serialized bytes.
    fn deserialize_state(data: &[u8]) -> Result<Self, SyncCommitmentError> where Self: Sized;
}
```

```rust
// crates/bdp-sync-commitment-verkle/src/lib.rs

/// Verkle commitment tree using KZG over BLS12-381.
///
/// Uses KZG polynomial commitments with pairing-based proofs.
/// The tree has a fixed 4-level structure with 256-ary branching,
/// supporting ~4.3 billion key-value pairs.
///
/// The tree state is persisted by serializing all leaf key-value
/// pairs as hex-encoded JSON and replaying inserts on deserialization.
/// This ensures all internal KZG commitments are correctly
/// reconstructed from the structured reference string (SRS).
pub struct VerkleSyncCommitment {
    tree: BlsTree,
    /// Track inserted key-value pairs for serialization.
    entries: Vec<([u8; 32], [u8; 32])>,
}

impl SyncCommitment for VerkleSyncCommitment { /* delegates to self.tree */ }
impl SyncCommitmentState for VerkleSyncCommitment { /* uses self.entries */ }
```

The `SyncCommitment` trait is generic over `F: PrimeField` and `Commitment`,
rather than using fixed-size byte arrays, reflecting the generic algebraic
structure. Proofs are opaque `CommitmentProof` structs containing serialized
KZG multi-point opening data.

**Why KZG/BLS12-381**: KZG provides O(1) proof verification via a
single pairing check, compared to O(log n) verification with IPA
proofs. Proof sizes are constant regardless of tree depth. The
trade-off is that KZG requires a structured reference string (SRS),
but we use a universal SRS that does not require a per-application
trusted setup ceremony. The `SyncCommitment` trait allows swapping
the underlying scheme without changes to the sync adapter layer.

### 2. Proto Definitions

#### `transaction.proto` — Add proof types and extend TransactionChange

The current proto defines `TransactionChange` with only `change_type` and
`transaction` fields. Add proof fields and signature:

```protobuf
// Compact membership/non-membership proof.
message CommitmentProof {
  // Serialized KZG multi-point opening proof.
  bytes proof_data = 1;
}

message TransactionChange {
  // What happened to this transaction since the last cursor.
  ChangeType change_type = 1;

  // The current transaction data.
  // For ADDED: the full new transaction.
  // For MODIFIED: the full current (updated) transaction.
  // For REMOVED: contains only the `id` field.
  Transaction transaction = 2;

  // Proof against the previous root (optional).
  // Absent when the key's path does not yet exist in the tree
  // (e.g. ADDED changes during initial sync with an empty tree).
  // - ADDED: non-membership proof (tx was absent), or absent on initial sync
  // - MODIFIED: membership proof (tx existed with old content hash)
  // - REMOVED: membership proof (tx existed)
  CommitmentProof prev_proof = 3;

  // Proof against the current root.
  // - ADDED: membership proof (tx now exists)
  // - MODIFIED: membership proof (tx exists with new content hash)
  // - REMOVED: non-membership proof (tx is now absent)
  CommitmentProof curr_proof = 4;

  // Ed25519 signature over the canonical signing payload:
  //   SHA-256(change_type || content_hash(tx) || prev_proof || curr_proof
  //           || commitment_root || prev_commitment_root)
  // Verifiable against the enclave's public key (RFC-0004).
  // Allows a 3rd party to verify this individual change without
  // replaying the full sync — critical for the transaction processor
  // to prove origin.
  bytes signature = 5;
}
```

#### `transaction_service.proto` — Replace cursor with SyncCommitment

The current `ListTransactionsResponseItem` uses a `oneof` with `change`
and `next_cursor` (a plain string). Replace the cursor with a full
`SyncCommitment` that includes the cursor alongside tree roots:

```protobuf
message SyncCommitment {
  // Cursor for the next sync.
  string next_cursor = 1;

  // Tree root commitment after this sync (48-byte compressed BLS12-381 G1).
  bytes commitment_root = 2;

  // Tree root commitment from the previous sync (or empty for initial sync).
  bytes prev_commitment_root = 3;

  // Number of transactions committed in the current tree.
  uint64 transaction_count = 4;
}

message ListTransactionsResponseItem {
  oneof result {
    TransactionChange change = 1;
    SyncCommitment commitment = 2;
  }
}
```

This replaces the current:
```protobuf
// Current (to be replaced)
message ListTransactionsResponseItem {
  oneof result {
    TransactionChange change = 1;
    string next_cursor = 2;
  }
}
```

The gRPC service implementation (`TransactionGrpcApi` in
`crates/bdp-grpc/src/transaction_service.rs`) takes two parameters:
the `TransactionSyncOrchestrator` (for the change stream) and the
`TransactionSyncCommitment` wrapper (for `take_summary()` after the
stream completes). It emits `SyncCommitment` instead of a bare cursor
string as the final stream message.

### 3. Tree State Persistence

Separate from RFC-0002's `SnapshotStore` (which only date-range providers
use via `TransactionSyncAdapter`), the tree state is persisted by all
providers via `SyncCommitmentStore`. This is part of the orchestration
layer — providers never interact with it.

The underlying storage is an external key-value store (RFC-0004). All
data is encrypted (sealed) inside the TEE before writing and decrypted
(unsealed) after reading. The KV store on the untrusted host sees only
opaque ciphertext blobs.

```rust
// crates/bdp-core/src/store.rs

/// Persistence for the serialized tree state.
/// Part of the orchestration layer — used by all provider strategies.
///
/// The tree state is serialized to bytes by SyncCommitmentState::serialize_state()
/// and stored as an opaque blob. On load, the bytes are passed to
/// SyncCommitmentState::deserialize_state() which replays all inserts to
/// reconstruct the tree with correct KZG commitments.
pub trait SyncCommitmentStore: Send + Sync {
    /// Load the serialized tree state for a scope.
    fn load(
        &self,
        consent_id: &str,
        account_id: &str,
    ) -> impl Future<Output = Result<Option<Vec<u8>>, DomainError>> + Send;

    /// Store the serialized tree state.
    fn store(
        &self,
        consent_id: &str,
        account_id: &str,
        data: &[u8],
    ) -> impl Future<Output = Result<(), DomainError>> + Send;
}
```

The `SyncCommitmentStore` trait lives in `crates/bdp-core/src/store.rs`
alongside the existing `ConsentStore` and `SnapshotStore` traits.
Implementations go in `crates/bdp-store/` with inmemory
and rocksdb backends, following the same pattern as the existing stores.

### 4. Composable Pipeline (`crates/bdp-sync-adapter/`)

The tree commitment logic is **separated** from orchestration into a
composable `TransactionSyncIntegration` wrapper. The pipeline has three
layers, each in the `bdp-sync-adapter` crate:

#### 4a. `TransactionSyncCommitment` (`crates/bdp-sync-adapter/src/commitment.rs`)

A wrapper that takes any `TransactionSyncIntegration<Change = TransactionChange>`
and enriches each change with commitment proofs, producing
`ProvedChange<TransactionChange>`. It implements
`TransactionSyncIntegration<Change = ProvedChange<TransactionChange>>`.

`TransactionSyncCommitment` is generic over:
- `B: TransactionSyncIntegration<Change = TransactionChange>` — the inner
  pipeline stage
- `SS: SyncCommitmentStore` — persists the serialized tree state
- `T: SyncCommitment + SyncCommitmentState` — authenticated key-value tree

```rust
// crates/bdp-sync-adapter/src/commitment.rs

/// Wraps any TransactionSyncIntegration and attaches tree proofs.
/// Implements TransactionSyncIntegration<Change = ProvedChange<TransactionChange>>.
pub struct TransactionSyncCommitment<B, SS, T> { ... }

impl<B, SS, T> TransactionSyncCommitment<B, SS, T>
where
    B: TransactionSyncIntegration<Change = TransactionChange>,
    SS: SyncCommitmentStore,
    T: SyncCommitment + SyncCommitmentState,
{
    /// After the stream completes, take the BatchCommitment summary
    /// (cursor + tree roots + transaction count).
    pub fn take_summary(&mut self) -> Option<BatchCommitment> { ... }
}

// Inside load_changes() — called per ChangeBatch from the inner integration:

// Load previous tree state (if any)
// T: SyncCommitment + SyncCommitmentState
let prev_state = sync_state_store.load(consent_id, account_id).await?;
let mut tree: T = match prev_state {
    Some(data) => T::deserialize_state(&data)     // SyncCommitmentState
        .map_err(|e| DomainError::Internal { message: e.to_string() })?,
    None => T::new(),                              // SyncCommitment
};
let prev_commitment_root = tree.root();

// For each TransactionChange received from the inner integration:
let tree_key = tree_key_for_change(&change);  // SHA-256(tx.id)

// Pre-mutation proof — None when key path doesn't exist yet (e.g. Added on initial sync)
let prev_proof = tree.prove(tree_key).ok();

match &change {
    TransactionChange::Added(tx) | TransactionChange::Modified(tx) => {
        tree.insert(tree_key, content_hash(tx));
    }
    TransactionChange::Removed { .. } => {
        tree.remove(tree_key);
    }
}

// Post-mutation proof — must succeed after insert/remove
let curr_proof = tree.prove(tree_key)
    .map_err(|e| DomainError::CommitmentError { message: e.to_string() })?;
let proved = ProvedChange { change, prev_proof, curr_proof };

// Yield ProvedChange in the output ChangeBatch<ProvedChange<TransactionChange>, BI>

// After all pages complete, persist and build summary:
let state_data = tree.serialize_state();  // SyncCommitmentState
sync_store.store(consent_id, account_id, &state_data).await?;  // SyncCommitmentStore

// Summary available via take_summary():
BatchCommitment {
    next_cursor: cursor,
    commitment_root: tree.root(),
    prev_commitment_root,
    transaction_count: tree.len() as u64,
}
```

#### 4b. `TransactionSyncOrchestrator` (`crates/bdp-sync-adapter/src/service.rs`)

The orchestrator handles **only** consent resolution, the pagination
loop, and channel streaming. It is generic over any
`TransactionSyncIntegration` pipeline — it does not know about
commitment proofs.

`TransactionSyncOrchestrator` is generic over:
- `C: ConsentOperations` — resolves consent auth tokens
- `B: TransactionSyncIntegration` — any pipeline stage (the composed
  `TransactionSyncCommitment` or a raw integration for testing)

The `load_transactions` method returns a `SyncHandle<C>` (defined in
`crates/bdp-sync-adapter/src/service.rs`) with a
`changes: mpsc::Receiver<C>` where `C` is the change item type from
the integration (e.g. `ProvedChange<TransactionChange>` when composed
with `TransactionSyncCommitment`).

#### 4c. Pipeline Composition

The pipeline is composed at wiring time (in the binary or test harness):

```rust
// Inner: produces TransactionChange
let adapter = TransactionSyncAdapter::new(integration, snapshot_store);

// Middle: wraps adapter, produces ProvedChange<TransactionChange>
let commitment = TransactionSyncCommitment::new(adapter, commitment_store);

// Outer: pagination + streaming over ProvedChange<TransactionChange>
let orchestrator = TransactionSyncOrchestrator::new(consent_ops, commitment);

// gRPC: takes orchestrator for stream + commitment ref for take_summary()
let grpc = TransactionGrpcApi::new(orchestrator, commitment);
```

The key separation: `TransactionSyncIntegration` (either native provider
or `TransactionSyncAdapter` wrapping `TransactionIntegration` +
`SnapshotStore`) decides *what* changed. `TransactionSyncCommitment`
proves *that* it changed (via the tree). `TransactionSyncOrchestrator`
handles pagination and streaming. RFC-0004 signs *who* produced it, and
attests the result. Providers implement only `TransactionIntegration` or
`TransactionSyncIntegration` — they never touch the tree or signing.

### 5. Verification Library (`crates/bdp-sync-validator/`)

A standalone crate for sync verification (RFC-0003 commitment proofs,
RFC-0004 signatures and attestation), exportable as a C dynamic library
(`cdylib`) for use from other languages via FFI.

The crate verifies three cryptographic artifacts:

1. **Commitment proofs** — Verkle tree KZG proofs (`verify()` /
   `bdp_verify_proof()` FFI).
2. **Per-change Ed25519 signatures** — canonical signing payload
   reconstruction and verification (`verify_change_signature()` /
   `bdp_verify_change_signature()` FFI).
3. **TEE attestation reports** — report-data binding (root hash +
   public key) and Local TEE COSE_Sign1 verification
   (`verify_local_attestation()`).

```rust
// crates/bdp-sync-validator/src/lib.rs — commitment proof verification

pub fn verify(
    root: &Commitment,
    key: &[u8; 32],
    value: Option<&BlsFr>,
    proof: &CommitmentProof,
) -> bool { ... }

// crates/bdp-sync-validator/src/signature.rs — Ed25519 signature verification

pub fn verify_change_signature(
    change_type: u8,
    id_hash: &[u8; 32],
    content_hash: &[u8; 32],
    prev_proof: &[u8],
    curr_proof: &[u8],
    signature: &[u8; 64],
    public_key: &[u8; 32],
) -> Result<(), SignatureVerificationError> { ... }

// crates/bdp-sync-validator/src/attestation.rs — TEE attestation verification

pub fn verify_local_attestation(
    report_bytes: &[u8],
    measurement: &[u8; 32],
    report_data: &[u8; 64],
    enclave_type_version: &str,
    commitment_root: &[u8],
    enclave_public_key: &[u8; 32],
) -> Result<(), AttestationVerificationError> { ... }
```

This allows clients in any language (C, Python, Go, etc.) to verify
proofs and signatures without importing the full Rust workspace. The
FFI functions handle null checks and return simple integer results.

### 6. Crate Structure

```
crates/bdp-sync-commitment/              (commitment tree traits + types)
├── src/
│   └── lib.rs                           // SyncCommitment trait, SyncCommitmentState trait,
│                                        //   CommitmentProof, ProvedChange, BatchCommitment,
│                                        //   SyncCommitmentError

crates/bdp-sync-commitment-verkle/       (Verkle implementation)
├── src/
│   └── lib.rs                           // VerkleSyncCommitment
│                                        //   impl SyncCommitment + SyncCommitmentState

crates/verkle/                           (verkle-tree crate — low-level primitives)
├── src/
│   ├── lib.rs                           // VerkleTree, KZG primitives, Proof
│   ├── commitment.rs                    // BLS12-381 type aliases (BlsFr, BlsVerkleTree, BlsProof)
│   └── kzg/                             // Low-level KZG polynomial commitment
│       └── ...

crates/bdp-sync-adapter/                 (sync orchestration + commitment wrapper)
├── src/
│   ├── lib.rs                           // Re-exports
│   ├── service.rs                       // TransactionSyncOrchestrator + SyncHandle<C>
│   ├── commitment.rs                    // TransactionSyncCommitment (commitment pipeline stage)
│   ├── adapter.rs                       // TransactionSyncAdapter + TrackedBatchInfo
│   └── snapshot.rs                      // content_hash, diff, diff_page, diff_removed

crates/bdp-sync-validator/               (sync verification + FFI)
├── src/
│   ├── lib.rs                           // verify() + bdp_verify_proof() FFI
│   ├── signature.rs                     // Ed25519 signing payload + verification
│   ├── attestation.rs                   // TEE attestation report verification
│   └── error.rs                         // SignatureVerificationError, AttestationVerificationError

crates/bdp-core/                         (domain types + traits)
├── src/
│   ├── store.rs                         // ConsentStore, SnapshotStore, SyncCommitmentStore
│   ├── transaction.rs                   // Transaction, TransactionChange, Cursor, After, ...
│   └── ...

crates/bdp-grpc/                         (gRPC service layer)
├── src/
│   └── transaction_service.rs           // TransactionGrpcApi (orchestrator + commitment wrapper)
```

Key dependency relationships:
- `bdp-sync-commitment` has **no dependency** on `bdp-core` or `verkle-tree`
  — the traits and types are generic
- `bdp-sync-commitment-verkle` depends on `bdp-sync-commitment` (for traits)
  and `verkle-tree` (for the underlying VerkleTree)
- `verkle-tree` has **no dependency** on `bdp-sync-commitment` — the
  `VerkleSyncCommitment` wrapper in `bdp-sync-commitment-verkle` bridges
  the two (satisfying the orphan rule)
- `bdp-sync-adapter` depends on `bdp-core` (for domain types) and
  `bdp-sync-commitment` (for `SyncCommitment` + `SyncCommitmentState` traits).
  Contains both `TransactionSyncOrchestrator` (pagination/streaming) and
  `TransactionSyncCommitment` (proof enrichment wrapper)
- `bdp-grpc` depends on `bdp-sync-adapter` (for `TransactionSyncOrchestrator`
  and `TransactionSyncCommitment`)
- `bdp-sync-validator` depends on `bdp-sync-commitment` (for traits),
  `bdp-sync-commitment-verkle` (for `VerkleSyncCommitment`), `ed25519-dalek`
  (signature verification), `p384` + `ciborium` (attestation verification)
- Implementation crates (`bdp-mock`, `bdp-yapily`) depend on
  `bdp-sync-commitment-verkle` for the concrete `VerkleSyncCommitment` type

## Verkle Tree Optimizations

### Multi-Proof Aggregation

Verkle Trees support aggregating multiple proofs into a single compact proof.
For a sync with N changes, instead of 2N individual proofs (prev + curr for
each change), a single aggregated proof can be generated:

```rust
/// Aggregate multiple individual proofs into one compact proof.
fn aggregate_proofs(proofs: &[CommitmentProof]) -> AggregatedProof;

/// Verify an aggregated proof for multiple keys.
fn verify_aggregated(
    root: &[u8; 48],
    keys: &[[u8; 32]],
    values: &[Option<[u8; 32]>],
    proof: &AggregatedProof,
) -> bool;
```

This optimization can be applied in a future iteration when proof bandwidth
becomes a concern. The per-change proof approach is correct and sufficient
for initial implementation.

### Commitment Caching

Each internal node stores its KZG commitment. When a leaf is inserted
or updated, only the nodes on the path from that leaf to the root need
their commitments recomputed. Untouched subtrees keep their cached
commitments. For a sync touching K leaves out of N total, only
O(K × 4) commitments are recomputed (4 levels in the fixed structure).

## Implementation Order

1. **`SyncCommitment` + `SyncCommitmentState` traits** — defined in
   `crates/bdp-sync-commitment/src/lib.rs`. Pure trait definitions with
   shared types (`CommitmentProof`, `ProvedChange`, `BatchCommitment`).
   **`VerkleSyncCommitment`** — implemented in
   `crates/bdp-sync-commitment-verkle/src/lib.rs`.
   Uses KZG polynomial commitments over BLS12-381 with pairing-based proofs.
   Comprehensive unit tests for insert, remove, prove, verify, serialize.
2. **`SyncCommitmentStore` trait** — added to `crates/bdp-core/src/store.rs`.
   In-memory implementation in `crates/bdp-store/`.
3. **`TransactionSyncCommitment`** — implemented in
   `crates/bdp-sync-adapter/src/commitment.rs`. Wraps any
   `TransactionSyncIntegration<Change = TransactionChange>` and enriches
   each change with commitment proofs, producing
   `ProvedChange<TransactionChange>`. Generic over
   `T: SyncCommitment + SyncCommitmentState`.
4. **`TransactionSyncOrchestrator`** — implemented in
   `crates/bdp-sync-adapter/src/service.rs`. Generic over any
   `TransactionSyncIntegration` pipeline. Handles consent resolution,
   pagination loop, and channel streaming. Returns `SyncHandle<C>`.
5. **Proto changes** — add `CommitmentProof`, `SyncCommitment`, extend
   `TransactionChange` with proof fields. Replace `next_cursor` in
   `ListTransactionsResponseItem` with `SyncCommitment`.
6. **gRPC service** — update `TransactionGrpcApi` in
   `crates/bdp-grpc/src/transaction_service.rs` to take two parameters:
   the orchestrator (for the change stream) and the commitment wrapper
   (for `take_summary()` after the stream). Serialize proofs and
   `SyncCommitment` into proto messages.
7. **Verification library** — `crates/bdp-sync-validator/` with
   `verify()` for commitment proofs, `verify_change_signature()` for
   Ed25519 signatures, `verify_local_attestation()` for TEE attestation,
   and corresponding FFI exports.
8. **Benchmarks** — measure insert, proof generation, and verification
   performance for 1K, 10K, 100K transactions. Compare proof sizes.

## Testing Strategy

### Unit Tests (verkle-tree commitment module)

- **Insert and retrieve**: Insert known keys, verify root changes
  deterministically.
- **Proof generation and verification**: Insert N items, generate proof for
  each, verify all pass. Generate proof for absent key, verify
  non-membership.
- **Remove**: Insert then remove, verify root changes. Verify absence proof
  after removal.
- **Determinism**: Two trees with same inserts produce same root.
- **Wrong value rejection**: Verify that proofs fail with incorrect values.
- **Serialization round-trip**: Serialize → deserialize → same root, same
  proofs.
- **Proof serialization**: Verify proof bytes can be deserialized back to
  valid proofs.

### Integration Tests

- **Full sync with proofs**: Initial sync → verify all `ADDED` proofs.
  Second sync with changes → verify `MODIFIED` / `REMOVED` proofs.
  Verify `curr_root` matches independent tree construction.
- **Tampered proof rejection**: Flip a bit in a proof → verification fails.
- **Omitted change detection**: Remove a change from the stream → replaying
  changes against prev_root doesn't yield curr_root.
- **Cross-strategy consistency**: Same change sequence from date-range and
  native sync providers produces identical tree roots and valid proofs.
- **Modified proof verification**: Verify that `MODIFIED` changes carry
  valid `prev_proof` (old content hash as leaf value) and `curr_proof`
  (new content hash matches `content_hash(transaction)`).

## Security Considerations

- **Commitment scheme**: KZG commitments are computationally binding under
  the q-Strong Diffie-Hellman assumption on the BLS12-381 pairing curve.
  Proofs are verified via a single pairing check (O(1) verification).
- **Structured reference string (SRS)**: KZG requires an SRS (trusted
  setup). We use a universal SRS — the same parameters work for any
  polynomial degree up to the SRS size. The SRS can be generated via
  a multi-party computation ceremony (as done for Ethereum's KZG
  ceremony) where security holds as long as at least one participant
  is honest.
- **Tree state confidentiality**: The serialized tree contains transaction
  IDs (as hashed keys) and content hashes. It should be encrypted at rest
  in production (e.g. via sealed storage if running in a TEE).
- **Proof size**: Each `CommitmentProof` is a KZG multi-point opening proof,
  constant size regardless of tree depth. For the 4-level tree, individual
  proofs are compact (a few hundred bytes).
- **Root size**: The 48-byte root (compressed BLS12-381 G1 point) is
  larger than a 32-byte hash but carries the algebraic structure needed
  for pairing-based verification.

## Alternatives Considered

### 1. Standard (sorted) Merkle Tree

Simpler implementation but no non-membership proofs. Would require a different
approach for proving removals (e.g., accumulator). Rejected because the Verkle
Tree provides both proof types naturally.

### 2. Sparse Merkle Tree (SMT)

Same API and properties as the Verkle Tree. Simpler implementation (hash-based,
no elliptic curve math). However, proofs are larger: O(log n) × 32-byte hashes
vs O(log n) field elements with more compact Verkle proofs. Also lacks
multi-proof aggregation. The `SyncCommitment` trait means we could start with
an SMT and swap to Verkle later — both would sit behind the same trait. The
Verkle Tree's shorter proofs justify the additional implementation complexity.

### 3. RSA Accumulator

Supports membership and non-membership proofs with O(1) proof size, but
requires trusted setup (RSA modulus) or class groups. Rejected because
the Verkle Tree with KZG provides similar proof efficiency with a more
standard and auditable construction.

### 4. Pedersen/IPA over Banderwagon

The scheme chosen by Ethereum's Verkle Tree proposal. Pedersen commitments
with inner product argument (IPA) proofs over the Banderwagon curve require
no trusted setup (standard model soundness). However, verification is
O(log n) per proof level vs O(1) for KZG pairing checks. For our use case,
the O(1) verification of KZG is preferable, and the universal SRS avoids
the per-application trusted setup concern. The `SyncCommitment` trait allows
swapping to Pedersen/IPA if a trustless setup becomes a requirement.

### 5. Append-only Merkle Log

Record every change as a leaf in an append-only log (like Certificate
Transparency). Provides tamper-evidence but not efficient set membership
queries. Could complement the tree for auditability but doesn't replace it
for delta verification.
