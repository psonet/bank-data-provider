# RFC-0005: Orderable Cursor for Versioned Tree State

- **Status**: Draft (partially outdated — see Implementation Status)
- **Created**: 2026-02-25
- **Depends on**: RFC-0002 (delta sync), RFC-0003 (tree commitment)

## Implementation Status

Some proposals from this RFC were implemented during RFC-0003 work, while
the orderable binary encoding remains unimplemented:

- [x] Cursor-keyed storage for `SyncCommitmentStore` — tree state is
  persisted per `(consent_id, account_id, cursor)` triple, not
  overwritten per sync (implemented in `bdp-sync-commitment`)
- [x] Cursor-keyed storage for `SnapshotStore` — snapshots are keyed by
  the same triple (implemented in `bdp-sync-adapter`)
- [x] `NO_CURSOR` sentinel (`"__initial__"`) for initial sync state
- [x] TTL-based retention via storage backend — old cursor-keyed states
  are automatically evicted by the `KvStore` backend's per-namespace TTL
- [ ] Structured `Cursor` type replacing `type Cursor = String`
- [ ] Big-endian timestamp encoding for lexicographic ordering
- [ ] `load_latest` method on `SyncCommitmentStore`
- [ ] `gc` method on `SyncCommitmentStore`
- [ ] Domain-level HMAC integrity
- [ ] Provider payload encoding

## Problem Statement

The sync cursor (`type Cursor = String`) is currently an opaque, provider-specific
token. Providers encode internal state (timestamps, scope hashes, HMACs) into the
string, and the domain layer treats it as a black box — it can only be passed back
to the same provider that created it.

This works for basic pagination resumption but creates two problems:

### 1. No garbage collection ordering

Snapshots in `SnapshotStore` and tree states in `SyncCommitmentStore` are
keyed by `(consent_id, account_id, cursor)`. Since cursors are opaque
strings, there is no way to range-scan for "all states older than X" or
"the most recent state". Garbage collection currently relies on the
storage backend's TTL mechanism — this works but does not allow explicit
range-based eviction or cursor-ordered iteration.

### 2. Provider cursor opacity at the store level

RocksDB keys containing opaque cursors have no natural sort order that reflects
chronological progression. Two cursors from the same provider might sort in any
order as strings (Yapily uses base58-encoded binary where the first 8 bytes are
a scope hash, not a timestamp — so lexicographic order is meaningless).

### What we need

A cursor representation that is:

- **Lexicographically orderable** as raw bytes and as a string — earlier syncs
  sort before later syncs
- **Usable as a RocksDB key suffix** — prefix-scan on `consent:account:` returns
  cursors in chronological order
- **Decoupled from provider internals** — the domain layer controls ordering;
  providers supply opaque payloads carried inside the cursor

## Current Architecture

Before describing the proposed changes, here is how cursors work today:

```rust
// bdp-integration/src/transaction.rs
pub const NO_CURSOR: &str = "__initial__";
pub type Cursor = String;

pub enum After {
    Cursor(Cursor),
    StartDate(DateTime<Utc>),
}
```

The pipeline stages and their cursor/summary types:

| Stage | Crate | `Summary` type | Description |
|-------|-------|---------------|-------------|
| `TransactionSyncAdapter` | `bdp-sync-adapter` | `Cursor` (`String`) | Wraps raw `TransactionIntegration`, diffs against snapshots |
| `TransactionSyncCommitment` | `bdp-sync-commitment` | `BatchCommitment<R>` | Attaches Verkle tree proofs, persists tree state |
| `TransactionSyncProver` | `bdp-sync-prover` | `ProverSummary` | Adds Ed25519 signatures + TEE attestation |
| `TransactionSyncOrchestrator` | `bdp-sync-adapter` | — | Consent resolution, pagination, bounded channel |

Each stage wraps the previous one and transforms `BatchLoadingState<BI, S>`:

```rust
// bdp-integration/src/integration/transaction.rs
pub enum BatchLoadingState<BI: BatchInfo, S> {
    HasMore(BI),
    Finished(S),
}
```

When `TransactionSyncAdapter` receives `Finished(cursor)` from the inner
provider, it stores the new snapshot keyed to the outgoing cursor and
forwards the cursor to the next stage. `TransactionSyncCommitment`
receives this cursor and persists the tree state keyed to it via
`SyncCommitmentStore`.

### Current store traits

```rust
// bdp-sync-commitment/src/store.rs
pub trait SyncCommitmentStore<S>: Send + Sync {
    fn load(&self, consent_id: &str, account_id: &str, cursor: &str)
        -> impl Future<Output = Result<Option<S>, DomainError>> + Send;
    fn store(&self, consent_id: &str, account_id: &str, cursor: &str, state: &S)
        -> impl Future<Output = Result<(), DomainError>> + Send;
}

// bdp-sync-adapter/src/store.rs
pub trait SnapshotStore: Send + Sync {
    fn load(&self, consent_id: &str, account_id: &str, cursor: &str)
        -> impl Future<Output = Result<Option<Snapshot>, DomainError>> + Send;
    fn store(&self, consent_id: &str, account_id: &str, cursor: &str, snapshot: &Snapshot)
        -> impl Future<Output = Result<(), DomainError>> + Send;
}
```

Both traits already take `cursor: &str` parameters — the cursor-keyed
storage is implemented. What is missing is ordering and domain-level
cursor construction.

## Proposed Solution

Replace `type Cursor = String` with a structured `Cursor` type whose serialized
form is **lexicographically ordered by sync time**. The design borrows from
UUIDv7 (RFC 9562): put a big-endian timestamp in the most-significant bytes
so that byte-order comparison equals chronological comparison.

### Cursor binary layout

48 bytes total:

```mermaid
packet-beta
  0-63: "sync_timestamp (i64 BE)"
  64-79: "sequence (u16 BE)"
  80-87: "version (u8)"
  88-95: "provider_len (u8)"
  96-383: "provider_payload (36 bytes, zero-padded)"
```

| Bytes | Field | Encoding | Purpose |
|-------|-------|----------|---------|
| `[0..8)` | `sync_timestamp` | `i64` BE | Unix timestamp (seconds) of sync completion. Big-endian ensures byte-order = time-order. |
| `[8..10)` | `sequence` | `u16` BE | Monotonic counter for multiple syncs within the same second. Resets to 0 each second. |
| `[10]` | `version` | `u8` | Cursor format version (currently `1`). Constant across all cursors of same version, so does not disrupt sort order (UUIDv7 principle). |
| `[11]` | `provider_len` | `u8` | Length of meaningful provider payload bytes (`0..=36`). Remaining bytes are zero-padded. |
| `[12..48)` | `provider_payload` | `[u8; 36]` | Opaque provider-specific data. Providers encode whatever they need for resumption (e.g. `oldest_mutable_tx`, `scope_hash`). Zero-padded to fixed width. |

### Why this ordering works

The first 10 bytes (`sync_ts` + `sequence`) form the **sort key**. Since both
are big-endian, a byte-wise comparison of any two cursors compares timestamps
first, then sequence numbers. Everything after byte 10 is either constant
(`version`) or varies by provider but does not affect chronological ordering.

For two syncs at different timestamps:

```
cursor_A = [00 00 01 8D 5A 2B 3C 00] [00 00] [01] ...
cursor_B = [00 00 01 8D 5A 2B 4E 00] [00 00] [01] ...
             ↑ timestamp A < B → cursor_A < cursor_B ✓
```

For two syncs within the same second:

```
cursor_A = [00 00 01 8D 5A 2B 3C 00] [00 00] [01] ...
cursor_B = [00 00 01 8D 5A 2B 3C 00] [00 01] [01] ...
                                        ↑ seq 0 < 1 → cursor_A < cursor_B ✓
```

### String encoding

The binary cursor is encoded as **lowercase hex** (96 characters) for the
serialized `Cursor` string representation. Hex encoding preserves byte order
in lexicographic string comparison, unlike base64 or base58.

```
hex("cursor bytes") → "00000018d5a2b3c000000001..." (96 chars)
```

Alternative: **base32hex** (RFC 4648, extended hex alphabet `0-9A-V`) would
produce ~77 characters while preserving sort order. Either works; hex is
simpler and more debuggable.

### Rust domain type

```rust
/// Sync cursor with guaranteed lexicographic ordering.
///
/// The serialized form (hex string) sorts in chronological order,
/// enabling range queries and ordered iteration in key-value stores.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Cursor {
    /// Sync completion timestamp (seconds since Unix epoch).
    sync_timestamp: i64,
    /// Monotonic counter for ties within the same second.
    sequence: u16,
    /// Cursor format version.
    version: u8,
    /// Opaque provider-specific payload.
    provider_payload: Vec<u8>,
}
```

`Ord` is derived, which compares fields in declaration order — `sync_timestamp`
first, then `sequence`, then `version`, then payload. This matches the byte-level
ordering of the serialized form.

### Constants

```rust
/// Sentinel cursor representing the initial (no prior sync) state.
/// Sorts before all real cursors because sync_timestamp = 0, sequence = 0.
pub const INITIAL_CURSOR: Cursor = Cursor {
    sync_timestamp: 0,
    sequence: 0,
    version: 1,
    provider_payload: Vec::new(),
};
```

This replaces the current `NO_CURSOR = "__initial__"` string sentinel.

## Provider Integration

### Providers with opaque native cursors

Some providers (e.g. Plaid) return opaque string cursors from their API that
are not inherently orderable. For these providers:

1. The **domain layer** assigns `sync_timestamp` and `sequence` when the sync
   completes — these are the server's wall clock values, not the provider's.
2. The **provider** encodes its native cursor into `provider_payload` (up to
   36 bytes; if longer, hash it or store separately and reference by hash).
3. On resumption, the provider extracts `provider_payload` from the `Cursor`
   and decodes its internal state.

The ordering guarantee comes from the domain layer, not the provider.

### Providers with structured cursors (Yapily)

Yapily's current cursor encodes `scope_hash` (8B) + `oldest_mutable_tx` (8B)
+ `end_timestamp` (8B) + HMAC (16B) = 40 bytes. This exceeds the 36-byte
provider payload. Options:

**Option A — Drop scope_hash from payload**: The `(consent_id, account_id)`
scope is already part of the store key. The scope validation can use the
store key instead of an embedded hash. Payload = `oldest_mutable_tx` (8B) +
`end_timestamp` (8B) + HMAC (16B) = 32 bytes. Fits in 36B.

**Option B — Increase payload to 40B**: Adjust the cursor format to 52 bytes
total. Still compact. HMAC can be recomputed over the full 48-byte cursor
(including domain fields) instead of just the provider portion.

**Option C — Move HMAC to cover full cursor**: Compute HMAC over the entire
cursor binary (sync_ts + seq + version + provider data) and append it.
This provides integrity for both domain and provider fields. The HMAC does
not need to be inside the sort-key prefix, so it can be appended without
affecting ordering. Layout becomes:

```mermaid
packet-beta
  0-63: "sync_timestamp (i64 BE)"
  64-79: "sequence (u16 BE)"
  80-87: "version (u8)"
  88-95: "provider_len (u8)"
  96-383: "provider_payload (36 bytes)"
  384-511: "HMAC-SHA256 truncated (16 bytes)"
```

Total: 64 bytes → 128 hex chars.

**Recommendation**: Option C. It unifies integrity checking at the domain
level and providers don't need their own HMAC.

## Store Changes

### SyncCommitmentStore: add `load_latest` and `gc`

The store already uses cursor-keyed storage (`(consent_id, account_id, cursor)`
triples). With orderable cursors, the trait gains two new methods:

```rust
pub trait SyncCommitmentStore<S>: Send + Sync {
    /// Load the tree state at a specific cursor.
    fn load(
        &self,
        consent_id: &str,
        account_id: &str,
        cursor: &Cursor,
    ) -> impl Future<Output = Result<Option<S>, DomainError>> + Send;

    /// Load the most recent tree state.
    ///
    /// Enabled by orderable cursors: prefix-scan on
    /// `{consent_id}:{account_id}:` + seek-to-last is O(1) in RocksDB
    /// via reverse iterator on prefix.
    fn load_latest(
        &self,
        consent_id: &str,
        account_id: &str,
    ) -> impl Future<Output = Result<Option<(Cursor, S)>, DomainError>> + Send;

    /// Persist tree state at the given cursor.
    fn store(
        &self,
        consent_id: &str,
        account_id: &str,
        cursor: &Cursor,
        state: &S,
    ) -> impl Future<Output = Result<(), DomainError>> + Send;

    /// Delete tree states older than the given cursor.
    ///
    /// Supplements the storage backend's TTL-based eviction with
    /// explicit range-based cleanup. Returns the number of deleted
    /// entries.
    fn gc(
        &self,
        consent_id: &str,
        account_id: &str,
        older_than: &Cursor,
    ) -> impl Future<Output = Result<usize, DomainError>> + Send;
}
```

The current `cursor: &str` parameters become `cursor: &Cursor`.

### SnapshotStore: same signature change

`SnapshotStore` already keys by `(consent_id, account_id, cursor)`. With
orderable cursors, the same benefits apply: prefix-scan returns snapshots
in chronological order, GC by cursor threshold becomes trivial.

The trait signature changes from `cursor: &str` to `cursor: &Cursor`.

## Changes Required

### 1. `bdp-integration`: Cursor type

- Replace `type Cursor = String` with `pub struct Cursor { ... }` in
  `bdp-integration/src/transaction.rs`
- Implement `Ord` (derived, field-order matches byte-order)
- Implement `Display` (hex encoding) and `FromStr` (hex decoding)
- Implement `Serialize`/`Deserialize` for the hex string form
- Replace `NO_CURSOR` constant with `Cursor::initial()`
- Update `After` enum: `Cursor(Cursor)` instead of `Cursor(String)`

### 2. `bdp-sync-commitment`: Store trait

- `SyncCommitmentStore`: change `cursor: &str` to `cursor: &Cursor`,
  add `load_latest` and `gc` methods

### 3. `bdp-sync-adapter`: Store trait and cursor construction

- `SnapshotStore`: change `cursor: &str` to `cursor: &Cursor`
- `TransactionSyncAdapter`: when `BatchLoadingState::Finished(provider_cursor)`
  arrives from the inner `TransactionIntegration`, wrap the provider's opaque
  cursor string into the domain `Cursor` with current wall-clock timestamp
  and sequence counter

### 4. `bdp-sync-commitment`: BatchCommitment

- `BatchCommitment.next_cursor`: change from `String` to `Cursor`

### 5. Provider implementations

- **Yapily**: encode `oldest_mutable_tx` + `end_timestamp` (+ optional HMAC)
  into `provider_payload` bytes instead of building its own full cursor.
  Decode from `cursor.provider_payload()` in `try_from_after`.
- **Fake**: encode `end_timestamp` into `provider_payload` (8 bytes).
- Providers no longer own the cursor string format — they supply and
  consume a `&[u8]` payload.

### 6. Store implementations (`bdp-store`)

- `CommitmentStoreKv`: update key format to use `Cursor::to_string()` (hex),
  implement `load_latest` via reverse prefix iterator (RocksDB) or BTreeMap
  last entry (in-memory), implement `gc` via prefix range delete
- `SnapshotStoreKv`: update key format to use `Cursor::to_string()` (hex)

### 7. gRPC layer

- Update protobuf: `SyncCommitment.next_cursor` field type from `string` to
  `bytes` (or keep as hex-encoded string for readability)
- Update `TransactionGrpcApi` to use `Cursor` type

## Implementation Order

1. Define `Cursor` struct in `bdp-integration` with encode/decode, `Ord`, `Display`
2. Update `After`, `BatchCommitment`, `BatchLoadingState` to use `Cursor`
3. Update store traits (`SyncCommitmentStore`, `SnapshotStore`)
4. Update `TransactionSyncAdapter` to construct domain `Cursor`
5. Update provider implementations (Yapily, Fake)
6. Update store implementations in `bdp-store` (`CommitmentStoreKv`, `SnapshotStoreKv`)
7. Update gRPC layer

Each step should compile before moving to the next.

## Testing Strategy

### Unit tests

- `Cursor` ordering: verify that cursors with increasing timestamps sort
  correctly both as structs (`Ord`) and as hex strings (lexicographic)
- `Cursor` round-trip: encode → hex string → decode → compare
- `Cursor::initial()` sorts before all real cursors
- Same-second ordering: verify sequence counter breaks ties
- Provider payload round-trip: store and retrieve opaque bytes

### Integration tests

- `SyncCommitmentStore::load_latest` returns the most recently stored state
- `SyncCommitmentStore::gc` deletes only states older than threshold
- `SnapshotStore` with ordered cursors: prefix-scan returns chronological order
- End-to-end: two syncs produce cursors where `cursor_1 < cursor_2`

## Security Considerations

### Cursor integrity

If Option C (domain-level HMAC) is adopted, the HMAC covers all cursor fields
including `sync_timestamp` and `sequence`. This prevents:

- **Timestamp manipulation**: an attacker cannot forge a cursor with a future
  timestamp to "jump ahead" in the ordering
- **Replay attacks**: each cursor's HMAC is unique to its full content

The HMAC key should be server-side only, loaded from configuration.

### Provider payload isolation

Provider payloads are opaque bytes. The domain layer does not interpret them.
Providers are responsible for validating their own payload contents on
deserialization (e.g., Yapily validates scope hash).

### Clock monotonicity

The domain layer must ensure `sync_timestamp` never decreases. If the system
clock regresses (NTP adjustment), the implementation should use
`max(last_emitted_timestamp, current_time)` (same strategy as UUIDv7).

## Alternatives Considered

### A. Keep cursors opaque, add separate version number

Add a `sync_version: u64` field to `BatchCommitment` alongside the opaque
cursor. Use `(consent_id, account_id, sync_version)` as the store key.

**Rejected**: requires a separate counter that must be persisted and
incremented atomically. The cursor itself should carry the ordering
information to avoid split-state bugs.

### B. Require providers to produce orderable cursors

Push the ordering requirement down to each provider.

**Rejected**: some providers return opaque cursors from external APIs (Plaid)
that are not orderable. The domain layer must not depend on provider behavior
for a core invariant.

### C. Use UUIDv7 directly as cursor

Generate a UUIDv7 and append the provider payload separately.

**Rejected**: UUIDv7 is 128 bits (16 bytes) with 48 bits of millisecond
timestamp and 74 bits of random/counter. The random bits waste space — we
need those bytes for provider payload. A purpose-built layout is more
space-efficient and carries domain semantics (version field, explicit
provider payload length).

### D. Use base64 encoding instead of hex

Base64 is more compact (64 chars vs 96 chars for 48 bytes).

**Rejected**: standard base64 alphabet (`A-Za-z0-9+/`) does not sort in
ASCII order. Base64url is also not order-preserving. We would need a custom
alphabet (e.g., `0-9A-Za-z` sorted), which is non-standard and error-prone.
Hex is universally understood, debuggable, and order-preserving.
