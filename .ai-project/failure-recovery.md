---
description: Write-on-finish semantics, tree rollback, channel consumption, state versioning, migration, bootstrap, KvStore contracts
alwaysApply: true
---

# Failure, Recovery & State Management

---

## Failure & Recovery

### REQ-F1: Write-on-finish semantics `[CONVENTION]`

Store mutations (`snapshot_store.store()`, `commitment_store.store()`)
must happen **only** in the `BatchLoadingState::Finished` branch, never
in `HasMore`. If the pipeline fails before the final batch, no state is
persisted. The next sync retries from the previous cursor's state.

### REQ-F2: Commitment tree rollback `[CONVENTION]`

If the pipeline fails mid-sync, the commitment tree state from the
previous cursor remains intact. Tree state shares the same
write-on-finish semantics as snapshots.

### REQ-F3: Partial channel consumption `[CONVENTION]`

If the orchestrator's `mpsc::Receiver` is dropped (client disconnect),
the spawned pagination task must detect the closed channel and stop. No
state is persisted for an incomplete sync.

---

## State Management

### REQ-S1: State versioning `[NOT ENFORCED]`

> Extends AR-5

Every serialized state format must include a version byte or tag as the
first byte of the serialized payload. When the format changes, increment
the version. Deserializers read the version byte first and dispatch to
the appropriate parser.

Formats currently lacking explicit versioning:
- `Snapshot` (`HashMap<String, [u8; 32]>`) — bincode, no header
- `VerkleTreeState` — bincode + ark-serialize, no header
- `ConsentRecord<D>` — bincode, no header
- `Cursor` (RFC-0005 proposes a version byte, not yet implemented)
- Provider binary cursors (Plaid, Yapily) — implicit version via HMAC
  key name only

### REQ-S1a: Migration strategy per data category `[NOT ENFORCED]`

Data formats fall into three categories with different migration rules:

**Category A — Ephemeral stores (snapshots, sync_state):**
Migration strategy: **passive TTL-based expiry**. New code writes the
new format; reads must support both old and new formats (dual-version
deserialization). Old entries expire naturally via RocksDB TTL (default
21 days). After one TTL cycle, all data is in the new format. No
explicit rewrite migration is needed.

Rules:
- The deserializer must try the current version first, then fall back
  to the previous version.
- The serializer always writes the current (newest) version.
- Both versions must be supported for at least one full TTL period
  after deployment.
- The old-format fallback path may be removed only after confirming
  no old-format data remains (i.e., TTL has elapsed since the last
  old-format write).

**Category B — Persistent stores (consent_records, pending_index):**
Migration strategy: **explicit migration**. These stores have no TTL,
so old data persists indefinitely. When the format changes:

1. Add a `migrate_v{N-1}_to_v{N}` function.
2. Run migration at startup or as a one-time administrative operation
   that scans all keys, deserializes with the old format, re-serializes
   with the new format, and overwrites.
3. The migration must be **idempotent** — running it twice produces
   the same result.
4. Until migration is complete, reads must support both formats
   (dual-version deserialization).

**Category C — Client-held cursors:**
Migration strategy: **dual-version support with graceful rejection**.
Cursors are opaque tokens held by external clients. When the format
changes:

1. New cursors are issued in the new format.
2. Old cursors received from clients must be decoded using the old
   format (dual-version deserialization) for a transition period.
3. If an old cursor cannot be decoded (e.g., after store data it
   references has expired), return `DomainError::InvalidCursor` and
   the client resumes from `StartDate` or `NO_CURSOR`.
4. The transition period should be at least as long as the TTL for
   the data the cursor references (21 days default).

### REQ-S2: Bootstrap contract `[CONVENTION]`

A fresh instance has empty stores. The first sync for any
`(consent_id, account_id)` uses `NO_CURSOR` / `INITIAL_CURSOR`:

- `SnapshotStore.load()` returns `None` → adapter treats as initial
  sync (all transactions are `Added`).
- `SyncCommitmentStore.load()` returns `None` → new empty tree via
  `SyncCommitment::new()`.
- No explicit initialization step is required beyond providing valid
  store backends.

### REQ-S3: KvStore backend contract compliance `[TEST]`

All `KvStore` backend implementations must pass the contract tests in
`bdp-kv-store::test_utils`:

- `test_basic_roundtrip`
- `test_get_missing_returns_none`
- `test_put_overwrites`
- `test_delete`
- `test_delete_missing_is_noop`
- `test_list_all`
- `test_list_all_empty`

---

## Enforcement Summary

| Status | Count | Rules |
|--------|-------|-------|
| `[TEST]` | 1 | REQ-S3 |
| `[CONVENTION]` | 4 | REQ-F1, REQ-F2, REQ-F3, REQ-S2 |
| `[NOT ENFORCED]` | 2 | REQ-S1, REQ-S1a |
