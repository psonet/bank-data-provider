# bdp-store

Domain store adapters that implement the service-layer persistence traits
(`ConsentStore`, `SnapshotStore`, `SyncCommitmentStore`) on top of any
`KvStore` backend. Each adapter handles key formation, bincode serialization,
and delegates raw byte I/O to the underlying `KvStore`.

## Architecture

```mermaid
graph TD
    CS["ConsentService<br/><i>bdp-core</i>"]
    TSA["TransactionSyncAdapter<br/><i>bdp-sync-adapter</i>"]
    TSC["TransactionSyncCommitment<br/><i>bdp-sync-adapter</i>"]

    CSK["ConsentStoreKv"]
    SSK["SnapshotStoreKv"]
    CMK["CommitmentStoreKv"]

    KV["KvStore trait<br/><i>bdp-kv-store</i>"]

    CS --> CSK
    TSA --> SSK
    TSC --> CMK
    CSK --> KV
    SSK --> KV
    CMK --> KV

    style CSK fill:#e1f5fe,stroke:#0288d1
    style SSK fill:#e1f5fe,stroke:#0288d1
    style CMK fill:#e1f5fe,stroke:#0288d1
```

## Adapters

### `ConsentStoreKv<S: KvStore>`

Implements `ConsentStore<D>` from `bdp-core`. Uses **two** `KvStore`
namespaces:

| Namespace | Key | Value | Purpose |
|-----------|-----|-------|---------|
| `consent_records` | `consent_id` bytes | bincode `ConsentRecord<D>` | Primary consent storage |
| `pending_index` | `{installation_id}:{institution_id}` bytes | `consent_id` bytes | Fast lookup by installation + institution |

The pending index enables efficient `find_pending_by_installation_and_institution`
without scanning all records. Stale index entries (pointing to non-pending
consents) are cleaned up on read.

### `SnapshotStoreKv<S: KvStore>`

Implements `SnapshotStore` from `bdp-sync-adapter`.

| Key | Value |
|-----|-------|
| `{consent_id}:{account_id}:{cursor}` bytes | bincode `Snapshot` |

### `CommitmentStoreKv<S: KvStore, State>`

Implements `SyncCommitmentStore<State>` from `bdp-sync-commitment`.

| Key | Value |
|-----|-------|
| `{consent_id}:{account_id}:{cursor}` bytes | bincode `State` |

Retention is handled by the backend's TTL -- the adapter does not perform
manual eviction.

## Usage

```rust
use bdp_kv_store::NamespaceConfig;
use bdp_kv_store_inmemory::InMemoryBackend;
use bdp_store::{ConsentStoreKv, SnapshotStoreKv, CommitmentStoreKv};

let backend = InMemoryBackend::open(&[
    NamespaceConfig::new("consent_records"),
    NamespaceConfig::new("pending_index"),
    NamespaceConfig::new("snapshots"),
    NamespaceConfig::new("sync_state"),
]);

let consent_store = ConsentStoreKv::new(
    backend.namespace("consent_records"),
    backend.namespace("pending_index"),
);
let snapshot_store = SnapshotStoreKv::new(backend.namespace("snapshots"));
let commitment_store = CommitmentStoreKv::<_, MyState>::new(
    backend.namespace("sync_state"),
);
```

## Dependencies

| Dependency | Purpose |
|------------|---------|
| `bdp-kv-store` | `KvStore` trait |
| `bdp-core` | `ConsentStore` trait, `ConsentRecord`, domain error types |
| `bdp-integration` | `DomainError` |
| `bdp-sync-adapter` | `SnapshotStore` trait |
| `bdp-sync-commitment` | `SyncCommitmentStore` trait |
| `bincode` | Serialization for all domain types |
| `serde` | Serialize/Deserialize bounds |
