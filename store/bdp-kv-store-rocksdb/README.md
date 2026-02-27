# bdp-kv-store-rocksdb

Production `KvStore` backend using RocksDB with native per-column-family TTL.
Each namespace maps to a RocksDB column family with its own TTL configuration.

## Architecture

```mermaid
graph TD
    DOMAIN["Domain Adapters<br/><i>bdp-store</i>"]
    KV["KvStore trait<br/><i>bdp-kv-store</i>"]
    ROCKS["RocksDbBackend<br/><i>bdp-kv-store-rocksdb</i>"]
    DB[("RocksDB<br/>Column Families")]

    DOMAIN --> KV
    KV --> ROCKS
    ROCKS --> DB

    style ROCKS fill:#e1f5fe,stroke:#0288d1
```

## Primary Types

| Type | Purpose |
|------|---------|
| `RocksDbBackend` | Factory: opens a RocksDB instance with per-CF TTL configuration |
| `RocksDbNamespace` | `KvStore` implementation -- cloneable handle scoped to one column family |

## Usage

```rust
use bdp_kv_store::NamespaceConfig;
use bdp_kv_store_rocksdb::RocksDbBackend;
use std::time::Duration;

let backend = RocksDbBackend::open("/tmp/my-db", &[
    NamespaceConfig::new("consent_records"),                          // no TTL
    NamespaceConfig::new("snapshots").with_ttl(Duration::from_secs(86400 * 21)),  // 21-day TTL
    NamespaceConfig::new("sync_state").with_ttl(Duration::from_secs(86400 * 21)), // 21-day TTL
]).expect("failed to open RocksDB");

let records = backend.namespace("consent_records");
let snapshots = backend.namespace("snapshots");
```

## TTL Design

Uses `DB::open_cf_descriptors_with_ttl()` from `rocksdb 0.24`:

- **No TTL** -- `ColumnFamilyTtl::Disabled` (data persists indefinitely)
- **With TTL** -- `ColumnFamilyTtl::Duration(d)` (RocksDB compaction removes
  expired entries automatically)

RocksDB handles eviction natively during compaction -- no manual timestamp
encoding or prefix-scan cleanup is needed.

## Dependencies

| Dependency | Purpose |
|------------|---------|
| `bdp-kv-store` | `KvStore` trait, `NamespaceConfig`, `KvError` |
| `rocksdb` | RocksDB bindings with per-CF TTL support |
| `anyhow` | Error context for RocksDB operations |
