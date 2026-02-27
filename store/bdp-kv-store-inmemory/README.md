# bdp-kv-store-inmemory

In-memory `KvStore` backend for testing and development. Uses `HashMap` with
`RwLock` for each namespace. Supports optional per-namespace TTL with
expiration enforced on reads.

## Architecture

```mermaid
graph TD
    DOMAIN["Domain Adapters<br/><i>bdp-store</i>"]
    KV["KvStore trait<br/><i>bdp-kv-store</i>"]
    MEM["InMemoryBackend<br/><i>bdp-kv-store-inmemory</i>"]

    DOMAIN --> KV
    KV --> MEM

    style MEM fill:#e1f5fe,stroke:#0288d1
```

## Primary Types

| Type | Purpose |
|------|---------|
| `InMemoryBackend` | Factory: opens all namespaces from `NamespaceConfig` slices |
| `InMemoryNamespace` | `KvStore` implementation -- cloneable handle to a single namespace |

## Usage

```rust
use bdp_kv_store::NamespaceConfig;
use bdp_kv_store_inmemory::InMemoryBackend;
use std::time::Duration;

let backend = InMemoryBackend::open(&[
    NamespaceConfig::new("consent_records"),
    NamespaceConfig::new("snapshots").with_ttl(Duration::from_secs(3600)),
]);

let records = backend.namespace("consent_records");
let snapshots = backend.namespace("snapshots");
// records and snapshots implement KvStore
```

## TTL Behavior

- **`get()`** -- returns `None` for expired entries (lazy eviction)
- **`list_all()`** -- filters out expired entries
- **`put()`** -- evicts all expired entries in the namespace before inserting
- Each entry is timestamped at insertion; expiry = `insertion_time + ttl`

## Dependencies

| Dependency | Purpose |
|------------|---------|
| `bdp-kv-store` | `KvStore` trait, `NamespaceConfig`, `KvError` |
| `tokio` | `RwLock` for async-safe concurrent access |
