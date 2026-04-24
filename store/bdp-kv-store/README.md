# bdp-kv-store

Backend-agnostic key-value store trait. Defines the `KvStore` interface that
all persistence backends (in-memory, SQL/Postgres, and any future backends)
implement. Domain stores (consent, snapshot, commitment) depend only on this
trait, never on a specific backend.

## Architecture

```mermaid
graph TD
    DOMAIN["Domain Adapters<br/><i>bdp-store</i>"]
    KV["KvStore trait<br/><i>bdp-kv-store</i>"]
    MEM["InMemoryBackend<br/><i>bdp-kv-store-inmemory</i>"]
    SQL["SqlKvStore<br/><i>bdp-kv-store-sql</i>"]
    FUTURE["Future backends<br/><i>Redis, S3, ...</i>"]

    DOMAIN --> KV
    KV --> MEM
    KV --> SQL
    KV --> FUTURE

    style KV fill:#e1f5fe,stroke:#0288d1
    style FUTURE stroke-dasharray: 5 5
```

## Primary Exports

| Item | Purpose |
|------|---------|
| `KvStore` | Async trait: `get`, `put`, `delete`, `list_all` on raw `&[u8]` keys and `Vec<u8>` values |
| `NamespaceConfig` | Declares a namespace with an optional TTL duration |
| `KvError` | Error type with `Serialization` and `Backend` variants |

### `KvStore` trait

```rust
pub trait KvStore: Send + Sync {
    fn get(&self, key: &[u8]) -> impl Future<Output = Result<Option<Vec<u8>>, KvError>> + Send;
    fn put(&self, key: &[u8], value: &[u8]) -> impl Future<Output = Result<(), KvError>> + Send;
    fn delete(&self, key: &[u8]) -> impl Future<Output = Result<(), KvError>> + Send;
    fn list_all(&self) -> impl Future<Output = Result<Vec<(Vec<u8>, Vec<u8>)>, KvError>> + Send;
}
```

Values are raw bytes -- serialization is the caller's responsibility. This
keeps the trait minimal and backend-independent.

### `NamespaceConfig`

Each namespace maps to a backend-specific isolation unit: a SQL table
(one per namespace), a Redis key prefix, or a separate `HashMap`.

```rust
let configs = vec![
    NamespaceConfig::new("consent_records"),
    NamespaceConfig::new("snapshots").with_ttl(Duration::from_secs(86400 * 21)),
];
```

## Test Utilities

The `test-utils` feature flag exposes generic test functions that any backend
can reuse to verify `KvStore` contract compliance:

```toml
[dev-dependencies]
bdp-kv-store = { workspace = true, features = ["test-utils"] }
```

Available test functions: `test_basic_roundtrip`, `test_get_missing_returns_none`,
`test_put_overwrites`, `test_delete`, `test_delete_missing_is_noop`,
`test_list_all`, `test_list_all_empty`.

## Dependencies

| Dependency | Purpose |
|------------|---------|
| `thiserror` | `KvError` derive |
