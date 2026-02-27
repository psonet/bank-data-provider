# bdp-yapily

Yapily bank aggregator integration. Implements `ConsentIntegration`,
`AccountIntegration`, and `TransactionIntegration` from `bdp-core`,
providing cursor-based paginated transaction loading with pending
transaction tracking across batches.

## Architecture

```mermaid
graph TD
    GRPC["gRPC Transport<br/><i>bdp-grpc</i>"]
    YI["YapilyIntegration<br/><i>bdp-yapily</i>"]
    STORES["ConsentStoreKv / SnapshotStoreKv / CommitmentStoreKv<br/><i>bdp-store</i>"]
    KV["KvStore trait<br/><i>bdp-kv-store</i>"]
    BACKENDS["InMemoryBackend / RocksDbBackend"]
    API["Yapily REST API"]

    GRPC --> YI
    YI --> STORES
    YI --> API
    STORES --> KV
    KV --> BACKENDS

    style YI fill:#e1f5fe,stroke:#0288d1
```

## Key Components

| Component | Purpose |
|-----------|---------|
| `YapilyIntegration` | Main provider struct implementing all three integration traits |
| `YapilyBatchInfo` | Batch state: current cursor, start date, oldest pending date, offset |
| `CursorState` | Encoded cursor: scope hash, oldest pending timestamp, end timestamp |
| `YapilyClient` | Generated API client via `progenitor` from Yapily OpenAPI specification |

## Batch Loading Flow

1. **Cursor validation** -- decode and verify HMAC integrity, validate scope
   hash against `consent_id` + `account_id`
2. **Start date determination** -- from `oldest_pending_tx` (to reload pending
   transactions) or `end_timestamp` (clean resume)
3. **API request** -- query Yapily with date range, offset pagination, 100 tx
   per batch, `include_pending = true`
4. **Pending tracking** -- track oldest pending transaction across batches;
   store in cursor for future syncs
5. **Cursor emission** -- on final batch, encode new `CursorState` with
   Base58 + truncated HMAC-SHA256

## Cursor Design

Compact binary structure (40 bytes) encoded as Base58:

```
[0..8)   scope_hash        u64 LE  - hash(consent_id || "|" || account_id)
[8..16)  oldest_pending    i64 LE  - oldest pending transaction timestamp; 0 = none
[16..24) end_timestamp     i64 LE  - end of period timestamp
[24..40) hmac              [u8;16] - truncated HMAC-SHA256 for integrity
```

## Server Binary

```bash
# Run with defaults (in-memory store, localhost:8080 gRPC)
cargo run -p bdp-yapily --bin yapily-server

# With config overlay and verbose logging
cargo run -p bdp-yapily --bin yapily-server -- -c my-config.conf -vvv
```

The server binary composes the full pipeline: `YapilyIntegration` ->
`TransactionSyncAdapter` -> `TransactionSyncCommitment` ->
`TransactionSyncOrchestrator` -> gRPC, backed by `KvStore`-based
persistence (`InMemoryBackend` or `RocksDbBackend`).

## Dependencies

| Dependency | Purpose |
|------------|---------|
| `bdp-core` | Domain traits and types |
| `bdp-kv-store` / `bdp-store` | KvStore trait and domain store adapters |
| `bdp-kv-store-inmemory` / `bdp-kv-store-rocksdb` | Storage backends |
| `bdp-grpc` | gRPC transport layer |
| `bdp-sync-adapter` / `bdp-sync-commitment` | Sync pipeline and commitment proofs |
| `progenitor-client` / `reqwest` | Generated API client + HTTP runtime |
| `b58` / `sha2` / `hmac` | Cursor serialization and signing |
| `hocon` / `clap` | Configuration and CLI |

## Testing

```bash
cargo test -p bdp-yapily
```

Tests cover cursor roundtrip encoding/decoding, HMAC tamper detection, scope
validation, and full integration tests against a `wiremock` mock server.
