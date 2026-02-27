# bank-data-provider-fake

Fake bank data provider for development and integration testing. Emulates
the full consent, account, and transaction flow without calling real
banking APIs.

## How It Works

Data is generated deterministically using the `fake` crate with a seeded
RNG derived from `SHA-256(consent_token)`. The same consent token always
produces identical accounts and transactions. Generated data is persisted
in a separate RocksDB instance so it survives server restarts.

## Features

- **Full consent lifecycle**: initialize, authorize (via HTML consent page),
  get status, revoke
- **Deterministic generation**: seeded from consent token for reproducible
  test data
- **Chronological ordering**: transactions are generated in date order using
  random inter-transaction delays (not random absolute timestamps)
- **Configurable volume**: control account count, transaction count, amount
  ranges, date range, pending ratio, funding ratio
- **HTML consent page**: browser-based authorization flow with bank branding
- **Dual server**: gRPC (data API) + HTTP (consent authorization page)
  running concurrently

## Server Binary

```bash
# Run with defaults (in-memory store, localhost:8080 gRPC, localhost:8081 consent page)
cargo run -p bank-data-provider-fake --bin fake-server

# With config overlay and verbose logging
cargo run -p bank-data-provider-fake --bin fake-server -- -c my-config.conf -vvv
```

## Configuration

Uses HOCON configuration with sensible defaults embedded at compile time.
Key settings:

| Setting | Default | Description |
|---------|---------|-------------|
| `fake.grpc.host` / `fake.grpc.port` | `[::1]:8080` | gRPC listen address |
| `fake.store.type` | `inmemory` | Consent/snapshot store (`inmemory` or `rocksdb`) |
| `fake.consent_listen_address` | `[::1]:8081` | HTTP consent page address |
| `fake.bank_data_path` | `/tmp/fake-bank-data` | RocksDB path for generated bank data |
| `fake.bank_name` | `Fake Bank` | Display name on consent page |
| `fake.generation.*` | varied | Data generation parameters (accounts, transactions, amounts) |

## Modules

| Module | Description |
|--------|-------------|
| `lib.rs` | `FakeIntegration` — implements `ConsentIntegration`, `AccountIntegration`, `TransactionIntegration` |
| `config.rs` | `FakeConfig`, `DataGenerationConfig` — HOCON-driven configuration |
| `data_store.rs` | `FakeBankDataStore` — separate RocksDB for generated accounts and transactions |
| `generator.rs` | Seeded data generation using `fake` crate with SHA-256 derived RNG seeds |
| `consent_page.rs` | HTML consent authorization page with bank branding (volo-http) |

## Data Store

Generated data lives in a separate RocksDB instance (distinct from the
consent/snapshot store) with two column families:

| Column Family | Key | Value |
|---------------|-----|-------|
| `fake_accounts` | `{consent_token}` | JSON `Vec<SerializableAccount>` |
| `fake_transactions` | `{consent_token}:{account_id}` | JSON `Vec<SerializableTransaction>` |

Data is generated lazily on first access and cached in RocksDB for
subsequent requests.

## Architecture

```mermaid
graph TD
    GRPC["gRPC Transport<br/><i>bdp-grpc</i>"]
    FI["FakeIntegration<br/><i>bdp-fake</i>"]
    STORES["ConsentStoreKv / SnapshotStoreKv / CommitmentStoreKv<br/><i>bdp-store</i>"]
    KV["KvStore trait<br/><i>bdp-kv-store</i>"]
    BACKENDS["InMemoryBackend / RocksDbBackend"]
    FDS["FakeBankDataStore<br/><i>separate RocksDB</i>"]
    HTTP["HTML Consent Page<br/><i>volo-http</i>"]

    GRPC --> FI
    FI --> STORES
    FI --> FDS
    FI --> HTTP
    STORES --> KV
    KV --> BACKENDS

    style FI fill:#e1f5fe,stroke:#0288d1
```

## Dependencies

| Dependency | Purpose |
|------------|---------|
| `bdp-core` | Domain traits and types |
| `bdp-kv-store` / `bdp-store` | KvStore trait and domain store adapters |
| `bdp-kv-store-inmemory` / `bdp-kv-store-rocksdb` | Storage backends |
| `bdp-grpc` | gRPC transport layer |
| `fake` | Realistic test data generation |
| `rand` / `sha2` | Seeded RNG for deterministic output |
| `rocksdb` | Persistent storage for generated bank data (separate from consent store) |
| `volo-http` | HTTP server for consent page |
