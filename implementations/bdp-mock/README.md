# bank-data-provider-mock

Mock bank data provider for development and integration testing. Emulates
the full consent, account, and transaction flow without calling real
banking APIs.

## How It Works

Data is generated deterministically using the `fake` crate with a seeded
RNG derived from `SHA-256(consent_token)`. The same consent token always
produces identical accounts and transactions. Generated data is persisted
in PostgreSQL so it survives server restarts.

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
cargo run -p bdp-mock --bin mock-server

# With config overlay and verbose logging
cargo run -p bdp-mock --bin mock-server -- -c my-config.conf -vvv
```

## Configuration

Uses HOCON configuration with sensible defaults embedded at compile time.
Key settings:

| Setting | Default | Description |
|---------|---------|-------------|
| `mock.grpc.host` / `mock.grpc.port` | `[::1]:8080` | gRPC listen address |
| `mock.store.type` | `inmemory` | Consent/snapshot store (`inmemory` or `sql`) |
| `mock.consent_listen_address` | `[::1]:8081` | HTTP consent page address |
| `mock.consent_public_url` | (falls back to listen address) | Public URL for authorization links |
| `mock.bank_name` | `Mock Bank` | Display name on consent page |
| `mock.generation.*` | varied | Data generation parameters (accounts, transactions, amounts) |

## Modules

| Module | Description |
|--------|-------------|
| `lib.rs` | `MockIntegration` — implements `ConsentIntegration`, `AccountIntegration`, `TransactionIntegration` |
| `config.rs` | `MockConfig`, `DataGenerationConfig` — HOCON-driven configuration |
| `data_store.rs` | `MockBankDataStore` — PostgreSQL store for generated accounts and transactions |
| `generator.rs` | Seeded data generation using `fake` crate with SHA-256 derived RNG seeds |
| `consent_page.rs` | HTML consent authorization page with bank branding (volo-http) |
| `consent_url.rs` | HMAC-SHA256 URL signing, verification, and HTML escaping |

## Data Store

Generated data lives in PostgreSQL with the following tables:

| Table | Key | Content |
|-------|-----|---------|
| `mock_accounts` | `consent_id` | Generated accounts |
| `mock_transactions` | `consent_id`, `account_id` | Generated transactions |
| `mock_consent_state` | `consent_id` | Consent token and expiration |
| `mock_generation_state` | `consent_id` | Generation metadata |

## Architecture

```mermaid
graph TD
    GRPC["gRPC Transport<br/><i>bdp-grpc</i>"]
    MI["MockIntegration<br/><i>bdp-mock</i>"]
    STORES["ConsentStoreKv / SnapshotStoreKv / CommitmentStoreKv<br/><i>bdp-store</i>"]
    KV["KvStore trait<br/><i>bdp-kv-store</i>"]
    BACKENDS["InMemoryBackend / SqlBackend"]
    MDS["MockBankDataStore<br/><i>PostgreSQL</i>"]
    HTTP["HTML Consent Page<br/><i>volo-http</i>"]

    GRPC --> MI
    MI --> STORES
    MI --> MDS
    MI --> HTTP
    STORES --> KV
    KV --> BACKENDS

    style MI fill:#e1f5fe,stroke:#0288d1
```

## Dependencies

| Dependency | Purpose |
|------------|---------|
| `bdp-core` | Domain traits and types |
| `bdp-kv-store` / `bdp-store` | KvStore trait and domain store adapters |
| `bdp-kv-store-inmemory` / `bdp-kv-store-sql` | Storage backends |
| `bdp-grpc` | gRPC transport layer |
| `fake` | Realistic test data generation |
| `rand` / `sha2` | Seeded RNG for deterministic output |
| `sqlx` | PostgreSQL persistence for generated bank data |
| `volo-http` | HTTP server for consent page |
