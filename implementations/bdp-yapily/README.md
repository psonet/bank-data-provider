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
    BACKENDS["InMemoryBackend / SqlKvStore"]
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
`TransactionSyncFingerprinter` -> `TransactionSyncProver` ->
`TransactionSyncOrchestrator` -> gRPC, backed by `KvStore`-based
persistence (`InMemoryBackend` or `SqlKvStore`).

## Tools

### `yapily-institutions`

CLI that generates a HOCON catalog of Yapily-supported financial institutions
from the live `/institutions` API. It is the Yapily counterpart of
`plaid-institutions` and emits the **same record shape** — only the
bank-identifier scheme differs (`bic:` here, `aba:` for Plaid). Every
institution Yapily supports that carries at least one valid BIC is kept, one
compact record each.

It shares the record model, override merge, HOCON formatting, and common CLI
flags with `plaid-institutions` via the `bdp-institution-catalog` crate — the
two tools accept the same common flags (`--client-id`, `--secret`, `--base-url`,
`--override`, `--output`). For Yapily, `--client-id`/`--secret` are the
application key/secret.

```bash
cargo run -p bdp-yapily --bin yapily-institutions -- \
    --client-id YOUR_KEY --secret YOUR_SECRET \
    --output resources/institutions.conf
```

Record keys: `iid` (institution id), `c` (country codes), `name` (official
name, from Yapily `fullName`), optional `brand`, and `gids` (global bank
identifiers in canonical `scheme:value` form). `brand` is the Yapily short
`name` when present (normalized to strip legal-entity suffixes like `plc`,
`S.A.`, `GmbH`), otherwise derived from the name; it is omitted when unknown or
identical to `name`:

```hocon
institutions = [
  {iid:"hsbc",c:["GB","IE"],name:"HSBC Holdings plc",brand:"HSBC",gids:["bic:HBUKGB4B","bic:HSBCIE2D"]}
  {iid:"modelo-sandbox",c:["GB"],name:"Modelo Bank",gids:["bic:MODLGB21"]}
]
```

**Override CSV (`--override`).** Same mechanism as `plaid-institutions`: a CSV
keyed by institution id (`iid`/`institution_id`) whose columns (`c`, `name`,
`brand`, `gids`) replace API-derived values and can supply missing ones (`c`,
`gids` are `;`-separated; unrecognized columns ignored). The "must have a gid"
filter runs after the merge, so an override supplying `gids` rescues a record.

**Dropped institutions (`--dropped-output`).** Institutions that end up with no
`gids` (e.g. no valid BIC) are dropped from the catalog. Pass
`--dropped-output FILE` to write them as an override-ready CSV
(`iid,c,name,brand,gids`); fill in the `gids` column and feed the file back via
`--override` to include them.

Flags: `--client-id`, `--secret`, `--base-url` (default
`https://api.yapily.com`), `--override` (repeatable override CSV),
`--dropped-output` (no-gid institutions as an override CSV), `--output` (omit to
write to stdout).

## Dependencies

| Dependency | Purpose |
|------------|---------|
| `bdp-core` | Domain traits and types |
| `bdp-kv-store` / `bdp-store` | KvStore trait and domain store adapters |
| `bdp-kv-store-inmemory` / `bdp-kv-store-sql` | Storage backends |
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
