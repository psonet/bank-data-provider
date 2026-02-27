# bdp-plaid

Plaid bank aggregator implementation for the bank data provider service.
Implements the `ConsentIntegration`, `AccountIntegration`, and
`TransactionIntegration` traits from `bdp-core`.

> **Status: Work in Progress** -- The integration traits are implemented but
> the server binary is partially stubbed. See the `todo!()` in
> `src/bin/plaid-server.rs`.

## Architecture

```mermaid
graph TD
    GRPC["gRPC Transport<br/><i>bdp-grpc</i>"]
    PI["PlaidIntegration<br/><i>bdp-plaid</i>"]
    STORES["Domain Store Adapters<br/><i>bdp-store</i>"]
    KV["KvStore trait<br/><i>bdp-kv-store</i>"]
    API["Plaid REST API"]

    GRPC --> PI
    PI --> STORES
    PI --> API
    STORES --> KV

    style PI fill:#e1f5fe,stroke:#0288d1
```

Follows the same pattern as the Yapily provider:

- **API client** generated from the Plaid OpenAPI specification via
  `progenitor` at build time
- **Integration structs** implementing all three core traits
- **HMAC-signed cursors** for tamper-proof pagination state
- **Server binary** with HOCON configuration and CLI flags

## Build

The build script (`build.rs`) reads the Plaid OpenAPI specification and
generates a typed Rust client using `progenitor`. Generated code is placed
in `OUT_DIR` and included at compile time.

## Cursor Design

Uses the same HMAC-SHA256 signed cursor format as Yapily: a compact binary
encoding with Base58 serialization containing pagination state and a
truncated HMAC for integrity verification.

## Dependencies

| Dependency | Purpose |
|------------|---------|
| `bdp-core` | Domain traits and types |
| `bdp-grpc` | gRPC transport layer |
| `progenitor-client` | Generated API client runtime |
| `reqwest` | HTTP client for Plaid API |
| `b58` / `sha2` / `hmac` | Cursor serialization and signing |
| `hocon` / `clap` | Configuration and CLI |
