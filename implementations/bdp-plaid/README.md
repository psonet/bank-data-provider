# bdp-plaid

Plaid bank aggregator implementation for the bank data provider service.
Implements the `ConsentIntegration`, `AccountIntegration`, and
`TransactionSyncIntegration` traits from `bdp-integration` as a
**Path B (native sync)** provider per RFC-0002.

## Architecture

```mermaid
graph TD
    GRPC["gRPC Transport<br/><i>bdp-grpc</i>"]
    PI["PlaidIntegration<br/><i>bdp-plaid</i>"]
    COMMIT["TransactionSyncCommitment<br/><i>bdp-sync-commitment-verkle</i>"]
    PROVER["TransactionSyncProver<br/><i>bdp-sync-prover</i>"]
    STORES["Domain Store Adapters<br/><i>bdp-store</i>"]
    KV["KvStore trait<br/><i>bdp-kv-store</i>"]
    API["Plaid REST API"]
    WH["Webhook Handler<br/><i>ES256 JWT</i>"]

    GRPC --> PROVER
    PROVER --> COMMIT
    COMMIT --> PI
    PI --> STORES
    PI --> API
    WH --> API
    WH --> STORES
    STORES --> KV
```

Path B pipeline (no `TransactionSyncAdapter`, no `SnapshotStore`):

```text
PlaidIntegration (TransactionSyncIntegration)
  -> TransactionSyncCommitment (Verkle tree KZG proofs)
    -> TransactionSyncProver (Ed25519 signing + TEE attestation)
      -> TransactionSyncOrchestrator (consent resolution, pagination)
```

## Key Components

- **API client** generated from the Plaid OpenAPI specification via
  `progenitor` at build time
- **PlaidIntegration** implementing `ConsentIntegration`,
  `AccountIntegration`, and `TransactionSyncIntegration`
- **PlaidCallbackHandler** for Plaid Hosted Link redirect callbacks
- **PlaidWebhookHandler** for ES256 JWT-verified Plaid webhooks
- **HMAC-signed cursors** with base64url JSON serialization
- **Server binary** with HOCON configuration and CLI flags

## Build

The build script (`build.rs`) reads the Plaid OpenAPI specification and
generates a typed Rust client using `progenitor`. Generated code is placed
in `OUT_DIR` and included at compile time.

## Cursor Design

Uses HMAC-SHA256 signed cursors: JSON-serialized pagination state encoded
as base64url with a truncated HMAC for integrity verification.

## Dependencies

| Dependency | Purpose |
|------------|---------|
| `bdp-integration` | Domain traits and types |
| `bdp-core` | Orchestration services |
| `bdp-grpc` | gRPC transport layer |
| `progenitor-client` | Generated API client runtime |
| `reqwest` | HTTP client for Plaid API |
| `sha2` / `hmac` | Cursor signing and body hashing |
| `p256` | ES256 JWT verification for webhooks |
| `hocon` / `clap` | Configuration and CLI |
