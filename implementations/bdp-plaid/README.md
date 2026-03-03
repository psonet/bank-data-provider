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
  (`GET /callback/{consent_id}`) with per-consent routing for safe
  concurrent consent flows
- **PlaidWebhookHandler** for ES256 JWT-verified Plaid webhooks
- **Compact binary cursors** — scope hash + Plaid cursor + HMAC-SHA256,
  base58-encoded (mirrors the Yapily cursor pattern)
- **Server binary** with HOCON configuration and CLI flags

## Build

The build script (`build.rs`) reads the Plaid OpenAPI specification and
generates a typed Rust client using `progenitor`. Generated code is placed
in `OUT_DIR` and included at compile time.

## Cursor Design

Compact binary format mirroring the Yapily cursor:

```text
base58( scope_hash_8bytes || plaid_cursor_utf8 || hmac_tag_16bytes )
```

- **scope_hash** (u64 LE): `DefaultHasher(consent_id || "|" || account_id)`
- **plaid_cursor**: raw Plaid `/transactions/sync` cursor as UTF-8
- **hmac_tag**: truncated HMAC-SHA256 (16 bytes) for tamper detection

Full consent_id/account_id strings are NOT stored in the cursor — only
their hash. Scope validation recomputes the hash at the call site.

## Callback Design

Each consent gets a unique callback URL: `{base_url}/{consent_id}`. The
`consent_id` is embedded in the path when creating the Plaid link token,
and extracted via `PathParams` on redirect. This enables safe concurrent
consent flows — no `find_by` scans.

If the user selects an institution that is not in the BIC mapping, the
callback handler revokes the Plaid Item (`/item/remove`) and moves the
consent to `Error` status.

## Dependencies

| Dependency | Purpose |
|------------|---------|
| `bdp-integration` | Domain traits and types |
| `bdp-core` | Orchestration services |
| `bdp-grpc` | gRPC transport layer |
| `progenitor-client` | Generated API client runtime |
| `reqwest` | HTTP client for Plaid API |
| `sha2` / `hmac` | Cursor HMAC signing and webhook body hashing |
| `b58` | Base58 encoding for compact cursors |
| `p256` | ES256 JWT verification for webhooks |
| `hocon` / `clap` | Configuration and CLI |
