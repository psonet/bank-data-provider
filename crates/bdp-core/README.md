# bdp-core

Domain logic crate for the Bank Data Provider service. Defines the traits,
types, orchestration services, and error types that every provider
implementation builds on. This crate has **no dependency on gRPC, HTTP, or
any specific bank aggregator SDK** -- it is pure domain logic.

## Architecture

The crate follows a **three-layer design** where each layer has a single
responsibility:

```mermaid
graph TD
    GRPC["gRPC / HTTP"]
    ORCH["Orchestration Services<br/>(ConsentService, AccountService,<br/>TransactionSyncService)"]
    CONSENT_STORE["ConsentStore trait<br/><i>persistence for consent records</i>"]
    INT["Integration traits<br/><i>provider API calls</i>"]
    KV["KvStore-backed adapters<br/><i>bdp-store</i>"]

    GRPC --> ORCH
    ORCH --> CONSENT_STORE
    ORCH --> INT
    CONSENT_STORE -.->|"implemented by"| KV

    style ORCH fill:#e1f5fe,stroke:#0288d1
```

1. **Integration traits** (`integration/`) -- abstract the bank/aggregator
   API. Each provider crate (Yapily, Plaid, ...) implements these traits.
2. **Orchestration services** (`consent.rs`, `account.rs`, `transaction.rs`)
   -- coordinate between integration and storage, enforce business rules
   (duplicate prevention, status validation, auth resolution).
3. **gRPC wrappers** (in `bank-data-provider-grpc`) -- thin adapters that
   map domain types to protobuf messages and domain errors to gRPC Status
   codes. Not part of this crate.

## Modules

### `consent.rs`

Consent lifecycle management: creation, status queries, revocation, recovery,
and access-token resolution.

| Item | Role |
|------|------|
| `ConsentOperations` | Trait exposing the five consent operations |
| `ConsentService<P, S>` | Orchestration service implementing the trait |
| `ConsentStore<D>` | Generic persistence trait (provider-specific data `D`) |
| `ConsentRecord<D>` | Record persisted in the store |
| `ConsentRecordStatus` | Store-level status enum |
| `ConsentStatus` | Domain-level status enum |
| `ConsentError` | Domain error with typed variants |
| `ConsentInitResult` | Result of consent initialization |
| `ConsentInfo` | Full consent information |
| `ConsentRecoverResult` | Result of consent recovery |

`ConsentService` is generic over two type parameters:

- `P: ConsentIntegration` -- provider API calls (initialize, revoke, etc.)
- `S: ConsentStore<P::ProviderData>` -- persistence backend

### `account.rs`

Account listing under a consent.

| Item | Role |
|------|------|
| `AccountOperations` | Trait with `list_accounts(consent_id)` |
| `AccountService<C, A>` | Orchestration: resolves auth, delegates to provider |
| `Account` | Domain type (id, name, official_name, mask, urn) |
| `AccountError` | Domain error with typed variants |

`AccountService` is generic over:

- `C: ConsentOperations` -- resolves consent auth tokens
- `A: AccountIntegration` -- lists accounts from the bank API

### `transaction.rs`

Streaming transaction loading with cursor-based pagination.

| Item | Role |
|------|------|
| `TransactionSyncService<C, B>` | Streaming loader with bounded-channel backpressure |
| `LoadHandle` | Return type: transaction receiver + cursor join-handle |
| `Transaction` | Domain type (id, bic, amount, dates, status) |
| `TransactionStatus` | Unspecified, Pending, Posted, Cancelled |
| `After` | Starting position: `Cursor(String)` or `StartDate(DateTime)` |
| `Cursor` | Type alias for `String` (opaque pagination token) |
| `TransactionError` | Domain error with typed variants |

`TransactionSyncService` spawns a background task that pages through bank API
results and emits transactions to a bounded channel (buffer size 16). The
bank is only queried when the consumer reads from the channel, providing
natural backpressure.

### `integration/`

Provider-facing traits. Each provider implements all three:

| Trait | Methods |
|-------|---------|
| `ConsentIntegration` | `initialize`, `get_consent_status`, `revoke`, `recover`, `consent_access_token` |
| `TransactionIntegration` | `load_batch` |
| `AccountIntegration` | `list_accounts` |

`ConsentIntegration` and `TransactionIntegration` have **associated types**:

- `ConsentIntegration::ProviderData` -- provider-specific data stored with
  each consent (e.g. Yapily user UUID, consent token, institution ID).
- `TransactionIntegration::BatchInfo` -- provider-specific pagination state
  implementing the `BatchInfo` trait.

### `types/`

Shared value types.

| Type | Description |
|------|-------------|
| `Money` | Monetary amount with atto-scale precision (10^-18). Avoids IEEE 754 rounding. Supports arithmetic with overflow/underflow checks. |

## Authentication Flow

All data operations (accounts, transactions) require a **consent token**.
The token is resolved once at the service level before any provider call:

```mermaid
sequenceDiagram
    participant gRPC as gRPC request
    participant Svc as Service<br/>(AccountService / TransactionSyncService)
    participant CO as ConsentOperations
    participant CS as ConsentStore
    participant CI as ConsentIntegration

    gRPC->>Svc: consent_id
    Svc->>CO: get_auth_token(consent_id)
    CO->>CS: get_by_id(consent_id)
    CS-->>CO: ConsentRecord
    CO->>CI: consent_access_token(&provider_data)
    CI-->>CO: Option<String>
    CO-->>Svc: Option<String>
    alt None
        Svc-->>gRPC: ConsentTokenUnavailable error
    else Some(token)
        Svc->>Svc: pass to Integration trait method
    end
```

Providers never touch the consent store directly for data operations.
The store is only accessed during consent lifecycle operations.

## Error Design

Each domain has its own error enum using `thiserror`. All errors implement
`From<anyhow::Error>` (mapped to `Internal`) and cross-domain conversions
where applicable (e.g. `ConsentError::ConsentNotFound` maps to
`AccountError::ConsentNotFound`).

The gRPC layer (separate crate) maps each domain error variant to a gRPC
status code with typed error details packed as `google.protobuf.Any`.

## Async Trait Pattern

All trait methods use **RPITIT** (Return Position Impl Trait In Trait):

```rust
fn method(&self) -> impl Future<Output = Result<T, E>> + Send;
```

This guarantees `Send` futures, which is required by `tokio::spawn` (used in
`TransactionSyncService`) and `volo-grpc` service handlers. Plain `async fn` in
traits does not guarantee `Send`.

Implementations use `async fn` in the impl block (desugared by the compiler).

## Testing

The crate uses [mockall](https://github.com/asomers/mockall) for test mocks.
Because all traits use RPITIT with explicit `+ Send` bounds, mocks are
defined with the `mock!` macro (not `#[automock]`):

```rust
mockall::mock! {
    ConsentOps {}
    impl ConsentOperations for ConsentOps {
        fn get_auth_token(&self, consent_id: &str)
            -> impl Future<Output = Result<Option<String>, ConsentError>> + Send;
        // ... all trait methods
    }
}
```

## Dependencies

| Dependency | Purpose |
|------------|---------|
| `tokio` | Async runtime, channels, spawn |
| `tokio-stream` | Stream utilities |
| `chrono` | Date/time types |
| `anyhow` | Error context in store trait |
| `thiserror` | Derive for domain errors |
| `iso4217-static` | Currency validation for Money type |
| `mockall` (dev) | Test mocking |
