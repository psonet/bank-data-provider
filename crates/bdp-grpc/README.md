# bdp-grpc

gRPC transport layer for the bank data provider. Wraps domain services from
`bdp-core` and exposes them as gRPC endpoints using
[volo-grpc](https://github.com/cloudwego/volo).

## Architecture

```mermaid
graph TD
    CLIENT["CLI / External Client"]
    GRPC["gRPC Service Impls<br/><i>bdp-grpc</i>"]
    CS["ConsentService<br/><i>bdp-core</i>"]
    AS["AccountService<br/><i>bdp-core</i>"]
    TSO["TransactionSyncOrchestrator<br/><i>bdp-sync-adapter</i>"]

    CLIENT -->|"gRPC"| GRPC
    GRPC --> CS
    GRPC --> AS
    GRPC --> TSO

    style GRPC fill:#e1f5fe,stroke:#0288d1
```

## Modules

| Module | Description                                                                  |
|---|------------------------------------------------------------------------------|
| `consent_service` | `ConsentServiceGrpcApi<CS>` — consent lifecycle (init, get, revoke, recover) |
| `account_service` | `AccountServiceGrpcApi<S>` — account listing                                 |
| `transaction_service` | `TransactionGrpcApi<C, B>` — server-side streaming transaction loading       |
| `error` | `DomainError` → `volo_grpc::Status` mapping with typed proto error details   |
| `config` | `GrpcServerConfig` — serde-driven HTTP/2 server tuning                       |

## Proto definitions

Proto files live under `proto/net/pso/sra/provider/` and are compiled at build time
via `volo-build`. Generated code is included from `OUT_DIR` in `lib.rs`.

```
proto/net/pso/sra/provider/
  common/v1/       # shared types: errors, locale, timestamps
  consent/v1/      # ConsentService RPC definitions
  account/v1/      # AccountService RPC definitions
  transaction/v1/  # TransactionService RPC definitions
```

## Error handling

All domain errors flow through a single `error::domain_error_to_status`
function that maps each `DomainError` variant to the appropriate gRPC status
code and packs a typed proto error detail into the `grpc-status-details-bin`
trailer.

| DomainError variant | gRPC code | Proto detail type |
|---|---|---|
| `BankNotSupported` | `INVALID_ARGUMENT` | `BankNotSupportedError` |
| `PendingConsentExists` | `ALREADY_EXISTS` | `PendingConsentExists` |
| `ConsentNotFound` | `NOT_FOUND` | `ConsentNotFoundError` |
| `InvalidConsentStatus` | `FAILED_PRECONDITION` | `InvalidConsentStatus` |
| `ConsentTokenUnavailable` | `UNAUTHENTICATED` | `ReauthorizationRequired` |
| `InvalidCursor` / `InvalidRequest` | `INVALID_ARGUMENT` | `InvalidRequestError` |
| `CommitmentError` | `INTERNAL` | *(none)* |
| `ProviderError` / `Internal` | `INTERNAL` | *(none)* |
