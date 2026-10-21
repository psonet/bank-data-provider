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
| `transaction_service` | `TransactionGrpcApi<C, B, …, R>` — server-side streaming transaction loading: the sync (`ListTransactions`) and the raw date-range read (`ListRawTransactions`, RFC-0021) |
| `error` | `DomainError` → `volo_grpc::Status` mapping with typed proto error details   |
| `config` | `GrpcServerConfig` — serde-driven HTTP/2 server tuning                       |

## Proto definitions

Proto files live under `proto/net/pso/sra/provider/` and are compiled at build time
via `volo-build` (`build.rs`). Generated code is included from `OUT_DIR` in `lib.rs`.

```
proto/net/pso/sra/provider/
  common/v1/       # the provider's own shared types: typed error details, locale
  consent/v1/      # ConsentService RPC definitions
  account/v1/      # AccountService RPC definitions
  transaction/v1/  # TransactionService RPC definitions
  attestation/v1/  # the enclave attestation carried on the transaction stream
```

`Currency`, `Money` and the error metadata every PSO contract shares
(`OperationError`, the `server_error` option on each typed detail, the
`method_errors` option on each RPC) come from
[`buf.build/psonet/pso-protobuf-common`](https://buf.build/psonet/pso-protobuf-common),
declared as a dependency in the workspace `buf.yaml` and pinned by `buf.lock`.
Nothing of it is committed: `build.rs` exports the locked commit from the
registry into `OUT_DIR` with `buf export` (through `bdp-idl-build`) and compiles
it alongside `proto/`. Building therefore needs the `buf` CLI and, on a cold
build directory, the registry. To take a new release of the shared module,
change the label in `buf.yaml` and run `buf dep update`; the next build picks
the lock up.

`grpc.health.v1`, which every provider binary serves, is not part of the API
module and is not committed either: `build.rs` exports `grpc/health/v1/health.proto`
from `buf.build/grpc/grpc` at a commit pinned in the build script (nothing in
the module imports it, so it cannot be a `buf.yaml` dependency). The module
that reaches the Buf Schema Registry — `buf.build/psonet/pso-bank-data-provider`,
pushed by CI on every merge and labelled on every release — therefore holds
`net.pso.sra.provider.*` only; the BSR generates the client SDKs from it (see
"Generated Clients" in the root README).

## Error handling

All domain errors flow through a single `error::domain_error_to_status`
function that maps each `DomainError` variant to the appropriate gRPC status
code and packs a typed proto error detail into the `grpc-status-details-bin`
trailer.

| DomainError variant | gRPC code | Proto detail type |
|---|---|---|
| `PendingConsentExists` | `ALREADY_EXISTS` | `PendingConsentExists` |
| `ConsentNotFound` | `NOT_FOUND` | `ConsentNotFoundError` |
| `InvalidConsentStatus` | `FAILED_PRECONDITION` | `InvalidConsentStatus` |
| `BankIdentifierUnavailable` | `FAILED_PRECONDITION` | `BankIdentifierUnavailableError` |
| `ConsentTokenUnavailable` | `UNAUTHENTICATED` | `ReauthorizationRequired` |
| `InvalidCursor` / `InvalidRequest` | `INVALID_ARGUMENT` | `InvalidRequestError` |
| `WorldwideDayNotAfterCursor` | `INVALID_ARGUMENT` | `WorldwideDayNotAfterCursorError` (RFC-0019 B3; not retryable) |
| `CursorStateNotHeld` | `INVALID_ARGUMENT` | `CursorStateNotHeldError` (not retryable; the caller starts again from a start date) |
| `DayNotEnded` | `FAILED_PRECONDITION` | `DayNotEndedError` (RFC-0019 B5; retryable once the day has ended) |
| `CommitmentError` | `INTERNAL` | *(none)* |
| `ProviderError` / `Internal` | `INTERNAL` | *(none)* |
