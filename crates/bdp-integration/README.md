# bdp-integration

Foundational abstractions layer for the bank data provider system. Defines
the integration traits, domain models, and error types that all other crates
build on. This crate has **no concrete implementations** -- it is pure
trait definitions and data types.

## Architecture

```mermaid
graph TD
    CORE["Orchestration Services<br/><i>bdp-core</i>"]
    INT["Integration Traits + Domain Models<br/><i>bdp-integration</i>"]
    YAPILY["YapilyIntegration<br/><i>bdp-yapily</i>"]
    PLAID["PlaidIntegration<br/><i>bdp-plaid</i>"]
    FAKE["MockIntegration<br/><i>bdp-mock</i>"]

    CORE --> INT
    INT -.->|"implemented by"| YAPILY
    INT -.->|"implemented by"| PLAID
    INT -.->|"implemented by"| FAKE

    style INT fill:#e1f5fe,stroke:#0288d1
```

## Integration Traits

| Trait | Methods | Associated Types |
|-------|---------|------------------|
| `ConsentIntegration` | `initialize`, `get_consent_status`, `revoke`, `recover`, `consent_access_token` | `ProviderData` |
| `AccountIntegration` | `list_accounts` | -- |
| `TransactionIntegration` | `load_batch` | `BatchInfo` |
| `TransactionSyncIntegration` | `load_changes` | `Change`, `BatchInfo` |

## Domain Models

| Type | Purpose |
|------|---------|
| `Transaction` | Bank transaction: id, amount, dates, status, category |
| `TransactionChange` | Added / Modified / Removed change with content hash |
| `Account` | Bank account: id, name, official name, URN |
| `ConsentRecord<D>` | Consent record with provider-specific data `D` |
| `Money` | Monetary amount with atto-scale precision (10^-18) |
| `DomainError` | Unified error type across all domain operations |

## Orchestration Traits

| Trait | Purpose |
|-------|---------|
| `ConsentOperations` | High-level consent lifecycle (init, get, revoke, recover) |
| `AccountOperations` | Account listing under a consent |

## Store Trait Locations

Store traits live in the crates that own them, not here:

| Store Trait | Defined In |
|-------------|-----------|
| `ConsentStore<D>` | `bdp-core` |
| `SnapshotStore` | `bdp-sync-adapter` |
| `SyncCommitmentStore<S>` | `bdp-sync-commitment` |

## Dependencies

| Dependency | Purpose |
|------------|---------|
| `chrono` | Date/time types for transactions |
| `ark-ff` | `PrimeField` trait bound for commitment support |
| `thiserror` | `DomainError` derive |
| `iso4217-static` | Currency validation for `Money` |
