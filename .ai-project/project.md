---
description: Project information
alwaysApply: true
---

# Bank Data Provider

This is rust backend project used for integration mutiple bank data providers into PSO network ecosystem in unified way.

Stack: Rust
Project type: Backend
Comment languages: English

Coding standards: `ai-rules/backend/rust/*.md`


## Architecture

This is a Rust workspace (edition 2021, resolver v2) implementing a
bank-data-provider (BDP) system with cryptographic sync integrity.
All crate names use the `bdp-` prefix.

## Crate Map

| Crate | Category | Owns | Responsibility |
|-------|----------|------|----------------|
| `bdp-integration` | Core | `ConsentIntegration`, `AccountIntegration`, `TransactionIntegration`, `TransactionSyncIntegration`, `After`, `Cursor`, `NO_CURSOR`, `BatchLoadingState`, `DomainError` | Foundational traits and domain models. Every other crate depends on this. |
| `bdp-core` | Core | `ConsentServiceOrchestrator`, `ConsentOperations`, `AccountOperations` | Orchestration services wiring integrations to stores. |
| `bdp-grpc` | Transport | `TransactionGrpcApi`, proto definitions | gRPC server/client via Volo. Protobuf in `proto/net/pso/sra/provider/{domain}/v1/`. |
| `bdp-misc` | Utilities | MCC categorization | Shared utilities (merchant category codes). |
| `bdp-sync-adapter` | Sync | `TransactionSyncAdapter`, `SnapshotStore`, `Snapshot`, `TrackedBatchInfo` | Snapshot diffing: diffs raw batches against previous snapshot to produce `Added`/`Modified`/`Removed` changes. |
| `bdp-sync-commitment` | Sync | `SyncCommitmentStore`, `SyncCommitment`, `SyncCommitmentState`, `CommitmentSupport`, `BatchCommitment` | Abstract commitment traits and the commitment pipeline stage. |
| `bdp-sync-commitment-verkle` | Sync | `VerkleSyncCommitment` | Verkle tree implementation with KZG polynomial commitments over BLS12-381. |
| `bdp-sync-validator` | Sync | Standalone verifier + C FFI (`cdylib`) | Sync verification library: commitment proofs (Verkle KZG), Ed25519 change signatures, TEE attestation reports. Rust + C bindings. |
| `bdp-sync-prover` | Sync | `TransactionSyncProver`, `EnclaveOperations`, `EnclaveVerifier`, `EnclaveVerifierRegistry`, `ProverSummary` | TEE prover pipeline stage: per-change Ed25519 signing + attestation. |
| `bdp-tee-boot` | Sync | `TeeConfig`, `build_enclave`, `boot_prover` | The `tee` section, profile selection and the shared boot sequence. |
| `bdp-tee-local` | Sync | `LocalEnclave` | Dev/test enclave: HKDF-derived Ed25519 + P-384 keys. |
| `bdp-kv-store` | Store | `KvStore` trait, `test_utils` | Backend-agnostic key-value store interface. |
| `bdp-kv-store-inmemory` | Store | `InMemoryBackend` | In-memory KvStore for dev/tests. |
| `bdp-kv-store-rocksdb` | Store | `RocksDbBackend` | RocksDB KvStore with native per-CF TTL. |
| `bdp-store` | Store | `ConsentStoreKv`, `SnapshotStoreKv`, `CommitmentStoreKv` | Domain store adapters wrapping `KvStore` namespaces. |
| `bdp-fake` | Implementation | Fake provider binary | Demo/test provider with synthetic data generation. |
| `bdp-yapily` | Implementation | Yapily provider binary | Yapily bank aggregator integration (OpenAPI codegen via `progenitor`). |
| `bdp-plaid` | Implementation | Plaid provider binary (WIP) | Plaid bank aggregator integration (WIP, `todo!()`). |

## Pipeline Architecture

The sync pipeline is a layered composition of `TransactionSyncIntegration`
implementations. Each stage wraps the inner one and enriches the data:

```
TransactionIntegration (raw batches from provider API)
  -> TransactionSyncAdapter (snapshot diff -> Added/Modified/Removed)
    -> TransactionSyncCommitment (attaches KZG pre/post proofs)
      -> TransactionSyncProver (Ed25519 signing + TEE attestation)
        -> TransactionSyncOrchestrator (consent resolution, pagination, channel streaming)
```

Each stage defines its own `BatchInfo` and `Summary` associated types.
Pagination state flows through `BatchLoadingState<BI, S>` with two
variants: `HasMore(BI)` and `Finished(S)`.

## Dependency Direction

Dependencies flow **inward** toward `bdp-integration`:

```
implementations -> sync crates -> bdp-integration
                -> bdp-core    -> bdp-integration
                -> bdp-store   -> bdp-kv-store
                -> bdp-grpc    -> bdp-integration
```

**Never** add a dependency from a core/integration crate to an
implementation or store-backend crate. Provider implementations and
store backends are injected via generics at the binary level.

## Composition Pattern

Pipeline stages are composed at the binary entry point using `Arc<T>`:

```rust, ignore
let adapter = Arc::new(TransactionSyncAdapter::new(integration, snapshot_store));
let commitment = Arc::new(TransactionSyncCommitment::<_, _, VerkleSyncCommitment>::new(adapter, state_store));
let prover = Arc::new(TransactionSyncProver::new(commitment, enclave));
let orchestrator = Arc::new(TransactionSyncOrchestrator::new(consent_service, prover));
```

Each stage holds `Arc` references to shared immutable infrastructure.
**No per-session mutable state in `&self`** -- all state flows through
`BatchInfo` types.

## Configuration

HOCON format (`.conf` files) loaded via `HoconLoader`. Each server
binary has:
- `resources/default.conf` -- embedded defaults (compiled into binary)
- `config.example.conf` -- documented example for operators
- Runtime override via `--config` CLI flag

The loader merges: `default.conf` <- `override.conf` (if provided).