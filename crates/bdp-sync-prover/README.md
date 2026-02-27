# bdp-sync-prover

TEE attestation pipeline stage (RFC-0004). Wraps any
`TransactionSyncIntegration` that produces `ProvedChange<TransactionChange>`
and will eventually enrich each change with a TEE attestation envelope.

**Currently a transparent pass-through** -- attestation logic will be added
when RFC-0004 implementation lands.

## Architecture

```mermaid
graph TD
    TSO["TransactionSyncOrchestrator<br/><i>bdp-sync-adapter</i>"]
    PROVER["TransactionSyncProver<br/><i>bdp-sync-prover</i>"]
    TSC["TransactionSyncCommitment<br/><i>bdp-sync-adapter</i>"]

    TSO --> PROVER
    PROVER --> TSC

    style PROVER fill:#e1f5fe,stroke:#0288d1
```

### Full pipeline

```
TransactionSyncAdapter          (raw bank API -> TransactionChange)
  -> TransactionSyncCommitment  (enriches with proofs -> ProvedChange)
    -> TransactionSyncProver    (will add TEE attestation envelope)
      -> TransactionSyncOrchestrator  (consent + pagination + streaming -> gRPC)
```

## Primary Type

`TransactionSyncProver<B>` -- generic over the inner pipeline stage `B`.

The prover is a separate stage so that commitment proof generation (pure
crypto, no hardware dependency) stays decoupled from TEE attestation
(hardware-bound, enclave lifecycle, remote attestation).

## Dependencies

| Dependency | Purpose |
|------------|---------|
| `bdp-integration` | `TransactionSyncIntegration` trait, `TransactionChange`, `DomainError` |
| `bdp-sync-commitment` | `ProvedChange`, `CommitmentChange` types |
