# bdp-sync-prover

TEE attestation pipeline stage (RFC-0004). Signs every change with the
enclave's Ed25519 key and produces a TEE attestation report at sync
completion, binding the final commitment root and the signing key to a
measured binary.

Wraps any `TransactionSyncIntegration` whose changes expose a
`CommitmentChange<TransactionChange>` -- the commitment stage itself, or any
stage between the two. See [Signing through a stage](#signing-through-a-stage).

## Architecture

```mermaid
graph TD
    TSO["TransactionSyncOrchestrator<br/><i>bdp-sync-adapter</i>"]
    PROVER["TransactionSyncProver<br/><i>bdp-sync-prover</i>"]
    FP["TransactionSyncFingerprinter<br/><i>bdp-sync-fingerprint</i>"]
    TSC["TransactionSyncCommitment<br/><i>bdp-sync-adapter</i>"]

    TSO --> PROVER
    PROVER --> FP
    FP --> TSC

    style PROVER fill:#e1f5fe,stroke:#0288d1
```

### Full pipeline

```
TransactionSyncAdapter               (raw bank API -> TransactionChange)
  -> TransactionSyncCommitment       (enriches with proofs -> CommitmentChange)
    -> TransactionSyncFingerprinter  (deduplication fingerprint per claimed record)
      -> TransactionSyncProver       (Ed25519 signature + TEE attestation)
        -> TransactionSyncOrchestrator  (consent + pagination + streaming -> gRPC)
```

## Primary Type

`TransactionSyncProver<B, E>` -- generic over the inner pipeline stage `B`
and the enclave `E`.

The prover is a separate stage so that commitment proof generation (pure
crypto, no hardware dependency) stays decoupled from TEE attestation
(hardware-bound, enclave lifecycle, remote attestation).

## Signing through a stage

The signing payload is a cross-repo contract (RFC-0004): every consumer
verifying a `SignedChange` rebuilds the same bytes from the wire. Inserting a
stage between the commitment stage and the prover must therefore not perturb
it, which is what `ProvedChange` is for: it yields the
`CommitmentChange<TransactionChange>` the payload is built from, and a stage
in between implements it by delegating to what it wraps. The prover then signs
*through* that stage, and the payload is byte-identical whether it is present
or not.

`signing.rs` pins the layout in a test, and asserts that wrapping a change
leaves the bytes untouched. Whatever else the intermediate stage carries --
the fingerprint on each change -- rides alongside, unsigned.

## Dependencies

| Dependency | Purpose |
|------------|---------|
| `bdp-integration` | `TransactionSyncIntegration` trait, `TransactionChange`, `DomainError` |
| `bdp-sync-commitment` | `CommitmentChange`, `BatchCommitment` types |
