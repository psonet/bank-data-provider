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

## Runtime manifest

`RuntimeManifest` (schema 8) is what the enclave discloses about the
configuration the launch measurement does not fix; its digest is bound in
the boot IDENTITY report and covered by every `SyncCommitment` signature.

| Field | Meaning | Since |
|-------|---------|-------|
| `provider` | `mock`, `plaid`, `yapily`, `teller` | 1 |
| `build_profile` | `release` or `devmode` | 1 |
| `effective_base_url` | The upstream host in use | 1 |
| `provider_environment` | The provider's sandbox/production selector | 1 |
| `bank_identifier_scheme` | Effective bank identifier scheme | 1 |
| `credential_id` | Public credential identity or a commitment to it | 1 |
| `sealing_key_is_zero` | Development sealing key in use | 1 |
| `peer_measurements` | Measurements the enclave key is handed to (RFC-0009) | 2 |
| `srs_digest` | The KZG SRS the proofs are made under (RFC-0010) | 3 |
| `jurisdiction` | The deployment's configured jurisdiction (RFC-0016) | 5 |
| `upstream_pins` | SHA-256 of the CA certificates the upstream client trusts exclusively (RFC-0016) | 5 |
| `exchange_rate_endpoint` | `host:port` of the exchange-rate service (RFC-0018) | 7 |
| `exchange_rate_pins` | SHA-256 of the CA certificates the rate client trusts exclusively; empty = platform roots or plaintext (RFC-0018) | 7 |
| `reference_sources` | Enabled central-bank sources as `(key, host)`, sorted; empty = check disabled (RFC-0018) | 7 |
| `max_deviation_bps` | Reference tolerance in basis points (RFC-0018) | 7 |
| `reference_mode` | `warn` (0) or `refuse` (1) (RFC-0018) | 7 |
| `lookback_days` | Carry-forward bound of the reference check: the oldest a route's row may be before the settlement day (RFC-0018) | 7 |
| `fingerprint_genesis_secs` | Unix second at which epoch 0 of the fingerprint service's calendar begins (RFC-0020) | 8 |
| `fingerprint_day_secs` | Length of one day of that calendar in seconds; 86 400 outside test clusters (RFC-0020) | 8 |

The canonical encoding is in `manifest.rs`; `bdp-sync-validator`
re-implements it from wire fields and cross-checks the bytes in its tests.

## The fingerprint OPRF

`oprf` is the client half of the fingerprint protocol (RFC-0020), run in the
enclave on the arkworks BLS12-381 stack the committee handle is verified
with: hash a record's canonical preimage to G1 under the service's tag
(`seal`'s RFC 9380 hash-to-curve), blind it under a fresh non-zero scalar
from the operating system's generator, decode the service's evaluation —
refusing one that is malformed, outside the prime-order subgroup or the
identity — unblind it, and finalize the compressed point into the
fingerprint with the BN254 Poseidon2 of `fold`. The scalar is wiped when its
`Blinding` is dropped and the unblinded point never leaves `finalize`. The
module is pinned to the fingerprint service's frozen vectors
(`preimage → P → [k]P → F`). `RequestSigner` signs the two requests around it
(tags `0x18` and `0x19`) beside the seal proposal (`0x17`).

## Dependencies

| Dependency | Purpose |
|------------|---------|
| `bdp-integration` | `TransactionSyncIntegration` trait, `TransactionChange`, `DomainError` |
| `bdp-sync-commitment` | `CommitmentChange`, `BatchCommitment` types |
