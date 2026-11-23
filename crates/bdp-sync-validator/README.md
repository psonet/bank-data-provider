# bdp-sync-validator

Standalone sync verification library (RFC-0003, RFC-0004, RFC-0008,
RFC-0016, RFC-0018).

Provides verification of the cryptographic artifacts produced by the sync
pipeline:

- **Commitment proofs** — Verkle tree KZG proofs proving that a key
  maps to a value (or is absent) under a given root.
- **Per-change signatures** — Ed25519 signatures binding each change
  to the enclave's attestation identity.
- **Commitment signatures** — the enclave's signature over the roots,
  cursor, count, time, manifest digest, sequence and the digest of the
  reference evidence.
- **Attestation reports** — TEE attestation documents binding the
  enclave's Ed25519 public key and runtime-manifest digest to the
  measurement.
- **Runtime manifests and source policy** — the disclosed data source,
  jurisdiction, upstream CA pins, exchange-rate service, central-bank
  reference policy and fingerprint epoch calendar (schema 8), judged by a
  verifier's registry.
- **Reference evidence** (RFC-0018) — the central-bank rows and
  certificates a sync's rate checks used: the digest under the commitment
  signature, the banks' chains validated at the observation time against
  a root set, and every disclosed route recomputed to its deviation.

Designed for dual use: import as a Rust library, or build as a C
dynamic library (`cdylib`) for use from other languages via FFI
(`cargo build -p bdp-sync-validator --release --features ffi`; the C
symbols are behind the `ffi` feature so the Rust crate can be linked more
than once in a dependency graph).

## Architecture

```mermaid
graph TD
    CLIENT["External Verifier<br/><i>any language via FFI</i>"]
    VALIDATOR["bdp-sync-validator"]
    VERKLE["VerkleSyncCommitment<br/><i>bdp-sync-commitment-verkle</i>"]

    CLIENT -->|"C FFI / Rust"| VALIDATOR
    VALIDATOR --> VERKLE

    style VALIDATOR fill:#e1f5fe,stroke:#0288d1
```

## Modules

| Module | Purpose |
|--------|---------|
| `lib.rs` | Commitment proof verification (`verify`) + C FFI (`bdp_verify_proof`) |
| `signature.rs` | Signing payload construction, Ed25519 verification, id/content hash computation |
| `attestation.rs` | Report-data binding verification, Local TEE COSE_Sign1 verification |
| `manifest.rs` | Runtime manifest canonical form (schema 8), digest and `SourcePolicy` |
| `reference.rs` | RFC-0018: evidence digest, bank chains (`RootSet`, `verify_chain`, `verify_reference_sources`), routes (`verify_reference_route`) |
| `registry.rs` | The verifier registry document, its validation, merge and derived policies |
| `error.rs` | `SignatureVerificationError`, `AttestationVerificationError` |

## Rust API

### Commitment Proof Verification

```rust
use bdp_sync_validator::verify;

let valid = verify(&root, &key, Some(&value), &proof);
```

### Ed25519 Signature Verification

```rust
use bdp_sync_validator::{verify_change_signature, compute_id_hash, compute_content_hash};

let id_hash = compute_id_hash("tx-123");
let content_hash = compute_content_hash(
    "tx-123", "FAKGB2L", "Coffee Shop", 2, 826, 4_50, 0, 0, 0, true,
);

verify_change_signature(
    1, // ADDED
    &id_hash, &content_hash,
    &prev_proof, &curr_proof,
    &signature, &public_key,
)?;
```

### Attestation Report Verification

```rust
use bdp_sync_validator::{verify_report_data_binding, verify_local_attestation};

// Verify report_data binds commitment root and enclave public key
verify_report_data_binding(&commitment_root, &enclave_public_key, &report_data)?;

// Full Local TEE verification (COSE_Sign1 + measurement + binding)
verify_local_attestation(
    &report_bytes, &measurement, &report_data,
    "bdp-tee-local", &commitment_root, &enclave_public_key,
)?;
```

### Reference Evidence Verification (RFC-0018)

```rust
use bdp_sync_validator::{
    evidence_digest, verify_reference_evidence_digest, verify_reference_sources,
    verify_reference_route, RootSet, RouteFields,
};

// The digest the commitment signature covers: recompute it from what the
// stream disclosed (all zero when nothing was), then verify the signature
// with `CommitmentFields { evidence_digest: &digest, .. }`.
let digest = evidence_digest(evidence.as_ref());
verify_reference_evidence_digest(evidence.as_ref(), &digest, changes_carry_routes)?;

// Every disclosed bank: key and host per the manifest, chain resolved for
// its leaf hash (`chains`), valid at `observed_at` against your roots and
// naming the host. Cache the verdicts per leaf.
let mut roots = RootSet::bundled();
roots.add_pem(&registry_reference_roots)?;
let report = verify_reference_sources(&evidence, &manifest, &chains, &roots, &policy);

// Every change with a route: rebuilt with the enclave's arithmetic,
// deviation recomputed and compared with the manifest's tolerance.
let deviation = verify_reference_route(
    &RouteFields { route, from, to, service_rate, has_settlement_amount },
    &evidence,
    &report.verified_keys(),
    &manifest,
)?;
```

## FFI API

The crate builds as both a Rust library and a C dynamic library (with
`--features ffi`):

```c
// Install the SRS before any verification: nothing verifies until one is
// installed, so a consumer that forgets the install fails closed instead
// of silently checking proofs under the development setup.
// Returns 1 on success, 0 if an SRS is already installed (or, for
// bdp_install_srs, if the bytes do not parse or the setup is inconsistent).
int32_t bdp_install_dev_srs(void);                       // development only
int32_t bdp_install_srs(const uint8_t *srs_ptr, size_t srs_len); // bdp-srs-bin bytes

// Commitment proof verification.
// Returns 1 for valid proof, 0 for invalid (including "no SRS installed").
int32_t bdp_verify_proof(
    const uint8_t *root_ptr,    // 48 bytes (serialized commitment root)
    const uint8_t *key_ptr,     // 32 bytes
    const uint8_t *value_ptr,   // 32 bytes, or NULL for absence proof
    const uint8_t *proof_ptr,
    size_t proof_len
);

// Ed25519 change signature verification.
// Returns 1 for valid, 0 for invalid.
int32_t bdp_verify_change_signature(
    uint8_t change_type,
    const uint8_t *id_hash,         // 32 bytes
    const uint8_t *content_hash,    // 32 bytes
    const uint8_t *prev_proof, size_t prev_proof_len,
    const uint8_t *curr_proof, size_t curr_proof_len,
    const uint8_t *signature,       // 64 bytes
    const uint8_t *public_key       // 32 bytes
);

// Ed25519 commitment signature verification (SYNC_COMMITMENT; RFC-0008,
// sequence per RFC-0012, evidence_digest per RFC-0018).
// Returns 1 for valid, 0 for invalid.
int32_t bdp_verify_commitment_signature(
    const uint8_t *consent_id, size_t consent_id_len,
    const uint8_t *account_id, size_t account_id_len,
    const uint8_t *prev_commitment_root, size_t prev_commitment_root_len,
    const uint8_t *commitment_root, size_t commitment_root_len,
    const uint8_t *next_cursor, size_t next_cursor_len,
    uint64_t transaction_count,
    int64_t sync_timestamp_secs,
    const uint8_t *rm_digest,       // 32 bytes: SHA-256 of the canonical runtime manifest
    uint64_t sequence,
    const uint8_t *evidence_digest, // 32 bytes: SHA-256 of the canonical reference evidence, all zero when none
    const uint8_t *signature,       // 64 bytes
    const uint8_t *public_key       // 32 bytes
);
```

## Building the C Library

```bash
cargo build -p bdp-sync-validator --release
# Output: target/release/libbdp_sync_validator.{so,dylib,dll}
```

## Dependencies

| Dependency | Purpose |
|------------|---------|
| `bdp-sync-commitment` | `SyncCommitment` trait, `CommitmentProof` type |
| `bdp-sync-commitment-verkle` | `VerkleSyncCommitment` concrete implementation |
| `ark-ff`, `ark-bls12-381` | BLS12-381 field elements for commitment proof verification |
| `ed25519-dalek` | Ed25519 signature verification |
| `pso-cbr-core` | The route arithmetic a disclosed reference is rebuilt with (RFC-0018) |
| `rustls-webpki`, `webpki-roots` | Validation of the certificate chains central banks presented, against the bundled Mozilla roots (RFC-0018) |
| `p384` | P-384 ECDSA (Local TEE attestation COSE_Sign1 verification) |
| `sha2` | SHA-256 for id_hash, content_hash, report_data binding |
| `ciborium` | CBOR decoding (COSE_Sign1 attestation documents) |
