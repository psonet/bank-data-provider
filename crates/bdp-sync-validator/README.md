# bdp-sync-validator

Standalone sync verification library (RFC-0003, RFC-0004).

Provides verification of the three cryptographic artifacts produced by
the sync pipeline:

- **Commitment proofs** — Verkle tree KZG proofs proving that a key
  maps to a value (or is absent) under a given root.
- **Per-change signatures** — Ed25519 signatures binding each change
  to the enclave's attestation identity.
- **Attestation reports** — TEE attestation documents binding the
  commitment root and Ed25519 public key to the enclave measurement.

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
    "bdp-sync-prover-local", &commitment_root, &enclave_public_key,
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
| `p384` | P-384 ECDSA (Local TEE attestation COSE_Sign1 verification) |
| `sha2` | SHA-256 for id_hash, content_hash, report_data binding |
| `ciborium` | CBOR decoding (COSE_Sign1 attestation documents) |
