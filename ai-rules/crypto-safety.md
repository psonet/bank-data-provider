---
description: Safety rules for cryptographic code (Verkle trees, KZG proofs, BLS12-381, Ed25519, HMAC)
alwaysApply: false
fileMatching: "**/bdp-sync-commitment-verkle/**/*.rs, **/bdp-sync-validator/**/*.rs, **/bdp-sync-prover/**/*.rs, **/bdp-sync-prover-local/**/*.rs"
---

# Cryptographic Code Safety

## Conservative Approach

Cryptographic code in this project is **security-critical**. It provides
the integrity guarantees (KZG commitments, Ed25519 signatures, HMAC) that
the entire trust model depends on.

**Never modify cryptographic code without explicit instruction from the
user.** If a task touches files in these crates, stop and confirm the
intended change before proceeding:

- `bdp-sync-commitment-verkle` -- Verkle tree, KZG polynomial commitments
- `bdp-sync-validator` -- Commitment proof verification, Ed25519 signature verification, TEE attestation verification, C FFI
- `bdp-sync-prover` -- TEE signing, attestation, enclave verification
- `bdp-sync-prover-local` -- Key derivation (HKDF), Ed25519/P-384

## What Counts as Cryptographic Code

- Anything involving `ark-bls12-381`, `ark-ec`, `ark-ff`, `ark-serialize`
- Ed25519 key generation, signing, and verification (`ed25519-dalek`)
- P-384 ECDSA operations (`p384`)
- HMAC computation and verification (`hmac`, `sha2`)
- Key derivation (`hkdf`)
- CBOR/COSE encoding for attestation documents (`ciborium`)
- Sparse matrix operations for Verkle tree nodes (`sprs`)

## Security Review Checklist

When modifying cryptographic code with explicit permission:

- [ ] No secret material (keys, HMAC secrets) logged or exposed in errors
- [ ] Constant-time comparison used for signature/HMAC verification
- [ ] Key derivation uses domain-separated contexts
- [ ] Serialization is deterministic (required for commitment correctness)
- [ ] Tree operations maintain the invariant that pre-proof and
      post-proof reflect actual state transitions
- [ ] C FFI boundary (`cdylib`) validates all inputs from the caller

## Non-Cryptographic Changes Are Fine

Refactoring imports, updating doc comments, renaming non-crypto types,
or adjusting test fixtures in these crates does not require special
approval -- only changes to the actual cryptographic logic do.
