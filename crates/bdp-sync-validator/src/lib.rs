//! Sync validation library (RFC-0003, RFC-0004, RFC-0008).
//!
//! Provides standalone verification of the cryptographic artifacts
//! produced by the sync pipeline:
//!
//! - **Commitment proofs** — Verkle tree KZG proofs proving that a key
//!   maps to a value (or is absent) under a given root.
//! - **Per-change signatures** — Ed25519 signatures binding each change
//!   to the enclave identity and to the sync session it was served in.
//! - **Commitment signatures** — the enclave's signature over the
//!   session-level facts of the final `SyncCommitment`.
//! - **Attestation reports** — the enclave's boot IDENTITY report binding
//!   its Ed25519 public key and runtime-manifest digest to the measurement.
//! - **Runtime manifests** — the disclosed data-source manifest: digest
//!   recomputation and a consumer-chosen source policy (production vs
//!   sandbox/mock).
//! - **AMD SEV-SNP reports** — VCEK → ASK → ARK chain to a trusted root,
//!   report signature, identity binding, and the platform-neutral
//!   attestation policy (measurements, policy bits, TCB floors).
//! - **Deployment registrations** — the SRA's attester (secp256k1 wallet)
//!   key certifying the enclave key: the recoverable signature and the
//!   address it recovers to, coverage of the presented enclave, and
//!   membership of the attester in the consumer's trusted set.
//! - **Reference evidence** (RFC-0018) — the central-bank rows and
//!   certificates a sync's rate checks used: the evidence digest under the
//!   commitment signature, the banks' chains validated at the observation
//!   time against a root set, and every disclosed route recomputed to its
//!   deviation.
//!
//! The crate is designed for dual use:
//!
//! 1. **Rust library** — import and call the public functions directly.
//! 2. **C dynamic library** (`cdylib`) — link as a shared object and
//!    call the `bdp_*` FFI functions from C, Python, Go, etc.

#![allow(unsafe_code)] // C FFI boundary (cdylib) requires unsafe + #[no_mangle]

pub mod attestation;
pub mod crl;
pub mod domain;
pub mod error;
pub mod manifest;
pub mod policy;
pub mod proof;
pub mod reference;
pub mod registration;
pub mod registry;
pub mod signature;
pub mod snp;
#[cfg(any(test, feature = "test-util"))]
pub mod test_pki;

// Re-export key public types and functions for convenience.
pub use attestation::{
    identity_report_data, verify_identity_binding, verify_local_attestation, verify_local_document,
    LocalAttestationSummary,
};
pub use crl::{check_revocation, crl_der, crl_ders, CrlError, RevocationCheck};
pub use error::{AttestationVerificationError, SignatureVerificationError};
pub use manifest::{
    manifest_digest, verify_manifest_digest, ManifestFields, ManifestVerificationError,
    SourcePolicy, SourceViolation, MANIFEST_SCHEMA_VERSION, NO_DEVIATION_CAP,
    REFERENCE_MODE_REFUSE, REFERENCE_MODE_WARN,
};
pub use policy::{
    AttestationPolicy, PolicyBits, PolicyViolation, ReportFacts, ReportSigningKey, RevocationFacts,
};
pub use proof::{
    check_srs_digest, is_dev_srs, verify_change_proof, PreviousProof, ProofFields,
    ProofVerificationError,
};
pub use reference::{
    currency_code, currency_name, deviation_bps, evidence_digest, money_to_decimal,
    pem_certificates, verify_chain, verify_reference_evidence_digest, verify_reference_route,
    verify_reference_sources, ChainError, Deviation, EvidenceDigestError, ReferenceEvidence,
    ReferenceRow, ReferenceSource, RootSet, RouteError, RouteFields, SourceReport, SourceVerdict,
    NO_REFERENCE_EVIDENCE,
};
pub use registration::{
    verify_registration, AttesterAddress, RegistrationFields, RegistrationVerificationError,
    ATTESTER_ADDRESS_LEN, ATTESTER_PUBLIC_KEY_LEN, SIGNATURE_LEN,
};
pub use registry::{
    BinaryEntry, MeasurementEntry, RegistryError, VerifierRegistry, REGISTRY_SCHEMA_VERSION,
};
pub use signature::{
    build_change_signing_message, build_commitment_signing_message, build_handle_message,
    build_settlement_claim_signing_message, build_settlement_signing_message,
    build_signing_payload, compute_content_hash, compute_id_hash, decode_committee_key,
    decode_seal_fold, verify_change_signature, verify_commitment_signature,
    verify_settlement_claim_signature, verify_settlement_signature, ChangeFields, CommitmentFields,
    SettlementClaimFields, SettlementFields, HANDLE_DOMAIN, NO_REFERRER, REFERRER_LEN,
};
pub use snp::{
    verify_snp_attestation_with_crls, verify_snp_report, SnpProduct, SnpReportSummary, SnpRoots,
    SnpVerificationError,
};
// The SRS loader, so a verifier can install the prover's SRS by digest
// (RFC-0010) without depending on the verkle crate directly.
pub use bdp_sync_commitment_verkle::{
    dev_srs_digest, explicit_srs_digest, install_bls12_381_srs, install_embedded_dev_srs,
    install_srs_from_spec, installed_srs_digest, load_srs, SrsError, SrsFormat, SrsSpec,
};

// ── Commitment proof verification ───────────────────────────────────────

use ark_ff::PrimeField;
use bdp_sync_commitment::{CommitmentProof, SyncCommitment};
use bdp_sync_commitment_verkle::VerkleSyncCommitment;

type BlsFr = ark_bls12_381::Fr;

/// Serialized root commitment type (48-byte compressed BLS12-381 G1).
pub type Commitment = <VerkleSyncCommitment as SyncCommitment>::Commitment;

/// Verify a sync commitment proof.
///
/// Returns `true` if the proof proves that `key` maps to `value` (or
/// is absent if `value` is `None`) under the given root commitment.
///
/// Returns `false` when no SRS was installed in this process, which is
/// indistinguishable here from a forged proof: a consumer that forgot
/// [`install_srs_from_spec`] (or [`install_embedded_dev_srs`] for
/// development) sees every proof fail. Call [`explicit_srs_digest`] first
/// to tell the two apart.
///
/// # Arguments
///
/// * `root` — serialized root commitment (48-byte compressed BLS12-381 G1).
/// * `key` — 32-byte key (`SHA-256(transaction_id)`).
/// * `value` — field element content hash, or `None` for absence proof.
/// * `proof` — serialized proof bytes.
pub fn verify(
    root: &Commitment,
    key: &[u8; 32],
    value: Option<&BlsFr>,
    proof: &CommitmentProof,
) -> bool {
    // Never verify under a defaulted SRS: the caller must have installed one
    // (`install_srs_from_spec`, or `install_embedded_dev_srs` for development).
    if explicit_srs_digest().is_none() {
        return false;
    }
    VerkleSyncCommitment::verify(root, key, value, proof)
}

// ── FFI bindings ────────────────────────────────────────────────────────
//
// Compiled only with the `ffi` feature, which the C library build enables
// (`cargo build -p bdp-sync-validator --features ffi`). Without it the
// crate exports no `#[no_mangle]` symbols, so a Rust dependency graph that
// links this crate twice (its own tests do, through the local prover and
// RA-TLS) does not end in duplicate symbols at link time.

/// Install the embedded development SRS for this process (C ABI).
///
/// Verification refuses to run until an SRS is installed. Returns 1 on
/// success and 0 if another SRS is already installed.
#[cfg(feature = "ffi")]
#[no_mangle]
pub extern "C" fn bdp_install_dev_srs() -> i32 {
    i32::from(install_embedded_dev_srs().is_ok())
}

/// Install an SRS from its canonical bytes (the `bdp-srs-bin` layout) for
/// this process (C ABI). The caller pins the bytes; this checks the
/// setup is genuine (standard generators, shared `τ`) and installs it once.
///
/// # Safety
///
/// `srs_ptr` must point to `srs_len` readable bytes.
///
/// Returns 1 on success, 0 if the bytes do not parse, the setup is
/// inconsistent, or an SRS is already installed.
#[cfg(feature = "ffi")]
#[no_mangle]
pub unsafe extern "C" fn bdp_install_srs(srs_ptr: *const u8, srs_len: usize) -> i32 {
    if srs_ptr.is_null() {
        return 0;
    }
    let bytes = std::slice::from_raw_parts(srs_ptr, srs_len);
    let Ok(srs) = bdp_sync_commitment_verkle::KzgSrs::from_canonical_bytes(bytes) else {
        return 0;
    };
    i32::from(install_bls12_381_srs(srs).is_ok())
}

/// FFI-compatible proof verification.
///
/// # Safety
///
/// All pointer parameters must be valid and point to memory of at least
/// the specified size:
/// - `root_ptr`: 48 bytes (serialized commitment root)
/// - `key_ptr`: 32 bytes
/// - `value_ptr`: 32 bytes (or null for absence proof)
/// - `proof_ptr` + `proof_len`: contiguous byte slice
///
/// Returns 1 for valid proof, 0 for invalid proof.
#[cfg(feature = "ffi")]
#[no_mangle]
pub unsafe extern "C" fn bdp_verify_proof(
    root_ptr: *const u8,
    key_ptr: *const u8,
    value_ptr: *const u8, // null for absence proof
    proof_ptr: *const u8,
    proof_len: usize,
) -> i32 {
    if root_ptr.is_null() || key_ptr.is_null() || proof_ptr.is_null() {
        return 0;
    }

    let root: &Commitment = &*(root_ptr as *const [u8; 48]);
    let key: &[u8; 32] = &*(key_ptr as *const [u8; 32]);

    // Convert raw bytes to field element at the FFI boundary
    let value_f: Option<BlsFr> = if value_ptr.is_null() {
        None
    } else {
        let bytes: &[u8; 32] = &*(value_ptr as *const [u8; 32]);
        Some(BlsFr::from_le_bytes_mod_order(bytes))
    };

    let proof_data = std::slice::from_raw_parts(proof_ptr, proof_len).to_vec();
    let proof = CommitmentProof { proof_data };

    if verify(root, key, value_f.as_ref(), &proof) {
        1
    } else {
        0
    }
}
