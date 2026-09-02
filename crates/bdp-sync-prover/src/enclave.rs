//! Enclave operations trait (RFC-0004, RFC-0008).
//!
//! Defines the abstract interface for TEE operations: the boot-time
//! identity report, domain-separated Ed25519 signing, and public key
//! access. Concrete implementations include `LocalEnclave` from the
//! `bdp-sync-prover-local` crate (development) and the SEV-SNP profile
//! (RFC-0008 Stage 4).
//!
//! # One report per boot
//!
//! An enclave takes exactly one hardware report when it is constructed,
//! binding `enclave_pk ‖ rm_digest` (see [`crate::identity`]). It is
//! returned by [`EnclaveOperations::identity_report`] for every sync;
//! nothing on the hot path talks to the attestation device again.

use crate::attestation::{AttestationReport, EnclaveType};
use crate::identity::{tagged_message, SigningTag};
use crate::manifest::RuntimeManifest;

// ── EnclaveError ─────────────────────────────────────────────────────────

/// Errors originating from enclave operations.
#[derive(Debug, thiserror::Error)]
pub enum EnclaveError {
    #[error("Key derivation failed: {0}")]
    KeyDerivation(String),
    #[error("Signing failed: {0}")]
    Signing(String),
    #[error("Attestation generation failed: {0}")]
    Attestation(String),
    #[error("CBOR encoding failed: {0}")]
    Encoding(String),
    /// The sealing key is the all-zero placeholder shipped in default
    /// configs. It derives a world-known enclave identity, so a
    /// production enclave refuses it (design §12.9 P0-3).
    #[error(
        "sealing key is all zeros: this derives a world-known enclave identity; \
         supply random key material or explicitly allow it for development"
    )]
    InsecureSealingKey,
}

// ── EnclaveOperations trait ──────────────────────────────────────────────

/// Abstract interface for TEE enclave operations.
///
/// Implementations provide:
/// - **Enclave type** — identify the software implementation and version.
/// - **Identity report** — the one hardware report taken at boot, binding
///   the signing key and the runtime-manifest digest.
/// - **Ed25519 signing** — sign already-framed messages with the enclave's
///   signing key. Callers use [`EnclaveOperations::sign_tagged`], which
///   applies the domain separation of [`crate::identity`].
/// - **Public key access** — return the Ed25519 verifying key.
///
/// # Implementation Contract
///
/// `identity_report().report_data` must equal
/// `identity_report_data(&public_key(), rm_digest())`, `rm_digest()` must
/// equal `runtime_manifest().digest()`, both for the life of the enclave,
/// and `sign` must be a plain Ed25519 signature over exactly the bytes
/// given (no hashing, no extra framing).
pub trait EnclaveOperations: Send + Sync {
    /// Return the enclave type identifying this software implementation.
    ///
    /// The `(platform, enclave_type)` pair uniquely identifies the
    /// attestation source, enabling the verifier to dispatch to the
    /// correct verification logic and expected measurements.
    fn enclave_type(&self) -> EnclaveType;

    /// The IDENTITY report taken at boot (design §4.2).
    fn identity_report(&self) -> &AttestationReport;

    /// The runtime manifest this enclave booted with (design §4.5).
    fn runtime_manifest(&self) -> &RuntimeManifest;

    /// Digest of the runtime manifest bound into the identity report.
    fn rm_digest(&self) -> &[u8; 32];

    /// Sign an already-framed `message` with the enclave's Ed25519 key.
    ///
    /// Returns a 64-byte Ed25519 signature. Prefer
    /// [`EnclaveOperations::sign_tagged`].
    fn sign(&self, message: &[u8]) -> Result<Vec<u8>, EnclaveError>;

    /// Return the 32-byte Ed25519 verifying (public) key.
    fn public_key(&self) -> [u8; 32];

    /// Sign `body` under `tag`: `Ed25519(DST ‖ tag ‖ body)`.
    fn sign_tagged(&self, tag: SigningTag, body: &[u8]) -> Result<Vec<u8>, EnclaveError> {
        self.sign(&tagged_message(tag, body))
    }

    /// Derive a 32-byte secret key for `label` from the enclave's secret
    /// (RFC-0010): `HKDF-SHA256(enclave_seed, info = label)`.
    ///
    /// The enclave seed is the seed of the deployment's Ed25519 key, so the
    /// derived key exists wherever `enclave_sk` exists and nowhere else:
    /// every instance of a deployment derives the same key, and it changes
    /// only on a re-genesis. Labels must be distinct per purpose; the store
    /// envelope uses `"bdp-store-kek-v1"`. The caller must not log it.
    fn derive_key(&self, label: &[u8]) -> Result<[u8; 32], EnclaveError>;
}

impl<E: EnclaveOperations + ?Sized> EnclaveOperations for Box<E> {
    fn enclave_type(&self) -> EnclaveType {
        (**self).enclave_type()
    }

    fn identity_report(&self) -> &AttestationReport {
        (**self).identity_report()
    }

    fn runtime_manifest(&self) -> &RuntimeManifest {
        (**self).runtime_manifest()
    }

    fn rm_digest(&self) -> &[u8; 32] {
        (**self).rm_digest()
    }

    fn sign(&self, message: &[u8]) -> Result<Vec<u8>, EnclaveError> {
        (**self).sign(message)
    }

    fn public_key(&self) -> [u8; 32] {
        (**self).public_key()
    }

    fn derive_key(&self, label: &[u8]) -> Result<[u8; 32], EnclaveError> {
        (**self).derive_key(label)
    }
}

/// `HKDF-SHA256(seed, info = label)` truncated to 32 bytes: the derivation
/// behind [`EnclaveOperations::derive_key`], shared by the profiles.
pub fn derive_key_from_seed(seed: &[u8; 32], label: &[u8]) -> Result<[u8; 32], EnclaveError> {
    let hk = hkdf::Hkdf::<sha2::Sha256>::new(None, seed);
    let mut out = [0u8; 32];
    hk.expand(label, &mut out)
        .map_err(|e| EnclaveError::KeyDerivation(e.to_string()))?;
    Ok(out)
}
