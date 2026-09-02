//! Enclave operations trait (RFC-0004).
//!
//! Defines the abstract interface for TEE operations: attestation
//! generation, Ed25519 signing, and public key access.  Concrete
//! implementations include `LocalEnclave` from the `bdp-sync-prover-local`
//! crate (development) and future platform-specific implementations
//! (Nitro, TDX, SGX).

use crate::attestation::{AttestationReport, EnclaveType};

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
/// - **Attestation generation** — produce a platform-specific attestation
///   report binding `report_data` (commitment root + public key) to the
///   enclave measurement.
/// - **Ed25519 signing** — sign arbitrary messages with the enclave's
///   deterministic signing key.
/// - **Public key access** — return the Ed25519 verifying key.
pub trait EnclaveOperations: Send + Sync {
    /// Return the enclave type identifying this software implementation.
    ///
    /// The `(platform, enclave_type)` pair uniquely identifies the
    /// attestation source, enabling the verifier to dispatch to the
    /// correct verification logic and expected measurements.
    fn enclave_type(&self) -> EnclaveType;

    /// Generate an attestation report binding the given `report_data` to
    /// the enclave's measurement and platform identity.
    ///
    /// `report_data` layout (64 bytes):
    /// - `[0..32)`  SHA-256(commitment_root)
    /// - `[32..64)` Ed25519 verifying key
    fn generate_attestation(
        &self,
        report_data: &[u8; 64],
    ) -> Result<AttestationReport, EnclaveError>;

    /// Sign `message` with the enclave's Ed25519 signing key.
    ///
    /// Returns a 64-byte Ed25519 signature.
    fn sign(&self, message: &[u8]) -> Result<Vec<u8>, EnclaveError>;

    /// Return the 32-byte Ed25519 verifying (public) key.
    fn public_key(&self) -> [u8; 32];
}
