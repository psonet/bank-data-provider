//! Verification error types for signature and attestation validation.

// ── SignatureVerificationError ──────────────────────────────────────────

/// Errors produced during Ed25519 signature verification.
#[derive(Debug, thiserror::Error)]
pub enum SignatureVerificationError {
    /// The Ed25519 public key bytes are not a valid curve point.
    #[error("Invalid public key: {0}")]
    InvalidPublicKey(String),

    /// The signature bytes are malformed.
    #[error("Invalid signature format: {0}")]
    InvalidSignature(String),

    /// The signature does not verify against the signing payload.
    #[error("Signature verification failed")]
    VerificationFailed,
}

// ── AttestationVerificationError ────────────────────────────────────────

/// Errors produced during attestation report verification.
#[derive(Debug, thiserror::Error)]
pub enum AttestationVerificationError {
    /// `report_data` is not the IDENTITY binding of the presented
    /// `enclave_public_key` and `rm_digest` (RFC-0008).
    #[error(
        "Identity binding mismatch: expected report_data {}, actual {}",
        hex::encode(.expected.as_ref()),
        hex::encode(.actual.as_ref()),
    )]
    IdentityBindingMismatch {
        // Boxed: two 64-byte arrays would make every `Result` in this
        // module carry 128 bytes of error payload.
        expected: Box<[u8; 64]>,
        actual: Box<[u8; 64]>,
    },

    /// Measurement does not match expected value for the enclave version.
    #[error(
        "Measurement mismatch: expected {}, actual {}",
        hex::encode(.expected),
        hex::encode(.actual),
    )]
    MeasurementMismatch {
        expected: [u8; 32],
        actual: [u8; 32],
    },

    /// COSE_Sign1 structure could not be decoded from report bytes.
    #[error("COSE_Sign1 decoding failed: {0}")]
    CoseDecodingFailed(String),

    /// P-384 ECDSA signature in the COSE_Sign1 envelope is invalid.
    #[error("COSE_Sign1 signature invalid: {0}")]
    SignatureInvalid(String),

    /// Attestation payload is malformed or missing required fields.
    #[error("Invalid attestation payload: {0}")]
    InvalidPayload(String),
}
