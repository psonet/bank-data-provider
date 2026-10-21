//! RA-TLS: mutually attested TLS between enclave instances (design §4.4,
//! RFC-0009 Stage 2).
//!
//! Each instance issues itself an X.509 certificate for a fresh TLS key
//! and proves, with a hardware report, that the key belongs to approved
//! code running against a declared runtime manifest:
//!
//! ```text
//! report_data = SHA-512(DST ‖ 0x14 ‖ SHA-256(tls_public_key) ‖ rm_digest)
//! ```
//!
//! The certificate carries an **evidence extension** with the platform,
//! enclave type, native report, certificate chain and the runtime manifest.
//! A peer verifies it with the RFC-0008 validator (chain to a trusted
//! root, report signature, policy) and recomputes the binding from the
//! certificate's own public key and the disclosed manifest. Both sides
//! present such certificates; the handshake is mutual.
//!
//! # Modules
//!
//! - [`evidence`] — the extension payload and its byte encoding.
//! - [`cert`] — issuing a [`cert::TlsIdentity`] from an [`Attester`].
//! - [`verify`] — [`verify::PeerPolicy`] and certificate verification.
//! - [`tls`] — rustls verifiers and client/server configuration builders.
//! - [`join`] — the key-distribution exchange between a joiner and a member.
//!
//! Enclave profiles implement [`Attester`]: `bdp-tee-snp` over its
//! report source, `bdp-tee-local` over its self-signed document.

use sha2::{Digest, Sha256, Sha512};

use bdp_sync_prover::identity::{tagged_message, SigningTag};
use bdp_sync_prover::manifest::RuntimeManifest;

pub mod cert;
pub mod evidence;
pub mod join;
pub mod tls;
pub mod verify;

pub use bdp_sync_validator::{AttestationPolicy, SnpRoots};
pub use cert::{issue_identity, TlsIdentity};
pub use evidence::Evidence;
pub use join::{
    fetch_seed, KeyDistributionServer, DEFAULT_HANDSHAKE_TIMEOUT, DEFAULT_MAX_JOINS_PER_SOURCE,
};
pub use tls::{
    client_config, client_config_with_verifier, peer_identity, server_config,
    server_config_with_verifier, RaTlsVerifier,
};
pub use verify::{verify_peer_certificate, PeerIdentity, PeerPolicy};

/// OID of the evidence extension (private enterprise arc; not registered).
pub const EVIDENCE_EXTENSION_OID: &[u64] = &[1, 3, 6, 1, 4, 1, 61492, 1];

/// The same OID in dotted form, for X.509 parsers.
pub const EVIDENCE_EXTENSION_OID_STR: &str = "1.3.6.1.4.1.61492.1";

// ── RaTlsError ───────────────────────────────────────────────────────────

/// Errors of issuing or verifying attested certificates.
#[derive(Debug, thiserror::Error)]
pub enum RaTlsError {
    /// The attester could not produce evidence for the TLS key.
    #[error("attester: {0}")]
    Attester(String),
    /// Certificate generation failed.
    #[error("certificate issuance: {0}")]
    Issuance(String),
    /// The peer certificate could not be parsed.
    #[error("peer certificate: {0}")]
    Certificate(String),
    /// The peer certificate carries no evidence extension.
    #[error("peer certificate carries no attestation evidence")]
    NoEvidence,
    /// The evidence extension does not decode.
    #[error("evidence: {0}")]
    Evidence(String),
    /// The peer's platform is not accepted by the policy.
    #[error("peer platform {0:?} is not accepted")]
    PlatformRejected(bdp_sync_prover::TeePlatform),
    /// The disclosed manifest does not verify.
    #[error(transparent)]
    Manifest(#[from] bdp_sync_validator::ManifestVerificationError),
    /// The SEV-SNP report or chain did not verify.
    #[error(transparent)]
    Snp(#[from] bdp_sync_validator::SnpVerificationError),
    /// The Local document did not verify.
    #[error(transparent)]
    Local(#[from] bdp_sync_validator::AttestationVerificationError),
    /// The report does not bind this certificate's key and manifest.
    #[error("report_data does not bind the certificate key and manifest")]
    BindingMismatch,
    /// The peer violates the attestation policy.
    #[error("attestation policy violated: {}", .0.iter().map(ToString::to_string).collect::<Vec<_>>().join("; "))]
    Policy(Vec<bdp_sync_validator::PolicyViolation>),
    /// The peer runs a different runtime manifest than required.
    #[error("peer manifest digest {actual} differs from the required {required}")]
    ManifestMismatch { required: String, actual: String },
    /// rustls configuration error.
    #[error(transparent)]
    Tls(#[from] rustls::Error),
    /// The key-distribution exchange with a peer failed.
    #[error("peer exchange: {0}")]
    Peer(String),
    /// A joiner did not finish the TLS handshake in time.
    #[error("TLS handshake did not finish within {0:?}")]
    HandshakeTimeout(std::time::Duration),
}

// ── Binding ──────────────────────────────────────────────────────────────

/// The RA-TLS binding: `SHA-512(DST ‖ 0x14 ‖ SHA-256(tls_public_key) ‖ rm_digest)`.
///
/// `tls_public_key` is the raw subject public key of the certificate (for
/// P-256, the 65-byte uncompressed point), as both rcgen and X.509 parsers
/// expose it.
pub fn ra_tls_report_data(tls_public_key: &[u8], rm_digest: &[u8; 32]) -> [u8; 64] {
    let mut body = [0u8; 64];
    body[..32].copy_from_slice(&Sha256::digest(tls_public_key));
    body[32..].copy_from_slice(rm_digest);
    Sha512::digest(tagged_message(SigningTag::RaTls, &body)).into()
}

// ── Attester ─────────────────────────────────────────────────────────────

/// An enclave profile's ability to attest an arbitrary 64-byte binding.
///
/// Implemented by the SEV-SNP profile (a fresh hardware report) and by the
/// Local profile (a fresh self-signed document). The manifest is the one
/// the enclave booted with; its digest goes into the binding and the
/// manifest itself into the evidence.
pub trait Attester: Send + Sync {
    /// The runtime manifest this enclave runs with.
    fn manifest(&self) -> &RuntimeManifest;

    /// Produce evidence whose report carries exactly `report_data`.
    fn evidence(&self, report_data: &[u8; 64]) -> Result<Evidence, RaTlsError>;
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_binding_layout_and_sensitivity() {
        let pk = [0x04u8; 65];
        let rm = [0x5A; 32];
        let mut body = Vec::new();
        body.extend_from_slice(bdp_sync_prover::DOMAIN_SEPARATOR);
        body.push(0x14);
        body.extend_from_slice(&Sha256::digest(pk));
        body.extend_from_slice(&rm);
        let expected: [u8; 64] = Sha512::digest(&body).into();
        assert_eq!(ra_tls_report_data(&pk, &rm), expected);
        assert_ne!(ra_tls_report_data(&[0x05; 65], &rm), expected);
        assert_ne!(ra_tls_report_data(&pk, &[0; 32]), expected);
        // Never confusable with an IDENTITY binding of the same bytes.
        assert_ne!(
            ra_tls_report_data(&pk[..32], &rm),
            bdp_sync_prover::identity_report_data(&pk[..32].try_into().expect("32 bytes"), &rm)
        );
    }
}
