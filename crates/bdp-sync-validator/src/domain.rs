//! Domain separation shared by every RFC-0008 artefact.
//!
//! Re-implemented here from raw bytes, deliberately without depending on
//! `bdp-sync-prover`, so a verifier can be built from this crate alone.
//! The prover crate's tests cross-check these constants against its own.
//!
//! ```text
//! DST = "bdp-enclave-v1"
//!
//! IDENTITY        0x01   report_data = SHA-512(DST ‖ 0x01 ‖ enclave_pk ‖ rm_digest)
//! SYNC_CHANGE     0x11   sig = Ed25519(DST ‖ 0x11 ‖ ctx ‖ change_payload)
//! SETTLEMENT      0x12   sig = Ed25519(DST ‖ 0x12 ‖ settlement_payload)
//! SYNC_COMMITMENT 0x13   sig = Ed25519(DST ‖ 0x13 ‖ ctx ‖ commitment_payload)
//! REGISTRATION    0x21   sig = secp256k1_recoverable_attester(
//!                              keccak256(DST ‖ 0x21 ‖ registration_payload))
//!
//! ctx = SHA-256(consent_id) ‖ SHA-256(account_id)
//! ```

use sha2::{Digest, Sha256};

/// Domain-separation prefix for every enclave-bound or enclave-signed byte
/// string.
pub const DOMAIN_SEPARATOR: &[u8] = b"bdp-enclave-v1";

/// Tag of the boot IDENTITY binding.
pub const TAG_IDENTITY: u8 = 0x01;
/// Tag of a per-change signature.
pub const TAG_SYNC_CHANGE: u8 = 0x11;
/// Tag of the settlement statement of a `BatchSeal` (RFC-0015).
pub const TAG_SETTLEMENT: u8 = 0x12;
/// Tag of the session-level commitment signature.
pub const TAG_SYNC_COMMITMENT: u8 = 0x13;
/// Tag of the RA-TLS certificate-key binding (RFC-0009).
pub const TAG_RA_TLS: u8 = 0x14;
/// Tag of the deployment registration (signed by the SRA's attester
/// secp256k1 key, over `keccak256` of the tagged message, not by the
/// enclave key).
pub const TAG_DEPLOYMENT_REGISTRATION: u8 = 0x21;

/// Length of the session context in bytes.
pub const SESSION_CONTEXT_LEN: usize = 64;

/// Frame `body` as `DST ‖ tag ‖ body`.
pub fn tagged_message(tag: u8, body: &[u8]) -> Vec<u8> {
    let mut msg = Vec::with_capacity(DOMAIN_SEPARATOR.len() + 1 + body.len());
    msg.extend_from_slice(DOMAIN_SEPARATOR);
    msg.push(tag);
    msg.extend_from_slice(body);
    msg
}

/// The sync session a signature belongs to:
/// `SHA-256(consent_id) ‖ SHA-256(account_id)`.
pub fn session_context(consent_id: &str, account_id: &str) -> [u8; SESSION_CONTEXT_LEN] {
    let mut ctx = [0u8; SESSION_CONTEXT_LEN];
    ctx[..32].copy_from_slice(&Sha256::digest(consent_id.as_bytes()));
    ctx[32..].copy_from_slice(&Sha256::digest(account_id.as_bytes()));
    ctx
}

/// Append `u32le(len) ‖ bytes`.
pub(crate) fn push_len_prefixed(out: &mut Vec<u8>, bytes: &[u8]) {
    #[allow(clippy::cast_possible_truncation)] // wire fields are a few KiB at most
    let len = bytes.len() as u32;
    out.extend_from_slice(&len.to_le_bytes());
    out.extend_from_slice(bytes);
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The constants must match the prover crate byte for byte.
    #[test]
    fn test_constants_match_prover_crate() {
        use bdp_sync_prover::identity::SigningTag;

        assert_eq!(DOMAIN_SEPARATOR, bdp_sync_prover::DOMAIN_SEPARATOR);
        assert_eq!(TAG_IDENTITY, SigningTag::Identity.as_byte());
        assert_eq!(TAG_SYNC_CHANGE, SigningTag::SyncChange.as_byte());
        assert_eq!(TAG_SETTLEMENT, SigningTag::Settlement.as_byte());
        assert_eq!(TAG_SYNC_COMMITMENT, SigningTag::SyncCommitment.as_byte());
        assert_eq!(TAG_RA_TLS, SigningTag::RaTls.as_byte());
        assert_eq!(
            TAG_DEPLOYMENT_REGISTRATION,
            SigningTag::DeploymentRegistration.as_byte()
        );
    }

    #[test]
    fn test_session_context_matches_prover_crate() {
        let ours = session_context("consent-1", "account-1");
        let theirs = bdp_sync_prover::SessionContext::new("consent-1", "account-1");
        assert_eq!(&ours, theirs.as_bytes());
    }
}
