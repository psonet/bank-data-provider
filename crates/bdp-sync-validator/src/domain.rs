//! Domain separation shared by every RFC-0008 artefact.
//!
//! The separator, the tags and the framing come from `bdp-seal-codec`, the
//! leaf crate the enclave signs with — so this verifier is built without
//! depending on `bdp-sync-prover`, and cannot drift from it either. The
//! tests still cross-check the values against the prover crate.
//!
//! ```text
//! DST = "bdp-enclave-v1"
//!
//! IDENTITY        0x01   report_data = SHA-512(DST ‖ 0x01 ‖ enclave_pk ‖ rm_digest)
//! SYNC_CHANGE     0x11   sig = Ed25519(DST ‖ 0x11 ‖ ctx ‖ change_payload)
//! SETTLEMENT      0x12   sig = Ed25519(DST ‖ 0x12 ‖ settlement_payload)
//! SYNC_COMMITMENT 0x13   sig = Ed25519(DST ‖ 0x13 ‖ ctx ‖ commitment_payload)
//! SETTLEMENT_CLAIM 0x1A  sig = Ed25519(DST ‖ 0x1A ‖ settlement_claim_payload)
//! REGISTRATION    0x21   sig = secp256k1_recoverable_attester(
//!                              keccak256(DST ‖ 0x21 ‖ registration_payload))
//!
//! ctx = SHA-256(consent_id) ‖ SHA-256(account_id)
//! ```

use sha2::{Digest, Sha256};

pub use bdp_seal_codec::domain::{
    tagged_message, DOMAIN_SEPARATOR, TAG_ATTESTER_BINDING, TAG_DEPLOYMENT_REGISTRATION,
    TAG_IDENTITY, TAG_RA_TLS, TAG_SETTLEMENT, TAG_SETTLEMENT_CLAIM, TAG_SYNC_CHANGE,
    TAG_SYNC_COMMITMENT,
};
pub(crate) use bdp_seal_codec::wire::push_len_prefixed;

/// Length of the session context in bytes.
pub const SESSION_CONTEXT_LEN: usize = 64;

/// The sync session a signature belongs to:
/// `SHA-256(consent_id) ‖ SHA-256(account_id)`.
pub fn session_context(consent_id: &str, account_id: &str) -> [u8; SESSION_CONTEXT_LEN] {
    let mut ctx = [0u8; SESSION_CONTEXT_LEN];
    ctx[..32].copy_from_slice(&Sha256::digest(consent_id.as_bytes()));
    ctx[32..].copy_from_slice(&Sha256::digest(account_id.as_bytes()));
    ctx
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
        assert_eq!(TAG_SETTLEMENT_CLAIM, SigningTag::SettlementClaim.as_byte());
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
