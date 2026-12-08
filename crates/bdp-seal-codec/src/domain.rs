//! Domain separation shared by every RFC-0008 artefact.
//!
//! ```text
//! DST = "bdp-enclave-v1"
//!
//! IDENTITY        0x01   report_data = SHA-512(DST ‖ 0x01 ‖ enclave_pk ‖ rm_digest)
//! SYNC_CHANGE     0x11   sig = Ed25519(DST ‖ 0x11 ‖ ctx ‖ change_payload)
//! SETTLEMENT      0x12   sig = Ed25519(DST ‖ 0x12 ‖ settlement_payload)
//! SYNC_COMMITMENT 0x13   sig = Ed25519(DST ‖ 0x13 ‖ ctx ‖ commitment_payload)
//! RA_TLS          0x14   report_data = SHA-512(DST ‖ 0x14 ‖ SHA-256(tls_public_key) ‖ rm_digest)
//! ATTESTER_BINDING 0x15  sig = Ed25519(DST ‖ 0x15 ‖ attester_address)
//! SEAL_REQUEST    0x17   sig = Ed25519(DST ‖ 0x17 ‖ seal_request_payload)
//! EVALUATE_PAGE   0x18   sig = Ed25519(DST ‖ 0x18 ‖ evaluate_page_payload)
//! FINGERPRINT_CLAIM 0x19 sig = Ed25519(DST ‖ 0x19 ‖ fingerprint_claim_payload)
//! SETTLEMENT_CLAIM 0x1A  sig = Ed25519(DST ‖ 0x1A ‖ settlement_claim_payload)
//! REGISTRATION    0x21   sig = secp256k1_recoverable_attester(
//!                              keccak256(DST ‖ 0x21 ‖ registration_payload))
//! ```
//!
//! The numeric values are wire contract; never renumber.

/// Domain-separation prefix for every enclave-bound or enclave-signed byte
/// string.
pub const DOMAIN_SEPARATOR: &[u8] = b"bdp-enclave-v1";

/// Tag of the boot IDENTITY binding: `enclave_pk ‖ rm_digest`.
pub const TAG_IDENTITY: u8 = 0x01;
/// Tag of a per-change signature within a sync session.
pub const TAG_SYNC_CHANGE: u8 = 0x11;
/// Tag of the settlement statement of a sync, signed once over its
/// sealed pools (RFC-0015).
pub const TAG_SETTLEMENT: u8 = 0x12;
/// Tag of the session-level signature over the `SyncCommitment`.
pub const TAG_SYNC_COMMITMENT: u8 = 0x13;
/// Tag of the RA-TLS certificate-key binding (RFC-0009).
pub const TAG_RA_TLS: u8 = 0x14;
/// Tag of the enclave's consent to the attester that may register it: the
/// enclave signs the 20-byte attester address with its own key, so the
/// address is transitively inside the report through `enclave_pk`. Without
/// it, any attester holding a copy of the report and manifest could register
/// the deployment under its own address (L2 `EnclaveRegistry`, payload
/// version 2).
pub const TAG_ATTESTER_BINDING: u8 = 0x15;
/// Tag of the enclave's authorisation of one seal proposal it sends the
/// deduplication service (`SealBatch`): see
/// [`crate::request::SealRequestFields`].
pub const TAG_SEAL_REQUEST: u8 = 0x17;
/// Tag of the enclave's authorisation of one page of blinded points it
/// sends the deduplication service to evaluate (`EvaluateBlinded`,
/// RFC-0020). The body is the service's own layout, `fp-canonical`'s
/// `enclave::evaluate_page_message`.
pub const TAG_EVALUATE_PAGE: u8 = 0x18;
/// Tag of the enclave's authorisation of one claim of the fingerprints it
/// computed (`ClaimBatch`, RFC-0020). The body is the service's own layout,
/// `fp-canonical`'s `enclave::fingerprint_claim_message`.
pub const TAG_FINGERPRINT_CLAIM: u8 = 0x19;
/// Tag of the statement a consumer claims a settled sync with (RFC-0023):
/// [`crate::claim::SettlementClaimFields`].
pub const TAG_SETTLEMENT_CLAIM: u8 = 0x1A;
/// Tag of the deployment registration: signed by the SRA's **attester**
/// secp256k1 key over `keccak256` of the tagged message, not by the enclave
/// key. It shares the tag space so no artefact of one key can be mistaken
/// for the other's.
pub const TAG_DEPLOYMENT_REGISTRATION: u8 = 0x21;

/// Frame `body` as `DST ‖ tag ‖ body` — the exact bytes handed to the
/// signer or hasher.
pub fn tagged_message(tag: u8, body: &[u8]) -> Vec<u8> {
    let mut msg = Vec::with_capacity(DOMAIN_SEPARATOR.len() + 1 + body.len());
    msg.extend_from_slice(DOMAIN_SEPARATOR);
    msg.push(tag);
    msg.extend_from_slice(body);
    msg
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_tag_values_are_pinned() {
        assert_eq!(TAG_IDENTITY, 0x01);
        assert_eq!(TAG_SYNC_CHANGE, 0x11);
        assert_eq!(TAG_SETTLEMENT, 0x12);
        assert_eq!(TAG_SYNC_COMMITMENT, 0x13);
        assert_eq!(TAG_RA_TLS, 0x14);
        assert_eq!(TAG_ATTESTER_BINDING, 0x15);
        assert_eq!(TAG_SEAL_REQUEST, 0x17);
        assert_eq!(TAG_EVALUATE_PAGE, 0x18);
        assert_eq!(TAG_FINGERPRINT_CLAIM, 0x19);
        assert_eq!(TAG_SETTLEMENT_CLAIM, 0x1A);
        assert_eq!(TAG_DEPLOYMENT_REGISTRATION, 0x21);
    }

    #[test]
    fn test_tagged_message_layout() {
        let msg = tagged_message(TAG_SETTLEMENT, b"body");
        assert_eq!(&msg[..14], b"bdp-enclave-v1");
        assert_eq!(msg[14], 0x12);
        assert_eq!(&msg[15..], b"body");
    }
}
