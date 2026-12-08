//! Enclave identity binding and signing domain separation (RFC-0008 §Design).
//!
//! Everything the enclave binds into hardware or signs with its key goes
//! through this module, so that no two artefacts can ever be confused for
//! one another:
//!
//! ```text
//! DST = "bdp-enclave-v1"
//!
//! IDENTITY        0x01   report_data = SHA-512(DST ‖ 0x01 ‖ enclave_pk ‖ rm_digest)
//! SYNC_CHANGE     0x11   sig = Ed25519(DST ‖ 0x11 ‖ ctx ‖ change_payload)
//! SETTLEMENT      0x12   sig = Ed25519(DST ‖ 0x12 ‖ handle_hash ‖ amount ‖ currency ‖ wwd)
//! SYNC_COMMITMENT 0x13   sig = Ed25519(DST ‖ 0x13 ‖ ctx ‖ commitment_payload)
//!                        commitment_payload = lp(prev_root) ‖ lp(root) ‖ lp(next_cursor)
//!                          ‖ u64le(count) ‖ i64le(timestamp) ‖ rm_digest ‖ u64le(sequence)
//!                          ‖ evidence_digest                                    (RFC-0018)
//! RA_TLS          0x14   report_data = SHA-512(DST ‖ 0x14 ‖ SHA-256(tls_pk) ‖ rm_digest)
//! ATTESTER_BINDING 0x15  sig = Ed25519(DST ‖ 0x15 ‖ attester_address)
//! SEAL_REQUEST    0x17   sig = Ed25519(DST ‖ 0x17 ‖ seal_request_payload)
//! EVALUATE_PAGE   0x18   sig = Ed25519(DST ‖ 0x18 ‖ evaluate_page_payload)
//! FINGERPRINT_CLAIM 0x19 sig = Ed25519(DST ‖ 0x19 ‖ fingerprint_claim_payload)
//! REGISTRATION    0x21   sig = secp256k1_recoverable_attester(
//!                              keccak256(DST ‖ 0x21 ‖ registration_payload))
//!
//! ctx = SHA-256(consent_id) ‖ SHA-256(account_id)
//! ```
//!
//! The IDENTITY binding is taken **once per boot** (design §4.0/§4.2):
//! the enclave's hardware report carries it, and every later artefact is
//! merely a signature under the boot-attested key. `rm_digest` is the
//! SHA-256 of the canonical runtime manifest (design §4.5); until the
//! manifest exists (RFC-0008 Stage 3) binaries pass
//! [`NO_RUNTIME_MANIFEST`].
//!
//! The byte layouts here are a cross-repo contract: `bdp-sync-validator`
//! rebuilds them from raw wire fields without depending on this crate, and
//! its tests cross-check against these functions.

use bdp_seal_codec::address::ATTESTER_ADDRESS_LEN;
use bdp_seal_codec::domain as codec_domain;
use bdp_seal_codec::wire::push_len_prefixed;
use sha2::{Digest, Sha256, Sha512};

// ── Constants ────────────────────────────────────────────────────────────

/// Domain-separation prefix for every enclave-bound or enclave-signed byte
/// string (shared with every verifier through `bdp-seal-codec`).
pub use bdp_seal_codec::domain::DOMAIN_SEPARATOR;

/// Digest of "no runtime manifest": the placeholder a binary binds until it
/// assembles the manifest of design §4.5 (RFC-0008 Stage 3).
///
/// A verifier that sees this digest knows the data source is **undisclosed**
/// and must treat the payload as it would a sandbox one.
pub const NO_RUNTIME_MANIFEST: [u8; 32] = [0u8; 32];

/// The evidence digest of a sync that used no central-bank reference
/// (RFC-0018): what [`CommitmentPayload::evidence_digest`] carries when the
/// session converted nothing or the check is disabled.
pub use bdp_seal_codec::reference::NO_REFERENCE_EVIDENCE;

/// Length of [`SessionContext`] in bytes.
pub const SESSION_CONTEXT_LEN: usize = 64;

// ── SigningTag ───────────────────────────────────────────────────────────

/// Purpose tag that follows the domain separator.
///
/// The numeric values are wire contract; never renumber.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[repr(u8)]
pub enum SigningTag {
    /// The one hardware binding taken per boot: `enclave_pk ‖ rm_digest`.
    Identity = codec_domain::TAG_IDENTITY,
    /// A per-change signature within a sync session.
    SyncChange = codec_domain::TAG_SYNC_CHANGE,
    /// The settlement statement of a sync, signed once over every pool it
    /// sealed (RFC-0015): `Ed25519(DST ‖ 0x12 ‖ settlement_payload)`.
    Settlement = codec_domain::TAG_SETTLEMENT,
    /// The session-level signature over the `SyncCommitment`.
    SyncCommitment = codec_domain::TAG_SYNC_COMMITMENT,
    /// Binding of an RA-TLS certificate key to an enclave (RFC-0009):
    /// `report_data = SHA-512(DST ‖ 0x14 ‖ SHA-256(tls_public_key) ‖ rm_digest)`.
    RaTls = codec_domain::TAG_RA_TLS,
    /// The enclave's consent to the attester that may register it:
    /// `Ed25519(DST ‖ 0x15 ‖ attester_address)`. Signed by the **enclave**
    /// key, so `report_data` covers it transitively and no other attester can
    /// claim the deployment.
    AttesterBinding = codec_domain::TAG_ATTESTER_BINDING,
    /// The enclave's authorisation of one seal proposal it sends the
    /// deduplication service: `Ed25519(DST ‖ 0x17 ‖ seal_request_payload)`
    /// (`bdp_seal_codec::request::SealRequestFields`).
    SealRequest = codec_domain::TAG_SEAL_REQUEST,
    /// The enclave's authorisation of one page of blinded points it sends
    /// the deduplication service to evaluate (RFC-0020):
    /// `Ed25519(DST ‖ 0x18 ‖ evaluate_page_payload)`.
    EvaluatePage = codec_domain::TAG_EVALUATE_PAGE,
    /// The enclave's authorisation of one claim of the fingerprints it
    /// computed (RFC-0020): `Ed25519(DST ‖ 0x19 ‖ fingerprint_claim_payload)`.
    FingerprintClaim = codec_domain::TAG_FINGERPRINT_CLAIM,
    /// The statement a consumer claims a settled sync's total with
    /// (RFC-0023): `Ed25519(DST ‖ 0x1A ‖ settlement_claim_payload)`.
    SettlementClaim = codec_domain::TAG_SETTLEMENT_CLAIM,
    /// The attester key's certification of an enclave key (design §2.2).
    /// Signed by the SRA's **attester** (secp256k1 wallet) key, not the
    /// enclave key, and over `keccak256` of the tagged message rather than
    /// the message itself; it shares the tag space so no artefact of one
    /// key can be mistaken for the other's.
    DeploymentRegistration = codec_domain::TAG_DEPLOYMENT_REGISTRATION,
}

impl SigningTag {
    /// The tag byte as it appears on the wire.
    pub fn as_byte(self) -> u8 {
        self as u8
    }
}

// ── Framing ──────────────────────────────────────────────────────────────

/// Frame `body` as `DST ‖ tag ‖ body` — the exact bytes handed to the
/// signer or hasher.
pub fn tagged_message(tag: SigningTag, body: &[u8]) -> Vec<u8> {
    codec_domain::tagged_message(tag.as_byte(), body)
}

/// The 64-byte IDENTITY `report_data` (design §4.0):
/// `SHA-512(DST ‖ 0x01 ‖ enclave_pk ‖ rm_digest)`.
///
/// SHA-512 is used because it fills the 64-byte `REPORT_DATA` field of an
/// SEV-SNP report exactly; the Local profile carries the same bytes in its
/// `user_data`.
pub fn identity_report_data(enclave_pk: &[u8; 32], rm_digest: &[u8; 32]) -> [u8; 64] {
    let mut body = [0u8; 64];
    body[..32].copy_from_slice(enclave_pk);
    body[32..].copy_from_slice(rm_digest);
    Sha512::digest(tagged_message(SigningTag::Identity, &body)).into()
}

// ── SessionContext ───────────────────────────────────────────────────────

/// The sync session a signature belongs to: `SHA-256(consent_id) ‖
/// SHA-256(account_id)`.
///
/// Hashing keeps identifiers out of the signed bytes (REQ-DP2) while a
/// verifier, who knows which consent and account it asked for, can rebuild
/// the context and reject a signature lifted from another session
/// (design OQ-S2, P0-4).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SessionContext([u8; SESSION_CONTEXT_LEN]);

impl SessionContext {
    /// Derive the context for a `(consent_id, account_id)` pair.
    pub fn new(consent_id: &str, account_id: &str) -> Self {
        let mut ctx = [0u8; SESSION_CONTEXT_LEN];
        ctx[..32].copy_from_slice(&Sha256::digest(consent_id.as_bytes()));
        ctx[32..].copy_from_slice(&Sha256::digest(account_id.as_bytes()));
        Self(ctx)
    }

    /// The raw 64 context bytes.
    pub fn as_bytes(&self) -> &[u8; SESSION_CONTEXT_LEN] {
        &self.0
    }
}

// ── Commitment payload ───────────────────────────────────────────────────

/// Session-level facts the enclave signs on `Finished` (SYNC_COMMITMENT).
///
/// These are exactly the `SyncCommitment` fields that RFC-0004 left
/// unsigned (design OQ-S2): the root pair, the cursor progression, the live
/// count, the completion time, and the manifest digest the enclave booted
/// with; RFC-0012 appended the sequence and RFC-0018 the digest of the
/// reference evidence the session's rate checks used.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CommitmentPayload<'a> {
    /// Root before this session's changes.
    pub prev_commitment_root: &'a [u8],
    /// Root after this session's changes.
    pub commitment_root: &'a [u8],
    /// Cursor the client resumes from.
    pub next_cursor: &'a str,
    /// Live transactions in the commitment after this session.
    pub transaction_count: u64,
    /// Session completion time, Unix seconds.
    pub sync_timestamp_secs: i64,
    /// Digest of the runtime manifest bound in the IDENTITY report.
    pub rm_digest: &'a [u8; 32],
    /// Position in the account's chain of commitments (RFC-0012).
    pub sequence: u64,
    /// Digest of the reference evidence disclosed with the commitment
    /// (RFC-0018, `ReferenceEvidence::digest`), or
    /// [`NO_REFERENCE_EVIDENCE`] when the session converted nothing or the
    /// check is disabled.
    pub evidence_digest: &'a [u8; 32],
}

impl CommitmentPayload<'_> {
    /// Serialize as `u32le(len) ‖ prev_root ‖ u32le(len) ‖ root ‖ u32le(len)
    /// ‖ next_cursor ‖ u64le(count) ‖ i64le(timestamp) ‖ rm_digest ‖
    /// u64le(sequence) ‖ evidence_digest`.
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(
            4 + self.prev_commitment_root.len()
                + 4
                + self.commitment_root.len()
                + 4
                + self.next_cursor.len()
                + 8
                + 8
                + 32
                + 8
                + 32,
        );
        push_len_prefixed(&mut out, self.prev_commitment_root);
        push_len_prefixed(&mut out, self.commitment_root);
        push_len_prefixed(&mut out, self.next_cursor.as_bytes());
        out.extend_from_slice(&self.transaction_count.to_le_bytes());
        out.extend_from_slice(&self.sync_timestamp_secs.to_le_bytes());
        out.extend_from_slice(self.rm_digest);
        out.extend_from_slice(&self.sequence.to_le_bytes());
        out.extend_from_slice(self.evidence_digest);
        out
    }
}

/// The settlement facts of one sync (RFC-0015): the layout lives in
/// `bdp-seal-codec`, where every verifier rebuilds it from.
pub use bdp_seal_codec::settlement::SettlementFields as SettlementPayload;

/// Message signed under [`SigningTag::Settlement`]: `DST ‖ 0x12 ‖
/// settlement_payload`. No session context: L2 knows no consent or account,
/// and the payload's `context` already binds the attester and the cursor.
pub fn settlement_signing_message(payload: &SettlementPayload<'_>) -> Vec<u8> {
    payload.signing_message()
}

/// The claim facts of one settled sync (RFC-0023): the layout lives in
/// `bdp-seal-codec`, where every verifier rebuilds it from.
pub use bdp_seal_codec::claim::SettlementClaimFields as SettlementClaimPayload;

/// Message signed under [`SigningTag::SettlementClaim`]: `DST ‖ 0x1A ‖
/// settlement_claim_payload`. No session context, like the settlement's.
pub fn settlement_claim_signing_message(payload: &SettlementClaimPayload<'_>) -> Vec<u8> {
    payload.signing_message()
}

/// Message signed under [`SigningTag::AttesterBinding`]:
/// `DST ‖ 0x15 ‖ attester_address` (20 bytes).
///
/// The enclave signs this at boot for the attester it is configured under
/// (`fingerprint.attester`). L2's `EnclaveRegistry` verifies it against the
/// enclave key the report binds, which is what stops another attester
/// registering this deployment under its own address: the signature names one
/// address and nothing re-signs it.
pub fn attester_binding_message(attester: &[u8; ATTESTER_ADDRESS_LEN]) -> Vec<u8> {
    tagged_message(SigningTag::AttesterBinding, attester)
}

/// Message signed under [`SigningTag::SyncCommitment`]:
/// `DST ‖ 0x13 ‖ ctx ‖ commitment_payload`, the payload being
/// [`CommitmentPayload::to_bytes`] — the reference-evidence digest last.
pub fn commitment_signing_message(
    ctx: &SessionContext,
    payload: &CommitmentPayload<'_>,
) -> Vec<u8> {
    let mut body = Vec::with_capacity(SESSION_CONTEXT_LEN + 128);
    body.extend_from_slice(ctx.as_bytes());
    body.extend_from_slice(&payload.to_bytes());
    tagged_message(SigningTag::SyncCommitment, &body)
}

/// Message signed under [`SigningTag::SyncChange`]:
/// `DST ‖ 0x11 ‖ ctx ‖ change_payload`.
///
/// `change_payload` is [`crate::signing::signing_payload`].
pub fn change_signing_message(ctx: &SessionContext, change_payload: &[u8]) -> Vec<u8> {
    let mut body = Vec::with_capacity(SESSION_CONTEXT_LEN + change_payload.len());
    body.extend_from_slice(ctx.as_bytes());
    body.extend_from_slice(change_payload);
    tagged_message(SigningTag::SyncChange, &body)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_tag_values_are_pinned() {
        assert_eq!(SigningTag::Identity.as_byte(), 0x01);
        assert_eq!(SigningTag::SyncChange.as_byte(), 0x11);
        assert_eq!(SigningTag::Settlement.as_byte(), 0x12);
        assert_eq!(SigningTag::SyncCommitment.as_byte(), 0x13);
        assert_eq!(SigningTag::RaTls.as_byte(), 0x14);
        assert_eq!(SigningTag::AttesterBinding.as_byte(), 0x15);
        assert_eq!(SigningTag::SealRequest.as_byte(), 0x17);
        assert_eq!(SigningTag::EvaluatePage.as_byte(), 0x18);
        assert_eq!(SigningTag::FingerprintClaim.as_byte(), 0x19);
        assert_eq!(SigningTag::SettlementClaim.as_byte(), 0x1A);
        assert_eq!(SigningTag::DeploymentRegistration.as_byte(), 0x21);
        assert_eq!(DOMAIN_SEPARATOR, b"bdp-enclave-v1");
    }

    #[test]
    fn test_tagged_message_layout() {
        let msg = tagged_message(SigningTag::SyncChange, b"body");
        assert_eq!(&msg[..14], b"bdp-enclave-v1");
        assert_eq!(msg[14], 0x11);
        assert_eq!(&msg[15..], b"body");
    }

    #[test]
    fn test_identity_report_data_is_sha512_of_tagged_body() {
        let pk = [0x11u8; 32];
        let rm = [0x22u8; 32];
        let mut body = Vec::new();
        body.extend_from_slice(DOMAIN_SEPARATOR);
        body.push(0x01);
        body.extend_from_slice(&pk);
        body.extend_from_slice(&rm);
        let expected: [u8; 64] = Sha512::digest(&body).into();
        assert_eq!(identity_report_data(&pk, &rm), expected);
    }

    #[test]
    fn test_identity_report_data_binds_both_inputs() {
        let base = identity_report_data(&[1; 32], &[2; 32]);
        assert_ne!(base, identity_report_data(&[3; 32], &[2; 32]));
        assert_ne!(base, identity_report_data(&[1; 32], &[4; 32]));
    }

    #[test]
    fn test_session_context_hashes_each_identifier() {
        let ctx = SessionContext::new("consent-1", "account-1");
        assert_eq!(&ctx.as_bytes()[..32], &Sha256::digest(b"consent-1")[..]);
        assert_eq!(&ctx.as_bytes()[32..], &Sha256::digest(b"account-1")[..]);
        assert_ne!(ctx, SessionContext::new("consent-2", "account-1"));
        assert_ne!(ctx, SessionContext::new("consent-1", "account-2"));
        // Not confusable by moving the boundary.
        assert_ne!(ctx, SessionContext::new("consent-1account", "-1"));
    }

    #[test]
    fn test_commitment_payload_layout_is_pinned() {
        let rm = [0xAB; 32];
        let ev = [0xEF; 32];
        let payload = CommitmentPayload {
            prev_commitment_root: &[0x01, 0x02],
            commitment_root: &[0x03],
            next_cursor: "cur",
            transaction_count: 7,
            sync_timestamp_secs: -5,
            rm_digest: &rm,
            sequence: 9,
            evidence_digest: &ev,
        };
        let mut expected = Vec::new();
        expected.extend_from_slice(&2u32.to_le_bytes());
        expected.extend_from_slice(&[0x01, 0x02]);
        expected.extend_from_slice(&1u32.to_le_bytes());
        expected.extend_from_slice(&[0x03]);
        expected.extend_from_slice(&3u32.to_le_bytes());
        expected.extend_from_slice(b"cur");
        expected.extend_from_slice(&7u64.to_le_bytes());
        expected.extend_from_slice(&(-5i64).to_le_bytes());
        expected.extend_from_slice(&rm);
        expected.extend_from_slice(&9u64.to_le_bytes());
        expected.extend_from_slice(&ev);
        assert_eq!(payload.to_bytes(), expected);
        assert_ne!(
            CommitmentPayload {
                evidence_digest: &NO_REFERENCE_EVIDENCE,
                ..payload.clone()
            }
            .to_bytes(),
            payload.to_bytes(),
            "the evidence digest is signed"
        );

        let ctx = SessionContext::new("c", "a");
        let msg = commitment_signing_message(&ctx, &payload);
        assert_eq!(&msg[..14], DOMAIN_SEPARATOR);
        assert_eq!(msg[14], 0x13);
        assert_eq!(&msg[15..79], ctx.as_bytes());
        assert_eq!(&msg[79..], &expected[..]);
    }

    #[test]
    fn test_settlement_payload_layout_is_pinned() {
        let payload = SettlementPayload {
            context: &[0xC7; 32],
            rm_digest: &[0x5A; 32],
            commitment_root: &[0x11; 48],
            sequence: 9,
            currency: 826,
            units: 1_234,
            atto: 500_000_000_000_000_000,
            worldwide_day: 20_331,
            count: 42,
            f_fold: &[0xF0; 32],
        };
        let mut expected = Vec::new();
        expected.extend_from_slice(&[0xC7; 32]);
        expected.extend_from_slice(&[0x5A; 32]);
        expected.extend_from_slice(&48u32.to_le_bytes());
        expected.extend_from_slice(&[0x11; 48]);
        expected.extend_from_slice(&9u64.to_le_bytes());
        expected.extend_from_slice(&826u16.to_le_bytes());
        expected.extend_from_slice(&1_234u64.to_le_bytes());
        expected.extend_from_slice(&500_000_000_000_000_000u64.to_le_bytes());
        expected.extend_from_slice(&20_331u64.to_le_bytes());
        expected.extend_from_slice(&42u64.to_le_bytes());
        expected.extend_from_slice(&[0xF0; 32]);
        assert_eq!(payload.to_bytes(), expected);
        let msg = settlement_signing_message(&payload);
        assert_eq!(&msg[..14], DOMAIN_SEPARATOR);
        assert_eq!(msg[14], 0x12);
        assert_eq!(&msg[15..], &expected[..]);
    }

    #[test]
    fn test_change_and_commitment_messages_never_collide() {
        let ctx = SessionContext::new("c", "a");
        let body = vec![0u8; 40];
        let change = change_signing_message(&ctx, &body);
        let commitment = commitment_signing_message(
            &ctx,
            &CommitmentPayload {
                prev_commitment_root: &[],
                commitment_root: &[],
                next_cursor: "",
                transaction_count: 0,
                sync_timestamp_secs: 0,
                rm_digest: &[0; 32],
                sequence: 0,
                evidence_digest: &NO_REFERENCE_EVIDENCE,
            },
        );
        assert_ne!(change[14], commitment[14]);
    }
}
