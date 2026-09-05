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
//! RA_TLS          0x14   report_data = SHA-512(DST ‖ 0x14 ‖ SHA-256(tls_pk) ‖ rm_digest)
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

use sha2::{Digest, Sha256, Sha512};

// ── Constants ────────────────────────────────────────────────────────────

/// Domain-separation prefix for every enclave-bound or enclave-signed byte
/// string.
pub const DOMAIN_SEPARATOR: &[u8] = b"bdp-enclave-v1";

/// Digest of "no runtime manifest": the placeholder a binary binds until it
/// assembles the manifest of design §4.5 (RFC-0008 Stage 3).
///
/// A verifier that sees this digest knows the data source is **undisclosed**
/// and must treat the payload as it would a sandbox one.
pub const NO_RUNTIME_MANIFEST: [u8; 32] = [0u8; 32];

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
    Identity = 0x01,
    /// A per-change signature within a sync session.
    SyncChange = 0x11,
    /// The settlement statement of `blind-batch-sealing-plan.md` §4 —
    /// defined here so the tag space is fixed; nothing produces it yet.
    Settlement = 0x12,
    /// The session-level signature over the `SyncCommitment`.
    SyncCommitment = 0x13,
    /// Binding of an RA-TLS certificate key to an enclave (RFC-0009):
    /// `report_data = SHA-512(DST ‖ 0x14 ‖ SHA-256(tls_public_key) ‖ rm_digest)`.
    RaTls = 0x14,
    /// The attester key's certification of an enclave key (design §2.2).
    /// Signed by the SRA's **attester** (secp256k1 wallet) key, not the
    /// enclave key, and over `keccak256` of the tagged message rather than
    /// the message itself; it shares the tag space so no artefact of one
    /// key can be mistaken for the other's.
    DeploymentRegistration = 0x21,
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
    let mut msg = Vec::with_capacity(DOMAIN_SEPARATOR.len() + 1 + body.len());
    msg.extend_from_slice(DOMAIN_SEPARATOR);
    msg.push(tag.as_byte());
    msg.extend_from_slice(body);
    msg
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
/// with.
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
}

impl CommitmentPayload<'_> {
    /// Serialize as `u32le(len) ‖ prev_root ‖ u32le(len) ‖ root ‖ u32le(len)
    /// ‖ next_cursor ‖ u64le(count) ‖ i64le(timestamp) ‖ rm_digest ‖
    /// u64le(sequence)`.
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
                + 8,
        );
        push_len_prefixed(&mut out, self.prev_commitment_root);
        push_len_prefixed(&mut out, self.commitment_root);
        push_len_prefixed(&mut out, self.next_cursor.as_bytes());
        out.extend_from_slice(&self.transaction_count.to_le_bytes());
        out.extend_from_slice(&self.sync_timestamp_secs.to_le_bytes());
        out.extend_from_slice(self.rm_digest);
        out.extend_from_slice(&self.sequence.to_le_bytes());
        out
    }
}

/// Message signed under [`SigningTag::SyncCommitment`]:
/// `DST ‖ 0x13 ‖ ctx ‖ commitment_payload`.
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

fn push_len_prefixed(out: &mut Vec<u8>, bytes: &[u8]) {
    // The wire carries proofs and roots of a few KiB at most; a length that
    // does not fit u32 is a programming error, not a data condition.
    let len = u32::try_from(bytes.len()).expect("length-prefixed field exceeds u32");
    out.extend_from_slice(&len.to_le_bytes());
    out.extend_from_slice(bytes);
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
        let payload = CommitmentPayload {
            prev_commitment_root: &[0x01, 0x02],
            commitment_root: &[0x03],
            next_cursor: "cur",
            transaction_count: 7,
            sync_timestamp_secs: -5,
            rm_digest: &rm,
            sequence: 9,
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
        assert_eq!(payload.to_bytes(), expected);

        let ctx = SessionContext::new("c", "a");
        let msg = commitment_signing_message(&ctx, &payload);
        assert_eq!(&msg[..14], DOMAIN_SEPARATOR);
        assert_eq!(msg[14], 0x13);
        assert_eq!(&msg[15..79], ctx.as_bytes());
        assert_eq!(&msg[79..], &expected[..]);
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
            },
        );
        assert_ne!(change[14], commitment[14]);
    }
}
