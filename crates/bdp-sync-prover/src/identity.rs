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
    /// The settlement statement of a `BatchSeal` (RFC-0015):
    /// `Ed25519(DST ‖ 0x12 ‖ settlement_payload)`.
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

/// The settlement facts of one `BatchSeal` (RFC-0015). Two of them never
/// travel on the wire and are supplied by each verifier: `fs_group_key`
/// (the deduplication committee's threshold public key for `fs_epoch`) and
/// the enclave identity (the `SyncCommitment`'s).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SettlementPayload<'a> {
    /// The deduplication context the seal covers.
    pub context: &'a [u8; 32],
    /// This batch's seal id.
    pub seal_id: &'a [u8],
    /// The committee signing epoch that certified the batch: the epoch of
    /// the key the handle verified under, not of the claim pool.
    pub fs_epoch: u32,
    /// The committee's public key for that epoch, as the enclave verified
    /// the handle against it.
    pub fs_group_key: &'a [u8],
    /// Digest of the runtime manifest the enclave booted with: L2 rebuilds
    /// it from the registration, so a seal by this key under another
    /// manifest (another data source) fails.
    pub rm_digest: &'a [u8; 32],
    /// The enclosing commitment's root: the committed state the total was
    /// computed from.
    pub commitment_root: &'a [u8],
    /// The enclosing commitment's per-account sequence (RFC-0012).
    pub sequence: u64,
    /// ISO 4217 numeric currency code of the certified total.
    pub currency: u16,
    /// Whole units of the certified total.
    pub units: u64,
    /// Atto (10⁻¹⁸) units of the certified total.
    pub atto: u64,
    /// The settlement day the batch is dated to.
    pub worldwide_day: u64,
    /// Distinct fingerprints the batch claimed under `context`, as the
    /// committee's handle certified them.
    pub count: u64,
    /// The fold of those fingerprints under `context`, likewise certified.
    pub f_fold: &'a [u8; 32],
}

impl SettlementPayload<'_> {
    /// Serialize as `ctx ‖ lp(seal_id) ‖ u32le(fs_epoch) ‖ lp(fs_group_key)
    /// ‖ rm_digest ‖ lp(commitment_root) ‖ u64le(sequence) ‖ u16le(currency)
    /// ‖ u64le(units) ‖ u64le(atto) ‖ u64le(worldwide_day) ‖ u64le(count)
    /// ‖ f_fold(32)`.
    ///
    /// `count` and `f_fold` are appended, not interleaved: the layout is
    /// rebuilt by every verifier rather than parsed, so a field added at
    /// the end leaves the rest of the message byte-identical and makes the
    /// two encodings easy to hold side by side. There is no version number
    /// in the signed bytes to bump — the statement is versioned by the
    /// domain separator and the tag (RFC-0008) — so a seal that discloses
    /// no fold is refused at the wire boundary rather than rebuilt under a
    /// guessed layout (`bdp_sync_validator::decode_seal_fold`).
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(
            32 + 4
                + self.seal_id.len()
                + 4
                + 4
                + self.fs_group_key.len()
                + 32
                + 4
                + self.commitment_root.len()
                + 8
                + 2
                + 8
                + 8
                + 8
                + 8
                + 32,
        );
        out.extend_from_slice(self.context);
        push_len_prefixed(&mut out, self.seal_id);
        out.extend_from_slice(&self.fs_epoch.to_le_bytes());
        push_len_prefixed(&mut out, self.fs_group_key);
        out.extend_from_slice(self.rm_digest);
        push_len_prefixed(&mut out, self.commitment_root);
        out.extend_from_slice(&self.sequence.to_le_bytes());
        out.extend_from_slice(&self.currency.to_le_bytes());
        out.extend_from_slice(&self.units.to_le_bytes());
        out.extend_from_slice(&self.atto.to_le_bytes());
        out.extend_from_slice(&self.worldwide_day.to_le_bytes());
        out.extend_from_slice(&self.count.to_le_bytes());
        out.extend_from_slice(self.f_fold);
        out
    }
}

/// Message signed under [`SigningTag::Settlement`]: `DST ‖ 0x12 ‖
/// settlement_payload`. No session context: L2 knows no consent or account,
/// and the payload's `context` already binds the attester and the cursor.
pub fn settlement_signing_message(payload: &SettlementPayload<'_>) -> Vec<u8> {
    tagged_message(SigningTag::Settlement, &payload.to_bytes())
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
    fn test_settlement_payload_layout_is_pinned() {
        let payload = SettlementPayload {
            context: &[0xC7; 32],
            seal_id: &[0x01, 0x02, 0x03],
            fs_epoch: 7,
            fs_group_key: &[0xAA; 96],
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
        expected.extend_from_slice(&3u32.to_le_bytes());
        expected.extend_from_slice(&[1, 2, 3]);
        expected.extend_from_slice(&7u32.to_le_bytes());
        expected.extend_from_slice(&96u32.to_le_bytes());
        expected.extend_from_slice(&[0xAA; 96]);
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
            },
        );
        assert_ne!(change[14], commitment[14]);
    }
}
