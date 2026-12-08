//! Signature verification (RFC-0004, RFC-0008).
//!
//! Provides client-side verification of the two Ed25519 signatures the
//! enclave produces during a sync:
//!
//! - the **per-change signature** on every `TransactionChange`, bound to
//!   the change, its proofs, and the sync session (`SYNC_CHANGE`, `0x11`);
//! - the **commitment signature** on the final `SyncCommitment`, bound to
//!   the root pair, cursor, count, timestamp, manifest digest, sequence
//!   and the digest of the reference evidence (`SYNC_COMMITMENT`, `0x13`).
//!
//! Both are re-implemented here from raw wire components so that a
//! verifier can work without domain-type dependencies. The server side is
//! `bdp_sync_prover::identity` and `bdp_sync_prover::signing`.
//!
//! # Per-change signing message
//!
//! ```text
//! "bdp-enclave-v1" ‖ 0x11
//!   ‖ SHA-256(consent_id) ‖ SHA-256(account_id)
//!   ‖ [change_type: 1 byte]        1=ADDED, 2=MODIFIED, 3=REMOVED
//!   ‖ [id_hash: 32 bytes]          SHA-256(transaction_id)
//!   ‖ [content_hash: 32 bytes]     SHA-256(content fields) or zeros for REMOVED
//!   ‖ [prev_proof_len: 4 bytes LE] ‖ [prev_proof]
//!   ‖ [curr_proof_len: 4 bytes LE] ‖ [curr_proof]
//! ```
//!
//! # Commitment signing message
//!
//! ```text
//! "bdp-enclave-v1" ‖ 0x13
//!   ‖ SHA-256(consent_id) ‖ SHA-256(account_id)
//!   ‖ u32le(len) ‖ prev_commitment_root
//!   ‖ u32le(len) ‖ commitment_root
//!   ‖ u32le(len) ‖ next_cursor
//!   ‖ u64le(transaction_count)
//!   ‖ i64le(sync_timestamp_secs)
//!   ‖ rm_digest (32 bytes)
//!   ‖ u64le(sequence)                     (RFC-0012)
//!   ‖ evidence_digest (32 bytes)          (RFC-0018; all zero without evidence)
//! ```

use bdp_seal_codec::group_key::decode_group_key;
use ed25519_dalek::{Signature, VerifyingKey};
use sha2::{Digest, Sha256};

use crate::domain::{
    push_len_prefixed, session_context, tagged_message, TAG_SETTLEMENT, TAG_SYNC_CHANGE,
    TAG_SYNC_COMMITMENT,
};
use crate::error::SignatureVerificationError;

// ── ChangeFields ────────────────────────────────────────────────────────

/// The wire fields of one `TransactionChange` that its signature covers.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ChangeFields<'a> {
    /// `1` for ADDED, `2` for MODIFIED, `3` for REMOVED.
    pub change_type: u8,
    /// SHA-256 of the transaction ID.
    pub id_hash: &'a [u8; 32],
    /// SHA-256 of the transaction content fields, or all zeros for REMOVED.
    pub content_hash: &'a [u8; 32],
    /// Serialized commitment proof before the change (empty if absent).
    pub prev_proof: &'a [u8],
    /// Serialized commitment proof after the change.
    pub curr_proof: &'a [u8],
}

/// Build the canonical change payload from raw components.
///
/// This is the RFC-0004 layout that follows the session context in the
/// signed message: a flat concatenation with length-prefixed proof bytes.
pub fn build_signing_payload(
    change_type: u8,
    id_hash: &[u8; 32],
    content_hash: &[u8; 32],
    prev_proof: &[u8],
    curr_proof: &[u8],
) -> Vec<u8> {
    let capacity = 1 + 32 + 32 + 4 + prev_proof.len() + 4 + curr_proof.len();
    let mut payload = Vec::with_capacity(capacity);

    payload.push(change_type);
    payload.extend_from_slice(id_hash);
    payload.extend_from_slice(content_hash);
    push_len_prefixed(&mut payload, prev_proof);
    push_len_prefixed(&mut payload, curr_proof);

    payload
}

/// Build the exact bytes the enclave signed for one change (RFC-0008).
pub fn build_change_signing_message(
    consent_id: &str,
    account_id: &str,
    change: &ChangeFields<'_>,
) -> Vec<u8> {
    let payload = build_signing_payload(
        change.change_type,
        change.id_hash,
        change.content_hash,
        change.prev_proof,
        change.curr_proof,
    );
    let ctx = session_context(consent_id, account_id);
    let mut body = Vec::with_capacity(ctx.len() + payload.len());
    body.extend_from_slice(&ctx);
    body.extend_from_slice(&payload);
    tagged_message(TAG_SYNC_CHANGE, &body)
}

/// Verify a per-change Ed25519 signature.
///
/// Reconstructs the session-bound signing message and verifies the
/// signature against the enclave's public key. `consent_id` and
/// `account_id` are the ones the verifier itself requested; a signature
/// made for any other session fails.
pub fn verify_change_signature(
    consent_id: &str,
    account_id: &str,
    change: &ChangeFields<'_>,
    signature: &[u8; 64],
    public_key: &[u8; 32],
) -> Result<(), SignatureVerificationError> {
    let message = build_change_signing_message(consent_id, account_id, change);
    verify_ed25519(&message, signature, public_key)
}

// ── CommitmentFields ────────────────────────────────────────────────────

/// The wire fields of a `SyncCommitment` that `commitment_signature`
/// covers.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CommitmentFields<'a> {
    /// Root before this session's changes.
    pub prev_commitment_root: &'a [u8],
    /// Root after this session's changes.
    pub commitment_root: &'a [u8],
    /// Cursor the client resumes from.
    pub next_cursor: &'a str,
    /// Live transactions after this session.
    pub transaction_count: u64,
    /// `sync_timestamp.seconds`.
    pub sync_timestamp_secs: i64,
    /// Digest of the runtime manifest the enclave booted with.
    pub rm_digest: &'a [u8; 32],
    /// Position in the account's chain of commitments (RFC-0012).
    pub sequence: u64,
    /// Digest of the disclosed `reference_evidence` (RFC-0018), as
    /// [`crate::reference::evidence_digest`] recomputes it from the wire,
    /// or [`NO_REFERENCE_EVIDENCE`] when the commitment carries none.
    pub evidence_digest: &'a [u8; 32],
}

/// The evidence digest of a commitment that discloses no reference
/// evidence (RFC-0018): all zero.
pub use bdp_seal_codec::reference::NO_REFERENCE_EVIDENCE;

/// Domain of the committee's handle message (RFC-0019, v4). Not part of
/// the RFC-0008 tag space: it is the deduplication committee's own domain,
/// shared with the enclave through `bdp-seal-codec` so a verifier rebuilds
/// the statement the committee made about a seal without depending on the
/// prover crate.
pub use bdp_seal_codec::handle::HANDLE_DOMAIN;

/// The facts of one sync's settlement (RFC-0015), as the
/// `BatchSettlement` discloses them and the enclosing commitment and
/// registration supply the rest. The layout is `bdp-seal-codec`'s, the one
/// the enclave signs.
pub use bdp_seal_codec::settlement::SettlementFields;

/// Build the exact bytes the enclave signed for a sync's settlement
/// (RFC-0015).
pub fn build_settlement_signing_message(fields: &SettlementFields<'_>) -> Vec<u8> {
    fields.signing_message()
}

/// The facts of a settled sync's claim (RFC-0023), in `bdp-seal-codec`'s layout,
/// the one the enclave signs; the registration supplies `rm_digest`.
pub use bdp_seal_codec::claim::{SettlementClaimFields, NO_REFERRER, REFERRER_LEN};

/// Build the exact bytes the enclave signed for a settled sync's claim
/// (RFC-0023).
pub fn build_settlement_claim_signing_message(fields: &SettlementClaimFields<'_>) -> Vec<u8> {
    fields.signing_message()
}

/// The bytes the deduplication committee signed for the handle behind a
/// seal (RFC-0019, handle message v4):
///
/// ```text
/// "bdp-fs-handle-v4" ‖ attester(20) ‖ ctx(32) ‖ u32le(len(seal_id)) ‖ seal_id
///                    ‖ u64le(count) ‖ f_fold(32) ‖ u32le(pool_epoch)
/// ```
///
/// The committee signs it under `PK_att(pool_epoch)`, the attestation key of
/// the seal's own claim pool.
///
/// Every value but `attester` is on the wire in the seal itself, and
/// `attester` is the address the stream's deployment registration recovers
/// to ([`verify_registration`](crate::verify_registration)) — so a verifier
/// can rebuild, from the seal alone, the exact statement the committee
/// made. Nothing here checks the committee's signature: it does not travel
/// with the seal, because the enclave verified it before it signed
/// (RFC-0015). What this is for is the party that holds the committee's
/// signature — L2, against its epoch directory, or an operator comparing
/// with the fingerprint service — and for pinning the layout against the
/// producing side.
pub fn build_handle_message(
    attester: &[u8; 20],
    context: &[u8; 32],
    seal_id: &[u8],
    count: u64,
    f_fold: &[u8; 32],
    pool_epoch: u32,
) -> Vec<u8> {
    bdp_seal_codec::handle::handle_message(attester, context, seal_id, count, f_fold, pool_epoch)
}

/// The fold a seal discloses, as the 32 bytes the settlement message needs.
///
/// The batch's contents are part of what the enclave signed (RFC-0015), so
/// a seal whose fold is not exactly 32 bytes cannot have its settlement
/// message rebuilt and is refused rather than verified under a guess.
///
/// # Errors
///
/// A message naming the length found, suitable for display next to the
/// seal.
pub fn decode_seal_fold(f_fold: &[u8]) -> Result<[u8; 32], String> {
    <[u8; 32]>::try_from(f_fold).map_err(|_| {
        format!(
            "seal f_fold is {} bytes, not the 32 of a fold",
            f_fold.len()
        )
    })
}

/// Verify a `BatchSettlement.settle_sig` under the stream's enclave key.
///
/// The signature covers the batch totals, not the seals: that the seals add
/// up to them, and that each seal's handle verifies under the committee's
/// key, is checked by L2, which holds the committee's epoch directory.
pub fn verify_settlement_signature(
    fields: &SettlementFields<'_>,
    signature: &[u8; 64],
    public_key: &[u8; 32],
) -> Result<(), SignatureVerificationError> {
    verify_ed25519(
        &build_settlement_signing_message(fields),
        signature,
        public_key,
    )
}

/// Verify a `BatchSettlement.claim_sig` under the stream's enclave key.
pub fn verify_settlement_claim_signature(
    fields: &SettlementClaimFields<'_>,
    signature: &[u8; 64],
    public_key: &[u8; 32],
) -> Result<(), SignatureVerificationError> {
    verify_ed25519(
        &build_settlement_claim_signing_message(fields),
        signature,
        public_key,
    )
}

/// Check that a seal's disclosed committee key is a usable public key:
/// a compressed BLS12-381 G2 point of the prime-order subgroup, and not
/// the identity.
///
/// The enclave decodes the key with the very same function
/// (`bdp-seal-codec`), so a key it refused is one no verifier accepts, and a
/// seal whose key does not is not a seal any enclave of this code made.
/// A seal whose key does not decode is one no enclave of this code
/// verified a handle under, so a verifier reports it as failed rather than
/// merely unverifiable.
///
/// # Errors
///
/// A message naming what is wrong with the key — its length, its encoding,
/// or its subgroup — suitable for display next to the seal.
pub fn decode_committee_key(key: &[u8]) -> Result<(), String> {
    decode_group_key(key).map(|_| ())
}

/// Build the exact bytes the enclave signed for a commitment (RFC-0008;
/// `sequence` appended by RFC-0012, `evidence_digest` by RFC-0018).
pub fn build_commitment_signing_message(
    consent_id: &str,
    account_id: &str,
    fields: &CommitmentFields<'_>,
) -> Vec<u8> {
    let ctx = session_context(consent_id, account_id);
    let mut body = Vec::with_capacity(ctx.len() + 128);
    body.extend_from_slice(&ctx);
    push_len_prefixed(&mut body, fields.prev_commitment_root);
    push_len_prefixed(&mut body, fields.commitment_root);
    push_len_prefixed(&mut body, fields.next_cursor.as_bytes());
    body.extend_from_slice(&fields.transaction_count.to_le_bytes());
    body.extend_from_slice(&fields.sync_timestamp_secs.to_le_bytes());
    body.extend_from_slice(fields.rm_digest);
    body.extend_from_slice(&fields.sequence.to_le_bytes());
    body.extend_from_slice(fields.evidence_digest);
    tagged_message(TAG_SYNC_COMMITMENT, &body)
}

/// Verify the commitment signature of a `SyncCommitment`.
pub fn verify_commitment_signature(
    consent_id: &str,
    account_id: &str,
    fields: &CommitmentFields<'_>,
    signature: &[u8; 64],
    public_key: &[u8; 32],
) -> Result<(), SignatureVerificationError> {
    let message = build_commitment_signing_message(consent_id, account_id, fields);
    verify_ed25519(&message, signature, public_key)
}

fn verify_ed25519(
    message: &[u8],
    signature: &[u8; 64],
    public_key: &[u8; 32],
) -> Result<(), SignatureVerificationError> {
    let verifying_key = VerifyingKey::from_bytes(public_key)
        .map_err(|e| SignatureVerificationError::InvalidPublicKey(e.to_string()))?;
    let sig = Signature::from_bytes(signature);
    verifying_key
        .verify_strict(message, &sig)
        .map_err(|_| SignatureVerificationError::VerificationFailed)
}

// ── Hash computation ────────────────────────────────────────────────────

/// Compute `id_hash` from a transaction ID.
///
/// Returns `SHA-256(id.as_bytes())`.  This matches the computation in
/// `Transaction::new()` from `bdp-integration`.
pub fn compute_id_hash(tx_id: &str) -> [u8; 32] {
    Sha256::digest(tx_id.as_bytes()).into()
}

/// Compute `content_hash` from transaction content fields.
///
/// The fields are hashed in a fixed order matching `Transaction::new()`
/// in `bdp-integration`:
///
/// ```text
/// SHA-256(
///   id_bytes || bank_identifier_bytes || name_bytes
///   || [status: 1 byte]
///   || [currency: 2 bytes LE]
///   || [base: 8 bytes LE]
///   || [atto: 8 bytes LE]
///   || [initiation_ts: 8 bytes LE]
///   || [settlement_ts: 8 bytes LE]
///   || [is_spending: 1 byte]
/// )
/// ```
///
/// # Arguments
///
/// * `status` — `0`=Unspecified, `1`=Pending, `2`=Posted, `3`=Cancelled.
///   These values match the proto `TransactionStatus` enum values and the
///   domain `TransactionStatus` `repr(u8)` discriminants.
/// * `currency` — ISO 4217 numeric code (e.g. 978 for EUR, 840 for USD).
/// * `initiation_ts` / `settlement_ts` — epoch seconds, `0` if absent.
#[allow(clippy::too_many_arguments)] // mirrors Transaction::new() field list
pub fn compute_content_hash(
    id: &str,
    bank_identifier: &str,
    name: &str,
    status: u8,
    currency: u16,
    base: u64,
    atto: u64,
    initiation_ts: i64,
    settlement_ts: i64,
    is_spending: bool,
) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(id);
    hasher.update(bank_identifier);
    hasher.update(name);
    hasher.update([status]);
    hasher.update(currency.to_le_bytes());
    hasher.update(base.to_le_bytes());
    hasher.update(atto.to_le_bytes());
    hasher.update(initiation_ts.to_le_bytes());
    hasher.update(settlement_ts.to_le_bytes());
    hasher.update([u8::from(is_spending)]);
    hasher.finalize().into()
}

// ── C FFI ───────────────────────────────────────────────────────────────

/// Verify a per-change Ed25519 signature (C FFI).
///
/// `consent_id` / `account_id` are UTF-8 byte strings of the request the
/// change was served for.
///
/// # Returns
///
/// * `1` — signature is valid.
/// * `0` — signature is invalid, a pointer was null, or an id was not UTF-8.
///
/// # Safety
///
/// All pointer parameters must point to valid, readable memory of the
/// specified size.  `id_hash` must be 32 bytes, `content_hash` 32 bytes,
/// `signature` 64 bytes, `public_key` 32 bytes.  Length-qualified pointers
/// must have at least the corresponding `_len` bytes.
#[cfg(feature = "ffi")]
#[no_mangle]
#[allow(clippy::too_many_arguments)] // flat C ABI mirrors the wire fields
pub unsafe extern "C" fn bdp_verify_change_signature(
    consent_id: *const u8,
    consent_id_len: usize,
    account_id: *const u8,
    account_id_len: usize,
    change_type: u8,
    id_hash: *const u8,
    content_hash: *const u8,
    prev_proof: *const u8,
    prev_proof_len: usize,
    curr_proof: *const u8,
    curr_proof_len: usize,
    signature: *const u8,
    public_key: *const u8,
) -> i32 {
    if consent_id.is_null()
        || account_id.is_null()
        || id_hash.is_null()
        || content_hash.is_null()
        || prev_proof.is_null()
        || curr_proof.is_null()
        || signature.is_null()
        || public_key.is_null()
    {
        return 0;
    }

    let consent_id = unsafe { std::slice::from_raw_parts(consent_id, consent_id_len) };
    let account_id = unsafe { std::slice::from_raw_parts(account_id, account_id_len) };
    let (Ok(consent_id), Ok(account_id)) = (
        std::str::from_utf8(consent_id),
        std::str::from_utf8(account_id),
    ) else {
        return 0;
    };
    let id_hash = unsafe { &*(id_hash as *const [u8; 32]) };
    let content_hash = unsafe { &*(content_hash as *const [u8; 32]) };
    let prev_proof = unsafe { std::slice::from_raw_parts(prev_proof, prev_proof_len) };
    let curr_proof = unsafe { std::slice::from_raw_parts(curr_proof, curr_proof_len) };
    let signature = unsafe { &*(signature as *const [u8; 64]) };
    let public_key = unsafe { &*(public_key as *const [u8; 32]) };

    let change = ChangeFields {
        change_type,
        id_hash,
        content_hash,
        prev_proof,
        curr_proof,
    };
    match verify_change_signature(consent_id, account_id, &change, signature, public_key) {
        Ok(()) => 1,
        Err(_) => 0,
    }
}

/// Verify the commitment signature of a `SyncCommitment` (C FFI).
///
/// # Returns
///
/// * `1` — signature is valid.
/// * `0` — signature is invalid, a pointer was null, or an id was not UTF-8.
///
/// # Safety
///
/// All pointer parameters must point to valid, readable memory of the
/// specified size. `rm_digest` and `evidence_digest` must be 32 bytes
/// (`evidence_digest` all zero for a commitment without reference
/// evidence, RFC-0018), `signature` 64 bytes, `public_key` 32 bytes.
/// Length-qualified pointers must have at least the corresponding `_len`
/// bytes.
#[cfg(feature = "ffi")]
#[no_mangle]
#[allow(clippy::too_many_arguments)] // flat C ABI mirrors the wire fields
pub unsafe extern "C" fn bdp_verify_commitment_signature(
    consent_id: *const u8,
    consent_id_len: usize,
    account_id: *const u8,
    account_id_len: usize,
    prev_commitment_root: *const u8,
    prev_commitment_root_len: usize,
    commitment_root: *const u8,
    commitment_root_len: usize,
    next_cursor: *const u8,
    next_cursor_len: usize,
    transaction_count: u64,
    sync_timestamp_secs: i64,
    rm_digest: *const u8,
    sequence: u64,
    evidence_digest: *const u8,
    signature: *const u8,
    public_key: *const u8,
) -> i32 {
    if consent_id.is_null()
        || account_id.is_null()
        || prev_commitment_root.is_null()
        || commitment_root.is_null()
        || next_cursor.is_null()
        || rm_digest.is_null()
        || evidence_digest.is_null()
        || signature.is_null()
        || public_key.is_null()
    {
        return 0;
    }

    let consent_id = unsafe { std::slice::from_raw_parts(consent_id, consent_id_len) };
    let account_id = unsafe { std::slice::from_raw_parts(account_id, account_id_len) };
    let next_cursor = unsafe { std::slice::from_raw_parts(next_cursor, next_cursor_len) };
    let (Ok(consent_id), Ok(account_id), Ok(next_cursor)) = (
        std::str::from_utf8(consent_id),
        std::str::from_utf8(account_id),
        std::str::from_utf8(next_cursor),
    ) else {
        return 0;
    };
    let prev_commitment_root =
        unsafe { std::slice::from_raw_parts(prev_commitment_root, prev_commitment_root_len) };
    let commitment_root =
        unsafe { std::slice::from_raw_parts(commitment_root, commitment_root_len) };
    let rm_digest = unsafe { &*(rm_digest as *const [u8; 32]) };
    let evidence_digest = unsafe { &*(evidence_digest as *const [u8; 32]) };
    let signature = unsafe { &*(signature as *const [u8; 64]) };
    let public_key = unsafe { &*(public_key as *const [u8; 32]) };

    let fields = CommitmentFields {
        prev_commitment_root,
        commitment_root,
        next_cursor,
        transaction_count,
        sync_timestamp_secs,
        rm_digest,
        sequence,
        evidence_digest,
    };
    match verify_commitment_signature(consent_id, account_id, &fields, signature, public_key) {
        Ok(()) => 1,
        Err(_) => 0,
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)] // test code: a panic is the report

    use super::*;
    use ed25519_dalek::{Signer, SigningKey};

    fn keypair() -> (SigningKey, [u8; 32]) {
        let signing_key = SigningKey::from_bytes(&[42u8; 32]);
        let public_key = signing_key.verifying_key().to_bytes();
        (signing_key, public_key)
    }

    #[test]
    fn test_build_signing_payload_layout() {
        let id_hash = [0xAA; 32];
        let content_hash = [0xBB; 32];
        let prev = vec![0x11; 4];
        let curr = vec![0x22; 8];

        let payload = build_signing_payload(2, &id_hash, &content_hash, &prev, &curr);

        // 1 + 32 + 32 + 4 + 4 + 4 + 8 = 85
        assert_eq!(payload.len(), 85);
        assert_eq!(payload[0], 2); // change_type
        assert_eq!(&payload[1..33], &id_hash); // id_hash
        assert_eq!(&payload[33..65], &content_hash); // content_hash

        // prev_proof_len = 4 (LE)
        assert_eq!(&payload[65..69], &4u32.to_le_bytes());
        assert_eq!(&payload[69..73], &prev[..]);

        // curr_proof_len = 8 (LE)
        assert_eq!(&payload[73..77], &8u32.to_le_bytes());
        assert_eq!(&payload[77..85], &curr[..]);
    }

    #[test]
    fn test_change_signing_message_layout() {
        let id_hash = [0xAA; 32];
        let content_hash = [0xBB; 32];
        let change = ChangeFields {
            change_type: 1,
            id_hash: &id_hash,
            content_hash: &content_hash,
            prev_proof: &[],
            curr_proof: &[0x22; 8],
        };
        let msg = build_change_signing_message("c", "a", &change);
        assert_eq!(&msg[..14], b"bdp-enclave-v1");
        assert_eq!(msg[14], 0x11);
        assert_eq!(&msg[15..79], &session_context("c", "a"));
        assert_eq!(
            &msg[79..],
            &build_signing_payload(1, &id_hash, &content_hash, &[], &[0x22; 8])[..]
        );
    }

    #[test]
    fn test_compute_id_hash() {
        let hash = compute_id_hash("tx-001");
        let expected: [u8; 32] = Sha256::digest(b"tx-001").into();
        assert_eq!(hash, expected);
    }

    #[test]
    fn test_compute_content_hash_sensitive_to_all_fields() {
        let base = compute_content_hash("tx", "BIC", "Name", 2, 978, 100, 0, 1000, 2000, true);

        let tests = vec![
            compute_content_hash("tx2", "BIC", "Name", 2, 978, 100, 0, 1000, 2000, true),
            compute_content_hash("tx", "BIC2", "Name", 2, 978, 100, 0, 1000, 2000, true),
            compute_content_hash("tx", "BIC", "Name2", 2, 978, 100, 0, 1000, 2000, true),
            compute_content_hash("tx", "BIC", "Name", 1, 978, 100, 0, 1000, 2000, true),
            compute_content_hash("tx", "BIC", "Name", 2, 840, 100, 0, 1000, 2000, true),
            compute_content_hash("tx", "BIC", "Name", 2, 978, 200, 0, 1000, 2000, true),
            compute_content_hash("tx", "BIC", "Name", 2, 978, 100, 1, 1000, 2000, true),
            compute_content_hash("tx", "BIC", "Name", 2, 978, 100, 0, 999, 2000, true),
            compute_content_hash("tx", "BIC", "Name", 2, 978, 100, 0, 1000, 1999, true),
            compute_content_hash("tx", "BIC", "Name", 2, 978, 100, 0, 1000, 2000, false),
        ];

        for (i, h) in tests.iter().enumerate() {
            assert_ne!(&base, h, "hash should differ for variation {i}");
        }
    }

    #[test]
    fn test_verify_change_signature_roundtrip_and_session_binding() {
        let (signing_key, public_key) = keypair();
        let id_hash = compute_id_hash("tx-001");
        let content_hash = [0xCC; 32];
        let change = ChangeFields {
            change_type: 1,
            id_hash: &id_hash,
            content_hash: &content_hash,
            prev_proof: &[0xAA; 16],
            curr_proof: &[0xBB; 16],
        };

        let message = build_change_signing_message("consent-A", "account-1", &change);
        let signature = signing_key.sign(&message).to_bytes();

        assert!(verify_change_signature(
            "consent-A",
            "account-1",
            &change,
            &signature,
            &public_key
        )
        .is_ok());

        // The very same signed change is worthless in any other session.
        assert!(verify_change_signature(
            "consent-B",
            "account-1",
            &change,
            &signature,
            &public_key
        )
        .is_err());
        assert!(verify_change_signature(
            "consent-A",
            "account-2",
            &change,
            &signature,
            &public_key
        )
        .is_err());

        // And a legacy (unbound, unprefixed) signature does not verify.
        let legacy_payload =
            build_signing_payload(1, &id_hash, &content_hash, &[0xAA; 16], &[0xBB; 16]);
        let legacy_sig = signing_key.sign(&legacy_payload).to_bytes();
        assert!(verify_change_signature(
            "consent-A",
            "account-1",
            &change,
            &legacy_sig,
            &public_key
        )
        .is_err());
    }

    #[test]
    fn test_verify_change_signature_rejects_tampered_change() {
        let (signing_key, public_key) = keypair();
        let id_hash = compute_id_hash("tx-001");
        let content_hash = [0xCC; 32];
        let change = ChangeFields {
            change_type: 1,
            id_hash: &id_hash,
            content_hash: &content_hash,
            prev_proof: &[0xAA; 16],
            curr_proof: &[0xBB; 16],
        };
        let signature = signing_key
            .sign(&build_change_signing_message("c", "a", &change))
            .to_bytes();

        let tampered = ChangeFields {
            change_type: 2,
            ..change
        };
        assert!(verify_change_signature("c", "a", &tampered, &signature, &public_key).is_err());
    }

    #[test]
    fn test_verify_settlement_signature_roundtrip_and_tamper() {
        let (signing_key, public_key) = keypair();
        let ctx = [0xC7; 32];
        let rm = [0x5A; 32];
        let fold = [0x0F; 32];
        let fields = SettlementFields {
            context: &ctx,
            rm_digest: &rm,
            commitment_root: &[0x11; 48],
            sequence: 3,
            currency: 826,
            units: 1_234,
            atto: 0,
            worldwide_day: 20_260_910,
            count: 2,
            f_fold: &fold,
        };
        let signature = signing_key
            .sign(&build_settlement_signing_message(&fields))
            .to_bytes();
        assert!(verify_settlement_signature(&fields, &signature, &public_key).is_ok());
        // The manifest the enclave booted with is part of the statement: the
        // same key under a sandbox data source produces a different one.
        let other_manifest = SettlementFields {
            rm_digest: &[0x00; 32],
            ..fields
        };
        assert!(verify_settlement_signature(&other_manifest, &signature, &public_key).is_err());
        for variant in [
            SettlementFields {
                context: &[0xC8; 32],
                ..fields
            },
            SettlementFields {
                commitment_root: &[0x12; 48],
                ..fields
            },
            SettlementFields {
                sequence: 4,
                ..fields
            },
            SettlementFields {
                currency: 978,
                ..fields
            },
            SettlementFields {
                units: 1_235,
                ..fields
            },
            SettlementFields { atto: 1, ..fields },
            SettlementFields {
                worldwide_day: 20_260_911,
                ..fields
            },
            // The batch's contents are signed too: a settlement cannot be
            // read as covering a different number of records or a different
            // set of fingerprints than its seals add up to.
            SettlementFields { count: 3, ..fields },
            SettlementFields {
                f_fold: &[0x0E; 32],
                ..fields
            },
        ] {
            assert!(verify_settlement_signature(&variant, &signature, &public_key).is_err());
        }
        // The prover's payload and the verifier's agree byte for byte.
        let payload = bdp_sync_prover::SettlementPayload {
            context: &ctx,
            rm_digest: &rm,
            commitment_root: &[0x11; 48],
            sequence: 3,
            currency: 826,
            units: 1_234,
            atto: 0,
            worldwide_day: 20_260_910,
            count: 2,
            f_fold: &fold,
        };
        assert_eq!(
            build_settlement_signing_message(&fields),
            bdp_sync_prover::settlement_signing_message(&payload)
        );
    }

    #[test]
    fn test_verify_settlement_claim_signature_roundtrip_and_tamper() {
        let (signing_key, public_key) = keypair();
        let fields = SettlementClaimFields {
            context: &[0xC7; 32],
            settlement_id: &[0x5E; 32],
            rm_digest: &[0x5A; 32],
            currency: 826,
            units: 1_234,
            atto: 5,
            worldwide_day: 20_260_910,
            referrer: &[0xAB; REFERRER_LEN],
        };
        let signature = signing_key
            .sign(&build_settlement_claim_signing_message(&fields))
            .to_bytes();
        assert!(verify_settlement_claim_signature(&fields, &signature, &public_key).is_ok());
        for variant in [
            SettlementClaimFields {
                context: &[0xC8; 32],
                ..fields
            },
            SettlementClaimFields {
                settlement_id: &[0x5F; 32],
                ..fields
            },
            SettlementClaimFields {
                rm_digest: &[0x00; 32],
                ..fields
            },
            SettlementClaimFields {
                currency: 978,
                ..fields
            },
            SettlementClaimFields {
                units: 1_235,
                ..fields
            },
            SettlementClaimFields { atto: 6, ..fields },
            SettlementClaimFields {
                worldwide_day: 20_260_911,
                ..fields
            },
            SettlementClaimFields {
                referrer: &NO_REFERRER,
                ..fields
            },
        ] {
            assert!(verify_settlement_claim_signature(&variant, &signature, &public_key).is_err());
        }
        assert_eq!(
            build_settlement_claim_signing_message(&fields),
            bdp_sync_prover::settlement_claim_signing_message(&fields)
        );
    }

    #[test]
    fn test_a_committee_key_that_is_not_a_g2_point_is_refused() {
        use ark_bls12_381::G2Affine;
        use ark_ec::{AffineRepr, CurveGroup};
        use ark_serialize::CanonicalSerialize;

        // The key travels with the seal, so a verifier decodes it before it
        // trusts a signature over it: 96 bytes that are not a point, or a
        // point of the wrong length, verify nothing.
        let mut key = Vec::new();
        (G2Affine::generator() * ark_bls12_381::Fr::from(7u64))
            .into_affine()
            .serialize_compressed(&mut key)
            .expect("a G2 point serializes");
        assert_eq!(decode_committee_key(&key), Ok(()));
        for bad in [
            Vec::new(),
            vec![0u8; 48],
            vec![0xAA; 96],
            key[..95].to_vec(),
        ] {
            let err = decode_committee_key(&bad).expect_err("not a usable committee key");
            assert!(err.contains("committee key"), "{err}");
        }
    }

    #[test]
    fn test_the_identity_committee_key_is_refused_like_the_enclave_refuses_it() {
        use ark_bls12_381::G2Affine;
        use ark_ec::AffineRepr;
        use ark_serialize::CanonicalSerialize;

        // Compressed G2 infinity decodes and passes the subgroup check
        // trivially; the enclave refuses it as a group key, and so must a
        // verifier reading the seal, or a seal under a key that verifies
        // every signature would print as well-formed.
        let mut identity = Vec::new();
        G2Affine::zero()
            .serialize_compressed(&mut identity)
            .expect("the identity serializes");
        let err = decode_committee_key(&identity).expect_err("the identity is not a key");
        assert!(err.contains("identity"), "{err}");
    }

    /// RFC-0015 end to end: a stand-in committee signs a handle and
    /// delivers the key and tag it signed under, the seal source verifies
    /// it under exactly those and hands the facts over, the local enclave
    /// settles the sync, and the verifier accepts `settle_sig` over the
    /// totals the settlement states — and over no others.
    #[tokio::test]
    async fn test_seal_round_trip_with_the_local_enclave_and_a_stand_in_committee() {
        use bdp_sync_prover::seal::stand_in::StandInCommittee;
        use bdp_sync_prover::{
            settle, tally_claimed, Claim, CommitteeSealSource, EnclaveOperations, Settled,
        };
        use bdp_tee_local::{LocalEnclave, SealingKey};

        let committee = std::sync::Arc::new(StandInCommittee::new(11, 3));
        // A registered deployment's proposals, signed by its enclave.
        let signer = bdp_sync_prover::request_signer::test_util::registered_signer(
            std::sync::Arc::new(
                bdp_sync_prover::request_signer::test_util::StandInEnclave::new([0x21; 32]),
            ),
            &bdp_sync_prover::AttesterKey::from_seed([0x11; 32]).unwrap(),
        );
        let attester = signer.attester();
        let source = CommitteeSealSource::new(
            std::sync::Arc::<StandInCommittee>::clone(&committee),
            signer,
        );
        // Two records of one batch, each with its own fingerprint: the count
        // and the fold the seal states range over the distinct fingerprints
        // the batch won.
        let claim = |fingerprint: [u8; 32], units: u64, atto: u64| Claim {
            ctx: [0xC7; 32],
            pool_epoch: 7,
            fingerprint,
            units,
            atto,
        };
        let claimed = tally_claimed(826, [claim([0x11; 32], 42, 5), claim([0x22; 32], 8, 7)]);
        let attempts = source.seals_for(&claimed, 2).await;
        assert_eq!(attempts.len(), 1);
        assert!(attempts[0].result.is_ok(), "sealed");

        let manifest = bdp_sync_prover::RuntimeManifest {
            provider: "teller".into(),
            build_profile: bdp_sync_prover::BuildProfile::Release,
            effective_base_url: "https://api.teller.io".into(),
            provider_environment: "production".into(),
            bank_identifier_scheme: "dbc".into(),
            credential_id: "app-1".into(),
            sealing_key_is_zero: false,
            peer_measurements: Vec::new(),
            srs_digest: [0xD1; 32],
            jurisdiction: String::new(),
            upstream_pins: Vec::new(),
            exchange_rate_endpoint: String::new(),
            exchange_rate_pins: Vec::new(),
            reference_sources: Vec::new(),
            max_deviation_bps: 500,
            reference_mode: bdp_sync_prover::manifest::ReferenceMode::Warn,
            lookback_days: 10,
            fingerprint_genesis_secs: 1_767_225_600,
            fingerprint_day_secs: 86_400,
        };
        let enclave = LocalEnclave::new(SealingKey::new([0x42; 32]), manifest).unwrap();
        let rm = *enclave.rm_digest();
        let root = [0x11u8; 48];
        let referrer = [0xAB; REFERRER_LEN];
        let Settled { seals, settlement } =
            settle(&enclave, attempts, &root, 2, 20_260_910, Some(referrer))
                .expect("settled")
                .expect("one pool sealed");
        let seal = &seals[0];
        let settle_sig: [u8; 64] = settlement.settle_sig.as_slice().try_into().unwrap();

        // The verifier: the settlement's totals, its own manifest digest.
        assert_eq!(seal.fs_group_key, committee.group_key());
        assert_eq!(
            settlement.worldwide_day, 20_260_910,
            "the day the request named"
        );
        assert_eq!(
            settlement.count, 2,
            "two distinct fingerprints were claimed"
        );
        let fields = SettlementFields {
            context: &settlement.context,
            rm_digest: &rm,
            commitment_root: &root,
            sequence: 2,
            currency: 826,
            units: 50,
            atto: 12,
            worldwide_day: settlement.worldwide_day,
            count: 2,
            f_fold: &settlement.f_fold,
        };
        assert!(verify_settlement_signature(&fields, &settle_sig, &enclave.public_key()).is_ok());
        // Not under another statement about what the batch contained.
        for variant in [
            SettlementFields { count: 3, ..fields },
            SettlementFields {
                f_fold: &[0x00; 32],
                ..fields
            },
        ] {
            assert!(
                verify_settlement_signature(&variant, &settle_sig, &enclave.public_key()).is_err()
            );
        }

        // The claim states the same total and day for the referrer the
        // request named, under the same key and manifest.
        let claim_sig: [u8; 64] = settlement.claim_sig.as_slice().try_into().unwrap();
        let claim = SettlementClaimFields {
            context: &settlement.context,
            settlement_id: &settlement.settlement_id,
            rm_digest: &rm,
            currency: 826,
            units: 50,
            atto: 12,
            worldwide_day: settlement.worldwide_day,
            referrer: &referrer,
        };
        assert!(
            verify_settlement_claim_signature(&claim, &claim_sig, &enclave.public_key()).is_ok()
        );
        let unreferred = SettlementClaimFields {
            referrer: &NO_REFERRER,
            ..claim
        };
        assert!(
            verify_settlement_claim_signature(&unreferred, &claim_sig, &enclave.public_key())
                .is_err()
        );

        // And the handle the committee signed is rebuildable from the seal's
        // own fields, the settlement's context and the attester the
        // registration names — the same bytes the enclave verified the
        // certificate over.
        assert_eq!(
            build_handle_message(
                &attester,
                &settlement.context,
                &seal.seal_id,
                seal.count,
                &seal.f_fold,
                seal.pool_epoch,
            ),
            bdp_sync_prover::seal::handle_message(
                &attester,
                &settlement.context,
                &seal.seal_id,
                seal.count,
                &seal.f_fold,
                seal.pool_epoch,
            ),
            "the verifier rebuilds the handle message the prover verified",
        );
    }

    /// The handle message a verifier rebuilds is the v4 layout, field for
    /// field, and every field moves it.
    #[test]
    fn test_handle_message_layout_is_pinned() {
        let ctx = [0xC7; 32];
        let id = [0x10; 32];
        let msg = build_handle_message(&[0xA7; 20], &ctx, &id, 42, &[0xF0; 32], 9);
        assert_eq!(msg.len(), 16 + 20 + 32 + 4 + 32 + 8 + 32 + 4);
        assert_eq!(&msg[..16], b"bdp-fs-handle-v4");
        assert_eq!(&msg[16..36], &[0xA7; 20]);
        assert_eq!(&msg[36..68], &ctx);
        assert_eq!(&msg[68..72], &32u32.to_le_bytes());
        assert_eq!(&msg[72..104], &id);
        assert_eq!(&msg[104..112], &42u64.to_le_bytes());
        assert_eq!(&msg[112..144], &[0xF0; 32]);
        assert_eq!(&msg[144..], &9u32.to_le_bytes());
        assert_ne!(
            msg,
            build_handle_message(&[0xA7; 20], &ctx, &id, 43, &[0xF0; 32], 9)
        );
        assert_ne!(
            msg,
            build_handle_message(&[0xA7; 20], &ctx, &id, 42, &[0xF1; 32], 9)
        );
        assert_ne!(
            msg,
            build_handle_message(&[0xA7; 20], &ctx, &id, 42, &[0xF0; 32], 10)
        );
    }

    /// A fold that is not 32 bytes — absent or truncated — cannot rebuild
    /// the settlement message and is refused by length.
    #[test]
    fn test_a_seal_without_a_disclosed_fold_is_refused() {
        assert_eq!(decode_seal_fold(&[0xF0; 32]), Ok([0xF0; 32]));
        let err = decode_seal_fold(&[]).expect_err("no fold, no verification");
        assert!(err.contains("0 bytes"), "{err}");
        let err = decode_seal_fold(&[0xF0; 31]).expect_err("a truncated fold is no fold");
        assert!(err.contains("31 bytes"), "{err}");
    }

    #[test]
    fn test_verify_commitment_signature_roundtrip_and_tamper() {
        let (signing_key, public_key) = keypair();
        let rm = [0x5A; 32];
        let ev = [0xE1; 32];
        let fields = CommitmentFields {
            prev_commitment_root: &[0x01; 48],
            commitment_root: &[0x02; 48],
            next_cursor: "cursor-7",
            transaction_count: 7,
            sync_timestamp_secs: 1_700_000_000,
            rm_digest: &rm,
            sequence: 3,
            evidence_digest: &ev,
        };
        let signature = signing_key
            .sign(&build_commitment_signing_message("c", "a", &fields))
            .to_bytes();

        assert!(verify_commitment_signature("c", "a", &fields, &signature, &public_key).is_ok());

        // Each session-level fact is covered.
        let variants = [
            CommitmentFields {
                next_cursor: "cursor-8",
                ..fields
            },
            CommitmentFields {
                transaction_count: 8,
                ..fields
            },
            CommitmentFields {
                sync_timestamp_secs: 1_700_000_001,
                ..fields
            },
            CommitmentFields {
                prev_commitment_root: &[0x03; 48],
                ..fields
            },
            CommitmentFields {
                commitment_root: &[0x03; 48],
                ..fields
            },
            CommitmentFields {
                rm_digest: &[0x00; 32],
                ..fields
            },
            CommitmentFields {
                sequence: 4,
                ..fields
            },
            CommitmentFields {
                evidence_digest: &NO_REFERENCE_EVIDENCE,
                ..fields
            },
        ];
        for (i, v) in variants.iter().enumerate() {
            assert!(
                verify_commitment_signature("c", "a", v, &signature, &public_key).is_err(),
                "variant {i} must fail"
            );
        }
        assert!(verify_commitment_signature("c2", "a", &fields, &signature, &public_key).is_err());
    }

    /// The message layouts must match what the prover crate signs.
    #[test]
    fn test_messages_match_prover_crate() {
        use bdp_sync_prover::identity::{
            change_signing_message, commitment_signing_message, CommitmentPayload, SessionContext,
        };

        let id_hash = [0xAA; 32];
        let content_hash = [0xBB; 32];
        let change = ChangeFields {
            change_type: 3,
            id_hash: &id_hash,
            content_hash: &content_hash,
            prev_proof: &[0x01; 3],
            curr_proof: &[0x02; 5],
        };
        let ctx = SessionContext::new("c", "a");
        let payload = build_signing_payload(3, &id_hash, &content_hash, &[0x01; 3], &[0x02; 5]);
        assert_eq!(
            build_change_signing_message("c", "a", &change),
            change_signing_message(&ctx, &payload)
        );

        let rm = [0x5A; 32];
        let ev = [0xE2; 32];
        let fields = CommitmentFields {
            prev_commitment_root: &[0x01; 48],
            commitment_root: &[0x02; 48],
            next_cursor: "cursor-7",
            transaction_count: 7,
            sync_timestamp_secs: -1,
            rm_digest: &rm,
            sequence: 12,
            evidence_digest: &ev,
        };
        assert_eq!(
            build_commitment_signing_message("c", "a", &fields),
            commitment_signing_message(
                &ctx,
                &CommitmentPayload {
                    prev_commitment_root: &[0x01; 48],
                    commitment_root: &[0x02; 48],
                    next_cursor: "cursor-7",
                    transaction_count: 7,
                    sync_timestamp_secs: -1,
                    rm_digest: &rm,
                    sequence: 12,
                    evidence_digest: &ev,
                }
            )
        );
    }

    /// End to end against the real development enclave.
    #[test]
    fn test_local_enclave_signatures_verify() {
        use bdp_sync_prover::enclave::EnclaveOperations;
        use bdp_sync_prover::identity::SigningTag;
        use bdp_tee_local::LocalEnclave;

        let manifest = bdp_sync_prover::manifest::RuntimeManifest {
            provider: "test".into(),
            build_profile: bdp_sync_prover::manifest::BuildProfile::Release,
            effective_base_url: "https://example.test".into(),
            provider_environment: "production".into(),
            bank_identifier_scheme: "bic".into(),
            credential_id: "cred".into(),
            sealing_key_is_zero: false,
            peer_measurements: Vec::new(),
            srs_digest: [0u8; 32],
            jurisdiction: String::new(),
            upstream_pins: Vec::new(),
            exchange_rate_endpoint: String::new(),
            exchange_rate_pins: Vec::new(),
            reference_sources: Vec::new(),
            max_deviation_bps: 500,
            reference_mode: bdp_sync_prover::manifest::ReferenceMode::Warn,
            lookback_days: 10,
            fingerprint_genesis_secs: 1_767_225_600,
            fingerprint_day_secs: 86_400,
        };
        let enclave = LocalEnclave::new([9u8; 32].into(), manifest).expect("enclave");
        let pk = enclave.public_key();

        let id_hash = compute_id_hash("tx-9");
        let content_hash = [0x77; 32];
        let change = ChangeFields {
            change_type: 1,
            id_hash: &id_hash,
            content_hash: &content_hash,
            prev_proof: &[],
            curr_proof: &[0xBB; 16],
        };
        // The prover frames as ctx ‖ payload under SYNC_CHANGE.
        let mut body = session_context("c", "a").to_vec();
        body.extend_from_slice(&build_signing_payload(
            1,
            &id_hash,
            &content_hash,
            &[],
            &[0xBB; 16],
        ));
        let sig: [u8; 64] = enclave
            .sign_tagged(SigningTag::SyncChange, &body)
            .expect("sign")
            .try_into()
            .expect("64 bytes");
        assert!(verify_change_signature("c", "a", &change, &sig, &pk).is_ok());
        assert!(verify_change_signature("other", "a", &change, &sig, &pk).is_err());
    }
}
