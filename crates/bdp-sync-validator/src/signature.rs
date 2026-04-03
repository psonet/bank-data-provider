//! Per-change signature verification (RFC-0004).
//!
//! Provides client-side verification of the Ed25519 signatures that the
//! enclave attaches to each [`CommitmentChange<TransactionChange>`].
//!
//! The signing payload format is a canonical byte concatenation documented
//! in RFC-0004 and implemented server-side in
//! `bdp_sync_prover::signing::signing_payload()`.  This module
//! re-implements the same payload construction from raw components so
//! that a verifier can work without domain-type dependencies.
//!
//! # Signing payload
//!
//! ```text
//! [change_type: 1 byte]        1=ADDED, 2=MODIFIED, 3=REMOVED
//! [id_hash: 32 bytes]          SHA-256(transaction_id)
//! [content_hash: 32 bytes]     SHA-256(content fields) or zeros for REMOVED
//! [prev_proof_len: 4 bytes LE]
//! [prev_proof: variable]
//! [curr_proof_len: 4 bytes LE]
//! [curr_proof: variable]
//! ```

use ed25519_dalek::{Signature, VerifyingKey};
use sha2::{Digest, Sha256};

use crate::error::SignatureVerificationError;

// ── Signing payload ─────────────────────────────────────────────────────

/// Build the canonical signing payload from raw components.
///
/// This produces the exact byte sequence that the server-side enclave
/// signs with its Ed25519 key.  The format is intentionally simple —
/// a flat concatenation with length-prefixed proof bytes.
///
/// # Arguments
///
/// * `change_type` — `1` for ADDED, `2` for MODIFIED, `3` for REMOVED.
/// * `id_hash` — SHA-256 of the transaction ID.
/// * `content_hash` — SHA-256 of the transaction content fields, or
///   all zeros for REMOVED changes.
/// * `prev_proof` — serialized commitment proof before the change.
/// * `curr_proof` — serialized commitment proof after the change.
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

    #[allow(clippy::cast_possible_truncation)]
    let prev_len = prev_proof.len() as u32;
    payload.extend_from_slice(&prev_len.to_le_bytes());
    payload.extend_from_slice(prev_proof);

    #[allow(clippy::cast_possible_truncation)]
    let curr_len = curr_proof.len() as u32;
    payload.extend_from_slice(&curr_len.to_le_bytes());
    payload.extend_from_slice(curr_proof);

    payload
}

/// Verify an Ed25519 signature over the canonical signing payload.
///
/// Reconstructs the payload from the given components and verifies the
/// signature against the enclave's public key.  Returns `Ok(())` on
/// success, or a descriptive error on failure.
///
/// # Arguments
///
/// * `change_type` — `1` for ADDED, `2` for MODIFIED, `3` for REMOVED.
/// * `id_hash` — SHA-256 of the transaction ID.
/// * `content_hash` — SHA-256 of the transaction content fields (or
///   all zeros for REMOVED).
/// * `prev_proof` / `curr_proof` — serialized commitment proofs.
/// * `signature` — 64-byte Ed25519 signature from the stream.
/// * `public_key` — 32-byte Ed25519 verifying key from the attestation.
pub fn verify_change_signature(
    change_type: u8,
    id_hash: &[u8; 32],
    content_hash: &[u8; 32],
    prev_proof: &[u8],
    curr_proof: &[u8],
    signature: &[u8; 64],
    public_key: &[u8; 32],
) -> Result<(), SignatureVerificationError> {
    let verifying_key = VerifyingKey::from_bytes(public_key)
        .map_err(|e| SignatureVerificationError::InvalidPublicKey(e.to_string()))?;

    let sig = Signature::from_bytes(signature);

    let payload = build_signing_payload(change_type, id_hash, content_hash, prev_proof, curr_proof);

    verifying_key
        .verify_strict(&payload, &sig)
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

/// Verify an Ed25519 signature over the canonical signing payload (C FFI).
///
/// # Returns
///
/// * `1` — signature is valid.
/// * `0` — signature is invalid or a null pointer was provided.
///
/// # Safety
///
/// All pointer parameters must point to valid, readable memory of the
/// specified size.  `id_hash` must be 32 bytes, `content_hash` 32 bytes,
/// `signature` 64 bytes, `public_key` 32 bytes.  Proof pointers must
/// have at least the corresponding `_len` bytes.
#[no_mangle]
pub unsafe extern "C" fn bdp_verify_change_signature(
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
    if id_hash.is_null()
        || content_hash.is_null()
        || prev_proof.is_null()
        || curr_proof.is_null()
        || signature.is_null()
        || public_key.is_null()
    {
        return 0;
    }

    let id_hash = unsafe { &*(id_hash as *const [u8; 32]) };
    let content_hash = unsafe { &*(content_hash as *const [u8; 32]) };
    let prev_proof = unsafe { std::slice::from_raw_parts(prev_proof, prev_proof_len) };
    let curr_proof = unsafe { std::slice::from_raw_parts(curr_proof, curr_proof_len) };
    let signature = unsafe { &*(signature as *const [u8; 64]) };
    let public_key = unsafe { &*(public_key as *const [u8; 32]) };

    match verify_change_signature(
        change_type,
        id_hash,
        content_hash,
        prev_proof,
        curr_proof,
        signature,
        public_key,
    ) {
        Ok(()) => 1,
        Err(_) => 0,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_build_signing_payload_deterministic() {
        let id_hash = [0xAA; 32];
        let content_hash = [0xBB; 32];
        let prev_proof = vec![0x01; 16];
        let curr_proof = vec![0x02; 16];

        let p1 = build_signing_payload(1, &id_hash, &content_hash, &prev_proof, &curr_proof);
        let p2 = build_signing_payload(1, &id_hash, &content_hash, &prev_proof, &curr_proof);
        assert_eq!(p1, p2);
    }

    #[test]
    fn test_build_signing_payload_starts_with_change_type() {
        let id_hash = [0; 32];
        let content_hash = [0; 32];

        for ct in [1u8, 2, 3] {
            let payload = build_signing_payload(ct, &id_hash, &content_hash, &[], &[]);
            assert_eq!(payload[0], ct);
        }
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
    fn test_different_change_types_produce_different_payloads() {
        let id_hash = [0xAA; 32];
        let content_hash = [0xBB; 32];

        let p1 = build_signing_payload(1, &id_hash, &content_hash, &[], &[]);
        let p2 = build_signing_payload(2, &id_hash, &content_hash, &[], &[]);
        let p3 = build_signing_payload(3, &id_hash, &content_hash, &[], &[]);

        assert_ne!(p1, p2);
        assert_ne!(p1, p3);
        assert_ne!(p2, p3);
    }

    #[test]
    fn test_compute_id_hash() {
        let hash = compute_id_hash("tx-001");
        // SHA-256 of "tx-001" — deterministic
        let expected: [u8; 32] = Sha256::digest(b"tx-001").into();
        assert_eq!(hash, expected);
    }

    #[test]
    fn test_compute_content_hash_deterministic() {
        let h1 = compute_content_hash("tx-001", "BIC1", "Payment", 2, 978, 100, 0, 0, 0, true);
        let h2 = compute_content_hash("tx-001", "BIC1", "Payment", 2, 978, 100, 0, 0, 0, true);
        assert_eq!(h1, h2);
    }

    #[test]
    fn test_compute_content_hash_sensitive_to_all_fields() {
        let base = compute_content_hash("tx", "BIC", "Name", 2, 978, 100, 0, 1000, 2000, true);

        // Change each field and verify the hash changes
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
    fn test_verify_change_signature_roundtrip() {
        use ed25519_dalek::SigningKey;

        // Generate a deterministic signing key
        let seed = [42u8; 32];
        let signing_key = SigningKey::from_bytes(&seed);
        let public_key = signing_key.verifying_key().to_bytes();

        let id_hash = compute_id_hash("tx-001");
        let content_hash = [0xCC; 32];
        let prev_proof = vec![0xAA; 16];
        let curr_proof = vec![0xBB; 16];

        // Sign the payload
        let payload = build_signing_payload(1, &id_hash, &content_hash, &prev_proof, &curr_proof);
        use ed25519_dalek::Signer;
        let signature = signing_key.sign(&payload);

        // Verify should succeed
        let result = verify_change_signature(
            1,
            &id_hash,
            &content_hash,
            &prev_proof,
            &curr_proof,
            &signature.to_bytes(),
            &public_key,
        );
        assert!(result.is_ok());
    }

    #[test]
    fn test_verify_change_signature_rejects_tampered() {
        use ed25519_dalek::SigningKey;

        let seed = [42u8; 32];
        let signing_key = SigningKey::from_bytes(&seed);
        let public_key = signing_key.verifying_key().to_bytes();

        let id_hash = compute_id_hash("tx-001");
        let content_hash = [0xCC; 32];
        let prev_proof = vec![0xAA; 16];
        let curr_proof = vec![0xBB; 16];

        let payload = build_signing_payload(1, &id_hash, &content_hash, &prev_proof, &curr_proof);
        use ed25519_dalek::Signer;
        let signature = signing_key.sign(&payload);

        // Tamper with change_type
        let result = verify_change_signature(
            2, // was 1
            &id_hash,
            &content_hash,
            &prev_proof,
            &curr_proof,
            &signature.to_bytes(),
            &public_key,
        );
        assert!(result.is_err());
    }
}
