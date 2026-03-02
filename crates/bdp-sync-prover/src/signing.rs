//! Per-change signing (RFC-0004).
//!
//! Each [`CommitmentChange<TransactionChange>`] is signed with the
//! enclave's Ed25519 key over a canonical byte payload.  The resulting
//! [`SignedChange`] is self-contained: a third party can verify it
//! independently using the enclave public key from the attestation
//! report.
//!
//! # Signing payload
//!
//! The signing payload is a deterministic concatenation:
//!
//! ```text
//! [change_type: 1 byte]
//! [id_hash: 32 bytes]
//! [content_hash: 32 bytes]
//! [prev_proof_len: 4 bytes LE]
//! [prev_proof: variable]
//! [curr_proof_len: 4 bytes LE]
//! [curr_proof: variable]
//! ```
//!
//! Length-prefixing the proofs prevents ambiguity when proof sizes vary.

use bdp_integration::transaction::TransactionChange;
use bdp_sync_commitment::CommitmentChange;
use sha2::{Digest, Sha256};

// ── SignedChange ─────────────────────────────────────────────────────────

/// A commitment-proved change with an Ed25519 enclave signature.
#[derive(Debug, Clone)]
pub struct SignedChange<C> {
    /// The inner proved change.
    pub change: C,
    /// Ed25519 signature (64 bytes) over the canonical signing payload.
    pub signature: Vec<u8>,
}

// ── signing_payload ─────────────────────────────────────────────────────

/// Build the canonical signing payload for a proved transaction change.
///
/// The payload uniquely identifies the change and its tree proofs so
/// that a verifier can confirm the enclave produced exactly this change.
pub fn signing_payload(change: &CommitmentChange<TransactionChange>) -> Vec<u8> {
    let mut payload = Vec::with_capacity(128);

    // 1-byte change type discriminant
    let (change_type, id_hash, content_hash): (u8, [u8; 32], [u8; 32]) = match &change.change {
        TransactionChange::Added(tx) => (1, tx.id_hash, tx.content_hash),
        TransactionChange::Modified(tx) => (2, tx.id_hash, tx.content_hash),
        TransactionChange::Removed { id } => {
            let id_hash: [u8; 32] = Sha256::digest(id.as_bytes()).into();
            (3, id_hash, [0u8; 32])
        }
    };

    payload.push(change_type);
    payload.extend_from_slice(&id_hash);
    payload.extend_from_slice(&content_hash);

    // Length-prefixed proof bytes (empty when prev_proof is absent)
    let prev_data = change
        .prev_proof
        .as_ref()
        .map_or(&[] as &[u8], |p| &p.proof_data);
    let prev_len = prev_data.len() as u32;
    payload.extend_from_slice(&prev_len.to_le_bytes());
    payload.extend_from_slice(prev_data);

    let curr_len = change.curr_proof.proof_data.len() as u32;
    payload.extend_from_slice(&curr_len.to_le_bytes());
    payload.extend_from_slice(&change.curr_proof.proof_data);

    payload
}

#[cfg(test)]
mod tests {
    use super::*;
    use bdp_sync_commitment::CommitmentProof;

    fn make_proved_change(change_type: u8) -> CommitmentChange<TransactionChange> {
        use bdp_integration::transaction::{Transaction, TransactionStatus};
        use bdp_integration::types::{Currency, Money};

        let tx = Transaction::new(
            "tx-001".into(),
            "BANKBIC1".into(),
            Money {
                currency: Currency::Euro,
                base: 100,
                atto: 0,
            },
            None,
            None,
            "Test payment".into(),
            TransactionStatus::TransactionStatusPosted,
            true,
            false,
        );

        let change = match change_type {
            1 => TransactionChange::Added(tx),
            2 => TransactionChange::Modified(tx),
            _ => TransactionChange::Removed {
                id: "tx-001".into(),
            },
        };

        CommitmentChange {
            change,
            prev_proof: Some(CommitmentProof {
                proof_data: vec![0xAA; 16],
            }),
            curr_proof: CommitmentProof {
                proof_data: vec![0xBB; 16],
            },
        }
    }

    #[test]
    fn payload_is_deterministic() {
        let change = make_proved_change(1);
        let p1 = signing_payload(&change);
        let p2 = signing_payload(&change);
        assert_eq!(p1, p2);
    }

    #[test]
    fn different_change_types_produce_different_payloads() {
        let added = make_proved_change(1);
        let modified = make_proved_change(2);
        let removed = make_proved_change(3);

        let p_add = signing_payload(&added);
        let p_mod = signing_payload(&modified);
        let p_rem = signing_payload(&removed);

        assert_ne!(p_add, p_mod);
        assert_ne!(p_add, p_rem);
        assert_ne!(p_mod, p_rem);
    }

    #[test]
    fn payload_starts_with_change_type() {
        let added = make_proved_change(1);
        let payload = signing_payload(&added);
        assert_eq!(payload[0], 1);

        let modified = make_proved_change(2);
        let payload = signing_payload(&modified);
        assert_eq!(payload[0], 2);

        let removed = make_proved_change(3);
        let payload = signing_payload(&removed);
        assert_eq!(payload[0], 3);
    }
}
