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
//!
//! This is the *change payload*. What the enclave actually signs is the
//! session-bound frame of RFC-0008, built by
//! [`crate::identity::change_signing_message`]:
//! `DST ‖ 0x11 ‖ SHA-256(consent_id) ‖ SHA-256(account_id) ‖ payload`.

use chrono::{DateTime, Utc};

use bdp_integration::transaction::TransactionChange;
use bdp_sync_commitment::CommitmentChange;

// ── SignedChange ─────────────────────────────────────────────────────────

/// A commitment-proved change with an Ed25519 enclave signature.
#[derive(Debug, Clone)]
pub struct SignedChange<C> {
    /// The inner proved change.
    pub change: C,
    /// Ed25519 signature (64 bytes) over the canonical signing payload.
    pub signature: Vec<u8>,
}

// ── ProvedChange ─────────────────────────────────────────────────────────

/// A pipeline item the prover can sign.
///
/// The prover signs the commitment-proved change and nothing else, however many
/// stages have wrapped it since the commitment stage ran.  A stage that sits
/// between the two implements this by delegating to its inner change, which is
/// what keeps the signing payload byte-identical no matter how many such stages
/// exist: [`signing_payload`] is built from the commitment change alone.
///
/// That property is load-bearing.  The payload is a cross-repo contract
/// (RFC-0004) — every consumer verifying a `SignedChange` rebuilds these exact
/// bytes from the wire — so inserting a stage must not perturb it.
pub trait ProvedChange {
    /// The commitment-proved change this item carries.
    fn commitment_change(&self) -> &CommitmentChange<TransactionChange>;
}

impl ProvedChange for CommitmentChange<TransactionChange> {
    fn commitment_change(&self) -> &Self {
        self
    }
}

/// One record this sync claimed, as a batch seal accounts for it (RFC-0015).
///
/// The fingerprint travels with the amount because the seal states both: the
/// count and the fold range over the *distinct* fingerprints the batch won,
/// and only the fingerprint can tell two claims of one record apart from two
/// records. Deduplicating on it is [`tally_claimed`](crate::seal::tally_claimed)'s
/// job, which is why the record carries it rather than a batch flag.
///
/// The amount is the one the seal totals: the record's settlement amount in
/// the request's currency when the request named one — a record is claimed
/// only once it has one (RFC-0017) — else the record's own.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Claim {
    /// The deduplication context the record was claimed under.
    pub ctx: [u8; 32],
    /// The claim pool the service recorded it in (the key epoch its
    /// settlement date selected). A batch is sealed once per pool.
    pub pool_epoch: u32,
    /// The record's fingerprint, as the deduplication network knows it.
    pub fingerprint: [u8; 32],
    /// Whole units of the amount, in the request's settlement currency: a
    /// record is claimed only once it is settled in it (RFC-0017), so the
    /// claim names no currency of its own.
    pub units: u64,
    /// The amount's fraction, in units of 10^-18.
    pub atto: u64,
    /// When the record settled. A record that has not settled is never
    /// claimed, so this is present on every claim; the batch's earliest is
    /// what bounds the day a committee may date the batch to (RFC-0015).
    pub settlement: DateTime<Utc>,
}

/// What a change contributes to a settled batch (RFC-0015): the record's
/// fingerprint and amount under the deduplication context it was claimed in,
/// or `None` when it was not claimed (no fingerprint, a removal, or no
/// fingerprinting stage at all).
pub trait ClaimedRecord {
    /// This change's [`Claim`], if it was claimed.
    fn claimed(&self) -> Option<Claim> {
        None
    }
}

impl ClaimedRecord for CommitmentChange<TransactionChange> {}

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
        TransactionChange::Removed { id_hash, .. } => (3, *id_hash, [0u8; 32]),
    };

    payload.push(change_type);
    payload.extend_from_slice(&id_hash);
    payload.extend_from_slice(&content_hash);

    // Length-prefixed proof bytes (empty when prev_proof is absent)
    let prev_data = change
        .prev_proof
        .as_ref()
        .map_or(&[] as &[u8], |p| &p.proof_data);
    let prev_len = u32::try_from(prev_data.len()).expect("proof data longer than u32::MAX");
    payload.extend_from_slice(&prev_len.to_le_bytes());
    payload.extend_from_slice(prev_data);

    let curr_len =
        u32::try_from(change.curr_proof.proof_data.len()).expect("proof data longer than u32::MAX");
    payload.extend_from_slice(&curr_len.to_le_bytes());
    payload.extend_from_slice(&change.curr_proof.proof_data);

    payload
}

#[cfg(test)]
mod tests {
    use super::*;
    use bdp_sync_commitment::CommitmentProof;
    use sha2::{Digest, Sha256};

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
            _ => {
                let id = "tx-001".to_string();
                let id_hash = Sha256::digest(id.as_bytes()).into();
                TransactionChange::Removed { id, id_hash }
            }
        };

        CommitmentChange {
            change,
            prev_proof: Some(CommitmentProof {
                proof_data: vec![0xAA; 16],
            }),
            prev_value: None,
            curr_proof: CommitmentProof {
                proof_data: vec![0xBB; 16],
            },
        }
    }

    /// A stand-in for any stage that wraps a proved change on its way to the
    /// prover — the fingerprint stage is the first one.
    struct Wrapper(CommitmentChange<TransactionChange>);

    impl ProvedChange for Wrapper {
        fn commitment_change(&self) -> &CommitmentChange<TransactionChange> {
            &self.0
        }
    }
    impl ClaimedRecord for Wrapper {}

    /// The payload is a cross-repo contract (RFC-0004): consumers rebuild these
    /// exact bytes from the wire to verify a signature.  Pinned here so that
    /// changing the layout has to be a deliberate act with a matching change on
    /// the verifying side, not a side effect of touching this crate.
    #[test]
    fn the_payload_layout_is_pinned() {
        let change = CommitmentChange {
            change: TransactionChange::Removed {
                id: "tx-001".to_string(),
                id_hash: [0x11; 32],
            },
            prev_proof: Some(CommitmentProof {
                proof_data: vec![0xAA; 16],
            }),
            prev_value: None,
            curr_proof: CommitmentProof {
                proof_data: vec![0xBB; 16],
            },
        };

        let mut expected = Vec::new();
        expected.push(3u8); // REMOVED
        expected.extend_from_slice(&[0x11; 32]); // id_hash
        expected.extend_from_slice(&[0x00; 32]); // content_hash — zeros for REMOVED
        expected.extend_from_slice(&16u32.to_le_bytes());
        expected.extend_from_slice(&[0xAA; 16]);
        expected.extend_from_slice(&16u32.to_le_bytes());
        expected.extend_from_slice(&[0xBB; 16]);

        assert_eq!(signing_payload(&change), expected);
    }

    /// The reason [`ProvedChange`] exists: a stage between the commitment stage
    /// and the prover must not be able to move a signature.
    #[test]
    fn wrapping_a_change_leaves_the_payload_untouched() {
        for change_type in [1u8, 2, 3] {
            let change = make_proved_change(change_type);
            let bare = signing_payload(&change);
            let wrapped = signing_payload(Wrapper(change).commitment_change());
            assert_eq!(bare, wrapped, "change type {change_type}");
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

    /// Warning security requirement: `signing_payload` for a `Removed`
    /// change must encode the pre-computed `id_hash` field directly,
    /// not re-compute it via a local `Sha256::digest` call.
    ///
    /// After Phase 1, `Removed` carries `id_hash: [u8; 32]` and the
    /// `signing_payload` implementation must use `*id_hash` instead of
    /// re-hashing `id`. This test verifies that the bytes at positions
    /// 1..33 in the payload equal `SHA-256(id)`.
    ///
    /// Before Phase 1 this test FAILS because `Removed` does not have
    /// an `id_hash` field (compile error). After Phase 1 it must pass.
    #[test]
    fn test_signing_payload_removed_uses_precomputed_id_hash() {
        use bdp_integration::transaction::{Transaction, TransactionStatus};
        use bdp_sync_commitment::CommitmentProof;

        let tx_id = "removed-tx-456";
        let expected_id_hash: [u8; 32] = Sha256::digest(tx_id.as_bytes()).into();

        // Construct Removed with the pre-computed id_hash (Phase 1 new field).
        let removed_change = TransactionChange::Removed {
            id: tx_id.into(),
            id_hash: expected_id_hash,
        };

        let proved_change = CommitmentChange {
            change: removed_change,
            prev_proof: Some(CommitmentProof {
                proof_data: vec![0x01; 8],
            }),
            prev_value: None,
            curr_proof: CommitmentProof {
                proof_data: vec![0x02; 8],
            },
        };

        let payload = signing_payload(&proved_change);

        // Payload layout:
        //   [0]      change_type = 3 (Removed)
        //   [1..33]  id_hash (32 bytes)
        //   [33..65] content_hash (32 bytes of zeros for Removed)
        //   [65..69] prev_proof_len (4 bytes LE)
        //   [69..]   prev_proof bytes, then curr_proof_len, then curr_proof bytes

        assert_eq!(
            payload[0], 3,
            "change_type discriminant must be 3 for Removed"
        );

        let id_hash_in_payload: [u8; 32] = payload[1..33].try_into().expect("slice is 32 bytes");
        assert_eq!(
            id_hash_in_payload, expected_id_hash,
            "id_hash in signing payload must equal SHA-256(id)"
        );

        // content_hash for Removed must be all zeros.
        let content_hash_in_payload: [u8; 32] =
            payload[33..65].try_into().expect("slice is 32 bytes");
        assert_eq!(
            content_hash_in_payload, [0u8; 32],
            "content_hash in signing payload must be zero for Removed"
        );

        // Verify the id_hash in the payload matches a freshly computed hash
        // of the id string, confirming the pre-computed value is correct.
        let recomputed: [u8; 32] = Sha256::digest(tx_id.as_bytes()).into();
        assert_eq!(
            id_hash_in_payload, recomputed,
            "id_hash in payload must equal a fresh SHA-256 digest of the transaction ID"
        );

        // Also verify it does NOT match the all-zeros placeholder that was
        // used before Phase 1 (regression guard).
        assert_ne!(
            id_hash_in_payload, [0u8; 32],
            "id_hash in signing payload must not be the zero placeholder"
        );

        // Sanity: also test with an Added change for the same ID to confirm
        // that the id_hash bytes in the payload are identical for both
        // Added and Removed of the same transaction.
        let tx = Transaction::new(
            tx_id.to_string(),
            "BANKBIC1".into(),
            bdp_integration::types::Money {
                currency: bdp_integration::types::Currency::Euro,
                base: 50,
                atto: 0,
            },
            None,
            None,
            "Sanity check".into(),
            TransactionStatus::TransactionStatusPosted,
            false,
            false,
        );
        let added_proved = CommitmentChange {
            change: TransactionChange::Added(tx),
            prev_proof: None,
            prev_value: None,
            curr_proof: CommitmentProof {
                proof_data: vec![0x03; 8],
            },
        };
        let added_payload = signing_payload(&added_proved);
        let added_id_hash: [u8; 32] = added_payload[1..33].try_into().expect("slice is 32 bytes");
        assert_eq!(
            added_id_hash, id_hash_in_payload,
            "id_hash in payload must be the same for Added and Removed of the same transaction"
        );
    }
}
