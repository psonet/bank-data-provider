//! Sync commitment traits and types.
//!
//! Defines the [`SyncCommitment`] trait (authenticated key-value
//! abstraction) and [`SyncCommitmentState`] trait (persistence), along
//! with proof/commitment types used by the sync adapter and gRPC layers.
//!
//! Concrete implementations (e.g. `VerkleSyncCommitment` using KZG over
//! BLS12-381) live in separate crates.

use std::fmt::Debug;

use ark_ff::PrimeField;
use bdp_core::integration::transaction::{Transaction, TransactionChange};

pub mod commitment;
pub mod store;

pub use commitment::lease_from_secs;
pub use store::{HeadHandle, Lease, SyncCommitmentStore, SyncHead, SyncHeadStore};

// ── CommitmentProof ──────────────────────────────────────────────────────

/// Opaque serialized proof (e.g. KZG multi-point opening).
///
/// Contains all data needed for stateless verification: the verification
/// hint, sorted commitments along the proof path, and the proof itself.
#[derive(Debug, Clone)]
pub struct CommitmentProof {
    /// Serialized proof bytes (wire format).
    pub proof_data: Vec<u8>,
}

// ── CommitmentSupport trait ──────────────────────────────────────────────

/// Domain types that can be inserted into a sync commitment tree.
///
/// Provides the deterministic key (position) and value (content) for
/// the tree. The value is returned as a field element `F`, with
/// byte→field conversion handled at the implementation level.
///
/// This trait is used throughout the stack — from the low-level tree
/// operations (insert, verify) to the high-level sync service. Domain
/// types (e.g. `Transaction`, `TransactionChange`) implement this to
/// be directly insertable without wrapper types.
pub trait CommitmentSupport<F: PrimeField> {
    /// The 32-byte tree key (e.g. `SHA-256(entity_id)`).
    fn key(&self) -> [u8; 32];
    /// The tree value as a field element (e.g. `F::from_le_bytes_mod_order(&content_hash)`).
    fn value(&self) -> F;
}

// ── SyncCommitment trait ────────────────────────────────────────────────────

/// Trait for authenticated key-value commitments.
///
/// The commitment wrapper (`TransactionSyncCommitment`) depends only on
/// this trait. Concrete implementations (e.g. `VerkleSyncCommitment`)
/// provide the cryptographic backing.
///
/// **Key**: `[u8; 32]` — `SHA-256(transaction_id)`, deterministic position.
/// **Value**: `Self::F` — field element representing the content hash.
/// **Root**: `Self::Commitment` — opaque root commitment, serializable
/// to/from bytes (e.g. compressed BLS12-381 G1 point).
pub trait SyncCommitment: Send + Sync {
    /// The field element type used for values.
    type F: PrimeField;

    /// The root commitment type. Must be serializable to/from bytes
    /// so that downstream code (gRPC, persistence) can handle it
    /// without knowing the concrete cryptographic scheme.
    type Commitment: AsRef<[u8]> + for<'a> TryFrom<&'a [u8]> + Clone + Debug + Send + Sync;

    /// Create a new empty commitment.
    fn new() -> Self
    where
        Self: Sized;

    /// Insert a key-value pair. If the key already exists, the value is
    /// updated and the root commitment changes.
    fn insert(&mut self, key: [u8; 32], value: Self::F);

    /// Remove a key by inserting `F::zero()`. The root commitment changes,
    /// and subsequent membership proofs for this key will indicate absence.
    fn remove(&mut self, key: [u8; 32]);

    /// Return the current root commitment.
    fn root(&self) -> Self::Commitment;

    /// The value at `key`, or `None` when the key is absent (never
    /// inserted, or removed).
    fn get(&self, key: &[u8; 32]) -> Option<Self::F>;

    /// Generate a proof for the given key. The proof covers membership
    /// (key exists with some value) or non-membership (key absent / zero).
    ///
    /// Every key has a proof (RFC-0011); `Err(SyncCommitmentError::ProofFailed)`
    /// only signals a serialization failure.
    fn prove(&self, key: [u8; 32]) -> Result<CommitmentProof, SyncCommitmentError>;

    /// Stateless verification: check that `proof` proves key→value under
    /// the given root commitment. Pass `value = None` to verify absence.
    fn verify(
        root: &Self::Commitment,
        key: &[u8; 32],
        value: Option<&Self::F>,
        proof: &CommitmentProof,
    ) -> bool
    where
        Self: Sized;

    /// Number of live (non-zero) entries.
    fn len(&self) -> usize;

    /// Whether the commitment is empty.
    fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// Insert a domain element.
    ///
    /// Delegates to [`insert`](Self::insert) using the element's
    /// [`key`](CommitmentSupport::key) and [`value`](CommitmentSupport::value).
    fn insert_element<T>(&mut self, element: &T)
    where
        T: CommitmentSupport<Self::F>,
    {
        self.insert(element.key(), element.value());
    }

    /// Remove a domain element.
    ///
    /// Delegates to [`remove`](Self::remove) using the element's
    /// [`key`](CommitmentSupport::key).
    fn remove_element<T>(&mut self, element: &T)
    where
        T: CommitmentSupport<Self::F>,
    {
        self.remove(element.key());
    }
}

// ── SyncCommitmentState trait ────────────────────────────────────────────

/// Persistence trait for sync commitment state.
///
/// Separated from [`SyncCommitment`] to decouple tree operations from
/// serialization concerns. The associated [`State`](Self::State) type
/// captures the tree's internal structure (nodes, commitments, sparse
/// vectors), so deserialization avoids recomputing commitments.
///
/// Store implementations work directly with `State` — the in-memory
/// store holds it as-is, while RocksDB serializes it with bincode.
pub trait SyncCommitmentState: Send + Sync {
    /// Serializable snapshot of the tree's internal state.
    type State: Clone + Send + Sync;

    /// Extract the tree's internal state for persistence.
    fn to_state(&self) -> Self::State;

    /// Reconstruct a tree from previously persisted state.
    fn from_state(state: Self::State) -> Result<Self, SyncCommitmentError>
    where
        Self: Sized;
}

// ── SyncCommitmentError ──────────────────────────────────────────────────

/// Error type for sync commitment operations.
#[derive(Debug, thiserror::Error)]
pub enum SyncCommitmentError {
    #[error("Failed to deserialize tree state: {0}")]
    DeserializationFailed(String),

    #[error("Proof generation failed for key {key}: {reason}")]
    ProofFailed { key: String, reason: String },
}

// ── ProvedChange ──────────────────────────────────────────────────────────

/// A transaction change with pre- and post-mutation tree proofs.
///
/// The `prev_proof` proves the state of the key *before* the tree was
/// updated, and the `curr_proof` proves the state *after* the update.
/// Together they allow a client to verify that each change was correctly
/// applied to the authenticated tree.
///
/// `prev_proof` is `None` when the key did not exist in the tree
/// before this change (e.g. an `Added` change during initial sync).
#[derive(Debug, Clone)]
pub struct CommitmentChange<C> {
    pub change: C,
    /// Proof of the key's state before this change was applied.
    /// `None` if the key's path did not yet exist in the tree.
    pub prev_proof: Option<CommitmentProof>,
    /// The value the tree held at the key before this change, as the
    /// field element's canonical little-endian bytes: what `prev_proof`
    /// opens the previous root to for a `Modified` or `Removed` change.
    /// `None` for `Added` (the previous proof is an absence proof) and
    /// for changes built without a tree.
    pub prev_value: Option<Vec<u8>>,
    /// Proof of the key's state after this change was applied.
    pub curr_proof: CommitmentProof,
}

// ── BatchCommitment ──────────────────────────────────────────────────────

/// Commitment summary for a batch of sync changes.
///
/// Contains the commitment root before and after the sync, the final
/// cursor for resumption, and the total number of transactions.
/// Clients can compare `prev_commitment_root` with the root they stored
/// from the previous sync to verify continuity.
///
/// Generic over `R` — the commitment root type produced by the
/// [`SyncCommitment`] implementation (e.g. a 48-byte compressed
/// BLS12-381 G1 point). The only requirement is that `R` can be
/// serialized to bytes via `AsRef<[u8]>`.
#[derive(Debug, Clone)]
pub struct BatchCommitment<R: AsRef<[u8]> + Clone + Debug + Send + Sync> {
    /// Cursor for resuming from this point.
    pub next_cursor: String,
    /// Commitment root after all changes were applied.
    pub commitment_root: R,
    /// Commitment root before any changes were applied (from the
    /// previous sync's persisted state, or the empty commitment root).
    pub prev_commitment_root: R,
    /// Total number of live transactions in the commitment.
    pub transaction_count: u64,
    /// Position of this commitment in the account's chain (RFC-0012):
    /// 1 for the first commitment ever emitted for the account, then +1.
    pub sequence: u64,
}

// ── CommitmentSupport impls ──────────────────────────────────────────────

impl<F: PrimeField> CommitmentSupport<F> for Transaction {
    fn key(&self) -> [u8; 32] {
        self.id_hash
    }

    fn value(&self) -> F {
        F::from_le_bytes_mod_order(&self.content_hash)
    }
}

impl<F: PrimeField> CommitmentSupport<F> for TransactionChange {
    fn key(&self) -> [u8; 32] {
        match self {
            Self::Added(tx) | Self::Modified(tx) => tx.id_hash,
            Self::Removed { id_hash, .. } => *id_hash,
        }
    }

    fn value(&self) -> F {
        match self {
            Self::Added(tx) | Self::Modified(tx) => F::from_le_bytes_mod_order(&tx.content_hash),
            Self::Removed { .. } => F::zero(),
        }
    }
}

// ── Tests ─────────────────────────────────────────────────────────────────

#[cfg(test)]
mod tests {
    use super::*;
    use ark_bls12_381::Fr;
    use bdp_core::integration::transaction::{Transaction, TransactionChange, TransactionStatus};
    use bdp_core::integration::types::{Currency, Money};
    use sha2::{Digest, Sha256};

    /// Build a minimal `Transaction` with the given ID and otherwise
    /// trivial fields. Only the `id` is relevant to `id_hash`.
    fn make_tx(id: &str) -> Transaction {
        Transaction::new(
            id.to_string(),
            "TESTBIC1".into(),
            Money {
                currency: Currency::Euro,
                base: 0,
                atto: 0,
            },
            None,
            None,
            "Test transaction".into(),
            TransactionStatus::TransactionStatusPosted,
            false,
            false,
        )
    }

    /// BLOCKING security requirement: `Removed::key()` must equal the
    /// `id_hash` produced by `Transaction::new` for the same ID, and must
    /// equal `SHA-256(id)` directly.
    ///
    /// Before Phase 1 this test FAILS because `Removed::key()` returns
    /// `[0u8; 32]`. After Phase 1 it must pass.
    #[test]
    fn test_removed_key_matches_added_key() {
        let tx_id = "test-tx-123";

        // Transaction::new pre-computes id_hash = SHA-256(id).
        let tx = make_tx(tx_id);

        // Compute the expected hash independently.
        let expected_id_hash: [u8; 32] = Sha256::digest(tx_id.as_bytes()).into();

        // Sanity: Transaction::new must produce the expected hash.
        assert_eq!(
            tx.id_hash, expected_id_hash,
            "Transaction::new must set id_hash to SHA-256(id)"
        );

        // Construct Removed with the pre-computed id_hash (new Phase 1 field).
        let removed_change = TransactionChange::Removed {
            id: tx_id.into(),
            id_hash: expected_id_hash,
        };

        // The commitment key for Removed must equal SHA-256(id).
        let removed_key = CommitmentSupport::<Fr>::key(&removed_change);
        assert_eq!(
            removed_key, expected_id_hash,
            "Removed::key() must return SHA-256(id), not [0u8; 32]"
        );

        // The commitment key for Added of the same transaction must also
        // equal SHA-256(id) — ensuring Removed can correctly address the
        // same tree slot as the original Added.
        let added_change = TransactionChange::Added(tx.clone());
        let added_key = CommitmentSupport::<Fr>::key(&added_change);
        assert_eq!(
            added_key, removed_key,
            "Added::key() and Removed::key() must be identical for the same transaction ID"
        );

        // Confirm the same holds for Modified.
        let modified_change = TransactionChange::Modified(tx);
        let modified_key = CommitmentSupport::<Fr>::key(&modified_change);
        assert_eq!(
            modified_key, removed_key,
            "Modified::key() and Removed::key() must be identical for the same transaction ID"
        );
    }
}
