//! Commitment enrichment wrapper for the sync pipeline.
//!
//! Wraps any `TransactionSyncIntegration<Change = TransactionChange>` and
//! enriches each change with pre- and post-mutation commitment proofs.
//! Implements `TransactionSyncIntegration<Change = ProvedChange<TransactionChange>>`.
//!
//! # Session state
//!
//! The commitment tree flows through [`CommitmentBatchInfo`], which wraps
//! the inner pipeline's `BatchInfo`. No shared mutable state is needed —
//! each pagination session is fully self-contained.
//!
//! On the first `load_changes` call the previous tree state is loaded from
//! the [`SyncCommitmentStore`] using the incoming cursor. On the final
//! batch (`Finished`), the updated state is persisted under the outgoing
//! cursor and a [`BatchCommitment`] summary is returned directly as the
//! `Summary` type.

use std::collections::HashMap;
use std::fmt;
use std::sync::Arc;
use std::time::Instant;

use ark_ff::PrimeField;
use tracing::{info, warn};

use bdp_metrics::Metrics;

use crate::store::SyncCommitmentStore;
use crate::{
    BatchCommitment, CommitmentChange, CommitmentSupport, SyncCommitment, SyncCommitmentState,
};
use bdp_core::integration::error::DomainError;
use bdp_core::integration::transaction::{After, Cursor, TransactionChange, NO_CURSOR};
use bdp_core::integration::{
    BatchInfo, BatchLoadingState, ChangeBatch, LoadingOptions, TransactionSyncIntegration,
};

// ── CommitmentBatchInfo ─────────────────────────────────────────────────

/// Augmented batch info that carries commitment tree state across
/// pagination pages.
///
/// Wraps the inner pipeline's `BatchInfo` and adds:
/// - `incoming_cursor`: cursor from the client's `After`, used to load the
///   correct previous tree state from the store.
/// - `tree`: the commitment tree, loaded lazily on the first page
/// - `prev_commitment_root`: the root before any changes were applied
/// - `pending`: the inner pages' changes, held back until the last page so
///   every proof can be made against the two roots the wire carries
///
/// Pages are processed sequentially — each `load_changes` call receives
/// this struct via `options.batch_info` and returns it via
/// `BatchLoadingState::HasMore(...)`. No concurrent access occurs.
pub struct CommitmentBatchInfo<BI: BatchInfo, T: SyncCommitment> {
    pub inner: BI,
    /// Cursor from the client's `After` — identifies which previous tree
    /// state to load. For initial sync (`After::StartDate`), this is
    /// `NO_CURSOR`.
    pub incoming_cursor: String,
    /// The commitment tree. `None` until the first `load_changes` call
    /// loads it from the store.
    pub tree: Option<T>,
    /// Commitment root before any changes were applied.
    pub prev_commitment_root: Option<T::Commitment>,
    /// Changes received from the inner pages so far, not yet applied. The
    /// tree stays at its previous state until the last page (see
    /// [`TransactionSyncCommitment`]).
    pub pending: Vec<TransactionChange>,
}

impl<BI: BatchInfo, T: SyncCommitment> fmt::Debug for CommitmentBatchInfo<BI, T> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CommitmentBatchInfo")
            .field("inner", &self.inner)
            .field("has_tree", &self.tree.is_some())
            .field("pending", &self.pending.len())
            .finish_non_exhaustive()
    }
}

impl<BI: BatchInfo, T: SyncCommitment + SyncCommitmentState> BatchInfo
    for CommitmentBatchInfo<BI, T>
{
    fn try_from_after(after: After) -> Result<Self, DomainError> {
        let incoming_cursor = match &after {
            After::Cursor(cursor) => cursor.clone(),
            After::StartDate(_) => NO_CURSOR.to_string(),
        };

        let inner = BI::try_from_after(after)?;
        Ok(Self {
            inner,
            incoming_cursor,
            tree: None,
            prev_commitment_root: None,
            pending: Vec::new(),
        })
    }
}

// ── TransactionSyncCommitment ───────────────────────────────────────────

/// Commitment enrichment pipeline stage.
///
/// Wraps a `TransactionSyncIntegration<Change = TransactionChange>` and
/// attaches pre-/post-mutation commitment proofs to each change. The
/// resulting stream of `ProvedChange<TransactionChange>` allows downstream
/// consumers (gRPC, attestation) to verify each change independently.
///
/// Tree state flows through [`CommitmentBatchInfo`] — no shared mutable
/// state. On the first `load_changes` call, the previous tree state is
/// loaded from the [`SyncCommitmentStore`] using the incoming cursor.
/// On the final batch, the updated state is persisted under the outgoing
/// cursor and a [`BatchCommitment`] summary is returned as the `Summary`
/// type.
///
/// # Proofs are against the batch roots
///
/// The wire carries two roots per sync, `prev_commitment_root` and
/// `commitment_root`, and a verifier checks every `prev_proof` against the
/// first and every `curr_proof` against the second (RFC-0003 "streaming
/// verification"). A proof made against an intermediate state, after some
/// but not all of the sync's mutations, opens neither. So the inner pages
/// are held back (`pending`) and, on the last page, proved in three passes:
/// pre-mutation proofs against the previous tree, all mutations, then
/// post-mutation proofs against the final tree. Pages before the last one
/// therefore return no changes.
pub struct TransactionSyncCommitment<B, SS, T: SyncCommitment + SyncCommitmentState> {
    inner: Arc<B>,
    sync_state_store: Arc<SS>,
    metrics: Arc<Metrics>,
    _tree: std::marker::PhantomData<T>,
}

impl<B, SS, T: SyncCommitment + SyncCommitmentState> TransactionSyncCommitment<B, SS, T> {
    /// Create a new commitment enrichment stage wrapping the given pipeline
    /// and sync state store.
    pub fn new(inner: Arc<B>, sync_state_store: Arc<SS>, metrics: Arc<Metrics>) -> Self {
        Self {
            inner,
            sync_state_store,
            metrics,
            _tree: std::marker::PhantomData,
        }
    }
}

/// Collapse a sync's changes to one per key, last write wins.
///
/// A provider that paginates with overlap (or edits a record mid-sync)
/// reports the same transaction on two pages; the adapter diffs each page
/// against the *previous* snapshot only, so both pages yield a change for
/// that key. Proving both would give the first change a `content_hash` its
/// `curr_proof` cannot open (the proof is taken after the last write). So:
/// keep the last change per key; an `Added` followed by a `Modified` stays
/// an `Added` carrying the later record (the committed tree still lacks
/// the key); an `Added` followed by a `Removed` cancels out; a `Removed` or
/// `Modified` followed by an `Added` becomes a `Modified` (the key *is* in
/// the committed tree, and an `Added` would take a membership `prev_proof`
/// that the validator checks as an absence proof).
///
/// The adapter cannot produce those last two sequences today — `diff_page`
/// reports `Added` only for keys absent from the previous snapshot, and
/// `Removed` changes are appended after every page — so the mapping is
/// defensive: it keeps the table total over what the enum allows rather
/// than over what one producer emits.
pub fn coalesce_changes<F: PrimeField>(changes: Vec<TransactionChange>) -> Vec<TransactionChange>
where
    TransactionChange: CommitmentSupport<F>,
{
    let mut slots: HashMap<[u8; 32], usize> = HashMap::with_capacity(changes.len());
    let mut kept: Vec<Option<TransactionChange>> = Vec::with_capacity(changes.len());
    let mut merged = 0usize;
    for change in changes {
        let key = <TransactionChange as CommitmentSupport<F>>::key(&change);
        match slots.get(&key) {
            None => {
                slots.insert(key, kept.len());
                kept.push(Some(change));
            }
            Some(&slot) => {
                merged += 1;
                let earlier = kept[slot].take();
                kept[slot] = match (earlier, change) {
                    (Some(TransactionChange::Added(_)), TransactionChange::Modified(tx)) => {
                        Some(TransactionChange::Added(tx))
                    }
                    (Some(TransactionChange::Added(_)), TransactionChange::Removed { .. }) => None,
                    (
                        Some(TransactionChange::Removed { .. } | TransactionChange::Modified(_)),
                        TransactionChange::Added(tx),
                    ) => Some(TransactionChange::Modified(tx)),
                    (_, later) => Some(later),
                };
            }
        }
    }
    if merged > 0 {
        warn!(
            merged,
            "Transactions reported more than once in one sync; keeping the last report of each"
        );
    }
    kept.into_iter().flatten().collect()
}

/// Prove a whole sync's changes against the tree before and after them.
///
/// Pass 1 drops `Modified` / `Removed` changes for keys the committed tree
/// does not hold (the guard) and takes each remaining key's pre-mutation
/// proof against the previous root (membership, or absence for `Added`);
/// pass 2 applies every mutation; pass 3 takes each key's post-mutation
/// proof against the final root.
fn prove_batch<T>(
    tree: &mut T,
    changes: Vec<TransactionChange>,
) -> Result<Vec<CommitmentChange<TransactionChange>>, DomainError>
where
    T: SyncCommitment,
    TransactionChange: CommitmentSupport<T::F>,
{
    let changes = coalesce_changes::<T::F>(changes);
    let mut staged = Vec::with_capacity(changes.len());
    for change in changes {
        let tree_key = change.key();
        if tree.get(&tree_key).is_none()
            && matches!(
                &change,
                TransactionChange::Modified(_) | TransactionChange::Removed { .. }
            )
        {
            warn!(
                key = %hex::encode(tree_key),
                change_type = match &change {
                    TransactionChange::Modified(_) => "Modified",
                    TransactionChange::Removed { .. } => "Removed",
                    _ => unreachable!(),
                },
                "Change for uncommitted transaction, skipping",
            );
            continue;
        }
        // Membership (the old value) or, for an ADDED change, absence
        // under the previous root (RFC-0011).
        let prev_proof = Some(
            tree.prove(tree_key)
                .map_err(|e| DomainError::CommitmentError {
                    message: e.to_string(),
                })?,
        );
        staged.push((change, prev_proof));
    }

    for (change, _) in &staged {
        tree.insert_element(change);
    }

    staged
        .into_iter()
        .map(|(change, prev_proof)| {
            let curr_proof =
                tree.prove(change.key())
                    .map_err(|e| DomainError::CommitmentError {
                        message: e.to_string(),
                    })?;
            Ok(CommitmentChange {
                change,
                prev_proof,
                curr_proof,
            })
        })
        .collect()
}

impl<B, SS, T> TransactionSyncIntegration for TransactionSyncCommitment<B, SS, T>
where
    B: TransactionSyncIntegration<Change = TransactionChange, Summary = Cursor> + 'static,
    SS: SyncCommitmentStore<T::State> + 'static,
    T: SyncCommitment + SyncCommitmentState + 'static,
    TransactionChange: CommitmentSupport<T::F>,
{
    type BatchInfo = CommitmentBatchInfo<B::BatchInfo, T>;
    type Change = CommitmentChange<TransactionChange>;
    type Summary = BatchCommitment<T::Commitment>;

    async fn load_changes(
        &self,
        consent_id: &str,
        account_id: &str,
        consent_token: &str,
        options: LoadingOptions<Self::BatchInfo>,
    ) -> Result<ChangeBatch<Self::Change, Self::BatchInfo, Self::Summary>, DomainError> {
        let start = Instant::now();
        let end_timestamp = options.end_timestamp;
        let processing_version = options.processing_version;
        let bank_identifier = options.bank_identifier;
        let mut commitment_info = options.batch_info;

        // Lazy-initialise tree on first call, loading from cursor-keyed store.
        if commitment_info.tree.is_none() {
            let prev_state = self
                .sync_state_store
                .load(consent_id, account_id, &commitment_info.incoming_cursor)
                .await?;

            let tree: T = match prev_state {
                Some(state) => {
                    info!(
                        consent_id,
                        account_id,
                        cursor = %commitment_info.incoming_cursor,
                        "Loaded previous commitment state",
                    );
                    T::from_state(state).map_err(|e| DomainError::Internal {
                        message: e.to_string(),
                    })?
                }
                None => {
                    info!(
                        consent_id,
                        account_id, "No previous commitment state — starting fresh",
                    );
                    T::new()
                }
            };

            commitment_info.prev_commitment_root = Some(tree.root());
            commitment_info.tree = Some(tree);
        }

        // Delegate to inner integration for the raw change batch.
        let inner_batch = self
            .inner
            .load_changes(
                consent_id,
                account_id,
                consent_token,
                LoadingOptions {
                    batch_info: commitment_info.inner,
                    end_timestamp,
                    processing_version,
                    bank_identifier,
                },
            )
            .await?;

        let tree = commitment_info
            .tree
            .as_mut()
            .expect("tree must exist after lazy init");

        // Hold the page back: proofs are made once the whole sync is known
        // (see the type-level docs).
        commitment_info.pending.extend(inner_batch.changes);
        let proved_changes = match &inner_batch.state {
            BatchLoadingState::HasMore(_) => Vec::new(),
            BatchLoadingState::Finished(_) => {
                let proof_start = Instant::now();
                let pending = std::mem::take(&mut commitment_info.pending);
                let change_count = pending.len();
                let proved = prove_batch(tree, pending)?;
                let proof_elapsed = proof_start.elapsed();
                info!(
                    consent_id,
                    account_id,
                    change_count,
                    proved_count = proved.len(),
                    proof_ms = proof_elapsed.as_millis(),
                    per_change_ms = if change_count > 0 {
                        proof_elapsed.as_millis() / change_count as u128
                    } else {
                        0
                    },
                    "Commitment proofs generated",
                );
                proved
            }
        };

        // Record batch metric
        self.metrics.commitment_batches_total.inc();

        match inner_batch.state {
            BatchLoadingState::HasMore(next_inner_bi) => {
                // Update tree size gauge
                #[allow(clippy::cast_possible_wrap)]
                self.metrics.commitment_tree_size.set(tree.len() as i64);

                let duration = start.elapsed().as_secs_f64();
                self.metrics
                    .commitment_load_duration_seconds
                    .observe(duration);

                Ok(ChangeBatch {
                    changes: proved_changes,
                    state: BatchLoadingState::HasMore(CommitmentBatchInfo {
                        inner: next_inner_bi,
                        incoming_cursor: commitment_info.incoming_cursor,
                        tree: commitment_info.tree,
                        prev_commitment_root: commitment_info.prev_commitment_root,
                        pending: commitment_info.pending,
                    }),
                })
            }
            BatchLoadingState::Finished(cursor) => {
                let state = tree.to_state();
                let commitment_root = tree.root();
                let prev_commitment_root = commitment_info
                    .prev_commitment_root
                    .expect("prev_commitment_root must exist after lazy init");
                let transaction_count = tree.len() as u64;

                // Persist state keyed to the outgoing cursor.
                self.sync_state_store
                    .store(consent_id, account_id, &cursor, &state)
                    .await?;

                info!(
                    consent_id,
                    account_id,
                    transaction_count,
                    next_cursor = %cursor,
                    commitment_root = hex::encode(commitment_root.as_ref()),
                    prev_commitment_root = hex::encode(prev_commitment_root.as_ref()),
                    "Commitment state persisted",
                );

                // Record commitment root transition and tree size
                self.metrics.commitment_roots_transitions_total.inc();
                #[allow(clippy::cast_possible_wrap)]
                self.metrics.commitment_tree_size.set(tree.len() as i64);

                let duration = start.elapsed().as_secs_f64();
                self.metrics
                    .commitment_load_duration_seconds
                    .observe(duration);

                let summary = BatchCommitment {
                    next_cursor: cursor,
                    commitment_root,
                    prev_commitment_root,
                    transaction_count,
                };

                Ok(ChangeBatch {
                    changes: proved_changes,
                    state: BatchLoadingState::Finished(summary),
                })
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ark_bls12_381::Fr;
    use bdp_core::integration::transaction::{Transaction, TransactionStatus};
    use bdp_core::integration::types::{Currency, Money};

    fn tx(id: &str, content: u8) -> Transaction {
        let mut t = Transaction::new(
            id.to_string(),
            "TESTBIC1".into(),
            Money {
                currency: Currency::Euro,
                base: 0,
                atto: 0,
            },
            None,
            None,
            "test".into(),
            TransactionStatus::TransactionStatusPosted,
            false,
            false,
        );
        t.content_hash = [content; 32];
        t
    }

    fn key_of(change: &TransactionChange) -> [u8; 32] {
        <TransactionChange as CommitmentSupport<Fr>>::key(change)
    }

    fn removed(id: &str) -> TransactionChange {
        TransactionChange::Removed {
            id: id.to_string(),
            id_hash: key_of(&TransactionChange::Added(tx(id, 0))),
        }
    }

    #[test]
    fn coalesce_keeps_the_last_report_of_a_key() {
        let out = coalesce_changes::<Fr>(vec![
            TransactionChange::Added(tx("a", 1)),
            TransactionChange::Added(tx("b", 3)),
            TransactionChange::Added(tx("a", 2)),
        ]);
        assert_eq!(out.len(), 2);
        assert!(
            matches!(&out[0], TransactionChange::Added(t) if t.id == "a" && t.content_hash == [2; 32])
        );
        assert!(matches!(&out[1], TransactionChange::Added(t) if t.id == "b"));
    }

    #[test]
    fn coalesce_added_then_modified_stays_added_and_added_then_removed_cancels() {
        let out = coalesce_changes::<Fr>(vec![
            TransactionChange::Added(tx("a", 1)),
            TransactionChange::Modified(tx("a", 2)),
            TransactionChange::Added(tx("b", 1)),
            removed("b"),
            TransactionChange::Modified(tx("c", 1)),
            removed("c"),
        ]);
        assert_eq!(out.len(), 2);
        assert!(matches!(&out[0], TransactionChange::Added(t) if t.content_hash == [2; 32]));
        assert!(matches!(&out[1], TransactionChange::Removed { id, .. } if id == "c"));
    }

    /// A re-creation within one sync must not claim the key was absent from
    /// the committed tree: the validator would check the membership
    /// `prev_proof` of an `Added` as an absence proof and reject it. The
    /// adapter cannot emit these sequences today (see `coalesce_changes`).
    #[test]
    fn coalesce_removed_or_modified_then_added_becomes_modified() {
        let out = coalesce_changes::<Fr>(vec![
            removed("a"),
            TransactionChange::Added(tx("a", 2)),
            TransactionChange::Modified(tx("b", 1)),
            TransactionChange::Added(tx("b", 2)),
        ]);
        assert_eq!(out.len(), 2);
        assert!(
            matches!(&out[0], TransactionChange::Modified(t) if t.id == "a" && t.content_hash == [2; 32])
        );
        assert!(
            matches!(&out[1], TransactionChange::Modified(t) if t.id == "b" && t.content_hash == [2; 32])
        );
    }

    #[test]
    fn coalesce_is_the_identity_without_repeats() {
        let out = coalesce_changes::<Fr>(vec![
            TransactionChange::Added(tx("a", 1)),
            TransactionChange::Modified(tx("b", 1)),
            removed("c"),
        ]);
        assert_eq!(out.len(), 3);
    }
}
