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

use std::fmt;
use std::sync::Arc;
use std::time::Instant;

use ark_ff::{BigInteger, PrimeField};
use rayon::prelude::*;
use tracing::{debug, info, warn};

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
use std::collections::{HashMap, HashSet};
use std::sync::Mutex;
use std::time::Duration;

use rand_core::{OsRng, RngCore};

use crate::store::{HeadHandle, SyncHead, SyncHeadStore};

/// `commitment.sync_lease_secs` as a duration, refusing zero: a zero lease
/// is already expired when taken and disables the per-account
/// serialization of syncs (RFC-0012) without anyone noticing (AR-2).
pub fn lease_from_secs(secs: u32) -> Duration {
    assert!(
        secs > 0,
        "commitment.sync_lease_secs must be at least 1 (RFC-0012: a zero lease serializes nothing)"
    );
    Duration::from_secs(u64::from(secs))
}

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
    /// The account's lease, taken on the first page (RFC-0012).
    pub head: Option<HeadHandle>,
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
            head: None,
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
pub struct TransactionSyncCommitment<B, SS, T: SyncCommitment + SyncCommitmentState, HS> {
    inner: Arc<B>,
    sync_state_store: Arc<SS>,
    head_store: Arc<HS>,
    lease: Duration,
    /// Highest `sequence` this process advanced each account to: a head
    /// read back below it means the store went backwards (RFC-0012).
    seen: Mutex<HashMap<(String, String), u64>>,
    metrics: Arc<Metrics>,
    _tree: std::marker::PhantomData<T>,
}

impl<B, SS, T: SyncCommitment + SyncCommitmentState, HS> TransactionSyncCommitment<B, SS, T, HS> {
    /// Create a new commitment enrichment stage wrapping the given pipeline,
    /// sync state store and sync head store. `lease` is how long a crashed
    /// sync keeps other syncs of its account waiting.
    pub fn new(
        inner: Arc<B>,
        sync_state_store: Arc<SS>,
        head_store: Arc<HS>,
        lease: Duration,
        metrics: Arc<Metrics>,
    ) -> Self {
        Self {
            inner,
            sync_state_store,
            head_store,
            lease,
            seen: Mutex::new(HashMap::new()),
            metrics,
            _tree: std::marker::PhantomData,
        }
    }
}

impl<B, SS, T: SyncCommitment + SyncCommitmentState, HS> TransactionSyncCommitment<B, SS, T, HS> {
    /// The wrapped stage.
    pub fn inner_ref(&self) -> &B {
        &self.inner
    }

    fn lease_secs(&self) -> i64 {
        i64::try_from(self.lease.as_secs()).unwrap_or(i64::MAX)
    }
}

fn unix_now() -> i64 {
    i64::try_from(
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0),
    )
    .unwrap_or(i64::MAX)
}

impl<B, SS, T, HS> TransactionSyncCommitment<B, SS, T, HS>
where
    T: SyncCommitment + SyncCommitmentState,
    HS: SyncHeadStore,
{
    /// Take the account's lease and check the store has not gone backwards.
    async fn acquire_head(
        &self,
        consent_id: &str,
        account_id: &str,
    ) -> Result<HeadHandle, DomainError> {
        let mut holder = [0u8; 16];
        OsRng.fill_bytes(&mut holder);
        let handle = self
            .head_store
            .acquire(
                consent_id,
                account_id,
                holder,
                unix_now(),
                self.lease_secs(),
            )
            .await?;

        let key = (consent_id.to_string(), account_id.to_string());
        let seen = self.seen.lock().expect("lock poisoned").get(&key).copied();
        if let Some(seen) = seen {
            if handle.head.sequence < seen {
                warn!(
                    consent_id,
                    account_id,
                    seen,
                    stored = handle.head.sequence,
                    "sync head regressed beneath this enclave's mark: refusing to extend it",
                );
                let _ = self
                    .head_store
                    .release(consent_id, account_id, &handle)
                    .await;
                return Err(DomainError::StateRegressed {
                    consent_id: consent_id.to_string(),
                    account_id: account_id.to_string(),
                    expected: seen,
                    actual: handle.head.sequence,
                });
            }
        }
        Ok(handle)
    }

    fn mark_seen(&self, consent_id: &str, account_id: &str, sequence: u64) {
        let mut seen = self.seen.lock().expect("lock poisoned");
        let entry = seen
            .entry((consent_id.to_string(), account_id.to_string()))
            .or_insert(0);
        *entry = (*entry).max(sequence);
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
/// the key); an `Added` followed by a `Removed` stays a `Removed` (the
/// `Added` may re-report a committed key, and `prove_batch` drops the
/// removal of a key the tree lacks); an `Added` after a `Removed` or a
/// `Modified` stays an `Added`, which `prove_batch` proves as a `Modified`
/// when the committed tree holds the key.
///
/// The adapter cannot produce that last sequence today — `diff_page`
/// reports `Added` only for keys absent from the previous snapshot, and
/// `Removed` changes are appended after every page — so the table is kept
/// total over what the enum allows rather than over what one producer
/// emits.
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
/// does not hold (the guard), turns an `Added` for a key it holds into a
/// `Modified` (or drops it when the value is unchanged), and takes each
/// remaining key's pre-mutation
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
    // Each change with the value the tree holds for its key before the
    // batch: a Modified / Removed change for a key the tree does not hold
    // is dropped (the guard); for the rest that value is what the
    // previous proof opens to, and it goes on the wire as `prev_value`.
    let added_in_sync: HashSet<[u8; 32]> = changes
        .iter()
        .filter(|change| matches!(change, TransactionChange::Added(_)))
        .map(CommitmentSupport::<T::F>::key)
        .collect();
    let changes: Vec<(TransactionChange, Option<T::F>)> = coalesce_changes::<T::F>(changes)
        .into_iter()
        .filter_map(|change| {
            let previous = tree.get(&change.key());
            match (change, previous) {
                (change @ TransactionChange::Removed { .. }, None)
                    if added_in_sync.contains(&change.key()) =>
                {
                    debug!(
                        key = %hex::encode(change.key()),
                        "Transaction created and removed within one sync, nothing to prove",
                    );
                    None
                }
                (
                    change @ (TransactionChange::Modified(_) | TransactionChange::Removed { .. }),
                    None,
                ) => {
                    debug!(
                        key = %hex::encode(change.key()),
                        change_type = match change {
                            TransactionChange::Modified(_) => "Modified",
                            TransactionChange::Removed { .. } => "Removed",
                            _ => unreachable!(),
                        },
                        "Change for uncommitted transaction, skipping",
                    );
                    None
                }
                // An Added would take a membership `prev_proof` that every
                // verifier checks as an absence proof.
                (TransactionChange::Added(tx), Some(held)) => {
                    let change = TransactionChange::Modified(tx);
                    if change.value() == held {
                        debug!(
                            key = %hex::encode(change.key()),
                            "Added change for a transaction committed unchanged, skipping",
                        );
                        return None;
                    }
                    debug!(
                        key = %hex::encode(change.key()),
                        "Added change for a committed transaction, proving it as Modified",
                    );
                    Some((change, Some(held)))
                }
                (change, previous) => Some((change, previous)),
            }
        })
        .collect();

    // Every proof of a batch is against one fixed tree, so they run in
    // parallel: the whole batch is proved under the previous root first
    // (membership of the old value or, for an ADDED change, absence —
    // RFC-0011), then inserted, then proved under the new root.
    let prove_all = |tree: &T| -> Result<Vec<_>, DomainError> {
        changes
            .par_iter()
            .map(|(change, _)| {
                tree.prove(change.key())
                    .map_err(|e| DomainError::CommitmentError {
                        message: e.to_string(),
                    })
            })
            .collect()
    };
    let prev_proofs = prove_all(tree)?;
    for (change, _) in &changes {
        tree.insert_element(change);
    }
    let curr_proofs = prove_all(tree)?;

    Ok(changes
        .into_iter()
        .zip(prev_proofs)
        .zip(curr_proofs)
        .map(|(((change, previous), prev_proof), curr_proof)| {
            // An Added change's previous proof is an absence proof; the
            // value is only meaningful where the key was held.
            let prev_value = match change {
                TransactionChange::Added(_) => None,
                _ => previous.map(|f| f.into_bigint().to_bytes_le()),
            };
            CommitmentChange {
                change,
                prev_proof: Some(prev_proof),
                prev_value,
                curr_proof,
            }
        })
        .collect())
}

impl<B, SS, T, HS> TransactionSyncIntegration for TransactionSyncCommitment<B, SS, T, HS>
where
    B: TransactionSyncIntegration<Change = TransactionChange, Summary = Cursor> + 'static,
    SS: SyncCommitmentStore<T::State> + 'static,
    HS: SyncHeadStore + 'static,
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
        mut options: LoadingOptions<Self::BatchInfo>,
    ) -> Result<ChangeBatch<Self::Change, Self::BatchInfo, Self::Summary>, DomainError> {
        // RFC-0012: the account's lease comes before any state is read, so
        // no two syncs of one account overlap across the deployment.
        if options.batch_info.head.is_none() {
            options.batch_info.head = Some(self.acquire_head(consent_id, account_id).await?);
        }
        let handle = options.batch_info.head.clone().expect("lease taken above");
        match self
            .load_changes_leased(consent_id, account_id, consent_token, options)
            .await
        {
            Ok(batch) => Ok(batch),
            Err(e) => {
                // The sync failed: give the account back.
                if let Err(release_err) = self
                    .head_store
                    .release(consent_id, account_id, &handle)
                    .await
                {
                    warn!(consent_id, account_id, error = %release_err, "could not release the sync lease");
                }
                Err(e)
            }
        }
    }
}

impl<B, SS, T, HS> TransactionSyncCommitment<B, SS, T, HS>
where
    B: TransactionSyncIntegration<Change = TransactionChange, Summary = Cursor> + 'static,
    SS: SyncCommitmentStore<T::State> + 'static,
    HS: SyncHeadStore + 'static,
    T: SyncCommitment + SyncCommitmentState + 'static,
    TransactionChange: CommitmentSupport<T::F>,
{
    /// Store `state` under `cursor` as the lease holder: a write from a sync
    /// that lost the lease is refused, or written over if it landed first.
    async fn store_state_as_holder(
        &self,
        consent_id: &str,
        account_id: &str,
        cursor: &str,
        state: &T::State,
        handle: &mut HeadHandle,
    ) -> Result<(), DomainError> {
        const ATTEMPTS: u8 = 3;
        for _ in 0..ATTEMPTS {
            // Read before the lease re-check: a write that lands after a
            // takeover then finds the cursor at another version.
            let held = self
                .sync_state_store
                .version(consent_id, account_id, cursor)
                .await?;
            // Re-check the lease right before the write: state stored under
            // a cursor is what the next sync from it extends.
            self.head_store
                .renew(
                    consent_id,
                    account_id,
                    handle,
                    unix_now(),
                    self.lease_secs(),
                )
                .await?;
            if self
                .sync_state_store
                .store_if_version(consent_id, account_id, cursor, state, held)
                .await?
            {
                return Ok(());
            }
        }
        Err(DomainError::TemporarilyUnavailable {
            message: format!(
                "the state of this cursor of consent {consent_id} account {account_id} kept \
                 changing; retry"
            ),
        })
    }

    async fn load_changes_leased(
        &self,
        consent_id: &str,
        account_id: &str,
        consent_token: &str,
        options: LoadingOptions<CommitmentBatchInfo<B::BatchInfo, T>>,
    ) -> Result<
        ChangeBatch<
            CommitmentChange<TransactionChange>,
            CommitmentBatchInfo<B::BatchInfo, T>,
            BatchCommitment<T::Commitment>,
        >,
        DomainError,
    > {
        let start = Instant::now();
        let end_timestamp = options.end_timestamp;
        let worldwide_day = options.worldwide_day;
        let settlement_currency = options.settlement_currency;
        let processing_version = options.processing_version;
        let bank_identifier = options.bank_identifier;
        let referrer = options.referrer;
        let mut commitment_info = options.batch_info;

        // Lazy-initialise tree on first call, loading from cursor-keyed store.
        if commitment_info.tree.is_none() {
            let incoming_cursor = commitment_info.incoming_cursor.as_str();
            let head = &commitment_info
                .head
                .as_ref()
                .expect("lease taken on the first page")
                .head;
            let prev_state = self
                .sync_state_store
                .load(consent_id, account_id, incoming_cursor)
                .await?;

            // A cursor without state is refused rather than restarted from an
            // empty tree; only a start date may begin from one.
            let tree: T = match prev_state {
                Some(state) => {
                    info!(
                        consent_id,
                        account_id,
                        cursor = %incoming_cursor,
                        "Loaded previous commitment state",
                    );
                    let tree = T::from_state(state).map_err(|e| DomainError::Internal {
                        message: e.to_string(),
                    })?;
                    if head.sequence > 0
                        && incoming_cursor == head.cursor
                        && tree.root().as_ref() != head.commitment_root.as_slice()
                    {
                        warn!(
                            consent_id,
                            account_id,
                            sequence = head.sequence,
                            "tree state of the head's cursor does not open to the head's root: refusing to extend it",
                        );
                        return Err(DomainError::InvalidCursor {
                            message: format!(
                                "the tree state stored for commitment {} of consent {consent_id} \
                                 account {account_id} does not match its root; continue from an \
                                 earlier cursor or a start date",
                                head.sequence
                            ),
                        });
                    }
                    tree
                }
                None if incoming_cursor != NO_CURSOR => {
                    return Err(DomainError::CursorStateNotHeld {
                        consent_id: consent_id.to_string(),
                        account_id: account_id.to_string(),
                    });
                }
                None => {
                    if head.sequence > 0 {
                        warn!(
                            consent_id,
                            account_id,
                            sequence = head.sequence,
                            "start date on an account with commitments: starting a fork from the empty tree",
                        );
                    } else {
                        info!(
                            consent_id,
                            account_id, "No previous commitment state — starting fresh",
                        );
                    }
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
                    worldwide_day,
                    settlement_currency,
                    processing_version,
                    bank_identifier,
                    referrer,
                },
            )
            .await?;

        // RFC-0012: keep the lease alive for the next page, or for proving the
        // whole sync on the last one. A sync longer than the lease must not
        // become eligible for takeover while it is still streaming; and if it
        // already was taken over, stop here rather than after the last page.
        if let Some(handle) = commitment_info.head.as_mut() {
            self.head_store
                .renew(
                    consent_id,
                    account_id,
                    handle,
                    unix_now(),
                    self.lease_secs(),
                )
                .await?;
        }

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
                        head: commitment_info.head,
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

                let mut handle = commitment_info
                    .head
                    .take()
                    .expect("lease taken on the first page");
                self.store_state_as_holder(consent_id, account_id, &cursor, &state, &mut handle)
                    .await?;

                // RFC-0012: advance the account's head under our lease. A
                // conflict means the lease expired and was taken over, so
                // this commitment must not be emitted.
                let sequence = handle.head.sequence + 1;
                self.head_store
                    .advance(
                        consent_id,
                        account_id,
                        &handle,
                        SyncHead {
                            sequence,
                            cursor: cursor.clone(),
                            commitment_root: commitment_root.as_ref().to_vec(),
                            updated_at: unix_now(),
                            lease: None,
                        },
                    )
                    .await?;
                self.mark_seen(consent_id, account_id, sequence);

                info!(
                    consent_id,
                    account_id,
                    transaction_count,
                    next_cursor = %cursor,
                    sequence,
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
                    sequence,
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

    /// AR-2: an invalid `commitment.sync_lease_secs` stops the boot rather
    /// than silently disabling the per-account serialization of syncs.
    #[test]
    #[should_panic(expected = "sync_lease_secs must be at least 1")]
    fn test_a_zero_sync_lease_is_refused_at_startup() {
        let _ = lease_from_secs(0);
    }

    #[test]
    fn test_a_nonzero_sync_lease_is_the_configured_duration() {
        assert_eq!(lease_from_secs(1), Duration::from_secs(1));
        assert_eq!(lease_from_secs(300), Duration::from_secs(300));
    }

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
    fn coalesce_added_then_modified_stays_added_and_added_then_removed_is_removed() {
        let out = coalesce_changes::<Fr>(vec![
            TransactionChange::Added(tx("a", 1)),
            TransactionChange::Modified(tx("a", 2)),
            TransactionChange::Added(tx("b", 1)),
            removed("b"),
            TransactionChange::Modified(tx("c", 1)),
            removed("c"),
        ]);
        assert_eq!(out.len(), 3);
        assert!(matches!(&out[0], TransactionChange::Added(t) if t.content_hash == [2; 32]));
        assert!(matches!(&out[1], TransactionChange::Removed { id, .. } if id == "b"));
        assert!(matches!(&out[2], TransactionChange::Removed { id, .. } if id == "c"));
    }

    /// A re-creation within one sync stays an `Added`: only `prove_batch`
    /// knows whether the committed tree holds the key.
    #[test]
    fn coalesce_removed_or_modified_then_added_stays_added() {
        let out = coalesce_changes::<Fr>(vec![
            removed("a"),
            TransactionChange::Added(tx("a", 2)),
            TransactionChange::Modified(tx("b", 1)),
            TransactionChange::Added(tx("b", 2)),
            TransactionChange::Added(tx("c", 1)),
            removed("c"),
            TransactionChange::Added(tx("c", 2)),
        ]);
        assert_eq!(out.len(), 3);
        for (change, id) in out.iter().zip(["a", "b", "c"]) {
            assert!(
                matches!(change, TransactionChange::Added(t) if t.id == id && t.content_hash == [2; 32]),
                "{id}"
            );
        }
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
