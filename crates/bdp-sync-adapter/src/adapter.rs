//! Snapshot-tracked integration wrapper.
//!
//! Bridges `TransactionIntegration` (raw batches) to
//! `TransactionSyncIntegration` (change batches) via snapshot diff.

use std::collections::HashSet;
use std::fmt;
use std::sync::Arc;

use tracing::info;

use crate::store::SnapshotStore;
use bdp_core::integration::error::DomainError;
use bdp_core::integration::transaction::TransactionChange;
use bdp_core::integration::transaction::{After, Cursor, Snapshot, NO_CURSOR};
use bdp_core::integration::{
    BatchInfo, BatchLoadingState, ChangeBatch, LoadingOptions, TransactionIntegration,
    TransactionSyncIntegration,
};

use crate::snapshot::{diff_page, diff_removed};

// ── TrackedBatchInfo ─────────────────────────────────────────────────────

/// Augmented batch info that carries streaming diff state across
/// pagination pages.
///
/// Wraps the inner provider's `BatchInfo` and adds:
/// - `incoming_cursor`: the cursor from the client's `After`, used to load
///   the correct previous snapshot. For initial sync, this is `NO_CURSOR`.
/// - `previous_snapshot`: loaded once on the first page, reused across pages.
/// - `seen_ids`: tracks which previous-snapshot IDs have been encountered.
/// - `new_snapshot`: built incrementally from mutable transactions.
///
/// Pages are processed sequentially — each `load_changes` call returns the
/// next `TrackedBatchInfo` with updated state. No concurrent access occurs,
/// so no synchronisation primitives are needed.
///
/// `Added` and `Modified` changes are emitted per-page via [`diff_page()`].
/// `Removed` changes are computed after the final page via [`diff_removed()`].
pub struct TrackedBatchInfo<BI: BatchInfo> {
    pub(crate) inner: BI,
    /// Cursor from the client's `After` — identifies which previous snapshot
    /// to load. For initial sync (`After::StartDate`), this is `NO_CURSOR`.
    pub(crate) incoming_cursor: String,
    /// Previous snapshot (loaded on first page, carried across pages).
    pub(crate) previous_snapshot: Snapshot,
    /// IDs seen across all pages (for Removed detection).
    pub(crate) seen_ids: HashSet<String>,
    /// New snapshot being built incrementally.
    pub(crate) new_snapshot: Snapshot,
}

impl<BI: BatchInfo> fmt::Debug for TrackedBatchInfo<BI> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TrackedBatchInfo")
            .field("inner", &self.inner)
            .finish_non_exhaustive()
    }
}

impl<BI: BatchInfo> BatchInfo for TrackedBatchInfo<BI> {
    fn try_from_after(after: After) -> Result<Self, DomainError> {
        let incoming_cursor = match &after {
            After::Cursor(cursor) => cursor.clone(),
            After::StartDate(_) => NO_CURSOR.to_string(),
        };

        let inner = BI::try_from_after(after)?;
        Ok(Self {
            inner,
            incoming_cursor,
            previous_snapshot: Snapshot::new(),
            seen_ids: HashSet::new(),
            new_snapshot: Snapshot::new(),
        })
    }
}

// ── TransactionSyncAdapter ───────────────────────────────────────────────

/// Wraps a `TransactionIntegration` (raw batches) to produce
/// `TransactionChange` items by diffing against a snapshot.
///
/// This is the default path for date-range providers. The provider
/// only implements `TransactionIntegration::load_batch` — the
/// snapshot management and diff logic are handled here.
///
/// Changes are streamed per-page:
/// - `Added` and `Modified` are emitted as each page arrives.
/// - `Removed` are emitted after the final page.
pub struct TransactionSyncAdapter<T, S> {
    inner: Arc<T>,
    snapshot_store: Arc<S>,
}

impl<T, S> TransactionSyncAdapter<T, S> {
    pub fn new(inner: Arc<T>, snapshot_store: Arc<S>) -> Self {
        Self {
            inner,
            snapshot_store,
        }
    }
}

impl<T, S> TransactionSyncIntegration for TransactionSyncAdapter<T, S>
where
    T: TransactionIntegration<Summary = Cursor> + 'static,
    S: SnapshotStore + 'static,
{
    type BatchInfo = TrackedBatchInfo<T::BatchInfo>;
    type Change = TransactionChange;
    type Summary = Cursor;

    async fn load_changes(
        &self,
        consent_id: &str,
        account_id: &str,
        consent_token: &str,
        options: LoadingOptions<Self::BatchInfo>,
    ) -> Result<ChangeBatch<Self::Change, Self::BatchInfo, Self::Summary>, DomainError> {
        let mut tracked_info = options.batch_info;
        let end_timestamp = options.end_timestamp;

        // Load previous snapshot on first page (when seen_ids is empty).
        if tracked_info.seen_ids.is_empty() {
            tracked_info.previous_snapshot = self
                .snapshot_store
                .load(consent_id, account_id, &tracked_info.incoming_cursor)
                .await?
                .unwrap_or_default();
        }

        // Load raw batch from inner integration
        let batch = self
            .inner
            .load_batch(
                consent_id,
                account_id,
                consent_token,
                LoadingOptions {
                    batch_info: tracked_info.inner,
                    end_timestamp,
                },
            )
            .await?;

        // Compute per-page diff (Added + Modified only)
        let changes = diff_page(
            &tracked_info.previous_snapshot,
            batch.transactions,
            &mut tracked_info.seen_ids,
            &mut tracked_info.new_snapshot,
        );

        match batch.state {
            BatchLoadingState::HasMore(next_bi) => Ok(ChangeBatch {
                changes,
                state: BatchLoadingState::HasMore(TrackedBatchInfo {
                    inner: next_bi,
                    incoming_cursor: tracked_info.incoming_cursor,
                    previous_snapshot: tracked_info.previous_snapshot,
                    seen_ids: tracked_info.seen_ids,
                    new_snapshot: tracked_info.new_snapshot,
                }),
            }),
            BatchLoadingState::Finished(cursor) => {
                // Final page — compute Removed changes
                let removed = diff_removed(&tracked_info.previous_snapshot, &tracked_info.seen_ids);

                let mut merged_changes = changes;
                merged_changes.extend(removed);

                info!(
                    consent_id,
                    account_id,
                    total_fetched = tracked_info.seen_ids.len(),
                    mutable = tracked_info.new_snapshot.len(),
                    immutable = tracked_info.seen_ids.len() - tracked_info.new_snapshot.len(),
                    change_count = merged_changes.len(),
                    snapshot_size = tracked_info.new_snapshot.len(),
                    "Snapshot diff computed (streaming)",
                );

                // Store snapshot keyed to the outgoing cursor
                self.snapshot_store
                    .store(consent_id, account_id, &cursor, &tracked_info.new_snapshot)
                    .await?;

                Ok(ChangeBatch {
                    changes: merged_changes,
                    state: BatchLoadingState::Finished(cursor),
                })
            }
        }
    }
}
