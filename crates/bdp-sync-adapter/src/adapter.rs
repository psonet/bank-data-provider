//! Snapshot-tracked integration wrapper.
//!
//! Bridges `TransactionIntegration` (raw batches) to
//! `TransactionSyncIntegration` (change batches) via snapshot diff.

use std::collections::HashSet;
use std::fmt;
use std::sync::Arc;
use std::time::Instant;

use tracing::info;

use bdp_metrics::{ChangeTypeLabel, Metrics};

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
    metrics: Arc<Metrics>,
}

impl<T, S> TransactionSyncAdapter<T, S> {
    /// Create a new adapter wrapping the given integration and snapshot store.
    pub fn new(inner: Arc<T>, snapshot_store: Arc<S>, metrics: Arc<Metrics>) -> Self {
        Self {
            inner,
            snapshot_store,
            metrics,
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
        let start = Instant::now();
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

        // Record batch metric
        self.metrics.adapter_batches_total.inc();

        match batch.state {
            BatchLoadingState::HasMore(next_bi) => {
                // Record change type metrics for this page
                record_change_counts(&self.metrics, &changes);

                let duration = start.elapsed().as_secs_f64();
                self.metrics.adapter_load_duration_seconds.observe(duration);

                Ok(ChangeBatch {
                    changes,
                    state: BatchLoadingState::HasMore(TrackedBatchInfo {
                        inner: next_bi,
                        incoming_cursor: tracked_info.incoming_cursor,
                        previous_snapshot: tracked_info.previous_snapshot,
                        seen_ids: tracked_info.seen_ids,
                        new_snapshot: tracked_info.new_snapshot,
                    }),
                })
            }
            BatchLoadingState::Finished(cursor) => {
                // Final page — compute Removed changes
                let removed = diff_removed(&tracked_info.previous_snapshot, &tracked_info.seen_ids);

                let mut merged_changes = changes;
                merged_changes.extend(removed);

                // Record change type metrics for the final merged page
                record_change_counts(&self.metrics, &merged_changes);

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

                let duration = start.elapsed().as_secs_f64();
                self.metrics.adapter_load_duration_seconds.observe(duration);

                Ok(ChangeBatch {
                    changes: merged_changes,
                    state: BatchLoadingState::Finished(cursor),
                })
            }
        }
    }
}

// ── Metrics helpers ──────────────────────────────────────────────────────

/// Increment per-change-type counters for a batch of changes.
fn record_change_counts(metrics: &Metrics, changes: &[TransactionChange]) {
    let mut added: u64 = 0;
    let mut modified: u64 = 0;
    let mut removed: u64 = 0;

    for change in changes {
        match change {
            TransactionChange::Added(_) => added += 1,
            TransactionChange::Modified(_) => modified += 1,
            TransactionChange::Removed { .. } => removed += 1,
        }
    }

    if added > 0 {
        metrics
            .adapter_changes_total
            .get_or_create(&ChangeTypeLabel {
                change_type: "added".to_string(),
            })
            .inc_by(added);
    }
    if modified > 0 {
        metrics
            .adapter_changes_total
            .get_or_create(&ChangeTypeLabel {
                change_type: "modified".to_string(),
            })
            .inc_by(modified);
    }
    if removed > 0 {
        metrics
            .adapter_changes_total
            .get_or_create(&ChangeTypeLabel {
                change_type: "removed".to_string(),
            })
            .inc_by(removed);
    }
}

// ── Tests ──────────────────────────────────────────────────────────────────

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use chrono::Utc;

    use bdp_core::integration::error::DomainError;
    use bdp_core::integration::transaction::{
        After, Cursor, Snapshot, Transaction, TransactionChange, TransactionStatus,
    };
    use bdp_core::integration::types::{Currency, Money};
    use bdp_core::integration::{
        BatchInfo, BatchLoadingState, DataBatch, LoadingOptions, TransactionIntegration,
        TransactionSyncIntegration,
    };
    use bdp_metrics::{ChangeTypeLabel, Metrics};

    use super::{TrackedBatchInfo, TransactionSyncAdapter};
    use crate::store::SnapshotStore;

    // ── Fixtures ────────────────────────────────────────────────────────

    fn make_tx(id: &str) -> Transaction {
        Transaction::new(
            id.to_string(),
            "TESTBIC1".into(),
            Money {
                currency: Currency::Euro,
                base: 10,
                atto: 0,
            },
            None,
            None,
            "Test transaction".into(),
            TransactionStatus::TransactionStatusPosted,
            false,
            true, // mutable — included in snapshot
        )
    }

    // ── MockBatchInfo ───────────────────────────────────────────────────

    #[derive(Debug, Clone)]
    struct MockBatchInfo;

    impl BatchInfo for MockBatchInfo {
        fn try_from_after(_after: After) -> Result<Self, DomainError> {
            Ok(MockBatchInfo)
        }
    }

    // ── MockIntegration ─────────────────────────────────────────────────

    /// Returns a fixed list of transactions in a single `Finished` batch.
    struct MockIntegration {
        transactions: Vec<Transaction>,
        cursor: String,
    }

    impl MockIntegration {
        fn new(transactions: Vec<Transaction>) -> Self {
            Self {
                transactions,
                cursor: "out-cursor".to_string(),
            }
        }
    }

    impl TransactionIntegration for MockIntegration {
        type BatchInfo = MockBatchInfo;
        type Summary = Cursor;

        async fn load_batch(
            &self,
            _consent_id: &str,
            _account_id: &str,
            _consent_token: &str,
            _options: LoadingOptions<MockBatchInfo>,
        ) -> Result<DataBatch<MockBatchInfo, Cursor>, DomainError> {
            Ok(DataBatch {
                transactions: self.transactions.clone(),
                state: BatchLoadingState::Finished(self.cursor.clone()),
            })
        }
    }

    // ── MockSnapshotStore ───────────────────────────────────────────────

    /// In-memory snapshot store that always returns `None` on load
    /// (simulates initial sync) and discards stores.
    struct MockSnapshotStore;

    impl SnapshotStore for MockSnapshotStore {
        async fn load(
            &self,
            _consent_id: &str,
            _account_id: &str,
            _cursor: &str,
        ) -> Result<Option<Snapshot>, DomainError> {
            Ok(None)
        }

        async fn store(
            &self,
            _consent_id: &str,
            _account_id: &str,
            _cursor: &str,
            _snapshot: &Snapshot,
        ) -> Result<(), DomainError> {
            Ok(())
        }
    }

    // ── Tests ────────────────────────────────────────────────────────────

    /// After a single `load_changes` call that yields one `Added` transaction,
    /// `adapter_batches_total` must equal 1.
    #[tokio::test]
    async fn test_adapter_metrics_batches_total_incremented() {
        let metrics = Arc::new(Metrics::new());
        let inner = Arc::new(MockIntegration::new(vec![make_tx("tx-1")]));
        let store = Arc::new(MockSnapshotStore);
        let adapter = TransactionSyncAdapter::new(
            Arc::clone(&inner),
            Arc::clone(&store),
            Arc::clone(&metrics),
        );

        let batch_info =
            TrackedBatchInfo::<MockBatchInfo>::try_from_after(After::StartDate(Utc::now()))
                .expect("try_from_after must succeed");

        adapter
            .load_changes(
                "consent-1",
                "account-1",
                "token-xyz",
                LoadingOptions {
                    batch_info,
                    end_timestamp: Utc::now(),
                },
            )
            .await
            .expect("load_changes must succeed");

        assert_eq!(
            metrics.adapter_batches_total.get(),
            1,
            "adapter_batches_total must be 1 after one load_changes call"
        );
    }

    /// After a `load_changes` call that produces `Added` changes, the
    /// `adapter_changes_total` counter for label `added` must be > 0.
    #[tokio::test]
    async fn test_adapter_metrics_changes_total_added_incremented() {
        let metrics = Arc::new(Metrics::new());
        let inner = Arc::new(MockIntegration::new(vec![make_tx("tx-1"), make_tx("tx-2")]));
        let store = Arc::new(MockSnapshotStore);
        let adapter = TransactionSyncAdapter::new(
            Arc::clone(&inner),
            Arc::clone(&store),
            Arc::clone(&metrics),
        );

        let batch_info =
            TrackedBatchInfo::<MockBatchInfo>::try_from_after(After::StartDate(Utc::now()))
                .expect("try_from_after must succeed");

        let result = adapter
            .load_changes(
                "consent-1",
                "account-1",
                "token-xyz",
                LoadingOptions {
                    batch_info,
                    end_timestamp: Utc::now(),
                },
            )
            .await
            .expect("load_changes must succeed");

        // Verify changes were produced
        assert_eq!(result.changes.len(), 2, "expected 2 Added changes");

        // Verify the 'added' counter family was incremented
        let added_count = metrics
            .adapter_changes_total
            .get_or_create(&ChangeTypeLabel {
                change_type: "added".to_string(),
            })
            .get();
        assert!(
            added_count > 0,
            "adapter_changes_total{{change_type=added}} must be > 0 after Added changes"
        );
        assert_eq!(
            added_count, 2,
            "adapter_changes_total{{change_type=added}} must equal the number of Added changes"
        );
    }

    /// After a `load_changes` call with no transactions (all removed),
    /// the `adapter_changes_total` counter for label `removed` must be > 0.
    #[tokio::test]
    async fn test_adapter_metrics_changes_total_removed_incremented() {
        use std::collections::HashMap;

        // Snapshot store that returns a pre-existing snapshot with one tx
        struct SeedSnapshotStore {
            snapshot: Snapshot,
        }

        impl SnapshotStore for SeedSnapshotStore {
            async fn load(
                &self,
                _consent_id: &str,
                _account_id: &str,
                _cursor: &str,
            ) -> Result<Option<Snapshot>, DomainError> {
                Ok(Some(self.snapshot.clone()))
            }

            async fn store(
                &self,
                _consent_id: &str,
                _account_id: &str,
                _cursor: &str,
                _snapshot: &Snapshot,
            ) -> Result<(), DomainError> {
                Ok(())
            }
        }

        // Build a snapshot with one transaction pre-existing
        let tx = make_tx("tx-removed");
        let mut snapshot: HashMap<String, [u8; 32]> = HashMap::new();
        snapshot.insert(tx.id.clone(), tx.content_hash);

        let metrics = Arc::new(Metrics::new());
        // Integration returns no transactions — tx-removed is now gone
        let inner = Arc::new(MockIntegration::new(vec![]));
        let store = Arc::new(SeedSnapshotStore { snapshot });
        let adapter = TransactionSyncAdapter::new(
            Arc::clone(&inner),
            Arc::clone(&store),
            Arc::clone(&metrics),
        );

        let batch_info =
            TrackedBatchInfo::<MockBatchInfo>::try_from_after(After::StartDate(Utc::now()))
                .expect("try_from_after must succeed");

        let result = adapter
            .load_changes(
                "consent-1",
                "account-1",
                "token-xyz",
                LoadingOptions {
                    batch_info,
                    end_timestamp: Utc::now(),
                },
            )
            .await
            .expect("load_changes must succeed");

        assert_eq!(result.changes.len(), 1, "expected 1 Removed change");

        let removed_count = metrics
            .adapter_changes_total
            .get_or_create(&ChangeTypeLabel {
                change_type: "removed".to_string(),
            })
            .get();
        assert!(
            removed_count > 0,
            "adapter_changes_total{{change_type=removed}} must be > 0 after Removed changes"
        );
    }
}
