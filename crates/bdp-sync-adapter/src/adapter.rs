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
use bdp_core::integration::transaction::{After, Cursor, Snapshot, Transaction, NO_CURSOR};
use bdp_core::integration::{
    BatchInfo, BatchLoadingState, ChangeBatch, DataBatch, LoadingOptions, TransactionIntegration,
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
        let end_timestamp = options.end_timestamp;
        let worldwide_day = options.worldwide_day;
        let settlement_currency = options.settlement_currency;
        let processing_version = options.processing_version;
        let bank_identifier = options.bank_identifier;
        let referrer = options.referrer;
        let mut tracked_info = options.batch_info;

        // Load previous snapshot on first page (when seen_ids is empty); only
        // the initial sync may diff against an empty one.
        if tracked_info.seen_ids.is_empty() {
            tracked_info.previous_snapshot = match self
                .snapshot_store
                .load(consent_id, account_id, &tracked_info.incoming_cursor)
                .await?
            {
                Some(snapshot) => snapshot,
                None if tracked_info.incoming_cursor == NO_CURSOR => Snapshot::new(),
                None => {
                    return Err(DomainError::Internal {
                        message: format!(
                            "no snapshot is held for a continued sync of consent {consent_id} \
                             account {account_id}"
                        ),
                    })
                }
            };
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
                    worldwide_day,
                    settlement_currency,
                    processing_version,
                    bank_identifier,
                    referrer,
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
    use super::*;
    use std::collections::HashMap;
    use std::sync::Mutex;

    use chrono::Utc;

    use bdp_core::integration::error::DomainError;
    use bdp_core::integration::processing_version::ProcessingVersion;
    use bdp_core::integration::transaction::{
        After, Cursor, Snapshot, SnapshotEntry, Transaction, TransactionChange, TransactionStatus,
    };
    use bdp_core::integration::types::{Currency, Money};
    use bdp_core::integration::{
        BatchInfo, BatchLoadingState, DataBatch, LoadingOptions, TransactionIntegration,
        TransactionSyncIntegration,
    };
    use bdp_metrics::{ChangeTypeLabel, Metrics};

    use crate::store::SnapshotStore;

    // ── Test fixtures ──────────────────────────────────────────────────

    /// Simple BatchInfo for the mock provider.
    #[derive(Debug, Clone)]
    struct TestBI {
        page: usize,
    }

    impl BatchInfo for TestBI {
        fn try_from_after(_after: After) -> Result<Self, DomainError> {
            Ok(TestBI { page: 0 })
        }
    }

    /// Mock provider returning pre-configured batches.
    struct MockProvider {
        batches: Mutex<Vec<DataBatch<TestBI, Cursor>>>,
    }

    impl TransactionIntegration for MockProvider {
        type BatchInfo = TestBI;
        type Summary = Cursor;

        async fn load_batch(
            &self,
            _consent_id: &str,
            _account_id: &str,
            _consent_token: &str,
            _options: LoadingOptions<Self::BatchInfo>,
        ) -> Result<DataBatch<Self::BatchInfo, Self::Summary>, DomainError> {
            let mut batches = self.batches.lock().expect("lock poisoned");
            if batches.is_empty() {
                return Err(DomainError::Internal {
                    message: "no batches left".into(),
                });
            }
            Ok(batches.remove(0))
        }
    }

    /// In-memory snapshot store for testing.
    struct MemSnapshotStore {
        data: Mutex<HashMap<String, Snapshot>>,
    }

    impl MemSnapshotStore {
        fn new() -> Self {
            Self {
                data: Mutex::new(HashMap::new()),
            }
        }

        fn with_snapshot(consent_id: &str, account_id: &str, cursor: &str, snap: Snapshot) -> Self {
            let key = format!("{consent_id}:{account_id}:{cursor}");
            let mut map = HashMap::new();
            map.insert(key, snap);
            Self {
                data: Mutex::new(map),
            }
        }

        fn get_stored(&self, consent_id: &str, account_id: &str, cursor: &str) -> Option<Snapshot> {
            let key = format!("{consent_id}:{account_id}:{cursor}");
            self.data.lock().expect("lock poisoned").get(&key).cloned()
        }
    }

    impl SnapshotStore for MemSnapshotStore {
        fn load(
            &self,
            consent_id: &str,
            account_id: &str,
            cursor: &str,
        ) -> impl std::future::Future<Output = Result<Option<Snapshot>, DomainError>> + Send
        {
            let key = format!("{consent_id}:{account_id}:{cursor}");
            let result = self.data.lock().expect("lock poisoned").get(&key).cloned();
            async move { Ok(result) }
        }

        fn store(
            &self,
            consent_id: &str,
            account_id: &str,
            cursor: &str,
            snapshot: &Snapshot,
        ) -> impl std::future::Future<Output = Result<(), DomainError>> + Send {
            let key = format!("{consent_id}:{account_id}:{cursor}");
            self.data
                .lock()
                .expect("lock poisoned")
                .insert(key, snapshot.clone());
            async { Ok(()) }
        }
    }

    fn snap_entry(tx: &Transaction) -> SnapshotEntry {
        SnapshotEntry {
            content_hash: tx.content_hash,
            mutable: tx.is_mutable,
        }
    }

    fn make_tx(id: &str) -> Transaction {
        make_tx_with_mutability(id, true)
    }

    fn make_immutable_tx(id: &str) -> Transaction {
        make_tx_with_mutability(id, false)
    }

    fn make_tx_with_mutability(id: &str, is_mutable: bool) -> Transaction {
        Transaction::new(
            id.into(),
            "BANKBIC1".into(),
            Money {
                currency: Currency::Euro,
                base: 100,
                atto: 0,
            },
            None,
            None,
            "Test".into(),
            TransactionStatus::TransactionStatusPosted,
            false, // is_spending
            is_mutable,
        )
    }

    fn make_tracked_info(incoming_cursor: &str) -> TrackedBatchInfo<TestBI> {
        TrackedBatchInfo {
            inner: TestBI { page: 0 },
            incoming_cursor: incoming_cursor.to_string(),
            previous_snapshot: Snapshot::new(),
            seen_ids: HashSet::new(),
            new_snapshot: Snapshot::new(),
        }
    }

    fn make_options(bi: TrackedBatchInfo<TestBI>) -> LoadingOptions<TrackedBatchInfo<TestBI>> {
        LoadingOptions {
            batch_info: bi,
            end_timestamp: chrono::Utc::now(),
            worldwide_day: bdp_core::integration::worldwide_day::utc_day_ending_at(
                chrono::Utc::now(),
            ),
            settlement_currency: bdp_core::integration::types::Currency::UsDollar,
            processing_version: ProcessingVersion::default(),
            bank_identifier: None,
            referrer: None,
        }
    }

    // ── Tests ──────────────────────────────────────────────────────────

    #[tokio::test]
    async fn test_initial_sync_all_added() {
        let txs = vec![make_tx("tx-1"), make_tx("tx-2")];

        let provider = Arc::new(MockProvider {
            batches: Mutex::new(vec![DataBatch {
                transactions: txs,
                state: BatchLoadingState::Finished("cursor-out".to_string()),
            }]),
        });
        let store = Arc::new(MemSnapshotStore::new());
        let metrics = Arc::new(Metrics::new());
        let adapter =
            TransactionSyncAdapter::new(provider, Arc::clone(&store), Arc::clone(&metrics));

        let opts = make_options(make_tracked_info(NO_CURSOR));
        let result = adapter
            .load_changes("c1", "a1", "token", opts)
            .await
            .expect("should succeed");

        // All transactions should be Added (initial sync, no previous snapshot)
        assert_eq!(result.changes.len(), 2);
        for change in &result.changes {
            assert!(
                matches!(change, TransactionChange::Added(_)),
                "initial sync changes should all be Added"
            );
        }

        // Should be Finished with cursor
        match &result.state {
            BatchLoadingState::Finished(cursor) => assert_eq!(cursor, "cursor-out"),
            _ => panic!("expected Finished state"),
        }

        // Snapshot should be stored under the outgoing cursor
        let stored = store.get_stored("c1", "a1", "cursor-out");
        assert!(stored.is_some(), "snapshot should be persisted");
        assert_eq!(stored.expect("just checked").len(), 2);
    }

    #[tokio::test]
    async fn test_subsequent_sync_detects_modified_and_removed() {
        // Build a previous snapshot with tx-1 and tx-2
        let old_tx1 = make_tx("tx-1");
        let old_tx2 = make_tx("tx-2");
        let mut prev_snap = Snapshot::new();
        prev_snap.insert("tx-1".to_string(), snap_entry(&old_tx1));
        prev_snap.insert("tx-2".to_string(), snap_entry(&old_tx2));

        let store = Arc::new(MemSnapshotStore::with_snapshot(
            "c1",
            "a1",
            "cursor-prev",
            prev_snap,
        ));

        // Current data: tx-1 modified (different amount), tx-3 added, tx-2 removed
        let modified_tx1 = Transaction::new(
            "tx-1".into(),
            "BANKBIC1".into(),
            Money {
                currency: Currency::Euro,
                base: 200,
                atto: 0,
            },
            None,
            None,
            "Test".into(),
            TransactionStatus::TransactionStatusPosted,
            false, // is_spending
            true,  // is_mutable
        );
        let new_tx3 = make_tx("tx-3");

        let provider = Arc::new(MockProvider {
            batches: Mutex::new(vec![DataBatch {
                transactions: vec![modified_tx1, new_tx3],
                state: BatchLoadingState::Finished("cursor-out".to_string()),
            }]),
        });

        let metrics = Arc::new(Metrics::new());
        let adapter =
            TransactionSyncAdapter::new(provider, Arc::clone(&store), Arc::clone(&metrics));

        let mut tracked = make_tracked_info("cursor-prev");
        tracked.incoming_cursor = "cursor-prev".to_string();
        let opts = make_options(tracked);

        let result = adapter
            .load_changes("c1", "a1", "token", opts)
            .await
            .expect("should succeed");

        // Should have: tx-1 Modified, tx-3 Added, tx-2 Removed = 3 changes
        assert_eq!(
            result.changes.len(),
            3,
            "expected 3 changes (modified + added + removed)"
        );

        let mut has_modified = false;
        let mut has_added = false;
        let mut has_removed = false;

        for change in &result.changes {
            match change {
                TransactionChange::Modified(tx) if tx.id == "tx-1" => has_modified = true,
                TransactionChange::Added(tx) if tx.id == "tx-3" => has_added = true,
                TransactionChange::Removed { id, .. } if id == "tx-2" => has_removed = true,
                _ => {}
            }
        }

        assert!(has_modified, "tx-1 should be Modified");
        assert!(has_added, "tx-3 should be Added");
        assert!(has_removed, "tx-2 should be Removed");
    }

    #[tokio::test]
    async fn test_multi_page_pagination() {
        // Two-page sync: page 1 has tx-1, page 2 has tx-2 (both Added)
        let provider = Arc::new(MockProvider {
            batches: Mutex::new(vec![
                DataBatch {
                    transactions: vec![make_tx("tx-1")],
                    state: BatchLoadingState::HasMore(TestBI { page: 1 }),
                },
                DataBatch {
                    transactions: vec![make_tx("tx-2")],
                    state: BatchLoadingState::Finished("cursor-out".to_string()),
                },
            ]),
        });

        let store = Arc::new(MemSnapshotStore::new());
        let metrics = Arc::new(Metrics::new());
        let adapter =
            TransactionSyncAdapter::new(provider, Arc::clone(&store), Arc::clone(&metrics));

        // Page 1
        let opts = make_options(make_tracked_info(NO_CURSOR));
        let result1 = adapter
            .load_changes("c1", "a1", "token", opts)
            .await
            .expect("page 1 should succeed");

        assert_eq!(result1.changes.len(), 1);
        assert!(matches!(&result1.changes[0], TransactionChange::Added(tx) if tx.id == "tx-1"));

        let next_bi = match result1.state {
            BatchLoadingState::HasMore(bi) => bi,
            _ => panic!("expected HasMore after page 1"),
        };

        // Verify state is carried: seen_ids should contain tx-1
        assert!(next_bi.seen_ids.contains("tx-1"));

        // Page 2
        let opts2 = make_options(next_bi);
        let result2 = adapter
            .load_changes("c1", "a1", "token", opts2)
            .await
            .expect("page 2 should succeed");

        assert_eq!(result2.changes.len(), 1);
        assert!(matches!(&result2.changes[0], TransactionChange::Added(tx) if tx.id == "tx-2"));

        match &result2.state {
            BatchLoadingState::Finished(cursor) => assert_eq!(cursor, "cursor-out"),
            _ => panic!("expected Finished after page 2"),
        }

        // Snapshot stored under outgoing cursor
        let stored = store.get_stored("c1", "a1", "cursor-out");
        assert!(stored.is_some());
        assert_eq!(
            stored.expect("checked").len(),
            2,
            "snapshot should have both txs"
        );
    }

    #[tokio::test]
    async fn test_try_from_after_cursor() {
        let bi = TrackedBatchInfo::<TestBI>::try_from_after(After::Cursor("my-cursor".into()))
            .expect("should succeed");
        assert_eq!(bi.incoming_cursor, "my-cursor");
        assert!(bi.seen_ids.is_empty());
        assert!(bi.new_snapshot.is_empty());
    }

    #[tokio::test]
    async fn test_try_from_after_start_date() {
        let dt = chrono::Utc::now();
        let bi = TrackedBatchInfo::<TestBI>::try_from_after(After::StartDate(dt))
            .expect("should succeed");
        assert_eq!(bi.incoming_cursor, NO_CURSOR);
    }

    #[tokio::test]
    async fn test_unchanged_transactions_produce_no_changes() {
        let tx = make_tx("tx-1");
        let mut prev_snap = Snapshot::new();
        prev_snap.insert("tx-1".to_string(), snap_entry(&tx));

        let store = Arc::new(MemSnapshotStore::with_snapshot(
            "c1",
            "a1",
            "cursor-prev",
            prev_snap,
        ));

        let provider = Arc::new(MockProvider {
            batches: Mutex::new(vec![DataBatch {
                transactions: vec![make_tx("tx-1")],
                state: BatchLoadingState::Finished("cursor-out".to_string()),
            }]),
        });

        let metrics = Arc::new(Metrics::new());
        let adapter = TransactionSyncAdapter::new(provider, store, metrics);
        let mut tracked = make_tracked_info("cursor-prev");
        tracked.incoming_cursor = "cursor-prev".to_string();
        let opts = make_options(tracked);

        let result = adapter
            .load_changes("c1", "a1", "token", opts)
            .await
            .expect("should succeed");

        assert!(
            result.changes.is_empty(),
            "unchanged transactions should produce no changes"
        );
    }

    // ── Metrics-specific tests ──────────────────────────────────────────

    /// After a single `load_changes` call that yields one `Added` transaction,
    /// `adapter_batches_total` must equal 1.
    #[tokio::test]
    async fn test_adapter_metrics_batches_total_incremented() {
        let metrics = Arc::new(Metrics::new());
        let inner = Arc::new(MockProvider {
            batches: Mutex::new(vec![DataBatch {
                transactions: vec![make_tx("tx-1")],
                state: BatchLoadingState::Finished("out-cursor".to_string()),
            }]),
        });
        let store = Arc::new(MemSnapshotStore::new());
        let adapter = TransactionSyncAdapter::new(
            Arc::clone(&inner),
            Arc::clone(&store),
            Arc::clone(&metrics),
        );

        let batch_info = TrackedBatchInfo::<TestBI>::try_from_after(After::StartDate(Utc::now()))
            .expect("try_from_after must succeed");

        adapter
            .load_changes(
                "consent-1",
                "account-1",
                "token-xyz",
                LoadingOptions {
                    batch_info,
                    end_timestamp: Utc::now(),
                    worldwide_day: bdp_core::integration::worldwide_day::utc_day_ending_at(
                        Utc::now(),
                    ),
                    settlement_currency: bdp_core::integration::types::Currency::UsDollar,
                    processing_version: ProcessingVersion::default(),
                    bank_identifier: None,
                    referrer: None,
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
        let inner = Arc::new(MockProvider {
            batches: Mutex::new(vec![DataBatch {
                transactions: vec![make_tx("tx-1"), make_tx("tx-2")],
                state: BatchLoadingState::Finished("out-cursor".to_string()),
            }]),
        });
        let store = Arc::new(MemSnapshotStore::new());
        let adapter = TransactionSyncAdapter::new(
            Arc::clone(&inner),
            Arc::clone(&store),
            Arc::clone(&metrics),
        );

        let batch_info = TrackedBatchInfo::<TestBI>::try_from_after(After::StartDate(Utc::now()))
            .expect("try_from_after must succeed");

        let result = adapter
            .load_changes(
                "consent-1",
                "account-1",
                "token-xyz",
                LoadingOptions {
                    batch_info,
                    end_timestamp: Utc::now(),
                    worldwide_day: bdp_core::integration::worldwide_day::utc_day_ending_at(
                        Utc::now(),
                    ),
                    settlement_currency: bdp_core::integration::types::Currency::UsDollar,
                    processing_version: ProcessingVersion::default(),
                    bank_identifier: None,
                    referrer: None,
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
        // Build a snapshot with one transaction pre-existing
        let tx = make_tx("tx-removed");
        let mut snapshot: Snapshot = Snapshot::new();
        snapshot.insert(tx.id.clone(), snap_entry(&tx));

        let metrics = Arc::new(Metrics::new());
        // Integration returns no transactions — tx-removed is now gone
        let inner = Arc::new(MockProvider {
            batches: Mutex::new(vec![DataBatch {
                transactions: vec![],
                state: BatchLoadingState::Finished("out-cursor".to_string()),
            }]),
        });
        let store = Arc::new(MemSnapshotStore::with_snapshot(
            "consent-1",
            "account-1",
            NO_CURSOR,
            snapshot,
        ));
        let adapter = TransactionSyncAdapter::new(
            Arc::clone(&inner),
            Arc::clone(&store),
            Arc::clone(&metrics),
        );

        let batch_info = TrackedBatchInfo::<TestBI>::try_from_after(After::StartDate(Utc::now()))
            .expect("try_from_after must succeed");

        let result = adapter
            .load_changes(
                "consent-1",
                "account-1",
                "token-xyz",
                LoadingOptions {
                    batch_info,
                    end_timestamp: Utc::now(),
                    worldwide_day: bdp_core::integration::worldwide_day::utc_day_ending_at(
                        Utc::now(),
                    ),
                    settlement_currency: bdp_core::integration::types::Currency::UsDollar,
                    processing_version: ProcessingVersion::default(),
                    bank_identifier: None,
                    referrer: None,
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

    // ── Immutable deduplication tests ───────────────────────────────────

    /// Immutable (booked) transactions that were already seen in a prior
    /// sync must NOT be re-emitted as `Added` on subsequent syncs.
    ///
    /// Scenario: sync-1 returns tx-A (immutable) + tx-B (mutable).
    /// sync-2 returns the same tx-A (immutable) + tx-B now immutable.
    /// tx-A must not appear as Added in sync-2.
    #[tokio::test]
    async fn test_immutable_tx_not_re_emitted_as_added() {
        // ── Sync 1: initial ─────────────────────────────────────────────
        let provider = Arc::new(MockProvider {
            batches: Mutex::new(vec![
                // sync 1
                DataBatch {
                    transactions: vec![make_immutable_tx("tx-A"), make_tx("tx-B")],
                    state: BatchLoadingState::Finished("cursor-1".to_string()),
                },
                // sync 2
                DataBatch {
                    transactions: vec![make_immutable_tx("tx-A"), make_immutable_tx("tx-B")],
                    state: BatchLoadingState::Finished("cursor-2".to_string()),
                },
            ]),
        });
        let store = Arc::new(MemSnapshotStore::new());
        let metrics = Arc::new(Metrics::new());
        let adapter = TransactionSyncAdapter::new(
            Arc::clone(&provider),
            Arc::clone(&store),
            Arc::clone(&metrics),
        );

        // Sync 1: both tx-A and tx-B are new → Added
        let opts = make_options(make_tracked_info(NO_CURSOR));
        let result = adapter
            .load_changes("c1", "a1", "token", opts)
            .await
            .unwrap();

        assert_eq!(result.changes.len(), 2, "sync-1 should emit 2 Added");
        for change in &result.changes {
            assert!(
                matches!(change, TransactionChange::Added(_)),
                "sync-1: all changes should be Added"
            );
        }

        // Verify snapshot stored under cursor-1 includes BOTH transactions
        let snap = store.get_stored("c1", "a1", "cursor-1").unwrap();
        assert_eq!(snap.len(), 2, "snapshot should contain both tx-A and tx-B");
        assert!(
            !snap.get("tx-A").unwrap().mutable,
            "tx-A should be stored as immutable"
        );
        assert!(
            snap.get("tx-B").unwrap().mutable,
            "tx-B should be stored as mutable"
        );

        // ── Sync 2: resume from cursor-1 ────────────────────────────────
        let mut tracked = make_tracked_info("cursor-1");
        tracked.incoming_cursor = "cursor-1".to_string();
        let opts = make_options(tracked);
        let result = adapter
            .load_changes("c1", "a1", "token", opts)
            .await
            .unwrap();

        // tx-A: in previous snapshot (immutable) → NOT Added again
        // tx-B: was mutable, now immutable with same hash → no change
        assert!(
            result.changes.is_empty(),
            "sync-2 should produce no changes, got: {:?}",
            result
                .changes
                .iter()
                .map(|c| match c {
                    TransactionChange::Added(tx) => format!("Added({})", tx.id),
                    TransactionChange::Modified(tx) => format!("Modified({})", tx.id),
                    TransactionChange::Removed { id, .. } => format!("Removed({})", id),
                })
                .collect::<Vec<_>>()
        );
    }

    /// Immutable transactions that fall out of the query window (not in
    /// the current fetch) must NOT be emitted as `Removed`.
    #[tokio::test]
    async fn test_immutable_tx_not_emitted_as_removed_when_out_of_window() {
        // Previous snapshot has tx-A (immutable) + tx-B (mutable)
        let tx_a = make_immutable_tx("tx-A");
        let tx_b = make_tx("tx-B");
        let mut prev_snap = Snapshot::new();
        prev_snap.insert("tx-A".to_string(), snap_entry(&tx_a));
        prev_snap.insert("tx-B".to_string(), snap_entry(&tx_b));

        let store = Arc::new(MemSnapshotStore::with_snapshot(
            "c1",
            "a1",
            "cursor-prev",
            prev_snap,
        ));

        // Current fetch: only tx-C (new, mutable).
        // tx-A fell out of window (immutable), tx-B disappeared (mutable → removed)
        let provider = Arc::new(MockProvider {
            batches: Mutex::new(vec![DataBatch {
                transactions: vec![make_tx("tx-C")],
                state: BatchLoadingState::Finished("cursor-out".to_string()),
            }]),
        });

        let metrics = Arc::new(Metrics::new());
        let adapter = TransactionSyncAdapter::new(provider, store, metrics);

        let mut tracked = make_tracked_info("cursor-prev");
        tracked.incoming_cursor = "cursor-prev".to_string();
        let opts = make_options(tracked);

        let result = adapter
            .load_changes("c1", "a1", "token", opts)
            .await
            .unwrap();

        let added: Vec<_> = result
            .changes
            .iter()
            .filter_map(|c| match c {
                TransactionChange::Added(tx) => Some(tx.id.as_str()),
                _ => None,
            })
            .collect();
        let removed: Vec<_> = result
            .changes
            .iter()
            .filter_map(|c| match c {
                TransactionChange::Removed { id, .. } => Some(id.as_str()),
                _ => None,
            })
            .collect();

        assert_eq!(added, vec!["tx-C"], "tx-C should be Added");
        assert_eq!(
            removed,
            vec!["tx-B"],
            "only mutable tx-B should be Removed (not immutable tx-A)"
        );
    }

    /// A continued sync with no snapshot is refused before the provider is
    /// asked, instead of diffing against an empty snapshot.
    #[tokio::test]
    async fn test_cursor_without_snapshot_is_refused() {
        let provider = Arc::new(MockProvider {
            batches: Mutex::new(vec![DataBatch {
                transactions: vec![make_tx("tx-1")],
                state: BatchLoadingState::Finished("cursor-out".to_string()),
            }]),
        });
        let store = Arc::new(MemSnapshotStore::new());
        let adapter = TransactionSyncAdapter::new(
            Arc::clone(&provider),
            Arc::clone(&store),
            Arc::new(Metrics::new()),
        );

        let err = adapter
            .load_changes(
                "c1",
                "a1",
                "token",
                make_options(make_tracked_info("never-issued")),
            )
            .await
            .unwrap_err();

        assert!(matches!(err, DomainError::Internal { .. }), "{err:?}");
        assert_eq!(
            provider.batches.lock().unwrap().len(),
            1,
            "provider not asked"
        );
        assert!(store.get_stored("c1", "a1", "cursor-out").is_none());
    }
}
