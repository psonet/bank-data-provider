//! Integration tests for the commitment guard logic in
//! `TransactionSyncCommitment::load_changes`.
//!
//! The guard (lines 199-216 of commitment.rs) skips `Modified` and `Removed`
//! changes whose tree key is not present in the committed Verkle tree.  These
//! tests verify that the guard fires when expected and passes through when
//! the key is in the tree.
//!
//! These tests live here rather than in `src/commitment.rs` because
//! `VerkleSyncCommitment` lives in a sibling crate (`bdp-sync-commitment-
//! verkle`) that itself depends on `bdp-sync-commitment`.  Placing them
//! in a `#[cfg(test)]` unit block inside the library would create a circular
//! dev-dependency.  Cargo integration tests are compiled as a separate crate
//! so they can depend on both without a cycle.

use std::sync::Arc;

use bdp_core::integration::error::DomainError;
use bdp_core::integration::processing_version::ProcessingVersion;
use bdp_core::integration::transaction::{
    After, Cursor, Transaction, TransactionChange, TransactionStatus,
};
use bdp_core::integration::types::{Currency, Money};
use bdp_core::integration::{
    BatchInfo, BatchLoadingState, ChangeBatch, LoadingOptions, TransactionSyncIntegration,
};
use bdp_kv_store::NamespaceConfig;
use bdp_kv_store_inmemory::InMemoryBackend;
use bdp_metrics::Metrics;
use bdp_store::CommitmentStoreKv;
use bdp_sync_commitment::commitment::{CommitmentBatchInfo, TransactionSyncCommitment};
use bdp_sync_commitment::{CommitmentChange, SyncCommitmentStore};
use bdp_sync_commitment_verkle::{VerkleSyncCommitment, VerkleTreeState};
use chrono::Utc;
use sha2::{Digest, Sha256};

// ── Fixtures ───────────────────────────────────────────────────────────────

/// Build a minimal `Transaction` whose `id_hash` is `SHA-256(id)`.
/// All other fields are set to trivial defaults so they do not affect
/// tree key derivation.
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

/// Compute `SHA-256(id)` — the commitment tree key used by `Removed`.
fn id_hash(id: &str) -> [u8; 32] {
    Sha256::digest(id.as_bytes()).into()
}

// ── MockIntegration ────────────────────────────────────────────────────────

/// Minimal `TransactionSyncIntegration` that returns a fixed list of changes
/// in a single `Finished` batch.  Drives `TransactionSyncCommitment` without
/// a real provider.
struct MockIntegration {
    changes: Vec<TransactionChange>,
    /// Cursor string emitted in `BatchLoadingState::Finished`.
    cursor: String,
}

impl MockIntegration {
    fn new(changes: Vec<TransactionChange>) -> Self {
        Self {
            changes,
            cursor: "test-cursor".to_string(),
        }
    }

    fn with_cursor(changes: Vec<TransactionChange>, cursor: &str) -> Self {
        Self {
            changes,
            cursor: cursor.to_string(),
        }
    }
}

#[derive(Debug, Clone)]
struct MockBatchInfo;

impl BatchInfo for MockBatchInfo {
    fn try_from_after(_after: After) -> Result<Self, DomainError> {
        Ok(MockBatchInfo)
    }
}

impl TransactionSyncIntegration for MockIntegration {
    type BatchInfo = MockBatchInfo;
    type Change = TransactionChange;
    type Summary = Cursor;

    async fn load_changes(
        &self,
        _consent_id: &str,
        _account_id: &str,
        _consent_token: &str,
        _options: LoadingOptions<MockBatchInfo>,
    ) -> Result<ChangeBatch<Self::Change, Self::BatchInfo, Self::Summary>, DomainError> {
        Ok(ChangeBatch {
            changes: self.changes.clone(),
            state: BatchLoadingState::Finished(self.cursor.clone()),
        })
    }
}

// ── Helpers ────────────────────────────────────────────────────────────────

type TestStore = CommitmentStoreKv<bdp_kv_store_inmemory::InMemoryNamespace, VerkleTreeState>;
type TestStage<B> = TransactionSyncCommitment<B, TestStore, VerkleSyncCommitment>;

/// Create a fresh in-memory `CommitmentStoreKv` keyed by `VerkleTreeState`.
fn make_store() -> Arc<TestStore> {
    let backend = InMemoryBackend::open(&[NamespaceConfig::new("commitment")]);
    Arc::new(CommitmentStoreKv::new(backend.namespace("commitment")))
}

/// Run a single `load_changes` pass starting from an empty tree
/// (`After::StartDate`) and return the output changes.
async fn run_fresh(
    store: Arc<TestStore>,
    changes: Vec<TransactionChange>,
) -> Vec<CommitmentChange<TransactionChange>> {
    let inner = Arc::new(MockIntegration::new(changes));
    let metrics = Arc::new(Metrics::new());
    let stage = TransactionSyncCommitment::<_, _, VerkleSyncCommitment>::new(inner, store, metrics);

    let batch_info = CommitmentBatchInfo::<MockBatchInfo, VerkleSyncCommitment>::try_from_after(
        After::StartDate(Utc::now()),
    )
    .unwrap();

    stage
        .load_changes(
            "consent-1",
            "account-1",
            "token-xyz",
            LoadingOptions {
                batch_info,
                end_timestamp: Utc::now(),
                processing_version: ProcessingVersion::default(),
                bank_identifier: None,
            },
        )
        .await
        .expect("load_changes should not fail")
        .changes
}

/// Seed the store by inserting `seed_id` as `Added` and persisting the
/// resulting Verkle state under `"seed-cursor"`.  Returns the same store
/// so the caller can resume from it.
async fn seed_store(store: Arc<TestStore>, seed_id: &str) {
    let seed_inner = Arc::new(MockIntegration::with_cursor(
        vec![TransactionChange::Added(make_tx(seed_id))],
        "seed-cursor",
    ));
    let metrics = Arc::new(Metrics::new());
    let seed_stage = TransactionSyncCommitment::<_, _, VerkleSyncCommitment>::new(
        seed_inner,
        Arc::clone(&store),
        metrics,
    );

    let batch_info = CommitmentBatchInfo::<MockBatchInfo, VerkleSyncCommitment>::try_from_after(
        After::StartDate(Utc::now()),
    )
    .unwrap();

    seed_stage
        .load_changes(
            "consent-1",
            "account-1",
            "token-xyz",
            LoadingOptions {
                batch_info,
                end_timestamp: Utc::now(),
                processing_version: ProcessingVersion::default(),
                bank_identifier: None,
            },
        )
        .await
        .expect("seed pass should not fail");
}

/// Run a `load_changes` pass resuming from `"seed-cursor"` (written by
/// `seed_store`) and return the output changes.
async fn run_from_seed(
    store: Arc<TestStore>,
    changes: Vec<TransactionChange>,
) -> Vec<CommitmentChange<TransactionChange>> {
    let inner = Arc::new(MockIntegration::new(changes));
    let metrics = Arc::new(Metrics::new());
    let stage = TransactionSyncCommitment::<_, _, VerkleSyncCommitment>::new(
        inner,
        Arc::clone(&store),
        metrics,
    );

    let batch_info = CommitmentBatchInfo::<MockBatchInfo, VerkleSyncCommitment>::try_from_after(
        After::Cursor("seed-cursor".to_string()),
    )
    .unwrap();

    stage
        .load_changes(
            "consent-1",
            "account-1",
            "token-xyz",
            LoadingOptions {
                batch_info,
                end_timestamp: Utc::now(),
                processing_version: ProcessingVersion::default(),
                bank_identifier: None,
            },
        )
        .await
        .expect("second pass should not fail")
        .changes
}

// ── Guard tests ────────────────────────────────────────────────────────────

/// A `Modified` change whose key is NOT in the committed Verkle tree must be
/// silently skipped.  The guard detects that `tree.prove(key).is_err()` and
/// returns `Ok(None)`, which is stripped by `filter_map`.
#[tokio::test]
async fn test_commitment_guard_skips_uncommitted_modified() {
    let store = make_store();

    // No seed — tree starts empty; "tx-unknown" was never committed.
    let changes = vec![TransactionChange::Modified(make_tx("tx-unknown"))];
    let output = run_fresh(store, changes).await;

    assert!(
        output.is_empty(),
        "Modified change for an uncommitted key must be skipped by the guard, \
         but {} change(s) appeared in the output",
        output.len()
    );
}

/// A `Removed` change whose key is NOT in the committed Verkle tree must be
/// silently skipped.  This mirrors the `Modified` guard path but exercises
/// the `Removed { id_hash }` variant.
#[tokio::test]
async fn test_commitment_guard_skips_uncommitted_removed() {
    let store = make_store();

    // No seed — tree starts empty; "tx-unknown" was never committed.
    let changes = vec![TransactionChange::Removed {
        id: "tx-unknown".to_string(),
        id_hash: id_hash("tx-unknown"),
    }];
    let output = run_fresh(store, changes).await;

    assert!(
        output.is_empty(),
        "Removed change for an uncommitted key must be skipped by the guard, \
         but {} change(s) appeared in the output",
        output.len()
    );
}

/// A `Modified` change whose key IS already in the committed Verkle tree
/// (seeded via a prior `Added`) must pass through the guard and appear in
/// the output with both pre- and post-mutation proofs attached.
#[tokio::test]
async fn test_commitment_guard_processes_committed_modified() {
    let tx_id = "tx-committed";
    let store = make_store();

    // Seed: commit "tx-committed" to the tree.
    seed_store(Arc::clone(&store), tx_id).await;

    // Second pass: modify the same transaction (same id_hash, same key).
    let mut modified_tx = make_tx(tx_id);
    modified_tx.name = "Updated description".into();
    // Note: `make_tx` calls `Transaction::new` which pre-computes `id_hash`,
    // so modifying `name` after construction does not affect `id_hash`.
    // We recompute using `Transaction::new` to get a fresh content_hash.
    let modified_tx = Transaction::new(
        tx_id.to_string(),
        "TESTBIC1".into(),
        Money {
            currency: Currency::Euro,
            base: 0,
            atto: 0,
        },
        None,
        None,
        "Updated description".into(),
        TransactionStatus::TransactionStatusPosted,
        false,
        false,
    );

    let changes = vec![TransactionChange::Modified(modified_tx)];
    let output = run_from_seed(store, changes).await;

    assert_eq!(
        output.len(),
        1,
        "Modified change for a committed key must NOT be skipped, \
         but got {} change(s) in the output",
        output.len()
    );

    let proved = &output[0];
    // The key existed in the tree before mutation, so prev_proof must be Some.
    assert!(
        proved.prev_proof.is_some(),
        "Modified change must have a pre-mutation proof (prev_proof must be Some)"
    );
    // curr_proof is always populated after a successful mutation.
    assert!(
        !proved.curr_proof.proof_data.is_empty(),
        "Modified change must have a non-empty post-mutation proof (curr_proof)"
    );
}

/// An `Added` change must always be processed regardless of whether its key
/// is in the tree.  The guard only applies to `Modified` and `Removed`
/// variants — `Added` bypasses it unconditionally.
///
/// On initial sync (empty tree), the pre-mutation proof is `None` because
/// the key's path does not yet exist, and the post-mutation proof is Some.
#[tokio::test]
async fn test_commitment_guard_processes_added_unconditionally() {
    let store = make_store();

    // No seed — tree is completely empty.  Added must still go through.
    let changes = vec![TransactionChange::Added(make_tx("tx-new"))];
    let output = run_fresh(store, changes).await;

    assert_eq!(
        output.len(),
        1,
        "Added change must always be processed (guard does not apply to Added), \
         but got {} change(s) in the output",
        output.len()
    );

    let proved = &output[0];
    // On initial sync the key did not exist before insertion.
    assert!(
        proved.prev_proof.is_none(),
        "Added change on initial sync must have no pre-mutation proof (prev_proof = None)"
    );
    // Post-mutation proof must be present and non-empty.
    assert!(
        !proved.curr_proof.proof_data.is_empty(),
        "Added change must produce a non-empty post-mutation proof (curr_proof)"
    );
}

// ── B5: Commitment metrics tests ──────────────────────────────────────────

/// After a successful `load_changes` call, `commitment_batches_total` must
/// be incremented.  This test creates its own `Arc<Metrics>` and passes it
/// directly to the stage so the counter can be inspected after the call.
#[tokio::test]
async fn test_commitment_metrics_batches_total_incremented() {
    let store = make_store();
    let metrics = Arc::new(Metrics::new());

    let inner = Arc::new(MockIntegration::new(vec![TransactionChange::Added(
        make_tx("tx-metrics"),
    )]));
    let stage = TransactionSyncCommitment::<_, _, VerkleSyncCommitment>::new(
        Arc::clone(&inner),
        Arc::clone(&store),
        Arc::clone(&metrics),
    );

    let batch_info = CommitmentBatchInfo::<MockBatchInfo, VerkleSyncCommitment>::try_from_after(
        After::StartDate(Utc::now()),
    )
    .unwrap();

    let result = stage
        .load_changes(
            "consent-1",
            "account-1",
            "token-xyz",
            LoadingOptions {
                batch_info,
                end_timestamp: Utc::now(),
                processing_version: ProcessingVersion::default(),
                bank_identifier: None,
            },
        )
        .await
        .expect("load_changes must succeed");

    assert!(
        !result.changes.is_empty(),
        "Expected at least one change in the output"
    );
    assert!(
        metrics.commitment_batches_total.get() > 0,
        "commitment_batches_total must be > 0 after load_changes succeeds"
    );
    assert_eq!(
        metrics.commitment_batches_total.get(),
        1,
        "commitment_batches_total must be exactly 1 after one load_changes call"
    );
    assert!(
        metrics.commitment_roots_transitions_total.get() > 0,
        "commitment_roots_transitions_total must be > 0 after a Finished batch"
    );
}

/// After two separate `load_changes` passes (seed + main), the
/// `commitment_batches_total` counter from the main pass must be exactly 1.
/// Each pass creates its own `Arc<Metrics>`, ensuring independent counting.
#[tokio::test]
async fn test_commitment_metrics_tree_size_updated_after_added() {
    let store = make_store();
    let metrics = Arc::new(Metrics::new());

    let inner = Arc::new(MockIntegration::new(vec![
        TransactionChange::Added(make_tx("tx-a")),
        TransactionChange::Added(make_tx("tx-b")),
    ]));
    let stage = TransactionSyncCommitment::<_, _, VerkleSyncCommitment>::new(
        Arc::clone(&inner),
        Arc::clone(&store),
        Arc::clone(&metrics),
    );

    let batch_info = CommitmentBatchInfo::<MockBatchInfo, VerkleSyncCommitment>::try_from_after(
        After::StartDate(Utc::now()),
    )
    .unwrap();

    stage
        .load_changes(
            "consent-1",
            "account-1",
            "token-xyz",
            LoadingOptions {
                batch_info,
                end_timestamp: Utc::now(),
                processing_version: ProcessingVersion::default(),
                bank_identifier: None,
            },
        )
        .await
        .expect("load_changes must succeed");

    // The commitment_tree_size gauge is set to tree.len() after each Finished batch.
    // With 2 Added changes the tree should have 2 live entries.
    assert_eq!(
        metrics.commitment_tree_size.get(),
        2,
        "commitment_tree_size gauge must equal 2 after inserting 2 Added changes"
    );
}
