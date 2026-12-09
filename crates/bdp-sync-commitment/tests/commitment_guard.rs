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

use ark_ff::{BigInteger, PrimeField};
use bdp_core::integration::error::DomainError;
use bdp_core::integration::processing_version::ProcessingVersion;
use bdp_core::integration::transaction::{
    After, Cursor, Transaction, TransactionChange, TransactionStatus,
};
use bdp_core::integration::types::{Currency, Money};
use bdp_core::integration::{
    BatchInfo, BatchLoadingState, ChangeBatch, LoadingOptions, TransactionSyncIntegration,
};
use bdp_kv_store::{KvStore, NamespaceConfig};
use bdp_kv_store_inmemory::InMemoryBackend;
use bdp_metrics::Metrics;
use bdp_store::{CommitmentStoreKv, SyncHeadStoreKv};
use bdp_sync_commitment::commitment::{CommitmentBatchInfo, TransactionSyncCommitment};
use bdp_sync_commitment::{
    CommitmentChange, CommitmentProof, CommitmentSupport, HeadHandle, SyncCommitment,
    SyncCommitmentState, SyncCommitmentStore, SyncHead, SyncHeadStore,
};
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
type TestHeads = SyncHeadStoreKv<bdp_kv_store_inmemory::InMemoryNamespace>;
type TestStage<B> = TransactionSyncCommitment<B, TestStore, VerkleSyncCommitment, TestHeads>;

/// A fresh in-memory sync head store.
fn make_heads() -> Arc<TestHeads> {
    let backend = InMemoryBackend::open(&[NamespaceConfig::new("sync_heads")]);
    Arc::new(SyncHeadStoreKv::new(backend.namespace("sync_heads")))
}

const LEASE: std::time::Duration = std::time::Duration::from_secs(60);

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
    let stage = TransactionSyncCommitment::<_, _, VerkleSyncCommitment, _>::new(
        inner,
        store,
        make_heads(),
        LEASE,
        metrics,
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
                worldwide_day: bdp_core::integration::worldwide_day::utc_day_ending_at(Utc::now()),
                settlement_currency: bdp_core::integration::types::Currency::UsDollar,
                processing_version: ProcessingVersion::default(),
                bank_identifier: None,
                referrer: None,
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
    let seed_stage = TransactionSyncCommitment::<_, _, VerkleSyncCommitment, _>::new(
        seed_inner,
        Arc::clone(&store),
        make_heads(),
        LEASE,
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
                worldwide_day: bdp_core::integration::worldwide_day::utc_day_ending_at(Utc::now()),
                settlement_currency: bdp_core::integration::types::Currency::UsDollar,
                processing_version: ProcessingVersion::default(),
                bank_identifier: None,
                referrer: None,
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
    let stage = TransactionSyncCommitment::<_, _, VerkleSyncCommitment, _>::new(
        inner,
        Arc::clone(&store),
        make_heads(),
        LEASE,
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
                worldwide_day: bdp_core::integration::worldwide_day::utc_day_ending_at(Utc::now()),
                settlement_currency: bdp_core::integration::types::Currency::UsDollar,
                processing_version: ProcessingVersion::default(),
                bank_identifier: None,
                referrer: None,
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
/// On initial sync (empty tree) the pre-mutation proof is an absence proof
/// under the empty root (RFC-0011), and the post-mutation proof is present.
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
    // On initial sync the key did not exist before insertion: the previous
    // proof opens the empty tree's root to absence.
    let prev = proved
        .prev_proof
        .as_ref()
        .expect("an Added change carries an absence proof under the previous root");
    let empty_root = VerkleSyncCommitment::new().root();
    assert!(VerkleSyncCommitment::verify(
        &empty_root,
        &id_hash("tx-new"),
        None,
        prev
    ));
    assert!(!VerkleSyncCommitment::verify(
        &empty_root,
        &id_hash("tx-new"),
        Some(&<TransactionChange as CommitmentSupport<
            ark_bls12_381::Fr,
        >>::value(&TransactionChange::Added(make_tx(
            "tx-new"
        )))),
        prev
    ));
    // Post-mutation proof must be present and non-empty.
    assert!(
        !proved.curr_proof.proof_data.is_empty(),
        "Added change must produce a non-empty post-mutation proof (curr_proof)"
    );
}

/// A provider that re-delivers an `Added` for a key an earlier sync committed
/// gets it proved as a `Modified`: the key's previous proof is a membership
/// proof of the committed value, which a verifier would reject as absence.
#[tokio::test]
async fn test_added_for_a_committed_key_is_proved_as_modified() {
    let tx_id = "tx-committed";
    let store = make_store();
    seed_store(Arc::clone(&store), tx_id).await;

    let mut redelivered = make_tx(tx_id);
    redelivered.content_hash = [7; 32];
    let output = run_from_seed(store, vec![TransactionChange::Added(redelivered)]).await;

    assert_eq!(output.len(), 1);
    let proved = &output[0];
    assert!(
        matches!(&proved.change, TransactionChange::Modified(tx) if tx.id == tx_id && tx.content_hash == [7; 32]),
        "expected Modified, got {:?}",
        proved.change,
    );

    let seeded = TransactionChange::Added(make_tx(tx_id));
    let seeded_value = <TransactionChange as CommitmentSupport<ark_bls12_381::Fr>>::value(&seeded);
    assert_eq!(
        proved.prev_value,
        Some(seeded_value.into_bigint().to_bytes_le())
    );
    let mut seeded_tree = VerkleSyncCommitment::new();
    seeded_tree.insert_element(&seeded);
    assert!(VerkleSyncCommitment::verify(
        &seeded_tree.root(),
        &id_hash(tx_id),
        Some(&seeded_value),
        proved
            .prev_proof
            .as_ref()
            .expect("a Modified change carries a previous proof"),
    ));
}

/// A re-delivered `Added` followed by a `Removed` of a committed key must
/// remove it: cancelling the pair as for a key added within the sync would
/// leave the key in the tree for good.
#[tokio::test]
async fn test_redelivered_added_then_removed_removes_the_committed_key() {
    let tx_id = "tx-committed";
    let store = make_store();
    seed_store(Arc::clone(&store), tx_id).await;

    let output = run_from_seed(
        Arc::clone(&store),
        vec![
            TransactionChange::Added(make_tx(tx_id)),
            TransactionChange::Removed {
                id: tx_id.to_string(),
                id_hash: id_hash(tx_id),
            },
        ],
    )
    .await;

    assert_eq!(output.len(), 1);
    let proved = &output[0];
    assert!(
        matches!(&proved.change, TransactionChange::Removed { id, .. } if id == tx_id),
        "expected Removed, got {:?}",
        proved.change,
    );
    let seeded = TransactionChange::Added(make_tx(tx_id));
    let seeded_value = <TransactionChange as CommitmentSupport<ark_bls12_381::Fr>>::value(&seeded);
    let mut seeded_tree = VerkleSyncCommitment::new();
    seeded_tree.insert_element(&seeded);
    assert!(VerkleSyncCommitment::verify(
        &seeded_tree.root(),
        &id_hash(tx_id),
        Some(&seeded_value),
        proved
            .prev_proof
            .as_ref()
            .expect("a Removed change carries a previous proof"),
    ));

    let state = store
        .load("consent-1", "account-1", "test-cursor")
        .await
        .expect("state must load")
        .expect("state stored under the sync's cursor");
    let tree = VerkleSyncCommitment::from_state(state).expect("state must decode");
    assert_eq!(SyncCommitment::get(&tree, &id_hash(tx_id)), None);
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
    let stage = TransactionSyncCommitment::<_, _, VerkleSyncCommitment, _>::new(
        Arc::clone(&inner),
        Arc::clone(&store),
        make_heads(),
        LEASE,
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
                worldwide_day: bdp_core::integration::worldwide_day::utc_day_ending_at(Utc::now()),
                settlement_currency: bdp_core::integration::types::Currency::UsDollar,
                processing_version: ProcessingVersion::default(),
                bank_identifier: None,
                referrer: None,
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
    let stage = TransactionSyncCommitment::<_, _, VerkleSyncCommitment, _>::new(
        Arc::clone(&inner),
        Arc::clone(&store),
        make_heads(),
        LEASE,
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
                worldwide_day: bdp_core::integration::worldwide_day::utc_day_ending_at(Utc::now()),
                settlement_currency: bdp_core::integration::types::Currency::UsDollar,
                processing_version: ProcessingVersion::default(),
                bank_identifier: None,
                referrer: None,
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

// ── Proofs against the batch roots (RFC-0003, RFC-0010) ───────────────────

/// An inner integration that answers with several pages.
struct PagedIntegration {
    pages: std::sync::Mutex<std::collections::VecDeque<Vec<TransactionChange>>>,
}

impl TransactionSyncIntegration for PagedIntegration {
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
        let mut pages = self.pages.lock().unwrap();
        let changes = pages.pop_front().expect("a page");
        let state = if pages.is_empty() {
            BatchLoadingState::Finished("final-cursor".to_string())
        } else {
            BatchLoadingState::HasMore(MockBatchInfo)
        };
        Ok(ChangeBatch { changes, state })
    }
}

fn verify_against(
    root: &[u8; 48],
    change: &CommitmentChange<TransactionChange>,
    proof: &CommitmentProof,
) -> bool {
    let value: ark_bls12_381::Fr = change.change.value();
    let value = match &change.change {
        TransactionChange::Removed { .. } => None,
        _ => Some(&value),
    };
    let key = <TransactionChange as CommitmentSupport<ark_bls12_381::Fr>>::key(&change.change);
    VerkleSyncCommitment::verify(root, &key, value, proof)
}

/// Every change of a multi-page sync carries a `curr_proof` that opens the
/// sync's `commitment_root`, and every `prev_proof` opens its
/// `prev_commitment_root`; pages before the last return no changes.
#[tokio::test]
async fn test_proofs_open_the_batch_roots_across_pages() {
    let store = make_store();
    seed_store(Arc::clone(&store), "seeded").await;

    let mut modified = make_tx("seeded");
    modified.content_hash = [0x99; 32];
    let inner = Arc::new(PagedIntegration {
        pages: std::sync::Mutex::new(
            vec![
                vec![
                    TransactionChange::Added(make_tx("a")),
                    TransactionChange::Added(make_tx("b")),
                ],
                vec![
                    TransactionChange::Modified(modified),
                    TransactionChange::Added(make_tx("c")),
                    TransactionChange::Removed {
                        id: "seeded-never".into(),
                        id_hash: id_hash("seeded-never"),
                    },
                ],
            ]
            .into(),
        ),
    });
    let stage = TransactionSyncCommitment::<_, _, VerkleSyncCommitment, _>::new(
        inner,
        Arc::clone(&store),
        make_heads(),
        LEASE,
        Arc::new(Metrics::new()),
    );
    let mut batch_info =
        CommitmentBatchInfo::<MockBatchInfo, VerkleSyncCommitment>::try_from_after(After::Cursor(
            "seed-cursor".to_string(),
        ))
        .unwrap();
    let options = |bi| LoadingOptions {
        batch_info: bi,
        end_timestamp: Utc::now(),
        worldwide_day: bdp_core::integration::worldwide_day::utc_day_ending_at(Utc::now()),
        settlement_currency: bdp_core::integration::types::Currency::UsDollar,
        processing_version: ProcessingVersion::default(),
        bank_identifier: None,
        referrer: None,
    };

    let page1 = stage
        .load_changes("consent-1", "account-1", "t", options(batch_info))
        .await
        .unwrap();
    assert!(
        page1.changes.is_empty(),
        "pages before the last carry no changes"
    );
    batch_info = match page1.state {
        BatchLoadingState::HasMore(bi) => bi,
        BatchLoadingState::Finished(_) => panic!("expected another page"),
    };
    assert_eq!(batch_info.pending.len(), 2);

    let page2 = stage
        .load_changes("consent-1", "account-1", "t", options(batch_info))
        .await
        .unwrap();
    let summary = match page2.state {
        BatchLoadingState::Finished(s) => s,
        BatchLoadingState::HasMore(_) => panic!("expected the last page"),
    };
    // a, b, modified seeded, c; the removal of a never-committed key is dropped.
    assert_eq!(page2.changes.len(), 4);
    assert_eq!(summary.transaction_count, 4);

    for change in &page2.changes {
        assert!(
            verify_against(&summary.commitment_root, change, &change.curr_proof),
            "curr_proof must open commitment_root"
        );
        assert!(
            !verify_against(&summary.prev_commitment_root, change, &change.curr_proof),
            "curr_proof must not open the previous root"
        );
    }
    let seeded = page2
        .changes
        .iter()
        .find(|c| matches!(&c.change, TransactionChange::Modified(_)))
        .unwrap();
    let prev = seeded
        .prev_proof
        .as_ref()
        .expect("a committed key has a previous proof");
    let old_value: ark_bls12_381::Fr =
        CommitmentSupport::value(&TransactionChange::Added(make_tx("seeded")));
    assert!(
        VerkleSyncCommitment::verify(
            &summary.prev_commitment_root,
            &id_hash("seeded"),
            Some(&old_value),
            prev
        ),
        "prev_proof opens prev_commitment_root to the old value"
    );
}

// ── Sync head, lease and sequence (RFC-0012) ──────────────────────────────

/// An inner integration that parks inside `load_changes` until released,
/// so a second sync of the same account can be attempted meanwhile.
struct ParkedIntegration {
    gate: std::sync::Mutex<Option<tokio::sync::oneshot::Receiver<()>>>,
    entered: tokio::sync::Notify,
    fail: bool,
}

impl TransactionSyncIntegration for ParkedIntegration {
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
        self.entered.notify_one();
        let gate = self.gate.lock().unwrap().take();
        if let Some(rx) = gate {
            let _ = rx.await;
        }
        if self.fail {
            return Err(DomainError::ProviderError {
                message: "bank down".into(),
            });
        }
        Ok(ChangeBatch {
            changes: vec![TransactionChange::Added(make_tx("parked"))],
            state: BatchLoadingState::Finished("parked-cursor".to_string()),
        })
    }
}

fn options() -> LoadingOptions<CommitmentBatchInfo<MockBatchInfo, VerkleSyncCommitment>> {
    options_after(After::StartDate(Utc::now()))
}

fn options_after(
    after: After,
) -> LoadingOptions<CommitmentBatchInfo<MockBatchInfo, VerkleSyncCommitment>> {
    LoadingOptions {
        batch_info: CommitmentBatchInfo::try_from_after(after).unwrap(),
        end_timestamp: Utc::now(),
        worldwide_day: bdp_core::integration::worldwide_day::utc_day_ending_at(Utc::now()),
        settlement_currency: bdp_core::integration::types::Currency::UsDollar,
        processing_version: ProcessingVersion::default(),
        bank_identifier: None,
        referrer: None,
    }
}

fn parked_stage(
    heads: Arc<TestHeads>,
    lease: std::time::Duration,
    fail: bool,
) -> (
    Arc<TestStage<ParkedIntegration>>,
    tokio::sync::oneshot::Sender<()>,
) {
    parked_stage_on(make_store(), heads, lease, fail)
}

fn parked_stage_on(
    store: Arc<TestStore>,
    heads: Arc<TestHeads>,
    lease: std::time::Duration,
    fail: bool,
) -> (
    Arc<TestStage<ParkedIntegration>>,
    tokio::sync::oneshot::Sender<()>,
) {
    let (tx, rx) = tokio::sync::oneshot::channel();
    let inner = Arc::new(ParkedIntegration {
        gate: std::sync::Mutex::new(Some(rx)),
        entered: tokio::sync::Notify::new(),
        fail,
    });
    let stage = Arc::new(
        TransactionSyncCommitment::<_, _, VerkleSyncCommitment, _>::new(
            inner,
            store,
            heads,
            lease,
            Arc::new(Metrics::new()),
        ),
    );
    (stage, tx)
}

/// While one sync of an account is running, a second one of the same
/// account is refused with `SyncInProgress`; another account is not.
#[tokio::test]
async fn test_concurrent_sync_of_one_account_is_refused() {
    let heads = make_heads();
    let store = make_store();
    let (stage_a, release_a) =
        parked_stage_on(Arc::clone(&store), Arc::clone(&heads), LEASE, false);
    let a = {
        let stage = Arc::clone(&stage_a);
        tokio::spawn(async move { stage.load_changes("c", "a", "t", options()).await })
    };
    entered(&stage_a).await;

    let (stage_b, _release_b) = parked_stage(Arc::clone(&heads), LEASE, false);
    let err = stage_b
        .load_changes("c", "a", "t", options())
        .await
        .unwrap_err();
    assert!(
        matches!(err, DomainError::SyncInProgress { ref consent_id, ref account_id, retry_after_secs } if consent_id == "c" && account_id == "a" && retry_after_secs > 0),
        "{err:?}"
    );

    // A different account of the same consent proceeds.
    let (stage_c, release_c) = parked_stage(Arc::clone(&heads), LEASE, false);
    let c = tokio::spawn({
        let stage = Arc::clone(&stage_c);
        async move { stage.load_changes("c", "other", "t", options()).await }
    });
    entered(&stage_c).await;
    release_c.send(()).unwrap();
    let c = c.await.unwrap().unwrap();
    assert!(matches!(c.state, BatchLoadingState::Finished(ref s) if s.sequence == 1));

    release_a.send(()).unwrap();
    let a = a.await.unwrap().unwrap();
    let BatchLoadingState::Finished(summary) = a.state else {
        panic!("finished")
    };
    assert_eq!(summary.sequence, 1);

    // After A advanced the head, B's account is free again and follows A.
    let (stage_b2, release_b2) = parked_stage_on(store, Arc::clone(&heads), LEASE, false);
    let b2 = tokio::spawn({
        let stage = Arc::clone(&stage_b2);
        async move {
            stage
                .load_changes(
                    "c",
                    "a",
                    "t",
                    options_after(After::Cursor("parked-cursor".into())),
                )
                .await
        }
    });
    entered(&stage_b2).await;
    release_b2.send(()).unwrap();
    let b2 = b2.await.unwrap().unwrap();
    let BatchLoadingState::Finished(s2) = b2.state else {
        panic!("finished")
    };
    assert_eq!(s2.sequence, 2);
}

// ── Lease renewal across pages (RFC-0012, #118 F4) ────────────────────────

/// An inner integration whose first page takes real wall-clock time before
/// returning `HasMore`, so a test can sleep an additional "gap" afterwards
/// and still land inside the renewed lease window rather than the
/// original, now-expired one.
struct SlowFirstPageIntegration {
    first_page_delay: std::time::Duration,
    called: std::sync::atomic::AtomicBool,
}

impl SlowFirstPageIntegration {
    fn new(first_page_delay: std::time::Duration) -> Self {
        Self {
            first_page_delay,
            called: std::sync::atomic::AtomicBool::new(false),
        }
    }
}

impl TransactionSyncIntegration for SlowFirstPageIntegration {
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
        let is_first_page = !self.called.swap(true, std::sync::atomic::Ordering::SeqCst);
        if is_first_page {
            tokio::time::sleep(self.first_page_delay).await;
            Ok(ChangeBatch {
                changes: vec![TransactionChange::Added(make_tx("page1-tx"))],
                state: BatchLoadingState::HasMore(MockBatchInfo),
            })
        } else {
            Ok(ChangeBatch {
                changes: vec![TransactionChange::Added(make_tx("page2-tx"))],
                state: BatchLoadingState::Finished("final-cursor".to_string()),
            })
        }
    }
}

/// A two-page batch whose first page takes longer than the lease, and whose
/// gap before the second page also outlasts the *original* lease window,
/// must still let the second page's `advance` succeed: the `HasMore` branch
/// renews the lease right before handing the page back, so the elapsed
/// budget resets from the end of page one rather than the original
/// `acquire`. Without that renewal call, the lease taken at `acquire` would
/// already be expired by the time page two runs, and a concurrent sync of
/// the same account attempted during the gap would be free to take over.
#[tokio::test]
async fn test_lease_is_renewed_between_pages_and_the_second_page_still_advances() {
    let heads = make_heads();
    // Bigger than `first_page_delay` and the inter-page `gap` alone, but
    // smaller than either combined with the other — so a lease anchored at
    // `acquire` is provably expired by the time the gap ends, while a
    // lease renewed at the end of page one is not.
    let lease = std::time::Duration::from_secs(3);
    let first_page_delay = std::time::Duration::from_secs(4);
    let gap = std::time::Duration::from_secs(1);

    let inner = Arc::new(SlowFirstPageIntegration::new(first_page_delay));
    let stage = Arc::new(
        TransactionSyncCommitment::<_, _, VerkleSyncCommitment, _>::new(
            inner,
            make_store(),
            Arc::clone(&heads),
            lease,
            Arc::new(Metrics::new()),
        ),
    );

    // Page one: acquires the lease, sleeps past its own lease window, then
    // (if the fix is present) renews the lease right before returning.
    let page1 = stage
        .load_changes("c", "a", "t", options())
        .await
        .expect("page one must succeed");
    let batch_info = match page1.state {
        BatchLoadingState::HasMore(bi) => bi,
        BatchLoadingState::Finished(_) => panic!("expected a second page"),
    };

    // The gap before page two: added to `first_page_delay`, this already
    // exceeds `lease` on its own, so an un-renewed lease is unambiguously
    // expired here.
    tokio::time::sleep(gap).await;

    // A concurrent sync of the same account, attempted inside the gap, must
    // still be refused: the renewed lease is still held.
    let (other, _release_other) = parked_stage(Arc::clone(&heads), lease, false);
    let err = other
        .load_changes("c", "a", "t", options())
        .await
        .unwrap_err();
    assert!(
        matches!(err, DomainError::SyncInProgress { .. }),
        "a concurrent sync must be refused while the renewed lease is held, got {err:?}"
    );

    // Page two's `advance` still succeeds under the renewed lease.
    let options_for_page2 = LoadingOptions {
        batch_info,
        end_timestamp: Utc::now(),
        worldwide_day: bdp_core::integration::worldwide_day::utc_day_ending_at(Utc::now()),
        settlement_currency: bdp_core::integration::types::Currency::UsDollar,
        processing_version: ProcessingVersion::default(),
        bank_identifier: None,
        referrer: None,
    };
    let page2 = stage
        .load_changes("c", "a", "t", options_for_page2)
        .await
        .expect("page two must advance under the renewed lease");
    assert!(
        matches!(page2.state, BatchLoadingState::Finished(ref s) if s.sequence == 1),
        "{:?}",
        page2.state
    );
}

/// Wait until the inner integration has been entered (the lease is held).
async fn entered(stage: &TestStage<ParkedIntegration>) {
    stage.inner_ref().entered.notified().await;
}

/// An expired lease is taken over, and the crashed holder's late advance
/// is refused rather than overwriting the newer head.
#[tokio::test]
async fn test_expired_lease_is_taken_over_and_late_advance_fails() {
    let heads = make_heads();
    let no_lease = std::time::Duration::from_secs(0);
    let (stale, release_stale) = parked_stage(Arc::clone(&heads), no_lease, false);
    let stale_task = tokio::spawn({
        let stage = Arc::clone(&stale);
        async move { stage.load_changes("c", "a", "t", options()).await }
    });
    entered(&stale).await;

    let (fresh, release_fresh) = parked_stage(Arc::clone(&heads), LEASE, false);
    let fresh_task = tokio::spawn({
        let stage = Arc::clone(&fresh);
        async move { stage.load_changes("c", "a", "t", options()).await }
    });
    entered(&fresh).await;
    release_fresh.send(()).unwrap();
    let fresh_out = fresh_task.await.unwrap().unwrap();
    assert!(matches!(fresh_out.state, BatchLoadingState::Finished(ref s) if s.sequence == 1));

    release_stale.send(()).unwrap();
    let err = stale_task.await.unwrap().unwrap_err();
    assert!(
        matches!(err, DomainError::TemporarilyUnavailable { .. }),
        "{err:?}"
    );
}

/// A failed sync releases the lease immediately.
#[tokio::test]
async fn test_failed_sync_releases_the_lease() {
    let heads = make_heads();
    let (failing, release) = parked_stage(Arc::clone(&heads), LEASE, true);
    release.send(()).unwrap();
    let err = failing
        .load_changes("c", "a", "t", options())
        .await
        .unwrap_err();
    assert!(matches!(err, DomainError::ProviderError { .. }));

    let (next, release_next) = parked_stage(Arc::clone(&heads), LEASE, false);
    release_next.send(()).unwrap();
    let out = next.load_changes("c", "a", "t", options()).await.unwrap();
    assert!(matches!(out.state, BatchLoadingState::Finished(ref s) if s.sequence == 1));
}

/// A head rolled back beneath the mark this process advanced it to is
/// refused: the store went backwards under a running enclave.
#[tokio::test]
async fn test_regressed_head_is_refused() {
    let backend = InMemoryBackend::open(&[NamespaceConfig::new("sync_heads")]);
    let heads = Arc::new(SyncHeadStoreKv::new(backend.namespace("sync_heads")));
    let (stage, release) = parked_stage(Arc::clone(&heads), LEASE, false);
    release.send(()).unwrap();
    let out = stage.load_changes("c", "a", "t", options()).await.unwrap();
    assert!(matches!(out.state, BatchLoadingState::Finished(ref s) if s.sequence == 1));

    // The operator restores yesterday's database.
    backend
        .namespace("sync_heads")
        .delete(b"c:a")
        .await
        .unwrap();

    let (tx, rx) = tokio::sync::oneshot::channel();
    tx.send(()).unwrap();
    *stage.inner_ref().gate.lock().unwrap() = Some(rx);
    let err = stage
        .load_changes("c", "a", "t", options())
        .await
        .unwrap_err();
    assert!(
        matches!(
            err,
            DomainError::StateRegressed {
                expected: 1,
                actual: 0,
                ..
            }
        ),
        "{err:?}"
    );
    // Nothing is left leased behind the refusal.
    let (other, release_other) = parked_stage(Arc::clone(&heads), LEASE, false);
    release_other.send(()).unwrap();
    other.load_changes("c", "a", "t", options()).await.unwrap();
}

/// A transaction reported on two pages (overlapping pagination, or an edit
/// mid-sync) yields one change carrying the last report, and its
/// `curr_proof` opens the final root to that content — not two changes of
/// which the first can never verify.
#[tokio::test]
async fn test_a_key_reported_on_two_pages_is_proved_once_with_the_last_content() {
    let store = make_store();

    let mut first = make_tx("dup");
    first.content_hash = [0x11; 32];
    let mut second = make_tx("dup");
    second.content_hash = [0x22; 32];
    let inner = Arc::new(PagedIntegration {
        pages: std::sync::Mutex::new(
            vec![
                vec![
                    TransactionChange::Added(first),
                    TransactionChange::Added(make_tx("other")),
                ],
                vec![TransactionChange::Added(second.clone())],
            ]
            .into(),
        ),
    });
    let stage = TransactionSyncCommitment::<_, _, VerkleSyncCommitment, _>::new(
        inner,
        Arc::clone(&store),
        make_heads(),
        LEASE,
        Arc::new(Metrics::new()),
    );
    let options = |bi| LoadingOptions {
        batch_info: bi,
        end_timestamp: Utc::now(),
        worldwide_day: bdp_core::integration::worldwide_day::utc_day_ending_at(Utc::now()),
        settlement_currency: bdp_core::integration::types::Currency::UsDollar,
        processing_version: ProcessingVersion::default(),
        bank_identifier: None,
        referrer: None,
    };
    let batch_info = CommitmentBatchInfo::<MockBatchInfo, VerkleSyncCommitment>::try_from_after(
        After::StartDate(Utc::now()),
    )
    .unwrap();
    let page1 = stage
        .load_changes("consent-1", "account-1", "t", options(batch_info))
        .await
        .unwrap();
    let batch_info = match page1.state {
        BatchLoadingState::HasMore(bi) => bi,
        BatchLoadingState::Finished(_) => panic!("expected another page"),
    };
    let page2 = stage
        .load_changes("consent-1", "account-1", "t", options(batch_info))
        .await
        .unwrap();
    let summary = match page2.state {
        BatchLoadingState::Finished(s) => s,
        BatchLoadingState::HasMore(_) => panic!("expected the last page"),
    };

    assert_eq!(page2.changes.len(), 2, "dup and other, once each");
    let dup = page2
        .changes
        .iter()
        .find(|c| matches!(&c.change, TransactionChange::Added(t) if t.id == "dup"))
        .expect("the duplicated key");
    assert!(
        matches!(&dup.change, TransactionChange::Added(t) if t.content_hash == second.content_hash),
        "the last report wins"
    );
    for change in &page2.changes {
        assert!(
            verify_against(&summary.commitment_root, change, &change.curr_proof),
            "curr_proof must open commitment_root"
        );
    }
}

// ── Missing or mismatched tree state ──────────────────────────────────────

/// The head as the next sync would find it; taking the lease also shows the
/// failed sync gave it back.
async fn head_sequence(heads: &TestHeads) -> u64 {
    heads
        .acquire("c", "a", [0xee; 16], Utc::now().timestamp(), 1)
        .await
        .expect("the lease was released")
        .head
        .sequence
}

/// A cursor nothing was stored for (expired, or never issued) is refused
/// before the provider is asked, instead of restarting from an empty tree.
#[tokio::test]
async fn test_a_cursor_without_tree_state_is_refused() {
    let heads = make_heads();
    let (stage, release) = parked_stage(Arc::clone(&heads), LEASE, false);
    release.send(()).unwrap();
    let err = stage
        .load_changes(
            "c",
            "a",
            "t",
            options_after(After::Cursor("never-issued".into())),
        )
        .await
        .unwrap_err();
    assert!(
        matches!(err, DomainError::CursorStateNotHeld { .. }),
        "{err:?}"
    );
    assert!(
        stage.inner_ref().gate.lock().unwrap().is_some(),
        "the provider must not be asked"
    );
    assert_eq!(head_sequence(&heads).await, 0);
}

/// One sync of `changes` from `after`, ending at `cursor`, over shared stores.
async fn sync_from(
    store: &Arc<TestStore>,
    heads: &Arc<TestHeads>,
    after: After,
    changes: Vec<TransactionChange>,
    cursor: &str,
) -> bdp_sync_commitment::BatchCommitment<<VerkleSyncCommitment as SyncCommitment>::Commitment> {
    let stage = TransactionSyncCommitment::<_, _, VerkleSyncCommitment, _>::new(
        Arc::new(MockIntegration::with_cursor(changes, cursor)),
        Arc::clone(store),
        Arc::clone(heads),
        LEASE,
        Arc::new(Metrics::new()),
    );
    let out = stage
        .load_changes("c", "a", "t", options_after(after))
        .await
        .unwrap();
    let BatchLoadingState::Finished(summary) = out.state else {
        panic!("finished")
    };
    summary
}

fn added(id: &str) -> Vec<TransactionChange> {
    vec![TransactionChange::Added(make_tx(id))]
}

/// A client that lost the last response continues from the cursor before
/// it: the commitment takes the next sequence and names the root it forked
/// from.
#[tokio::test]
async fn test_continuing_from_an_older_cursor_is_accepted() {
    let (store, heads) = (make_store(), make_heads());
    let first = After::StartDate(Utc::now());
    let s1 = sync_from(&store, &heads, first, added("one"), "cursor-1").await;
    let after_1 = || After::Cursor("cursor-1".into());
    let s2 = sync_from(&store, &heads, after_1(), added("two"), "cursor-2").await;
    assert_eq!((s1.sequence, s2.sequence), (1, 2));

    let s3 = sync_from(&store, &heads, after_1(), added("three"), "cursor-3").await;
    assert_eq!(s3.sequence, 3);
    assert_eq!(
        s3.prev_commitment_root.as_ref(),
        s1.commitment_root.as_ref()
    );
}

/// A retried day on a time-windowed provider ends on the cursor the head
/// already names; data that changed in between gives it another root.
#[tokio::test]
async fn test_a_retry_ending_on_the_head_cursor_under_another_root_is_accepted() {
    let (store, heads) = (make_store(), make_heads());
    let first = After::StartDate(Utc::now());
    let s1 = sync_from(&store, &heads, first, added("one"), "cursor-1").await;
    let after_1 = || After::Cursor("cursor-1".into());
    let s2 = sync_from(&store, &heads, after_1(), added("two"), "cursor-2").await;

    let retry = sync_from(&store, &heads, after_1(), added("late"), "cursor-2").await;
    assert_eq!(retry.sequence, 3);
    assert_eq!(
        retry.prev_commitment_root.as_ref(),
        s1.commitment_root.as_ref()
    );
    assert_ne!(retry.commitment_root.as_ref(), s2.commitment_root.as_ref());

    let after_2 = After::Cursor("cursor-2".into());
    let next = sync_from(&store, &heads, after_2, added("three"), "cursor-3").await;
    assert_eq!(next.sequence, 4);
    assert_eq!(
        next.prev_commitment_root.as_ref(),
        retry.commitment_root.as_ref()
    );
}

/// A client that lost the response to its first sync has no cursor; its
/// start date is accepted on an account with history and begins from the
/// empty root under the next sequence.
#[tokio::test]
async fn test_a_start_date_on_an_account_with_commitments_is_accepted() {
    let (store, heads) = (make_store(), make_heads());
    let start = || After::StartDate(Utc::now());
    let s1 = sync_from(&store, &heads, start(), added("one"), "cursor-1").await;
    assert_eq!(s1.sequence, 1);

    let s2 = sync_from(&store, &heads, start(), added("one"), "cursor-2").await;
    assert_eq!(s2.sequence, 2);
    assert_eq!(
        s2.prev_commitment_root.as_ref(),
        VerkleSyncCommitment::new().root().as_ref()
    );
}

/// A store whose writes fail.
struct FailingWrites(Arc<TestStore>);

impl SyncCommitmentStore<VerkleTreeState> for FailingWrites {
    async fn load(
        &self,
        consent_id: &str,
        account_id: &str,
        cursor: &str,
    ) -> Result<Option<VerkleTreeState>, DomainError> {
        self.0.load(consent_id, account_id, cursor).await
    }

    async fn store(
        &self,
        _consent_id: &str,
        _account_id: &str,
        _cursor: &str,
        _state: &VerkleTreeState,
    ) -> Result<(), DomainError> {
        Err(DomainError::Internal {
            message: "the write failed".into(),
        })
    }

    async fn version(
        &self,
        consent_id: &str,
        account_id: &str,
        cursor: &str,
    ) -> Result<Option<u64>, DomainError> {
        self.0.version(consent_id, account_id, cursor).await
    }

    async fn store_if_version(
        &self,
        _consent_id: &str,
        _account_id: &str,
        _cursor: &str,
        _state: &VerkleTreeState,
        _expected: Option<u64>,
    ) -> Result<bool, DomainError> {
        Err(DomainError::Internal {
            message: "the write failed".into(),
        })
    }
}

/// A store where a stale write lands right after the cursor's version is
/// first read, as from a sync that lost the lease with its write in flight.
struct StaleWriteLands(Arc<TestStore>, std::sync::Mutex<Option<VerkleTreeState>>);

impl SyncCommitmentStore<VerkleTreeState> for StaleWriteLands {
    async fn load(
        &self,
        consent_id: &str,
        account_id: &str,
        cursor: &str,
    ) -> Result<Option<VerkleTreeState>, DomainError> {
        self.0.load(consent_id, account_id, cursor).await
    }

    async fn store(
        &self,
        consent_id: &str,
        account_id: &str,
        cursor: &str,
        state: &VerkleTreeState,
    ) -> Result<(), DomainError> {
        self.0.store(consent_id, account_id, cursor, state).await
    }

    async fn version(
        &self,
        consent_id: &str,
        account_id: &str,
        cursor: &str,
    ) -> Result<Option<u64>, DomainError> {
        let version = self.0.version(consent_id, account_id, cursor).await?;
        let stale = self.1.lock().unwrap().take();
        if let Some(stale) = stale {
            self.0.store(consent_id, account_id, cursor, &stale).await?;
        }
        Ok(version)
    }

    async fn store_if_version(
        &self,
        consent_id: &str,
        account_id: &str,
        cursor: &str,
        state: &VerkleTreeState,
        expected: Option<u64>,
    ) -> Result<bool, DomainError> {
        self.0
            .store_if_version(consent_id, account_id, cursor, state, expected)
            .await
    }
}

/// The lease holder writes over a stale state write that landed first, so
/// the cursor holds the state its head names.
#[tokio::test]
async fn test_the_lease_holder_writes_over_a_stale_state_write() {
    let (store, heads) = (make_store(), make_heads());
    let mut stale = VerkleSyncCommitment::new();
    stale.insert_element(&TransactionChange::Added(make_tx("stale")));
    let holder = TransactionSyncCommitment::<_, _, VerkleSyncCommitment, _>::new(
        Arc::new(MockIntegration::with_cursor(added("held"), "cursor-1")),
        Arc::new(StaleWriteLands(
            Arc::clone(&store),
            std::sync::Mutex::new(Some(stale.to_state())),
        )),
        Arc::clone(&heads),
        LEASE,
        Arc::new(Metrics::new()),
    );

    let out = holder.load_changes("c", "a", "t", options()).await.unwrap();

    let BatchLoadingState::Finished(summary) = out.state else {
        panic!("finished")
    };
    assert_eq!(summary.sequence, 1);
    assert_eq!(
        stored_root(&store, "cursor-1").await,
        summary.commitment_root.as_ref()
    );
}

/// The root of the tree state stored under `cursor`.
async fn stored_root(store: &TestStore, cursor: &str) -> Vec<u8> {
    let state = store
        .load("c", "a", cursor)
        .await
        .unwrap()
        .expect("state under the cursor");
    VerkleSyncCommitment::from_state(state)
        .unwrap()
        .root()
        .as_ref()
        .to_vec()
}

/// A store that parks a conditional state write until released, after its
/// version read and lease re-check.
struct ParkedWrite {
    inner: Arc<TestStore>,
    gate: std::sync::Mutex<Option<tokio::sync::oneshot::Receiver<()>>>,
    entered: tokio::sync::Notify,
}

impl SyncCommitmentStore<VerkleTreeState> for ParkedWrite {
    async fn load(
        &self,
        consent_id: &str,
        account_id: &str,
        cursor: &str,
    ) -> Result<Option<VerkleTreeState>, DomainError> {
        self.inner.load(consent_id, account_id, cursor).await
    }

    async fn store(
        &self,
        consent_id: &str,
        account_id: &str,
        cursor: &str,
        state: &VerkleTreeState,
    ) -> Result<(), DomainError> {
        self.inner
            .store(consent_id, account_id, cursor, state)
            .await
    }

    async fn version(
        &self,
        consent_id: &str,
        account_id: &str,
        cursor: &str,
    ) -> Result<Option<u64>, DomainError> {
        self.inner.version(consent_id, account_id, cursor).await
    }

    async fn store_if_version(
        &self,
        consent_id: &str,
        account_id: &str,
        cursor: &str,
        state: &VerkleTreeState,
        expected: Option<u64>,
    ) -> Result<bool, DomainError> {
        self.entered.notify_one();
        let gate = self.gate.lock().unwrap().take();
        if let Some(released) = gate {
            let _ = released.await;
        }
        self.inner
            .store_if_version(consent_id, account_id, cursor, state, expected)
            .await
    }
}

/// A sync whose lease is taken over between its lease re-check and its state
/// write is refused the write: the state of the sync that took over stays.
#[tokio::test]
async fn test_a_state_write_landing_after_a_takeover_is_refused() {
    let (store, heads) = (make_store(), make_heads());
    let (release_stale, gate) = tokio::sync::oneshot::channel();
    let parked = Arc::new(ParkedWrite {
        inner: Arc::clone(&store),
        gate: std::sync::Mutex::new(Some(gate)),
        entered: tokio::sync::Notify::new(),
    });
    let stale = TransactionSyncCommitment::<_, _, VerkleSyncCommitment, _>::new(
        Arc::new(MockIntegration::with_cursor(added("stale"), "cursor-1")),
        Arc::clone(&parked),
        Arc::clone(&heads),
        std::time::Duration::from_secs(0),
        Arc::new(Metrics::new()),
    );
    let stale_task =
        tokio::spawn(async move { stale.load_changes("c", "a", "t", options()).await });
    parked.entered.notified().await;

    let start = After::StartDate(Utc::now());
    let fresh = sync_from(&store, &heads, start, added("fresh"), "cursor-1").await;
    assert_eq!(fresh.sequence, 1);

    release_stale.send(()).unwrap();
    let err = stale_task.await.unwrap().unwrap_err();
    assert!(
        matches!(err, DomainError::TemporarilyUnavailable { .. }),
        "{err:?}"
    );
    assert_eq!(
        stored_root(&store, "cursor-1").await,
        fresh.commitment_root.as_ref()
    );
    assert_eq!(head_sequence(&heads).await, 1);
}

/// A failed state write leaves the head where it was, so the cursor the head
/// names keeps its state and the next sync continues from it.
#[tokio::test]
async fn test_a_failed_state_write_does_not_advance_the_head() {
    let (store, heads) = (make_store(), make_heads());
    let start = After::StartDate(Utc::now());
    let s1 = sync_from(&store, &heads, start, added("one"), "cursor-1").await;
    assert_eq!(s1.sequence, 1);

    let failing = TransactionSyncCommitment::<_, _, VerkleSyncCommitment, _>::new(
        Arc::new(MockIntegration::with_cursor(added("two"), "cursor-2")),
        Arc::new(FailingWrites(Arc::clone(&store))),
        Arc::clone(&heads),
        LEASE,
        Arc::new(Metrics::new()),
    );
    let err = failing
        .load_changes(
            "c",
            "a",
            "t",
            options_after(After::Cursor("cursor-1".into())),
        )
        .await
        .unwrap_err();
    assert!(matches!(err, DomainError::Internal { .. }), "{err:?}");

    let after_1 = After::Cursor("cursor-1".into());
    let s2 = sync_from(&store, &heads, after_1, added("two"), "cursor-2").await;
    assert_eq!(s2.sequence, 2);
}

/// Tree state under the head's own cursor that does not open to the head's
/// root is refused rather than extended.
#[tokio::test]
async fn test_tree_state_not_matching_the_head_root_is_refused() {
    let heads = make_heads();
    let store = make_store();
    let (first, release) = parked_stage_on(Arc::clone(&store), Arc::clone(&heads), LEASE, false);
    release.send(()).unwrap();
    first.load_changes("c", "a", "t", options()).await.unwrap();

    let mut other = VerkleSyncCommitment::new();
    other.insert_element(&TransactionChange::Added(make_tx("not-committed")));
    store
        .store("c", "a", "parked-cursor", &other.to_state())
        .await
        .unwrap();

    let (next, release) = parked_stage_on(store, Arc::clone(&heads), LEASE, false);
    release.send(()).unwrap();
    let err = next
        .load_changes(
            "c",
            "a",
            "t",
            options_after(After::Cursor("parked-cursor".into())),
        )
        .await
        .unwrap_err();
    assert!(matches!(err, DomainError::InvalidCursor { .. }), "{err:?}");
    assert_eq!(head_sequence(&heads).await, 1);
}

/// An `Added` for a key the committed tree already holds is proved as a
/// `Modified` against the held value, or dropped when the value is the
/// same: an `Added` would carry a membership proof where verifiers expect
/// an absence proof.
#[tokio::test]
async fn test_an_added_for_a_committed_key_becomes_modified_or_is_dropped() {
    let store = make_store();
    seed_store(Arc::clone(&store), "seeded").await;

    let unchanged = run_from_seed(
        Arc::clone(&store),
        vec![TransactionChange::Added(make_tx("seeded"))],
    )
    .await;
    assert!(unchanged.is_empty(), "{} change(s)", unchanged.len());

    let mut edited = make_tx("seeded");
    edited.content_hash = [0x77; 32];
    let output = run_from_seed(store, vec![TransactionChange::Added(edited)]).await;
    assert_eq!(output.len(), 1);
    assert!(
        matches!(&output[0].change, TransactionChange::Modified(t) if t.content_hash == [0x77; 32])
    );
    let held: ark_bls12_381::Fr =
        CommitmentSupport::value(&TransactionChange::Added(make_tx("seeded")));
    assert_eq!(
        output[0].prev_value,
        Some(ark_ff::BigInteger::to_bytes_le(
            &ark_ff::PrimeField::into_bigint(held)
        ))
    );
    let prev_proof = output[0]
        .prev_proof
        .as_ref()
        .expect("a committed key has a previous proof");
    assert!(
        VerkleSyncCommitment::verify(
            &seeded_root("seeded"),
            &id_hash("seeded"),
            Some(&held),
            prev_proof
        ),
        "prev_proof opens the previous root to the held value"
    );
}

/// The root `seed_store(.., id)` leaves the tree at.
fn seeded_root(id: &str) -> <VerkleSyncCommitment as SyncCommitment>::Commitment {
    let mut tree = VerkleSyncCommitment::new();
    tree.insert_element(&TransactionChange::Added(make_tx(id)));
    tree.root()
}

/// A key re-reported as `Added` and then removed in one sync is removed from
/// the tree that holds it; for a key the tree lacks, the removal is dropped.
#[tokio::test]
async fn test_an_added_then_removed_key_is_removed_when_committed() {
    let store = make_store();
    seed_store(Arc::clone(&store), "seeded").await;

    let output = run_from_seed(
        store,
        vec![
            TransactionChange::Added(make_tx("seeded")),
            TransactionChange::Removed {
                id: "seeded".into(),
                id_hash: id_hash("seeded"),
            },
            TransactionChange::Added(make_tx("transient")),
            TransactionChange::Removed {
                id: "transient".into(),
                id_hash: id_hash("transient"),
            },
        ],
    )
    .await;
    assert_eq!(output.len(), 1);
    assert!(matches!(&output[0].change, TransactionChange::Removed { id, .. } if id == "seeded"));
}

/// A key added, removed and added again in one sync is proved as an `Added`
/// when the tree lacks it and as a `Modified` when the tree holds it.
#[tokio::test]
async fn test_a_key_added_again_after_a_removal_is_proved_by_what_the_tree_holds() {
    let added_again = |id: &str| {
        let mut again = make_tx(id);
        again.content_hash = [0x77; 32];
        vec![
            TransactionChange::Added(make_tx(id)),
            TransactionChange::Removed {
                id: id.into(),
                id_hash: id_hash(id),
            },
            TransactionChange::Added(again),
        ]
    };
    let store = make_store();
    seed_store(Arc::clone(&store), "seeded").await;

    let output = run_from_seed(
        store,
        [added_again("seeded"), added_again("fresh")].concat(),
    )
    .await;

    assert_eq!(output.len(), 2);
    assert!(
        matches!(&output[0].change, TransactionChange::Modified(t) if t.id == "seeded" && t.content_hash == [0x77; 32])
    );
    assert!(
        matches!(&output[1].change, TransactionChange::Added(t) if t.id == "fresh" && t.content_hash == [0x77; 32])
    );
}

/// A store that counts lease renewals.
struct CountingHeads {
    inner: Arc<TestHeads>,
    renewals: std::sync::atomic::AtomicUsize,
}

impl SyncHeadStore for CountingHeads {
    async fn acquire(
        &self,
        consent_id: &str,
        account_id: &str,
        holder: [u8; 16],
        now: i64,
        lease_secs: i64,
    ) -> Result<HeadHandle, DomainError> {
        self.inner
            .acquire(consent_id, account_id, holder, now, lease_secs)
            .await
    }

    async fn advance(
        &self,
        consent_id: &str,
        account_id: &str,
        handle: &HeadHandle,
        head: SyncHead,
    ) -> Result<(), DomainError> {
        self.inner
            .advance(consent_id, account_id, handle, head)
            .await
    }

    async fn renew(
        &self,
        consent_id: &str,
        account_id: &str,
        handle: &mut HeadHandle,
        now: i64,
        lease_secs: i64,
    ) -> Result<(), DomainError> {
        self.renewals
            .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        self.inner
            .renew(consent_id, account_id, handle, now, lease_secs)
            .await
    }

    async fn release(
        &self,
        consent_id: &str,
        account_id: &str,
        handle: &HeadHandle,
    ) -> Result<(), DomainError> {
        self.inner.release(consent_id, account_id, handle).await
    }
}

/// The lease is renewed after every page's fetch, the last one included, so
/// proving a whole sync starts on a full lease.
#[tokio::test]
async fn test_the_lease_is_renewed_before_proving_a_single_page_sync() {
    let heads = Arc::new(CountingHeads {
        inner: make_heads(),
        renewals: std::sync::atomic::AtomicUsize::new(0),
    });
    let stage = TransactionSyncCommitment::<_, _, VerkleSyncCommitment, _>::new(
        Arc::new(MockIntegration::new(vec![TransactionChange::Added(
            make_tx("only"),
        )])),
        make_store(),
        Arc::clone(&heads),
        LEASE,
        Arc::new(Metrics::new()),
    );
    let out = stage.load_changes("c", "a", "t", options()).await.unwrap();
    assert!(matches!(out.state, BatchLoadingState::Finished(ref s) if s.sequence == 1));
    // Once before proving, once right before the state is stored.
    assert_eq!(heads.renewals.load(std::sync::atomic::Ordering::SeqCst), 2);
}
