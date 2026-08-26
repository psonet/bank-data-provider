//! End-to-end stage behaviour against a stand-in fingerprint service.
//!
//! The unit tests in `stage.rs` cover the paths that need no service at all —
//! eligibility filtering, context derivation, failure handling. These cover what only a
//! responding service can show: that a page maps onto the wire the way the
//! deduplication network expects, and that a record another SRA already claimed
//! reaches the consumer with no fingerprint on it.

use std::collections::VecDeque;
use std::sync::{Arc, Mutex};

use bdp_fingerprint::net::pso::transaction_fingerprinting::common::v1::Money as WireMoney;
use bdp_fingerprint::net::pso::transaction_fingerprinting::fingerprint::v2::{
    compute_batch_fingerprint_response::ItemFingerprint, ComputeBatchFingerprintRequest,
    ComputeBatchFingerprintResponse, DedupStatus, Direction, Fingerprint, FingerprintService,
    FingerprintServiceServer, GetSealedBatchRequest, GetSealedBatchResponse, SealBatchRequest,
    SealBatchResponse,
};
use bdp_fingerprint::{FingerprintClient, FingerprintConfig, RecordFingerprint, Window};
use bdp_integration::error::DomainError;
use bdp_integration::transaction::{After, Transaction, TransactionChange, TransactionStatus};
use bdp_integration::types::{Currency, Money};
use bdp_integration::{
    BatchInfo, BatchLoadingState, ChangeBatch, LoadingOptions, TransactionSyncIntegration,
};
use bdp_metrics::Metrics;
use bdp_sync_fingerprint::{FingerprintBatchInfo, NotFingerprinted, TransactionSyncFingerprinter};
use chrono::{Duration, Utc};
use volo_grpc::{Request, Response, Status};

const ATTESTER: [u8; 20] = [0xAB; 20];

// ── the stand-in service ────────────────────────────────────────────────

/// Answers every item with a fingerprint derived from its id and a verdict the
/// test chooses, and records what it was asked.
#[derive(Clone, Default)]
struct FakeFs {
    verdict: DedupStatus,
    seen: Arc<Mutex<Vec<ComputeBatchFingerprintRequest>>>,
}

impl FingerprintService for FakeFs {
    async fn compute_batch_fingerprint(
        &self,
        req: Request<ComputeBatchFingerprintRequest>,
    ) -> Result<Response<ComputeBatchFingerprintResponse>, Status> {
        let req = req.into_inner();
        let results = req
            .transaction_batch
            .iter()
            .map(|item| {
                // A fingerprint that is distinct per item and reproducible here.
                let mut f = [0u8; 32];
                f[0] = u8::try_from(item.item_id.len()).unwrap_or(u8::MAX);
                f[1] = item.item_id.as_bytes().last().copied().unwrap_or(0);
                ItemFingerprint {
                    item_id: item.item_id.clone(),
                    fingerprint: Some(Fingerprint {
                        fingerprint: f.to_vec().into(),
                        compact_fingerprint: Default::default(),
                        _unknown_fields: Default::default(),
                    }),
                    dedup_status: self.verdict,
                    winning_context: Default::default(),
                }
            })
            .collect();

        self.seen.lock().expect("lock poisoned").push(req);

        Ok(Response::new(ComputeBatchFingerprintResponse {
            results,
            _unknown_fields: Default::default(),
        }))
    }

    async fn seal_batch(
        &self,
        _req: Request<SealBatchRequest>,
    ) -> Result<Response<SealBatchResponse>, Status> {
        Err(Status::unimplemented("the BDP does not seal yet"))
    }

    async fn get_sealed_batch(
        &self,
        _req: Request<GetSealedBatchRequest>,
    ) -> Result<Response<GetSealedBatchResponse>, Status> {
        Err(Status::unimplemented("the BDP does not seal yet"))
    }
}

/// Serve `fake` on an ephemeral port and return the client pointed at it.
async fn serve(fake: FakeFs) -> FingerprintClient {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("a free port");
    let port = listener.local_addr().expect("bound").port();

    tokio::spawn(async move {
        let _ = volo_grpc::server::Server::new()
            .add_service(
                volo_grpc::server::ServiceBuilder::new(FingerprintServiceServer::new(fake)).build(),
            )
            .run(volo::net::incoming::DefaultIncoming::from(listener))
            .await;
    });

    FingerprintClient::new(&FingerprintConfig::new(format!("127.0.0.1:{port}")))
        .expect("plaintext needs no TLS setup")
}

// ── the inner pipeline stage ────────────────────────────────────────────

#[derive(Debug)]
struct TestBatchInfo;

impl BatchInfo for TestBatchInfo {
    fn try_from_after(_after: After) -> Result<Self, DomainError> {
        Ok(TestBatchInfo)
    }
}

/// Serves one prepared page per call, reporting `HasMore` while pages remain —
/// the shape a provider stage paginates in.
struct MockInner {
    pages: Mutex<VecDeque<Vec<TransactionChange>>>,
}

impl MockInner {
    fn with_pages(pages: Vec<Vec<TransactionChange>>) -> Self {
        Self {
            pages: Mutex::new(pages.into()),
        }
    }
}

impl TransactionSyncIntegration for MockInner {
    type BatchInfo = TestBatchInfo;
    type Change = TransactionChange;
    type Summary = ();

    async fn load_changes(
        &self,
        _consent_id: &str,
        _account_id: &str,
        _consent_token: &str,
        _options: LoadingOptions<Self::BatchInfo>,
    ) -> Result<ChangeBatch<Self::Change, Self::BatchInfo, Self::Summary>, DomainError> {
        let mut pages = self.pages.lock().expect("lock poisoned");
        let changes = pages.pop_front().ok_or(DomainError::Internal {
            message: "no page prepared".into(),
        })?;
        let state = if pages.is_empty() {
            BatchLoadingState::Finished(())
        } else {
            BatchLoadingState::HasMore(TestBatchInfo)
        };
        Ok(ChangeBatch { changes, state })
    }
}

fn spending(id: &str) -> TransactionChange {
    TransactionChange::Added(Transaction::new(
        id.to_string(),
        "dbc:GB:NWBK".to_string(),
        Money::new(Currency::Euro, 12, 340_000_000_000_000_000).expect("valid money"),
        None,
        Some(Utc::now() - Duration::days(2)),
        "a purchase".to_string(),
        TransactionStatus::TransactionStatusPosted,
        true,
        false,
    ))
}

fn options() -> LoadingOptions<FingerprintBatchInfo<TestBatchInfo>> {
    LoadingOptions {
        batch_info: FingerprintBatchInfo {
            after: After::Cursor("cursor-1".to_string()),
            inner: TestBatchInfo,
        },
        end_timestamp: Utc::now(),
        processing_version: Default::default(),
        bank_identifier: None,
    }
}

async fn run_with(
    verdict: DedupStatus,
    pages: Vec<Vec<TransactionChange>>,
) -> (FakeFs, Vec<Result<[u8; 32], NotFingerprinted>>) {
    let fake = FakeFs {
        verdict,
        seen: Arc::default(),
    };
    let client = Arc::new(serve(fake.clone()).await);
    let inner = Arc::new(MockInner::with_pages(pages));
    let stage = TransactionSyncFingerprinter::new(
        inner,
        client,
        ATTESTER,
        Window::default(),
        Arc::new(Metrics::new()),
    );

    let batch = stage
        .load_changes("consent-1", "account-1", "token", options())
        .await
        .expect("the page loads");

    let fingerprints = batch
        .changes
        .iter()
        .map(|c| c.fingerprint.map(RecordFingerprint::into_bytes))
        .collect();
    (fake, fingerprints)
}

// ── tests ───────────────────────────────────────────────────────────────

#[tokio::test]
async fn a_record_this_batch_won_arrives_with_its_fingerprint() {
    let (_fake, fingerprints) =
        run_with(DedupStatus::DEDUP_STATUS_FIRST, vec![vec![spending("t1")]]).await;
    assert!(fingerprints[0].is_ok(), "a first claim is ours to deliver");
}

#[tokio::test]
async fn a_reclaim_under_our_own_context_is_still_ours() {
    let (_fake, fingerprints) = run_with(
        DedupStatus::DEDUP_STATUS_IDEMPOTENT,
        vec![vec![spending("t1")]],
    )
    .await;
    assert!(
        fingerprints[0].is_ok(),
        "a retry re-claims the record it already holds; it is in the pool once",
    );
}

#[tokio::test]
async fn a_record_another_sra_claimed_first_arrives_without_one() {
    let (_fake, fingerprints) = run_with(
        DedupStatus::DEDUP_STATUS_DUPLICATE,
        vec![vec![spending("t1")]],
    )
    .await;
    // The service returned a fingerprint for it — the stage withholds it, because
    // on the wire a delivered fingerprint means "this record is in our claim pool".
    assert_eq!(
        fingerprints[0],
        Err(NotFingerprinted::ClaimedElsewhere),
        "another party holds this record; settling it would double-settle",
    );
}

#[tokio::test]
async fn a_verdict_this_client_cannot_read_is_not_treated_as_a_claim() {
    let (_fake, fingerprints) = run_with(DedupStatus::from(99), vec![vec![spending("t1")]]).await;
    assert_eq!(
        fingerprints[0],
        Err(NotFingerprinted::ServiceError),
        "an unrecognised verdict is a service fault, not another party's claim",
    );
}

#[tokio::test]
async fn a_page_maps_onto_the_wire_as_the_network_expects() {
    let (fake, _) = run_with(DedupStatus::DEDUP_STATUS_FIRST, vec![vec![spending("t1")]]).await;

    let seen = fake.seen.lock().expect("lock poisoned");
    let request = seen.first().expect("the service was called");
    assert_eq!(request.loader_context.len(), 32, "a 32-byte batch context");

    let item = request.transaction_batch.first().expect("one item");
    assert_eq!(item.item_id.as_str(), "t1");

    let data = item
        .transaction_data
        .as_ref()
        .expect("transaction data is always set");
    assert_eq!(data.bank_identifier.as_str(), "dbc:GB:NWBK");
    assert_eq!(
        data.direction,
        Direction::DIRECTION_DEBIT,
        "any other direction forks the fingerprint for the same transaction",
    );

    let WireMoney {
        currency,
        units,
        atto,
        ..
    } = data.amount.as_ref().expect("amount is always set");
    assert_eq!(currency.inner(), 978, "EUR as its ISO-4217 numeric code");
    assert_eq!(*units, 12);
    assert_eq!(*atto, 340_000_000_000_000_000);
}

/// Drive the pagination loop the orchestrator runs, returning how many records
/// were delivered with a fingerprint.
async fn drive(stage: &TransactionSyncFingerprinter<MockInner>) -> usize {
    let mut options = options();
    let mut delivered = 0;
    loop {
        let batch = stage
            .load_changes("consent-1", "account-1", "token", options)
            .await
            .expect("the page loads");
        delivered += batch
            .changes
            .iter()
            .filter(|c| c.fingerprint.is_ok())
            .count();

        match batch.state {
            BatchLoadingState::HasMore(next) => {
                options = LoadingOptions {
                    batch_info: next,
                    end_timestamp: Utc::now(),
                    processing_version: Default::default(),
                    bank_identifier: None,
                }
            }
            BatchLoadingState::Finished(()) => return delivered,
        }
    }
}

#[tokio::test]
async fn every_page_of_a_batch_claims_under_one_context() {
    // A batch is however many pages the provider stage returns it in. Each page
    // is claimed on its own, but all of them must land in the same claim pool:
    // a page that claimed elsewhere would be missing from the batch a seal
    // binds, and its records would be unsettleable.
    let fake = FakeFs {
        verdict: DedupStatus::DEDUP_STATUS_FIRST,
        seen: Arc::default(),
    };
    let client = Arc::new(serve(fake.clone()).await);
    let inner = Arc::new(MockInner::with_pages(vec![
        vec![spending("t1"), spending("t2")],
        vec![spending("t3")],
        vec![spending("t4")],
    ]));
    let stage = TransactionSyncFingerprinter::new(
        inner,
        client,
        ATTESTER,
        Window::default(),
        Arc::new(Metrics::new()),
    );

    let delivered = drive(&stage).await;
    assert_eq!(delivered, 4, "every record on every page is fingerprinted");

    let seen = fake.seen.lock().expect("lock poisoned");
    assert_eq!(seen.len(), 3, "one call per page");
    let contexts: Vec<_> = seen.iter().map(|r| r.loader_context.clone()).collect();
    assert!(
        contexts.windows(2).all(|w| w[0] == w[1]),
        "all pages of a batch claim under one context",
    );
}

#[tokio::test]
async fn a_retried_batch_claims_under_the_same_context() {
    // Two runs of the same batch — the same consent, account and starting
    // cursor. A fresh context per attempt would lose every record of the retry
    // to the abandoned attempt, for the whole claim window.
    let fake = FakeFs {
        verdict: DedupStatus::DEDUP_STATUS_FIRST,
        seen: Arc::default(),
    };
    let client = Arc::new(serve(fake.clone()).await);
    // One page per attempt.
    let inner = Arc::new(MockInner::with_pages(vec![
        vec![spending("t1")],
        vec![spending("t1")],
    ]));
    let stage = TransactionSyncFingerprinter::new(
        inner,
        client,
        ATTESTER,
        Window::default(),
        Arc::new(Metrics::new()),
    );

    for _ in 0..2 {
        stage
            .load_changes("consent-1", "account-1", "token", options())
            .await
            .expect("the page loads");
    }

    let seen = fake.seen.lock().expect("lock poisoned");
    assert_eq!(seen.len(), 2, "both attempts reached the service");
    assert_eq!(
        seen[0].loader_context, seen[1].loader_context,
        "a retry must re-claim under the context it used before",
    );
}
