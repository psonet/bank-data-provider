//! The stage over the real gRPC source against a stand-in exchange-rate
//! service: what only a responding service can show.
//!
//! The RFC-0017 stage 5 milestone lives here. A page of a hundred
//! foreign-currency records over ten distinct days costs one call against a
//! service that implements `BatchGetExchangeRates` and ten against one that
//! does not, with the session cache reusing each day's window; every per-item
//! status maps to its documented skip reason; a response with a duplicate
//! `ref` fails the call as permanent and the page is served with the reason.

#![allow(clippy::panic)] // a test states what it expects of the inner stage

use std::sync::{Arc, Mutex};

use chrono::{DateTime, Duration, Utc};

use bdp_exchange_rate::fake::{Call, Corruption, FakeRateService};
use bdp_exchange_rate::{ExchangeRateConfig, GrpcExchangeRateSource};
use bdp_integration::error::DomainError;
use bdp_integration::transaction::{After, Transaction, TransactionChange, TransactionStatus};
use bdp_integration::types::{Currency, Money};
use bdp_integration::{
    BatchInfo, BatchLoadingState, ChangeBatch, LoadingOptions, TransactionSyncIntegration,
};
use bdp_metrics::{Metrics, OutcomeLabel};
use bdp_sync_exchange_rate::{
    ConversionBatchInfo, ConversionSummary, NotConverted, TransactionSyncExchangeRate,
};

const EUR: u16 = 978;
const GBP: u16 = 826;
const USD: u16 = 840;
const ALL: u16 = 8;

/// A UTC instant on `day` (days since the epoch) at `hour`.
fn at(day: i64, hour: i64) -> DateTime<Utc> {
    DateTime::from_timestamp(day * 86_400 + hour * 3_600, 0).expect("valid")
}

// ── the inner pipeline stage ────────────────────────────────────────────

#[derive(Debug)]
struct TestBatchInfo;

impl BatchInfo for TestBatchInfo {
    fn try_from_after(_after: After) -> Result<Self, DomainError> {
        Ok(TestBatchInfo)
    }
}

/// Serves one prepared page per call, reporting `HasMore` while pages remain.
struct PagedInner {
    pages: Mutex<Vec<Vec<TransactionChange>>>,
}

impl TransactionSyncIntegration for PagedInner {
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
        let mut pages = self.pages.lock().expect("lock");
        if pages.is_empty() {
            return Err(DomainError::Internal {
                message: "no page prepared".into(),
            });
        }
        let changes = pages.remove(0);
        let state = if pages.is_empty() {
            BatchLoadingState::Finished(())
        } else {
            BatchLoadingState::HasMore(TestBatchInfo)
        };
        Ok(ChangeBatch { changes, state })
    }
}

/// A posted consumption record that settled at `settled`, the instant it
/// is quoted at, booked a day before.
fn tx(id: &str, currency: Currency, base: u64, settled: DateTime<Utc>) -> Transaction {
    Transaction::new(
        id.to_string(),
        "dbc:GB:NWBK".to_string(),
        Money::new(currency, base, 0).expect("valid money"),
        Some(settled - Duration::days(1)),
        Some(settled),
        "a purchase".to_string(),
        TransactionStatus::TransactionStatusPosted,
        true,
        false,
    )
}

/// A hundred EUR records over ten days, ten per day at distinct hours.
fn hundred_records_over_ten_days() -> Vec<TransactionChange> {
    (0..100)
        .map(|i| {
            TransactionChange::Added(tx(
                &format!("t{i}"),
                Currency::Euro,
                100,
                at(i / 10, i % 10),
            ))
        })
        .collect()
}

type Stage = TransactionSyncExchangeRate<PagedInner, GrpcExchangeRateSource>;

async fn stage_over(
    fake: &FakeRateService,
    pages: Vec<Vec<TransactionChange>>,
) -> (Stage, Arc<Metrics>) {
    let endpoint = fake.serve().await;
    let mut config = ExchangeRateConfig::new(endpoint).expect("valid endpoint");
    config.timeout_secs = std::num::NonZeroU64::new(10).expect("non-zero");
    let source = Arc::new(GrpcExchangeRateSource::new(&config).expect("plaintext"));
    let inner = Arc::new(PagedInner {
        pages: Mutex::new(pages),
    });
    let metrics = Arc::new(Metrics::new());
    (
        TransactionSyncExchangeRate::new(inner, source, Arc::clone(&metrics)),
        metrics,
    )
}

fn first_page(quote: Currency) -> LoadingOptions<ConversionBatchInfo<TestBatchInfo>> {
    LoadingOptions {
        batch_info: ConversionBatchInfo::try_from_after(After::StartDate(at(0, 0)))
            .expect("fresh session"),
        end_timestamp: Utc::now(),
        worldwide_day: bdp_integration::worldwide_day::utc_day_ending_at(Utc::now()),
        settlement_currency: quote,
        processing_version: Default::default(),
        bank_identifier: None,
        referrer: None,
    }
}

fn next_page(
    state: BatchLoadingState<ConversionBatchInfo<TestBatchInfo>, ConversionSummary<()>>,
    quote: Currency,
) -> LoadingOptions<ConversionBatchInfo<TestBatchInfo>> {
    let BatchLoadingState::HasMore(batch_info) = state else {
        panic!("the inner stage reported more pages");
    };
    LoadingOptions {
        batch_info,
        end_timestamp: Utc::now(),
        worldwide_day: bdp_integration::worldwide_day::utc_day_ending_at(Utc::now()),
        settlement_currency: quote,
        processing_version: Default::default(),
        bank_identifier: None,
        referrer: None,
    }
}

fn calls_counted(metrics: &Metrics, outcome: &str) -> u64 {
    metrics
        .exchange_rate_calls_total
        .get_or_create(&OutcomeLabel {
            outcome: outcome.to_string(),
        })
        .get()
}

fn records_counted(metrics: &Metrics, outcome: &str) -> u64 {
    metrics
        .exchange_rate_records_total
        .get_or_create(&OutcomeLabel {
            outcome: outcome.to_string(),
        })
        .get()
}

fn quoting_fake() -> FakeRateService {
    FakeRateService::new()
        .with_rate(EUR, USD, 1, 100_000_000_000_000_000)
        .with_rate(GBP, USD, 1, 300_000_000_000_000_000)
        .with_missing(ALL, USD)
}

// ── the milestone ───────────────────────────────────────────────────────

#[tokio::test]
async fn a_hundred_records_over_ten_days_cost_one_batch_call() {
    let fake = quoting_fake();
    let (stage, metrics) = stage_over(&fake, vec![hundred_records_over_ten_days()]).await;
    let batch = stage
        .load_changes(
            "consent",
            "account",
            "token",
            first_page(Currency::UsDollar),
        )
        .await
        .expect("page");

    assert_eq!(batch.changes.len(), 100);
    for (i, change) in batch.changes.iter().enumerate() {
        let s = change.settlement.as_ref().expect("converted");
        assert_eq!((s.amount.base, s.amount.atto), (110, 0), "record {i}");
        assert_eq!(
            s.rate.quoted_at,
            at(i64::try_from(i).expect("small") / 10, 0),
            "record {i} is quoted at its day's window start"
        );
    }
    assert_eq!(
        fake.calls(),
        vec![Call::Batch {
            quote: USD,
            queries: 100
        }],
        "one call over the page's hundred distinct instants"
    );
    assert_eq!(calls_counted(&metrics, "ok"), 1);
    assert_eq!(records_counted(&metrics, "converted"), 100);
}

#[tokio::test]
async fn a_hundred_records_over_ten_days_cost_ten_single_calls_without_the_batch_method() {
    let fake = quoting_fake().with_batch(false);
    let (stage, metrics) = stage_over(&fake, vec![hundred_records_over_ten_days()]).await;
    let batch = stage
        .load_changes(
            "consent",
            "account",
            "token",
            first_page(Currency::UsDollar),
        )
        .await
        .expect("page");

    assert!(batch.changes.iter().all(|c| c.settlement.is_ok()));
    assert_eq!(
        fake.single_calls(),
        10,
        "one per day; the window serves the rest"
    );
    assert_eq!(fake.batch_calls(), 0);
    assert_eq!(
        calls_counted(&metrics, "unimplemented"),
        1,
        "the one attempt"
    );
    assert_eq!(calls_counted(&metrics, "ok"), 10);
    assert_eq!(calls_counted(&metrics, "cache_hit"), 90);
    assert_eq!(records_counted(&metrics, "converted"), 100);
}

#[tokio::test]
async fn every_per_item_status_maps_to_its_skip_reason() {
    let fake = quoting_fake();
    let (stage, metrics) = stage_over(
        &fake,
        vec![vec![
            TransactionChange::Added(tx("ok", Currency::Euro, 10, at(1, 1))),
            TransactionChange::Added(tx("no-rate", Currency::Lek, 10, at(1, 1))),
            TransactionChange::Added(tx("unknown", Currency::Yen, 10, at(1, 1))),
            TransactionChange::Added(tx("same", Currency::UsDollar, 10, at(1, 1))),
        ]],
    )
    .await;
    let batch = stage
        .load_changes(
            "consent",
            "account",
            "token",
            first_page(Currency::UsDollar),
        )
        .await
        .expect("page");
    assert!(batch.changes[0].settlement.is_ok());
    assert_eq!(
        batch.changes[1].settlement,
        Err(NotConverted::RateUnavailable),
        "ITEM_STATUS_RATE_NOT_FOUND"
    );
    assert_eq!(
        batch.changes[2].settlement,
        Err(NotConverted::UnsupportedPair),
        "ITEM_STATUS_UNKNOWN_SOURCE_CURRENCY"
    );
    assert!(batch.changes[3].settlement.is_ok());
    assert_eq!(
        fake.calls(),
        vec![Call::Batch {
            quote: USD,
            queries: 3
        }],
        "the same-currency record is not in the batch"
    );
    assert_eq!(records_counted(&metrics, "rate_unavailable"), 1);
    assert_eq!(records_counted(&metrics, "unsupported_pair"), 1);
}

#[tokio::test]
async fn an_unknown_item_status_is_rate_unavailable_and_counted() {
    let fake = quoting_fake().corrupting(Some(Corruption::UnknownStatus(42)));
    let (stage, metrics) = stage_over(
        &fake,
        vec![vec![
            TransactionChange::Added(tx("a", Currency::Euro, 10, at(1, 1))),
            TransactionChange::Added(tx("b", Currency::PoundSterling, 10, at(1, 1))),
        ]],
    )
    .await;
    let batch = stage
        .load_changes(
            "consent",
            "account",
            "token",
            first_page(Currency::UsDollar),
        )
        .await
        .expect("the page is served");
    assert_eq!(
        batch.changes[0].settlement,
        Err(NotConverted::RateUnavailable)
    );
    assert_eq!(
        batch.changes[1].settlement,
        Err(NotConverted::RateUnavailable)
    );
    assert_eq!(metrics.exchange_rate_batch_unknown_status_total.get(), 2);
}

#[tokio::test]
async fn a_duplicate_ref_fails_the_request() {
    let fake = quoting_fake().corrupting(Some(Corruption::DuplicateRef));
    let (stage, metrics) = stage_over(
        &fake,
        vec![vec![
            TransactionChange::Added(tx("a", Currency::Euro, 10, at(1, 1))),
            TransactionChange::Added(tx("b", Currency::PoundSterling, 10, at(1, 1))),
            TransactionChange::Added(tx("same", Currency::UsDollar, 10, at(1, 1))),
        ]],
    )
    .await;
    let err = stage
        .load_changes(
            "consent",
            "account",
            "token",
            first_page(Currency::UsDollar),
        )
        .await
        .expect_err("retryable: the request fails, the page is not served");
    assert!(
        matches!(err, DomainError::TemporarilyUnavailable { .. }),
        "{err:?}"
    );
    assert_eq!(calls_counted(&metrics, "incomplete_response"), 1);
    assert_eq!(records_counted(&metrics, "service_error"), 0);
}

/// An `INTERNAL` from the rate service fails the request: served, the page
/// would leave every foreign-currency record unsettled and never claimed.
#[tokio::test]
async fn an_internal_error_fails_the_request_rather_than_the_records() {
    let fake = quoting_fake().failing_with(Some(volo_grpc::Code::Internal));
    let (stage, metrics) = stage_over(
        &fake,
        vec![vec![
            TransactionChange::Added(tx("a", Currency::Euro, 10, at(1, 1))),
            TransactionChange::Added(tx("same", Currency::UsDollar, 10, at(1, 1))),
        ]],
    )
    .await;
    let err = stage
        .load_changes(
            "consent",
            "account",
            "token",
            first_page(Currency::UsDollar),
        )
        .await
        .expect_err("fails");
    assert!(
        matches!(err, DomainError::TemporarilyUnavailable { .. }),
        "{err:?}"
    );
    assert_eq!(calls_counted(&metrics, "internal"), 1);
    assert_eq!(records_counted(&metrics, "service_error"), 0);
}

#[tokio::test]
async fn a_retryable_failure_fails_the_request() {
    let fake = quoting_fake().failing_with(Some(volo_grpc::Code::Unavailable));
    let (stage, metrics) = stage_over(
        &fake,
        vec![vec![TransactionChange::Added(tx(
            "a",
            Currency::Euro,
            10,
            at(1, 1),
        ))]],
    )
    .await;
    let err = stage
        .load_changes(
            "consent",
            "account",
            "token",
            first_page(Currency::UsDollar),
        )
        .await
        .expect_err("fails");
    assert!(
        matches!(err, DomainError::TemporarilyUnavailable { .. }),
        "{err:?}"
    );
    assert_eq!(calls_counted(&metrics, "unavailable"), 1);
}

/// The session created when the sync starts serves every page of it: a
/// second page inside the first page's windows costs no call.
#[tokio::test]
async fn the_second_page_of_a_sync_is_answered_from_the_first_pages_windows() {
    let fake = quoting_fake();
    let (stage, metrics) = stage_over(
        &fake,
        vec![
            vec![
                TransactionChange::Added(tx("a", Currency::Euro, 10, at(1, 1))),
                TransactionChange::Added(tx("b", Currency::PoundSterling, 10, at(2, 1))),
            ],
            vec![
                TransactionChange::Added(tx("c", Currency::Euro, 10, at(1, 20))),
                TransactionChange::Added(tx("d", Currency::PoundSterling, 10, at(2, 23))),
                TransactionChange::Added(tx("e", Currency::Euro, 10, at(3, 0))),
            ],
        ],
    )
    .await;
    let first = stage
        .load_changes(
            "consent",
            "account",
            "token",
            first_page(Currency::UsDollar),
        )
        .await
        .expect("page one");
    assert_eq!(fake.batch_calls(), 1);
    fake.clear_calls();

    let second = stage
        .load_changes(
            "consent",
            "account",
            "token",
            next_page(first.state, Currency::UsDollar),
        )
        .await
        .expect("page two");
    assert!(second.changes.iter().all(|c| c.settlement.is_ok()));
    assert_eq!(
        fake.calls(),
        vec![Call::Batch {
            quote: USD,
            queries: 1
        }],
        "only day 3 is new"
    );
    assert_eq!(calls_counted(&metrics, "cache_hit"), 2);
    assert_eq!(calls_counted(&metrics, "ok"), 2);
    assert!(matches!(
        second.state,
        BatchLoadingState::Finished(ConversionSummary {
            inner: (),
            reference_evidence: None,
        })
    ));
}
