//! The conversion decorator and the types it threads through the pipeline.

use std::sync::Arc;
use std::time::Instant;

use chrono::{DateTime, Utc};
use futures::stream::{self, StreamExt};
use tracing::{debug, warn};

use bdp_exchange_rate::{convert, ConversionError, ExchangeRateError, ExchangeRateSource, Rate};
use bdp_integration::error::DomainError;
use bdp_integration::transaction::{After, Transaction, TransactionChange};
use bdp_integration::types::{Currency, Money};
use bdp_integration::{
    BatchInfo, BatchLoadingState, ChangeBatch, LoadingOptions, TransactionSyncIntegration,
};
use bdp_metrics::{Metrics, OutcomeLabel};
use bdp_sync_commitment::CommitmentChange;
use bdp_sync_fingerprint::HasRecord;
use bdp_sync_prover::signing::{Claim, ClaimedRecord};
use bdp_sync_prover::ProvedChange;

/// A record's amount in the settlement currency, and the rate it got there by.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Settlement {
    /// The record's currency: what `rate` converts one unit of.
    pub source: Currency,
    /// `amount × rate`, half-up to 18 decimals, in the settlement currency.
    pub amount: Money,
    /// The rate applied. Exactly one for a record already in the settlement
    /// currency.
    pub rate: Rate,
}

/// Why a change carries no settlement amount.
///
/// Every reason is permanent for the delivery it travels with — a retryable
/// failure never reaches here, it fails the request — which is what makes
/// the reason safe to put on the wire. The variants mirror the wire enum.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NotConverted {
    /// A removal: no record, nothing to convert.
    NoRecord,
    /// The request named no settlement currency.
    NoSettlementCurrency,
    /// Not a consumption record; the provider converts spending only.
    NotConsumption,
    /// Neither an initialization nor a settlement instant to quote at.
    NoQuoteInstant,
    /// The service does not quote this pair.
    UnsupportedPair,
    /// The pair is known but the service holds no rate for the instant.
    RateUnavailable,
    /// The service failed in a way retrying does not fix.
    ServiceError,
    /// `amount × rate` does not fit 64-bit units.
    AmountOverflow,
}

impl NotConverted {
    /// A short stable label, for metric dimensions; the wire's own names.
    pub fn label(&self) -> &'static str {
        match self {
            Self::NoRecord => "no_record",
            Self::NoSettlementCurrency => "no_settlement_currency",
            Self::NotConsumption => "not_consumption",
            Self::NoQuoteInstant => "no_quote_instant",
            Self::UnsupportedPair => "unsupported_pair",
            Self::RateUnavailable => "rate_unavailable",
            Self::ServiceError => "service_error",
            Self::AmountOverflow => "amount_overflow",
        }
    }

    /// The reason a permanent lookup failure leaves on the record.
    fn from_permanent(error: &ExchangeRateError) -> Self {
        match error {
            ExchangeRateError::UnrepresentableCurrency { .. }
            | ExchangeRateError::UnknownCurrency { .. }
            | ExchangeRateError::UnsupportedSettlementCurrency { .. }
            | ExchangeRateError::Refused { .. } => Self::UnsupportedPair,
            ExchangeRateError::RateNotFound { .. } => Self::RateUnavailable,
            _ => Self::ServiceError,
        }
    }
}

/// A change carrying the record's settlement amount, or the reason it has
/// none. A `Result` rather than two fields for the reason the fingerprint
/// stage gives: every record has exactly one of the two.
#[derive(Debug, Clone)]
pub struct ConvertedChange<C> {
    /// The change this stage received.
    pub change: C,
    /// The settlement amount and rate, or why the record has none.
    pub settlement: Result<Settlement, NotConverted>,
}

impl<C: HasRecord> HasRecord for ConvertedChange<C> {
    fn record(&self) -> Option<&Transaction> {
        self.change.record()
    }
}

impl<C: ProvedChange> ProvedChange for ConvertedChange<C> {
    fn commitment_change(&self) -> &CommitmentChange<TransactionChange> {
        self.change.commitment_change()
    }
}

impl<C: ClaimedRecord> ClaimedRecord for ConvertedChange<C> {
    fn claimed(&self) -> Option<Claim> {
        self.change.claimed()
    }
}

/// Settlement-amount pipeline stage.
///
/// Wraps any stage whose changes expose a record and adds that record's
/// amount in the settlement currency. See the crate docs for placement and
/// failure behaviour.
pub struct TransactionSyncExchangeRate<B, R> {
    inner: Arc<B>,
    source: Arc<R>,
    max_concurrent_calls: usize,
    metrics: Arc<Metrics>,
}

impl<B, R> TransactionSyncExchangeRate<B, R> {
    pub fn new(
        inner: Arc<B>,
        source: Arc<R>,
        max_concurrent_calls: usize,
        metrics: Arc<Metrics>,
    ) -> Self {
        Self {
            inner,
            source,
            max_concurrent_calls: max_concurrent_calls.max(1),
            metrics,
        }
    }

    fn count_record(&self, outcome: &str) {
        self.metrics
            .exchange_rate_records_total
            .get_or_create(&OutcomeLabel {
                outcome: outcome.to_string(),
            })
            .inc();
    }

    fn count_call(&self, outcome: &str) {
        self.metrics
            .exchange_rate_calls_total
            .get_or_create(&OutcomeLabel {
                outcome: outcome.to_string(),
            })
            .inc();
    }
}

/// What one record needs from the service, decided before any call is made.
enum Plan {
    /// The record is already in the settlement currency: a rate of exactly
    /// one, decided here, no call made.
    SameCurrency(Settlement),
    /// Nothing to convert, and the reason the record will carry.
    Skip(NotConverted),
    /// Ask for `source → quote` at `at`, then convert `amount`.
    Lookup {
        source: Currency,
        quote: Currency,
        at: DateTime<Utc>,
        amount: Money,
    },
}

/// A [`Plan`] after its lookup, if it needed one: what the settlement is
/// built from. The variants are the plan's, with `Lookup` replaced by what
/// came back, so a record whose lookup did not run has no representation.
enum Resolved {
    SameCurrency(Settlement),
    Skip(NotConverted),
    Looked {
        source: Currency,
        amount: Money,
        result: Result<Rate, ExchangeRateError>,
    },
}

/// Decide a record's fate from the record and the request alone.
fn plan(record: Option<&Transaction>, settlement_currency: Option<Currency>) -> Plan {
    let Some(tx) = record else {
        return Plan::Skip(NotConverted::NoRecord);
    };
    let Some(quote) = settlement_currency else {
        return Plan::Skip(NotConverted::NoSettlementCurrency);
    };
    if !tx.is_spending {
        return Plan::Skip(NotConverted::NotConsumption);
    }
    // Initialization time first: when the bank booked the record and the
    // party saw the price. Settlement time only when there is nothing else.
    let Some(at) = tx.initiation_date.or(tx.settlement_date) else {
        return Plan::Skip(NotConverted::NoQuoteInstant);
    };
    let source = tx.amount.currency;
    if source == quote {
        return Plan::SameCurrency(Settlement {
            source,
            amount: tx.amount.clone(),
            rate: Rate::one(quote, at),
        });
    }
    Plan::Lookup {
        source,
        quote,
        at,
        amount: tx.amount.clone(),
    }
}

/// Apply a rate to the planned amount.
fn settle(source: Currency, amount: &Money, rate: Rate) -> Result<Settlement, NotConverted> {
    match convert(amount, &rate) {
        Ok(converted) => Ok(Settlement {
            source,
            amount: converted,
            rate,
        }),
        Err(ConversionError::Overflow) => Err(NotConverted::AmountOverflow),
        // A malformed rate never leaves the client, and a malformed amount
        // never leaves the provider adapter; either here is a bug.
        Err(ConversionError::MalformedRate | ConversionError::MalformedAmount) => {
            Err(NotConverted::ServiceError)
        }
    }
}

impl<B, R> TransactionSyncIntegration for TransactionSyncExchangeRate<B, R>
where
    B: TransactionSyncIntegration + 'static,
    B::Change: HasRecord,
    R: ExchangeRateSource + 'static,
{
    type BatchInfo = B::BatchInfo;
    type Change = ConvertedChange<B::Change>;
    type Summary = B::Summary;

    async fn load_changes(
        &self,
        consent_id: &str,
        account_id: &str,
        consent_token: &str,
        options: LoadingOptions<Self::BatchInfo>,
    ) -> Result<ChangeBatch<Self::Change, Self::BatchInfo, Self::Summary>, DomainError> {
        let LoadingOptions {
            batch_info,
            end_timestamp,
            settlement_currency,
            processing_version,
            bank_identifier,
        } = options;
        let batch = self
            .inner
            .load_changes(
                consent_id,
                account_id,
                consent_token,
                LoadingOptions {
                    batch_info,
                    end_timestamp,
                    settlement_currency,
                    processing_version,
                    bank_identifier,
                },
            )
            .await?;

        // Decide every record's fate before any call, in one place.
        let plans: Vec<Plan> = batch
            .changes
            .iter()
            .map(|change| plan(change.record(), settlement_currency))
            .collect();

        // One lookup per record that needs one, at that record's own instant,
        // bounded in flight and kept in page order. Each plan is resolved in
        // place — the futures own the plan they were given — so the result
        // lines up with the changes by construction, not by a second vector.
        let resolved: Vec<Resolved> = stream::iter(plans)
            .map(|plan| async move {
                match plan {
                    Plan::SameCurrency(settled) => Resolved::SameCurrency(settled),
                    Plan::Skip(reason) => Resolved::Skip(reason),
                    Plan::Lookup {
                        source,
                        quote,
                        at,
                        amount,
                    } => {
                        let started = Instant::now();
                        let result = self.source.rate(source, quote, at).await;
                        self.metrics
                            .exchange_rate_call_duration_seconds
                            .observe(started.elapsed().as_secs_f64());
                        self.count_call(match &result {
                            Ok(_) => "ok",
                            Err(e) => e.label(),
                        });
                        Resolved::Looked {
                            source,
                            amount,
                            result,
                        }
                    }
                }
            })
            .buffered(self.max_concurrent_calls)
            .collect()
            .await;

        // Retryable: fail the whole request rather than serve a page whose
        // amounts are merely missing for now. The consumer's response to a
        // permanent absence — skip the record, move its cursor — is the
        // wrong response to a service that was restarting, and a failed
        // request costs it one retry. See the crate docs.
        if let Some(e) = resolved
            .iter()
            .filter_map(|r| match r {
                Resolved::Looked { result: Err(e), .. } => Some(e),
                _ => None,
            })
            .find(|e| e.is_retryable())
        {
            warn!(
                consent_id,
                account_id,
                error = %e,
                "exchange-rate lookup failed retryably; failing the request so it can be retried",
            );
            return Err(DomainError::TemporarilyUnavailable {
                message: format!("exchange-rate service unavailable: {e}"),
            });
        }

        let changes: Vec<Self::Change> = batch
            .changes
            .into_iter()
            .zip(resolved)
            .map(|(change, resolved)| {
                // The metric outcome follows the plan, not the numbers: a
                // foreign pair whose rate happens to be exactly one was still
                // looked up and converted.
                let (settlement, outcome) = match resolved {
                    Resolved::SameCurrency(settled) => (Ok(settled), "same_currency"),
                    Resolved::Skip(reason) => (Err(reason), reason.label()),
                    Resolved::Looked {
                        source,
                        amount,
                        result: Ok(rate),
                    } => match settle(source, &amount, rate) {
                        Ok(settled) => (Ok(settled), "converted"),
                        Err(reason) => (Err(reason), reason.label()),
                    },
                    Resolved::Looked { result: Err(e), .. } => {
                        debug!(consent_id, account_id, error = %e, "record not converted");
                        let reason = NotConverted::from_permanent(&e);
                        (Err(reason), reason.label())
                    }
                };
                self.count_record(outcome);

                ConvertedChange { change, settlement }
            })
            .collect();

        debug!(
            consent_id,
            account_id,
            page_size = changes.len(),
            converted = changes.iter().filter(|c| c.settlement.is_ok()).count(),
            "exchange-rate stage completed a page",
        );

        Ok(ChangeBatch {
            changes,
            state: batch.state,
        })
    }
}

#[cfg(test)]
mod tests {
    use std::collections::HashMap;
    use std::sync::Mutex;

    use bdp_integration::transaction::TransactionStatus;
    use chrono::Duration;

    use super::*;

    #[derive(Debug)]
    struct TestBatchInfo;

    impl BatchInfo for TestBatchInfo {
        fn try_from_after(_after: After) -> Result<Self, DomainError> {
            Ok(TestBatchInfo)
        }
    }

    /// Inner stage returning one prepared page of domain changes.
    struct MockInner {
        batch: Mutex<Option<ChangeBatch<TransactionChange, TestBatchInfo, ()>>>,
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
        ) -> Result<ChangeBatch<Self::Change, Self::BatchInfo, Self::Summary>, DomainError>
        {
            self.batch
                .lock()
                .expect("lock poisoned")
                .take()
                .ok_or(DomainError::Internal {
                    message: "no batch prepared".into(),
                })
        }
    }

    /// A rate table, or a way to fail.
    /// A quoted `(units, atto)` for a pair, or the error the lookup fails with.
    type Quote = Result<(u64, u64), fn() -> ExchangeRateError>;

    struct TableSource {
        rates: HashMap<(Currency, Currency), Quote>,
        calls: Mutex<Vec<(Currency, Currency, DateTime<Utc>)>>,
    }

    impl ExchangeRateSource for TableSource {
        async fn rate(
            &self,
            source: Currency,
            quote: Currency,
            at: DateTime<Utc>,
        ) -> Result<Rate, ExchangeRateError> {
            self.calls.lock().expect("lock").push((source, quote, at));
            match self.rates.get(&(source, quote)) {
                Some(Ok((units, atto))) => Ok(Rate {
                    quote,
                    units: *units,
                    atto: *atto,
                    quoted_at: at,
                }),
                Some(Err(make)) => Err(make()),
                None => Err(ExchangeRateError::RateNotFound {
                    from: source as u16,
                    to: quote as u16,
                }),
            }
        }
    }

    fn unavailable() -> ExchangeRateError {
        ExchangeRateError::Timeout { timeout_secs: 5 }
    }

    fn unknown_currency() -> ExchangeRateError {
        ExchangeRateError::UnknownCurrency { code: 8 }
    }

    fn tx(id: &str, currency: Currency, base: u64, spending: bool) -> Transaction {
        let booked = DateTime::from_timestamp(1_757_548_800, 0).expect("valid");
        Transaction::new(
            id.to_string(),
            "dbc:GB:NWBK".to_string(),
            Money::new(currency, base, 0).expect("valid money"),
            Some(booked),
            Some(booked + Duration::days(1)),
            "a purchase".to_string(),
            TransactionStatus::TransactionStatusPosted,
            spending,
            false,
        )
    }

    fn stage(
        changes: Vec<TransactionChange>,
        rates: Vec<((Currency, Currency), Quote)>,
    ) -> (
        TransactionSyncExchangeRate<MockInner, TableSource>,
        Arc<TableSource>,
    ) {
        let (stage, source, _) = stage_with_metrics(changes, rates);
        (stage, source)
    }

    fn stage_with_metrics(
        changes: Vec<TransactionChange>,
        rates: Vec<((Currency, Currency), Quote)>,
    ) -> (
        TransactionSyncExchangeRate<MockInner, TableSource>,
        Arc<TableSource>,
        Arc<Metrics>,
    ) {
        let inner = Arc::new(MockInner {
            batch: Mutex::new(Some(ChangeBatch {
                changes,
                state: BatchLoadingState::Finished(()),
            })),
        });
        let source = Arc::new(TableSource {
            rates: rates.into_iter().collect(),
            calls: Mutex::new(Vec::new()),
        });
        let metrics = Arc::new(Metrics::new());
        (
            TransactionSyncExchangeRate::new(inner, Arc::clone(&source), 4, Arc::clone(&metrics)),
            source,
            metrics,
        )
    }

    fn records_counted(metrics: &Metrics, outcome: &str) -> u64 {
        metrics
            .exchange_rate_records_total
            .get_or_create(&OutcomeLabel {
                outcome: outcome.to_string(),
            })
            .get()
    }

    fn options(settlement: Option<Currency>) -> LoadingOptions<TestBatchInfo> {
        LoadingOptions {
            batch_info: TestBatchInfo,
            end_timestamp: Utc::now(),
            settlement_currency: settlement,
            processing_version: Default::default(),
            bank_identifier: None,
        }
    }

    #[tokio::test]
    async fn a_foreign_record_is_converted_at_its_booking_instant() {
        let (stage, source) = stage(
            vec![TransactionChange::Added(tx(
                "t1",
                Currency::Euro,
                100,
                true,
            ))],
            vec![(
                (Currency::Euro, Currency::UsDollar),
                Ok((1, 100_000_000_000_000_000)),
            )],
        );
        let batch = stage
            .load_changes(
                "consent",
                "account",
                "token",
                options(Some(Currency::UsDollar)),
            )
            .await
            .expect("page");
        let s = batch.changes[0].settlement.as_ref().expect("converted");
        assert_eq!(s.amount.currency, Currency::UsDollar);
        assert_eq!((s.amount.base, s.amount.atto), (110, 0));
        assert_eq!(s.source, Currency::Euro);
        let calls = source.calls.lock().expect("lock");
        assert_eq!(calls.len(), 1);
        assert_eq!(
            calls[0].2.timestamp(),
            1_757_548_800,
            "quoted at initialization time, not settlement time"
        );
    }

    #[tokio::test]
    async fn a_same_currency_record_needs_no_call_and_gets_a_rate_of_one() {
        let (stage, source) = stage(
            vec![TransactionChange::Added(tx(
                "t1",
                Currency::UsDollar,
                42,
                true,
            ))],
            vec![],
        );
        let batch = stage
            .load_changes(
                "consent",
                "account",
                "token",
                options(Some(Currency::UsDollar)),
            )
            .await
            .expect("page");
        let s = batch.changes[0].settlement.as_ref().expect("settled");
        assert_eq!((s.amount.base, s.amount.atto), (42, 0));
        assert_eq!((s.rate.units, s.rate.atto), (1, 0));
        assert!(source.calls.lock().expect("lock").is_empty());
    }

    /// The record metric follows the plan: a foreign pair the service quotes
    /// at exactly one was looked up and converted, and is counted as such; only
    /// a record already in the settlement currency is `same_currency`.
    #[tokio::test]
    async fn a_foreign_rate_of_exactly_one_counts_as_converted() {
        let (stage, source, metrics) = stage_with_metrics(
            vec![
                TransactionChange::Added(tx("t1", Currency::Euro, 100, true)),
                TransactionChange::Added(tx("t2", Currency::UsDollar, 7, true)),
            ],
            vec![((Currency::Euro, Currency::UsDollar), Ok((1, 0)))],
        );
        let batch = stage
            .load_changes(
                "consent",
                "account",
                "token",
                options(Some(Currency::UsDollar)),
            )
            .await
            .expect("page");
        let foreign = batch.changes[0].settlement.as_ref().expect("converted");
        assert_eq!((foreign.rate.units, foreign.rate.atto), (1, 0));
        assert_eq!(foreign.amount.currency, Currency::UsDollar);
        assert_eq!(source.calls.lock().expect("lock").len(), 1);
        assert_eq!(records_counted(&metrics, "converted"), 1);
        assert_eq!(records_counted(&metrics, "same_currency"), 1);
    }

    #[tokio::test]
    async fn no_settlement_currency_means_no_conversion_and_no_call() {
        let (stage, source) = stage(
            vec![TransactionChange::Added(tx(
                "t1",
                Currency::Euro,
                100,
                true,
            ))],
            vec![],
        );
        let batch = stage
            .load_changes("consent", "account", "token", options(None))
            .await
            .expect("page");
        assert_eq!(
            batch.changes[0].settlement,
            Err(NotConverted::NoSettlementCurrency)
        );
        assert!(source.calls.lock().expect("lock").is_empty());
    }

    #[tokio::test]
    async fn removals_and_non_consumption_records_are_not_converted() {
        let (stage, source) = stage(
            vec![
                TransactionChange::Removed {
                    id: "gone".into(),
                    id_hash: [1u8; 32],
                },
                TransactionChange::Added(tx("t2", Currency::Euro, 5, false)),
            ],
            vec![],
        );
        let batch = stage
            .load_changes(
                "consent",
                "account",
                "token",
                options(Some(Currency::UsDollar)),
            )
            .await
            .expect("page");
        assert_eq!(batch.changes[0].settlement, Err(NotConverted::NoRecord));
        assert_eq!(
            batch.changes[1].settlement,
            Err(NotConverted::NotConsumption)
        );
        assert!(source.calls.lock().expect("lock").is_empty());
    }

    #[tokio::test]
    async fn a_retryable_failure_fails_the_request_rather_than_the_records() {
        let (stage, _) = stage(
            vec![TransactionChange::Added(tx(
                "t1",
                Currency::Euro,
                100,
                true,
            ))],
            vec![((Currency::Euro, Currency::UsDollar), Err(unavailable))],
        );
        let err = stage
            .load_changes(
                "consent",
                "account",
                "token",
                options(Some(Currency::UsDollar)),
            )
            .await
            .expect_err("must fail");
        assert!(
            matches!(err, DomainError::TemporarilyUnavailable { .. }),
            "reaches the consumer as UNAVAILABLE: {err:?}"
        );
    }

    #[tokio::test]
    async fn a_permanent_failure_serves_the_page_with_the_reason() {
        let (stage, _) = stage(
            vec![
                TransactionChange::Added(tx("t1", Currency::Lek, 100, true)),
                TransactionChange::Added(tx("t2", Currency::PoundSterling, 100, true)),
                TransactionChange::Added(tx("t3", Currency::Euro, 7, true)),
            ],
            vec![
                ((Currency::Lek, Currency::UsDollar), Err(unknown_currency)),
                // GBP→USD has no table entry: RateNotFound.
                (
                    (Currency::Euro, Currency::UsDollar),
                    Ok((0, 333_333_333_333_333_333)),
                ),
            ],
        );
        let batch = stage
            .load_changes(
                "consent",
                "account",
                "token",
                options(Some(Currency::UsDollar)),
            )
            .await
            .expect("page is served");
        assert_eq!(
            batch.changes[0].settlement,
            Err(NotConverted::UnsupportedPair)
        );
        assert_eq!(
            batch.changes[1].settlement,
            Err(NotConverted::RateUnavailable)
        );
        let s = batch.changes[2].settlement.as_ref().expect("converted");
        assert_eq!((s.amount.base, s.amount.atto), (2, 333_333_333_333_333_331));
    }
}
