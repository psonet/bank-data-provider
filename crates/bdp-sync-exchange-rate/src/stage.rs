//! The conversion decorator and the types it threads through the pipeline.

use std::collections::HashMap;
use std::sync::Arc;

use chrono::{DateTime, Utc};
use tracing::{debug, warn};

use bdp_exchange_rate::{
    convert, ConversionError, ExchangeRateError, ExchangeRateSource, Rate, RateQuery, RateSession,
    Tally,
};
use bdp_integration::error::DomainError;
use bdp_integration::transaction::{After, Transaction, TransactionChange, TransactionStatus};
use bdp_integration::types::{Currency, Money};
use bdp_integration::{
    BatchInfo, BatchLoadingState, ChangeBatch, LoadingOptions, TransactionSyncIntegration,
};
use bdp_metrics::{Metrics, OutcomeLabel};
use bdp_reference_rate::{ReferenceEvidence, ReferenceOutcome, ReferenceSession, ReferenceSkip};
use bdp_sync_commitment::{BatchCommitment, CommitmentChange};
use bdp_sync_prover::{CommitmentSummary, ProvedChange};

/// A pipeline item a stage can read a record out of.
///
/// A stage above the commitment stage needs the record's own fields —
/// identifier, amount, instants — which are wrapped differently depending
/// on how many stages have run. Rather than constrain the inner stage to
/// one concrete change type, this trait names the one thing required of
/// it. Defined here because this is the first stage above the commitment
/// stage; the fingerprint stage above it reads through the same seam.
pub trait HasRecord {
    /// The record this item concerns, or `None` when it carries no record.
    ///
    /// A removal names only a transaction id, so there is nothing to
    /// convert or fingerprint.
    fn record(&self) -> Option<&Transaction>;
}

impl HasRecord for TransactionChange {
    fn record(&self) -> Option<&Transaction> {
        match self {
            Self::Added(tx) | Self::Modified(tx) => Some(tx),
            Self::Removed { .. } => None,
        }
    }
}

impl<C: HasRecord> HasRecord for CommitmentChange<C> {
    fn record(&self) -> Option<&Transaction> {
        self.change.record()
    }
}

/// A pipeline item that carries this stage's verdict on a record: whether
/// it can be settled in the request's currency, and at what.
///
/// What the fingerprint stage reads before it claims: a record belongs in
/// a settlement batch only when it can be settled, so a record this stage
/// left without an amount — under a settlement currency — is not claimed.
pub trait HasSettlement {
    /// The settlement amount and rate, or why the record has none.
    fn settlement(&self) -> Result<&Settlement, NotConverted>;
}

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
    /// Not a consumption record; the provider converts spending only.
    NotConsumption,
    /// The record has not settled (it is not posted): a rate is taken at
    /// settlement, so there is nothing to convert yet.
    NotSettled,
    /// Posted, but carrying no settlement instant to quote at.
    NoQuoteInstant,
    /// The service does not quote this pair.
    UnsupportedPair,
    /// The pair is known but the service holds no rate for the instant.
    RateUnavailable,
    /// The service failed in a way retrying does not fix.
    ServiceError,
    /// `amount × rate` does not fit 64-bit units.
    AmountOverflow,
    /// The rate strayed from the central-bank reference by more than the
    /// deployment tolerates, under `refuse` mode (RFC-0018). The record
    /// still discloses the rate and its route in [`ConvertedChange::quoted`].
    RateOutOfTolerance,
    /// The reference check could not judge the rate — no route, a bank whose
    /// fetch failed, an instant outside the window, the check disabled — and
    /// under `refuse` mode only a checked rate settles a record
    /// (RFC-0018). The record still discloses the rate in
    /// [`ConvertedChange::quoted`], whose `reference` says why the check
    /// did not run.
    RateUnchecked,
}

impl NotConverted {
    /// A short stable label, for metric dimensions; the wire's own names.
    pub fn label(&self) -> &'static str {
        match self {
            Self::NoRecord => "no_record",
            Self::NotConsumption => "not_consumption",
            Self::NotSettled => "not_settled",
            Self::NoQuoteInstant => "no_quote_instant",
            Self::UnsupportedPair => "unsupported_pair",
            Self::RateUnavailable => "rate_unavailable",
            Self::ServiceError => "service_error",
            Self::AmountOverflow => "amount_overflow",
            Self::RateOutOfTolerance => "rate_out_of_tolerance",
            Self::RateUnchecked => "rate_unchecked",
        }
    }

    /// The reason a permanent lookup failure leaves on the record — one
    /// query's own failure, or the whole call's.
    fn from_permanent(error: &ExchangeRateError) -> Self {
        match error {
            ExchangeRateError::UnrepresentableCurrency { .. }
            | ExchangeRateError::UnknownCurrency { .. }
            | ExchangeRateError::UnsupportedSettlementCurrency { .. }
            | ExchangeRateError::Refused { .. } => Self::UnsupportedPair,
            // An item status this client does not know is, by the contract,
            // "no rate for this query".
            ExchangeRateError::RateNotFound { .. }
            | ExchangeRateError::UnknownItemStatus { .. } => Self::RateUnavailable,
            ExchangeRateError::RateOutOfTolerance { .. } => Self::RateOutOfTolerance,
            ExchangeRateError::RateUnchecked { .. } => Self::RateUnchecked,
            _ => Self::ServiceError,
        }
    }
}

/// The route a rate's reference was computed over (RFC-0018): indices into
/// the sync's [`ReferenceEvidence`] rows, in order from the record's
/// currency to the settlement currency.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ReferenceRoute(pub Vec<u32>);

/// The rate the service quoted for a record, and what the reference check
/// said of it. Present whenever a rate was obtained — also for a record
/// already in the settlement currency (rate one, `SameCurrency`), and for a
/// rate refused under `refuse` mode, whose `settlement` is
/// `Err(RateOutOfTolerance)` or `Err(RateUnchecked)` while the rate and
/// the route it was judged by, or the reason it had none, are still
/// disclosed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Quoted {
    /// The record's currency: what `rate` converts one unit of.
    pub source: Currency,
    /// The rate the service quoted.
    pub rate: Rate,
    /// The reference's route, or why there is none.
    pub reference: Result<ReferenceRoute, ReferenceSkip>,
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
    /// The quoted rate and its reference check, when a rate was obtained.
    /// `None` when nothing was quoted: no record, no settlement currency,
    /// not a consumption record, no instant, or a lookup that failed.
    pub quoted: Option<Quoted>,
}

/// The exchange-rate stage's summary: the wrapped stage's, plus the
/// reference evidence this sync's checks used (RFC-0018), for the prover.
#[derive(Debug, Clone)]
pub struct ConversionSummary<S> {
    /// The wrapped stage's summary.
    pub inner: S,
    /// The rows and sources the sync's references were computed from, in
    /// canonical order. `None` when nothing was checked.
    pub reference_evidence: Option<ReferenceEvidence>,
}

impl<S: CommitmentSummary> CommitmentSummary for ConversionSummary<S> {
    type Root = S::Root;

    fn into_parts(self) -> (BatchCommitment<S::Root>, Option<ReferenceEvidence>) {
        let (commitment, below) = self.inner.into_parts();
        // A stage below this one supplying evidence too would be a second
        // reference check; this one's is the one the prover gets.
        (commitment, self.reference_evidence.or(below))
    }
}

impl<C: HasRecord> HasRecord for ConvertedChange<C> {
    fn record(&self) -> Option<&Transaction> {
        self.change.record()
    }
}

impl<C> HasSettlement for ConvertedChange<C> {
    fn settlement(&self) -> Result<&Settlement, NotConverted> {
        self.settlement.as_ref().map_err(|reason| *reason)
    }
}

impl<C: ProvedChange> ProvedChange for ConvertedChange<C> {
    fn commitment_change(&self) -> &CommitmentChange<TransactionChange> {
        self.change.commitment_change()
    }
}

/// Per-sync state: the rate session, plus the inner stage's own state.
///
/// The session is the cache of rates the sync has obtained so far and the
/// tally of what its lookups cost. It is created when the sync starts
/// ([`BatchInfo::try_from_after`]) and travels from page to page in the
/// batch state, so a rate obtained for one page answers the next page's
/// records inside the same window, and the cache is gone when the sync is —
/// the stage owns its lifetime, and no source holds rates across syncs.
#[derive(Debug)]
pub struct ConversionBatchInfo<BI> {
    /// This sync's rate cache and lookup tally.
    pub session: Arc<RateSession>,
    /// The wrapped stage's batch state.
    pub inner: BI,
}

impl<BI: BatchInfo> BatchInfo for ConversionBatchInfo<BI> {
    fn try_from_after(after: After) -> Result<Self, DomainError> {
        Ok(Self {
            session: Arc::new(RateSession::new()),
            inner: BI::try_from_after(after)?,
        })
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
    metrics: Arc<Metrics>,
}

impl<B, R> TransactionSyncExchangeRate<B, R> {
    pub fn new(inner: Arc<B>, source: Arc<R>, metrics: Arc<Metrics>) -> Self {
        Self {
            inner,
            source,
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

    fn count_calls(&self, outcome: &str, by: u64) {
        self.metrics
            .exchange_rate_calls_total
            .get_or_create(&OutcomeLabel {
                outcome: outcome.to_string(),
            })
            .inc_by(by);
    }

    /// Turn what the session recorded for this page into metrics.
    fn report(&self, tally: Tally) {
        for call in tally.calls {
            self.metrics
                .exchange_rate_call_duration_seconds
                .observe(call.duration.as_secs_f64());
            self.count_calls(call.outcome, 1);
            if let Some(size) = call.batch_size {
                self.metrics
                    .exchange_rate_batch_size
                    .observe(f64::from(u32::try_from(size).unwrap_or(u32::MAX)));
            }
        }
        if tally.cache_hits > 0 {
            self.count_calls("cache_hit", tally.cache_hits);
        }
        if tally.unknown_statuses > 0 {
            self.metrics
                .exchange_rate_batch_unknown_status_total
                .inc_by(tally.unknown_statuses);
        }
    }
}

/// What one record needs from the service, decided before any call is made.
enum Plan {
    /// The record is already in the settlement currency: a rate of exactly
    /// one, decided here, no call made.
    SameCurrency(Settlement),
    /// Nothing to convert, and the reason the record will carry.
    Skip(NotConverted),
    /// Convert `amount` at the rate for `query`, which is the `query`-th
    /// distinct `(currency, instant)` of the page.
    Lookup { query: usize, amount: Money },
}

/// Decide a record's fate from the record and the request alone.
///
/// `queries` collects the distinct `(currency, instant)` pairs the page
/// needs, in first-seen order; a record that needs one is given its index,
/// so records at one instant are one query.
fn plan(
    record: Option<&Transaction>,
    quote: Currency,
    queries: &mut Vec<RateQuery>,
    index_of: &mut HashMap<RateQuery, usize>,
) -> Plan {
    let Some(tx) = record else {
        return Plan::Skip(NotConverted::NoRecord);
    };
    if !tx.is_spending {
        return Plan::Skip(NotConverted::NotConsumption);
    }
    // A rate is taken at settlement, so only a settled record has one. By
    // status rather than by the presence of a settlement date: some
    // providers stamp one on every record, posted or not — the claim path
    // tests it the same way (`bdp_sync_fingerprint::claim::request_for`).
    if !matches!(tx.status, TransactionStatus::TransactionStatusPosted) {
        return Plan::Skip(NotConverted::NotSettled);
    }
    let Some(at) = tx.settlement_date else {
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
    let key = RateQuery { source, at };
    let query = *index_of.entry(key).or_insert_with(|| {
        queries.push(key);
        queries.len() - 1
    });
    Plan::Lookup {
        query,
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

/// The record's reference from what the decorator recorded for its query:
/// the route resolved to indices into `evidence`, or the skip reason. A
/// query the decorator never saw (a source without the check) is
/// `Disabled`.
fn reference_of(
    evidence: &ReferenceEvidence,
    outcome: Option<&ReferenceOutcome>,
) -> Result<ReferenceRoute, ReferenceSkip> {
    match outcome {
        None => Err(ReferenceSkip::Disabled),
        Some(ReferenceOutcome::Skipped(reason)) => Err(*reason),
        Some(ReferenceOutcome::Checked(check)) => {
            let indices: Option<Vec<u32>> = check
                .hops
                .iter()
                .map(|hop| {
                    evidence
                        .index_of(hop)
                        .and_then(|index| u32::try_from(index).ok())
                })
                .collect();
            // Every hop the decorator recorded is in the session's evidence
            // by construction; a miss is a bug, reported as an absent
            // reference rather than a wrong route.
            let Some(indices) = indices else {
                warn!("a reference route's hop is missing from the session evidence");
                return Err(ReferenceSkip::Inconsistent);
            };
            Ok(ReferenceRoute(indices))
        }
    }
}

/// The page's rates, once the source has answered: one per distinct query,
/// or one reason for every record that needed a lookup.
enum Answers {
    /// Nothing was asked: no record on the page needed a rate.
    NoneNeeded,
    /// One answer per query, aligned with the page's distinct queries.
    PerQuery(Vec<Result<Rate, ExchangeRateError>>),
    /// The call failed permanently, so every looked-up record carries this.
    WholePage(NotConverted),
}

impl<B, R> TransactionSyncIntegration for TransactionSyncExchangeRate<B, R>
where
    B: TransactionSyncIntegration + 'static,
    B::Change: HasRecord,
    R: ExchangeRateSource + 'static,
{
    type BatchInfo = ConversionBatchInfo<B::BatchInfo>;
    type Change = ConvertedChange<B::Change>;
    type Summary = ConversionSummary<B::Summary>;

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
            worldwide_day,
            settlement_currency,
            processing_version,
            bank_identifier,
            referrer,
        } = options;
        let ConversionBatchInfo {
            session,
            inner: inner_batch_info,
        } = batch_info;

        let batch = self
            .inner
            .load_changes(
                consent_id,
                account_id,
                consent_token,
                LoadingOptions {
                    batch_info: inner_batch_info,
                    end_timestamp,
                    worldwide_day,
                    settlement_currency,
                    processing_version,
                    bank_identifier,
                    referrer,
                },
            )
            .await?;

        // Decide every record's fate before any call, in one place, and
        // collect what the page needs from the service: its distinct
        // (currency, instant) pairs, in page order.
        let mut queries: Vec<RateQuery> = Vec::new();
        let mut index_of: HashMap<RateQuery, usize> = HashMap::new();
        let plans: Vec<Plan> = batch
            .changes
            .iter()
            .map(|change| {
                plan(
                    change.record(),
                    settlement_currency,
                    &mut queries,
                    &mut index_of,
                )
            })
            .collect();

        // One lookup for the page. The source answers from the session's
        // cache what it can, asks the service for the rest, and records into
        // the session what it did; the tally becomes this page's metrics.
        let answers = if queries.is_empty() {
            Answers::NoneNeeded
        } else {
            let result = self
                .source
                .rates(&session, settlement_currency, &queries)
                .await;
            self.report(session.take_tally());
            match result {
                Ok(results) => {
                    debug_assert_eq!(results.len(), queries.len());
                    Answers::PerQuery(results)
                }
                // Retryable: fail the whole request rather than serve a
                // page whose amounts are merely missing for now. The
                // consumer's response to a permanent absence — skip the
                // record, move its cursor — is the wrong response to a
                // service that was restarting, and a failed request costs
                // it one retry. See the crate docs.
                Err(e) if e.is_retryable() => {
                    warn!(
                        consent_id,
                        account_id,
                        queries = queries.len(),
                        error = %e,
                        "exchange-rate lookup failed retryably; failing the request so it can be retried",
                    );
                    return Err(DomainError::TemporarilyUnavailable {
                        message: format!("exchange-rate service unavailable: {e}"),
                    });
                }
                // Not retryable — a settlement currency the service does
                // not quote into, a batch it refused as too large — is a
                // configuration or contract fault, which retrying only
                // repeats. The page is served, and every
                // record that needed a rate says why it has none.
                Err(e) => {
                    warn!(
                        consent_id,
                        account_id,
                        queries = queries.len(),
                        error = %e,
                        "exchange-rate lookup failed permanently; page carries no settlement amounts for the records that needed one",
                    );
                    Answers::WholePage(NotConverted::from_permanent(&e))
                }
            }
        };

        // RFC-0018: what the reference check said about each query, and the
        // rows and sources every route used, as the decorator recorded them
        // in the session. Routes are resolved against the evidence as it
        // stands after this page's lookups; the pipeline delivers every
        // change of a sync with its final page, so nothing joins the
        // evidence after a change has been given its route.
        let reference_session = ReferenceSession::of(&session);
        let evidence = reference_session.evidence();

        let changes: Vec<Self::Change> = batch
            .changes
            .into_iter()
            .zip(plans)
            .map(|(change, plan)| {
                // The metric outcome follows the plan, not the numbers: a
                // foreign pair whose rate happens to be exactly one was still
                // looked up and converted.
                let (settlement, quoted, outcome) = match plan {
                    Plan::SameCurrency(settled) => {
                        let quoted = Quoted {
                            source: settled.source,
                            rate: settled.rate.clone(),
                            reference: Err(ReferenceSkip::SameCurrency),
                        };
                        (Ok(settled), Some(quoted), "same_currency")
                    }
                    Plan::Skip(reason) => (Err(reason), None, reason.label()),
                    Plan::Lookup { query, amount } => {
                        let RateQuery { source, at } = queries[query];
                        let judged = reference_session.judged(source, settlement_currency, at);
                        let reference = reference_of(&evidence, judged.as_ref().map(|j| &j.outcome));
                        match &answers {
                            Answers::PerQuery(results) => match &results[query] {
                                Ok(rate) => match settle(source, &amount, rate.clone()) {
                                    Ok(settled) => {
                                        let quoted = Quoted {
                                            source,
                                            rate: rate.clone(),
                                            reference,
                                        };
                                        (Ok(settled), Some(quoted), "converted")
                                    }
                                    Err(reason) => (Err(reason), None, reason.label()),
                                },
                                Err(e) => {
                                    debug!(consent_id, account_id, error = %e, "record not converted");
                                    let reason = NotConverted::from_permanent(e);
                                    // A refused rate is still disclosed, with
                                    // the route it was judged by — or, for a
                                    // rate the check could not judge, the
                                    // reason it has none.
                                    let quoted = match (reason, judged) {
                                        (
                                            NotConverted::RateOutOfTolerance
                                            | NotConverted::RateUnchecked,
                                            Some(judged),
                                        ) => Some(Quoted {
                                            source,
                                            rate: judged.rate,
                                            reference,
                                        }),
                                        _ => None,
                                    };
                                    (Err(reason), quoted, reason.label())
                                }
                            },
                            Answers::WholePage(reason) => (Err(*reason), None, reason.label()),
                            Answers::NoneNeeded => {
                                unreachable!("a record planned for lookup put a query on the page")
                            }
                        }
                    }
                };
                self.count_record(outcome);

                ConvertedChange {
                    change,
                    settlement,
                    quoted,
                }
            })
            .collect();

        debug!(
            consent_id,
            account_id,
            page_size = changes.len(),
            queries = queries.len(),
            cached_rates = session.cached_rates(),
            converted = changes.iter().filter(|c| c.settlement.is_ok()).count(),
            "exchange-rate stage completed a page",
        );

        let state = match batch.state {
            BatchLoadingState::HasMore(next) => BatchLoadingState::HasMore(ConversionBatchInfo {
                session,
                inner: next,
            }),
            // The sync is done: everything its reference checks used goes up
            // to the prover with the commitment (RFC-0018).
            BatchLoadingState::Finished(summary) => {
                let evidence = reference_session.evidence();
                BatchLoadingState::Finished(ConversionSummary {
                    inner: summary,
                    reference_evidence: (!evidence.is_empty()).then_some(evidence),
                })
            }
        };

        Ok(ChangeBatch { changes, state })
    }
}

#[cfg(test)]
mod tests {
    use std::collections::HashMap;
    use std::sync::Mutex;

    use bdp_exchange_rate::{ReferenceConfig, ReferenceMode};
    use bdp_integration::transaction::TransactionStatus;
    use bdp_reference_rate::fake::{FakeBank, SteppedClock};
    use bdp_reference_rate::{CheckedExchangeRateSource, ReferenceRates};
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
            TransactionSyncExchangeRate::new(inner, Arc::clone(&source), Arc::clone(&metrics)),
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

    fn calls_counted(metrics: &Metrics, outcome: &str) -> u64 {
        metrics
            .exchange_rate_calls_total
            .get_or_create(&OutcomeLabel {
                outcome: outcome.to_string(),
            })
            .get()
    }

    fn options(settlement: Currency) -> LoadingOptions<ConversionBatchInfo<TestBatchInfo>> {
        LoadingOptions {
            batch_info: ConversionBatchInfo::try_from_after(After::StartDate(Utc::now()))
                .expect("a fresh session"),
            end_timestamp: Utc::now(),
            worldwide_day: bdp_integration::worldwide_day::utc_day_ending_at(Utc::now()),
            settlement_currency: settlement,
            processing_version: Default::default(),
            bank_identifier: None,
            referrer: None,
        }
    }

    /// A source implementing both methods, recording every `rates` call: the
    /// shape of the gRPC source and of a decorator over it, with a table
    /// behind it.
    struct BatchSource {
        table: TableSource,
        pages: Mutex<Vec<(Currency, Vec<RateQuery>)>>,
        /// A failure for the call as a whole, when set.
        fail_call: Option<fn() -> ExchangeRateError>,
    }

    impl ExchangeRateSource for BatchSource {
        async fn rate(
            &self,
            source: Currency,
            quote: Currency,
            at: DateTime<Utc>,
        ) -> Result<Rate, ExchangeRateError> {
            self.table.rate(source, quote, at).await
        }

        async fn rates(
            &self,
            session: &RateSession,
            quote: Currency,
            queries: &[RateQuery],
        ) -> bdp_exchange_rate::RatesResult {
            self.pages
                .lock()
                .expect("lock")
                .push((quote, queries.to_vec()));
            if let Some(make) = self.fail_call {
                session.record_call("failed", std::time::Duration::ZERO, Some(queries.len()));
                return Err(make());
            }
            let mut out = Vec::with_capacity(queries.len());
            for q in queries {
                out.push(self.table.rate(q.source, quote, q.at).await);
            }
            session.record_call("ok", std::time::Duration::ZERO, Some(queries.len()));
            Ok(out)
        }
    }

    fn batch_stage(
        changes: Vec<TransactionChange>,
        rates: Vec<((Currency, Currency), Quote)>,
        fail_call: Option<fn() -> ExchangeRateError>,
    ) -> (
        TransactionSyncExchangeRate<MockInner, BatchSource>,
        Arc<BatchSource>,
        Arc<Metrics>,
    ) {
        let inner = Arc::new(MockInner {
            batch: Mutex::new(Some(ChangeBatch {
                changes,
                state: BatchLoadingState::Finished(()),
            })),
        });
        let source = Arc::new(BatchSource {
            table: TableSource {
                rates: rates.into_iter().collect(),
                calls: Mutex::new(Vec::new()),
            },
            pages: Mutex::new(Vec::new()),
            fail_call,
        });
        let metrics = Arc::new(Metrics::new());
        (
            TransactionSyncExchangeRate::new(inner, Arc::clone(&source), Arc::clone(&metrics)),
            source,
            metrics,
        )
    }

    /// A posted consumption record that settled at `settled_secs`, the
    /// instant it is quoted at, booked a day before.
    fn tx_at(id: &str, currency: Currency, base: u64, settled_secs: i64) -> Transaction {
        let settled = DateTime::from_timestamp(settled_secs, 0).expect("valid");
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

    fn batch_too_large() -> ExchangeRateError {
        ExchangeRateError::BatchTooLarge
    }

    /// The page's distinct `(currency, instant)` pairs go to the source in
    /// one call, in page order; same-currency records, removals and
    /// non-consumption records are not among them; every record comes back
    /// in its place with the right outcome.
    #[tokio::test]
    async fn a_mixed_page_is_one_call_over_its_distinct_queries() {
        let t0 = 1_757_548_800;
        let (stage, source, metrics) = batch_stage(
            vec![
                TransactionChange::Added(tx_at("t1", Currency::Euro, 100, t0)),
                TransactionChange::Added(tx_at("t2", Currency::UsDollar, 42, t0)),
                TransactionChange::Added(tx_at("t3", Currency::Euro, 50, t0)),
                TransactionChange::Removed {
                    id: "gone".into(),
                    id_hash: [1u8; 32],
                },
                TransactionChange::Added(tx_at("t5", Currency::Lek, 9, t0)),
                TransactionChange::Added(tx_at("t6", Currency::Euro, 7, t0 + 60)),
                TransactionChange::Added(tx_at("t7", Currency::PoundSterling, 3, t0)),
                TransactionChange::Added(tx("t8", Currency::Euro, 1, false)),
            ],
            vec![
                (
                    (Currency::Euro, Currency::UsDollar),
                    Ok((1, 100_000_000_000_000_000)),
                ),
                ((Currency::Lek, Currency::UsDollar), Err(unknown_currency)),
                // GBP→USD has no table entry: RateNotFound.
            ],
            None,
        );
        let batch = stage
            .load_changes("consent", "account", "token", options(Currency::UsDollar))
            .await
            .expect("page");

        let pages = source.pages.lock().expect("lock");
        assert_eq!(pages.len(), 1, "one call for the page");
        let (quote, queries) = &pages[0];
        assert_eq!(*quote, Currency::UsDollar);
        let at = |secs: i64| DateTime::from_timestamp(secs, 0).expect("valid");
        assert_eq!(
            *queries,
            vec![
                RateQuery {
                    source: Currency::Euro,
                    at: at(t0)
                },
                RateQuery {
                    source: Currency::Lek,
                    at: at(t0)
                },
                RateQuery {
                    source: Currency::Euro,
                    at: at(t0 + 60)
                },
                RateQuery {
                    source: Currency::PoundSterling,
                    at: at(t0)
                },
            ],
            "distinct pairs in page order; t1 and t3 share one"
        );

        let s = |i: usize| &batch.changes[i].settlement;
        assert_eq!(
            (
                s(0).as_ref().expect("t1").amount.base,
                s(0).as_ref().expect("t1").amount.atto
            ),
            (110, 0)
        );
        assert_eq!(
            s(1).as_ref().expect("t2").rate,
            Rate::one(Currency::UsDollar, at(t0))
        );
        assert_eq!(s(2).as_ref().expect("t3").amount.base, 55);
        assert_eq!(*s(3), Err(NotConverted::NoRecord));
        assert_eq!(*s(4), Err(NotConverted::UnsupportedPair));
        assert_eq!(s(5).as_ref().expect("t6").rate.quoted_at, at(t0 + 60));
        assert_eq!(*s(6), Err(NotConverted::RateUnavailable));
        assert_eq!(*s(7), Err(NotConverted::NotConsumption));

        assert_eq!(records_counted(&metrics, "converted"), 3);
        assert_eq!(records_counted(&metrics, "same_currency"), 1);
        assert_eq!(records_counted(&metrics, "unsupported_pair"), 1);
        assert_eq!(records_counted(&metrics, "rate_unavailable"), 1);
        assert_eq!(calls_counted(&metrics, "ok"), 1);
    }

    /// A permanent failure of the call as a whole — a service that breaks
    /// the contract's batch bound — serves the page, every record that
    /// needed a rate saying the service failed; the rest are untouched.
    #[tokio::test]
    async fn a_permanent_call_failure_serves_the_page_with_service_error_on_the_looked_up_records()
    {
        let (stage, _, metrics) = batch_stage(
            vec![
                TransactionChange::Added(tx("t1", Currency::Euro, 100, true)),
                TransactionChange::Added(tx("t2", Currency::UsDollar, 42, true)),
            ],
            vec![(
                (Currency::Euro, Currency::UsDollar),
                Ok((1, 100_000_000_000_000_000)),
            )],
            Some(batch_too_large),
        );
        let batch = stage
            .load_changes("consent", "account", "token", options(Currency::UsDollar))
            .await
            .expect("page is served");
        assert_eq!(batch.changes[0].settlement, Err(NotConverted::ServiceError));
        assert!(
            batch.changes[1].settlement.is_ok(),
            "same currency needs no call"
        );
        assert_eq!(records_counted(&metrics, "service_error"), 1);
        assert_eq!(calls_counted(&metrics, "failed"), 1);
    }

    /// The session created when the sync starts is the one every page of
    /// that sync hands the source, and a fresh sync gets a fresh one.
    #[tokio::test]
    #[allow(clippy::panic)] // a test states what it expects of the inner stage
    async fn the_session_travels_with_the_batch_state_across_pages() {
        let (stage, _, _) = batch_stage(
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
            None,
        );
        // Make the inner stage report more pages so the state carries on.
        *stage.inner.batch.lock().expect("lock") = Some(ChangeBatch {
            changes: vec![TransactionChange::Added(tx(
                "t1",
                Currency::Euro,
                100,
                true,
            ))],
            state: BatchLoadingState::HasMore(TestBatchInfo),
        });
        let first = options(Currency::UsDollar);
        let session = Arc::clone(&first.batch_info.session);
        let batch = stage
            .load_changes("consent", "account", "token", first)
            .await
            .expect("page");
        let BatchLoadingState::HasMore(next) = batch.state else {
            panic!("the inner stage reported more pages");
        };
        assert!(
            Arc::ptr_eq(&next.session, &session),
            "the next page's state carries the same session"
        );
        let fresh = ConversionBatchInfo::<TestBatchInfo>::try_from_after(After::Cursor("c".into()))
            .expect("fresh");
        assert!(!Arc::ptr_eq(&fresh.session, &session));
    }

    #[tokio::test]
    async fn a_foreign_record_is_converted_at_its_settlement_instant() {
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
            .load_changes("consent", "account", "token", options(Currency::UsDollar))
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
            1_757_548_800 + 86_400,
            "quoted at settlement time, a day after initialization"
        );
    }

    /// Only a posted record is rated: a pending one carries a settlement
    /// date with some providers, and still gets no rate — foreign or not.
    #[tokio::test]
    async fn a_record_not_yet_settled_gets_no_rate_and_costs_no_call() {
        let pending = |id: &str, currency: Currency| {
            let mut record = tx(id, currency, 100, true);
            record.status = TransactionStatus::TransactionStatusPending;
            record
        };
        let mut cancelled = tx("t3", Currency::Euro, 100, true);
        cancelled.status = TransactionStatus::TransactionStatusCancelled;
        let mut no_settlement = tx("t4", Currency::Euro, 100, true);
        no_settlement.settlement_date = None;
        let (stage, source) = stage(
            vec![
                TransactionChange::Added(pending("t1", Currency::Euro)),
                TransactionChange::Added(pending("t2", Currency::UsDollar)),
                TransactionChange::Added(cancelled),
                TransactionChange::Added(no_settlement),
            ],
            vec![(
                (Currency::Euro, Currency::UsDollar),
                Ok((1, 100_000_000_000_000_000)),
            )],
        );
        let batch = stage
            .load_changes("consent", "account", "token", options(Currency::UsDollar))
            .await
            .expect("page");
        let reasons: Vec<_> = batch
            .changes
            .iter()
            .map(|c| c.settlement.as_ref().err().copied())
            .collect();
        assert_eq!(
            reasons,
            [
                Some(NotConverted::NotSettled),
                Some(NotConverted::NotSettled),
                Some(NotConverted::NotSettled),
                Some(NotConverted::NoQuoteInstant),
            ],
            "pending, pending in the settlement currency, cancelled, posted without a settlement time"
        );
        assert!(source.calls.lock().expect("lock").is_empty());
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
            .load_changes("consent", "account", "token", options(Currency::UsDollar))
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
            .load_changes("consent", "account", "token", options(Currency::UsDollar))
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
            .load_changes("consent", "account", "token", options(Currency::UsDollar))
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
            .load_changes("consent", "account", "token", options(Currency::UsDollar))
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
            .load_changes("consent", "account", "token", options(Currency::UsDollar))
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

    // ── the reference check (RFC-0018) ──────────────────────────────────

    const EUR: u16 = 978;
    const GBP: u16 = 826;
    const USD: u16 = 840;

    fn booked() -> DateTime<Utc> {
        DateTime::from_timestamp(1_757_548_800, 0).expect("valid")
    }

    /// The ECB publishing EUR/USD 1.10 and EUR/GBP 0.86 every business day
    /// around the records' booking day, under a fixed certificate.
    fn ecb() -> FakeBank {
        FakeBank::new(
            "ECB",
            pso_cbr_currency("EUR"),
            &[("EUR", "USD", "1.10"), ("EUR", "GBP", "0.86")],
        )
        .with_certificate(&[0x30, 0x01, 0xec], 1_700_000_000)
    }

    /// A reference over `bank` that has not fetched anything yet.
    fn unwarmed_reference(mode: ReferenceMode, bank: FakeBank) -> Arc<ReferenceRates<FakeBank>> {
        let clock = SteppedClock::starting(booked().date_naive());
        let config = ReferenceConfig {
            mode,
            ..ReferenceConfig::default()
        };
        ReferenceRates::builder(&config)
            .sources(vec![bank])
            .clock(clock.reader())
            .build()
    }

    async fn reference(mode: ReferenceMode) -> Arc<ReferenceRates<FakeBank>> {
        let rates = unwarmed_reference(mode, ecb());
        rates.warm_start().await;
        rates
    }

    fn pso_cbr_currency(code: &str) -> bdp_reference_rate::source::CbrCurrency {
        bdp_reference_rate::source::CbrCurrency::new(code).expect("currency")
    }

    type CheckedStage =
        TransactionSyncExchangeRate<MockInner, CheckedExchangeRateSource<TableSource, FakeBank>>;

    async fn checked_stage(
        changes: Vec<TransactionChange>,
        rates: Vec<((Currency, Currency), Quote)>,
        mode: ReferenceMode,
    ) -> (CheckedStage, Arc<Metrics>) {
        checked_stage_over(changes, rates, reference(mode).await)
    }

    fn checked_stage_over(
        changes: Vec<TransactionChange>,
        rates: Vec<((Currency, Currency), Quote)>,
        reference: Arc<ReferenceRates<FakeBank>>,
    ) -> (CheckedStage, Arc<Metrics>) {
        let inner = Arc::new(MockInner {
            batch: Mutex::new(Some(ChangeBatch {
                changes,
                state: BatchLoadingState::Finished(()),
            })),
        });
        let table = TableSource {
            rates: rates.into_iter().collect(),
            calls: Mutex::new(Vec::new()),
        };
        let source = Arc::new(CheckedExchangeRateSource::new(table, reference));
        let metrics = Arc::new(Metrics::new());
        (
            TransactionSyncExchangeRate::new(inner, source, Arc::clone(&metrics)),
            metrics,
        )
    }

    /// 1.16 USD per EUR: 545 bps over the ECB's 1.10.
    const BREACHING_EUR_USD: Quote = Ok((1, 160_000_000_000_000_000));

    /// The summary of the one page the mock inner serves.
    fn finished(
        state: BatchLoadingState<ConversionBatchInfo<TestBatchInfo>, ConversionSummary<()>>,
    ) -> ConversionSummary<()> {
        match state {
            BatchLoadingState::Finished(summary) => summary,
            BatchLoadingState::HasMore(_) => unreachable!("the mock inner finishes in one page"),
        }
    }

    #[tokio::test]
    async fn a_breaching_rate_under_refuse_is_delivered_with_the_rate_and_its_route() {
        let (stage, metrics) = checked_stage(
            vec![TransactionChange::Added(tx(
                "t1",
                Currency::Euro,
                100,
                true,
            ))],
            vec![((Currency::Euro, Currency::UsDollar), BREACHING_EUR_USD)],
            ReferenceMode::Refuse,
        )
        .await;
        let batch = stage
            .load_changes("c", "a", "tok", options(Currency::UsDollar))
            .await
            .expect("the page is served");
        let change = &batch.changes[0];
        assert_eq!(change.settlement, Err(NotConverted::RateOutOfTolerance));
        let quoted = change
            .quoted
            .as_ref()
            .expect("the refused rate is still disclosed");
        assert_eq!(
            (quoted.rate.units, quoted.rate.atto),
            (1, 160_000_000_000_000_000)
        );
        assert_eq!(quoted.source, Currency::Euro);
        assert_eq!(
            quoted.reference,
            Ok(ReferenceRoute(vec![0])),
            "one hop, the session's only row"
        );
        assert_eq!(records_counted(&metrics, "rate_out_of_tolerance"), 1);

        let summary = finished(batch.state);
        let evidence = summary
            .reference_evidence
            .expect("evidence goes up with the final page");
        assert_eq!(evidence.rows().len(), 1);
        assert_eq!(
            (evidence.rows()[0].base, evidence.rows()[0].quote),
            (EUR, USD)
        );
        assert_eq!(evidence.rows()[0].source_key, "ECB");
        assert_eq!(evidence.sources().len(), 1);
        assert_eq!(evidence.sources()[0].host, "ecb.example");
    }

    #[tokio::test]
    async fn under_warn_the_breaching_rate_is_applied_and_the_route_disclosed() {
        let (stage, metrics) = checked_stage(
            vec![TransactionChange::Added(tx(
                "t1",
                Currency::Euro,
                100,
                true,
            ))],
            vec![((Currency::Euro, Currency::UsDollar), BREACHING_EUR_USD)],
            ReferenceMode::Warn,
        )
        .await;
        let batch = stage
            .load_changes("c", "a", "tok", options(Currency::UsDollar))
            .await
            .expect("served");
        let change = &batch.changes[0];
        let settled = change.settlement.as_ref().expect("applied under warn");
        assert_eq!((settled.amount.base, settled.amount.atto), (116, 0));
        assert_eq!(
            change.quoted.as_ref().expect("quoted").reference,
            Ok(ReferenceRoute(vec![0]))
        );
        assert_eq!(records_counted(&metrics, "converted"), 1);
    }

    /// Under `refuse` only a checked rate settles a record. A rate the check
    /// could not judge — a pair no bank routes, an instant before the
    /// window — is delivered without an amount as `RateUnchecked`, and the
    /// quoted rate still travels with the reason the check did not run, so
    /// a reader sees what the enclave saw.
    #[tokio::test]
    async fn under_refuse_an_unchecked_rate_is_withheld_with_its_skip_disclosed() {
        let hundred_days_before = booked().timestamp() - 100 * 86_400;
        let (stage, metrics) = checked_stage(
            vec![
                TransactionChange::Added(tx("t1", Currency::Lek, 100, true)),
                TransactionChange::Added(tx_at(
                    "t2",
                    Currency::PoundSterling,
                    100,
                    hundred_days_before,
                )),
            ],
            vec![
                (
                    (Currency::Lek, Currency::UsDollar),
                    Ok((0, 11_000_000_000_000_000)),
                ),
                (
                    (Currency::PoundSterling, Currency::UsDollar),
                    Ok((1, 279_069_767_441_860_465)),
                ),
            ],
            ReferenceMode::Refuse,
        )
        .await;
        let batch = stage
            .load_changes("c", "a", "tok", options(Currency::UsDollar))
            .await
            .expect("the page is served");

        let no_route = &batch.changes[0];
        assert_eq!(no_route.settlement, Err(NotConverted::RateUnchecked));
        let quoted = no_route
            .quoted
            .as_ref()
            .expect("the rate is still disclosed");
        assert_eq!(
            (quoted.rate.units, quoted.rate.atto),
            (0, 11_000_000_000_000_000)
        );
        assert_eq!(quoted.reference, Err(ReferenceSkip::NoRoute));

        let outside_window = &batch.changes[1];
        assert_eq!(outside_window.settlement, Err(NotConverted::RateUnchecked));
        assert_eq!(
            outside_window.quoted.as_ref().expect("disclosed").reference,
            Err(ReferenceSkip::OutsideWindow)
        );

        assert_eq!(records_counted(&metrics, "rate_unchecked"), 2);
        assert!(
            finished(batch.state).reference_evidence.is_none(),
            "nothing was checked, so there is no evidence to hand up"
        );
    }

    fn one_eur_record() -> Vec<TransactionChange> {
        vec![TransactionChange::Added(tx(
            "t1",
            Currency::Euro,
            100,
            true,
        ))]
    }

    fn eur_at_the_reference() -> Vec<((Currency, Currency), Quote)> {
        vec![(
            (Currency::Euro, Currency::UsDollar),
            Ok((1, 100_000_000_000_000_000)),
        )]
    }

    /// Under `refuse`, a bank still due its first answer fails the request
    /// for a retry; once it has answered, the same page is served checked.
    #[tokio::test]
    async fn under_refuse_a_reference_still_due_fails_the_request_until_the_bank_answers() {
        let reference = unwarmed_reference(ReferenceMode::Refuse, ecb());
        let (stage, metrics) = checked_stage_over(
            one_eur_record(),
            eur_at_the_reference(),
            Arc::clone(&reference),
        );
        let err = stage
            .load_changes("c", "a", "tok", options(Currency::UsDollar))
            .await
            .expect_err("the request fails for a retry");
        assert!(
            matches!(err, DomainError::TemporarilyUnavailable { .. }),
            "{err:?}"
        );
        assert_eq!(records_counted(&metrics, "service_error"), 0);
        assert_eq!(records_counted(&metrics, "rate_unchecked"), 0);

        reference.tick().await;
        let (stage, _) = checked_stage_over(one_eur_record(), eur_at_the_reference(), reference);
        let batch = stage
            .load_changes("c", "a", "tok", options(Currency::UsDollar))
            .await
            .expect("the page is served");
        assert!(batch.changes[0].settlement.is_ok());
        assert!(
            batch.changes[0]
                .quoted
                .as_ref()
                .expect("disclosed")
                .reference
                .is_ok(),
            "checked against the ECB"
        );
    }

    /// Under `refuse`, a bank whose fetch failed is absent, not awaited: the
    /// rate is withheld as unchecked and the page is served.
    #[tokio::test]
    async fn under_refuse_a_bank_whose_fetch_failed_leaves_the_rate_unchecked() {
        let bank = ecb();
        bank.set_failing(true);
        let reference = unwarmed_reference(ReferenceMode::Refuse, bank);
        reference.warm_start().await;
        let (stage, metrics) =
            checked_stage_over(one_eur_record(), eur_at_the_reference(), reference);
        let batch = stage
            .load_changes("c", "a", "tok", options(Currency::UsDollar))
            .await
            .expect("the page is served");
        assert_eq!(
            batch.changes[0].settlement,
            Err(NotConverted::RateUnchecked)
        );
        assert_eq!(
            batch.changes[0]
                .quoted
                .as_ref()
                .expect("disclosed")
                .reference,
            Err(ReferenceSkip::Unavailable)
        );
        assert_eq!(records_counted(&metrics, "rate_unchecked"), 1);
    }

    /// The same page under `warn`: the rates are applied, and the skip is
    /// still on the record for a reader to weigh.
    #[tokio::test]
    async fn under_warn_an_unchecked_rate_is_applied_with_its_skip_disclosed() {
        let (stage, metrics) = checked_stage(
            vec![TransactionChange::Added(tx("t1", Currency::Lek, 100, true))],
            vec![(
                (Currency::Lek, Currency::UsDollar),
                Ok((0, 11_000_000_000_000_000)),
            )],
            ReferenceMode::Warn,
        )
        .await;
        let batch = stage
            .load_changes("c", "a", "tok", options(Currency::UsDollar))
            .await
            .expect("served");
        let change = &batch.changes[0];
        let settled = change.settlement.as_ref().expect("applied under warn");
        assert_eq!(
            (settled.amount.base, settled.amount.atto),
            (1, 100_000_000_000_000_000)
        );
        assert_eq!(
            change.quoted.as_ref().expect("quoted").reference,
            Err(ReferenceSkip::NoRoute)
        );
        assert_eq!(records_counted(&metrics, "converted"), 1);
        assert_eq!(records_counted(&metrics, "rate_unchecked"), 0);
    }

    /// A record already in the settlement currency has rate one and nothing
    /// to check: `refuse` settles it as `warn` does.
    #[tokio::test]
    async fn under_refuse_a_same_currency_record_needs_no_check_and_is_settled() {
        let (stage, metrics) = checked_stage(
            vec![TransactionChange::Added(tx(
                "t1",
                Currency::UsDollar,
                42,
                true,
            ))],
            vec![],
            ReferenceMode::Refuse,
        )
        .await;
        let batch = stage
            .load_changes("c", "a", "tok", options(Currency::UsDollar))
            .await
            .expect("served");
        let change = &batch.changes[0];
        let settled = change.settlement.as_ref().expect("settled at one");
        assert_eq!((settled.amount.base, settled.amount.atto), (42, 0));
        assert_eq!(
            change.quoted.as_ref().expect("quoted").reference,
            Err(ReferenceSkip::SameCurrency)
        );
        assert_eq!(records_counted(&metrics, "same_currency"), 1);
    }

    #[tokio::test]
    async fn routes_index_the_sessions_rows_in_canonical_order() {
        // GBP -> USD routes through EUR: EUR/GBP then EUR/USD. Sorted by
        // (source, base, quote) the session's rows are [EUR/GBP, EUR/USD].
        let (stage, _) = checked_stage(
            vec![
                TransactionChange::Added(tx("t1", Currency::Euro, 100, true)),
                TransactionChange::Added(tx("t2", Currency::PoundSterling, 100, true)),
                TransactionChange::Added(tx("t3", Currency::UsDollar, 100, true)),
            ],
            vec![
                (
                    (Currency::Euro, Currency::UsDollar),
                    Ok((1, 100_000_000_000_000_000)),
                ),
                (
                    (Currency::PoundSterling, Currency::UsDollar),
                    Ok((1, 279_069_767_441_860_465)),
                ),
            ],
            ReferenceMode::Refuse,
        )
        .await;
        let batch = stage
            .load_changes("c", "a", "tok", options(Currency::UsDollar))
            .await
            .expect("served");
        let reference = |i: usize| {
            batch.changes[i]
                .quoted
                .as_ref()
                .expect("quoted")
                .reference
                .clone()
        };
        assert_eq!(
            reference(0),
            Ok(ReferenceRoute(vec![1])),
            "EUR/USD is the second row"
        );
        assert_eq!(
            reference(1),
            Ok(ReferenceRoute(vec![0, 1])),
            "EUR/GBP then EUR/USD"
        );
        assert_eq!(reference(2), Err(ReferenceSkip::SameCurrency));
        assert!(batch.changes.iter().all(|c| c.settlement.is_ok()));
        let summary = finished(batch.state);
        let evidence = summary.reference_evidence.expect("evidence");
        assert_eq!(evidence.rows().len(), 2);
        assert_eq!(
            (evidence.rows()[0].quote, evidence.rows()[1].quote),
            (GBP, USD)
        );
    }

    #[tokio::test]
    async fn a_source_without_the_check_leaves_records_disabled_and_hands_up_no_evidence() {
        let (stage, _) = stage(
            vec![
                TransactionChange::Added(tx("t1", Currency::Euro, 100, true)),
                TransactionChange::Added(tx("t2", Currency::UsDollar, 100, true)),
                TransactionChange::Added(tx("t3", Currency::Euro, 100, false)),
            ],
            vec![(
                (Currency::Euro, Currency::UsDollar),
                Ok((1, 100_000_000_000_000_000)),
            )],
        );
        let batch = stage
            .load_changes("c", "a", "tok", options(Currency::UsDollar))
            .await
            .expect("served");
        assert_eq!(
            batch.changes[0].quoted.as_ref().expect("quoted").reference,
            Err(ReferenceSkip::Disabled)
        );
        assert_eq!(
            batch.changes[1].quoted.as_ref().expect("quoted").reference,
            Err(ReferenceSkip::SameCurrency)
        );
        assert!(
            batch.changes[2].quoted.is_none(),
            "nothing quoted for a non-consumption record"
        );
        let summary = finished(batch.state);
        assert!(summary.reference_evidence.is_none());
    }
}
