//! Orchestrator of the raw transaction read (RFC-0021).
//!
//! A second, shorter path beside the sync pipeline:
//!
//! ```text
//! provider.load_raw(range)  →  range filter  →  stream
//! ```
//!
//! It resolves the consent's token and bank identifier as a sync does, then
//! pages the provider and streams what falls in the range. It reads and
//! writes no sync state, takes no lease and issues no cursor.

use std::collections::HashSet;
use std::sync::Arc;

use bdp_integration::transaction::Transaction;
use bdp_integration::DomainError;
use bdp_integration::{ConsentOperations, RawLoadingOptions, RawRecord, RawTransactionIntegration};
use bdp_metrics::{Metrics, OutcomeLabel};
use chrono::{DateTime, Utc};
use tokio::spawn;
use tokio::sync::mpsc;
use tokio::task::JoinHandle;
use tracing::{info, warn};

/// Records buffered between the provider paging and the reader. Bounded
/// (RS-C4), so a slow reader holds back the provider paging.
const CHANNEL_BUFFER: usize = 16;

/// Handle returned from [`RawTransactionOrchestrator::load_raw_transactions`].
pub struct RawReadHandle {
    /// The records of the range, in no specified order.
    pub records: mpsc::Receiver<RawRecord>,
    /// Resolves once the range is exhausted, or to the error that ended the
    /// read. A read that ends with an error is void: what was streamed
    /// before it is not a prefix the caller can resume from.
    pub completion: JoinHandle<Result<(), DomainError>>,
}

/// Runs a raw read over any [`RawTransactionIntegration`].
///
/// # Type Parameters
///
/// - `C`: [`ConsentOperations`] — resolves the consent's token and the
///   account's bank identifier.
/// - `R`: [`RawTransactionIntegration`] — the provider's date-range read.
pub struct RawTransactionOrchestrator<C, R> {
    consent_operations: Arc<C>,
    integration: Arc<R>,
    metrics: Arc<Metrics>,
}

impl<C, R> RawTransactionOrchestrator<C, R> {
    pub fn new(consent_operations: Arc<C>, integration: Arc<R>, metrics: Arc<Metrics>) -> Self {
        Self {
            consent_operations,
            integration,
            metrics,
        }
    }
}

/// Whether a record belongs to `[start, end)`: by its settlement time, or by
/// its initiation time when it has not settled. A record with neither does
/// not belong to any range.
fn in_range(tx: &Transaction, start: DateTime<Utc>, end: DateTime<Utc>) -> bool {
    tx.settlement_date
        .or(tx.initiation_date)
        .is_some_and(|t| start <= t && t < end)
}

/// The `outcome` label a failed raw read is counted under.
fn outcome_of(err: &DomainError) -> &'static str {
    match err {
        DomainError::ConsentNotFound { .. } => "consent_not_found",
        DomainError::InvalidConsentStatus { .. } => "invalid_consent_status",
        DomainError::InvalidRequest { .. } => "invalid_request",
        DomainError::ReauthorizationRequired { .. } => "reauthorization_required",
        DomainError::BankIdentifierUnavailable { .. } => "bank_identifier_unavailable",
        DomainError::ProviderError { .. } => "provider_error",
        DomainError::TemporarilyUnavailable { .. } => "temporarily_unavailable",
        DomainError::NotSupported { .. } => "not_supported",
        _ => "internal",
    }
}

fn count_outcome(metrics: &Metrics, outcome: &str) {
    metrics
        .raw_transactions_requests_total
        .get_or_create(&OutcomeLabel {
            outcome: outcome.to_string(),
        })
        .inc();
}

impl<C, R> RawTransactionOrchestrator<C, R>
where
    C: ConsentOperations + 'static,
    R: RawTransactionIntegration + 'static,
    R::Page: 'static,
{
    /// Start a raw read of `[start_timestamp, end_timestamp)`.
    ///
    /// Fails before any provider call when the range is empty or reversed,
    /// the consent is missing or not authorized, its token is gone, or the
    /// account's bank identifier cannot be resolved. Everything later is
    /// reported through [`RawReadHandle::completion`].
    pub async fn load_raw_transactions(
        self: &Arc<Self>,
        consent_id: &str,
        account_id: &str,
        start_timestamp: DateTime<Utc>,
        end_timestamp: DateTime<Utc>,
    ) -> Result<RawReadHandle, DomainError> {
        let resolved = self
            .resolve(consent_id, account_id, start_timestamp, end_timestamp)
            .await;
        let (consent_token, options) = match resolved {
            Ok(resolved) => resolved,
            Err(e) => {
                count_outcome(&self.metrics, outcome_of(&e));
                return Err(e);
            }
        };

        let (tx, rx) = mpsc::channel(CHANNEL_BUFFER);

        let integration = Arc::clone(&self.integration);
        let metrics = Arc::clone(&self.metrics);
        let consent_id = consent_id.to_string();
        let account_id = account_id.to_string();

        let completion = spawn(async move {
            let result = page_through(
                integration.as_ref(),
                &metrics,
                &consent_id,
                &account_id,
                &consent_token,
                options,
                &tx,
            )
            .await;
            match &result {
                Ok(Paged::Exhausted) => count_outcome(&metrics, "ok"),
                Ok(Paged::ReaderGone) => count_outcome(&metrics, "cancelled"),
                Err(e) => {
                    warn!(consent_id, account_id, error = %e, "Raw read failed");
                    count_outcome(&metrics, outcome_of(e));
                }
            }
            result.map(|_| ())
        });

        Ok(RawReadHandle {
            records: rx,
            completion,
        })
    }

    /// Check the range and resolve what every page needs: the token, the
    /// processing version and the bank identifier, each once.
    async fn resolve(
        &self,
        consent_id: &str,
        account_id: &str,
        start_timestamp: DateTime<Utc>,
        end_timestamp: DateTime<Utc>,
    ) -> Result<(String, RawLoadingOptions<R::Page>), DomainError> {
        if start_timestamp >= end_timestamp {
            return Err(DomainError::InvalidRequest {
                message: "start_timestamp must be earlier than end_timestamp".to_string(),
            });
        }

        info!(
            consent_id,
            account_id,
            start_timestamp = %start_timestamp.to_rfc3339(),
            end_timestamp = %end_timestamp.to_rfc3339(),
            "Loading raw transactions"
        );

        let consent_token = self
            .consent_operations
            .get_auth_token(consent_id)
            .await?
            .ok_or_else(|| {
                warn!(consent_id, "Consent token unavailable for a raw read");
                DomainError::ReauthorizationRequired {
                    consent_id: consent_id.to_string(),
                }
            })?;

        let processing_version = self
            .consent_operations
            .get_processing_version(consent_id)
            .await
            .unwrap_or_default();

        // A field of every `Transaction`, so it is resolved as in a sync and
        // its absence fails the read the same way.
        let bank_identifier = self
            .consent_operations
            .get_bank_identifier(consent_id, account_id)
            .await?;

        Ok((
            consent_token,
            RawLoadingOptions {
                start_timestamp,
                end_timestamp,
                processing_version,
                bank_identifier: Some(bank_identifier),
                page: None,
            },
        ))
    }
}

/// How the paging loop ended without an error.
enum Paged {
    /// The provider has no more pages for the range.
    Exhausted,
    /// The reader dropped the stream; nothing is left to do.
    ReaderGone,
}

/// Page the provider until the range is exhausted, sending each record that
/// falls in the range and was not sent before.
async fn page_through<R>(
    integration: &R,
    metrics: &Metrics,
    consent_id: &str,
    account_id: &str,
    consent_token: &str,
    first: RawLoadingOptions<R::Page>,
    tx: &mpsc::Sender<RawRecord>,
) -> Result<Paged, DomainError>
where
    R: RawTransactionIntegration,
{
    let start_timestamp = first.start_timestamp;
    let end_timestamp = first.end_timestamp;
    let processing_version = first.processing_version;
    let bank_identifier = first.bank_identifier;
    let mut page = first.page;

    // Providers that page by offset can repeat a record when the list
    // changes between pages. The id hash is kept, not the id: 32 bytes a
    // record, whatever the provider's ids look like.
    let mut sent: HashSet<[u8; 32]> = HashSet::new();
    let mut pages: u32 = 0;
    let mut returned: u64 = 0;

    loop {
        // A page can hold nothing to send (records outside the range, or
        // repeats), so a dropped reader is looked for here as well as on
        // a send.
        if tx.is_closed() {
            info!(
                consent_id,
                account_id, pages, returned, "Raw read stream closed by the reader"
            );
            return Ok(Paged::ReaderGone);
        }
        let asked = page.clone();
        let batch = integration
            .load_raw(
                consent_id,
                account_id,
                consent_token,
                RawLoadingOptions {
                    start_timestamp,
                    end_timestamp,
                    processing_version,
                    bank_identifier: bank_identifier.clone(),
                    page,
                },
            )
            .await?;
        pages += 1;
        metrics.raw_transactions_provider_pages_total.inc();

        for record in batch.records {
            if !in_range(&record.transaction, start_timestamp, end_timestamp) {
                continue;
            }
            // A record the provider gave no id cannot be told from another
            // one, so it is never taken for a repeat.
            if !record.transaction.id.is_empty() && !sent.insert(record.transaction.id_hash) {
                continue;
            }
            if tx.send(record).await.is_err() {
                info!(
                    consent_id,
                    account_id, pages, returned, "Raw read stream closed by the reader"
                );
                return Ok(Paged::ReaderGone);
            }
            returned += 1;
            metrics.raw_transactions_returned_total.inc();
        }

        let Some(next) = batch.next else {
            info!(consent_id, account_id, pages, returned, "Raw read finished");
            return Ok(Paged::Exhausted);
        };
        if asked.as_ref() == Some(&next) {
            return Err(DomainError::ProviderError {
                message: format!(
                    "the provider's paging did not advance after {pages} page(s): {next:?}"
                ),
            });
        }
        page = Some(next);
    }
}

// ── Tests ──────────────────────────────────────────────────────────────────

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::Arc;

    use bdp_integration::bank_identifier::{BankIdentifier, BankIdentifierScheme};
    use bdp_integration::consent::{
        ConsentExtendResult, ConsentInfo, ConsentInitResult, ConsentRecoverResult,
    };
    use bdp_integration::processing_version::ProcessingVersion;
    use bdp_integration::transaction::{Transaction, TransactionStatus};
    use bdp_integration::types::{Currency, Money};
    use bdp_integration::{
        ConsentOperations, Direction, DomainError, RawBatch, RawLoadingOptions, RawRecord,
        RawTransactionIntegration,
    };
    use bdp_metrics::{Metrics, OutcomeLabel};
    use chrono::{DateTime, Duration, TimeZone, Utc};

    use super::RawTransactionOrchestrator;

    // ── Consent operations ──────────────────────────────────────────────

    struct ConsentOps {
        token: Result<Option<String>, DomainError>,
        bank_identifier: Option<BankIdentifier>,
    }

    impl ConsentOps {
        fn authorized() -> Self {
            Self {
                token: Ok(Some("token".to_string())),
                bank_identifier: Some(BankIdentifier::new(
                    BankIdentifierScheme::Aba,
                    "021000021".to_string(),
                )),
            }
        }
    }

    impl ConsentOperations for ConsentOps {
        async fn initialize_consent(
            &self,
            _institution_id: &str,
            _country_code: &str,
            _installation_id: &str,
            _redirect_url: &str,
            _locale: &str,
        ) -> Result<ConsentInitResult, DomainError> {
            unimplemented!("not needed for raw read tests")
        }

        async fn get_consent(
            &self,
            _consent_id: &str,
            _force_refresh: bool,
        ) -> Result<ConsentInfo, DomainError> {
            unimplemented!("not needed for raw read tests")
        }

        async fn revoke_consent(&self, _consent_id: &str) -> Result<String, DomainError> {
            unimplemented!("not needed for raw read tests")
        }

        async fn recover_consent(
            &self,
            _consent_id: &str,
            _locale: &str,
        ) -> Result<ConsentRecoverResult, DomainError> {
            unimplemented!("not needed for raw read tests")
        }

        async fn get_auth_token(&self, consent_id: &str) -> Result<Option<String>, DomainError> {
            match &self.token {
                Ok(token) => Ok(token.clone()),
                Err(_) => Err(DomainError::ConsentNotFound {
                    consent_id: consent_id.to_string(),
                }),
            }
        }

        async fn extend_consent(
            &self,
            _consent_id: &str,
            _user_confirmed_at: DateTime<Utc>,
        ) -> Result<ConsentExtendResult, DomainError> {
            unimplemented!("not needed for raw read tests")
        }

        async fn get_bank_identifier(
            &self,
            consent_id: &str,
            account_id: &str,
        ) -> Result<BankIdentifier, DomainError> {
            self.bank_identifier
                .clone()
                .ok_or_else(|| DomainError::BankIdentifierUnavailable {
                    consent_id: consent_id.to_string(),
                    institution_id: "institution-1".to_string(),
                    account_id: account_id.to_string(),
                    reason: "none".to_string(),
                })
        }

        async fn get_processing_version(
            &self,
            _consent_id: &str,
        ) -> Result<ProcessingVersion, DomainError> {
            Ok(ProcessingVersion::default())
        }

        async fn delete_consent(&self, _consent_id: &str) -> Result<String, DomainError> {
            unimplemented!("not needed for raw read tests")
        }
    }

    // ── Provider ────────────────────────────────────────────────────────

    /// Serves fixed pages, one per call, and counts the calls. A page of
    /// `Err` fails the read at that page.
    struct Pages {
        pages: Vec<Result<Vec<RawRecord>, String>>,
        calls: AtomicUsize,
        /// Answer every call with the position it was asked for, as a
        /// provider that ignores its paging parameter would.
        stuck: bool,
    }

    impl Pages {
        fn of(pages: Vec<Result<Vec<RawRecord>, String>>) -> Self {
            Self {
                pages,
                calls: AtomicUsize::new(0),
                stuck: false,
            }
        }

        fn stuck(pages: Vec<Result<Vec<RawRecord>, String>>) -> Self {
            Self {
                stuck: true,
                ..Self::of(pages)
            }
        }
    }

    impl RawTransactionIntegration for Pages {
        type Page = usize;

        async fn load_raw(
            &self,
            _consent_id: &str,
            _account_id: &str,
            _consent_token: &str,
            options: RawLoadingOptions<usize>,
        ) -> Result<RawBatch<usize>, DomainError> {
            self.calls.fetch_add(1, Ordering::SeqCst);
            let index = options.page.unwrap_or(0);
            let records = self.pages[index]
                .clone()
                .map_err(|message| DomainError::TemporarilyUnavailable { message })?;
            let next = if self.stuck {
                Some(index)
            } else {
                (index + 1 < self.pages.len()).then_some(index + 1)
            };
            Ok(RawBatch { records, next })
        }
    }

    fn at(hour: u32) -> DateTime<Utc> {
        Utc.with_ymd_and_hms(2026, 9, 10, hour, 0, 0).unwrap()
    }

    fn record(
        id: &str,
        initiated: Option<DateTime<Utc>>,
        settled: Option<DateTime<Utc>>,
    ) -> RawRecord {
        RawRecord {
            transaction: Transaction::new(
                id.to_string(),
                "aba:021000021".to_string(),
                Money::new(Currency::UsDollar, 1, 0).unwrap(),
                initiated,
                settled,
                "name".to_string(),
                TransactionStatus::TransactionStatusPosted,
                true,
                false,
            ),
            direction: Direction::Outflow,
        }
    }

    fn orchestrator(
        consent_ops: ConsentOps,
        pages: Arc<Pages>,
        metrics: Arc<Metrics>,
    ) -> Arc<RawTransactionOrchestrator<ConsentOps, Pages>> {
        Arc::new(RawTransactionOrchestrator::new(
            Arc::new(consent_ops),
            pages,
            metrics,
        ))
    }

    fn outcome(metrics: &Metrics, outcome: &str) -> u64 {
        metrics
            .raw_transactions_requests_total
            .get_or_create(&OutcomeLabel {
                outcome: outcome.to_string(),
            })
            .get()
    }

    async fn read_all(
        orchestrator: &Arc<RawTransactionOrchestrator<ConsentOps, Pages>>,
        start: DateTime<Utc>,
        end: DateTime<Utc>,
    ) -> (Vec<String>, Result<(), DomainError>) {
        let mut handle = orchestrator
            .load_raw_transactions("consent-1", "account-1", start, end)
            .await
            .expect("the read must start");
        let mut ids = Vec::new();
        while let Some(record) = handle.records.recv().await {
            ids.push(record.transaction.id);
        }
        let completion = handle.completion.await.expect("the task must not panic");
        (ids, completion)
    }

    // ── Tests ───────────────────────────────────────────────────────────

    /// The range is `[start, end)` on the settlement time, or on the
    /// initiation time of a record that has not settled; a record with
    /// neither is left out.
    #[tokio::test]
    async fn test_the_range_is_applied_on_settlement_then_initiation() {
        let metrics = Arc::new(Metrics::new());
        let pages = Arc::new(Pages::of(vec![Ok(vec![
            record("before", Some(at(1)), Some(at(9) - Duration::seconds(1))),
            record("at-start", Some(at(1)), Some(at(9))),
            record("settled-inside", Some(at(1)), Some(at(10))),
            record("pending-inside", Some(at(11)), None),
            record("pending-before", Some(at(8)), None),
            record("at-end", Some(at(10)), Some(at(12))),
            record("undated", None, None),
        ])]));
        let orchestrator = orchestrator(
            ConsentOps::authorized(),
            Arc::clone(&pages),
            Arc::clone(&metrics),
        );

        let (ids, completion) = read_all(&orchestrator, at(9), at(12)).await;

        completion.expect("the read must finish");
        assert_eq!(ids, ["at-start", "settled-inside", "pending-inside"]);
        assert_eq!(metrics.raw_transactions_returned_total.get(), 3);
        assert_eq!(metrics.raw_transactions_provider_pages_total.get(), 1);
        assert_eq!(outcome(&metrics, "ok"), 1);
    }

    /// Every page is read, and a record a later page repeats is sent once.
    #[tokio::test]
    async fn test_pages_are_followed_and_a_repeated_id_is_sent_once() {
        let metrics = Arc::new(Metrics::new());
        let pages = Arc::new(Pages::of(vec![
            Ok(vec![
                record("a", Some(at(9)), None),
                record("b", Some(at(9)), None),
            ]),
            Ok(vec![
                record("b", Some(at(9)), None),
                record("c", Some(at(9)), None),
            ]),
            Ok(vec![]),
        ]));
        let orchestrator = orchestrator(
            ConsentOps::authorized(),
            Arc::clone(&pages),
            Arc::clone(&metrics),
        );

        let (ids, completion) = read_all(&orchestrator, at(9), at(12)).await;

        completion.expect("the read must finish");
        assert_eq!(ids, ["a", "b", "c"]);
        assert_eq!(pages.calls.load(Ordering::SeqCst), 3);
        assert_eq!(metrics.raw_transactions_provider_pages_total.get(), 3);
    }

    /// A page that fails ends the read with its error, after what the
    /// earlier pages held was streamed.
    #[tokio::test]
    async fn test_a_failing_page_ends_the_read_with_its_error() {
        let metrics = Arc::new(Metrics::new());
        let pages = Arc::new(Pages::of(vec![
            Ok(vec![record("a", Some(at(9)), None)]),
            Err("the provider is not ready".to_string()),
        ]));
        let orchestrator = orchestrator(ConsentOps::authorized(), pages, Arc::clone(&metrics));

        let (ids, completion) = read_all(&orchestrator, at(9), at(12)).await;

        assert_eq!(ids, ["a"]);
        assert!(matches!(
            completion,
            Err(DomainError::TemporarilyUnavailable { .. })
        ));
        assert_eq!(outcome(&metrics, "temporarily_unavailable"), 1);
        assert_eq!(outcome(&metrics, "ok"), 0);
    }

    /// An empty or reversed range is refused before the consent is read or
    /// the provider called.
    #[tokio::test]
    async fn test_an_empty_or_reversed_range_is_refused() {
        let metrics = Arc::new(Metrics::new());
        let pages = Arc::new(Pages::of(vec![Ok(vec![])]));
        let orchestrator = orchestrator(
            ConsentOps::authorized(),
            Arc::clone(&pages),
            Arc::clone(&metrics),
        );

        for (start, end) in [(at(9), at(9)), (at(12), at(9))] {
            let result = orchestrator
                .load_raw_transactions("consent-1", "account-1", start, end)
                .await;
            assert!(matches!(result, Err(DomainError::InvalidRequest { .. })));
        }
        assert_eq!(pages.calls.load(Ordering::SeqCst), 0);
        assert_eq!(outcome(&metrics, "invalid_request"), 2);
    }

    /// A consent without a token needs reauthorization; the provider is not
    /// called.
    #[tokio::test]
    async fn test_a_missing_token_requires_reauthorization() {
        let metrics = Arc::new(Metrics::new());
        let pages = Arc::new(Pages::of(vec![Ok(vec![])]));
        let orchestrator = orchestrator(
            ConsentOps {
                token: Ok(None),
                ..ConsentOps::authorized()
            },
            Arc::clone(&pages),
            Arc::clone(&metrics),
        );

        let result = orchestrator
            .load_raw_transactions("consent-1", "account-1", at(9), at(12))
            .await;

        assert!(matches!(
            result,
            Err(DomainError::ReauthorizationRequired { .. })
        ));
        assert_eq!(pages.calls.load(Ordering::SeqCst), 0);
        assert_eq!(outcome(&metrics, "reauthorization_required"), 1);
    }

    /// The consent lookup's own error is returned as it is.
    #[tokio::test]
    async fn test_an_unknown_consent_is_not_found() {
        let metrics = Arc::new(Metrics::new());
        let orchestrator = orchestrator(
            ConsentOps {
                token: Err(DomainError::ConsentNotFound {
                    consent_id: String::new(),
                }),
                ..ConsentOps::authorized()
            },
            Arc::new(Pages::of(vec![Ok(vec![])])),
            Arc::clone(&metrics),
        );

        let result = orchestrator
            .load_raw_transactions("consent-1", "account-1", at(9), at(12))
            .await;

        assert!(matches!(result, Err(DomainError::ConsentNotFound { .. })));
        assert_eq!(outcome(&metrics, "consent_not_found"), 1);
    }

    /// As in a sync, an account whose bank identifier cannot be resolved
    /// fails the read.
    #[tokio::test]
    async fn test_a_missing_bank_identifier_fails_the_read() {
        let orchestrator = orchestrator(
            ConsentOps {
                bank_identifier: None,
                ..ConsentOps::authorized()
            },
            Arc::new(Pages::of(vec![Ok(vec![])])),
            Arc::new(Metrics::new()),
        );

        let result = orchestrator
            .load_raw_transactions("consent-1", "account-1", at(9), at(12))
            .await;

        assert!(matches!(
            result,
            Err(DomainError::BankIdentifierUnavailable { .. })
        ));
    }

    /// A reader that drops the stream stops the paging; it is not counted
    /// as a failure.
    #[tokio::test]
    async fn test_a_dropped_reader_stops_the_paging() {
        let metrics = Arc::new(Metrics::new());
        let many = |prefix: &str| -> Vec<RawRecord> {
            (0..64)
                .map(|i| record(&format!("{prefix}-{i}"), Some(at(9)), None))
                .collect()
        };
        let pages = Arc::new(Pages::of(vec![Ok(many("a")), Ok(many("b")), Ok(many("c"))]));
        let orchestrator = orchestrator(
            ConsentOps::authorized(),
            Arc::clone(&pages),
            Arc::clone(&metrics),
        );

        let handle = orchestrator
            .load_raw_transactions("consent-1", "account-1", at(9), at(12))
            .await
            .expect("the read must start");
        drop(handle.records);
        handle
            .completion
            .await
            .expect("the task must not panic")
            .expect("a dropped reader is not an error");

        // The drop is seen before the first page or on its first send.
        assert!(pages.calls.load(Ordering::SeqCst) <= 1);
        assert_eq!(outcome(&metrics, "cancelled"), 1);
    }

    /// Pages that hold nothing to send (every record outside the range)
    /// give no send to fail on; the dropped reader is seen between pages.
    #[tokio::test]
    async fn test_a_dropped_reader_stops_paging_that_sends_nothing() {
        let metrics = Arc::new(Metrics::new());
        let outside = || vec![record("late", Some(at(20)), Some(at(20)))];
        let pages = Arc::new(Pages::of(vec![Ok(outside()), Ok(outside()), Ok(outside())]));
        let orchestrator = orchestrator(
            ConsentOps::authorized(),
            Arc::clone(&pages),
            Arc::clone(&metrics),
        );

        let handle = orchestrator
            .load_raw_transactions("consent-1", "account-1", at(9), at(12))
            .await
            .expect("the read must start");
        drop(handle.records);
        handle
            .completion
            .await
            .expect("the task must not panic")
            .expect("a dropped reader is not an error");

        assert!(pages.calls.load(Ordering::SeqCst) < 3);
        assert_eq!(outcome(&metrics, "cancelled"), 1);
    }

    /// A provider whose next position is the one it was just asked for
    /// would be paged forever; the read ends with an error instead.
    #[tokio::test]
    async fn test_paging_that_does_not_advance_ends_the_read() {
        let metrics = Arc::new(Metrics::new());
        let pages = Arc::new(Pages::stuck(vec![Ok(vec![record(
            "a",
            Some(at(1)),
            Some(at(10)),
        )])]));
        let orchestrator = orchestrator(ConsentOps::authorized(), pages.clone(), metrics);

        let (ids, completion) = read_all(&orchestrator, at(9), at(12)).await;

        assert_eq!(ids, vec!["a"]);
        assert!(
            matches!(completion, Err(DomainError::ProviderError { .. })),
            "got {completion:?}"
        );
        // The first call asks for no position, the second for the one the
        // first returned; the repeat is seen after the second.
        assert_eq!(pages.calls.load(Ordering::SeqCst), 2);
    }

    /// Records the provider gave no id share one id hash. They are distinct
    /// transactions, so none of them is dropped as a repeat.
    #[tokio::test]
    async fn test_records_without_an_id_are_not_taken_for_repeats() {
        let metrics = Arc::new(Metrics::new());
        let pages = Arc::new(Pages::of(vec![Ok(vec![
            record("", Some(at(1)), Some(at(10))),
            record("", Some(at(1)), Some(at(11))),
        ])]));
        let orchestrator = orchestrator(ConsentOps::authorized(), pages, metrics.clone());

        let (ids, completion) = read_all(&orchestrator, at(9), at(12)).await;

        assert_eq!(ids.len(), 2);
        assert!(completion.is_ok());
        assert_eq!(metrics.raw_transactions_returned_total.get(), 2);
    }
}
