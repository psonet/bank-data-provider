//! Generic pagination orchestrator for the sync pipeline.
//!
//! Handles consent resolution, pagination loop, and channel-based streaming.
//! Generic over any `TransactionSyncIntegration` pipeline — does not know
//! about commitment trees, proofs, or attestation.

use std::future::Future;
use std::sync::Arc;
use std::time::Instant;

use tracing::{info, warn};

use bdp_integration::processing_version::ProcessingVersion;
use bdp_integration::transaction::{After, TransactionChange};
use bdp_integration::types::Currency;
use bdp_integration::DomainError;
use bdp_integration::{
    BatchInfo, BatchLoadingState, ConsentOperations, LoadingOptions, TransactionSyncIntegration,
};
use bdp_metrics::{Metrics, OutcomeLabel};
use chrono::{DateTime, Utc};

use tokio::spawn;
use tokio::sync::mpsc;
use tokio::task::JoinHandle;

const CHANNEL_BUFFER: usize = 16;

// ── SyncHandle ──────────────────────────────────────────────────────────

/// Handle returned from [`TransactionSyncOrchestrator::load_transactions`].
///
/// Allows the caller to consume the change stream and await the session
/// summary. Generic over the change type `C` and the summary type `S`.
pub struct SyncHandle<C, S> {
    /// Stream of changes produced by the pipeline.
    pub changes: mpsc::Receiver<C>,
    /// Resolves to the session summary on completion, or an error.
    /// The summary type is defined by the outermost pipeline stage
    /// (e.g. `BatchCommitment` when the pipeline ends with the
    /// commitment stage).
    pub completion: JoinHandle<Result<S, DomainError>>,
}

// ── TransactionSyncOrchestrator ─────────────────────────────────────────

/// Generic pagination orchestrator for the sync pipeline.
///
/// Resolves authentication once via [`ConsentOperations`], then runs the
/// pagination loop over any [`TransactionSyncIntegration`] pipeline,
/// streaming each change through a bounded channel with backpressure.
///
/// The orchestrator does not know about commitment trees, proofs, or
/// attestation — those are handled by pipeline wrappers that implement
/// `TransactionSyncIntegration` with progressively richer change and
/// summary types.
///
/// # Type Parameters
///
/// - `C`: [`ConsentOperations`] — resolves consent auth tokens.
/// - `P`: [`TransactionSyncIntegration`] — the composed pipeline that
///   produces changes (e.g. `TransactionSyncCommitment` wrapping
///   `TransactionSyncAdapter`).
pub struct TransactionSyncOrchestrator<C, P> {
    consent_operations: Arc<C>,
    pipeline: Arc<P>,
    metrics: Arc<Metrics>,
}

impl<C, P> TransactionSyncOrchestrator<C, P> {
    pub fn new(consent_operations: Arc<C>, pipeline: Arc<P>, metrics: Arc<Metrics>) -> Self {
        Self {
            consent_operations,
            pipeline,
            metrics,
        }
    }
}

impl<C, P> TransactionSyncOrchestrator<C, P>
where
    C: ConsentOperations + 'static,
    P: TransactionSyncIntegration + 'static,
    P::Change: 'static,
    P::Summary: 'static,
{
    /// Start a streaming transaction change load.
    ///
    /// Resolves authentication once via `ConsentOperations::get_auth_token`
    /// before starting the pagination loop. For each batch returned by the
    /// pipeline, every change is sent through a bounded channel.
    ///
    /// Returns a [`SyncHandle`] with the change stream and a completion
    /// handle that resolves to the session summary (defined by the
    /// outermost pipeline stage's `Summary` type).
    pub async fn load_transactions(
        self: &Arc<Self>,
        consent_id: &str,
        account_id: &str,
        after: After,
        end_timestamp: DateTime<Utc>,
        worldwide_day: u64,
        settlement_currency: Currency,
        referrer: Option<[u8; 20]>,
    ) -> Result<SyncHandle<P::Change, P::Summary>, DomainError> {
        info!(
            consent_id,
            account_id,
            worldwide_day,
            settlement_currency = settlement_currency.as_str(),
            "Loading transactions"
        );

        self.metrics.orchestrator_syncs_total.inc();

        // Resolve auth once before the pagination loop
        let consent_token = match self.consent_operations.get_auth_token(consent_id).await {
            Ok(Some(token)) => {
                self.metrics
                    .orchestrator_auth_total
                    .get_or_create(&OutcomeLabel {
                        outcome: "success".to_string(),
                    })
                    .inc();
                token
            }
            Ok(None) => {
                self.metrics
                    .orchestrator_auth_total
                    .get_or_create(&OutcomeLabel {
                        outcome: "failure".to_string(),
                    })
                    .inc();
                warn!(
                    consent_id,
                    "Consent token unavailable for transaction loading"
                );
                return Err(DomainError::ReauthorizationRequired {
                    consent_id: consent_id.to_string(),
                });
            }
            Err(e) => {
                self.metrics
                    .orchestrator_auth_total
                    .get_or_create(&OutcomeLabel {
                        outcome: "failure".to_string(),
                    })
                    .inc();
                return Err(e);
            }
        };

        // Resolve bank identifier and processing version once before the pagination loop
        let processing_version = self
            .consent_operations
            .get_processing_version(consent_id)
            .await
            .unwrap_or_default();

        // Bank identifiers are mandatory (they feed downstream transaction
        // dedup), so resolution failures and missing values must fail the sync
        // instead of silently degrading to None. Providers guarantee
        // identifiers by excluding underivable accounts at listing time;
        // get_bank_identifier is the backstop for anything that slips through.
        let bank_identifier = self
            .consent_operations
            .get_bank_identifier(consent_id, account_id)
            .await?;

        info!(
            consent_id,
            account_id,
            %processing_version,
            bank_identifier_scheme = %bank_identifier.scheme,
            "Transaction sync context resolved",
        );

        let (tx, rx) = mpsc::channel(CHANNEL_BUFFER);

        let pipeline = Arc::clone(&self.pipeline);
        let metrics = Arc::clone(&self.metrics);
        let consent_id = consent_id.to_string();
        let account_id = account_id.to_string();
        let sync_start = Instant::now();

        let completion = spawn(async move {
            let mut batch_info = P::BatchInfo::try_from_after(after)?;
            let mut total_count: usize = 0;
            let mut batch_number: u32 = 0;

            loop {
                batch_number += 1;

                let batch = pipeline
                    .load_changes(
                        &consent_id,
                        &account_id,
                        &consent_token,
                        LoadingOptions {
                            batch_info,
                            end_timestamp,
                            worldwide_day,
                            settlement_currency,
                            processing_version,
                            bank_identifier: Some(bank_identifier.clone()),
                            referrer,
                        },
                    )
                    .await?;

                let batch_count = batch.changes.len();
                total_count += batch_count;

                info!(
                    consent_id,
                    account_id, batch_number, batch_count, total_count, "Change batch loaded",
                );

                // Emit changes through the channel
                for change in batch.changes {
                    metrics.orchestrator_transactions_total.inc();
                    if tx.send(change).await.is_err() {
                        warn!(
                            consent_id,
                            account_id, total_count, "Change stream channel closed by client",
                        );
                        return Err(DomainError::Internal {
                            message: "Failed to emit change: channel closed".to_string(),
                        });
                    }
                }

                match batch.state {
                    BatchLoadingState::HasMore(next_bi) => {
                        batch_info = next_bi;
                    }
                    BatchLoadingState::Finished(summary) => {
                        metrics
                            .orchestrator_sync_duration_seconds
                            .observe(sync_start.elapsed().as_secs_f64());
                        return Ok(summary);
                    }
                }
            }
        });

        Ok(SyncHandle {
            changes: rx,
            completion,
        })
    }
}

// ── Tests ──────────────────────────────────────────────────────────────────

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use bdp_integration::bank_identifier::BankIdentifier;
    use bdp_integration::consent::{
        ConsentExtendResult, ConsentInfo, ConsentInitResult, ConsentRecoverResult,
    };
    use bdp_integration::error::DomainError;
    use bdp_integration::processing_version::ProcessingVersion;
    use bdp_integration::transaction::{After, Cursor};
    use bdp_integration::{
        BatchInfo, BatchLoadingState, ChangeBatch, ConsentOperations, LoadingOptions,
        TransactionSyncIntegration,
    };
    use bdp_metrics::{Metrics, OutcomeLabel};
    use chrono::Utc;

    use super::TransactionSyncOrchestrator;

    // ── MockConsentOperations ───────────────────────────────────────────

    /// Returns a fixed token for all consent IDs.
    struct MockConsentOps {
        token: Option<String>,
        bank_identifier: Option<BankIdentifier>,
        processing_version: ProcessingVersion,
    }

    impl MockConsentOps {
        fn with_token(token: &str) -> Self {
            Self {
                token: Some(token.to_string()),
                bank_identifier: Some(BankIdentifier::new(
                    bdp_integration::bank_identifier::BankIdentifierScheme::Aba,
                    "021000021".to_string(),
                )),
                processing_version: ProcessingVersion::default(),
            }
        }

        fn without_token() -> Self {
            Self {
                token: None,
                ..Self::with_token("unused")
            }
        }

        fn without_bank_identifier(processing_version: ProcessingVersion) -> Self {
            Self {
                bank_identifier: None,
                processing_version,
                ..Self::with_token("token-xyz")
            }
        }
    }

    impl ConsentOperations for MockConsentOps {
        async fn initialize_consent(
            &self,
            _institution_id: &str,
            _country_code: &str,
            _installation_id: &str,
            _redirect_url: &str,
            _locale: &str,
        ) -> Result<ConsentInitResult, DomainError> {
            unimplemented!("not needed for orchestrator tests")
        }

        async fn get_consent(
            &self,
            _consent_id: &str,
            _force_refresh: bool,
        ) -> Result<ConsentInfo, DomainError> {
            unimplemented!("not needed for orchestrator tests")
        }

        async fn revoke_consent(&self, _consent_id: &str) -> Result<String, DomainError> {
            unimplemented!("not needed for orchestrator tests")
        }

        async fn recover_consent(
            &self,
            _consent_id: &str,
            _locale: &str,
        ) -> Result<ConsentRecoverResult, DomainError> {
            unimplemented!("not needed for orchestrator tests")
        }

        async fn get_auth_token(&self, _consent_id: &str) -> Result<Option<String>, DomainError> {
            Ok(self.token.clone())
        }

        async fn extend_consent(
            &self,
            _consent_id: &str,
            _user_confirmed_at: chrono::DateTime<Utc>,
        ) -> Result<ConsentExtendResult, DomainError> {
            unimplemented!("not needed for orchestrator tests")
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
            Ok(self.processing_version)
        }

        async fn delete_consent(&self, _consent_id: &str) -> Result<String, DomainError> {
            unimplemented!("not needed for orchestrator tests")
        }
    }

    // ── MockBatchInfo ───────────────────────────────────────────────────

    #[derive(Debug, Clone)]
    struct MockBatchInfo;

    impl BatchInfo for MockBatchInfo {
        fn try_from_after(_after: After) -> Result<Self, DomainError> {
            Ok(MockBatchInfo)
        }
    }

    // ── MockPipeline ────────────────────────────────────────────────────

    /// Returns a configurable set of changes in a single `Finished` batch.
    struct MockPipeline {
        change_count: usize,
    }

    impl MockPipeline {
        fn new(change_count: usize) -> Self {
            Self { change_count }
        }
    }

    impl TransactionSyncIntegration for MockPipeline {
        type BatchInfo = MockBatchInfo;
        type Change = String;
        type Summary = Cursor;

        async fn load_changes(
            &self,
            _consent_id: &str,
            _account_id: &str,
            _consent_token: &str,
            _options: LoadingOptions<MockBatchInfo>,
        ) -> Result<ChangeBatch<Self::Change, Self::BatchInfo, Self::Summary>, DomainError>
        {
            let changes: Vec<String> = (0..self.change_count)
                .map(|i| format!("change-{i}"))
                .collect();
            Ok(ChangeBatch {
                changes,
                state: BatchLoadingState::Finished("next-cursor".to_string()),
            })
        }
    }

    // ── Tests ────────────────────────────────────────────────────────────

    /// `orchestrator_syncs_total` must be incremented once per
    /// `load_transactions` call regardless of the change count.
    #[tokio::test]
    async fn test_orchestrator_metrics_syncs_total_incremented() {
        let metrics = Arc::new(Metrics::new());
        let consent_ops = Arc::new(MockConsentOps::with_token("token-xyz"));
        let pipeline = Arc::new(MockPipeline::new(2));
        let orchestrator = Arc::new(TransactionSyncOrchestrator::new(
            Arc::clone(&consent_ops),
            Arc::clone(&pipeline),
            Arc::clone(&metrics),
        ));

        let mut handle = orchestrator
            .load_transactions(
                "consent-1",
                "account-1",
                After::StartDate(Utc::now()),
                Utc::now(),
                20_260_910,
                bdp_integration::types::Currency::UsDollar,
                None,
            )
            .await
            .expect("load_transactions must succeed");

        // Drain the channel to allow the spawned task to complete.
        while handle.changes.recv().await.is_some() {}
        handle
            .completion
            .await
            .expect("completion task must not panic")
            .expect("completion must succeed");

        assert_eq!(
            metrics.orchestrator_syncs_total.get(),
            1,
            "orchestrator_syncs_total must be 1 after one load_transactions call"
        );
    }

    /// `orchestrator_transactions_total` must equal the total number of
    /// changes streamed through the channel.
    #[tokio::test]
    async fn test_orchestrator_metrics_transactions_total_incremented() {
        let metrics = Arc::new(Metrics::new());
        let consent_ops = Arc::new(MockConsentOps::with_token("token-xyz"));
        let pipeline = Arc::new(MockPipeline::new(3));
        let orchestrator = Arc::new(TransactionSyncOrchestrator::new(
            Arc::clone(&consent_ops),
            Arc::clone(&pipeline),
            Arc::clone(&metrics),
        ));

        let mut handle = orchestrator
            .load_transactions(
                "consent-1",
                "account-1",
                After::StartDate(Utc::now()),
                Utc::now(),
                20_260_910,
                bdp_integration::types::Currency::UsDollar,
                None,
            )
            .await
            .expect("load_transactions must succeed");

        // Drain the channel to allow the spawned task to complete.
        while handle.changes.recv().await.is_some() {}
        handle
            .completion
            .await
            .expect("completion task must not panic")
            .expect("completion must succeed");

        assert_eq!(
            metrics.orchestrator_transactions_total.get(),
            3,
            "orchestrator_transactions_total must equal the number of changes streamed"
        );
    }

    /// When `get_auth_token` returns `None`, `load_transactions` must return
    /// `DomainError::ReauthorizationRequired` and the auth failure counter
    /// must be incremented.
    #[tokio::test]
    async fn test_orchestrator_metrics_auth_failure_incremented_on_missing_token() {
        let metrics = Arc::new(Metrics::new());
        let consent_ops = Arc::new(MockConsentOps::without_token());
        let pipeline = Arc::new(MockPipeline::new(0));
        let orchestrator = Arc::new(TransactionSyncOrchestrator::new(
            Arc::clone(&consent_ops),
            Arc::clone(&pipeline),
            Arc::clone(&metrics),
        ));

        let result = orchestrator
            .load_transactions(
                "consent-no-token",
                "account-1",
                After::StartDate(Utc::now()),
                Utc::now(),
                20_260_910,
                bdp_integration::types::Currency::UsDollar,
                None,
            )
            .await;

        assert!(
            matches!(result, Err(DomainError::ReauthorizationRequired { .. })),
            "must return ReauthorizationRequired when auth token is absent"
        );

        let failure_count = metrics
            .orchestrator_auth_total
            .get_or_create(&OutcomeLabel {
                outcome: "failure".to_string(),
            })
            .get();
        assert_eq!(
            failure_count, 1,
            "orchestrator_auth_total{{outcome=failure}} must be 1 on token unavailable"
        );
    }

    /// When `get_auth_token` returns `Some(token)`, the auth success counter
    /// must be incremented.
    #[tokio::test]
    async fn test_orchestrator_metrics_auth_success_incremented() {
        let metrics = Arc::new(Metrics::new());
        let consent_ops = Arc::new(MockConsentOps::with_token("valid-token"));
        let pipeline = Arc::new(MockPipeline::new(0));
        let orchestrator = Arc::new(TransactionSyncOrchestrator::new(
            Arc::clone(&consent_ops),
            Arc::clone(&pipeline),
            Arc::clone(&metrics),
        ));

        let mut handle = orchestrator
            .load_transactions(
                "consent-1",
                "account-1",
                After::StartDate(Utc::now()),
                Utc::now(),
                20_260_910,
                bdp_integration::types::Currency::UsDollar,
                None,
            )
            .await
            .expect("load_transactions must succeed");

        // Drain and await completion.
        while handle.changes.recv().await.is_some() {}
        handle
            .completion
            .await
            .expect("completion task must not panic")
            .expect("completion must succeed");

        let success_count = metrics
            .orchestrator_auth_total
            .get_or_create(&OutcomeLabel {
                outcome: "success".to_string(),
            })
            .get();
        assert_eq!(
            success_count, 1,
            "orchestrator_auth_total{{outcome=success}} must be 1 on successful auth"
        );
    }

    /// Backstop: a consent whose provider resolves no bank identifier must
    /// fail the sync instead of degrading to None.
    #[tokio::test]
    async fn test_sync_fails_without_bank_identifier() {
        let consent_ops = Arc::new(MockConsentOps::without_bank_identifier(
            ProcessingVersion::WithBankIdentifierScheme,
        ));
        let orchestrator = Arc::new(TransactionSyncOrchestrator::new(
            consent_ops,
            Arc::new(MockPipeline::new(0)),
            Arc::new(Metrics::new()),
        ));

        let result = orchestrator
            .load_transactions(
                "consent-1",
                "account-1",
                After::StartDate(Utc::now()),
                Utc::now(),
                20_260_910,
                bdp_integration::types::Currency::UsDollar,
                None,
            )
            .await;

        assert!(matches!(
            result,
            Err(DomainError::BankIdentifierUnavailable { account_id, .. }) if account_id == "account-1"
        ));
    }
}
