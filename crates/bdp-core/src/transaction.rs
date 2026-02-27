//! Generic pagination orchestrator for the sync pipeline.
//!
//! Handles consent resolution, pagination loop, and channel-based streaming.
//! Generic over any `TransactionSyncIntegration` pipeline — does not know
//! about commitment trees, proofs, or attestation.

use std::future::Future;
use std::sync::Arc;

use tracing::{info, warn};

use bdp_integration::transaction::{After, TransactionChange};
use bdp_integration::DomainError;
use bdp_integration::{
    BatchInfo, BatchLoadingState, ConsentOperations, LoadingOptions, TransactionSyncIntegration,
};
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
}

impl<C, P> TransactionSyncOrchestrator<C, P> {
    pub fn new(consent_operations: Arc<C>, pipeline: Arc<P>) -> Self {
        Self {
            consent_operations,
            pipeline,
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
    ) -> Result<SyncHandle<P::Change, P::Summary>, DomainError> {
        info!(consent_id, account_id, "Loading transactions");

        // Resolve auth once before the pagination loop
        let consent_token = self
            .consent_operations
            .get_auth_token(consent_id)
            .await?
            .ok_or_else(|| {
                warn!(
                    consent_id,
                    "Consent token unavailable for transaction loading"
                );
                DomainError::ConsentTokenUnavailable {
                    consent_id: consent_id.to_string(),
                }
            })?;

        let (tx, rx) = mpsc::channel(CHANNEL_BUFFER);

        let pipeline = self.pipeline.clone();
        let consent_id = consent_id.to_string();
        let account_id = account_id.to_string();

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
