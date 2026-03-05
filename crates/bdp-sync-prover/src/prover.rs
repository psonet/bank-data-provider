//! TEE prover pipeline stage (RFC-0004).
//!
//! Wraps any `TransactionSyncIntegration<Change = CommitmentChange<TransactionChange>>`
//! and enriches the pipeline with:
//!
//! 1. **Per-change Ed25519 signatures** — each proved change is signed
//!    with the enclave's deterministic signing key.
//! 2. **Attestation generation** — on the final batch, a TEE attestation
//!    report is produced binding the commitment root and public key to
//!    the enclave measurement.
//!
//! The prover is a separate pipeline stage so that commitment proof
//! generation (pure crypto, no hardware dependency) stays decoupled from
//! TEE attestation (hardware-bound, enclave lifecycle, remote attestation).

use std::fmt::Debug;
use std::sync::Arc;
use std::time::Instant;

use chrono::Utc;
use sha2::{Digest, Sha256};
use tracing::info;

use bdp_integration::error::DomainError;
use bdp_integration::transaction::TransactionChange;
use bdp_integration::{BatchLoadingState, ChangeBatch, LoadingOptions, TransactionSyncIntegration};
use bdp_metrics::{Metrics, OutcomeLabel};
use bdp_sync_commitment::{BatchCommitment, CommitmentChange};

use crate::attestation::AttestedBatchCommitment;
use crate::enclave::EnclaveOperations;
use crate::signing::{signing_payload, SignedChange};

// ── TransactionSyncProver ────────────────────────────────────────────────

/// TEE prover pipeline stage.
///
/// Sits between `TransactionSyncCommitment`
/// (which produces `CommitmentChange<TransactionChange>`) and the
/// orchestration layer.  Signs each proved change with the enclave's
/// Ed25519 key and generates a TEE attestation report at sync
/// completion.
///
/// # Type Parameters
///
/// - `B`: The inner pipeline stage — must produce
///   `CommitmentChange<TransactionChange>` as changes and
///   `BatchCommitment<R>` as the summary.
/// - `E`: The enclave implementation providing signing and attestation.
pub struct TransactionSyncProver<B, E> {
    inner: Arc<B>,
    enclave: Arc<E>,
    metrics: Arc<Metrics>,
}

impl<B, E> TransactionSyncProver<B, E> {
    pub fn new(inner: Arc<B>, enclave: Arc<E>, metrics: Arc<Metrics>) -> Self {
        Self {
            inner,
            enclave,
            metrics,
        }
    }
}

impl<B, E, R> TransactionSyncIntegration for TransactionSyncProver<B, E>
where
    B: TransactionSyncIntegration<
            Change = CommitmentChange<TransactionChange>,
            Summary = BatchCommitment<R>,
        > + 'static,
    R: AsRef<[u8]> + Clone + Debug + Send + Sync + 'static,
    E: EnclaveOperations + 'static,
{
    type BatchInfo = B::BatchInfo;
    type Change = SignedChange<CommitmentChange<TransactionChange>>;
    type Summary = AttestedBatchCommitment<R>;

    async fn load_changes(
        &self,
        consent_id: &str,
        account_id: &str,
        consent_token: &str,
        options: LoadingOptions<Self::BatchInfo>,
    ) -> Result<ChangeBatch<Self::Change, Self::BatchInfo, Self::Summary>, DomainError> {
        // Delegate to inner pipeline for proved changes.
        let batch = self
            .inner
            .load_changes(consent_id, account_id, consent_token, options)
            .await?;

        // Sign each proved change with the enclave's Ed25519 key.
        let signed_changes: Vec<SignedChange<CommitmentChange<TransactionChange>>> = batch
            .changes
            .into_iter()
            .map(|change| {
                let sig_start = Instant::now();
                let payload = signing_payload(&change);
                let signature = self
                    .enclave
                    .sign(&payload)
                    .map_err(|e| DomainError::Internal {
                        message: format!("enclave signing: {e}"),
                    })?;
                self.metrics
                    .prover_signature_duration_seconds
                    .observe(sig_start.elapsed().as_secs_f64());
                self.metrics.prover_signatures_total.inc();
                Ok(SignedChange { change, signature })
            })
            .collect::<Result<Vec<_>, DomainError>>()?;

        match batch.state {
            BatchLoadingState::HasMore(next_bi) => Ok(ChangeBatch {
                changes: signed_changes,
                state: BatchLoadingState::HasMore(next_bi),
            }),
            BatchLoadingState::Finished(summary) => {
                // Build report_data: [SHA-256(commitment_root) | public_key]
                let attestation_start = Instant::now();
                let mut report_data = [0u8; 64];
                let root_hash: [u8; 32] = Sha256::digest(summary.commitment_root.as_ref()).into();
                report_data[..32].copy_from_slice(&root_hash);
                report_data[32..64].copy_from_slice(&self.enclave.public_key());

                let attestation = match self.enclave.generate_attestation(&report_data) {
                    Ok(att) => {
                        self.metrics
                            .prover_attestation_duration_seconds
                            .observe(attestation_start.elapsed().as_secs_f64());
                        self.metrics
                            .prover_attestations_total
                            .get_or_create(&OutcomeLabel {
                                outcome: "success".to_string(),
                            })
                            .inc();
                        att
                    }
                    Err(e) => {
                        self.metrics
                            .prover_attestation_duration_seconds
                            .observe(attestation_start.elapsed().as_secs_f64());
                        self.metrics
                            .prover_attestations_total
                            .get_or_create(&OutcomeLabel {
                                outcome: "failure".to_string(),
                            })
                            .inc();
                        return Err(DomainError::Internal {
                            message: format!("attestation generation: {e}"),
                        });
                    }
                };

                let enclave_public_key = self.enclave.public_key();
                let sync_timestamp = Utc::now();

                info!(
                    consent_id,
                    account_id,
                    platform = ?attestation.platform,
                    enclave_type = %attestation.enclave_type,
                    enclave_public_key = hex::encode(enclave_public_key),
                    "Attestation report generated",
                );

                let attested_summary = AttestedBatchCommitment {
                    batch: summary,
                    attestation,
                    enclave_public_key,
                    sync_timestamp,
                };

                Ok(ChangeBatch {
                    changes: signed_changes,
                    state: BatchLoadingState::Finished(attested_summary),
                })
            }
        }
    }
}

// ── Tests ──────────────────────────────────────────────────────────────────

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use bdp_integration::error::DomainError;
    use bdp_integration::transaction::{After, Transaction, TransactionChange, TransactionStatus};
    use bdp_integration::types::{Currency, Money};
    use bdp_integration::{
        BatchInfo, BatchLoadingState, ChangeBatch, LoadingOptions, TransactionSyncIntegration,
    };
    use bdp_metrics::{Metrics, OutcomeLabel};
    use bdp_sync_commitment::{BatchCommitment, CommitmentChange, CommitmentProof};
    use chrono::Utc;

    use super::TransactionSyncProver;
    use crate::attestation::{AttestationReport, EnclaveType, TeePlatform};
    use crate::enclave::{EnclaveError, EnclaveOperations};

    // ── Fixtures ────────────────────────────────────────────────────────

    fn make_tx(id: &str) -> Transaction {
        Transaction::new(
            id.to_string(),
            "TESTBIC1".into(),
            Money {
                currency: Currency::Euro,
                base: 10,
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

    fn make_commitment_change(id: &str) -> CommitmentChange<TransactionChange> {
        CommitmentChange {
            change: TransactionChange::Added(make_tx(id)),
            prev_proof: None,
            curr_proof: CommitmentProof {
                proof_data: vec![0xAA; 16],
            },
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

    // ── MockInner ───────────────────────────────────────────────────────

    /// Mock inner integration that produces a fixed list of
    /// `CommitmentChange<TransactionChange>` in a single `Finished` batch.
    struct MockInner {
        changes: Vec<CommitmentChange<TransactionChange>>,
    }

    impl MockInner {
        fn new(changes: Vec<CommitmentChange<TransactionChange>>) -> Self {
            Self { changes }
        }
    }

    impl TransactionSyncIntegration for MockInner {
        type BatchInfo = MockBatchInfo;
        type Change = CommitmentChange<TransactionChange>;
        type Summary = BatchCommitment<Vec<u8>>;

        async fn load_changes(
            &self,
            _consent_id: &str,
            _account_id: &str,
            _consent_token: &str,
            _options: LoadingOptions<MockBatchInfo>,
        ) -> Result<ChangeBatch<Self::Change, Self::BatchInfo, Self::Summary>, DomainError>
        {
            let dummy_root = vec![0u8; 32];
            Ok(ChangeBatch {
                changes: self.changes.clone(),
                state: BatchLoadingState::Finished(BatchCommitment {
                    next_cursor: "cursor-1".to_string(),
                    commitment_root: dummy_root.clone(),
                    prev_commitment_root: dummy_root,
                    transaction_count: self.changes.len() as u64,
                }),
            })
        }
    }

    // ── MockEnclave ──────────────────────────────────────────────────────

    /// Minimal enclave that produces stub signatures and attestation reports.
    ///
    /// Signatures are 64 zero bytes. Attestation produces a trivial
    /// `AttestationReport` with `TeePlatform::Local` and empty report bytes.
    /// This avoids bringing in `bdp-sync-prover-local` as a dev-dependency,
    /// which would create a circular crate dependency.
    struct MockEnclave;

    impl EnclaveOperations for MockEnclave {
        fn enclave_type(&self) -> EnclaveType {
            EnclaveType {
                id: "mock-enclave".to_string(),
                version: "0.0.0".to_string(),
            }
        }

        fn generate_attestation(
            &self,
            report_data: &[u8; 64],
        ) -> Result<AttestationReport, EnclaveError> {
            Ok(AttestationReport {
                platform: TeePlatform::Local,
                enclave_type: self.enclave_type(),
                report: vec![],
                measurement: [0u8; 32],
                report_data: *report_data,
            })
        }

        fn sign(&self, _message: &[u8]) -> Result<Vec<u8>, EnclaveError> {
            // Return 64 zero bytes as a stub signature.
            Ok(vec![0u8; 64])
        }

        fn public_key(&self) -> [u8; 32] {
            [1u8; 32]
        }
    }

    // ── Tests ────────────────────────────────────────────────────────────

    /// After `load_changes` signs one `CommitmentChange`, `prover_signatures_total`
    /// must be 1.
    #[tokio::test]
    async fn test_prover_metrics_signatures_total_incremented() {
        let metrics = Arc::new(Metrics::new());
        let inner = Arc::new(MockInner::new(vec![make_commitment_change("tx-1")]));
        let enclave = Arc::new(MockEnclave);
        let prover = TransactionSyncProver::new(
            Arc::clone(&inner),
            Arc::clone(&enclave),
            Arc::clone(&metrics),
        );

        let batch_info = MockBatchInfo::try_from_after(After::StartDate(Utc::now()))
            .expect("try_from_after must succeed");

        TransactionSyncIntegration::load_changes(
            &prover,
            "consent-1",
            "account-1",
            "token-xyz",
            LoadingOptions {
                batch_info,
                end_timestamp: Utc::now(),
            },
        )
        .await
        .expect("load_changes must succeed");

        assert_eq!(
            metrics.prover_signatures_total.get(),
            1,
            "prover_signatures_total must be 1 after signing one change"
        );
    }

    /// After `load_changes` signs multiple `CommitmentChange` items, the
    /// `prover_signatures_total` counter must equal the number of changes.
    #[tokio::test]
    async fn test_prover_metrics_signatures_total_multiple_changes() {
        let metrics = Arc::new(Metrics::new());
        let inner = Arc::new(MockInner::new(vec![
            make_commitment_change("tx-1"),
            make_commitment_change("tx-2"),
            make_commitment_change("tx-3"),
        ]));
        let enclave = Arc::new(MockEnclave);
        let prover = TransactionSyncProver::new(
            Arc::clone(&inner),
            Arc::clone(&enclave),
            Arc::clone(&metrics),
        );

        let batch_info = MockBatchInfo::try_from_after(After::StartDate(Utc::now()))
            .expect("try_from_after must succeed");

        let result = TransactionSyncIntegration::load_changes(
            &prover,
            "consent-1",
            "account-1",
            "token-xyz",
            LoadingOptions {
                batch_info,
                end_timestamp: Utc::now(),
            },
        )
        .await
        .expect("load_changes must succeed");

        assert_eq!(result.changes.len(), 3, "expected 3 signed changes");
        assert_eq!(
            metrics.prover_signatures_total.get(),
            3,
            "prover_signatures_total must equal the number of changes signed"
        );
    }

    /// On a `Finished` batch, `prover_attestations_total{{outcome=success}}`
    /// must be incremented after a successful attestation generation.
    #[tokio::test]
    async fn test_prover_metrics_attestation_success_incremented() {
        let metrics = Arc::new(Metrics::new());
        let inner = Arc::new(MockInner::new(vec![make_commitment_change("tx-att")]));
        let enclave = Arc::new(MockEnclave);
        let prover = TransactionSyncProver::new(
            Arc::clone(&inner),
            Arc::clone(&enclave),
            Arc::clone(&metrics),
        );

        let batch_info = MockBatchInfo::try_from_after(After::StartDate(Utc::now()))
            .expect("try_from_after must succeed");

        TransactionSyncIntegration::load_changes(
            &prover,
            "consent-1",
            "account-1",
            "token-xyz",
            LoadingOptions {
                batch_info,
                end_timestamp: Utc::now(),
            },
        )
        .await
        .expect("load_changes must succeed");

        let success_count = metrics
            .prover_attestations_total
            .get_or_create(&OutcomeLabel {
                outcome: "success".to_string(),
            })
            .get();
        assert_eq!(
            success_count, 1,
            "prover_attestations_total{{outcome=success}} must be 1 after successful attestation"
        );
    }
}
