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

use crate::attestation::{AttestationReport, AttestedBatchCommitment, EnclaveType, TeePlatform};
use crate::enclave::{EnclaveError, EnclaveOperations};
use crate::signing::{signing_payload, ProvedChange, SignedChange};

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
/// - `B`: The inner pipeline stage — must produce changes that expose a
///   `CommitmentChange<TransactionChange>` via [`ProvedChange`] (the
///   commitment stage itself, or any stage wrapping it) and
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

impl<B, C, E, R> TransactionSyncIntegration for TransactionSyncProver<B, E>
where
    B: TransactionSyncIntegration<Change = C, Summary = BatchCommitment<R>> + 'static,
    C: ProvedChange + Send + Sync + 'static,
    R: AsRef<[u8]> + Clone + Debug + Send + Sync + 'static,
    E: EnclaveOperations + 'static,
{
    type BatchInfo = B::BatchInfo;
    type Change = SignedChange<C>;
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

        // Sign each proved change with the enclave's Ed25519 key.  The payload
        // covers the commitment change only, so a stage between the commitment
        // stage and this one cannot move a signature.
        let signed_changes: Vec<SignedChange<C>> = batch
            .changes
            .into_iter()
            .map(|change| {
                let sig_start = Instant::now();
                let payload = signing_payload(change.commitment_change());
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
    use super::*;
    use std::sync::Mutex;

    use bdp_integration::processing_version::ProcessingVersion;
    use bdp_integration::transaction::{After, Transaction, TransactionChange, TransactionStatus};
    use bdp_integration::types::{Currency, Money};
    use bdp_integration::{BatchInfo, ChangeBatch};
    use bdp_metrics::{Metrics, OutcomeLabel};
    use bdp_sync_commitment::{CommitmentChange, CommitmentProof};
    use chrono::Utc;

    // ── Test fixtures ──────────────────────────────────────────────────

    /// Minimal BatchInfo for testing.
    #[derive(Debug)]
    struct TestBatchInfo;

    impl BatchInfo for TestBatchInfo {
        fn try_from_after(_after: After) -> Result<Self, DomainError> {
            Ok(TestBatchInfo)
        }
    }

    /// Mock inner pipeline that returns pre-built `CommitmentChange` batches.
    struct MockInner {
        batch: Mutex<
            Option<
                ChangeBatch<
                    CommitmentChange<TransactionChange>,
                    TestBatchInfo,
                    BatchCommitment<Vec<u8>>,
                >,
            >,
        >,
    }

    impl TransactionSyncIntegration for MockInner {
        type BatchInfo = TestBatchInfo;
        type Change = CommitmentChange<TransactionChange>;
        type Summary = BatchCommitment<Vec<u8>>;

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

    /// Mock enclave that records signed messages and returns fixed values.
    struct MockEnclave {
        public_key: [u8; 32],
        should_fail_sign: bool,
        should_fail_attestation: bool,
    }

    impl MockEnclave {
        fn new() -> Self {
            Self {
                public_key: [0x42; 32],
                should_fail_sign: false,
                should_fail_attestation: false,
            }
        }
    }

    impl EnclaveOperations for MockEnclave {
        fn enclave_type(&self) -> EnclaveType {
            EnclaveType {
                id: "test-enclave".into(),
                version: "0.1.0".into(),
            }
        }

        fn generate_attestation(
            &self,
            report_data: &[u8; 64],
        ) -> Result<AttestationReport, EnclaveError> {
            if self.should_fail_attestation {
                return Err(EnclaveError::Attestation("test failure".into()));
            }
            Ok(AttestationReport {
                platform: TeePlatform::Local,
                enclave_type: self.enclave_type(),
                report: vec![0xDE, 0xAD],
                measurement: [0xAA; 32],
                report_data: *report_data,
            })
        }

        fn sign(&self, message: &[u8]) -> Result<Vec<u8>, EnclaveError> {
            if self.should_fail_sign {
                return Err(EnclaveError::Signing("test failure".into()));
            }
            // Return a deterministic "signature" based on message length.
            let mut sig = vec![0u8; 64];
            sig[0] = (message.len() & 0xFF) as u8;
            Ok(sig)
        }

        fn public_key(&self) -> [u8; 32] {
            self.public_key
        }
    }

    fn make_tx(id: &str) -> Transaction {
        Transaction::new(
            id.into(),
            "BANKBIC1".into(),
            Money {
                currency: Currency::Euro,
                base: 100,
                atto: 0,
            },
            None,
            None,
            "Test".into(),
            TransactionStatus::TransactionStatusPosted,
            false, // is_spending
            true,  // is_mutable
        )
    }

    fn make_commitment_change(id: &str) -> CommitmentChange<TransactionChange> {
        CommitmentChange {
            change: TransactionChange::Added(make_tx(id)),
            prev_proof: None,
            curr_proof: CommitmentProof {
                proof_data: vec![0xBB; 16],
            },
        }
    }

    fn make_options() -> LoadingOptions<TestBatchInfo> {
        LoadingOptions {
            batch_info: TestBatchInfo,
            end_timestamp: Utc::now(),
            processing_version: ProcessingVersion::default(),
            bank_identifier: None,
        }
    }

    // ── Tests ──────────────────────────────────────────────────────────

    #[tokio::test]
    async fn test_has_more_returns_signed_changes() {
        let changes = vec![
            make_commitment_change("tx-1"),
            make_commitment_change("tx-2"),
        ];

        let mock_inner = Arc::new(MockInner {
            batch: Mutex::new(Some(ChangeBatch {
                changes,
                state: BatchLoadingState::HasMore(TestBatchInfo),
            })),
        });

        let enclave = Arc::new(MockEnclave::new());
        let metrics = Arc::new(Metrics::new());
        let prover = TransactionSyncProver::new(mock_inner, enclave, metrics);

        let result = prover
            .load_changes("consent-1", "account-1", "token", make_options())
            .await
            .expect("load_changes should succeed");

        assert_eq!(result.changes.len(), 2, "should have 2 signed changes");
        assert!(
            matches!(result.state, BatchLoadingState::HasMore(_)),
            "should propagate HasMore state"
        );

        // Each change should have a 64-byte signature
        for sc in &result.changes {
            assert_eq!(sc.signature.len(), 64, "signature must be 64 bytes");
        }
    }

    #[tokio::test]
    async fn test_finished_generates_attestation() {
        let changes = vec![make_commitment_change("tx-1")];
        let commitment_root = vec![0x11; 48]; // Simulated KZG root

        let mock_inner = Arc::new(MockInner {
            batch: Mutex::new(Some(ChangeBatch {
                changes,
                state: BatchLoadingState::Finished(BatchCommitment {
                    next_cursor: "cursor-out".into(),
                    commitment_root: commitment_root.clone(),
                    prev_commitment_root: vec![0x00; 48],
                    transaction_count: 1,
                }),
            })),
        });

        let enclave = Arc::new(MockEnclave::new());
        let metrics = Arc::new(Metrics::new());
        let prover = TransactionSyncProver::new(mock_inner, Arc::clone(&enclave), metrics);

        let result = prover
            .load_changes("consent-1", "account-1", "token", make_options())
            .await
            .expect("load_changes should succeed");

        let summary = match result.state {
            BatchLoadingState::Finished(ref s) => s,
            _ => panic!("expected Finished state"),
        };

        // Verify attestation was generated
        assert_eq!(summary.attestation.platform, TeePlatform::Local);
        assert_eq!(summary.enclave_public_key, [0x42; 32]);

        // Verify report_data layout: [SHA-256(root) | public_key]
        let expected_root_hash: [u8; 32] = Sha256::digest(&commitment_root).into();
        assert_eq!(
            &summary.attestation.report_data[..32],
            &expected_root_hash,
            "first 32 bytes of report_data must be SHA-256(commitment_root)"
        );
        assert_eq!(
            &summary.attestation.report_data[32..64],
            &[0x42; 32],
            "last 32 bytes of report_data must be the enclave public key"
        );

        // Verify inner commitment data is preserved
        assert_eq!(summary.batch.next_cursor, "cursor-out");
        assert_eq!(summary.batch.transaction_count, 1);
    }

    #[tokio::test]
    async fn test_signing_failure_propagates_as_domain_error() {
        let changes = vec![make_commitment_change("tx-1")];

        let mock_inner = Arc::new(MockInner {
            batch: Mutex::new(Some(ChangeBatch {
                changes,
                state: BatchLoadingState::HasMore(TestBatchInfo),
            })),
        });

        let enclave = Arc::new(MockEnclave {
            should_fail_sign: true,
            ..MockEnclave::new()
        });

        let metrics = Arc::new(Metrics::new());
        let prover = TransactionSyncProver::new(mock_inner, enclave, metrics);

        let result = prover
            .load_changes("consent-1", "account-1", "token", make_options())
            .await;

        assert!(result.is_err(), "should fail when enclave.sign() fails");
        let err = result.unwrap_err();
        match err {
            DomainError::Internal { message } => {
                assert!(
                    message.contains("enclave signing"),
                    "error should mention enclave signing, got: {message}"
                );
            }
            other => panic!("expected DomainError::Internal, got: {other:?}"),
        }
    }

    #[tokio::test]
    async fn test_attestation_failure_propagates_as_domain_error() {
        let changes = vec![make_commitment_change("tx-1")];

        let mock_inner = Arc::new(MockInner {
            batch: Mutex::new(Some(ChangeBatch {
                changes,
                state: BatchLoadingState::Finished(BatchCommitment {
                    next_cursor: "cursor-out".into(),
                    commitment_root: vec![0x11; 48],
                    prev_commitment_root: vec![0x00; 48],
                    transaction_count: 1,
                }),
            })),
        });

        let enclave = Arc::new(MockEnclave {
            should_fail_attestation: true,
            ..MockEnclave::new()
        });

        let metrics = Arc::new(Metrics::new());
        let prover = TransactionSyncProver::new(mock_inner, enclave, metrics);

        let result = prover
            .load_changes("consent-1", "account-1", "token", make_options())
            .await;

        assert!(result.is_err(), "should fail when attestation fails");
        let err = result.unwrap_err();
        match err {
            DomainError::Internal { message } => {
                assert!(
                    message.contains("attestation generation"),
                    "error should mention attestation, got: {message}"
                );
            }
            other => panic!("expected DomainError::Internal, got: {other:?}"),
        }
    }

    #[tokio::test]
    async fn test_empty_changes_batch() {
        let mock_inner = Arc::new(MockInner {
            batch: Mutex::new(Some(ChangeBatch {
                changes: vec![],
                state: BatchLoadingState::HasMore(TestBatchInfo),
            })),
        });

        let enclave = Arc::new(MockEnclave::new());
        let metrics = Arc::new(Metrics::new());
        let prover = TransactionSyncProver::new(mock_inner, enclave, metrics);

        let result = prover
            .load_changes("consent-1", "account-1", "token", make_options())
            .await
            .expect("load_changes should succeed with empty changes");

        assert!(
            result.changes.is_empty(),
            "should return empty signed changes"
        );
    }

    // ── Metrics-specific tests ──────────────────────────────────────────

    /// After `load_changes` signs one `CommitmentChange`, `prover_signatures_total`
    /// must be 1.
    #[tokio::test]
    async fn test_prover_metrics_signatures_total_incremented() {
        let metrics = Arc::new(Metrics::new());
        let inner = Arc::new(MockInner {
            batch: Mutex::new(Some(ChangeBatch {
                changes: vec![make_commitment_change("tx-1")],
                state: BatchLoadingState::Finished(BatchCommitment {
                    next_cursor: "cursor-1".to_string(),
                    commitment_root: vec![0u8; 32],
                    prev_commitment_root: vec![0u8; 32],
                    transaction_count: 1,
                }),
            })),
        });
        let enclave = Arc::new(MockEnclave::new());
        let prover = TransactionSyncProver::new(
            Arc::clone(&inner),
            Arc::clone(&enclave),
            Arc::clone(&metrics),
        );

        let batch_info = TestBatchInfo;

        TransactionSyncIntegration::load_changes(
            &prover,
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
        let inner = Arc::new(MockInner {
            batch: Mutex::new(Some(ChangeBatch {
                changes: vec![
                    make_commitment_change("tx-1"),
                    make_commitment_change("tx-2"),
                    make_commitment_change("tx-3"),
                ],
                state: BatchLoadingState::Finished(BatchCommitment {
                    next_cursor: "cursor-1".to_string(),
                    commitment_root: vec![0u8; 32],
                    prev_commitment_root: vec![0u8; 32],
                    transaction_count: 3,
                }),
            })),
        });
        let enclave = Arc::new(MockEnclave::new());
        let prover = TransactionSyncProver::new(
            Arc::clone(&inner),
            Arc::clone(&enclave),
            Arc::clone(&metrics),
        );

        let result = TransactionSyncIntegration::load_changes(
            &prover,
            "consent-1",
            "account-1",
            "token-xyz",
            LoadingOptions {
                batch_info: TestBatchInfo,
                end_timestamp: Utc::now(),
                processing_version: ProcessingVersion::default(),
                bank_identifier: None,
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
        let inner = Arc::new(MockInner {
            batch: Mutex::new(Some(ChangeBatch {
                changes: vec![make_commitment_change("tx-att")],
                state: BatchLoadingState::Finished(BatchCommitment {
                    next_cursor: "cursor-1".to_string(),
                    commitment_root: vec![0u8; 32],
                    prev_commitment_root: vec![0u8; 32],
                    transaction_count: 1,
                }),
            })),
        });
        let enclave = Arc::new(MockEnclave::new());
        let prover = TransactionSyncProver::new(
            Arc::clone(&inner),
            Arc::clone(&enclave),
            Arc::clone(&metrics),
        );

        TransactionSyncIntegration::load_changes(
            &prover,
            "consent-1",
            "account-1",
            "token-xyz",
            LoadingOptions {
                batch_info: TestBatchInfo,
                end_timestamp: Utc::now(),
                processing_version: ProcessingVersion::default(),
                bank_identifier: None,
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
