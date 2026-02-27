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

use chrono::Utc;
use sha2::{Digest, Sha256};
use tracing::info;

use bdp_integration::error::DomainError;
use bdp_integration::transaction::TransactionChange;
use bdp_integration::{BatchLoadingState, ChangeBatch, LoadingOptions, TransactionSyncIntegration};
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
}

impl<B, E> TransactionSyncProver<B, E> {
    pub fn new(inner: Arc<B>, enclave: Arc<E>) -> Self {
        Self { inner, enclave }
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
                let payload = signing_payload(&change);
                let signature = self
                    .enclave
                    .sign(&payload)
                    .map_err(|e| DomainError::Internal {
                        message: format!("enclave signing: {e}"),
                    })?;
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
                let mut report_data = [0u8; 64];
                let root_hash: [u8; 32] = Sha256::digest(summary.commitment_root.as_ref()).into();
                report_data[..32].copy_from_slice(&root_hash);
                report_data[32..64].copy_from_slice(&self.enclave.public_key());

                let attestation = self
                    .enclave
                    .generate_attestation(&report_data)
                    .map_err(|e| DomainError::Internal {
                        message: format!("attestation generation: {e}"),
                    })?;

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
