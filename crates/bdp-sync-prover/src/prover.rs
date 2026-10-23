//! TEE prover pipeline stage (RFC-0004, RFC-0008).
//!
//! Wraps any `TransactionSyncIntegration<Change = CommitmentChange<TransactionChange>>`
//! and enriches the pipeline with:
//!
//! 1. **Per-change Ed25519 signatures** — each proved change is signed
//!    under [`SigningTag::SyncChange`], bound to the sync session's
//!    `(consent_id, account_id)` so it cannot be replayed elsewhere.
//! 2. **The commitment signature** — on the final batch, the session-level
//!    facts (roots, cursor, count, timestamp, manifest digest) are signed
//!    under [`SigningTag::SyncCommitment`].
//! 3. **The boot identity** — the enclave's one-per-boot IDENTITY report,
//!    the manifest it binds, and the deployment registration (if the
//!    attester has certified this enclave) are attached to the summary.
//!
//! The prover is a separate pipeline stage so that commitment proof
//! generation (pure crypto, no hardware dependency) stays decoupled from
//! TEE identity (hardware-bound, enclave lifecycle, remote attestation).

use std::fmt::Debug;
use std::sync::Arc;
use std::time::Instant;

use chrono::Utc;
use tracing::info;

use bdp_integration::error::DomainError;
use bdp_integration::{BatchLoadingState, ChangeBatch, LoadingOptions, TransactionSyncIntegration};
use bdp_metrics::{Metrics, OutcomeLabel, ReasonLabel};
use bdp_seal_codec::epoch_entry::SignedEpochEntry;
use bdp_seal_codec::reference::ReferenceEvidence;
use bdp_sync_commitment::BatchCommitment;

use crate::attestation::{AttestedBatchCommitment, BatchSeal, CommitmentSummary};
use crate::enclave::EnclaveOperations;
use crate::identity::{
    change_signing_message, commitment_signing_message, settlement_signing_message,
    CommitmentPayload, SessionContext, SettlementPayload, SigningTag, NO_REFERENCE_EVIDENCE,
};
use crate::registration::RegistrationSlot;
use crate::seal::{CommitteeSealSource, SealError};
use crate::signing::{signing_payload, ClaimedRecord, ProvedChange, SignedChange};

// ── TransactionSyncProver ────────────────────────────────────────────────

/// The facts of one batch the enclave is asked to seal (RFC-0015), as the
/// seal source established them: the committee's handle has been verified
/// under `fs_group_key` with `handle_dst`, and the total is the sum of the
/// claimed records in one currency.
///
/// Who supplies what: `context`, `seal_id`, `count`, `f_fold`, `currency`,
/// `units` and `atto` are the enclave's own, computed from the records the
/// commitment covers.
/// `fs_epoch`, `worldwide_day`, `fs_group_key`, `handle_dst` and
/// `epoch_entry` come from the committee's response; the key and the tag
/// are the very values the handle verified under, and the entry has been
/// checked to name that key — the deployment configures no committee, so a
/// seal states which key it was made against instead of appealing to one
/// (RFC-0015). Nothing here is supplied by the host or the submitter, which
/// is what makes the enclave signature over these fields worth verifying.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SealInput {
    /// The deduplication context this seal covers.
    pub context: [u8; 32],
    /// This batch's seal id, derived in the enclave (not a secret).
    pub seal_id: Vec<u8>,
    /// Distinct fingerprints this sync claimed under `context`, as tallied
    /// in the enclave and certified by the committee's handle.
    pub count: u64,
    /// The fold of those fingerprints under `context`, likewise.
    pub f_fold: [u8; 32],
    /// The claim pool the batch was recorded in: the key epoch its records
    /// were claimed under, from the enclave's own tally.
    pub pool_epoch: u32,
    /// The committee signing epoch that certified the batch.
    pub fs_epoch: u32,
    /// The committee key the handle verified under, as the committee
    /// delivered it: bound into the signature and disclosed with the seal.
    pub fs_group_key: Vec<u8>,
    /// The RFC 9380 hash-to-curve tag the handle verified under, as the
    /// committee delivered it. Disclosed with the seal, so a verifier can
    /// tell which tag the key was used with; not part of the settlement
    /// signing message, whose layout RFC-0015 fixes.
    pub handle_dst: Vec<u8>,
    /// The signing epoch's directory entry, checked to name `fs_group_key`,
    /// as delivered by the committee; `None` when it delivered none.
    /// Disclosed with the seal for L2 to verify against its epoch chain;
    /// not signed, since its authenticity is the previous committee's
    /// signature, not the enclave's.
    pub epoch_entry: Option<SignedEpochEntry>,
    /// ISO 4217 numeric currency code of the total.
    pub currency: u16,
    /// Whole units of the certified total.
    pub units: u64,
    /// The total's fraction, in units of 10^-18.
    pub atto: u64,
    /// The settlement day the committee dated the batch to.
    pub worldwide_day: u64,
}

/// TEE prover pipeline stage.
///
/// Sits between `TransactionSyncCommitment`
/// (which produces `CommitmentChange<TransactionChange>`) and the
/// orchestration layer. Signs each proved change under the session
/// context and signs the commitment at sync completion.
///
/// # Type Parameters
///
/// - `B`: The inner pipeline stage — must produce changes that expose a
///   `CommitmentChange<TransactionChange>` via [`ProvedChange`] (the
///   commitment stage itself, or any stage wrapping it) and a summary the
///   prover can read a `BatchCommitment<R>` out of ([`CommitmentSummary`]:
///   the commitment itself, or a stage's wrapper adding sync facts to it).
/// - `E`: The enclave implementation providing signing and identity.
pub struct TransactionSyncProver<B, E> {
    inner: Arc<B>,
    enclave: Arc<E>,
    metrics: Arc<Metrics>,
    registration: RegistrationSlot,
    /// RFC-0015: sealed batches to sign at the end of a session. The
    /// extension point is the `Option`: a deployment that proposes no
    /// seals leaves it empty.
    seal_source: Option<Arc<CommitteeSealSource>>,
}

impl<B, E> std::fmt::Debug for TransactionSyncProver<B, E> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("TransactionSyncProver")
            .field("seal_source", &self.seal_source.is_some())
            .finish_non_exhaustive()
    }
}

impl<B, E> TransactionSyncProver<B, E> {
    /// A prover for an unregistered deployment; see
    /// [`Self::with_registration`].
    pub fn new(inner: Arc<B>, enclave: Arc<E>, metrics: Arc<Metrics>) -> Self {
        Self {
            inner,
            enclave,
            metrics,
            registration: RegistrationSlot::empty(),
            seal_source: None,
        }
    }

    /// Sign a `BatchSeal` for every batch `source` reports sealed (RFC-0015).
    ///
    /// The source is what the enclave trusts for the committee's part of a
    /// seal: it runs inside the measured code and returns only batches
    /// whose handle it verified, under the key and tag it reports in
    /// [`SealInput`], because the prover signs and discloses what it hands
    /// over without re-checking.
    pub fn with_seal_source(mut self, source: Arc<CommitteeSealSource>) -> Self {
        self.seal_source = Some(source);
        self
    }

    /// Disclose the deployment registration held in `slot` with every
    /// commitment (design §2.2). The slot is shared, so a registration
    /// installed after boot is picked up by the next sync.
    pub fn with_registration(mut self, slot: RegistrationSlot) -> Self {
        self.registration = slot;
        self
    }
}

impl<B, C, E> TransactionSyncIntegration for TransactionSyncProver<B, E>
where
    B: TransactionSyncIntegration<Change = C> + 'static,
    B::Summary: CommitmentSummary,
    C: ProvedChange + ClaimedRecord + Send + Sync + 'static,
    E: EnclaveOperations + 'static,
{
    type BatchInfo = B::BatchInfo;
    type Change = SignedChange<C>;
    type Summary = AttestedBatchCommitment<<B::Summary as CommitmentSummary>::Root>;

    async fn load_changes(
        &self,
        consent_id: &str,
        account_id: &str,
        consent_token: &str,
        options: LoadingOptions<Self::BatchInfo>,
    ) -> Result<ChangeBatch<Self::Change, Self::BatchInfo, Self::Summary>, DomainError> {
        // Every claim of the sync is in the request's settlement currency: a
        // record is claimed only once it is settled in it (RFC-0017), so the
        // seal totals in it.
        let settlement_currency = options.settlement_currency as u16;
        // Delegate to inner pipeline for proved changes.
        let batch = self
            .inner
            .load_changes(consent_id, account_id, consent_token, options)
            .await?;

        // Every signature of this call is bound to the session it belongs to
        // (design OQ-S2): a change signed for one consent/account verifies for
        // no other.
        let ctx = SessionContext::new(consent_id, account_id);

        // Sign each proved change. The payload covers the commitment change
        // only, so a stage between the commitment stage and this one cannot
        // move a signature.
        let signed_changes: Vec<SignedChange<C>> = batch
            .changes
            .into_iter()
            .map(|change| {
                let sig_start = Instant::now();
                let payload = signing_payload(change.commitment_change());
                let message = change_signing_message(&ctx, &payload);
                let signature = self
                    .enclave
                    .sign(&message)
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
                // RFC-0018: the exchange-rate stage hands up what its
                // reference checks used with its final page; the prover
                // attests it beside the commitment.
                let (summary, reference_evidence) = summary.into_parts();
                let attest_start = Instant::now();
                let enclave_public_key = self.enclave.public_key();
                let rm_digest = *self.enclave.rm_digest();
                let sync_timestamp = Utc::now();
                // The evidence digest joins the signed payload, so what the
                // stream discloses is what the enclave vouched for; a session
                // without a reference signs the all-zero placeholder.
                let evidence_digest = reference_evidence
                    .as_ref()
                    .map_or(NO_REFERENCE_EVIDENCE, ReferenceEvidence::digest);

                // Sign the session-level facts that RFC-0004 left unsigned.
                let payload = CommitmentPayload {
                    prev_commitment_root: summary.prev_commitment_root.as_ref(),
                    commitment_root: summary.commitment_root.as_ref(),
                    next_cursor: &summary.next_cursor,
                    transaction_count: summary.transaction_count,
                    sync_timestamp_secs: sync_timestamp.timestamp(),
                    rm_digest: &rm_digest,
                    sequence: summary.sequence,
                    evidence_digest: &evidence_digest,
                };
                let message = commitment_signing_message(&ctx, &payload);
                let signed = self.enclave.sign(&message);
                self.metrics
                    .prover_attestation_duration_seconds
                    .observe(attest_start.elapsed().as_secs_f64());
                let outcome = if signed.is_ok() { "success" } else { "failure" };
                self.metrics
                    .prover_attestations_total
                    .get_or_create(&OutcomeLabel {
                        outcome: outcome.to_string(),
                    })
                    .inc();
                let commitment_signature = signed.map_err(|e| DomainError::Internal {
                    message: format!("commitment signing ({:?}): {e}", SigningTag::SyncCommitment),
                })?;

                let attestation = self.enclave.identity_report().clone();
                let runtime_manifest = self.enclave.runtime_manifest().clone();
                let deployment_registration = self.registration.current();

                info!(
                    consent_id,
                    account_id,
                    platform = ?attestation.platform,
                    enclave_type = %attestation.enclave_type,
                    enclave_public_key = hex::encode(enclave_public_key),
                    rm_digest = hex::encode(rm_digest),
                    "Attested sync commitment produced",
                );

                // RFC-0015: sign a seal for every batch the seal source
                // hands back.
                //
                // `signed_changes` is every change of this sync, not of this
                // page: the commitment stage below this one holds inner pages
                // back and releases them all with `Finished` (RFC-0010's
                // three-pass proving), so the tally covers the whole sync.
                let mut seals = Vec::new();
                if let Some(source) = &self.seal_source {
                    let claimed = crate::seal::tally_claimed(
                        settlement_currency,
                        signed_changes.iter().filter_map(|c| c.change.claimed()),
                    );
                    let attempts = source.seals_for(&claimed, summary.sequence).await;
                    for attempt in &attempts {
                        self.metrics
                            .prover_seals_total
                            .get_or_create(&OutcomeLabel {
                                outcome: attempt.outcome().to_string(),
                            })
                            .inc();
                        if let Some(mismatch) = &attempt.day_mismatch {
                            self.metrics
                                .prover_seal_day_mismatches_total
                                .get_or_create(&ReasonLabel {
                                    reason: mismatch.label().to_string(),
                                })
                                .inc();
                        }
                    }
                    // A pool a later sync can still seal fails this one: a
                    // consumer skips the records of a pool delivered without
                    // a seal for good, so that is only delivered when no
                    // retry could produce one. A retry from the same cursor
                    // proposes a new attempt over the same pool, which the
                    // fingerprint service accepts while the batch is only
                    // proposed.
                    if let Some(retryable) = attempts
                        .iter()
                        .find(|a| a.result.as_ref().is_err_and(SealError::is_retryable))
                    {
                        let error = retryable.result.as_ref().err().map(ToString::to_string);
                        return Err(DomainError::TemporarilyUnavailable {
                            message: format!(
                                "batch seal for claim pool {}: {}; retry the sync",
                                retryable.pool_epoch,
                                error.unwrap_or_default(),
                            ),
                        });
                    }
                    let inputs = attempts.into_iter().filter_map(|a| a.result.ok());
                    for input in inputs {
                        let payload = SettlementPayload {
                            context: &input.context,
                            seal_id: &input.seal_id,
                            count: input.count,
                            f_fold: &input.f_fold,
                            fs_epoch: input.fs_epoch,
                            fs_group_key: &input.fs_group_key,
                            rm_digest: &rm_digest,
                            commitment_root: summary.commitment_root.as_ref(),
                            sequence: summary.sequence,
                            currency: input.currency,
                            units: input.units,
                            atto: input.atto,
                            worldwide_day: input.worldwide_day,
                            pool_epoch: input.pool_epoch,
                        };
                        let settle_sig = self
                            .enclave
                            .sign(&settlement_signing_message(&payload))
                            .map_err(|e| DomainError::Internal {
                            message: format!("settlement signing: {e}"),
                        })?;
                        info!(
                            consent_id,
                            account_id,
                            context = hex::encode(input.context),
                            pool_epoch = input.pool_epoch,
                            fs_epoch = input.fs_epoch,
                            worldwide_day = input.worldwide_day,
                            "Batch seal signed",
                        );
                        seals.push(BatchSeal {
                            context: input.context,
                            seal_id: input.seal_id,
                            // The batch's contents, disclosed so a reader
                            // can compare them with the records the stream
                            // carries (RFC-0015).
                            count: input.count,
                            f_fold: input.f_fold,
                            pool_epoch: input.pool_epoch,
                            fs_epoch: input.fs_epoch,
                            // The seal discloses the committee key and tag
                            // the enclave verified the handle under
                            // (RFC-0015). `verify_handle` refused a
                            // non-ASCII tag, so the tag is exactly these
                            // bytes as text.
                            handle_dst: String::from_utf8_lossy(&input.handle_dst).into_owned(),
                            fs_group_key: input.fs_group_key,
                            epoch_entry: input.epoch_entry,
                            currency: input.currency,
                            units: input.units,
                            atto: input.atto,
                            worldwide_day: input.worldwide_day,
                            settle_sig,
                        });
                    }
                }

                let attested_summary = AttestedBatchCommitment {
                    batch: summary,
                    seals,
                    attestation,
                    enclave_public_key,
                    runtime_manifest,
                    rm_digest,
                    sync_timestamp,
                    commitment_signature,
                    deployment_registration,
                    reference_evidence,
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

    use crate::attestation::{AttestationReport, EnclaveType, PolicyFlags, TeePlatform};
    use crate::enclave::EnclaveError;
    use crate::identity::{identity_report_data, DOMAIN_SEPARATOR};
    use crate::manifest::{BuildProfile, RuntimeManifest};
    use std::future::Future;
    use std::pin::Pin;

    use crate::seal::stand_in::{StandInCommittee, STAND_IN_HANDLE_DST};
    use crate::seal::{CommitteeHandle, CommitteeSealer, SealRequest};
    use crate::signing::Claim;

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
        batch: Mutex<Option<TestBatch>>,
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
        manifest: RuntimeManifest,
        rm_digest: [u8; 32],
        identity: AttestationReport,
        should_fail_sign: bool,
        signed_messages: Mutex<Vec<Vec<u8>>>,
    }

    impl MockEnclave {
        fn manifest() -> RuntimeManifest {
            RuntimeManifest {
                provider: "mock".into(),
                build_profile: BuildProfile::Release,
                effective_base_url: String::new(),
                provider_environment: "mock".into(),
                bank_identifier_scheme: "dbc".into(),
                credential_id: String::new(),
                sealing_key_is_zero: true,
                peer_measurements: Vec::new(),
                srs_digest: [0u8; 32],
                jurisdiction: String::new(),
                upstream_pins: Vec::new(),
                exchange_rate_endpoint: String::new(),
                exchange_rate_pins: Vec::new(),
                reference_sources: Vec::new(),
                max_deviation_bps: 500,
                reference_mode: crate::manifest::ReferenceMode::Warn,
                lookback_days: 10,
            }
        }

        fn new() -> Self {
            let public_key = [0x42; 32];
            let manifest = Self::manifest();
            let rm_digest = manifest.digest();
            Self {
                public_key,
                manifest,
                rm_digest,
                identity: AttestationReport {
                    platform: TeePlatform::Local,
                    enclave_type: EnclaveType {
                        id: "test-enclave".into(),
                        version: "0.1.0".into(),
                    },
                    report: vec![0xDE, 0xAD],
                    measurement: vec![0xAA; 32],
                    platform_tcb: vec![],
                    policy_bits: PolicyFlags::LOCAL_DEVELOPMENT,
                    report_data: identity_report_data(&public_key, &rm_digest),
                    cert_chain: vec![],
                },
                should_fail_sign: false,
                signed_messages: Mutex::new(Vec::new()),
            }
        }

        fn failing() -> Self {
            Self {
                should_fail_sign: true,
                ..Self::new()
            }
        }
    }

    impl EnclaveOperations for MockEnclave {
        fn enclave_type(&self) -> EnclaveType {
            self.identity.enclave_type.clone()
        }

        fn identity_report(&self) -> &AttestationReport {
            &self.identity
        }

        fn runtime_manifest(&self) -> &RuntimeManifest {
            &self.manifest
        }

        fn rm_digest(&self) -> &[u8; 32] {
            &self.rm_digest
        }

        fn sign(&self, message: &[u8]) -> Result<Vec<u8>, EnclaveError> {
            if self.should_fail_sign {
                return Err(EnclaveError::Signing("test failure".into()));
            }
            self.signed_messages
                .lock()
                .expect("lock poisoned")
                .push(message.to_vec());
            // Return a deterministic "signature" based on message length.
            let mut sig = vec![0u8; 64];
            sig[0] = (message.len() & 0xFF) as u8;
            Ok(sig)
        }

        fn public_key(&self) -> [u8; 32] {
            self.public_key
        }

        fn derive_key(&self, label: &[u8]) -> Result<[u8; 32], EnclaveError> {
            crate::enclave::derive_key_from_seed(&[0x5Eu8; 32], label)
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
            prev_value: None,
            curr_proof: CommitmentProof {
                proof_data: vec![0xBB; 16],
            },
        }
    }

    /// A request settling in EUR, the currency the test claims are in.
    fn make_options() -> LoadingOptions<TestBatchInfo> {
        LoadingOptions {
            batch_info: TestBatchInfo,
            end_timestamp: Utc::now(),
            settlement_currency: bdp_integration::types::Currency::Euro,
            processing_version: ProcessingVersion::default(),
            bank_identifier: None,
        }
    }

    type TestBatch =
        ChangeBatch<CommitmentChange<TransactionChange>, TestBatchInfo, BatchCommitment<Vec<u8>>>;

    fn finished_batch(
        changes: Vec<CommitmentChange<TransactionChange>>,
        root: Vec<u8>,
    ) -> TestBatch {
        ChangeBatch {
            changes,
            state: BatchLoadingState::Finished(BatchCommitment {
                next_cursor: "cursor-out".into(),
                commitment_root: root,
                prev_commitment_root: vec![0x00; 48],
                transaction_count: 1,
                sequence: 1,
            }),
        }
    }

    // ── Tests ──────────────────────────────────────────────────────────

    /// A change carrying a claim, as a fingerprinting stage's does
    /// (`CommitmentChange` itself claims nothing).
    struct ClaimedChange(CommitmentChange<TransactionChange>);

    impl ProvedChange for ClaimedChange {
        fn commitment_change(&self) -> &CommitmentChange<TransactionChange> {
            &self.0
        }
    }

    impl ClaimedRecord for ClaimedChange {
        fn claimed(&self) -> Option<Claim> {
            let TransactionChange::Added(tx) = &self.0.change else {
                return None;
            };
            Some(Claim {
                ctx: [0xC7; 32],
                pool_epoch: 5,
                // Distinct per record: the seal counts distinct
                // fingerprints, not rows.
                fingerprint: tx.id_hash,
                units: 100,
                atto: 0,
                // Yesterday, so the stand-in committee's day (today)
                // can date the batch.
                settlement: Utc::now() - chrono::Duration::days(1),
            })
        }
    }

    struct ClaimingInner {
        batch: Mutex<Option<ChangeBatch<ClaimedChange, TestBatchInfo, BatchCommitment<Vec<u8>>>>>,
    }

    impl TransactionSyncIntegration for ClaimingInner {
        type BatchInfo = TestBatchInfo;
        type Change = ClaimedChange;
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

    /// One finished sync of two claimed records, both in claim pool 5.
    fn claiming_inner() -> Arc<ClaimingInner> {
        Arc::new(ClaimingInner {
            batch: Mutex::new(Some(ChangeBatch {
                changes: vec![
                    ClaimedChange(make_commitment_change("tx-1")),
                    ClaimedChange(make_commitment_change("tx-2")),
                ],
                state: BatchLoadingState::Finished(BatchCommitment {
                    next_cursor: "cursor-out".into(),
                    commitment_root: vec![0x11; 48],
                    prev_commitment_root: vec![0x00; 48],
                    transaction_count: 2,
                    sequence: 1,
                }),
            })),
        })
    }

    /// A prover over [`claiming_inner`] whose seals `sealer` answers.
    fn sealing_prover(
        enclave: Arc<MockEnclave>,
        sealer: Arc<dyn CommitteeSealer>,
    ) -> TransactionSyncProver<ClaimingInner, MockEnclave> {
        TransactionSyncProver::new(claiming_inner(), enclave, Arc::new(Metrics::new()))
            .with_seal_source(Arc::new(CommitteeSealSource::new(
                sealer,
                // A registered deployment's proposals; a separate key from
                // `enclave`, so its recorded messages are the prover's alone.
                crate::request_signer::test_util::registered_signer(
                    Arc::new(crate::request_signer::test_util::StandInEnclave::new(
                        [0x21; 32],
                    )),
                    &crate::registration::AttesterKey::from_seed([0x11; 32])
                        .expect("valid secp256k1 scalar"),
                ),
                // `bdp_fingerprint::Window`'s default future skew.
                300,
            )))
    }

    /// RFC-0015: every batch the committee seals is signed under tag 0x12
    /// over the settlement payload, committee key included.
    #[tokio::test]
    async fn test_prover_signs_batch_seals() {
        let enclave = Arc::new(MockEnclave::new());
        let prover = sealing_prover(Arc::clone(&enclave), Arc::new(StandInCommittee::new(3, 7)));
        let result = prover
            .load_changes("consent-1", "account-1", "token", make_options())
            .await
            .expect("load_changes");
        let BatchLoadingState::Finished(summary) = result.state else {
            panic!("finished")
        };
        assert_eq!(summary.seals.len(), 1);
        let seal = &summary.seals[0];
        // Signed under the committee's epoch 7, for the records' pool 5.
        assert_eq!((seal.fs_epoch, seal.pool_epoch), (7, 5));
        // The seal discloses the batch as the tally stated it: two distinct
        // fingerprints, 100 + 100 EUR.
        assert_eq!(
            (seal.count, seal.currency, seal.units, seal.atto),
            (2, 978, 200, 0)
        );
        assert_eq!(seal.context, [0xC7; 32]);
        // The seal discloses the committee key and tag it was made under.
        assert_eq!(seal.fs_group_key.len(), 96);
        assert_eq!(seal.handle_dst.as_bytes(), STAND_IN_HANDLE_DST);
        // A verifier rebuilds the message from what the seal disclosed.
        let expected = settlement_signing_message(&SettlementPayload {
            context: &seal.context,
            seal_id: &seal.seal_id,
            count: seal.count,
            f_fold: &seal.f_fold,
            fs_epoch: seal.fs_epoch,
            fs_group_key: &seal.fs_group_key,
            rm_digest: enclave.rm_digest(),
            commitment_root: &[0x11; 48],
            sequence: 1,
            currency: seal.currency,
            units: seal.units,
            atto: seal.atto,
            worldwide_day: seal.worldwide_day,
            pool_epoch: seal.pool_epoch,
        });
        let signed = enclave.signed_messages.lock().expect("lock");
        assert!(
            signed.iter().any(|m| *m == expected),
            "the settlement message was signed"
        );
        assert_eq!(expected[14], 0x12);
    }

    /// A committee that cannot answer this sync fails it, so the consumer
    /// retries rather than receiving the pool without a seal and skipping
    /// its records for good.
    #[tokio::test]
    async fn test_a_seal_a_later_sync_can_still_get_fails_the_sync() {
        struct Unavailable;
        impl CommitteeSealer for Unavailable {
            fn seal<'a>(
                &'a self,
                _request: &'a SealRequest,
            ) -> Pin<Box<dyn Future<Output = Result<CommitteeHandle, SealError>> + Send + 'a>>
            {
                Box::pin(async { Err(SealError::Unavailable("timed out".into())) })
            }
        }
        let prover = sealing_prover(Arc::new(MockEnclave::new()), Arc::new(Unavailable));
        let Err(err) = prover
            .load_changes("consent-1", "account-1", "token", make_options())
            .await
        else {
            panic!("a retryable seal failure fails the sync")
        };
        let DomainError::TemporarilyUnavailable { message } = err else {
            panic!("expected TemporarilyUnavailable, got {err:?}")
        };
        assert!(message.contains("claim pool 5"), "{message}");
    }

    /// A committee that refuses the batch for good delivers the sync
    /// without that pool's seal: no retry could produce one.
    #[tokio::test]
    async fn test_a_seal_no_sync_can_get_leaves_the_pool_unsealed() {
        struct Refuses;
        impl CommitteeSealer for Refuses {
            fn seal<'a>(
                &'a self,
                _request: &'a SealRequest,
            ) -> Pin<Box<dyn Future<Output = Result<CommitteeHandle, SealError>> + Send + 'a>>
            {
                Box::pin(async { Err(SealError::Committee("seal conflict".into())) })
            }
        }
        let prover = sealing_prover(Arc::new(MockEnclave::new()), Arc::new(Refuses));
        let result = prover
            .load_changes("consent-1", "account-1", "token", make_options())
            .await
            .expect("a permanent seal failure still delivers the sync");
        let BatchLoadingState::Finished(summary) = result.state else {
            panic!("finished")
        };
        assert!(summary.seals.is_empty());
        assert_eq!(result.changes.len(), 2);
    }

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

    /// The signed bytes are `DST ‖ 0x11 ‖ ctx ‖ payload` — bound to the
    /// session, not just the change (design OQ-S2, P0-4).
    #[tokio::test]
    async fn test_change_signatures_are_session_bound() {
        let change = make_commitment_change("tx-1");
        let expected_payload = signing_payload(&change);
        let mock_inner = Arc::new(MockInner {
            batch: Mutex::new(Some(ChangeBatch {
                changes: vec![change],
                state: BatchLoadingState::HasMore(TestBatchInfo),
            })),
        });
        let enclave = Arc::new(MockEnclave::new());
        let prover =
            TransactionSyncProver::new(mock_inner, Arc::clone(&enclave), Arc::new(Metrics::new()));

        prover
            .load_changes("consent-1", "account-1", "token", make_options())
            .await
            .expect("load_changes should succeed");

        let signed = enclave.signed_messages.lock().expect("lock");
        assert_eq!(signed.len(), 1);
        let ctx = SessionContext::new("consent-1", "account-1");
        let mut expected = Vec::new();
        expected.extend_from_slice(DOMAIN_SEPARATOR);
        expected.push(0x11);
        expected.extend_from_slice(ctx.as_bytes());
        expected.extend_from_slice(&expected_payload);
        assert_eq!(signed[0], expected);
    }

    #[tokio::test]
    async fn test_finished_attaches_identity_and_commitment_signature() {
        let commitment_root = vec![0x11; 48]; // Simulated KZG root
        let mock_inner = Arc::new(MockInner {
            batch: Mutex::new(Some(finished_batch(
                vec![make_commitment_change("tx-1")],
                commitment_root.clone(),
            ))),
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

        // The boot identity report and manifest travel unchanged.
        let rm = MockEnclave::manifest().digest();
        assert_eq!(summary.attestation, enclave.identity);
        assert_eq!(summary.enclave_public_key, [0x42; 32]);
        assert_eq!(summary.runtime_manifest, MockEnclave::manifest());
        assert_eq!(summary.rm_digest, rm);
        assert_eq!(
            summary.attestation.report_data,
            identity_report_data(&[0x42; 32], &rm),
        );

        // The commitment signature covers exactly the session facts.
        let signed = enclave.signed_messages.lock().expect("lock");
        let commitment_msg = signed.last().expect("commitment signed last");
        let ctx = SessionContext::new("consent-1", "account-1");
        let expected = commitment_signing_message(
            &ctx,
            &CommitmentPayload {
                prev_commitment_root: &[0x00; 48],
                commitment_root: &commitment_root,
                next_cursor: "cursor-out",
                transaction_count: 1,
                sync_timestamp_secs: summary.sync_timestamp.timestamp(),
                rm_digest: &rm,
                sequence: 1,
                evidence_digest: &NO_REFERENCE_EVIDENCE,
            },
        );
        assert_eq!(commitment_msg, &expected);
        assert!(summary.reference_evidence.is_none());
        assert_eq!(summary.commitment_signature.len(), 64);

        // Verify inner commitment data is preserved
        assert_eq!(summary.batch.next_cursor, "cursor-out");
        assert_eq!(summary.batch.transaction_count, 1);
        assert!(summary.deployment_registration.is_none());
    }

    /// A registration installed in the shared slot is disclosed with the
    /// commitment, and the slot refuses one that certifies another enclave.
    #[tokio::test]
    async fn test_finished_discloses_installed_registration() {
        use crate::registration::{
            AttesterKey, RegistrationError, RegistrationPayload, ATTESTER_PUBLIC_KEY_LEN,
        };

        let enclave = Arc::new(MockEnclave::new());
        let slot = RegistrationSlot::empty();
        let attester = AttesterKey::from_seed([3; 32]).expect("valid secp256k1 scalar");
        let payload = RegistrationPayload {
            enclave_public_key: enclave.public_key(),
            measurements: vec![enclave.identity.measurement.clone()],
            platform_tcb: vec![],
            rm_digest: *enclave.rm_digest(),
            attester_public_key: [0; ATTESTER_PUBLIC_KEY_LEN],
            enclave_attester_sig: None,
        };
        let foreign = attester.sign(RegistrationPayload {
            enclave_public_key: [0x99; 32],
            ..payload.clone()
        });
        assert!(matches!(
            slot.install(foreign, enclave.as_ref()),
            Err(RegistrationError::EnclaveKeyMismatch { .. })
        ));
        let address = slot
            .install(attester.sign(payload), enclave.as_ref())
            .expect("certifies this enclave");
        assert_eq!(address, attester.address());

        let mock_inner = Arc::new(MockInner {
            batch: Mutex::new(Some(finished_batch(vec![], vec![0x11; 48]))),
        });
        let prover = TransactionSyncProver::new(mock_inner, enclave, Arc::new(Metrics::new()))
            .with_registration(slot.clone());
        let result = prover
            .load_changes("consent-1", "account-1", "token", make_options())
            .await
            .expect("load_changes should succeed");
        let BatchLoadingState::Finished(summary) = result.state else {
            panic!("expected Finished state");
        };
        let disclosed = summary
            .deployment_registration
            .expect("registration disclosed");
        assert_eq!(disclosed.attester_address(), Some(attester.address()));
        assert_eq!(Some(disclosed), slot.current());
    }

    #[tokio::test]
    async fn test_signing_failure_propagates_as_domain_error() {
        let mock_inner = Arc::new(MockInner {
            batch: Mutex::new(Some(ChangeBatch {
                changes: vec![make_commitment_change("tx-1")],
                state: BatchLoadingState::HasMore(TestBatchInfo),
            })),
        });

        let enclave = Arc::new(MockEnclave::failing());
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
    async fn test_commitment_signing_failure_propagates_as_domain_error() {
        // No changes, so the only signing call is the commitment one.
        let mock_inner = Arc::new(MockInner {
            batch: Mutex::new(Some(finished_batch(vec![], vec![0x11; 48]))),
        });

        let enclave = Arc::new(MockEnclave::failing());
        let metrics = Arc::new(Metrics::new());
        let prover = TransactionSyncProver::new(mock_inner, enclave, Arc::clone(&metrics));

        let result = prover
            .load_changes("consent-1", "account-1", "token", make_options())
            .await;

        let err = result.expect_err("should fail when commitment signing fails");
        match err {
            DomainError::Internal { message } => {
                assert!(
                    message.contains("commitment signing"),
                    "error should mention commitment signing, got: {message}"
                );
            }
            other => panic!("expected DomainError::Internal, got: {other:?}"),
        }
        let failures = metrics
            .prover_attestations_total
            .get_or_create(&OutcomeLabel {
                outcome: "failure".to_string(),
            })
            .get();
        assert_eq!(failures, 1);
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
    /// must be 1 — the commitment signature is counted separately.
    #[tokio::test]
    async fn test_prover_metrics_signatures_total_incremented() {
        let metrics = Arc::new(Metrics::new());
        let inner = Arc::new(MockInner {
            batch: Mutex::new(Some(finished_batch(
                vec![make_commitment_change("tx-1")],
                vec![0u8; 32],
            ))),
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
            make_options(),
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
            batch: Mutex::new(Some(finished_batch(
                vec![
                    make_commitment_change("tx-1"),
                    make_commitment_change("tx-2"),
                    make_commitment_change("tx-3"),
                ],
                vec![0u8; 32],
            ))),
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
            make_options(),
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
    /// must be incremented once the attested commitment is produced.
    #[tokio::test]
    async fn test_prover_metrics_attestation_success_incremented() {
        let metrics = Arc::new(Metrics::new());
        let inner = Arc::new(MockInner {
            batch: Mutex::new(Some(finished_batch(
                vec![make_commitment_change("tx-att")],
                vec![0u8; 32],
            ))),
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
            make_options(),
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
            "prover_attestations_total{{outcome=success}} must be 1 after the attested commitment"
        );
    }
}
