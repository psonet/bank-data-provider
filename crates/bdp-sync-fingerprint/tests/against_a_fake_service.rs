//! End-to-end stage behaviour against a stand-in fingerprint service.
//!
//! The unit tests in `stage.rs` cover the paths that need no service at all —
//! eligibility filtering, context derivation, failure handling. These cover what only a
//! responding service can show: that a page maps onto the wire the way the
//! deduplication network expects, and that a record another SRA already claimed
//! reaches the consumer with no fingerprint on it.
//!
//! The stand-in service authenticates every claim page and every seal the way
//! the real one does: it verifies the enclave's Ed25519 signature over the
//! bytes it rebuilds from the request, under the request's `enclave_pk`, and
//! requires that key to be an active deployment of the declared attester — its
//! stand-in for L2's `EnclaveRegistry` holds the one enclave the tests run,
//! registered under the attester key [`ATTESTER_SEED`].
//!
//! The seal tests take the whole path (RFC-0015): a sync claims records through
//! the stage, the prover tallies what it won and signs a proposal in the
//! enclave, and the stand-in service authenticates it, checks the count and the
//! fold against the claims it recorded, and answers with a committee
//! certificate. What is asserted at the end is the enclave signature over the
//! seal, verified by the standalone verifier a consumer would use.

use std::collections::{BTreeSet, HashMap, HashSet, VecDeque};
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration as StdDuration;

use bdp_fingerprint::net::pso::transaction_fingerprinting::common::v1::{
    DedupRejectedError, EnclaveRejectedError, Money as WireMoney,
};
use bdp_fingerprint::net::pso::transaction_fingerprinting::fingerprint::v2::compute_batch_fingerprint_response::item_fingerprint::ClaimRefusal;
use bdp_fingerprint::net::pso::transaction_fingerprinting::fingerprint::v2::{
    compute_batch_fingerprint_response::ItemFingerprint, ComputeBatchFingerprintRequest,
    ComputeBatchFingerprintResponse, DedupStatus, Direction, Fingerprint, FingerprintService,
    FingerprintServiceServer, GetEpochRequest, GetEpochResponse, GetSealedBatchRequest,
    GetSealedBatchResponse, SealBatchRequest, SealBatchResponse, SealState,
};
use bdp_fingerprint::{FingerprintClient, FingerprintConfig, RecordFingerprint, UnsignedClaimPage};
use bdp_integration::error::DomainError;
use bdp_integration::transaction::{After, Transaction, TransactionChange, TransactionStatus};
use bdp_integration::types::{Currency, Money};
use bdp_integration::{
    BatchInfo, BatchLoadingState, ChangeBatch, LoadingOptions, TransactionSyncIntegration,
};
use bdp_metrics::{Metrics, OutcomeLabel};
use bdp_seal_codec::request::{ClaimPageFields, ClaimPageItem, SealRequestFields};
use bdp_sync_commitment::{BatchCommitment, CommitmentChange, CommitmentProof};
use bdp_sync_exchange_rate::{
    ConvertedChange, HasRecord, HasSettlement, NotConverted, Quoted, ReferenceSkip, Settlement,
};
use bdp_sync_fingerprint::{
    claim, FingerprintBatchInfo, FingerprintSealer, NotFingerprinted, TransactionSyncFingerprinter,
};
use bdp_sync_prover::fold::FoldAccumulator;
use bdp_sync_prover::request_signer::test_util::registered_signer;
use bdp_sync_prover::seal::stand_in::StandInCommittee;
use bdp_sync_prover::seal::{handle_message, seal_id};
use bdp_sync_prover::{
    AttesterKey, BuildProfile, CommitteeSealSource, EnclaveOperations, RegistrationSlot,
    RequestSigner, RuntimeManifest, TransactionSyncProver,
};
use bdp_sync_validator::signature::{verify_settlement_signature, SettlementFields};
use bdp_tee_local::LocalEnclave;
use chrono::{Duration, Utc};
use pilota::pb::well_known_types::any::Any;
use pilota::pb::{Message, PbMessage};
use pilota::{Bytes, FastStr};
use volo_grpc::{Code, Request, Response, Status};

/// The seed of the attester key that registers the tests' enclave. Its address
/// is the attester every request names.
const ATTESTER_SEED: [u8; 32] = [0x11; 32];

/// The enclave every test deployment runs: a local enclave with a fixed
/// sealing key, so its key is the same in every test.
fn enclave() -> Arc<LocalEnclave> {
    Arc::new(
        LocalEnclave::new(bdp_tee_local::SealingKey::new([0x5E; 32]), manifest())
            .expect("a non-zero sealing key"),
    )
}

/// `enclave`'s signer, registered under [`ATTESTER_SEED`]'s key.
fn signer(enclave: &Arc<LocalEnclave>) -> RequestSigner {
    registered_signer(
        Arc::clone(enclave) as Arc<dyn EnclaveOperations>,
        &AttesterKey::from_seed(ATTESTER_SEED).expect("a valid secp256k1 scalar"),
    )
}

/// The per-account commitment sequence the seal id derives from.
const SEQUENCE: u64 = 4;

// ── the stand-in service ────────────────────────────────────────────────

/// What the stand-in service does with a seal proposal it accepts.
#[derive(Clone, Copy, PartialEq, Eq, Default)]
enum SealMode {
    /// Answer with a certificate the stand-in committee signed.
    #[default]
    Certify,
    /// Record the attempt and never certify it: a committee that cannot
    /// sign for the epoch however often it is asked.
    NoCertificate,
    /// Record the attempt, then never answer — the response is lost, not the
    /// seal. The caller's recovery read is what has to find it.
    LoseTheAnswer,
    /// Certify a batch of another size: a valid threshold signature over a
    /// statement about something else.
    CertifyAnotherCount,
    /// Certify another set of fingerprints, likewise.
    CertifyAnotherFold,
    /// Refuse the seal as from an inactive enclave: the deployment was
    /// retired on L2 after its pages were claimed.
    EnclaveRetired,
}

/// Answers every item with a fingerprint derived from its id and a verdict the
/// test chooses, and records what it was asked.
///
/// It authenticates claims and seals as the real service does: the enclave's
/// signature over the bytes rebuilt from the request, under `enclave_pk`, which
/// must be a deployment it holds as active for the declared attester. For seals
/// it then checks the declared count and fold against the claims it recorded
/// for the cursor. Only then does the
/// stand-in committee certify the batch. A seal request proposes an
/// **attempt**: the identical tuple is answered idempotently, a new `seal_id`
/// over the pool as it stands is a sibling attempt, and the same `seal_id`
/// with other contents is a conflict.
/// A claim pool: the cursor and the key epoch the service recorded it in.
type PoolKey = ([u8; 32], u32);

/// One proposed seal attempt at a pool, as the service records it.
#[derive(Clone)]
struct Attempt {
    response: SealBatchResponse,
    attester: [u8; 20],
    seal_id: [u8; 32],
    count: u64,
    f_fold: [u8; 32],
}

#[derive(Clone)]
struct FakeFs {
    verdict: DedupStatus,
    seen: Arc<Mutex<Vec<ComputeBatchFingerprintRequest>>>,
    /// The committee that signs handles: one BLS key, its own tag.
    committee: Arc<StandInCommittee>,
    /// The active deployments, by enclave key, and the attester each is
    /// registered under: the service's view of L2's `EnclaveRegistry`.
    enclaves: Arc<HashMap<[u8; 32], [u8; 20]>>,
    /// What was claimed per `(cursor, pool)`: the distinct fingerprints it won.
    pool: Arc<Mutex<HashMap<PoolKey, BTreeSet<[u8; 32]>>>>,
    /// Item ids the service records in the pool after the committee's
    /// epoch — a record that settled across an epoch boundary.
    late_items: HashSet<String>,
    /// Item ids whose key epoch the service refuses, and how (RFC-0019): the
    /// page's other items are claimed as usual.
    refused_items: HashMap<String, ClaimRefusal>,
    /// Item ids the service leaves out of its answer.
    omitted: HashSet<String>,
    /// How many more answers leave `omitted` out; after that they are whole.
    incomplete_answers: Arc<AtomicU32>,
    /// Item ids the service answers with a 31-byte fingerprint.
    truncated: HashSet<String>,
    /// A fingerprint the service records as this cursor's that the caller
    /// never saw — a divergence between the two views of the batch.
    phantom_claim: Option<[u8; 32]>,
    /// Proposed seal attempts, by `(cursor, pool)`, in the order proposed.
    sealed: Arc<Mutex<HashMap<PoolKey, Vec<Attempt>>>>,
    /// Every seal proposal received, in order.
    proposals: Arc<Mutex<Vec<SealBatchRequest>>>,
    /// How many of the next proposals to answer `UNAVAILABLE` before looking
    /// at them: a service that is briefly unreachable.
    unavailable: Arc<AtomicU32>,
    /// How many of the next certificates to leave empty: a committee round
    /// that did not complete, which a re-sent proposal runs again.
    uncertified: Arc<AtomicU32>,
    mode: SealMode,
}

impl Default for FakeFs {
    fn default() -> Self {
        Self {
            verdict: DedupStatus::default(),
            seen: Arc::default(),
            committee: Arc::new(StandInCommittee::new(11, 9)),
            enclaves: Arc::new(HashMap::from([(
                enclave().public_key(),
                attester_address(),
            )])),
            pool: Arc::default(),
            late_items: HashSet::new(),
            refused_items: HashMap::new(),
            omitted: HashSet::new(),
            incomplete_answers: Arc::new(AtomicU32::new(u32::MAX)),
            truncated: HashSet::new(),
            phantom_claim: None,
            sealed: Arc::default(),
            proposals: Arc::default(),
            unavailable: Arc::default(),
            uncertified: Arc::default(),
            mode: SealMode::default(),
        }
    }
}

impl FakeFs {
    /// A service answering every item with `verdict`, holding the tests'
    /// enclave as an active deployment of [`attester_address`].
    fn new(verdict: DedupStatus) -> Self {
        Self {
            verdict,
            ..Self::default()
        }
    }

    /// A service that claims every record and seals what it claimed.
    fn sealing() -> Self {
        Self {
            verdict: DedupStatus::DEDUP_STATUS_FIRST,
            ..Self::default()
        }
    }

    /// A service whose view of L2 holds no deployment at all.
    fn knowing_no_enclave(self) -> Self {
        Self {
            enclaves: Arc::default(),
            ..self
        }
    }

    fn with_mode(self, mode: SealMode) -> Self {
        Self { mode, ..self }
    }

    /// Answer the next `n` proposals `UNAVAILABLE`.
    fn with_unavailable(self, n: u32) -> Self {
        self.unavailable.store(n, Ordering::SeqCst);
        self
    }

    /// Leave `id` out of every answer.
    fn omitting(mut self, id: &str) -> Self {
        self.omitted.insert(id.to_string());
        self
    }

    /// Leave `id` out of the first answer only.
    fn omitting_once(self, id: &str) -> Self {
        self.incomplete_answers.store(1, Ordering::SeqCst);
        self.omitting(id)
    }

    /// Answer `id` with a fingerprint one byte short.
    fn truncating(mut self, id: &str) -> Self {
        self.truncated.insert(id.to_string());
        self
    }

    /// Leave the next `n` certificates empty.
    fn with_uncertified(self, n: u32) -> Self {
        self.uncertified.store(n, Ordering::SeqCst);
        self
    }

    /// The attempts proposed at the one pool of a one-pool sync.
    fn attempts(&self) -> Vec<Attempt> {
        let sealed = self.sealed.lock().expect("lock poisoned");
        assert!(sealed.len() <= 1, "one pool");
        sealed.values().next().cloned().unwrap_or_default()
    }

    /// Record these items in the pool after the committee's epoch: a batch
    /// straddling an epoch boundary, sealed once per pool.
    fn with_late_items(self, ids: &[&str]) -> Self {
        Self {
            late_items: ids.iter().map(|id| id.to_string()).collect(),
            ..self
        }
    }

    /// Refuse these items' key epochs, per item (RFC-0019).
    fn with_refused_items(self, refused: &[(&str, ClaimRefusal)]) -> Self {
        Self {
            refused_items: refused
                .iter()
                .map(|(id, refusal)| (id.to_string(), *refusal))
                .collect(),
            ..self
        }
    }

    /// The pool an item is recorded in.
    fn pool_of(&self, item_id: &str) -> u32 {
        if self.late_items.contains(item_id) {
            self.committee.epoch + 1
        } else {
            self.committee.epoch
        }
    }

    /// Record a fingerprint the caller never won as this cursor's.
    fn with_phantom_claim(self, fingerprint: [u8; 32]) -> Self {
        Self {
            phantom_claim: Some(fingerprint),
            ..self
        }
    }

    /// The certificate for a finalized seal, as both seal paths return it.
    ///
    /// The committee signs the batch's contents with everything else (handle
    /// message v4): `count` and `f_fold` are the ones the service checked
    /// against its own finalized claims, so the certificate is a statement
    /// about *this* batch and cannot be read as covering another. It signs
    /// under the pool's own epoch's key (RFC-0019): the stand-in holds one
    /// key and names the pool's epoch.
    fn certificate(
        &self,
        ctx: &[u8; 32],
        attester: &[u8; 20],
        id: &[u8; 32],
        count: u64,
        f_fold: &[u8; 32],
        pool_epoch: u32,
    ) -> SealBatchResponse {
        let epoch = pool_epoch;
        let (count, f_fold) = match self.mode {
            SealMode::CertifyAnotherCount => (count + 1, *f_fold),
            SealMode::CertifyAnotherFold => (count, [0x99; 32]),
            _ => (count, *f_fold),
        };
        let uncertified = self
            .uncertified
            .fetch_update(Ordering::SeqCst, Ordering::SeqCst, |n| n.checked_sub(1))
            .is_ok();
        let handle_sig = if self.mode == SealMode::NoCertificate || uncertified {
            Bytes::new()
        } else {
            Bytes::from(
                self.committee
                    .sign(&handle_message(attester, ctx, id, count, &f_fold, epoch)),
            )
        };
        SealBatchResponse {
            sealed: true,
            applied_height: 12,
            group_key: Bytes::from(self.committee.group_key()),
            dst: FastStr::from(
                String::from_utf8(self.committee.dst.clone()).expect("an ASCII tag"),
            ),
            handle_sig,
            // The pool epoch's directory entry travels with every
            // certificate, as the service delivers it.
            epoch_entry: Some((&self.committee.epoch_entry_for(epoch)).into()),
            _unknown_fields: Default::default(),
        }
    }
}

/// A typed detail in the trailer, the way the service packs one.
fn refusal(code: Code, name: &str, detail: &impl Message) -> Status {
    let any = Any {
        type_url: format!(
            "type.googleapis.com/net.pso.transaction_fingerprinting.common.v1.{name}"
        ),
        value: detail.encode_to_vec(&mut Default::default()),
        ..Default::default()
    };
    Status::with_details(
        code,
        "refused",
        Bytes::from(any.write_to_bytes().expect("Any serializes")),
    )
}

fn enclave_rejected(reason: &str) -> Status {
    refusal(
        Code::PermissionDenied,
        "EnclaveRejectedError",
        &EnclaveRejectedError {
            reason: FastStr::from(reason.to_string()),
            ..Default::default()
        },
    )
}

fn dedup_rejected(message: &str) -> Status {
    refusal(
        Code::Aborted,
        "DedupRejectedError",
        &DedupRejectedError {
            message: FastStr::from(message.to_string()),
            ..Default::default()
        },
    )
}

impl FakeFs {
    /// The service's check of a request: the enclave signature over
    /// `message` verifies under `enclave_pk`, which is an active deployment of
    /// `attester`.
    #[expect(
        clippy::result_large_err,
        reason = "the service trait's own error type; boxing it would not match the signature"
    )]
    fn authenticate(
        &self,
        message: &[u8],
        attester: &[u8; 20],
        enclave_pk: &[u8],
        signature: &[u8],
    ) -> Result<(), Status> {
        use ed25519_dalek::{Signature, VerifyingKey};

        let enclave_pk = fixed::<32>(enclave_pk, "enclave_pk")?;
        let signature = fixed::<64>(signature, "the enclave signature")?;
        VerifyingKey::from_bytes(&enclave_pk)
            .and_then(|key| key.verify_strict(message, &Signature::from_bytes(&signature)))
            .map_err(|_| enclave_rejected("the signature does not verify under enclave_pk"))?;
        match self.enclaves.get(&enclave_pk) {
            None => Err(enclave_rejected("enclave_pk is not an active deployment")),
            Some(registered) if registered != attester => Err(enclave_rejected(
                "enclave_pk is registered under another attester",
            )),
            Some(_) => Ok(()),
        }
    }
}

#[expect(
    clippy::result_large_err,
    reason = "the service trait's own error type; boxing it would not match the signature"
)]
fn fixed<const N: usize>(bytes: &[u8], field: &str) -> Result<[u8; N], Status> {
    bytes
        .try_into()
        .map_err(|_| Status::invalid_argument(format!("{field} is not {N} bytes")))
}

impl FingerprintService for FakeFs {
    async fn compute_batch_fingerprint(
        &self,
        req: Request<ComputeBatchFingerprintRequest>,
    ) -> Result<Response<ComputeBatchFingerprintResponse>, Status> {
        let req = req.into_inner();
        // Authenticate first: an unauthenticated page claims nothing.
        let attester = fixed::<20>(req.attester.as_ref(), "attester")?;
        let ctx = fixed::<32>(req.loader_context.as_ref(), "loader_context")?;
        let items: Vec<ClaimPageItem<'_>> = req
            .transaction_batch
            .iter()
            .map(|item| {
                let data = item.transaction_data.as_ref();
                let amount = data.and_then(|d| d.amount.as_ref());
                ClaimPageItem {
                    item_id: item.item_id.as_str(),
                    bank_identifier: data.map_or("", |d| d.bank_identifier.as_str()),
                    currency: amount.map_or(0, |a| u32::try_from(a.currency.inner()).unwrap_or(0)),
                    units: amount.map_or(0, |a| a.units),
                    atto: amount.map_or(0, |a| a.atto),
                    settlement_date: data.map_or(0, |d| d.settlement_date),
                    direction: data.map_or(0, |d| u8::try_from(d.direction.inner()).unwrap_or(0)),
                }
            })
            .collect();
        let message = ClaimPageFields {
            attester: &attester,
            loader_context: &ctx,
            items: &items,
        }
        .signing_message();
        self.authenticate(&message, &attester, &req.enclave_pk, &req.page_sig)?;

        // Calls arrive one at a time, so the read and the decrement need not
        // be one atomic step.
        let incomplete = self.incomplete_answers.load(Ordering::SeqCst) > 0;
        if incomplete {
            self.incomplete_answers.fetch_sub(1, Ordering::SeqCst);
        }
        let results: Vec<ItemFingerprint> = req
            .transaction_batch
            .iter()
            .filter(|item| !incomplete || !self.omitted.contains(item.item_id.as_str()))
            .map(|item| {
                // A fingerprint that is distinct per item and reproducible here.
                let mut f = [0u8; 32];
                f[0] = u8::try_from(item.item_id.len()).unwrap_or(u8::MAX);
                f[1] = item.item_id.as_bytes().last().copied().unwrap_or(0);
                // A refused epoch refuses its own items only: no
                // fingerprint, no verdict, the epoch that refused.
                if let Some(refusal) = self.refused_items.get(item.item_id.as_str()) {
                    return ItemFingerprint {
                        item_id: item.item_id.clone(),
                        fingerprint: None,
                        dedup_status: DedupStatus::DEDUP_STATUS_UNSPECIFIED,
                        winning_context: Default::default(),
                        fs_epoch: self.pool_of(&item.item_id),
                        refusal: *refusal,
                    };
                }
                let len = if self.truncated.contains(item.item_id.as_str()) {
                    31
                } else {
                    32
                };
                ItemFingerprint {
                    item_id: item.item_id.clone(),
                    fingerprint: Some(Fingerprint {
                        fingerprint: f[..len].to_vec().into(),
                        compact_fingerprint: Default::default(),
                        _unknown_fields: Default::default(),
                    }),
                    dedup_status: self.verdict,
                    winning_context: Default::default(),
                    fs_epoch: self.pool_of(&item.item_id),
                    refusal: Default::default(),
                }
            })
            .collect();

        // The claim pools this cursor's seals will be checked against: only
        // records the caller won, counted once each however often re-claimed,
        // each in the pool its epoch selects.
        if let Ok(ctx) = <[u8; 32]>::try_from(req.loader_context.as_ref()) {
            let mut pool = self.pool.lock().expect("lock poisoned");
            if matches!(
                self.verdict,
                DedupStatus::DEDUP_STATUS_FIRST | DedupStatus::DEDUP_STATUS_IDEMPOTENT
            ) {
                for result in &results {
                    if let Some(f) = &result.fingerprint {
                        if let Ok(f) = <[u8; 32]>::try_from(f.fingerprint.as_ref()) {
                            pool.entry((ctx, result.fs_epoch)).or_default().insert(f);
                        }
                    }
                }
            }
            if let Some(phantom) = self.phantom_claim {
                pool.entry((ctx, self.committee.epoch))
                    .or_default()
                    .insert(phantom);
            }
        }

        self.seen.lock().expect("lock poisoned").push(req);

        Ok(Response::new(ComputeBatchFingerprintResponse {
            results,
            _unknown_fields: Default::default(),
        }))
    }

    async fn seal_batch(
        &self,
        req: Request<SealBatchRequest>,
    ) -> Result<Response<SealBatchResponse>, Status> {
        let req = req.into_inner();
        self.proposals
            .lock()
            .expect("lock poisoned")
            .push(req.clone());
        if self
            .unavailable
            .fetch_update(Ordering::SeqCst, Ordering::SeqCst, |n| n.checked_sub(1))
            .is_ok()
        {
            return Err(Status::new(Code::Unavailable, "the service is restarting"));
        }

        let ctx = fixed::<32>(req.loader_context.as_ref(), "loader_context")?;
        let f_fold = fixed::<32>(req.f_fold.as_ref(), "f_fold")?;
        let attester = fixed::<20>(req.attester.as_ref(), "attester")?;
        let id = fixed::<32>(req.seal_id.as_ref(), "seal_id")?;
        // Authenticate first: an unauthenticated proposal is refused and
        // nothing about the batch is looked at, let alone recorded.
        let message = SealRequestFields {
            attester: &attester,
            ctx: &ctx,
            seal_id: &id,
            count: req.count,
            f_fold: &f_fold,
            pool_epoch: req.fs_epoch,
        }
        .signing_message();
        self.authenticate(&message, &attester, &req.enclave_pk, &req.enclave_sig)?;
        if self.mode == SealMode::EnclaveRetired {
            return Err(enclave_rejected("enclave_pk is not an active deployment"));
        }

        // An attempt already proposed: the identical tuple is a retry and
        // gets that attempt's record back, its certificate made now if the
        // round did not complete before; the same id with anything else
        // differing is a conflict, since an attempt is immutable.
        let key = (ctx, req.fs_epoch);
        let known = self
            .sealed
            .lock()
            .expect("lock poisoned")
            .get(&key)
            .cloned()
            .unwrap_or_default();
        if let Some(at) = known.iter().position(|a| a.seal_id == id) {
            let mut attempt = known[at].clone();
            if attempt.attester != attester
                || attempt.count != req.count
                || attempt.f_fold != f_fold
            {
                return Err(dedup_rejected(
                    "this seal_id was proposed with other contents (seal conflict)",
                ));
            }
            if attempt.response.handle_sig.is_empty() {
                attempt.response =
                    self.certificate(&ctx, &attester, &id, req.count, &f_fold, req.fs_epoch);
                self.sealed
                    .lock()
                    .expect("lock poisoned")
                    .get_mut(&key)
                    .expect("known")[at] = attempt.clone();
            }
            return Ok(Response::new(attempt.response));
        }
        // The pool's first attempt binds its attester.
        if known.first().is_some_and(|a| a.attester != attester) {
            return Err(dedup_rejected(
                "the pool's first attempt named another attester (seal conflict)",
            ));
        }

        // A new attempt: the two aggregates the service can recompute from
        // its own finalized claims, in the pool the request names, as the
        // pool stands now.
        let won = self
            .pool
            .lock()
            .expect("lock poisoned")
            .get(&key)
            .cloned()
            .unwrap_or_default();
        let mut expected = FoldAccumulator::new();
        for f in &won {
            expected.add(f, &ctx);
        }
        if req.count != won.len() as u64 || f_fold != expected.root_bytes() {
            return Err(dedup_rejected(
                "the declared count or fold is not this cursor's finalized claims",
            ));
        }

        let response = self.certificate(&ctx, &attester, &id, req.count, &f_fold, req.fs_epoch);
        self.sealed
            .lock()
            .expect("lock poisoned")
            .entry(key)
            .or_default()
            .push(Attempt {
                response: response.clone(),
                attester,
                seal_id: id,
                count: req.count,
                f_fold,
            });

        if self.mode == SealMode::LoseTheAnswer {
            // Recorded; the answer simply never arrives.
            tokio::time::sleep(StdDuration::from_secs(30)).await;
        }
        Ok(Response::new(response))
    }

    async fn get_sealed_batch(
        &self,
        req: Request<GetSealedBatchRequest>,
    ) -> Result<Response<GetSealedBatchResponse>, Status> {
        let req = req.into_inner();
        let ctx = fixed::<32>(req.loader_context.as_ref(), "loader_context")?;
        let attempts = self
            .sealed
            .lock()
            .expect("lock poisoned")
            .get(&(ctx, req.fs_epoch))
            .cloned()
            .unwrap_or_default();
        // A named attempt, or the pool's latest when none is named.
        let attempt = if req.seal_id.is_empty() {
            attempts.last().cloned()
        } else {
            let id = fixed::<32>(req.seal_id.as_ref(), "seal_id")?;
            attempts.into_iter().find(|a| a.seal_id == id)
        };
        let Some(attempt) = attempt else {
            return Ok(Response::new(GetSealedBatchResponse {
                sealed: false,
                ..Default::default()
            }));
        };
        // The read returns the certificate stored on the attempt's record.
        let record = attempt.response;
        Ok(Response::new(GetSealedBatchResponse {
            sealed: true,
            count: attempt.count,
            applied_height: record.applied_height,
            f_fold: Bytes::from(attempt.f_fold.to_vec()),
            group_key: record.group_key,
            dst: record.dst,
            handle_sig: record.handle_sig,
            attester: Bytes::copy_from_slice(&attempt.attester),
            seal_id: Bytes::copy_from_slice(&attempt.seal_id),
            epoch_entry: record.epoch_entry,
            // Nothing here settles, so no attempt is ever chosen.
            state: SealState::SEAL_STATE_PROPOSED,
            _unknown_fields: Default::default(),
        }))
    }

    async fn get_epoch(
        &self,
        req: Request<GetEpochRequest>,
    ) -> Result<Response<GetEpochResponse>, Status> {
        // The directory holds one epoch: the committee's own.
        let epoch = req.into_inner().epoch;
        if epoch != self.committee.epoch {
            return Err(Status::new(
                Code::NotFound,
                format!("epoch {epoch} has no directory entry here"),
            ));
        }
        Ok(Response::new(GetEpochResponse {
            entry: Some((&self.committee.epoch_entry()).into()),
            _unknown_fields: Default::default(),
        }))
    }
}

/// Serve `fake` on an ephemeral port and return the client pointed at it.
async fn serve(fake: FakeFs) -> FingerprintClient {
    serve_with_timeout(fake, 10).await
}

/// [`serve`] with a chosen call deadline — the seal recovery path needs one
/// short enough to elapse inside a test.
async fn serve_with_timeout(fake: FakeFs, timeout_secs: u64) -> FingerprintClient {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("a free port");
    let port = listener.local_addr().expect("bound").port();

    tokio::spawn(async move {
        let _ = volo_grpc::server::Server::new()
            .add_service(
                volo_grpc::server::ServiceBuilder::new(FingerprintServiceServer::new(fake)).build(),
            )
            .run(volo::net::incoming::DefaultIncoming::from(listener))
            .await;
    });

    FingerprintClient::new(&FingerprintConfig {
        timeout_secs: std::num::NonZeroU64::new(timeout_secs).expect("a non-zero deadline"),
        ..FingerprintConfig::new(format!("127.0.0.1:{port}")).expect("valid endpoint")
    })
    .expect("plaintext needs no TLS setup")
}

// ── the inner pipeline stage ────────────────────────────────────────────

#[derive(Debug)]
struct TestBatchInfo;

impl BatchInfo for TestBatchInfo {
    fn try_from_after(_after: After) -> Result<Self, DomainError> {
        Ok(TestBatchInfo)
    }
}

/// What the exchange-rate stage below hands up when the request settles in
/// the record's own currency: an amount unchanged, at a rate of one. A
/// removal has no record, so nothing to settle.
fn settled_as_is<C: HasRecord>(change: C) -> ConvertedChange<C> {
    let settlement = match change.record() {
        Some(tx) => Ok(Settlement {
            source: tx.amount.currency,
            amount: tx.amount.clone(),
            rate: bdp_exchange_rate::Rate::one(tx.amount.currency, Utc::now()),
        }),
        None => Err(NotConverted::NoRecord),
    };
    ConvertedChange {
        change,
        settlement,
        quoted: None,
    }
}

/// Serves one prepared page per call, reporting `HasMore` while pages remain —
/// the shape a provider stage paginates in. Pages are handed up the way the
/// exchange-rate stage below would hand them under a request settling in the
/// records' own currency: every record settled as is.
struct MockInner {
    pages: Mutex<VecDeque<Vec<TransactionChange>>>,
}

impl MockInner {
    fn with_pages(pages: Vec<Vec<TransactionChange>>) -> Self {
        Self {
            pages: Mutex::new(pages.into()),
        }
    }
}

impl TransactionSyncIntegration for MockInner {
    type BatchInfo = TestBatchInfo;
    type Change = ConvertedChange<TransactionChange>;
    type Summary = ();

    async fn load_changes(
        &self,
        _consent_id: &str,
        _account_id: &str,
        _consent_token: &str,
        _options: LoadingOptions<Self::BatchInfo>,
    ) -> Result<ChangeBatch<Self::Change, Self::BatchInfo, Self::Summary>, DomainError> {
        let mut pages = self.pages.lock().expect("lock poisoned");
        let changes = pages
            .pop_front()
            .ok_or(DomainError::Internal {
                message: "no page prepared".into(),
            })?
            .into_iter()
            .map(settled_as_is)
            .collect();
        let state = if pages.is_empty() {
            BatchLoadingState::Finished(())
        } else {
            BatchLoadingState::HasMore(TestBatchInfo)
        };
        Ok(ChangeBatch { changes, state })
    }
}

fn spending(id: &str) -> TransactionChange {
    TransactionChange::Added(Transaction::new(
        id.to_string(),
        "dbc:GB:NWBK".to_string(),
        Money::new(Currency::Euro, 12, 340_000_000_000_000_000).expect("valid money"),
        None,
        Some(Utc::now() - Duration::days(2)),
        "a purchase".to_string(),
        TransactionStatus::TransactionStatusPosted,
        true,
        false,
    ))
}

/// The day every sealed sync of these tests requests.
const DAY: u64 = 20_260_910;

fn options() -> LoadingOptions<FingerprintBatchInfo<TestBatchInfo>> {
    LoadingOptions {
        batch_info: FingerprintBatchInfo {
            after: After::Cursor("cursor-1".to_string()),
            inner: TestBatchInfo,
        },
        end_timestamp: Utc::now(),
        worldwide_day: bdp_integration::worldwide_day::utc_day_ending_at(Utc::now()),
        settlement_currency: Currency::Euro,
        processing_version: Default::default(),
        bank_identifier: None,
    }
}

async fn run_with(
    verdict: DedupStatus,
    pages: Vec<Vec<TransactionChange>>,
) -> (FakeFs, Vec<Result<[u8; 32], NotFingerprinted>>) {
    run_against(FakeFs::new(verdict), pages).await
}

async fn run_against(
    fake: FakeFs,
    pages: Vec<Vec<TransactionChange>>,
) -> (FakeFs, Vec<Result<[u8; 32], NotFingerprinted>>) {
    let client = Arc::new(serve(fake.clone()).await);
    let inner = Arc::new(MockInner::with_pages(pages));
    let stage = TransactionSyncFingerprinter::new(
        inner,
        client,
        signer(&enclave()),
        Arc::new(Metrics::new()),
    );

    let batch = stage
        .load_changes("consent-1", "account-1", "token", options())
        .await
        .expect("the page loads");

    let fingerprints = batch
        .changes
        .iter()
        .map(|c| {
            c.claim
                .as_ref()
                .map(|c| c.fingerprint.into_bytes())
                .map_err(|e| *e)
        })
        .collect();
    (fake, fingerprints)
}

// ── tests ───────────────────────────────────────────────────────────────

/// A record the stage filters out is not in the request, so an error names a
/// record by its place among the request's items, not on the page.
#[tokio::test]
async fn a_missing_result_names_the_request_item() {
    let income = TransactionChange::Added(Transaction::new(
        "t2".to_string(),
        "dbc:GB:NWBK".to_string(),
        Money::new(Currency::Euro, 5, 0).expect("valid money"),
        None,
        Some(Utc::now() - Duration::days(2)),
        "a refund".to_string(),
        TransactionStatus::TransactionStatusPosted,
        false,
        false,
    ));
    let page: Vec<_> = vec![spending("t1"), income, spending("t3")]
        .into_iter()
        .map(settled_as_is)
        .collect();
    let now = Utc::now();
    let items: Vec<_> = page
        .iter()
        .filter_map(|change| claim::request_for(change.record(), change.settlement(), now).ok())
        .map(|request| request.item)
        .collect();
    assert_eq!(items.len(), 2, "the income record is filtered out");

    let client = serve(FakeFs::new(DedupStatus::DEDUP_STATUS_FIRST).omitting("t3")).await;
    let signer = signer(&enclave());
    let page = UnsignedClaimPage::new(&[7u8; 32], &signer.attester(), &signer.enclave_pk(), &items);
    let signature = signer
        .sign_claim_page(&page.signing_body())
        .expect("a registered signer signs");
    let err = client
        .compute_batch(page.signed(&signature.signature))
        .await
        .expect_err("t3 has no result");

    assert_eq!(err.request_item(), Some(1));
    assert_eq!(
        err.to_string(),
        "fingerprint service response is missing request item 1 of 2"
    );
}

/// An answer that left a record out is asked again within the request, and
/// the page is served from the complete answer that follows.
#[tokio::test]
async fn an_incomplete_answer_followed_by_a_complete_one_serves_the_page() {
    let fake = FakeFs::new(DedupStatus::DEDUP_STATUS_FIRST).omitting_once("t2");
    let client = Arc::new(serve(fake.clone()).await);
    let inner = Arc::new(MockInner::with_pages(vec![vec![
        spending("t1"),
        spending("t2"),
    ]]));
    let stage = TransactionSyncFingerprinter::new(
        inner,
        client,
        signer(&enclave()),
        Arc::new(Metrics::new()),
    );

    let batch = stage
        .load_changes("consent-1", "account-1", "token", options())
        .await
        .expect("served from the second answer");

    assert!(batch.changes.iter().all(|c| c.claim.is_ok()));
    assert_eq!(
        fake.seen.lock().expect("lock poisoned").len(),
        2,
        "asked, then once more"
    );
}

/// One record left out of the answer, or answered with a fingerprint of the
/// wrong length, fails the request for a retry: served, the page would carry
/// no fingerprint for any of its records, and none could be claimed again.
#[tokio::test]
async fn an_incomplete_answer_fails_the_request_rather_than_the_page() {
    for (fake, says) in [
        (
            FakeFs::new(DedupStatus::DEDUP_STATUS_FIRST).omitting("t2"),
            "missing request item 1 of 2",
        ),
        (
            FakeFs::new(DedupStatus::DEDUP_STATUS_FIRST).truncating("t2"),
            "31 bytes, expected 32",
        ),
    ] {
        let client = Arc::new(serve(fake.clone()).await);
        let inner = Arc::new(MockInner::with_pages(vec![vec![
            spending("t1"),
            spending("t2"),
        ]]));
        let stage = TransactionSyncFingerprinter::new(
            inner,
            client,
            signer(&enclave()),
            Arc::new(Metrics::new()),
        );
        let result = stage
            .load_changes("consent-1", "account-1", "token", options())
            .await;
        let Err(DomainError::TemporarilyUnavailable { message }) = result else {
            panic!("expected TemporarilyUnavailable, got {:?}", result.err())
        };
        assert!(message.contains(says), "{message}");
        assert_eq!(
            fake.seen.lock().expect("lock poisoned").len(),
            3,
            "asked, then twice more"
        );
    }
}

#[tokio::test]
async fn a_record_this_batch_won_arrives_with_its_fingerprint() {
    let (_fake, fingerprints) =
        run_with(DedupStatus::DEDUP_STATUS_FIRST, vec![vec![spending("t1")]]).await;
    assert!(fingerprints[0].is_ok(), "a first claim is ours to deliver");
}

#[tokio::test]
async fn a_reclaim_under_our_own_context_is_still_ours() {
    let (_fake, fingerprints) = run_with(
        DedupStatus::DEDUP_STATUS_IDEMPOTENT,
        vec![vec![spending("t1")]],
    )
    .await;
    assert!(
        fingerprints[0].is_ok(),
        "a retry re-claims the record it already holds; it is in the pool once",
    );
}

#[tokio::test]
async fn a_record_another_sra_claimed_first_arrives_without_one() {
    let (_fake, fingerprints) = run_with(
        DedupStatus::DEDUP_STATUS_DUPLICATE,
        vec![vec![spending("t1")]],
    )
    .await;
    // The service returned a fingerprint for it — the stage withholds it, because
    // on the wire a delivered fingerprint means "this record is in our claim pool".
    assert_eq!(
        fingerprints[0],
        Err(NotFingerprinted::ClaimedElsewhere),
        "another party holds this record; settling it would double-settle",
    );
}

/// RFC-0019: the service judges a page one key epoch at a time, and an epoch
/// past its retention refuses its own items only. The page is served; the
/// refused records say why under the reason a consumer already acts on, and
/// the rest are claimed.
#[tokio::test]
async fn an_expired_epoch_refuses_its_own_items_and_the_page_is_claimed() {
    let fake = FakeFs::new(DedupStatus::DEDUP_STATUS_FIRST)
        .with_refused_items(&[("t2", ClaimRefusal::CLAIM_REFUSAL_EPOCH_EXPIRED)]);
    let (fake, fingerprints) = run_against(fake, vec![vec![spending("t1"), spending("t2")]]).await;
    assert!(
        fingerprints[0].is_ok(),
        "the served epoch's item is claimed"
    );
    assert_eq!(fingerprints[1], Err(NotFingerprinted::SettledTooLongAgo));
    assert_eq!(
        fake.seen.lock().expect("lock poisoned").len(),
        1,
        "one call: nothing was filtered out ahead of the service"
    );
}

/// RFC-0019: a record sent inside the window can be ahead of the service's
/// epochs only while the service's applied time lags. Served unclaimed, it
/// would be spent once the cursor moved past it, so the request fails as
/// unavailable for a retry, which reaches the submitter as `UNAVAILABLE`.
#[tokio::test]
async fn an_epoch_ahead_fails_the_request_for_a_retry() {
    let fake = FakeFs::new(DedupStatus::DEDUP_STATUS_FIRST)
        .with_refused_items(&[("t2", ClaimRefusal::CLAIM_REFUSAL_EPOCH_AHEAD)]);
    let client = Arc::new(serve(fake.clone()).await);
    let metrics = Arc::new(Metrics::new());
    let stage = TransactionSyncFingerprinter::new(
        Arc::new(MockInner::with_pages(vec![vec![
            spending("t1"),
            spending("t2"),
        ]])),
        client,
        signer(&enclave()),
        Arc::clone(&metrics),
    );

    let result = stage
        .load_changes("consent-1", "account-1", "token", options())
        .await;
    assert!(
        matches!(result, Err(DomainError::TemporarilyUnavailable { .. })),
        "a record ahead of the service's epochs must not be served unclaimed"
    );
    assert_eq!(
        fake.seen.lock().expect("lock poisoned").len(),
        1,
        "the page was sent and answered"
    );
    assert_eq!(
        metrics
            .fingerprint_pages_total
            .get_or_create(&OutcomeLabel {
                outcome: "refused_epoch_ahead".to_string(),
            })
            .get(),
        1,
    );
}

#[tokio::test]
async fn a_verdict_this_client_cannot_read_is_not_treated_as_a_claim() {
    let (_fake, fingerprints) = run_with(DedupStatus::from(99), vec![vec![spending("t1")]]).await;
    assert_eq!(
        fingerprints[0],
        Err(NotFingerprinted::ServiceError),
        "an unrecognised verdict is a service fault, not another party's claim",
    );
}

#[tokio::test]
async fn a_page_maps_onto_the_wire_as_the_network_expects() {
    let (fake, _) = run_with(DedupStatus::DEDUP_STATUS_FIRST, vec![vec![spending("t1")]]).await;

    let seen = fake.seen.lock().expect("lock poisoned");
    let request = seen.first().expect("the service was called");
    assert_eq!(request.loader_context.len(), 32, "a 32-byte batch context");

    let item = request.transaction_batch.first().expect("one item");
    assert_eq!(item.item_id.as_str(), "t1");

    let data = item
        .transaction_data
        .as_ref()
        .expect("transaction data is always set");
    assert_eq!(data.bank_identifier.as_str(), "dbc:GB:NWBK");
    assert_eq!(
        data.direction,
        Direction::DIRECTION_DEBIT,
        "any other direction forks the fingerprint for the same transaction",
    );

    let WireMoney {
        currency,
        units,
        atto,
        ..
    } = data.amount.as_ref().expect("amount is always set");
    assert_eq!(currency.inner(), 978, "EUR as its ISO-4217 numeric code");
    assert_eq!(*units, 12);
    assert_eq!(*atto, 340_000_000_000_000_000);
}

/// Drive the pagination loop the orchestrator runs, returning how many records
/// were delivered with a fingerprint.
async fn drive(stage: &TransactionSyncFingerprinter<MockInner>) -> usize {
    let mut options = options();
    let mut delivered = 0;
    loop {
        let batch = stage
            .load_changes("consent-1", "account-1", "token", options)
            .await
            .expect("the page loads");
        delivered += batch.changes.iter().filter(|c| c.claim.is_ok()).count();

        match batch.state {
            BatchLoadingState::HasMore(next) => {
                options = LoadingOptions {
                    batch_info: next,
                    end_timestamp: Utc::now(),
                    worldwide_day: bdp_integration::worldwide_day::utc_day_ending_at(Utc::now()),
                    settlement_currency: bdp_integration::types::Currency::UsDollar,
                    processing_version: Default::default(),
                    bank_identifier: None,
                }
            }
            BatchLoadingState::Finished(()) => return delivered,
        }
    }
}

#[tokio::test]
async fn every_page_of_a_batch_claims_under_one_context() {
    // A batch is however many pages the provider stage returns it in. Each page
    // is claimed on its own, but all of them must land in the same claim pool:
    // a page that claimed elsewhere would be missing from the batch a seal
    // binds, and its records would be unsettleable.
    let fake = FakeFs::new(DedupStatus::DEDUP_STATUS_FIRST);
    let client = Arc::new(serve(fake.clone()).await);
    let inner = Arc::new(MockInner::with_pages(vec![
        vec![spending("t1"), spending("t2")],
        vec![spending("t3")],
        vec![spending("t4")],
    ]));
    let stage = TransactionSyncFingerprinter::new(
        inner,
        client,
        signer(&enclave()),
        Arc::new(Metrics::new()),
    );

    let delivered = drive(&stage).await;
    assert_eq!(delivered, 4, "every record on every page is fingerprinted");

    let seen = fake.seen.lock().expect("lock poisoned");
    assert_eq!(seen.len(), 3, "one call per page");
    let contexts: Vec<_> = seen.iter().map(|r| r.loader_context.clone()).collect();
    assert!(
        contexts.windows(2).all(|w| w[0] == w[1]),
        "all pages of a batch claim under one context",
    );
}

#[tokio::test]
async fn a_retried_batch_claims_under_the_same_context() {
    // Two runs of the same batch — the same consent, account and starting
    // cursor. A fresh context per attempt would lose every record of the retry
    // to the abandoned attempt, for the whole claim window.
    let fake = FakeFs::new(DedupStatus::DEDUP_STATUS_FIRST);
    let client = Arc::new(serve(fake.clone()).await);
    // One page per attempt.
    let inner = Arc::new(MockInner::with_pages(vec![
        vec![spending("t1")],
        vec![spending("t1")],
    ]));
    let stage = TransactionSyncFingerprinter::new(
        inner,
        client,
        signer(&enclave()),
        Arc::new(Metrics::new()),
    );

    for _ in 0..2 {
        stage
            .load_changes("consent-1", "account-1", "token", options())
            .await
            .expect("the page loads");
    }

    let seen = fake.seen.lock().expect("lock poisoned");
    assert_eq!(seen.len(), 2, "both attempts reached the service");
    assert_eq!(
        seen[0].loader_context, seen[1].loader_context,
        "a retry must re-claim under the context it used before",
    );
}

// ── the sealed sync ─────────────────────────────────────────────────────

/// The pipeline below the fingerprint stage in a sealed sync: one page of
/// commitment-proved changes, released with the commitment the prover signs.
///
/// One page, not several, because the commitment stage holds inner pages back
/// and releases them all with `Finished` (RFC-0010's three-pass proving) — the
/// tally is over the whole sync, which is what a seal is made for.
struct CommittedInner {
    changes: Mutex<Option<Vec<ConvertedChange<CommitmentChange<TransactionChange>>>>>,
    /// The commitment sequence the sync is emitted under.
    sequence: u64,
}

impl TransactionSyncIntegration for CommittedInner {
    type BatchInfo = TestBatchInfo;
    type Change = ConvertedChange<CommitmentChange<TransactionChange>>;
    type Summary = BatchCommitment<Vec<u8>>;

    async fn load_changes(
        &self,
        _consent_id: &str,
        _account_id: &str,
        _consent_token: &str,
        _options: LoadingOptions<Self::BatchInfo>,
    ) -> Result<ChangeBatch<Self::Change, Self::BatchInfo, Self::Summary>, DomainError> {
        let changes =
            self.changes
                .lock()
                .expect("lock poisoned")
                .take()
                .ok_or(DomainError::Internal {
                    message: "no page prepared".into(),
                })?;
        Ok(ChangeBatch {
            changes,
            state: BatchLoadingState::Finished(BatchCommitment {
                next_cursor: "cursor-out".to_string(),
                commitment_root: vec![0x11; 48],
                prev_commitment_root: vec![0x00; 48],
                transaction_count: 1,
                sequence: self.sequence,
            }),
        })
    }
}

fn proved(id: &str) -> CommitmentChange<TransactionChange> {
    CommitmentChange {
        change: spending(id),
        prev_proof: None,
        prev_value: None,
        curr_proof: CommitmentProof {
            proof_data: vec![0xBB; 16],
        },
    }
}

/// The manifest the local enclave boots with; its digest is what a seal's
/// signature is checked against.
fn manifest() -> RuntimeManifest {
    RuntimeManifest {
        provider: "fake".to_string(),
        build_profile: BuildProfile::Release,
        effective_base_url: String::new(),
        provider_environment: "test".to_string(),
        jurisdiction: String::new(),
        upstream_pins: Vec::new(),
        bank_identifier_scheme: "dbc".to_string(),
        credential_id: String::new(),
        sealing_key_is_zero: false,
        peer_measurements: Vec::new(),
        srs_digest: [0u8; 32],
        exchange_rate_endpoint: String::new(),
        exchange_rate_pins: Vec::new(),
        reference_sources: Vec::new(),
        max_deviation_bps: 500,
        reference_mode: bdp_sync_prover::manifest::ReferenceMode::Warn,
        lookback_days: 10,
        fingerprint_genesis_secs: 1_767_225_600,
        fingerprint_day_secs: 86_400,
    }
}

/// One whole sealed sync: claim a page, tally what it won, propose a seal,
/// sign what comes back.
///
/// Returns the fake service (for what it was asked), the enclave (for the key
/// and manifest a verifier needs), the metrics, and the attested summary.
async fn sealed_sync(
    fake: FakeFs,
    timeout_secs: u64,
    ids: &[&str],
) -> (
    FakeFs,
    Arc<LocalEnclave>,
    Arc<Metrics>,
    bdp_sync_prover::AttestedBatchCommitment<Vec<u8>>,
) {
    let (fake, enclave, metrics, batch) = sealed_sync_of(
        fake,
        timeout_secs,
        ids.iter().map(|id| settled_as_is(proved(id))).collect(),
        Currency::Euro,
    )
    .await;
    let BatchLoadingState::Finished(summary) = batch.state else {
        unreachable!("one page, released with the commitment")
    };
    (fake, enclave, metrics, summary)
}

/// What the whole pipeline delivers: every change signed, fingerprinted over
/// its settlement verdict, and the attested summary.
type SealedBatch = ChangeBatch<
    bdp_sync_prover::SignedChange<
        bdp_sync_fingerprint::FingerprintedChange<
            ConvertedChange<CommitmentChange<TransactionChange>>,
        >,
    >,
    FingerprintBatchInfo<TestBatchInfo>,
    bdp_sync_prover::AttestedBatchCommitment<Vec<u8>>,
>;

/// [`sealed_sync`] over the changes as the exchange-rate stage handed them
/// up, under `settlement_currency`, returning the whole delivered batch.
async fn sealed_sync_of(
    fake: FakeFs,
    timeout_secs: u64,
    changes: Vec<ConvertedChange<CommitmentChange<TransactionChange>>>,
    settlement_currency: Currency,
) -> (FakeFs, Arc<LocalEnclave>, Arc<Metrics>, SealedBatch) {
    let (fake, enclave, metrics, batch) = try_sealed_sync_of(
        fake,
        timeout_secs,
        changes,
        settlement_currency,
        SEQUENCE,
        true,
    )
    .await;
    (fake, enclave, metrics, batch.expect("the sync completes"))
}

/// One sync of `ids` emitted under commitment `sequence`, from the same
/// cursor every time: what a consumer's retry of a failed sync looks like.
/// Returns the sync's result rather than insisting it completes.
async fn try_sealed_sync(
    fake: FakeFs,
    ids: &[&str],
    sequence: u64,
) -> (FakeFs, Arc<Metrics>, Result<SealedBatch, DomainError>) {
    let (fake, _enclave, metrics, batch) = try_sealed_sync_of(
        fake,
        10,
        ids.iter().map(|id| settled_as_is(proved(id))).collect(),
        Currency::Euro,
        sequence,
        true,
    )
    .await;
    (fake, metrics, batch)
}

async fn try_sealed_sync_of(
    fake: FakeFs,
    timeout_secs: u64,
    changes: Vec<ConvertedChange<CommitmentChange<TransactionChange>>>,
    settlement_currency: Currency,
    sequence: u64,
    registered: bool,
) -> (
    FakeFs,
    Arc<LocalEnclave>,
    Arc<Metrics>,
    Result<SealedBatch, DomainError>,
) {
    let attester = attester_address();
    let enclave = enclave();
    // Registered, as a deployment is once the operator installs its
    // registration; or not yet, as on its first start.
    let signer = if registered {
        signer(&enclave)
    } else {
        RequestSigner::new(
            Arc::clone(&enclave) as Arc<dyn EnclaveOperations>,
            RegistrationSlot::empty(),
            attester,
        )
    };
    let client = Arc::new(serve_with_timeout(fake.clone(), timeout_secs).await);
    let metrics = Arc::new(Metrics::new());

    let inner = Arc::new(CommittedInner {
        changes: Mutex::new(Some(changes)),
        sequence,
    });
    let fingerprinter = Arc::new(TransactionSyncFingerprinter::new(
        inner,
        Arc::clone(&client),
        signer.clone(),
        Arc::clone(&metrics),
    ));
    // What the binary installs, with the default three proposals per pool
    // and no pause between them.
    let sealer =
        Arc::new(FingerprintSealer::new(client, attester, 3).with_first_pause(StdDuration::ZERO));
    let prover =
        TransactionSyncProver::new(fingerprinter, Arc::clone(&enclave), Arc::clone(&metrics))
            .with_seal_source(Arc::new(CommitteeSealSource::new(sealer, signer)));

    let batch = prover
        .load_changes(
            "consent-1",
            "account-1",
            "token",
            LoadingOptions {
                batch_info: FingerprintBatchInfo {
                    after: After::Cursor("cursor-1".to_string()),
                    inner: TestBatchInfo,
                },
                end_timestamp: Utc::now(),
                worldwide_day: DAY,
                settlement_currency,
                processing_version: Default::default(),
                bank_identifier: None,
            },
        )
        .await;
    (fake, enclave, metrics, batch)
}

/// How many claimed batches ended in `outcome`.
fn seals_counted(metrics: &Metrics, outcome: &str) -> u64 {
    metrics
        .prover_seals_total
        .get_or_create(&OutcomeLabel {
            outcome: outcome.to_string(),
        })
        .get()
}

/// The address of the attester every request names.
fn attester_address() -> [u8; 20] {
    *AttesterKey::from_seed(ATTESTER_SEED)
        .expect("a valid secp256k1 scalar")
        .address()
        .as_bytes()
}

// ── seal tests ──────────────────────────────────────────────────────────

#[tokio::test]
async fn a_sealed_batch_carries_an_enclave_signature_a_verifier_accepts() {
    let attester = attester_address();
    let (fake, enclave, metrics, summary) = sealed_sync(FakeFs::sealing(), 10, &["t1", "t2"]).await;

    // What was proposed: the batch's own facts, signed by the enclave.
    let proposals = fake.proposals.lock().expect("lock poisoned");
    let proposal = proposals.first().expect("a seal was proposed");
    let ctx = <[u8; 32]>::try_from(proposal.loader_context.as_ref()).expect("32 bytes");
    assert_eq!(proposal.count, 2, "two records, two distinct fingerprints");
    assert_eq!(
        proposal.fs_epoch, fake.committee.epoch,
        "the pool the batch was recorded in"
    );
    assert_eq!(
        proposal.seal_id.as_ref(),
        &seal_id(
            &ctx,
            SEQUENCE,
            fake.committee.epoch,
            proposal.count,
            &<[u8; 32]>::try_from(proposal.f_fold.as_ref()).expect("32 bytes"),
        ),
        "the seal id derives from the cursor, the commitment sequence and the pool's tally: this sync's attempt",
    );
    assert_eq!(proposal.attester.as_ref(), &attester);
    assert_eq!(
        proposal.enclave_pk.as_ref(),
        &enclave.public_key(),
        "signed by the enclave that signs the seal"
    );
    assert_eq!(proposal.enclave_sig.len(), 64);
    let won = fake
        .pool
        .lock()
        .expect("lock poisoned")
        .get(&(ctx, fake.committee.epoch))
        .cloned()
        .expect("the cursor claimed");
    let mut expected = FoldAccumulator::new();
    for f in &won {
        expected.add(f, &ctx);
    }
    assert_eq!(
        proposal.f_fold.as_ref(),
        &expected.root_bytes(),
        "the fold is over exactly the fingerprints the service recorded as ours",
    );

    // What came back: the pool's seal as the committee stated it, and the
    // enclave's settlement over it.
    assert_eq!(summary.seals.len(), 1, "one pool, one seal");
    let seal = &summary.seals[0];
    let settlement = summary.settlement.as_ref().expect("a sealed sync settles");
    assert_eq!(settlement.context, ctx);
    assert_eq!(seal.pool_epoch, fake.committee.epoch);
    assert_eq!(
        seal.fs_group_key,
        fake.committee.group_key(),
        "the seal discloses the key the handle verified under",
    );
    assert_eq!(
        seal.handle_dst.as_bytes(),
        fake.committee.dst.as_slice(),
        "and the tag it was used with",
    );
    assert_eq!(
        seal.epoch_entry,
        Some(fake.committee.epoch_entry().signed()),
        "and the pool epoch's entry, checked to name that key",
    );
    assert_eq!(
        (seal.count, seal.f_fold),
        (2, expected.root_bytes()),
        "the seal discloses the batch's contents: the tally the certificate covers",
    );
    assert_eq!(
        (settlement.currency, settlement.units, settlement.atto),
        (978, 24, 680_000_000_000_000_000),
        "the certified total is the sum over the records the batch won",
    );
    assert_eq!(
        (settlement.count, settlement.f_fold),
        (seal.count, seal.f_fold),
        "one pool: the batch totals are the seal's",
    );
    assert_eq!(
        settlement.worldwide_day, DAY,
        "the settlement signs the day the request named (RFC-0019)",
    );

    let signature = <[u8; 64]>::try_from(settlement.settle_sig.as_slice()).expect("Ed25519");
    verify_settlement_signature(
        &SettlementFields {
            context: &settlement.context,
            rm_digest: enclave.rm_digest(),
            commitment_root: summary.batch.commitment_root.as_ref(),
            sequence: summary.batch.sequence,
            currency: settlement.currency,
            units: settlement.units,
            atto: settlement.atto,
            worldwide_day: settlement.worldwide_day,
            count: settlement.count,
            f_fold: &settlement.f_fold,
        },
        &signature,
        &enclave.public_key(),
    )
    .expect("the settlement verifies under the stream's enclave key");

    // The certificate the committee made is rebuildable from the seal's own
    // fields: the same bytes the enclave checked the threshold signature
    // over, which is what makes `count` and `f_fold` on the seal the
    // committee's statement rather than the provider's.
    assert!(bdp_sync_prover::verify_handle(
        &bdp_sync_prover::CommitteeHandle {
            attester,
            ctx,
            seal_id: seal.seal_id.clone(),
            count: seal.count,
            f_fold: seal.f_fold,
            group_key: seal.fs_group_key.clone(),
            dst: seal.handle_dst.clone().into_bytes(),
            signature: fake.committee.sign(&handle_message(
                &attester,
                &ctx,
                &seal.seal_id,
                seal.count,
                &seal.f_fold,
                seal.pool_epoch,
            )),
            epoch_entry: None,
        },
        seal.pool_epoch
    )
    .is_ok());

    assert_eq!(seals_counted(&metrics, "sealed"), 1);
}

/// A sync whose records the service recorded in two pools (they settled in
/// two key epochs) is sealed once per pool and settled once: two proposals
/// naming their pools, two seal ids from one context, and one enclave
/// signature over the totals of both (RFC-0015).
#[tokio::test]
async fn a_sync_straddling_an_epoch_boundary_is_sealed_once_per_pool_and_settled_once() {
    let (fake, _enclave, metrics, summary) = sealed_sync(
        FakeFs::sealing().with_late_items(&["t2"]),
        10,
        &["t1", "t2"],
    )
    .await;
    let epoch = fake.committee.epoch;

    let proposals = fake.proposals.lock().expect("lock poisoned");
    assert_eq!(proposals.len(), 2, "one proposal per pool");
    let named: BTreeSet<u32> = proposals.iter().map(|p| p.fs_epoch).collect();
    assert_eq!(
        named,
        BTreeSet::from([epoch, epoch + 1]),
        "each proposal names its pool"
    );
    assert!(
        proposals.iter().all(|p| p.count == 1),
        "each pool holds one record"
    );

    assert_eq!(summary.seals.len(), 2, "one seal per pool");
    let settlement = summary.settlement.as_ref().expect("settled once");
    let ctx = settlement.context;
    assert_eq!(
        summary
            .seals
            .iter()
            .map(|s| (s.pool_epoch, s.seal_id.clone()))
            .collect::<Vec<_>>(),
        summary
            .seals
            .iter()
            .zip([epoch, epoch + 1])
            .map(|(s, pool)| (
                pool,
                seal_id(&ctx, SEQUENCE, pool, s.count, &s.f_fold).to_vec()
            ))
            .collect::<Vec<_>>(),
        "one seal id per pool, ascending, from the same cursor and sequence"
    );
    assert!(summary.seals.iter().all(|s| s.count == 1));
    assert_eq!(settlement.count, 2, "the settlement sums the pools");
    assert_eq!(
        settlement.f_fold,
        bdp_sync_prover::fold::sum_folds(summary.seals.iter().map(|s| &s.f_fold))
    );
    assert_eq!(seals_counted(&metrics, "sealed"), 2);
}

/// RFC-0017: a record belongs in a settlement batch only when it can be
/// settled. With a settlement currency named, a record the exchange-rate
/// stage refused — here a rate the reference check would not accept — is
/// delivered unclaimed, the service is never asked to claim it, and the
/// batch seals over the records that were settled, totalled in the
/// request's currency. Nothing about the refused record leaves the batch
/// without a total.
#[tokio::test]
async fn a_batch_with_a_refused_record_seals_over_the_settled_ones() {
    let quoted_at = Utc::now() - Duration::days(2);
    // 12.34 EUR at 1.10 = 13.574 USD.
    let settled = ConvertedChange {
        change: proved("t1"),
        settlement: Ok(Settlement {
            source: Currency::Euro,
            amount: Money::new(Currency::UsDollar, 13, 574_000_000_000_000_000)
                .expect("valid money"),
            rate: bdp_exchange_rate::Rate {
                quote: Currency::UsDollar,
                units: 1,
                atto: 100_000_000_000_000_000,
                quoted_at,
            },
        }),
        quoted: None,
    };
    // The same record shape, quoted 545 bps over the reference and refused.
    let refused = ConvertedChange {
        change: proved("t2"),
        settlement: Err(NotConverted::RateOutOfTolerance),
        quoted: Some(Quoted {
            source: Currency::Euro,
            rate: bdp_exchange_rate::Rate {
                quote: Currency::UsDollar,
                units: 1,
                atto: 160_000_000_000_000_000,
                quoted_at,
            },
            reference: Err(ReferenceSkip::Disabled),
        }),
    };
    let (fake, _enclave, metrics, batch) = sealed_sync_of(
        FakeFs::sealing(),
        10,
        vec![settled, refused],
        Currency::UsDollar,
    )
    .await;

    let fingerprints: Vec<_> = batch
        .changes
        .iter()
        .map(|c| c.change.claim.as_ref().map(|_| ()).map_err(|e| *e))
        .collect();
    assert_eq!(
        fingerprints,
        vec![Ok(()), Err(NotFingerprinted::NotSettleable)],
        "the refused record is delivered, unclaimed, with its reason"
    );
    assert_eq!(
        batch.changes[1].change.change.settlement,
        Err(NotConverted::RateOutOfTolerance),
        "beside the reason it has no amount"
    );
    assert!(
        batch.changes[1].change.change.quoted.is_some(),
        "and still the rate it was refused at"
    );

    let seen = fake.seen.lock().expect("lock poisoned");
    assert_eq!(seen.len(), 1);
    assert_eq!(
        seen[0].transaction_batch.len(),
        1,
        "the refused record was never sent to the service"
    );
    drop(seen);

    let BatchLoadingState::Finished(summary) = batch.state else {
        unreachable!("one page, released with the commitment")
    };
    assert_eq!(summary.seals.len(), 1, "the batch seals");
    let seal = &summary.seals[0];
    assert_eq!(
        seal.count, 1,
        "over the one record the batch settled and won"
    );
    let settlement = summary.settlement.as_ref().expect("settled");
    assert_eq!(
        (settlement.currency, settlement.units, settlement.atto),
        (840, 13, 574_000_000_000_000_000),
        "the certified total is the settlement amount, in the request's currency",
    );
    assert_eq!(seals_counted(&metrics, "sealed"), 1);
}

#[tokio::test]
async fn a_certificate_over_another_count_or_fold_seals_nothing() {
    // The committee certifies what the service checked; a certificate whose
    // count or fold is not this batch's is a certificate for another batch.
    // The enclave refuses it and the sync completes uncertified.
    for wrong in [SealMode::CertifyAnotherCount, SealMode::CertifyAnotherFold] {
        let fake = FakeFs::sealing().with_mode(wrong);
        let (_fake, _enclave, metrics, summary) = sealed_sync(fake, 10, &["t1", "t2"]).await;
        assert!(
            summary.seals.is_empty(),
            "a certificate over another batch seals nothing",
        );
        assert_eq!(seals_counted(&metrics, "handle_invalid"), 1);
        assert_eq!(seals_counted(&metrics, "sealed"), 0);
    }
}

#[tokio::test]
async fn a_seal_from_an_enclave_retired_since_its_claims_leaves_the_sync_intact() {
    // L2 retired the deployment after its pages were claimed: the seal is
    // refused with the reason, and the sync completes without one. Nothing
    // about the records changes — they were claimed before the seal was ever
    // proposed.
    let fake = FakeFs::sealing().with_mode(SealMode::EnclaveRetired);
    let (fake, _enclave, metrics, summary) = sealed_sync(fake, 10, &["t1"]).await;

    assert!(
        summary.seals.is_empty(),
        "an unauthenticated seal is no seal"
    );
    assert_eq!(seals_counted(&metrics, "committee_error"), 1);
    assert_eq!(seals_counted(&metrics, "sealed"), 0);
    assert_eq!(
        fake.proposals.lock().expect("lock poisoned").len(),
        1,
        "the proposal was sent and refused, not withheld",
    );
    assert!(
        fake.sealed.lock().expect("lock poisoned").is_empty(),
        "a refused proposal leaves nothing sealed",
    );
}

#[tokio::test]
async fn an_unregistered_deployment_sends_nothing_and_fails_the_sync_for_a_retry() {
    // First start: the enclave key exists, its registration does not yet. The
    // service would refuse every page and every seal, and a refused page is
    // served without fingerprints — its records spent for good. So nothing is
    // sent, and the sync fails as unavailable until the operator registers.
    let (fake, _enclave, _metrics, batch) = try_sealed_sync_of(
        FakeFs::sealing(),
        10,
        vec![settled_as_is(proved("t1"))],
        Currency::Euro,
        SEQUENCE,
        false,
    )
    .await;

    let error = batch.expect_err("an unregistered deployment cannot claim");
    assert!(
        matches!(error, DomainError::TemporarilyUnavailable { .. }),
        "{error:?}"
    );
    assert!(
        fake.seen.lock().expect("lock poisoned").is_empty(),
        "no page was sent"
    );
    assert!(
        fake.proposals.lock().expect("lock poisoned").is_empty(),
        "no seal was proposed"
    );
}

#[tokio::test]
async fn a_page_from_an_enclave_the_service_does_not_hold_is_refused() {
    // Registered locally, but the service's view of L2 holds no such
    // deployment: the page is refused on its merits, served without
    // fingerprints, and nothing is left to seal.
    let fake = FakeFs::sealing().knowing_no_enclave();
    let (fake, _enclave, metrics, summary) = sealed_sync(fake, 10, &["t1"]).await;

    assert!(
        summary.seals.is_empty(),
        "nothing was claimed, so nothing is sealed"
    );
    assert!(
        fake.pool.lock().expect("lock poisoned").is_empty(),
        "nothing was claimed"
    );
    assert!(fake.proposals.lock().expect("lock poisoned").is_empty());
    assert_eq!(
        metrics
            .fingerprint_pages_total
            .get_or_create(&OutcomeLabel {
                outcome: "permission_denied".to_string(),
            })
            .get(),
        1,
    );
}

/// What the service verifies on a claim page, rebuilt from the request it
/// received, is what the enclave signed: the signature verifies under the
/// enclave's key.
#[tokio::test]
async fn every_claim_page_is_signed_by_the_enclave() {
    let (fake, _fingerprints) =
        run_with(DedupStatus::DEDUP_STATUS_FIRST, vec![vec![spending("t1")]]).await;
    let seen = fake.seen.lock().expect("lock poisoned");
    let request = seen.first().expect("the service was called");
    assert_eq!(request.attester.as_ref(), &attester_address());
    assert_eq!(request.enclave_pk.as_ref(), &enclave().public_key());
    assert_eq!(
        request.page_sig.len(),
        64,
        "authenticated: the service accepted it"
    );
}

#[tokio::test]
async fn a_batch_the_service_holds_differently_is_not_sealed() {
    // The service recorded a claim this sync never saw, so the count and the
    // fold it recomputes are not the ones proposed. That disagreement is the
    // whole point of the two fields: it is refused rather than sealed over a
    // set neither side agrees on.
    let fake = FakeFs::sealing().with_phantom_claim([0x99; 32]);
    let (fake, _enclave, metrics, summary) = sealed_sync(fake, 10, &["t1"]).await;

    assert!(summary.seals.is_empty());
    assert!(summary.settlement.is_none());
    assert_eq!(seals_counted(&metrics, "committee_error"), 1);
    assert_eq!(
        fake.proposals.lock().expect("lock poisoned").len(),
        1,
        "a refusal is final: proposed once, not retried",
    );
}

#[tokio::test]
async fn a_batch_the_committee_never_certifies_fails_the_sync_for_a_retry() {
    // Recorded, but never certified: a later sync can still get the
    // certificate, so the sync fails rather than deliver the pool unsealed,
    // once the sealer's three proposals are spent.
    let fake = FakeFs::sealing().with_mode(SealMode::NoCertificate);
    let (fake, metrics, result) = try_sealed_sync(fake, &["t1"], SEQUENCE).await;

    let Err(DomainError::TemporarilyUnavailable { message }) = result else {
        panic!("expected TemporarilyUnavailable")
    };
    assert!(message.contains("3 proposals"), "{message}");
    assert_eq!(seals_counted(&metrics, "unavailable"), 1);
    let proposals = fake.proposals.lock().expect("lock poisoned");
    assert_eq!(proposals.len(), 3, "the whole budget, then the sync fails");
    assert!(
        proposals.iter().all(|p| p.seal_id == proposals[0].seal_id),
        "every proposal re-sends the identical attempt"
    );
    drop(proposals);
    assert_eq!(
        fake.attempts().len(),
        1,
        "one attempt, proposed three times"
    );
}

#[tokio::test]
async fn a_certificate_the_first_round_missed_arrives_on_a_later_proposal() {
    // The first proposal is recorded without a certificate; re-sending the
    // identical proposal runs the committee's round again.
    let fake = FakeFs::sealing().with_uncertified(1);
    let (fake, metrics, result) = try_sealed_sync(fake, &["t1"], SEQUENCE).await;

    let batch = result.expect("the sync completes");
    let BatchLoadingState::Finished(summary) = batch.state else {
        unreachable!("one page, released with the commitment")
    };
    assert_eq!(summary.seals.len(), 1);
    assert_eq!(seals_counted(&metrics, "sealed"), 1);
    assert_eq!(fake.proposals.lock().expect("lock poisoned").len(), 2);
    assert_eq!(fake.attempts().len(), 1, "the same attempt, certified");
}

#[tokio::test]
async fn a_briefly_unavailable_service_is_retried_within_the_sync() {
    let fake = FakeFs::sealing().with_unavailable(2);
    let (fake, metrics, result) = try_sealed_sync(fake, &["t1"], SEQUENCE).await;

    let batch = result.expect("the third proposal seals");
    let BatchLoadingState::Finished(summary) = batch.state else {
        unreachable!("one page, released with the commitment")
    };
    assert_eq!(summary.seals.len(), 1);
    assert_eq!(seals_counted(&metrics, "sealed"), 1);
    assert_eq!(fake.proposals.lock().expect("lock poisoned").len(), 3);
}

#[tokio::test]
async fn a_service_unavailable_for_the_whole_budget_fails_the_sync() {
    let fake = FakeFs::sealing().with_unavailable(3);
    let (fake, metrics, result) = try_sealed_sync(fake, &["t1"], SEQUENCE).await;

    assert!(matches!(
        result,
        Err(DomainError::TemporarilyUnavailable { .. })
    ));
    assert_eq!(seals_counted(&metrics, "unavailable"), 1);
    assert!(fake.attempts().is_empty(), "nothing was ever recorded");
}

#[tokio::test]
async fn a_rerun_from_the_same_cursor_proposes_a_new_attempt() {
    // The first run seals its pool and fails for another reason after it;
    // the consumer runs the same cursor again. The commitment sequence has
    // advanced, so the re-run carries a new seal id over the same claim
    // pool, which the service accepts while the batch is only proposed:
    // the pool the failed run sealed is sealed again, not lost.
    let fake = FakeFs::sealing();
    let (fake, _metrics, first) = try_sealed_sync(fake, &["t1", "t2"], SEQUENCE).await;
    first.expect("the first run seals");
    let (fake, metrics, rerun) = try_sealed_sync(fake, &["t1", "t2"], SEQUENCE + 1).await;

    let batch = rerun.expect("the re-run seals");
    let BatchLoadingState::Finished(summary) = batch.state else {
        unreachable!("one page, released with the commitment")
    };
    assert_eq!(summary.seals.len(), 1);
    assert_eq!(seals_counted(&metrics, "sealed"), 1);
    let settlement = summary.settlement.as_ref().expect("settled");
    let ctx = settlement.context;
    let epoch = fake.committee.epoch;
    let seal = &summary.seals[0];
    let id = |sequence| seal_id(&ctx, sequence, epoch, seal.count, &seal.f_fold);
    assert_eq!(
        seal.seal_id,
        id(SEQUENCE + 1).to_vec(),
        "the re-run's own attempt"
    );
    assert_eq!(
        settlement.settlement_id,
        bdp_seal_codec::settlement::settlement_id(&ctx, SEQUENCE + 1),
        "a sibling settlement of the same context"
    );
    let ids: Vec<[u8; 32]> = fake.attempts().iter().map(|a| a.seal_id).collect();
    assert_eq!(
        ids,
        vec![id(SEQUENCE), id(SEQUENCE + 1)],
        "two sibling attempts at one pool"
    );
}

#[tokio::test]
async fn a_rerun_that_claims_fewer_records_cannot_seal_the_pool() {
    // The bank dropped a record between the two runs. Its claim stays in the
    // service's pool, so the re-run's count and fold describe a smaller pool
    // than the service holds: refused, and no retry can change that, so the
    // pool is delivered without a seal rather than failing the sync.
    let fake = FakeFs::sealing();
    let (fake, _metrics, first) = try_sealed_sync(fake, &["t1", "t2"], SEQUENCE).await;
    first.expect("the first run seals");
    let (fake, metrics, rerun) = try_sealed_sync(fake, &["t1"], SEQUENCE + 1).await;

    let batch = rerun.expect("a refusal still delivers the sync");
    let BatchLoadingState::Finished(summary) = batch.state else {
        unreachable!("one page, released with the commitment")
    };
    assert!(summary.seals.is_empty());
    assert!(summary.settlement.is_none());
    assert_eq!(seals_counted(&metrics, "committee_error"), 1);
    assert_eq!(fake.attempts().len(), 1, "only the first run's attempt");
}

#[tokio::test]
async fn a_lost_seal_answer_is_recovered_by_reading_the_finalized_record() {
    // The proposal landed and the attempt was recorded; the response never
    // arrived. A read of finalized state, naming the attempt, returns the
    // identical certificate — cheaper than a re-proposal and with the same
    // answer.
    let fake = FakeFs::sealing().with_mode(SealMode::LoseTheAnswer);
    let (fake, enclave, metrics, summary) = sealed_sync(fake, 1, &["t1"]).await;

    assert_eq!(seals_counted(&metrics, "sealed"), 1);
    let seal = summary
        .seals
        .first()
        .expect("the certificate was recovered");
    assert_eq!(seal.pool_epoch, fake.committee.epoch);
    assert_eq!(seal.fs_group_key, fake.committee.group_key());

    let settlement = summary.settlement.as_ref().expect("settled");
    let signature = <[u8; 64]>::try_from(settlement.settle_sig.as_slice()).expect("Ed25519");
    verify_settlement_signature(
        &SettlementFields {
            context: &settlement.context,
            rm_digest: enclave.rm_digest(),
            commitment_root: summary.batch.commitment_root.as_ref(),
            sequence: summary.batch.sequence,
            currency: settlement.currency,
            units: settlement.units,
            atto: settlement.atto,
            worldwide_day: settlement.worldwide_day,
            count: settlement.count,
            f_fold: &settlement.f_fold,
        },
        &signature,
        &enclave.public_key(),
    )
    .expect("a recovered certificate settles the same batch");

    assert_eq!(
        fake.proposals.lock().expect("lock poisoned").len(),
        1,
        "the timeout costs one read, not a second proposal",
    );
}
