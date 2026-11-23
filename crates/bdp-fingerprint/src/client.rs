//! The fingerprint-service client.
//!
//! Two calls per key epoch of a page (RFC-0020): the service evaluates the
//! epoch's blinded points in a single committee round, and records the
//! fingerprints the enclave computed from its answer in a single claim.
//! Per-record calls would multiply the expensive part.
//!
//! # What this client does not do
//!
//! It does **not** run the OPRF. It carries blinded points out and evaluated
//! points back; the enclave blinds before and unblinds after
//! (`bdp_sync_prover::oprf`). No request it builds holds a transaction
//! field: an evaluate page is points, a claim is record ids and
//! fingerprints. The canonical preimage a record is fingerprinted from is
//! built here ([`FingerprintRequestItem`]) and stays in the enclave.
//!
//! It also cannot verify that an evaluation was performed correctly — the
//! response carries the evaluated points and nothing to check them against.
//! That verification happens inside the service and is not exportable.

use std::collections::HashMap;
use std::time::Duration;

use chrono::{DateTime, Utc};
use fp_client::canonical::{canonical, Calendar, Direction};
use fp_client::common::{Currency, DedupRejectedError, EnclaveRejectedError};
use fp_client::enclave::{evaluate_page_message, fingerprint_claim_message, ENCLAVE_DOMAIN};
use fp_client::v2::{
    claim_batch_request::Item, ClaimBatchRequest, ClaimBatchResponse, DedupStatus,
    EpochEntry as ProtoEpochEntry, EpochRefusal, EvaluateBlindedRequest, EvaluationServiceClient,
    EvaluationServiceClientBuilder, FingerprintServiceClient, FingerprintServiceClientBuilder,
    GetEpochRequest, GetSealedBatchRequest, GetSealedBatchResponse, SealBatchRequest,
    SealBatchResponse,
};
use pilota::pb::well_known_types::any::Any;
use pilota::pb::{Message, PbMessage};
use pilota::{Bytes, FastStr};
use tracing::debug;
use volo::net::tls::{ClientTlsConfig, TlsConnector};

use crate::config::{FingerprintConfig, TlsConfig};
use crate::eligibility::{self, Ineligible};
use crate::error::FingerprintError;
pub use bdp_seal_codec::epoch_entry::EpochEntry;
pub use fp_client::enclave::BLINDED_POINT_LEN;

/// A record's fingerprint: the 32-byte field element the enclave finalized
/// from the service's evaluation.
///
/// Carried and compared as opaque bytes — it is already the canonical big-endian
/// encoding that downstream consumers expect as a record identifier, so it is never
/// re-encoded here.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct RecordFingerprint {
    bytes: [u8; 32],
    /// The claim pool the fingerprint is recorded in: the key epoch the
    /// record's settlement instant selects on the deployment's calendar
    /// (RFC-0020). A batch is sealed once per pool (RFC-0015), so this is
    /// what the tally groups by.
    pool_epoch: u32,
}

impl RecordFingerprint {
    /// A fingerprint recorded in the `pool_epoch` pool.
    pub fn new(bytes: [u8; 32], pool_epoch: u32) -> Self {
        Self { bytes, pool_epoch }
    }

    /// The raw 32 bytes.
    pub fn as_bytes(&self) -> &[u8; 32] {
        &self.bytes
    }

    /// Consume into the raw 32 bytes.
    pub fn into_bytes(self) -> [u8; 32] {
        self.bytes
    }

    /// The claim pool this fingerprint is recorded in.
    pub fn pool_epoch(&self) -> u32 {
        self.pool_epoch
    }
}

/// Why a record cannot be fingerprinted.
///
/// Every reason is a *filter*, not a failure: the caller drops the record and
/// claims the rest of the page — see [`FingerprintRequestItem::new`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Unsendable {
    /// Not settled, or settled after the request's end (RFC-0019).
    Ineligible(Ineligible),
    /// The currency is not an ISO-4217 code the service's enum knows. It is part
    /// of the fingerprint preimage, so it can be neither defaulted nor dropped:
    /// an unrecognised code would silently fork the fingerprint.
    UnsupportedCurrency {
        /// The numeric code that was not recognised.
        code: i32,
    },
    /// The bank identifier is not one the canonical preimage can hold: it
    /// has no `scheme:value` form, or its scheme or value is empty. It is
    /// part of the fingerprint preimage, so a record without a well-formed
    /// one has no fingerprint any party would agree on.
    UnsupportedBankIdentifier,
}

impl Unsendable {
    /// A short stable label, for metric dimensions and log fields.
    pub fn label(&self) -> &'static str {
        match self {
            // The window reasons keep their own labels.
            Self::Ineligible(reason) => reason.label(),
            Self::UnsupportedCurrency { .. } => "unsupported_currency",
            Self::UnsupportedBankIdentifier => "unsupported_bank_identifier",
        }
    }
}

/// One record to fingerprint.
///
/// # An unsendable item cannot exist
///
/// The fields are private and [`new`](Self::new) is the only way to obtain
/// one: it applies the settlement and currency checks and builds the
/// canonical preimage, so by the time a caller holds an item, a record this
/// sync must not claim — not settled, or settled after the request's end —
/// and one no party can fingerprint consistently are already ruled out. How
/// old a record may be is not checked here: the service refuses a key epoch
/// it does not serve, and the other epochs of the page are claimed
/// (RFC-0019).
///
/// The mapping from a provider record to these fields is the part that must
/// match every other producer byte for byte, so it stays in the pipeline stage
/// where it can be tested against that contract.
#[derive(Debug, Clone)]
pub struct FingerprintRequestItem {
    /// Correlates the claim's answer back to the record. The provider's
    /// transaction id.
    item_id: String,
    /// `canonical(tx)`, the bytes the record is fingerprinted from, built by
    /// the service's own `fp-canonical`. It stays in the enclave: the
    /// service is sent its hash to the curve, blinded.
    preimage: Vec<u8>,
    /// Settlement instant as Unix seconds, at full precision — never the
    /// initiation instant, or cross-provider deduplication forks. It is in
    /// the preimage, and it selects the record's key epoch.
    settlement_secs: u64,
}

impl FingerprintRequestItem {
    /// Build an item for one record, or say why the record cannot be
    /// fingerprinted.
    ///
    /// `end_timestamp` is the request's: nothing settled after it is claimed
    /// (RFC-0019 B4). `bank_identifier` is scheme-prefixed and is normalised
    /// by the canonical preimage, not here.
    ///
    /// # The direction is always debit
    ///
    /// The canonical-transaction spec makes direction intrinsic to the
    /// record — debit is money out, credit is money in — and keeps it
    /// separate from spending classification, which it expresses by *batch
    /// inclusion* instead. This provider's domain amount is unsigned and its
    /// only direction signal is the consumption flag, so it includes
    /// consumption records and no others, and every record it includes is
    /// money out. Any other direction in the preimage would produce a
    /// different fingerprint for the same transaction and fork
    /// deduplication.
    pub fn new(
        item_id: impl Into<String>,
        bank_identifier: &str,
        currency_iso_numeric: i32,
        base: u64,
        atto: u64,
        settlement: Option<DateTime<Utc>>,
        end_timestamp: DateTime<Utc>,
    ) -> Result<Self, Unsendable> {
        // Validated against the service's enum, never passed on as a raw
        // code: the preimage would take an unknown one as it is.
        let currency = Currency::try_from_i32(currency_iso_numeric)
            .and_then(|currency| u16::try_from(currency.inner()).ok())
            .ok_or(Unsendable::UnsupportedCurrency {
                code: currency_iso_numeric,
            })?;

        // Yields the settlement instant in the form the preimage wants.
        let settlement_secs =
            eligibility::check(settlement, end_timestamp).map_err(Unsendable::Ineligible)?;

        let preimage = canonical(
            bank_identifier,
            currency,
            base,
            atto,
            Direction::Debit,
            settlement_secs,
        )
        .map_err(|_| Unsendable::UnsupportedBankIdentifier)?;

        Ok(Self {
            item_id: item_id.into(),
            preimage,
            settlement_secs,
        })
    }

    /// The provider's transaction id, which correlates the claim's answer
    /// back.
    pub fn item_id(&self) -> &str {
        &self.item_id
    }

    /// `canonical(tx)`: what the record's fingerprint is computed from.
    pub fn preimage(&self) -> &[u8] {
        &self.preimage
    }

    /// The record's settlement instant, Unix seconds: what selects its key
    /// epoch ([`FingerprintClient::pool_epoch`]).
    pub fn settlement_secs(&self) -> u64 {
        self.settlement_secs
    }
}

/// One record's outcome.
#[derive(Debug, Clone, Copy)]
pub struct FingerprintOutcome {
    /// The fingerprint. All zero for a record whose key epoch the service
    /// refused ([`DedupVerdict::Refused`]); its `pool_epoch` is the epoch
    /// that was refused.
    pub fingerprint: RecordFingerprint,
    /// The service's first/duplicate verdict for this record.
    ///
    /// **Log and measure only.** The deduplication plane is not yet authoritative,
    /// and this client is not the only party claiming fingerprints; branching on
    /// this value would act on a verdict that is still being validated against
    /// on-chain ground truth.
    pub dedup: DedupVerdict,
}

/// The service's deduplication verdict, narrowed to the cases it documents.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DedupVerdict {
    /// Deduplication did not run.
    NotRun,
    /// First claim of this fingerprint in this epoch — recorded.
    First,
    /// Already claimed under a different batch context.
    Duplicate,
    /// Re-claimed under the same context, i.e. a retry.
    Idempotent,
    /// The service refused the record's key epoch (RFC-0019): it is one the
    /// service does not serve. The page's other epochs were claimed; this
    /// record has no fingerprint and is in no claim pool.
    Refused(ClaimRefusal),
    /// A status this client does not know. Forward-compatibility: the service may
    /// add verdicts, and an unrecognised one must not be mistaken for `NotRun`.
    Unknown(i32),
}

/// Why the service refused a request's key epoch (`EpochRefusal`,
/// RFC-0020). A request names one epoch, so the refusal is every record's
/// of that epoch on the page.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ClaimRefusal {
    /// The key epoch is past its retention: its key is gone and no party
    /// can claim its records any more. Permanent.
    EpochExpired,
    /// The key epoch is beyond the service's current epoch plus its
    /// slack. Transient: the service's applied time lags, and a retry claims
    /// the records once it catches up.
    EpochAhead,
    /// A refusal this client does not know.
    Unknown(i32),
}

impl ClaimRefusal {
    /// The refusal a response carries, or `None` when the epoch was served.
    fn from_wire(refusal: EpochRefusal) -> Option<Self> {
        match refusal {
            EpochRefusal::EPOCH_REFUSAL_UNSPECIFIED => None,
            EpochRefusal::EPOCH_REFUSAL_EXPIRED => Some(Self::EpochExpired),
            EpochRefusal::EPOCH_REFUSAL_AHEAD => Some(Self::EpochAhead),
            other => Some(Self::Unknown(other.inner())),
        }
    }

    /// A short stable label, for metric dimensions.
    pub fn label(&self) -> &'static str {
        match self {
            Self::EpochExpired => "refused_epoch_expired",
            Self::EpochAhead => "refused_epoch_ahead",
            Self::Unknown(_) => "refused_unknown",
        }
    }
}

impl DedupVerdict {
    fn from_wire(status: DedupStatus) -> Self {
        match status {
            DedupStatus::DEDUP_STATUS_UNSPECIFIED => Self::NotRun,
            DedupStatus::DEDUP_STATUS_FIRST => Self::First,
            DedupStatus::DEDUP_STATUS_DUPLICATE => Self::Duplicate,
            DedupStatus::DEDUP_STATUS_IDEMPOTENT => Self::Idempotent,
            other => Self::Unknown(other.inner()),
        }
    }

    /// Whether this verdict means the record entered *this* batch's claim pool.
    ///
    /// Only these records are the batch's own: they are what the seal's `count`
    /// and `f_fold` range over, and therefore what a settled total may include.
    /// A [`Duplicate`](Self::Duplicate) belongs to another SRA's batch, and a
    /// verdict of [`NotRun`](Self::NotRun) or one this client does not know
    /// cannot be assumed to have been recorded at all; a
    /// [`Refused`](Self::Refused) record was not claimed by anyone.
    pub fn is_claimed(&self) -> bool {
        matches!(self, Self::First | Self::Idempotent)
    }

    /// A short stable label, for metric dimensions.
    pub fn label(&self) -> &'static str {
        match self {
            Self::NotRun => "not_run",
            Self::First => "first",
            Self::Duplicate => "duplicate",
            Self::Idempotent => "idempotent",
            Self::Refused(refusal) => refusal.label(),
            Self::Unknown(_) => "unknown",
        }
    }
}

/// Length of an enclave signature (Ed25519).
pub const ENCLAVE_SIG_LEN: usize = 64;

/// Length of an enclave public key (Ed25519).
pub const ENCLAVE_PK_LEN: usize = 32;

/// Length of an attester's Ethereum address.
pub const ATTESTER_ADDRESS_LEN: usize = 20;

/// A seal the caller proposes for one batch (RFC-0015).
///
/// Every field is the caller's own statement about a batch it claimed, and all
/// of them are covered by `enclave_sig`
/// (`bdp_seal_codec::request::SealRequestFields`), so nothing here can be
/// altered in flight without the signature failing and the service refusing
/// the seal. The signature is produced where the enclave key is — this client
/// holds none — which is why the proposal arrives already signed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SealProposal {
    /// The batch cursor being sealed.
    pub ctx: [u8; 32],
    /// The claim pool being sealed: a cursor whose records settled in two
    /// epochs is sealed once per pool, and the request names which
    /// (`SealBatchRequest.fs_epoch` on the wire).
    pub pool_epoch: u32,
    /// This batch's seal id. Derived from the cursor and the account's
    /// commitment sequence, so a re-run of a failed sync proposes the same
    /// one and the service answers it idempotently.
    pub seal_id: [u8; 32],
    /// Distinct fingerprints the batch won under `ctx`.
    pub count: u64,
    /// The fold of those fingerprints, which the service recomputes from its
    /// own finalized claims.
    pub f_fold: [u8; 32],
    /// The Ethereum address of the attester the request claims to be: the
    /// attester L2's `EnclaveRegistry` must record for `enclave_pk`.
    pub attester: [u8; ATTESTER_ADDRESS_LEN],
    /// The enclave key the proposal is signed with.
    pub enclave_pk: [u8; ENCLAVE_PK_LEN],
    /// The enclave's Ed25519 signature over the proposal. A service refuses a
    /// signature that does not verify, or a key that is not an active
    /// deployment of `attester`, as [`FingerprintError::EnclaveRejected`].
    pub enclave_sig: [u8; ENCLAVE_SIG_LEN],
}

/// One key epoch's blinded points, built for the wire and not yet signed.
///
/// An evaluation applies the epoch's key to whatever points it is handed, so
/// the service evaluates a page only with the enclave's signature over it
/// (`page_sig`, tag `0x18`). The page is built here, once, and the bytes to
/// sign are rebuilt from the request itself
/// ([`signing_body`](Self::signing_body)), exactly as the service rebuilds
/// them from what it receives: what is signed is what is sent.
#[derive(Debug, Clone)]
pub struct UnsignedEvaluatePage {
    request: EvaluateBlindedRequest,
}

impl UnsignedEvaluatePage {
    /// A page of `blinded` points to evaluate under the key of `pool_epoch`,
    /// for `attester` on the L2 `l2_chain_id`, to be signed by the enclave
    /// whose key is `enclave_pk`.
    pub fn new<'a>(
        l2_chain_id: u64,
        attester: &[u8; ATTESTER_ADDRESS_LEN],
        enclave_pk: &[u8; ENCLAVE_PK_LEN],
        pool_epoch: u32,
        blinded: impl IntoIterator<Item = &'a [u8; BLINDED_POINT_LEN]>,
    ) -> Self {
        Self {
            request: EvaluateBlindedRequest {
                l2_chain_id,
                fs_epoch: pool_epoch,
                blinded: blinded
                    .into_iter()
                    .map(|point| Bytes::copy_from_slice(point))
                    .collect(),
                attester: Bytes::copy_from_slice(attester),
                enclave_pk: Bytes::copy_from_slice(enclave_pk),
                page_sig: Bytes::new(),
                _unknown_fields: Default::default(),
            },
        }
    }

    /// The bytes the enclave signs for this page, before the domain separator
    /// and tag: the service's `evaluate_page_message` over the request's own
    /// fields.
    pub fn signing_body(&self) -> Vec<u8> {
        evaluate_page_body(&self.request)
    }

    /// The page with the enclave's signature over
    /// [`signing_body`](Self::signing_body), ready to send.
    pub fn signed(mut self, page_sig: &[u8; ENCLAVE_SIG_LEN]) -> EvaluatePage {
        self.request.page_sig = Bytes::copy_from_slice(page_sig);
        EvaluatePage {
            request: self.request,
        }
    }
}

/// A signed page of blinded points, for
/// [`FingerprintClient::evaluate_blinded`].
#[derive(Debug, Clone)]
pub struct EvaluatePage {
    request: EvaluateBlindedRequest,
}

/// One key epoch's fingerprints to record, built for the wire and not yet
/// signed.
///
/// A claim writes to the service's replicated state — the first claim of a
/// fingerprint wins it — so the service accepts one only with the enclave's
/// signature over it (`claim_sig`, tag `0x19`), rebuilt from the request
/// like an [`UnsignedEvaluatePage`]'s.
#[derive(Debug, Clone)]
pub struct UnsignedFingerprintClaim {
    request: ClaimBatchRequest,
}

impl UnsignedFingerprintClaim {
    /// A claim of `items` — each a record's id and its fingerprint — in the
    /// `(ctx, pool_epoch)` pool, for `attester` on the L2 `l2_chain_id`, to
    /// be signed by the enclave whose key is `enclave_pk`.
    pub fn new<'a>(
        l2_chain_id: u64,
        ctx: &[u8; 32],
        attester: &[u8; ATTESTER_ADDRESS_LEN],
        enclave_pk: &[u8; ENCLAVE_PK_LEN],
        pool_epoch: u32,
        items: impl IntoIterator<Item = (&'a str, &'a [u8; 32])>,
    ) -> Self {
        Self {
            request: ClaimBatchRequest {
                l2_chain_id,
                loader_context: Bytes::copy_from_slice(ctx),
                fs_epoch: pool_epoch,
                items: items
                    .into_iter()
                    .map(|(item_id, fingerprint)| Item {
                        item_id: FastStr::new(item_id),
                        fingerprint: Bytes::copy_from_slice(fingerprint),
                    })
                    .collect(),
                attester: Bytes::copy_from_slice(attester),
                enclave_pk: Bytes::copy_from_slice(enclave_pk),
                claim_sig: Bytes::new(),
                _unknown_fields: Default::default(),
            },
        }
    }

    /// The bytes the enclave signs for this claim, before the domain
    /// separator and tag: the service's `fingerprint_claim_message` over the
    /// request's own fields.
    pub fn signing_body(&self) -> Vec<u8> {
        fingerprint_claim_body(&self.request)
    }

    /// The claim with the enclave's signature over
    /// [`signing_body`](Self::signing_body), ready to send.
    pub fn signed(mut self, claim_sig: &[u8; ENCLAVE_SIG_LEN]) -> FingerprintClaim {
        self.request.claim_sig = Bytes::copy_from_slice(claim_sig);
        FingerprintClaim {
            request: self.request,
        }
    }
}

/// A signed claim of fingerprints, for [`FingerprintClient::claim_batch`].
#[derive(Debug, Clone)]
pub struct FingerprintClaim {
    request: ClaimBatchRequest,
}

/// The body of the service's `evaluate_page_message` over a request's
/// decoded fields: what the service rebuilds before it verifies `page_sig`.
fn evaluate_page_body(request: &EvaluateBlindedRequest) -> Vec<u8> {
    let blinded: Vec<[u8; BLINDED_POINT_LEN]> = request
        .blinded
        .iter()
        .map(|point| fixed_or_zero(point))
        .collect();
    body_of(evaluate_page_message(
        request.l2_chain_id,
        &fixed_or_zero(&request.attester),
        request.fs_epoch,
        blinded.iter(),
    ))
}

/// The body of the service's `fingerprint_claim_message` over a request's
/// decoded fields: what the service rebuilds before it verifies `claim_sig`.
fn fingerprint_claim_body(request: &ClaimBatchRequest) -> Vec<u8> {
    let fingerprints: Vec<[u8; 32]> = request
        .items
        .iter()
        .map(|item| fixed_or_zero(&item.fingerprint))
        .collect();
    body_of(fingerprint_claim_message(
        request.l2_chain_id,
        &fixed_or_zero(&request.attester),
        &fixed_or_zero(&request.loader_context),
        request.fs_epoch,
        request
            .items
            .iter()
            .map(|item| item.item_id.as_str())
            .zip(&fingerprints),
    ))
}

/// What follows `DST ‖ tag` in a message the service's layout built: the
/// body the enclave's signer frames under the same separator and tag.
fn body_of(mut message: Vec<u8>) -> Vec<u8> {
    message.split_off(ENCLAVE_DOMAIN.len() + 1)
}

/// A fixed-width field of a request this client built itself, so always of
/// that width; zeros otherwise, which no service accepts.
fn fixed_or_zero<const N: usize>(bytes: &[u8]) -> [u8; N] {
    bytes.try_into().unwrap_or([0; N])
}

/// What the service returns about a sealed batch: the committee's certificate,
/// plus the height the seal applied at.
///
/// The certificate travels with the key and the tag it verifies under, because
/// the caller pins no committee, and with the pool epoch's directory entry,
/// which says that key *is* the committee's key for the epoch. Nothing here is
/// checked by this client: the bytes are handed on to the enclave, which
/// verifies the handle under exactly the key and tag delivered, checks the
/// entry names that key, and discloses all of it with the seal it signs.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SealAnswer {
    /// The finalized height the seal was applied at.
    pub applied_height: u64,
    /// The committee's attestation public key `PK_att` for the pool epoch
    /// the request named — the key `handle_sig` verifies under, never the
    /// OPRF key: BLS12-381 G2, compressed. The same key the epoch entry's
    /// `pk_att` carries in the EIP-2537 layout. The committee certifies each
    /// pool under its own epoch's key (RFC-0019) and the handle message binds
    /// that epoch, so the answer names no epoch of its own: the caller's
    /// request already does.
    pub group_key: Vec<u8>,
    /// The RFC 9380 hash-to-curve tag `handle_sig` verifies under.
    pub dst: String,
    /// The committee's threshold signature over the handle message:
    /// BLS12-381 G1, compressed. **Empty means not yet certified** — the
    /// attempt is recorded, but the committee's round or its apply did not
    /// complete — which is an answer, not an error. It is not a final answer
    /// either: re-sending the identical
    /// [`seal_batch`](FingerprintClient::seal_batch) runs the round again,
    /// which is how the service heals a failed one.
    pub handle_sig: Vec<u8>,
    /// The pool epoch's self-certifying directory entry: the statement
    /// that `group_key` is the committee's attestation key for the pool
    /// epoch, signed by the epoch before it. `None` without a certificate, or when
    /// the node answering does not hold the entry.
    pub epoch_entry: Option<EpochEntry>,
}

impl From<SealBatchResponse> for SealAnswer {
    fn from(r: SealBatchResponse) -> Self {
        Self {
            applied_height: r.applied_height,
            group_key: r.group_key.to_vec(),
            dst: r.dst.to_string(),
            handle_sig: r.handle_sig.to_vec(),
            epoch_entry: r.epoch_entry.as_ref().map(epoch_entry_of),
        }
    }
}

impl From<GetSealedBatchResponse> for SealAnswer {
    fn from(r: GetSealedBatchResponse) -> Self {
        Self {
            applied_height: r.applied_height,
            group_key: r.group_key.to_vec(),
            dst: r.dst.to_string(),
            handle_sig: r.handle_sig.to_vec(),
            epoch_entry: r.epoch_entry.as_ref().map(epoch_entry_of),
        }
    }
}

/// The wire entry as delivered, field for field. Nothing is checked: the
/// enclave runs the consistency check before a seal carries the entry, and
/// the chain CLI before it sends one.
fn epoch_entry_of(e: &ProtoEpochEntry) -> EpochEntry {
    EpochEntry {
        epoch: e.epoch,
        canonical: e.canonical.to_vec(),
        digest: e.digest.to_vec(),
        sig_prev: e.sig_prev.to_vec(),
        pk_att: e.pk_att.to_vec(),
        dst: e.dst.to_string(),
        start_wwd: e.start_wwd,
        members_hash: e.members_hash.to_vec(),
        prev_hash: e.prev_hash.to_vec(),
    }
}

/// The same mapping the other way, for anything that serves an entry: the
/// CLI's directory tests, the stand-in service and the fake one all put a
/// delivered entry back on the wire, and a changed IDL field is then one
/// edit rather than four.
pub fn wire_epoch_entry(e: &EpochEntry) -> ProtoEpochEntry {
    ProtoEpochEntry {
        epoch: e.epoch,
        canonical: Bytes::from(e.canonical.clone()),
        digest: Bytes::from(e.digest.clone()),
        sig_prev: Bytes::from(e.sig_prev.clone()),
        pk_att: Bytes::from(e.pk_att.clone()),
        dst: FastStr::from(e.dst.clone()),
        start_wwd: e.start_wwd,
        members_hash: Bytes::from(e.members_hash.clone()),
        prev_hash: Bytes::from(e.prev_hash.clone()),
        _unknown_fields: Default::default(),
    }
}

/// A client of the fingerprint service's v2 surface.
#[derive(Clone)]
pub struct FingerprintClient {
    inner: FingerprintServiceClient,
    /// The blinded evaluation, a service of its own on the same endpoint.
    evaluation: EvaluationServiceClient,
    timeout: Duration,
    /// The L2 the deployment is registered on (`fingerprint.l2_chain_id`).
    l2_chain_id: u64,
    /// The service's epoch calendar (`fingerprint.calendar`).
    calendar: Calendar,
}

impl std::fmt::Debug for FingerprintClient {
    // The generated client is not `Debug`; the timeout is the only state worth showing.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("FingerprintClient")
            .field("timeout", &self.timeout)
            .finish_non_exhaustive()
    }
}

impl FingerprintClient {
    /// Build a client for the configured endpoint.
    ///
    /// Constructs the client only; nothing is resolved or connected here, so a
    /// service that is down — or a name that does not resolve — at startup does
    /// not prevent the process from starting. Both surface per call, where a
    /// retryable failure fails the sync request so the caller can retry it.
    ///
    /// # Why the endpoint is the service name
    ///
    /// `host:port` is passed as volo's *service name* and no address is set:
    /// volo's default client discover is a DNS resolver keyed on exactly that
    /// value. Setting an address instead would take precedence over discovery
    /// and require the endpoint to already be an IP — which the service, being
    /// addressed by domain name, is not.
    ///
    /// # Why the endpoint also ends up as the `:authority`
    ///
    /// Released volo-grpc derives the HTTP/2 `:authority` from the *resolved*
    /// peer address, so a service fronted by a host-routed gateway is asked for
    /// `10.42.3.17:8443` and the gateway, matching on virtual host, has no route
    /// by that name. It cannot be corrected with a `host` header — HTTP/2 takes
    /// `:authority` solely from the request URI. The patched volo-grpc pinned in
    /// the workspace `[patch.crates-io]` sends the TLS server name (plus the
    /// dialled port unless it is 443) when TLS is on, and the service name — this
    /// `host:port` — otherwise; an endpoint that is already an `ip:port` is
    /// unaffected.
    ///
    /// # Errors
    ///
    /// Only a TLS configuration that cannot be honoured: a CA file that is
    /// missing, unreadable or not a certificate, or `tls` settings supplied
    /// without `tls_enabled`. Both are deployment faults worth failing at
    /// startup for — the alternatives are a provider that starts and cannot
    /// reach the service at all, and one that reads as secured while speaking
    /// plaintext.
    pub fn new(config: &FingerprintConfig) -> Result<Self, FingerprintError> {
        let endpoint = &config.endpoint;
        let mut builder = FingerprintServiceClientBuilder::new(endpoint);
        let mut evaluation = EvaluationServiceClientBuilder::new(endpoint);

        if !config.uses_tls() && config.tls.is_some() {
            return Err(FingerprintError::TlsSettingsWithoutTls);
        }

        if config.uses_tls() {
            let server_name = config
                .tls_server_name()
                .expect("a TLS connection always yields a server name")
                .to_string();
            // One connector for both services: they are one endpoint, and
            // verified the same way.
            let tls =
                ClientTlsConfig::new(server_name.clone(), tls_connector(config.tls.as_ref())?);
            builder = builder.tls_config(tls.clone());
            evaluation = evaluation.tls_config(tls);
            debug!(endpoint = %endpoint, %server_name, "fingerprint client will use TLS");
        }

        debug!(endpoint = %endpoint, timeout_secs = config.timeout_secs.get(), "fingerprint client built");

        Ok(Self {
            inner: builder.build(),
            evaluation: evaluation.build(),
            timeout: Duration::from_secs(config.timeout_secs.get()),
            l2_chain_id: config.l2_chain_id,
            calendar: Calendar::new(
                config.calendar.genesis_secs,
                u64::from(config.calendar.day_secs.get()),
            ),
        })
    }

    /// The L2 every evaluate page and fingerprint claim is signed for.
    pub fn l2_chain_id(&self) -> u64 {
        self.l2_chain_id
    }

    /// The key epoch of a record settled at `settlement_secs` on the
    /// deployment's calendar: the epoch whose key evaluates its blinded
    /// point, and the claim pool its fingerprint is recorded in (RFC-0020).
    ///
    /// The epoch is derived, never chosen: a fingerprint evaluated under
    /// another epoch's key is another value, deduplicates against nothing
    /// and raises no error.
    pub fn pool_epoch(&self, settlement_secs: u64) -> u32 {
        self.calendar.epoch_of(settlement_secs)
    }

    /// Have the service evaluate one signed page of blinded points
    /// ([`UnsignedEvaluatePage`]) under its key epoch.
    ///
    /// The service verifies `page_sig` before it spends a committee round:
    /// under `enclave_pk`, which must be an active L2 deployment of the
    /// page's attester. A page it refuses for that comes back
    /// `permission_denied`; one it cannot check because its view of L2 is
    /// unavailable comes back `unavailable`, which
    /// [`FingerprintError::is_retryable`] retries.
    ///
    /// `Ok(Ok(points))` is one evaluated point per blinded point, in the
    /// page's order, as delivered: whether each is a point at all is the
    /// unblinding's check. `Ok(Err(refusal))` is the service refusing the
    /// page's key epoch (RFC-0019); nothing was evaluated.
    ///
    /// An evaluation records nothing: a sync that fails after it has claimed
    /// nothing, and its retry blinds again.
    ///
    /// # Errors
    ///
    /// Every error means the page has no evaluation;
    /// [`FingerprintError::is_retryable`] says whether the caller should fail
    /// the sync for a retry or serve the records without fingerprints.
    pub async fn evaluate_blinded(
        &self,
        page: EvaluatePage,
    ) -> Result<Result<Vec<Vec<u8>>, ClaimRefusal>, FingerprintError> {
        let request = page.request;
        let of = request.blinded.len();
        if of == 0 {
            return Ok(Ok(Vec::new()));
        }

        let response = self
            .page_call(self.evaluation.evaluate_blinded(request))
            .await?;
        if let Some(refusal) = ClaimRefusal::from_wire(response.refusal) {
            return Ok(Err(refusal));
        }
        let got = response.evaluated.len();
        if got < of {
            return Err(FingerprintError::MissingResult { index: got, of });
        }
        if got > of {
            return Err(FingerprintError::SurplusResult { got, of });
        }
        Ok(Ok(response
            .evaluated
            .iter()
            .map(|point| point.to_vec())
            .collect()))
    }

    /// Record one signed claim of fingerprints ([`UnsignedFingerprintClaim`])
    /// in its `(ctx, pool_epoch)` pool.
    ///
    /// The claim's batch cursor spans the whole batch, not this page: a batch
    /// is every record in the requested window, which pages many times, and
    /// all of those pages share one context.
    ///
    /// The service verifies `claim_sig` before anything is recorded, as it
    /// verifies an evaluate page's
    /// ([`evaluate_blinded`](Self::evaluate_blinded)).
    ///
    /// `Ok(Ok(verdicts))` is one verdict per item, in the claim's order.
    /// `Ok(Err(refusal))` is the service refusing the claim's key epoch
    /// (RFC-0019); nothing was recorded.
    ///
    /// # Errors
    ///
    /// Every error means the caller holds no verdict for the claim's
    /// records; [`FingerprintError::is_retryable`] says whether the caller
    /// should fail the sync for a retry or serve the records without
    /// fingerprints. A re-sent claim under the same context re-claims
    /// idempotently.
    pub async fn claim_batch(
        &self,
        claim: FingerprintClaim,
    ) -> Result<Result<Vec<DedupVerdict>, ClaimRefusal>, FingerprintError> {
        let request = claim.request;
        if request.items.is_empty() {
            return Ok(Ok(Vec::new()));
        }
        let item_ids: Vec<String> = request
            .items
            .iter()
            .map(|item| item.item_id.to_string())
            .collect();

        let response = self.page_call(self.inner.claim_batch(request)).await?;
        if let Some(refusal) = ClaimRefusal::from_wire(response.refusal) {
            return Ok(Err(refusal));
        }
        verdicts_of(&response, &item_ids).map(Ok)
    }

    /// Propose a seal for one batch (RFC-0015 `SealBatch`).
    ///
    /// The service verifies `enclave_sig` before anything is submitted: under
    /// `enclave_pk`, which must be an active L2 `EnclaveRegistry` deployment
    /// whose recorded attester is `attester`. Only then is the batch's `count`
    /// and `f_fold` checked against the claims it finalized for the context,
    /// and the committee asked to certify the result.
    ///
    /// # Errors
    ///
    /// [`FingerprintError::EnclaveRejected`] when the request did not
    /// authenticate, [`FingerprintError::SealRejected`] when the service
    /// refused the batch on its merits, and [`FingerprintError::Timeout`] when
    /// the deadline elapsed — which says nothing about whether the seal
    /// happened, so a caller recovers with
    /// [`get_sealed_batch`](Self::get_sealed_batch) rather than proposing
    /// again.
    pub async fn seal_batch(
        &self,
        proposal: &SealProposal,
    ) -> Result<SealAnswer, FingerprintError> {
        let request = SealBatchRequest {
            loader_context: Bytes::copy_from_slice(&proposal.ctx),
            fs_epoch: proposal.pool_epoch,
            count: proposal.count,
            f_fold: Bytes::copy_from_slice(&proposal.f_fold),
            attester: Bytes::copy_from_slice(&proposal.attester),
            seal_id: Bytes::copy_from_slice(&proposal.seal_id),
            enclave_pk: Bytes::copy_from_slice(&proposal.enclave_pk),
            enclave_sig: Bytes::copy_from_slice(&proposal.enclave_sig),
            // An enclave quote over the seal. The service does not verify it,
            // and does not need one: L2's `EnclaveRegistry` already holds the
            // verified report for `enclave_pk`.
            attestation: Bytes::new(),
            _unknown_fields: Default::default(),
        };

        let response = self.call(self.inner.seal_batch(request)).await?;
        if !response.sealed {
            // The service answers a refusal with an error status, so this is
            // reachable only from a service that reports a batch it did not
            // seal. Treated as the refusal it says it is rather than read as a
            // certificate over nothing.
            return Err(FingerprintError::SealRejected {
                reason: "the service answered that the batch was not sealed".to_string(),
            });
        }
        Ok(response.into())
    }

    /// Read one seal attempt's finalized record (RFC-0015 `GetSealedBatch`),
    /// certificate included: the attempt `seal_id` names at the claim pool
    /// `(ctx, pool_epoch)`.
    ///
    /// A pure read of finalized state: nothing is submitted, and the answer is
    /// the certificate stored on that attempt's record, the same bytes
    /// `seal_batch` returned. That is what makes a lost `SealBatch` response
    /// recoverable rather than an attempt to propose again.
    ///
    /// The read always names the attempt. A cursor re-synced after a failed
    /// sync proposes a sibling attempt over the same pool, and a read that
    /// named none would be answered with the pool's latest attempt, which need
    /// not be the caller's.
    ///
    /// `Ok(None)` means no such attempt was proposed.
    pub async fn get_sealed_batch(
        &self,
        ctx: &[u8; 32],
        pool_epoch: u32,
        seal_id: &[u8; 32],
    ) -> Result<Option<SealAnswer>, FingerprintError> {
        let request = GetSealedBatchRequest {
            loader_context: Bytes::copy_from_slice(ctx),
            fs_epoch: pool_epoch,
            seal_id: Bytes::copy_from_slice(seal_id),
            _unknown_fields: Default::default(),
        };

        let response = self.call(self.inner.get_sealed_batch(request)).await?;
        if !response.sealed {
            return Ok(None);
        }
        Ok(Some(response.into()))
    }

    /// Read one epoch of the committee's self-certifying directory
    /// (`GetEpoch`): a pure read of finalized state.
    ///
    /// `Ok(None)` when the service answers `NOT_FOUND` — the epoch is not
    /// finalized there, or its chain back to epoch 0 is incomplete. The
    /// entry is delivered as is; [`EpochEntry::check`] is the caller's.
    pub async fn get_epoch(&self, epoch: u32) -> Result<Option<EpochEntry>, FingerprintError> {
        let request = GetEpochRequest {
            epoch,
            _unknown_fields: Default::default(),
        };
        match self.call(self.inner.get_epoch(request)).await {
            Ok(response) => Ok(response.entry.as_ref().map(epoch_entry_of)),
            Err(FingerprintError::Status {
                code: "not_found", ..
            }) => Ok(None),
            Err(e) => Err(e),
        }
    }

    /// Run one call of the claim path under the configured deadline. A
    /// status keeps its code: a page or a claim the service refuses is
    /// reported, and counted, by the status it was refused with.
    async fn page_call<T>(
        &self,
        call: impl std::future::Future<Output = Result<volo_grpc::Response<T>, volo_grpc::Status>>,
    ) -> Result<T, FingerprintError> {
        match tokio::time::timeout(self.timeout, call).await {
            Ok(Ok(response)) => Ok(response.into_inner()),
            Ok(Err(status)) => Err(FingerprintError::Status {
                code: status_label(&status),
                message: status.message().to_string(),
            }),
            Err(_elapsed) => Err(FingerprintError::Timeout {
                timeout_secs: self.timeout.as_secs(),
            }),
        }
    }

    /// Run one call under the configured deadline, mapping a status — typed
    /// detail included — onto a [`FingerprintError`].
    async fn call<T>(
        &self,
        call: impl std::future::Future<Output = Result<volo_grpc::Response<T>, volo_grpc::Status>>,
    ) -> Result<T, FingerprintError> {
        match tokio::time::timeout(self.timeout, call).await {
            Ok(Ok(response)) => Ok(response.into_inner()),
            Ok(Err(status)) => Err(status_error(&status)),
            Err(_elapsed) => Err(FingerprintError::Timeout {
                timeout_secs: self.timeout.as_secs(),
            }),
        }
    }
}

/// Map a status onto an error, reading the typed detail the service packs into
/// the `grpc-status-details-bin` trailer where there is one this caller acts
/// on.
///
/// Branching on the detail rather than on the code is what separates "this
/// deployment's enclave is not one the service accepts" from "the batch you
/// described is not the batch the service holds" — two operator-facing faults
/// with entirely different fixes, and both `PERMISSION_DENIED`/`ABORTED` on
/// the code alone. A service that cannot check the enclave because its view
/// of L2 is unavailable answers `UNAVAILABLE`
/// (`EnclaveRegistryUnavailableError`); that detail is not decoded, since the
/// code alone already makes it the retryable status it is.
fn status_error(status: &volo_grpc::Status) -> FingerprintError {
    match typed_reason(status) {
        Some(TypedReason::EnclaveRejected(reason)) => FingerprintError::EnclaveRejected { reason },
        Some(TypedReason::SealRejected(reason)) => FingerprintError::SealRejected { reason },
        None => FingerprintError::Status {
            code: status_label(status),
            message: status.message().to_string(),
        },
    }
}

/// A typed error detail this client acts on.
enum TypedReason {
    EnclaveRejected(String),
    SealRejected(String),
}

/// Decode the `google.protobuf.Any` in the status trailer, if it holds one of
/// the two seal-path details.
///
/// Anything else — no trailer, a detail this build does not know, bytes that
/// do not parse — is `None`, and the caller falls back to the status code. A
/// malformed trailer must not turn a refusal into a decode failure.
fn typed_reason(status: &volo_grpc::Status) -> Option<TypedReason> {
    let details = status.details();
    if details.is_empty() {
        return None;
    }
    let any = Any::parse_from_bytes(details).ok()?;
    let value = Bytes::from(any.value);
    // `type.googleapis.com/net.pso.transaction_fingerprinting.common.v1.<Name>`
    match any.type_url.rsplit('.').next()? {
        "EnclaveRejectedError" => EnclaveRejectedError::decode(value)
            .ok()
            .map(|e| TypedReason::EnclaveRejected(e.reason.to_string())),
        "DedupRejectedError" => DedupRejectedError::decode(value)
            .ok()
            .map(|e| TypedReason::SealRejected(e.message.to_string())),
        _ => None,
    }
}

/// Read one verdict per item out of a `ClaimBatch` answer, in the claim's
/// order.
///
/// Correlated by id rather than taken by position: an answer that leaves an
/// item out, names one twice or holds more results than items is not an
/// answer to this claim, and is refused whole.
fn verdicts_of(
    response: &ClaimBatchResponse,
    item_ids: &[String],
) -> Result<Vec<DedupVerdict>, FingerprintError> {
    let of = item_ids.len();
    let got = response.results.len();
    if got > of {
        return Err(FingerprintError::SurplusResult { got, of });
    }
    let by_id: HashMap<&str, DedupStatus> = response
        .results
        .iter()
        .map(|result| (result.item_id.as_ref(), result.dedup_status))
        .collect();
    item_ids
        .iter()
        .enumerate()
        .map(|(index, item_id)| {
            by_id
                .get(item_id.as_str())
                .map(|status| DedupVerdict::from_wire(*status))
                .ok_or(FingerprintError::MissingResult { index, of })
        })
        .collect()
}

/// Build the TLS connector, with or without extra settings.
///
/// `None` — the usual case — verifies the service against the platform's root
/// certificates, which is all a publicly issued certificate needs. Two things
/// here are not defaults and would fail silently or obscurely if left out:
///
/// - **ALPN `h2`.** volo advertises no protocols unless told to, and a gRPC
///   server behind TLS negotiates HTTP/2 through ALPN. Without it the handshake
///   either fails or downgrades to something that cannot carry gRPC.
/// - **Dropping the platform roots.** A configured CA is trusted
///   *exclusively*, as by the exchange-rate client: a service on a private CA
///   is verified against that CA and nothing else, so no publicly issued
///   certificate for the same name can stand in for it.
fn tls_connector(tls: Option<&TlsConfig>) -> Result<TlsConnector, FingerprintError> {
    let mut builder = TlsConnector::builder().with_alpn_protocols(["h2"]);

    if let Some(path) = tls.and_then(|tls| tls.ca_certificate.as_ref()) {
        builder = builder
            .enable_default_root_certs(false)
            .add_pem_from_file(path)
            .map_err(|source| FingerprintError::Tls {
                message: format!("reading CA certificate {path:?}"),
                source,
            })?;
    }

    builder.build().map_err(|source| FingerprintError::Tls {
        message: "building the TLS connector".to_string(),
        source,
    })
}

/// A stable lowercase label for a gRPC status code, for metrics and error text.
fn status_label(status: &volo_grpc::Status) -> &'static str {
    use volo_grpc::Code;
    match status.code() {
        Code::Ok => "ok",
        Code::Cancelled => "cancelled",
        Code::Unknown => "unknown",
        Code::InvalidArgument => "invalid_argument",
        Code::DeadlineExceeded => "deadline_exceeded",
        Code::NotFound => "not_found",
        Code::AlreadyExists => "already_exists",
        Code::PermissionDenied => "permission_denied",
        Code::ResourceExhausted => "resource_exhausted",
        Code::FailedPrecondition => "failed_precondition",
        Code::Aborted => "aborted",
        Code::OutOfRange => "out_of_range",
        Code::Unimplemented => "unimplemented",
        Code::Internal => "internal",
        Code::Unavailable => "unavailable",
        Code::DataLoss => "data_loss",
        Code::Unauthenticated => "unauthenticated",
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The record of the fingerprint service's first frozen vector: a
    /// £12.34 debit at `dbc:GB:NWBK` settled 2025-09-23, built the only way
    /// an item can be.
    fn item() -> FingerprintRequestItem {
        let settled = DateTime::from_timestamp(1_758_628_800, 0).expect("valid timestamp");
        FingerprintRequestItem::new(
            "tx-1",
            "dbc:GB:NWBK",
            826,
            12,
            340_000_000_000_000_000,
            Some(settled),
            settled + chrono::Duration::days(2),
        )
        .expect("inside the window, in a known currency")
    }

    /// **The cross-repo pin of the preimage.** The item's preimage is the
    /// service's frozen `canonical(tx)` for the same record, byte for byte:
    /// the bytes whose hash the service's vectors continue from
    /// (`bdp_sync_prover::oprf`).
    #[test]
    fn an_item_holds_the_canonical_preimage_of_its_record() {
        let item = item();
        assert_eq!(item.item_id(), "tx-1");
        assert_eq!(
            item.settlement_secs(),
            1_758_628_800,
            "the settlement instant, at full precision",
        );
        assert_eq!(
            item.preimage(),
            [
                b"PSO-FP-v1\x01".as_slice(),
                // The bank identifier, length-prefixed.
                &[0x00, 0x0b],
                b"dbc:GB:NWBK",
                // GBP, 12 units, 0.34 in atto.
                &826u16.to_be_bytes(),
                &12u64.to_be_bytes(),
                &340_000_000_000_000_000u64.to_be_bytes(),
                // Debit.
                &[0x01],
                &1_758_628_800u64.to_be_bytes(),
            ]
            .concat(),
        );
    }

    #[test]
    fn direction_is_always_debit() {
        // Only consumption records are fingerprinted, and every producer
        // states them as debits. Any divergence here forks the fingerprint.
        let preimage = item().preimage().to_vec();
        assert_eq!(preimage[preimage.len() - 9], 0x01);
    }

    #[test]
    fn the_bank_identifier_is_normalised_into_the_preimage() {
        // The scheme is lowercased and a `dbc` value uppercased, so two
        // spellings of one bank are one preimage.
        let end = DateTime::from_timestamp(1_800_000_000, 0).expect("valid timestamp");
        let preimage = |bank_identifier| {
            FingerprintRequestItem::new("tx-1", bank_identifier, 826, 12, 0, Some(end), end)
                .expect("sendable")
                .preimage()
                .to_vec()
        };
        assert_eq!(preimage("DBC:gb:nwbk"), preimage("dbc:GB:NWBK"));
        assert_ne!(preimage("dbc:GB:NWBK"), preimage("dbc:GB:BARC"));
    }

    #[test]
    fn an_item_with_a_bank_identifier_the_preimage_cannot_hold_cannot_be_built() {
        // A record's fault, not the page's: the rest of the page is claimed.
        let end = DateTime::from_timestamp(1_800_000_000, 0).expect("valid timestamp");
        for bank_identifier in ["NWBK", ":NWBK", "dbc:", "dbc:  ", ""] {
            let reason =
                FingerprintRequestItem::new("tx-1", bank_identifier, 826, 12, 0, Some(end), end)
                    .expect_err("no scheme-prefixed identifier");
            assert_eq!(reason, Unsendable::UnsupportedBankIdentifier);
            assert_eq!(reason.label(), "unsupported_bank_identifier");
        }
    }

    #[test]
    fn unrecognised_dedup_verdicts_are_preserved_not_flattened() {
        assert_eq!(
            DedupVerdict::from_wire(DedupStatus::DEDUP_STATUS_FIRST),
            DedupVerdict::First
        );
        assert_eq!(
            DedupVerdict::from_wire(DedupStatus::DEDUP_STATUS_UNSPECIFIED),
            DedupVerdict::NotRun
        );
        // A verdict added upstream must not read as "dedup did not run".
        assert_eq!(
            DedupVerdict::from_wire(DedupStatus::from(99)),
            DedupVerdict::Unknown(99)
        );
    }

    #[test]
    fn an_item_settled_after_the_request_end_cannot_be_built() {
        // RFC-0019 B4: it belongs to a later day's sync, which claims it.
        let end = DateTime::from_timestamp(1_800_000_000, 0).expect("valid timestamp");
        let reason = FingerprintRequestItem::new(
            "tx-1",
            "dbc:GB:NWBK",
            826,
            12,
            0,
            Some(end + chrono::Duration::seconds(1)),
            end,
        )
        .expect_err("settled after the end");
        assert_eq!(reason.label(), "future_dated");
        assert!(matches!(reason, Unsendable::Ineligible(_)));
        // How old a record is, is the service's question.
        assert!(FingerprintRequestItem::new(
            "tx-1",
            "dbc:GB:NWBK",
            826,
            12,
            0,
            Some(end - chrono::Duration::days(30)),
            end,
        )
        .is_ok());
    }

    #[test]
    fn an_item_in_an_unknown_currency_cannot_be_built() {
        // The currency is in the fingerprint preimage, so an unrecognised code
        // would silently fork the fingerprint rather than fail loudly.
        let now = DateTime::from_timestamp(1_800_000_000, 0).expect("valid timestamp");
        let reason =
            FingerprintRequestItem::new("tx-1", "dbc:GB:NWBK", 9_999, 12, 0, Some(now), now)
                .expect_err("9999 is not an ISO-4217 code the service knows");
        assert_eq!(reason.label(), "unsupported_currency");
        assert_eq!(reason, Unsendable::UnsupportedCurrency { code: 9_999 });
    }

    #[test]
    fn a_pending_record_cannot_be_built() {
        let now = DateTime::from_timestamp(1_800_000_000, 0).expect("valid timestamp");
        let reason = FingerprintRequestItem::new("tx-1", "dbc:GB:NWBK", 826, 12, 0, None, now)
            .expect_err("a pending record has no settlement date");
        assert_eq!(reason.label(), "not_settled");
    }

    #[test]
    fn only_claimed_verdicts_count_as_this_batch_s_own() {
        assert!(DedupVerdict::First.is_claimed());
        assert!(
            DedupVerdict::Idempotent.is_claimed(),
            "a re-claim under our own context is still ours, counted once",
        );
        assert!(
            !DedupVerdict::Duplicate.is_claimed(),
            "another SRA holds this record; settling it would double-settle",
        );
        assert!(!DedupVerdict::NotRun.is_claimed());
        assert!(
            !DedupVerdict::Unknown(99).is_claimed(),
            "an unrecognised verdict must not be assumed to be a claim",
        );
        for refusal in [ClaimRefusal::EpochExpired, ClaimRefusal::EpochAhead] {
            assert!(
                !DedupVerdict::Refused(refusal).is_claimed(),
                "a refused record is in no claim pool",
            );
        }
    }

    #[test]
    fn a_refusal_is_read_off_the_response_and_an_unknown_one_kept() {
        assert_eq!(
            ClaimRefusal::from_wire(EpochRefusal::EPOCH_REFUSAL_UNSPECIFIED),
            None
        );
        assert_eq!(
            ClaimRefusal::from_wire(EpochRefusal::EPOCH_REFUSAL_EXPIRED),
            Some(ClaimRefusal::EpochExpired)
        );
        assert_eq!(
            ClaimRefusal::from_wire(EpochRefusal::EPOCH_REFUSAL_AHEAD),
            Some(ClaimRefusal::EpochAhead)
        );
        assert_eq!(
            ClaimRefusal::from_wire(EpochRefusal::from(7)),
            Some(ClaimRefusal::Unknown(7))
        );
    }

    #[test]
    fn a_domain_name_endpoint_builds_without_resolving() {
        // The deployed service is addressed by name, and nothing resolves or
        // connects at construction: an unresolvable name must not stop startup.
        // The name is also what volo-grpc sends as `:authority`, so a host-routed
        // gateway sees it rather than a resolved IP — see `FingerprintClient::new`.
        let client = FingerprintClient::new(
            &FingerprintConfig::new("fingerprint.invalid:9090").expect("valid endpoint"),
        )
        .expect("plaintext needs no TLS setup");
        assert_eq!(client.timeout, Duration::from_secs(10));
    }

    #[test]
    fn the_flag_alone_is_the_whole_tls_configuration() {
        // What a service behind an ingress needs: nothing but the flag.
        let secured = FingerprintConfig {
            tls_enabled: true,
            ..FingerprintConfig::new("fingerprint.example:8443").expect("valid endpoint")
        };
        assert!(secured.tls.is_none(), "no certificate settings required");
        assert_eq!(
            secured.tls_server_name(),
            Some("fingerprint.example"),
            "verified against the host being dialled, as a browser would",
        );
        assert!(FingerprintClient::new(&secured).is_ok());

        let plaintext = FingerprintConfig::new("fingerprint.example:8443").expect("valid endpoint");
        assert!(!plaintext.uses_tls(), "plaintext unless asked for");
        assert_eq!(plaintext.tls_server_name(), None);
        assert!(FingerprintClient::new(&plaintext).is_ok());
    }

    #[test]
    fn a_certificate_may_name_something_other_than_the_address_dialled() {
        let renamed = FingerprintConfig {
            tls_enabled: true,
            tls: Some(TlsConfig {
                server_name: Some("fingerprint.internal".to_string()),
                ..TlsConfig::default()
            }),
            ..FingerprintConfig::new("10.0.0.7:8443").expect("valid endpoint")
        };
        assert_eq!(renamed.tls_server_name(), Some("fingerprint.internal"));
        assert!(FingerprintClient::new(&renamed).is_ok());
    }

    #[test]
    fn tls_settings_without_the_flag_are_refused() {
        // Reading as secured while speaking plaintext is the failure worth
        // refusing to start over.
        let contradictory = FingerprintConfig {
            tls_enabled: false,
            tls: Some(TlsConfig {
                ca_certificate: Some("/etc/ssl/fingerprint-ca.pem".to_string()),
                ..TlsConfig::default()
            }),
            ..FingerprintConfig::new("fingerprint.example:8443").expect("valid endpoint")
        };
        let err = FingerprintClient::new(&contradictory).expect_err("a contradiction");
        assert_eq!(err.label(), "tls_settings_without_tls");
        assert!(!err.is_retryable());
    }

    #[test]
    fn an_unreadable_ca_certificate_is_a_startup_fault() {
        // Better to refuse to start than to start and never reach the service.
        let config = FingerprintConfig {
            tls_enabled: true,
            tls: Some(TlsConfig {
                ca_certificate: Some("/nonexistent/ca.pem".to_string()),
                ..TlsConfig::default()
            }),
            ..FingerprintConfig::new("fingerprint.example:8443").expect("valid endpoint")
        };
        let err = FingerprintClient::new(&config).expect_err("the CA file does not exist");
        assert_eq!(err.label(), "tls");
        assert!(
            !err.is_retryable(),
            "a misconfiguration does not fix itself"
        );
    }

    /// Pack a typed detail the way the service does: a bare
    /// `google.protobuf.Any` in the `grpc-status-details-bin` trailer.
    fn with_detail(code: volo_grpc::Code, name: &str, detail: &impl Message) -> volo_grpc::Status {
        let any = Any {
            type_url: format!(
                "type.googleapis.com/net.pso.transaction_fingerprinting.common.v1.{name}"
            ),
            value: detail.encode_to_vec(&mut Default::default()),
            ..Default::default()
        };
        volo_grpc::Status::with_details(
            code,
            "refused",
            Bytes::from(any.write_to_bytes().expect("Any serializes")),
        )
    }

    #[test]
    fn a_rejected_enclave_is_named_by_the_services_own_reason() {
        // The reason is what tells an unregistered deployment from a retired
        // one from an encoder bug, and no status code carries it.
        let status = with_detail(
            volo_grpc::Code::PermissionDenied,
            "EnclaveRejectedError",
            &EnclaveRejectedError {
                reason: "enclave_pk is not an active deployment".into(),
                ..Default::default()
            },
        );
        let err = status_error(&status);
        assert_eq!(err.label(), "enclave_rejected");
        assert!(!err.is_retryable(), "the same request is refused again");
        assert!(
            err.to_string().contains("not an active deployment"),
            "{err}"
        );
    }

    #[test]
    fn a_service_that_cannot_check_the_enclave_is_retried() {
        // Not a verdict: the service's view of L2 is unavailable, and the same
        // request succeeds once it is back.
        let status = with_detail(
            volo_grpc::Code::Unavailable,
            "EnclaveRegistryUnavailableError",
            &fp_client::common::EnclaveRegistryUnavailableError {
                reason: "no current EnclaveRegistry view".into(),
                ..Default::default()
            },
        );
        let err = status_error(&status);
        assert_eq!(err.label(), "unavailable");
        assert!(err.is_retryable());
    }

    /// What the enclave signs for a page is the service's layout over
    /// exactly the values the request carries — the bytes the service
    /// rebuilds from what it receives — under the tag this workspace signs
    /// pages with.
    #[test]
    fn an_evaluate_page_signs_what_it_sends() {
        let points = [[0xB1; BLINDED_POINT_LEN], [0xB2; BLINDED_POINT_LEN]];
        let page = UnsignedEvaluatePage::new(0x0102, &[0xA7; 20], &[0x42; 32], 9, &points);
        let request = &page.request;
        assert_eq!(request.l2_chain_id, 0x0102);
        assert_eq!(request.fs_epoch, 9);
        assert_eq!(request.attester.as_ref(), &[0xA7; 20]);
        assert_eq!(request.enclave_pk.as_ref(), &[0x42; 32]);
        assert_eq!(request.blinded.len(), 2);
        assert!(request.page_sig.is_empty(), "unsigned until signed");
        assert_eq!(
            bdp_seal_codec::domain::tagged_message(
                bdp_seal_codec::domain::TAG_EVALUATE_PAGE,
                &page.signing_body()
            ),
            evaluate_page_message(0x0102, &[0xA7; 20], 9, points.iter()),
        );

        let signed = page.clone().signed(&[0x5A; 64]);
        assert_eq!(signed.request.page_sig.as_ref(), &[0x5A; 64]);
        // Signing touches nothing the signature covers.
        assert_eq!(evaluate_page_body(&signed.request), page.signing_body());
    }

    /// Likewise for a claim: the cursor, the pool and each record's id and
    /// fingerprint, in the claim's order.
    #[test]
    fn a_fingerprint_claim_signs_what_it_sends() {
        let items = [("item-1", [0xF1; 32]), ("it2", [0xF2; 32])];
        let claim = UnsignedFingerprintClaim::new(
            0x0102,
            &[0xC7; 32],
            &[0xA7; 20],
            &[0x42; 32],
            9,
            items.iter().map(|(id, f)| (*id, f)),
        );
        let request = &claim.request;
        assert_eq!(request.loader_context.as_ref(), &[0xC7; 32]);
        assert_eq!(request.fs_epoch, 9);
        assert_eq!(request.items[1].item_id.as_str(), "it2");
        assert_eq!(request.items[1].fingerprint.as_ref(), &[0xF2; 32]);
        assert!(request.claim_sig.is_empty(), "unsigned until signed");
        assert_eq!(
            bdp_seal_codec::domain::tagged_message(
                bdp_seal_codec::domain::TAG_FINGERPRINT_CLAIM,
                &claim.signing_body()
            ),
            fingerprint_claim_message(
                0x0102,
                &[0xA7; 20],
                &[0xC7; 32],
                9,
                items.iter().map(|(id, f)| (*id, f)),
            ),
        );

        let signed = claim.clone().signed(&[0x5A; 64]);
        assert_eq!(signed.request.claim_sig.as_ref(), &[0x5A; 64]);
        assert_eq!(
            fingerprint_claim_body(&signed.request),
            claim.signing_body()
        );
    }

    fn answer(results: &[(&str, DedupStatus)]) -> ClaimBatchResponse {
        use fp_client::v2::claim_batch_response::ItemResult;
        ClaimBatchResponse {
            results: results
                .iter()
                .map(|(item_id, status)| ItemResult {
                    item_id: item_id.to_string().into(),
                    dedup_status: *status,
                    ..Default::default()
                })
                .collect(),
            ..Default::default()
        }
    }

    #[test]
    fn a_claim_answer_is_read_in_the_claims_order() {
        let ids = ["tx-1".to_string(), "tx-2".to_string()];
        let verdicts = verdicts_of(
            &answer(&[
                ("tx-2", DedupStatus::DEDUP_STATUS_DUPLICATE),
                ("tx-1", DedupStatus::DEDUP_STATUS_FIRST),
            ]),
            &ids,
        )
        .expect("one result per item");
        assert_eq!(verdicts, vec![DedupVerdict::First, DedupVerdict::Duplicate]);
    }

    #[test]
    fn an_incomplete_answer_is_retried() {
        let ids = ["tx-1".to_string(), "tx-2".to_string()];
        let first = DedupStatus::DEDUP_STATUS_FIRST;

        let missing = verdicts_of(&answer(&[("tx-1", first)]), &ids).unwrap_err();
        assert_eq!(missing.label(), "missing_result");
        assert_eq!(
            missing.to_string(),
            "fingerprint service response is missing request item 1 of 2"
        );
        assert!(missing.is_retryable());
        assert!(missing.is_incomplete_answer());

        // Named twice: as many results as items, and one item without any.
        let twice = verdicts_of(&answer(&[("tx-1", first), ("tx-1", first)]), &ids).unwrap_err();
        assert_eq!(twice.request_item(), Some(1));

        // Named twice beside a whole answer: more results than items.
        let surplus = verdicts_of(
            &answer(&[("tx-1", first), ("tx-2", first), ("tx-2", first)]),
            &ids,
        )
        .unwrap_err();
        assert_eq!(surplus.label(), "surplus_result");
        assert_eq!(
            surplus.to_string(),
            "fingerprint service response holds 3 results for 2 request items"
        );
        assert!(surplus.is_retryable());
        assert!(surplus.is_incomplete_answer());
    }

    #[test]
    fn a_refused_seal_is_named_by_the_services_own_reason() {
        let status = with_detail(
            volo_grpc::Code::Aborted,
            "DedupRejectedError",
            &DedupRejectedError {
                message: "declared fold does not match the finalized claims".into(),
                ..Default::default()
            },
        );
        let err = status_error(&status);
        assert_eq!(err.label(), "seal_rejected");
        assert!(!err.is_retryable());
        assert!(err.to_string().contains("does not match"), "{err}");
    }

    #[test]
    fn a_status_without_a_detail_this_build_reads_keeps_its_code() {
        // A detail from a newer service, and no detail at all: neither may
        // turn a refusal into a decode failure or into the wrong fault.
        let unknown = with_detail(
            volo_grpc::Code::Aborted,
            "SomeLaterError",
            &DedupRejectedError {
                message: "not this build's business".into(),
                ..Default::default()
            },
        );
        assert_eq!(status_error(&unknown).label(), "aborted");

        let bare = volo_grpc::Status::new(volo_grpc::Code::Unavailable, "no committee");
        let err = status_error(&bare);
        assert_eq!(err.label(), "unavailable");
        assert!(
            err.is_retryable(),
            "an unreachable committee is worth a retry"
        );

        // Bytes in the trailer that are not an `Any`.
        let garbage = volo_grpc::Status::with_details(
            volo_grpc::Code::Aborted,
            "refused",
            Bytes::from_static(&[0xFF, 0xFF, 0xFF]),
        );
        assert_eq!(status_error(&garbage).label(), "aborted");
    }

    /// A wire entry, every field distinct, so a dropped or swapped field
    /// shows in the mapping.
    fn wire_entry() -> ProtoEpochEntry {
        ProtoEpochEntry {
            epoch: 7,
            canonical: Bytes::from_static(&[0x01, 0x02]),
            digest: Bytes::from_static(&[0x03; 32]),
            sig_prev: Bytes::from_static(&[0x04; 128]),
            pk_att: Bytes::from_static(&[0x05; 256]),
            dst: "PSO-FP-v1-SEAL".into(),
            start_wwd: 20_260_910,
            members_hash: Bytes::from_static(&[0x06; 32]),
            prev_hash: Bytes::from_static(&[0x07; 32]),
            _unknown_fields: Default::default(),
        }
    }

    fn certificate(epoch_entry: Option<ProtoEpochEntry>) -> SealBatchResponse {
        SealBatchResponse {
            sealed: true,
            applied_height: 12,
            group_key: Bytes::from_static(&[0xAA; 96]),
            dst: "PSO-FP-v1-SEAL".into(),
            handle_sig: Bytes::from_static(&[0xBB; 48]),
            epoch_entry,
            _unknown_fields: Default::default(),
        }
    }

    #[test]
    fn a_seal_answer_carries_the_entry_when_the_service_delivers_one() {
        let answer = SealAnswer::from(certificate(Some(wire_entry())));
        assert_eq!(answer.applied_height, 12);
        assert_eq!(answer.group_key, vec![0xAA; 96]);
        assert_eq!(answer.dst, "PSO-FP-v1-SEAL");
        assert_eq!(answer.handle_sig, vec![0xBB; 48]);
        let entry = answer
            .epoch_entry
            .expect("the entry travels with the certificate");
        assert_eq!(entry.epoch, 7);
        assert_eq!(entry.canonical, vec![0x01, 0x02]);
        assert_eq!(entry.digest, vec![0x03; 32]);
        assert_eq!(entry.sig_prev, vec![0x04; 128]);
        assert_eq!(entry.pk_att, vec![0x05; 256]);
        assert_eq!(entry.dst, "PSO-FP-v1-SEAL");
        assert_eq!(entry.start_wwd, 20_260_910);
        assert_eq!(entry.members_hash, vec![0x06; 32]);
        assert_eq!(entry.prev_hash, vec![0x07; 32]);
    }

    #[test]
    fn a_seal_answer_without_an_entry_is_still_a_certificate() {
        let answer = SealAnswer::from(certificate(None));
        assert_eq!(answer.epoch_entry, None);
        assert_eq!(answer.handle_sig, vec![0xBB; 48]);

        // The recovery read maps the same way, entry included.
        let read = SealAnswer::from(GetSealedBatchResponse {
            sealed: true,
            applied_height: 12,
            group_key: Bytes::from_static(&[0xAA; 96]),
            dst: "PSO-FP-v1-SEAL".into(),
            handle_sig: Bytes::from_static(&[0xBB; 48]),
            epoch_entry: Some(wire_entry()),
            ..Default::default()
        });
        assert_eq!(read, SealAnswer::from(certificate(Some(wire_entry()))));
    }

    #[tokio::test]
    async fn a_seal_call_that_cannot_connect_times_out_rather_than_hanging() {
        // The seal runs inside the sync's lease, so an unanswered call must
        // end at the deadline the rest of the client uses.
        let config = FingerprintConfig {
            timeout_secs: std::num::NonZeroU64::MIN,
            ..FingerprintConfig::new("127.0.0.1:9091").expect("valid endpoint")
        };
        let client = FingerprintClient::new(&config).expect("plaintext needs no TLS setup");
        let err = client
            .get_sealed_batch(&[0u8; 32], 1, &[0u8; 32])
            .await
            .expect_err("nothing is listening");
        assert!(
            matches!(
                err,
                FingerprintError::Timeout { .. } | FingerprintError::Status { .. }
            ),
            "{err}",
        );
    }

    #[tokio::test]
    async fn an_empty_page_or_claim_makes_no_call() {
        let config = FingerprintConfig::new("127.0.0.1:9090").expect("valid endpoint");
        let client = FingerprintClient::new(&config).expect("plaintext needs no TLS setup");
        // Nothing is listening, so a call would fail; an empty request must
        // not make one.
        let page = UnsignedEvaluatePage::new(0, &[0u8; 20], &[0u8; 32], 1, []);
        let evaluated = client
            .evaluate_blinded(page.signed(&[0u8; 64]))
            .await
            .expect("no call attempted");
        assert_eq!(evaluated, Ok(Vec::new()));

        let claim = UnsignedFingerprintClaim::new(0, &[0u8; 32], &[0u8; 20], &[0u8; 32], 1, []);
        let verdicts = client
            .claim_batch(claim.signed(&[0u8; 64]))
            .await
            .expect("no call attempted");
        assert_eq!(verdicts, Ok(Vec::new()));
    }

    #[test]
    fn the_pool_epoch_is_the_calendars() {
        // Seven-day epochs from the configured genesis; a record settled
        // before it belongs to epoch 0.
        let genesis_secs = 1_767_225_600;
        let client = FingerprintClient::new(&FingerprintConfig {
            l2_chain_id: 54_321,
            calendar: crate::config::CalendarConfig {
                genesis_secs,
                ..FingerprintConfig::new("127.0.0.1:9090")
                    .expect("valid endpoint")
                    .calendar
            },
            ..FingerprintConfig::new("127.0.0.1:9090").expect("valid endpoint")
        })
        .expect("plaintext needs no TLS setup");
        assert_eq!(client.l2_chain_id(), 54_321);
        assert_eq!(client.pool_epoch(genesis_secs - 1), 0);
        assert_eq!(client.pool_epoch(genesis_secs), 0);
        assert_eq!(client.pool_epoch(genesis_secs + 7 * 86_400 - 1), 0);
        assert_eq!(client.pool_epoch(genesis_secs + 7 * 86_400), 1);
        assert_eq!(client.pool_epoch(genesis_secs + 70 * 86_400), 10);
    }
}
