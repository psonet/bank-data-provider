//! The fingerprint-service client.
//!
//! One call per page: the service evaluates a whole batch in a single committee
//! round, so per-record calls would multiply the expensive part.
//!
//! # What this client does not do
//!
//! It does **not** blind the records it sends. The service's front door takes raw
//! record data because it also enforces the deployment's accepted identifier
//! schemes and owns canonicalization; handing it blinded points would move both
//! into the party whose output is being checked.
//!
//! It also cannot verify that an evaluation was performed correctly — the response
//! carries the fingerprint and nothing to check it against. That verification
//! happens inside the service today and is not exportable.

use std::collections::HashMap;
use std::time::Duration;

use chrono::{DateTime, Utc};
use pilota::pb::well_known_types::any::Any;
use pilota::pb::{Message, PbMessage};
use pilota::{Bytes, FastStr};
use tracing::debug;
use volo::net::tls::{ClientTlsConfig, TlsConnector};

use crate::config::{FingerprintConfig, TlsConfig};
use crate::eligibility::{self, Ineligible};
use crate::error::FingerprintError;
use crate::net::pso::transaction_fingerprinting::common::v1::{Currency, Money};
use crate::net::pso::transaction_fingerprinting::common::v1::{
    DedupRejectedError, EnclaveRejectedError,
};
use crate::net::pso::transaction_fingerprinting::fingerprint::v2::compute_batch_fingerprint_response::item_fingerprint::ClaimRefusal as WireRefusal;
use crate::net::pso::transaction_fingerprinting::fingerprint::v2::{
    compute_batch_fingerprint_request::Item, ComputeBatchFingerprintRequest,
    ComputeBatchFingerprintResponse, DedupStatus, Direction, EpochEntry as ProtoEpochEntry,
    FingerprintServiceClient, FingerprintServiceClientBuilder, GetEpochRequest,
    GetSealedBatchRequest, GetSealedBatchResponse, SealBatchRequest, SealBatchResponse,
    TransactionFingerprintData,
};
pub use bdp_seal_codec::epoch_entry::EpochEntry;
use bdp_seal_codec::request::{ClaimPageFields, ClaimPageItem};

/// A record's fingerprint: the 32-byte field element the service returned.
///
/// Carried and compared as opaque bytes — it is already the canonical big-endian
/// encoding that downstream consumers expect as a record identifier, so it is never
/// re-encoded here.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct RecordFingerprint {
    bytes: [u8; 32],
    /// The claim pool the service recorded the fingerprint in: the key epoch
    /// its settlement date selected. A batch is sealed once per pool
    /// (RFC-0015), so this is what the tally groups by. The service's
    /// `ItemFingerprint.fs_epoch`.
    pool_epoch: u32,
}

impl RecordFingerprint {
    /// A fingerprint the service recorded in the `pool_epoch` pool.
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

    /// The claim pool the service recorded this fingerprint in.
    pub fn pool_epoch(&self) -> u32 {
        self.pool_epoch
    }
}

/// Why a record cannot be sent to the service.
///
/// Both reasons are *filters*, not failures: the caller drops the record and
/// sends the rest of the page — see [`FingerprintRequestItem::new`].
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
}

impl Unsendable {
    /// A short stable label, for metric dimensions and log fields.
    pub fn label(&self) -> &'static str {
        match self {
            // The window reasons keep their own labels.
            Self::Ineligible(reason) => reason.label(),
            Self::UnsupportedCurrency { .. } => "unsupported_currency",
        }
    }
}

/// One record to fingerprint.
///
/// # An unsendable item cannot exist
///
/// The fields are private and [`new`](Self::new) is the only way to obtain
/// one: it applies the settlement and currency checks, so by the time a
/// caller holds an item, a record this sync must not claim — not settled, or
/// settled after the request's end — and one no party can fingerprint
/// consistently are already ruled out. How old a record may be is not
/// checked here: the service refuses an item whose epoch it does not serve,
/// per item, and claims the rest of the page (RFC-0019).
///
/// The mapping from a provider record to these fields is the part that must
/// match every other producer byte for byte, so it stays in the pipeline stage
/// where it can be tested against that contract.
#[derive(Debug, Clone)]
pub struct FingerprintRequestItem {
    /// Correlates the response back to the record. The provider's transaction id.
    item_id: String,
    /// Scheme-prefixed bank identifier, forwarded verbatim — the service owns
    /// scheme validation and rejects anything outside its configured set.
    bank_identifier: String,
    /// Validated at construction, never a raw code: `From<i32>` would accept an
    /// unknown one and put it on the wire.
    currency: Currency,
    /// Whole currency units.
    base: u64,
    /// Fractional atto (10^-18) units.
    atto: u64,
    /// Settlement instant as Unix seconds, at full precision — never the
    /// initiation instant, or cross-provider deduplication forks.
    settlement_secs: u64,
}

impl FingerprintRequestItem {
    /// Build an item for one record, or say why the record cannot be sent.
    ///
    /// `end_timestamp` is the request's: nothing settled after it is claimed
    /// (RFC-0019 B4).
    pub fn new(
        item_id: impl Into<String>,
        bank_identifier: impl Into<String>,
        currency_iso_numeric: i32,
        base: u64,
        atto: u64,
        settlement: Option<DateTime<Utc>>,
        end_timestamp: DateTime<Utc>,
    ) -> Result<Self, Unsendable> {
        let currency = Currency::try_from_i32(currency_iso_numeric).ok_or(
            Unsendable::UnsupportedCurrency {
                code: currency_iso_numeric,
            },
        )?;

        // Yields the settlement instant in the form the wire wants.
        let settlement_secs =
            eligibility::check(settlement, end_timestamp).map_err(Unsendable::Ineligible)?;

        Ok(Self {
            item_id: item_id.into(),
            bank_identifier: bank_identifier.into(),
            currency,
            base,
            atto,
            settlement_secs,
        })
    }

    /// The provider's transaction id, which correlates the response back.
    pub fn item_id(&self) -> &str {
        &self.item_id
    }
}

/// One record's outcome.
#[derive(Debug, Clone, Copy)]
pub struct FingerprintOutcome {
    /// The fingerprint. All zero for an item the service refused
    /// ([`DedupVerdict::Refused`]), whose `pool_epoch` is the epoch that
    /// refused it.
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
    /// The service refused to claim the record (RFC-0019): its key epoch is
    /// one the service does not serve. The rest of the page was claimed; this
    /// record has no fingerprint and is in no claim pool.
    Refused(ClaimRefusal),
    /// A status this client does not know. Forward-compatibility: the service may
    /// add verdicts, and an unrecognised one must not be mistaken for `NotRun`.
    Unknown(i32),
}

/// Why the service refused to claim one record of an accepted page
/// (`ItemFingerprint.refusal`, RFC-0019).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ClaimRefusal {
    /// The record's key epoch is past its retention: its key is gone and no
    /// party can claim it any more. Permanent.
    EpochExpired,
    /// The record's key epoch is beyond the service's current epoch plus its
    /// slack. Transient: the service's applied time lags, and a retry claims
    /// the record once it catches up.
    EpochAhead,
    /// A refusal this client does not know.
    Unknown(i32),
}

impl ClaimRefusal {
    /// The refusal an item carries, or `None` when it was not refused.
    fn from_wire(refusal: WireRefusal) -> Option<Self> {
        match refusal {
            WireRefusal::CLAIM_REFUSAL_UNSPECIFIED => None,
            WireRefusal::CLAIM_REFUSAL_EPOCH_EXPIRED => Some(Self::EpochExpired),
            WireRefusal::CLAIM_REFUSAL_EPOCH_AHEAD => Some(Self::EpochAhead),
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

/// One page of records to claim, built for the wire and not yet signed.
///
/// A claim page writes to the service's replicated state — the first claim of
/// a fingerprint wins it — so the service accepts one only with the enclave's
/// signature over it (`page_sig`, `bdp_seal_codec::request::ClaimPageFields`).
/// The page is built here, once, and the bytes to sign are rebuilt from the
/// request itself ([`signing_body`](Self::signing_body)), exactly as the
/// service rebuilds them from what it receives: what is signed is what is
/// sent, with no second mapping of the records to drift from the first.
#[derive(Debug, Clone)]
pub struct UnsignedClaimPage {
    request: ComputeBatchFingerprintRequest,
}

impl UnsignedClaimPage {
    /// A page of `items` claimed under the batch cursor `ctx`, for
    /// `attester`, to be signed by the enclave whose key is `enclave_pk`.
    pub fn new(
        ctx: &[u8; 32],
        attester: &[u8; ATTESTER_ADDRESS_LEN],
        enclave_pk: &[u8; ENCLAVE_PK_LEN],
        items: &[FingerprintRequestItem],
    ) -> Self {
        Self {
            request: ComputeBatchFingerprintRequest {
                transaction_batch: items.iter().map(build_item).collect(),
                loader_context: Bytes::copy_from_slice(ctx),
                attester: Bytes::copy_from_slice(attester),
                enclave_pk: Bytes::copy_from_slice(enclave_pk),
                page_sig: Bytes::new(),
                _unknown_fields: Default::default(),
            },
        }
    }

    /// Whether the page has no items: there is nothing to claim and nothing
    /// is sent.
    pub fn is_empty(&self) -> bool {
        self.request.transaction_batch.is_empty()
    }

    /// The bytes the enclave signs for this page, before the domain separator
    /// and tag: `ClaimPageFields::to_bytes` over the request's own fields.
    pub fn signing_body(&self) -> Vec<u8> {
        claim_page_body(&self.request)
    }

    /// The page with the enclave's signature over
    /// [`signing_body`](Self::signing_body), ready to send.
    pub fn signed(mut self, page_sig: &[u8; ENCLAVE_SIG_LEN]) -> ClaimPage {
        self.request.page_sig = Bytes::copy_from_slice(page_sig);
        ClaimPage {
            request: self.request,
        }
    }
}

/// A signed claim page, for [`FingerprintClient::compute_batch`].
#[derive(Debug, Clone)]
pub struct ClaimPage {
    request: ComputeBatchFingerprintRequest,
}

/// `ClaimPageFields::to_bytes` over a request's decoded fields: what the
/// service rebuilds before it verifies `page_sig`.
///
/// The values are the request's own, exactly as they travel: no
/// normalisation, the enum numbers as numbers, and an absent
/// `transaction_data` or `amount` as its proto3 defaults.
fn claim_page_body(request: &ComputeBatchFingerprintRequest) -> Vec<u8> {
    let items: Vec<ClaimPageItem<'_>> = request
        .transaction_batch
        .iter()
        .map(|item| {
            let data = item.transaction_data.as_ref();
            let amount = data.and_then(|data| data.amount.as_ref());
            ClaimPageItem {
                item_id: item.item_id.as_str(),
                bank_identifier: data.map_or("", |data| data.bank_identifier.as_str()),
                // The enum number's bits, read as the `u32` the layout writes.
                currency: amount.map_or(0, |amount| {
                    u32::from_le_bytes(amount.currency.inner().to_le_bytes())
                }),
                units: amount.map_or(0, |amount| amount.units),
                atto: amount.map_or(0, |amount| amount.atto),
                settlement_date: data.map_or(0, |data| data.settlement_date),
                // The layout's one byte: every direction the service knows
                // fits it, so the low byte is the whole number.
                direction: data.map_or(0, |data| data.direction.inner().to_le_bytes()[0]),
            }
        })
        .collect();
    ClaimPageFields {
        attester: &fixed_or_zero(&request.attester),
        loader_context: &fixed_or_zero(&request.loader_context),
        items: &items,
    }
    .to_bytes()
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
/// delivered entry back on the wire, and a resynced IDL field is then one
/// edit rather than four.
impl From<&EpochEntry> for ProtoEpochEntry {
    fn from(e: &EpochEntry) -> Self {
        Self {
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
}

/// A client of the fingerprint service's v2 surface.
#[derive(Clone)]
pub struct FingerprintClient {
    inner: FingerprintServiceClient,
    timeout: Duration,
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

        if !config.uses_tls() && config.tls.is_some() {
            return Err(FingerprintError::TlsSettingsWithoutTls);
        }

        if config.uses_tls() {
            let server_name = config
                .tls_server_name()
                .expect("a TLS connection always yields a server name")
                .to_string();
            let connector = tls_connector(config.tls.as_ref())?;
            builder = builder.tls_config(ClientTlsConfig::new(server_name.clone(), connector));
            debug!(endpoint = %endpoint, %server_name, "fingerprint client will use TLS");
        }

        debug!(endpoint = %endpoint, timeout_secs = config.timeout_secs.get(), "fingerprint client built");

        Ok(Self {
            inner: builder.build(),
            timeout: Duration::from_secs(config.timeout_secs.get()),
        })
    }

    /// Fingerprint and claim one signed page of records
    /// ([`UnsignedClaimPage`]).
    ///
    /// The page's batch cursor spans the whole batch, not this page: a batch
    /// is every record in the requested window, which pages many times, and
    /// all of those pages share one context.
    ///
    /// The service verifies `page_sig` before anything is claimed: under
    /// `enclave_pk`, which must be an active L2 deployment of the page's
    /// attester. A page it refuses for that comes back `permission_denied`;
    /// one it cannot check because its view of L2 is unavailable comes back
    /// `unavailable`, which [`FingerprintError::is_retryable`] retries.
    ///
    /// An item whose key epoch the service does not serve comes back refused
    /// ([`DedupVerdict::Refused`]) without failing the page (RFC-0019).
    ///
    /// # Errors
    ///
    /// Every error means the page has no fingerprints;
    /// [`FingerprintError::is_retryable`] says whether the caller should fail
    /// the sync for a retry or serve the page without them.
    pub async fn compute_batch(
        &self,
        page: ClaimPage,
    ) -> Result<HashMap<String, FingerprintOutcome>, FingerprintError> {
        let request = page.request;
        if request.transaction_batch.is_empty() {
            return Ok(HashMap::new());
        }
        let item_ids: Vec<String> = request
            .transaction_batch
            .iter()
            .map(|item| item.item_id.to_string())
            .collect();

        let response =
            match tokio::time::timeout(self.timeout, self.inner.compute_batch_fingerprint(request))
                .await
            {
                Ok(Ok(response)) => response.into_inner(),
                Ok(Err(status)) => {
                    return Err(FingerprintError::Status {
                        code: status_label(&status),
                        message: status.message().to_string(),
                    })
                }
                Err(_elapsed) => {
                    return Err(FingerprintError::Timeout {
                        timeout_secs: self.timeout.as_secs(),
                    })
                }
            };

        outcomes_of(&response, &item_ids)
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

/// Map one record onto the wire message.
///
/// `direction` is always debit. The canonical-transaction spec makes direction
/// intrinsic to the record — debit is money out, credit is money in — and keeps
/// it separate from spending classification, which it expresses by *batch
/// inclusion* instead. This provider's domain amount is unsigned and its only
/// direction signal is the consumption flag, so it includes consumption records
/// and no others, and every record it includes is money out. Sending anything
/// else here would produce a different fingerprint for the same transaction and
/// fork deduplication.
fn build_item(item: &FingerprintRequestItem) -> Item {
    Item {
        item_id: item.item_id.clone().into(),
        transaction_data: Some(TransactionFingerprintData {
            bank_identifier: item.bank_identifier.clone().into(),
            amount: Some(Money {
                currency: item.currency,
                units: item.base,
                atto: item.atto,
                _unknown_fields: Default::default(),
            }),
            settlement_date: item.settlement_secs,
            direction: Direction::DIRECTION_DEBIT,
            _unknown_fields: Default::default(),
        }),
    }
}

/// Read one record's outcome per item out of a `ComputeBatchFingerprint`
/// answer, correlated by id.
fn outcomes_of(
    response: &ComputeBatchFingerprintResponse,
    item_ids: &[String],
) -> Result<HashMap<String, FingerprintOutcome>, FingerprintError> {
    // Results are explicitly unordered, so correlate by id rather than position.
    let mut by_id: HashMap<&str, _> = HashMap::with_capacity(response.results.len());
    for result in &response.results {
        by_id.insert(result.item_id.as_ref(), result);
    }

    let of = item_ids.len();
    let mut outcomes = HashMap::with_capacity(of);
    for (index, item_id) in item_ids.iter().enumerate() {
        let result = by_id
            .get(item_id.as_str())
            .ok_or(FingerprintError::MissingResult { index, of })?;

        // A refused item carries no fingerprint (RFC-0019): its epoch is one
        // the service does not serve, and the rest of the page was claimed as
        // usual.
        if let Some(refusal) = ClaimRefusal::from_wire(result.refusal) {
            outcomes.insert(
                item_id.clone(),
                FingerprintOutcome {
                    fingerprint: RecordFingerprint::new([0; 32], result.fs_epoch),
                    dedup: DedupVerdict::Refused(refusal),
                },
            );
            continue;
        }

        let bytes = result
            .fingerprint
            .as_ref()
            .map(|f| f.fingerprint.as_ref())
            .unwrap_or_default();
        let fingerprint: [u8; 32] =
            bytes
                .try_into()
                .map_err(|_| FingerprintError::MalformedFingerprint {
                    index,
                    of,
                    len: bytes.len(),
                })?;

        outcomes.insert(
            item_id.clone(),
            FingerprintOutcome {
                fingerprint: RecordFingerprint::new(fingerprint, result.fs_epoch),
                dedup: DedupVerdict::from_wire(result.dedup_status),
            },
        );
    }

    Ok(outcomes)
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

    /// A settled-two-days-ago GBP record, built the only way one can be.
    fn item() -> FingerprintRequestItem {
        let now = DateTime::from_timestamp(1_800_000_000, 0).expect("valid timestamp");
        FingerprintRequestItem::new(
            "tx-1",
            "dbc:GB:NWBK",
            826,
            12,
            340_000_000_000_000_000,
            Some(now - chrono::Duration::days(2)),
            now,
        )
        .expect("inside the window, in a known currency")
    }

    #[test]
    fn a_record_maps_onto_the_wire_unchanged() {
        let wire = build_item(&item());
        assert_eq!(wire.item_id.as_str(), "tx-1");

        let data = wire
            .transaction_data
            .expect("transaction data is always set");
        // Forwarded verbatim — no normalization on this side.
        assert_eq!(data.bank_identifier.as_str(), "dbc:GB:NWBK");
        assert_eq!(
            data.settlement_date,
            1_800_000_000 - 2 * 86_400,
            "the settlement instant, at full precision",
        );

        let amount = data.amount.expect("amount is always set");
        assert_eq!(amount.currency.inner(), 826);
        assert_eq!(amount.units, 12);
        assert_eq!(amount.atto, 340_000_000_000_000_000);
    }

    #[test]
    fn direction_is_always_debit() {
        // Only consumption records are fingerprinted, and the consuming processor
        // sends debit unconditionally. Any divergence here forks the fingerprint.
        let data = build_item(&item()).transaction_data.expect("set");
        assert_eq!(data.direction, Direction::DIRECTION_DEBIT);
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
    fn a_refusal_is_read_off_the_item_and_an_unknown_one_kept() {
        assert_eq!(
            ClaimRefusal::from_wire(WireRefusal::CLAIM_REFUSAL_UNSPECIFIED),
            None
        );
        assert_eq!(
            ClaimRefusal::from_wire(WireRefusal::CLAIM_REFUSAL_EPOCH_EXPIRED),
            Some(ClaimRefusal::EpochExpired)
        );
        assert_eq!(
            ClaimRefusal::from_wire(WireRefusal::CLAIM_REFUSAL_EPOCH_AHEAD),
            Some(ClaimRefusal::EpochAhead)
        );
        assert_eq!(
            ClaimRefusal::from_wire(WireRefusal::from(7)),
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
            &crate::net::pso::transaction_fingerprinting::common::v1::EnclaveRegistryUnavailableError {
                reason: "no current EnclaveRegistry view".into(),
                ..Default::default()
            },
        );
        let err = status_error(&status);
        assert_eq!(err.label(), "unavailable");
        assert!(err.is_retryable());
    }

    fn page_items() -> Vec<FingerprintRequestItem> {
        let now = Utc::now();
        vec![
            FingerprintRequestItem::new(
                "item-1",
                "dbc:GB:BARC20000",
                826,
                12,
                500_000_000_000_000_000,
                Some(now - chrono::Duration::days(1)),
                now,
            )
            .expect("sendable"),
            FingerprintRequestItem::new(
                "item-2",
                "aba:021000021",
                840,
                7,
                0,
                Some(now - chrono::Duration::days(2)),
                now,
            )
            .expect("sendable"),
        ]
    }

    /// What the enclave signs is the codec's layout over exactly the values
    /// the request carries — the bytes the service rebuilds from what it
    /// receives.
    #[test]
    fn a_claim_page_signs_what_it_sends() {
        let items = page_items();
        let page = UnsignedClaimPage::new(&[0xC7; 32], &[0xA7; 20], &[0x42; 32], &items);
        let request = &page.request;
        let wire: Vec<ClaimPageItem<'_>> = request
            .transaction_batch
            .iter()
            .map(|item| {
                let data = item.transaction_data.as_ref().expect("data");
                let amount = data.amount.as_ref().expect("amount");
                ClaimPageItem {
                    item_id: item.item_id.as_str(),
                    bank_identifier: data.bank_identifier.as_str(),
                    currency: u32::try_from(amount.currency.inner()).expect("an ISO code"),
                    units: amount.units,
                    atto: amount.atto,
                    settlement_date: data.settlement_date,
                    direction: u8::try_from(data.direction.inner()).expect("a direction"),
                }
            })
            .collect();
        assert_eq!(wire.len(), 2);
        assert_eq!(wire[0].currency, 826);
        assert_eq!(
            wire[0].direction, 1,
            "every record this provider sends is a debit"
        );
        assert_eq!(
            page.signing_body(),
            ClaimPageFields {
                attester: &[0xA7; 20],
                loader_context: &[0xC7; 32],
                items: &wire,
            }
            .to_bytes()
        );
        assert_eq!(request.attester.as_ref(), &[0xA7; 20]);
        assert_eq!(request.enclave_pk.as_ref(), &[0x42; 32]);
        assert!(request.page_sig.is_empty(), "unsigned until signed");

        let signed = page.clone().signed(&[0x5A; 64]);
        assert_eq!(signed.request.page_sig.as_ref(), &[0x5A; 64]);
        // Signing touches nothing the signature covers.
        assert_eq!(claim_page_body(&signed.request), page.signing_body());
    }

    /// Absent nested messages are their proto3 defaults, as the service reads
    /// them, rather than a refusal to build the bytes.
    #[test]
    fn an_absent_transaction_is_its_defaults() {
        let request = ComputeBatchFingerprintRequest {
            transaction_batch: vec![Item {
                item_id: "x".into(),
                transaction_data: None,
            }],
            loader_context: Bytes::copy_from_slice(&[0xC7; 32]),
            attester: Bytes::copy_from_slice(&[0xA7; 20]),
            ..Default::default()
        };
        assert_eq!(
            claim_page_body(&request),
            ClaimPageFields {
                attester: &[0xA7; 20],
                loader_context: &[0xC7; 32],
                items: &[ClaimPageItem {
                    item_id: "x",
                    bank_identifier: "",
                    currency: 0,
                    units: 0,
                    atto: 0,
                    settlement_date: 0,
                    direction: 0,
                }],
            }
            .to_bytes()
        );
    }

    fn answer(
        item_id: &str,
        status: DedupStatus,
        bytes: Option<Vec<u8>>,
    ) -> ComputeBatchFingerprintResponse {
        use crate::net::pso::transaction_fingerprinting::fingerprint::v2::compute_batch_fingerprint_response::ItemFingerprint;
        use crate::net::pso::transaction_fingerprinting::fingerprint::v2::Fingerprint;
        ComputeBatchFingerprintResponse {
            results: vec![ItemFingerprint {
                item_id: item_id.to_string().into(),
                fingerprint: bytes.map(|b| Fingerprint {
                    fingerprint: b.into(),
                    ..Default::default()
                }),
                dedup_status: status,
                fs_epoch: 7,
                ..Default::default()
            }],
            ..Default::default()
        }
    }

    #[test]
    fn an_incomplete_answer_is_retried() {
        let missing = outcomes_of(
            &answer(
                "tx-other",
                DedupStatus::DEDUP_STATUS_FIRST,
                Some(vec![1; 32]),
            ),
            &[item().item_id],
        )
        .unwrap_err();
        assert_eq!(missing.label(), "missing_result");
        assert_eq!(
            missing.to_string(),
            "fingerprint service response is missing request item 0 of 1"
        );
        assert!(missing.is_retryable());

        let malformed = outcomes_of(
            &answer("tx-1", DedupStatus::DEDUP_STATUS_FIRST, Some(vec![1; 31])),
            &[item().item_id],
        )
        .unwrap_err();
        assert_eq!(malformed.label(), "malformed_fingerprint");
        assert_eq!(
            malformed.to_string(),
            "fingerprint for request item 0 of 1 is 31 bytes, expected 32"
        );
        assert!(malformed.is_retryable());
    }

    #[test]
    fn an_answer_without_a_fingerprint_is_retried() {
        for (status, bytes) in [
            (DedupStatus::DEDUP_STATUS_DUPLICATE, None),
            (DedupStatus::DEDUP_STATUS_DUPLICATE, Some(vec![])),
            (DedupStatus::DEDUP_STATUS_UNSPECIFIED, None),
            (DedupStatus::DEDUP_STATUS_FIRST, None),
        ] {
            let err = outcomes_of(&answer("tx-1", status, bytes), &[item().item_id])
                .expect_err("only a refused item comes without a fingerprint");
            assert_eq!(
                err.to_string(),
                "fingerprint for request item 0 of 1 is 0 bytes, expected 32"
            );
            assert!(err.is_retryable());
        }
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
    async fn an_empty_page_makes_no_call() {
        let config = FingerprintConfig::new("127.0.0.1:9090").expect("valid endpoint");
        let client = FingerprintClient::new(&config).expect("plaintext needs no TLS setup");
        // Nothing is listening, so a call would fail; an empty page must not make one.
        let page = UnsignedClaimPage::new(&[0u8; 32], &[0u8; 20], &[0u8; 32], &[]);
        assert!(page.is_empty());
        let outcomes = client
            .compute_batch(page.signed(&[0u8; 64]))
            .await
            .expect("no call attempted");
        assert!(outcomes.is_empty());
    }
}
