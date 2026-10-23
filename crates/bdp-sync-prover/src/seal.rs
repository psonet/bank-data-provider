//! The enclave side of a batch seal (RFC-0015 stage 2).
//!
//! A sealed batch needs three things the enclave establishes before it
//! signs `settle_sig`: the deduplication committee's **handle** over the
//! batch, verified here against the committee key the handle carries; the
//! **certified total**, the sum of the records this sync claimed, in the
//! request's settlement currency — a record is claimed only once it is
//! settled in it (RFC-0017); and a **seal id** naming this attempt at the
//! batch. The id is not a secret — it is derived from the context, the
//! claim pool and the account's commitment sequence, all of which whoever
//! holds the stream can compute — what binds it is the committee's
//! signature over it and the enclave's over the seal.
//!
//! **The BDP holds no committee configuration**: no group key, no committee
//! id, no hash-to-curve tag, no pin. The fingerprint service returns, with
//! every seal it signs, the group key it signed under — the epoch's
//! **attestation key** `PK_att`, dealt beside the OPRF key and used for
//! nothing but signing — and the tag the signature verifies under; the
//! enclave verifies the handle under exactly those two values and discloses
//! both on the wire — the key bound into `settle_sig`, the tag beside it —
//! so a verifier re-checks the enclave signature under the same key.
//! Whether that key is the committee's real key is L2's question, answered
//! against the committee's on-chain epoch directory — not the BDP's, and
//! not a consumer's registry file.
//!
//! The service also delivers, with the certificate, the signing epoch's
//! **directory entry**: the canonical statement that `group_key` is the
//! committee's key for `fs_epoch`, signed by the epoch before it
//! (`bdp_seal_codec::epoch_entry`). The enclave checks the entry is
//! consistent and names the very key *and* tag the handle verified under —
//! an entry for some other pair would certify nothing about this seal, and
//! the tag is half of it, since the registry checks the next epoch's
//! signature under the tag the entry stores — and carries it with the seal
//! for L2 to verify against its chain. The previous committee's signature
//! over it is not checked here: that needs the previous epoch's key, which
//! the chain holds and this side does not.
//!
//! [`CommitteeSealSource`] consumes the committee's two-step seal through a
//! [`CommitteeSealer`]; the production one lives in `bdp-sync-fingerprint`,
//! which holds the client a proposal travels over. The proposal itself is
//! signed here, by the enclave, under the seal-request tag
//! (`bdp_seal_codec::request`): the service accepts a seal only from an
//! active, registered enclave of the attester it names, so the numbers it
//! certifies are ones the measured code tallied. An unregistered deployment
//! proposes nothing — the service would refuse it, and a refused pool is
//! delivered unsealed for good — and fails the sync retryably instead
//! ([`crate::request_signer`]). The handle format this crate accepts:
//!
//! ```text
//! handle_message = "bdp-fs-handle-v3" ‖ attester(20) ‖ ctx(32) ‖ lp(seal_id)
//!                                     ‖ u64le(count) ‖ f_fold(32)
//!                                     ‖ u32le(fs_epoch) ‖ u64le(worldwide_day)
//! lp(x)            = u32le(len x) ‖ x
//! handle.signature = BLS12-381 threshold signature over handle_message (G1, 48 bytes compressed)
//! handle.group_key = the key the committee signed under (G2, 96 bytes compressed)
//! handle.dst       = the RFC 9380 domain separation tag the signature verifies under
//! verify:  e(signature, G2) == e(H2C(handle_message, dst), group_key)
//! ```
//!
//! **The certificate commits to the batch's contents** (v3, RFC-0015):
//! `count` and `f_fold` are the two statements about the batch this side
//! sent and the service checked against its own finalized claims, and the
//! committee now signs them, so a certificate cannot be moved onto a batch
//! of another size or another set of fingerprints. The epoch and the day
//! are in the message for the same reason: the enclave certifies a day the
//! committee stated rather than one the host put in the response, and a
//! handle cannot be replayed under another epoch's key.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;

use ark_bls12_381::{Bls12_381, G1Affine, G1Projective, G2Affine};
use ark_ec::hashing::curve_maps::wb::WBMap;
use ark_ec::hashing::map_to_curve_hasher::MapToCurveBasedHasher;
use ark_ec::hashing::HashToCurve;
use ark_ec::pairing::Pairing;
use ark_ec::AffineRepr;
use ark_ff::field_hashers::DefaultFieldHasher;
use ark_serialize::CanonicalDeserialize;
use bdp_seal_codec::epoch_entry::{EpochEntry, EpochEntryError, SignedEpochEntry};
use bdp_seal_codec::group_key::decode_group_key;
use chrono::{DateTime, Duration, NaiveDate, Utc};
use sha2::{Digest, Sha256};
use tracing::{info, warn};

use crate::fold::FoldAccumulator;
use crate::prover::SealInput;
use crate::request_signer::{RequestSignError, RequestSigner, REQUEST_SIGNATURE_LEN};
use crate::signing::Claim;
use bdp_seal_codec::request::SealRequestFields;

/// Domain of the seal id derivation.
const SEAL_ID_DOMAIN: &[u8] = b"bdp-seal-id-v2";

/// Why a batch was not sealed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SealError {
    /// The handle is not usable: its key or tag is malformed, or its
    /// signature does not verify under the key and tag it came with.
    HandleInvalid(String),
    /// The epoch entry delivered with the handle is not a consistent
    /// entry for the key the handle verified under: the committee handed
    /// over a certificate whose parts disagree, and the seal is refused.
    EpochEntryInvalid(EpochEntryError),
    /// The committee refused the batch, or answered in a way no later sync
    /// can change: this pool of this sync carries no seal.
    Committee(String),
    /// The committee could not answer within this sync's retry budget, and
    /// a later sync can still seal the batch: the service timed out, was
    /// unreachable, failed in a way it reports as transient, or recorded
    /// the attempt without certifying it. The sync fails rather than
    /// deliver the pool unsealed (see [`SealError::is_retryable`]).
    Unavailable(String),
    /// A record's amount is malformed (`atto` not below 10^18) or the
    /// batch total does not fit a u64; the enclave signs no total it did
    /// not compute exactly.
    InvalidAmount(String),
}

impl fmt::Display for SealError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::HandleInvalid(why) => write!(f, "committee handle does not verify: {why}"),
            Self::EpochEntryInvalid(why) => {
                write!(f, "committee epoch entry is inconsistent: {why}")
            }
            Self::Committee(why) => write!(f, "committee: {why}"),
            Self::Unavailable(why) => write!(f, "committee unavailable: {why}"),
            Self::InvalidAmount(why) => write!(f, "amount: {why}"),
        }
    }
}

impl std::error::Error for SealError {}

impl SealError {
    /// Whether a later sync can still seal this batch.
    ///
    /// The prover fails the whole sync on a retryable error instead of
    /// delivering the pool without a seal: a consumer that receives a pool
    /// without a seal skips its records for good, and that is the right
    /// answer only when no retry could produce one. A retry from the same
    /// cursor keeps the context and proposes a new attempt under a new seal
    /// id, which the fingerprint service accepts while the batch is only
    /// proposed.
    pub fn is_retryable(&self) -> bool {
        matches!(self, Self::Unavailable(_))
    }
}

/// `SHA-256("bdp-seal-id-v2" ‖ ctx ‖ u64le(sequence) ‖ u32le(pool_epoch))`:
/// the id of one **attempt** at a batch, not of the batch.
///
/// The context is derived from the previous cursor, so a sync re-run from
/// the same cursor seals the same batch. `sequence` is the account's
/// commitment sequence, which the commitment stage advances when it emits
/// the commitment, before anything is sealed (RFC-0012), so the re-run
/// derives a **new** id. The fingerprint service treats that as a new
/// attempt over the same claim pool and accepts it while the batch is only
/// proposed: every attempt keeps its own record and certificate until
/// settlement chooses one. The same id with other contents is equivocation
/// and refused.
///
/// Within one sync the id is fixed, so [`CommitteeSealer`] re-sends the
/// identical `(ctx, seal_id, count, f_fold)` tuple when it retries, and
/// the service answers it idempotently with the certificate already made.
///
/// Every input is known outside the enclave — the context is rederivable,
/// `sequence` is on the wire in the commitment and `pool_epoch` is the pool
/// the seal names — so the id is not a secret. What binds it is the
/// committee's signature over it and the enclave's over the seal. One id
/// per pool: a sync whose records settled in two epochs is sealed twice
/// under one context (v2 of the derivation, RFC-0015).
pub fn seal_id(ctx: &[u8; 32], pool_epoch: u32, sequence: u64) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(SEAL_ID_DOMAIN);
    h.update(ctx);
    h.update(sequence.to_le_bytes());
    h.update(pool_epoch.to_le_bytes());
    h.finalize().into()
}

/// The bytes the committee signs for a handle (v3, RFC-0015), and their
/// domain: the layout lives in `bdp-seal-codec`, where a verifier that
/// holds the committee's signature rebuilds it from.
pub use bdp_seal_codec::handle::{handle_message, HANDLE_DOMAIN};

/// The committee's answer to a seal proposal, as the fingerprint service
/// delivers it.
///
/// The handle carries the key and the tag its signature is to be verified
/// under, because the BDP configures no committee: the enclave verifies
/// under exactly what it was handed and discloses the same two values with
/// the seal (RFC-0015). A service that names a key the committee does not
/// hold produces a seal that verifies here and fails at L2, which is where
/// the committee's epoch directory lives.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CommitteeHandle {
    pub attester: [u8; 20],
    pub ctx: [u8; 32],
    pub seal_id: Vec<u8>,
    /// The distinct fingerprints the batch claimed, as the proposal stated
    /// them: the certificate commits to the batch's contents (v3), so this
    /// is a signed field and not an echo the enclave has to trust.
    pub count: u64,
    /// The fold of those fingerprints under `ctx`, likewise signed.
    pub f_fold: [u8; 32],
    /// The committee signing epoch that certified the batch — the epoch of
    /// the key `signature` was made under, not the epoch of the claim pool
    /// the batch was accumulated in.
    pub fs_epoch: u32,
    /// The key `signature` was made under: BLS12-381 G2, compressed
    /// (96 bytes).
    pub group_key: Vec<u8>,
    /// The RFC 9380 hash-to-curve domain separation tag `signature` is
    /// verified under. Non-empty and ASCII, as every published tag is.
    pub dst: Vec<u8>,
    /// BLS12-381 G1, compressed.
    pub signature: Vec<u8>,
    /// The settlement day the committee dated the batch to.
    pub worldwide_day: u64,
    /// The signing epoch's directory entry, as delivered: the statement
    /// that `group_key` is the committee's key for `fs_epoch`. `None` when
    /// the answering node does not hold it.
    pub epoch_entry: Option<EpochEntry>,
}

/// Hash `msg` to G1 per RFC 9380 (SSWU, random oracle) under `dst`.
///
/// The output is a point of the prime-order subgroup by construction (the
/// map clears the cofactor), which is the other half of what makes the
/// pairing check in [`verify_handle`] meaningful: both of its arguments
/// are in the subgroup, one from here and one from
/// `deserialize_compressed`.
fn hash_to_g1(msg: &[u8], dst: &[u8]) -> Result<G1Affine, SealError> {
    let hasher = MapToCurveBasedHasher::<
        G1Projective,
        DefaultFieldHasher<Sha256, 128>,
        WBMap<ark_bls12_381::g1::Config>,
    >::new(dst)
    .map_err(|e| SealError::HandleInvalid(format!("hash-to-curve setup: {e}")))?;
    hasher
        .hash(msg)
        .map_err(|e| SealError::HandleInvalid(format!("hash-to-curve: {e}")))
}

/// Verify a committee handle under the key and tag it came with.
///
/// Both are the handle's own (see [`CommitteeHandle`]): this deployment
/// pins no committee, so what is checked here is that the signature is the
/// one the named key makes over this handle. The key and tag then travel on
/// the wire with the seal, the key bound into `settle_sig` and the tag
/// beside it (unsigned: it says how the handle was checked, not what the
/// enclave certified), so the statement a verifier reads is "the enclave verified this handle under *this* key",
/// and the key's legitimacy is settled against the committee's epoch
/// directory at L2.
///
/// `deserialize_compressed` is what makes the rest sound: it rejects bytes
/// that are not on the curve and points outside the prime-order subgroup,
/// so the only degenerate point that can reach the pairing is the identity
/// — which is why refusing it here is enough. Do not reach for
/// `deserialize_compressed_unchecked`: it drops both checks, and a
/// small-subgroup key or an off-curve signature would then be handed
/// straight to the pairing.
///
/// # Errors
///
/// [`SealError::HandleInvalid`] when the tag is empty (RFC 9380 forbids an
/// empty domain separation tag) or not ASCII, when the key or the signature
/// is not a point of the right group, when either is the identity, or when
/// the pairing check fails.
pub fn verify_handle(handle: &CommitteeHandle) -> Result<(), SealError> {
    if handle.dst.is_empty() {
        return Err(SealError::HandleInvalid(
            "handle DST is empty; RFC 9380 forbids an empty domain separation tag".into(),
        ));
    }
    if !handle.dst.is_ascii() {
        return Err(SealError::HandleInvalid(
            "handle DST is not ASCII; no committee publishes such a tag".into(),
        ));
    }
    let pk = decode_group_key(&handle.group_key).map_err(SealError::HandleInvalid)?;
    if handle.signature.len() != 48 {
        return Err(SealError::HandleInvalid(format!(
            "signature is {} bytes, a compressed G1 point is 48",
            handle.signature.len()
        )));
    }
    let sig = G1Affine::deserialize_compressed(handle.signature.as_slice())
        .map_err(|e| SealError::HandleInvalid(format!("signature: {e}")))?;
    if sig.is_zero() {
        return Err(SealError::HandleInvalid("identity element".into()));
    }
    let msg = handle_message(
        &handle.attester,
        &handle.ctx,
        &handle.seal_id,
        handle.count,
        &handle.f_fold,
        handle.fs_epoch,
        handle.worldwide_day,
    );
    let h = hash_to_g1(&msg, &handle.dst)?;
    // e(sig, G2) == e(H(msg), pk)
    let lhs = Bls12_381::pairing(sig, G2Affine::generator());
    let rhs = Bls12_381::pairing(h, pk);
    if lhs == rhs {
        Ok(())
    } else {
        Err(SealError::HandleInvalid(
            "pairing check failed: not this key's signature over this handle".into(),
        ))
    }
}

/// The UTC span during which the local calendar date `day` (`YYYYMMDD`)
/// exists somewhere on Earth: `[(D−1) 10:00Z, (D+1) 12:00Z)`.
///
/// A date begins at `D 00:00` in UTC+14 and ends at `D 24:00` in UTC−12, so
/// the span is about 50 hours wide and consecutive days overlap: an instant
/// belongs to two days, and either one dates it honestly. That is why the
/// enclave checks a day against a span rather than against a date.
///
/// `None` when `day` is not a calendar date in `YYYYMMDD` form — a
/// four-digit year from 1970 on, a month and a day of the month that exist
/// (leap years included).
pub fn worldwide_day_span(day: u64) -> Option<(DateTime<Utc>, DateTime<Utc>)> {
    let year = i32::try_from(day / 10_000).ok()?;
    if !(1970..=9999).contains(&year) {
        return None;
    }
    let month = u32::try_from((day / 100) % 100).ok()?;
    let dom = u32::try_from(day % 100).ok()?;
    let date = NaiveDate::from_ymd_opt(year, month, dom)?;
    let start = date.pred_opt()?.and_hms_opt(10, 0, 0)?.and_utc();
    let end = date.succ_opt()?.and_hms_opt(12, 0, 0)?.and_utc();
    Some((start, end))
}

/// Why the day a committee dated a batch to cannot be the day it settled
/// on. A **soft** finding: the seal is signed as received, the mismatch is
/// logged and counted (`prover_seal_day_mismatches_total{reason}`), and the
/// operator decides what to alert on. The day is the committee's statement
/// inside its own signature; which day a batch is *offered* under is the
/// committee's and L2's call, and a batch a provider delivered late is not
/// something the enclave should keep out of a seal on its own.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DayMismatch {
    /// Not a `YYYYMMDD` calendar date.
    NotADate { day: u64 },
    /// A date whose span does not meet the window the batch could have
    /// settled in.
    OutOfSpan {
        day: u64,
        start: DateTime<Utc>,
        end: DateTime<Utc>,
        earliest_settlement: DateTime<Utc>,
        latest: DateTime<Utc>,
    },
}

impl DayMismatch {
    /// The `reason` label of `prover_seal_day_mismatches_total`.
    pub fn label(&self) -> &'static str {
        match self {
            Self::NotADate { .. } => "not_a_date",
            Self::OutOfSpan { .. } => "out_of_span",
        }
    }
}

impl fmt::Display for DayMismatch {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NotADate { day } => write!(f, "worldwide day {day} is not a YYYYMMDD date"),
            Self::OutOfSpan {
                day,
                start,
                end,
                earliest_settlement,
                latest,
            } => write!(
                f,
                "worldwide day {day} cannot date this batch: span [{}, {}) does not meet [{}, {}]",
                start.to_rfc3339(),
                end.to_rfc3339(),
                earliest_settlement.to_rfc3339(),
                latest.to_rfc3339(),
            ),
        }
    }
}

/// Whether `day` can be the day this batch settled on.
///
/// The day has to be a date, and its span has to meet the window the batch
/// could have settled in: from the earliest record's settlement instant to
/// now plus the clock skew the deployment tolerates. A span entirely before
/// the first record settled dates another batch; one that starts after the
/// skewed now dates a batch that has not happened. A record a provider
/// delivered days late passes: its settlement is the window's start, and
/// any day from then on meets it.
///
/// Nothing narrower is checkable here: the enclave holds no committee
/// calendar, and one instant belongs to two days by construction.
fn check_worldwide_day(
    day: u64,
    earliest_settlement: DateTime<Utc>,
    now: DateTime<Utc>,
    future_skew_secs: i64,
) -> Result<(), DayMismatch> {
    let Some((start, end)) = worldwide_day_span(day) else {
        return Err(DayMismatch::NotADate { day });
    };
    let latest = Duration::try_seconds(future_skew_secs)
        .and_then(|skew| now.checked_add_signed(skew))
        .unwrap_or(now);
    if start > latest || end <= earliest_settlement {
        return Err(DayMismatch::OutOfSpan {
            day,
            start,
            end,
            earliest_settlement,
            latest,
        });
    }
    Ok(())
}

/// What the enclave asks the committee to seal, signed.
///
/// `count` and `f_fold` are the two statements about the batch's contents the
/// service can check against the claims it finalized for `ctx`, and both range
/// over the same set: the **distinct fingerprints** this sync won. They are
/// also, with the attester, the context, the attempt and the pool, the whole
/// of what the enclave signs (`enclave_sig`, see
/// `bdp_seal_codec::request::SealRequestFields`), so a request altered in
/// flight does not verify.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SealRequest {
    pub attester: [u8; 20],
    pub ctx: [u8; 32],
    /// The claim pool being sealed.
    pub pool_epoch: u32,
    pub seal_id: [u8; 32],
    /// Distinct fingerprints this sync claimed under `ctx`.
    pub count: u64,
    /// The fold of those fingerprints under `ctx` (RFC-0015, see
    /// [`crate::fold`]).
    pub f_fold: [u8; 32],
    /// The enclave key the request is signed with.
    pub enclave_pk: [u8; 32],
    /// The enclave's signature over the request.
    pub enclave_sig: [u8; REQUEST_SIGNATURE_LEN],
}

impl SealRequest {
    /// The fields the enclave signs.
    pub fn fields(&self) -> SealRequestFields<'_> {
        SealRequestFields {
            attester: &self.attester,
            ctx: &self.ctx,
            seal_id: &self.seal_id,
            count: self.count,
            f_fold: &self.f_fold,
            pool_epoch: self.pool_epoch,
        }
    }
}

/// The committee's two-step seal, as the enclave consumes it.
///
/// # Implementation Contract
///
/// `Ok` carries the committee's certificate for exactly `request`. An
/// error says why there is none, and its kind decides what the sync does:
/// [`SealError::Unavailable`] when a later sync can still get one, which
/// fails the sync so the consumer retries, and any other variant when none
/// can, which delivers the pool without a seal.
///
/// The implementation **bounds the call itself**, a deadline and a retry
/// budget, and spends that budget before answering `Unavailable`: the
/// consumer's request waits on it, and a retry inside the sync re-sends the
/// identical request, which a retry of the whole sync cannot.
pub trait CommitteeSealer: Send + Sync {
    /// Ask the committee to seal `request`; see the contract above.
    fn seal<'a>(
        &'a self,
        request: &'a SealRequest,
    ) -> Pin<Box<dyn Future<Output = Result<CommitteeHandle, SealError>> + Send + 'a>>;
}

/// A batch this sync claimed, as the prover tallies it from the records that
/// carry a fingerprint.
///
/// Every field is the enclave's own: tallied by the measured code from the
/// records the commitment covers. Nothing here is supplied by the host, the
/// submitter or the committee, which is why a verifier trusts the enclave
/// signature over the seal these numbers become.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ClaimedBatch {
    /// The deduplication context the records were claimed under.
    pub ctx: [u8; 32],
    /// The claim pool the records were recorded in: a batch is one pool of
    /// one context, so a sync straddling an epoch boundary yields two.
    pub pool_epoch: u32,
    /// How many **distinct fingerprints** this sync claimed under `ctx`. Two
    /// deliveries of one record are one claim to the deduplication network
    /// and one here.
    pub count: u64,
    /// The fold of those fingerprints under `ctx`: what the committee
    /// recomputes from its own finalized claims to decide whether this batch
    /// is the batch it holds (see [`crate::fold`]).
    pub f_fold: [u8; 32],
    /// ISO 4217 numeric code of the total: the request's settlement
    /// currency, which every claim is in.
    pub currency: u16,
    /// Whole units of the batch total.
    pub units: u64,
    /// The total's fraction, in units of 10^-18.
    pub atto: u64,
    /// The earliest instant any claimed record settled at. A record that has
    /// not settled is never claimed, so every batch has one, and no
    /// worldwide day that ended before it can date this batch.
    pub earliest_settlement: DateTime<Utc>,
    /// Why the batch cannot be totalled exactly (a malformed amount, an
    /// overflow); such a batch is never sealed.
    pub invalid: Option<String>,
}

/// The seal source over the committee: derives the seal id, signs and
/// proposes, verifies the handle under the key and tag the committee
/// delivered with it, and hands the prover the facts to sign — the key and
/// tag included, since the seal discloses them.
pub struct CommitteeSealSource {
    sealer: Arc<dyn CommitteeSealer>,
    signer: RequestSigner,
    attester: [u8; 20],
    future_skew_secs: i64,
}

impl std::fmt::Debug for CommitteeSealSource {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CommitteeSealSource")
            .field("attester", &hex::encode(self.attester))
            .finish_non_exhaustive()
    }
}

impl CommitteeSealSource {
    /// A seal source over `sealer`, proposing as `signer`'s attester and
    /// signing with its enclave.
    ///
    /// The committee is not configured here, it is disclosed per seal
    /// (RFC-0015). `future_skew_secs` is the eligibility window's
    /// future-skew tolerance (`bdp_fingerprint::Window::future_skew_secs`,
    /// 300 seconds by default): the same allowance the fingerprint stage
    /// makes for a settlement dated slightly ahead of local time, applied
    /// to the day a committee dates the batch to.
    pub fn new(
        sealer: Arc<dyn CommitteeSealer>,
        signer: RequestSigner,
        future_skew_secs: i64,
    ) -> Self {
        Self {
            sealer,
            attester: signer.attester(),
            signer,
            future_skew_secs,
        }
    }

    /// The seal input when the committee certified the batch, and the day
    /// mismatch to report if its day cannot date the batch.
    async fn seal_one(
        &self,
        batch: &ClaimedBatch,
        sequence: u64,
    ) -> Result<(SealInput, Option<DayMismatch>), SealError> {
        // The enclave certifies a total only over records whose amounts it
        // could add exactly.
        if let Some(reason) = &batch.invalid {
            return Err(SealError::InvalidAmount(reason.clone()));
        }
        let currency = batch.currency;
        let id = seal_id(&batch.ctx, batch.pool_epoch, sequence);
        let fields = SealRequestFields {
            attester: &self.attester,
            ctx: &batch.ctx,
            seal_id: &id,
            count: batch.count,
            f_fold: &batch.f_fold,
            pool_epoch: batch.pool_epoch,
        };
        // Every reason not to sign is retryable: unregistered (or registered
        // under another attester), the service would refuse the proposal and
        // the pool would go unsealed for good, so the sync fails instead and
        // keeps it for the run after the operator registers the deployment.
        let signature = self
            .signer
            .sign_seal_request(&fields)
            .map_err(|e: RequestSignError| SealError::Unavailable(e.to_string()))?;
        let request = SealRequest {
            attester: self.attester,
            ctx: batch.ctx,
            pool_epoch: batch.pool_epoch,
            seal_id: id,
            count: batch.count,
            f_fold: batch.f_fold,
            enclave_pk: signature.enclave_pk,
            enclave_sig: signature.signature,
        };
        let handle = self.sealer.seal(&request).await?;
        if handle.ctx != batch.ctx || handle.seal_id != id || handle.attester != self.attester {
            return Err(SealError::HandleInvalid(
                "handle is for another attester, context or attempt".into(),
            ));
        }
        // The certificate commits to the batch's contents, so a handle over
        // another count or fold is a certificate for another batch — caught
        // here by name rather than as a pairing failure, and never signed
        // into a seal that would disclose numbers the committee did not
        // certify.
        if handle.count != batch.count || handle.f_fold != batch.f_fold {
            return Err(SealError::HandleInvalid(
                "handle certifies another count or fold than this batch".into(),
            ));
        }
        verify_handle(&handle)?;
        // The entry must be a consistent statement about *this* key and
        // tag: an entry whose digest, fields, key or tag disagree is a
        // certificate the committee assembled wrong, and the seal is refused
        // by name rather than carried to L2 to fail there. `sig_prev` is
        // L2's to verify.
        let epoch_entry = handle
            .epoch_entry
            .as_ref()
            .map(|entry| {
                entry
                    .check_certifies(handle.fs_epoch, &handle.group_key, &handle.dst)
                    .map(|_| entry.signed())
            })
            .transpose()
            .map_err(SealError::EpochEntryInvalid)?;
        // The day is inside the committee's signature: the committee's
        // statement, signed through as received. A day that cannot date the
        // batch the enclave tallied is a soft finding — logged, counted, and
        // left to the operator's alerting (RFC-0015). Meaningful once the
        // service exports `YYYYMMDD` days (PL-406); until then every day is
        // `not_a_date`.
        let day_mismatch = check_worldwide_day(
            handle.worldwide_day,
            batch.earliest_settlement,
            Utc::now(),
            self.future_skew_secs,
        )
        .err();
        if let Some(mismatch) = &day_mismatch {
            warn!(
                ctx = %hex::encode(&batch.ctx[..8]),
                count = batch.count,
                worldwide_day = handle.worldwide_day,
                reason = mismatch.label(),
                "batch sealed under a day that cannot date it: {mismatch}"
            );
        }
        let input = SealInput {
            context: batch.ctx,
            seal_id: id.to_vec(),
            count: batch.count,
            f_fold: batch.f_fold,
            pool_epoch: batch.pool_epoch,
            fs_epoch: handle.fs_epoch,
            fs_group_key: handle.group_key,
            handle_dst: handle.dst,
            epoch_entry,
            currency,
            units: batch.units,
            atto: batch.atto,
            worldwide_day: handle.worldwide_day,
        };
        Ok((input, day_mismatch))
    }
}

impl CommitteeSealSource {
    /// The batches of this session that are sealed and ready to sign, given
    /// what the session claimed per context and the commitment's sequence.
    ///
    /// Every pool is attempted, one after another, each within the
    /// sealer's own deadline and retry budget: a batch the committee does
    /// not seal comes back as a failed attempt, and whether that fails the
    /// sync is the caller's decision ([`SealError::is_retryable`]).
    pub async fn seals_for(&self, claimed: &[ClaimedBatch], sequence: u64) -> Vec<SealAttempt> {
        let mut out = Vec::with_capacity(claimed.len());
        for batch in claimed {
            let (result, day_mismatch) = match self.seal_one(batch, sequence).await {
                Ok((input, mismatch)) => (Ok(input), mismatch),
                Err(e) => (Err(e), None),
            };
            if let Err(e) = &result {
                warn!(
                    ctx = %hex::encode(&batch.ctx[..8]),
                    pool_epoch = batch.pool_epoch,
                    count = batch.count,
                    retryable = e.is_retryable(),
                    error = %e,
                    "batch not sealed"
                );
            }
            out.push(SealAttempt {
                ctx: batch.ctx,
                pool_epoch: batch.pool_epoch,
                result,
                day_mismatch,
            });
        }
        out
    }
}

/// One claimed batch's seal outcome: the facts to sign, or why there are
/// none.
#[derive(Debug)]
pub struct SealAttempt {
    pub ctx: [u8; 32],
    /// The claim pool the batch was recorded in.
    pub pool_epoch: u32,
    pub result: Result<SealInput, SealError>,
    /// The committee dated the batch to a day that cannot date it. The seal
    /// is still made; this is for the log and
    /// `prover_seal_day_mismatches_total{reason}`.
    pub day_mismatch: Option<DayMismatch>,
}

impl SealAttempt {
    /// A label for the `prover_seals` metric.
    pub fn outcome(&self) -> &'static str {
        match &self.result {
            Ok(_) => "sealed",
            Err(SealError::InvalidAmount(_)) => "invalid_amount",
            Err(SealError::HandleInvalid(_)) => "handle_invalid",
            Err(SealError::EpochEntryInvalid(_)) => "epoch_entry_invalid",
            Err(SealError::Committee(_)) => "committee_error",
            Err(SealError::Unavailable(_)) => "unavailable",
        }
    }
}

/// Tally claimed records into one [`ClaimedBatch`] per `(context, pool)`.
///
/// A sync whose records settled in two key epochs was recorded in two
/// pools by the service and is sealed once per pool, each under its own
/// seal id (RFC-0015); most syncs have one.
///
/// **Deduplicated by fingerprint within a context**, because that is what the
/// committee's pool counts: a record delivered twice in one sync — the same
/// fingerprint re-claimed under the same context — is one claim there
/// (`Idempotent`), and a batch that counted it twice, folded it twice or
/// totalled it twice would state a batch the service does not hold and be
/// refused. So the second sighting contributes nothing at all, amount
/// included: the sync won one record, and the seal certifies what it won.
///
/// Every batch totals in `currency`, the request's settlement currency.
pub fn tally_claimed(currency: u16, records: impl IntoIterator<Item = Claim>) -> Vec<ClaimedBatch> {
    const ATTO: u64 = 1_000_000_000_000_000_000;
    /// A batch in progress: the tally, its fold, and the fingerprints seen.
    type Tally = (ClaimedBatch, FoldAccumulator, BTreeSet<[u8; 32]>);
    let mut by_ctx: BTreeMap<([u8; 32], u32), Tally> = BTreeMap::new();
    for Claim {
        ctx,
        pool_epoch,
        fingerprint,
        units,
        atto,
        settlement,
    } in records
    {
        let (entry, fold, seen) = by_ctx.entry((ctx, pool_epoch)).or_insert_with(|| {
            (
                ClaimedBatch {
                    ctx,
                    pool_epoch,
                    count: 0,
                    f_fold: FoldAccumulator::new().root_bytes(),
                    currency,
                    units: 0,
                    atto: 0,
                    earliest_settlement: settlement,
                    invalid: None,
                },
                FoldAccumulator::new(),
                BTreeSet::new(),
            )
        });
        if !seen.insert(fingerprint) {
            continue;
        }
        entry.count += 1;
        entry.earliest_settlement = entry.earliest_settlement.min(settlement);
        fold.add(&fingerprint, &ctx);
        entry.f_fold = fold.root_bytes();
        if entry.invalid.is_some() {
            continue;
        }
        // Exact or not at all: an amount field out of range, or a total that
        // does not fit, marks the batch unsealable rather than wrapping.
        if atto >= ATTO {
            entry.invalid = Some(format!("record atto {atto} is not below 10^18"));
            continue;
        }
        let atto_sum = entry.atto + atto; // both below 10^18: no overflow
        let total = entry
            .units
            .checked_add(units)
            .and_then(|u| u.checked_add(atto_sum / ATTO));
        match total {
            Some(units) => {
                entry.units = units;
                entry.atto = atto_sum % ATTO;
            }
            None => entry.invalid = Some("batch total exceeds u64 units".to_string()),
        }
    }
    by_ctx.into_values().map(|(batch, _, _)| batch).collect()
}

/// A stand-in committee for tests: one BLS12-381 key signs every handle.
#[cfg(any(test, feature = "test-util"))]
pub mod stand_in {
    use super::{
        handle_message, hash_to_g1, AffineRepr, CommitteeHandle, CommitteeSealer, Digest, Future,
        G2Affine, HashToCurve, Pin, SealError, SealRequest, Utc,
    };
    use ark_ec::CurveGroup;
    use ark_ff::{PrimeField, UniformRand};
    use ark_serialize::CanonicalSerialize;
    use bdp_seal_codec::epoch_entry::{g2_to_eip2537, EntryFields, EpochEntry, SIG_PREV_LEN};

    /// The tag the stand-in committee signs and verifies under. A real
    /// committee publishes its own; this one only has to be a well-formed
    /// RFC 9380 tag, since nothing in the BDP compares it to anything.
    pub const STAND_IN_HANDLE_DST: &[u8] = b"BDP-FS-HANDLE-V1-BLS12381G1_XMD:SHA-256_SSWU_RO_";

    /// Today's date as the `YYYYMMDD` worldwide day a real committee sends.
    ///
    /// Derived rather than pinned so that a stand-in seal dates the batch
    /// the caller just made: the enclave refuses a day that cannot belong
    /// to the batch, and a constant here would expire.
    pub fn today() -> u64 {
        use chrono::Datelike;
        let now = Utc::now().date_naive();
        u64::try_from(now.year()).unwrap_or(0) * 10_000
            + u64::from(now.month()) * 100
            + u64::from(now.day())
    }

    pub struct StandInCommittee {
        sk: ark_bls12_381::Fr,
        pub epoch: u32,
        pub worldwide_day: u64,
        pub dst: Vec<u8>,
    }

    impl StandInCommittee {
        pub fn new(seed: u64, epoch: u32) -> Self {
            let mut bytes = [0u8; 32];
            bytes[..8].copy_from_slice(&seed.to_le_bytes());
            Self {
                sk: ark_bls12_381::Fr::from_le_bytes_mod_order(&bytes),
                epoch,
                worldwide_day: today(),
                dst: STAND_IN_HANDLE_DST.to_vec(),
            }
        }

        pub fn random(epoch: u32) -> Self {
            Self {
                sk: ark_bls12_381::Fr::rand(&mut ark_std::rand::rngs::OsRng),
                epoch,
                worldwide_day: today(),
                dst: STAND_IN_HANDLE_DST.to_vec(),
            }
        }

        /// The committee's public key, G2 compressed.
        pub fn group_key(&self) -> Vec<u8> {
            let pk = (G2Affine::generator() * self.sk).into_affine();
            let mut out = Vec::new();
            pk.serialize_compressed(&mut out)
                .expect("a G2 point serialises into a Vec");
            out
        }

        /// The stand-in's directory entry: consistent, naming its own key,
        /// with a signature-shaped `sig_prev` for every epoch after 0. The
        /// signature is not one a previous committee made — nothing in the
        /// BDP verifies it, and L2 would refuse it.
        pub fn epoch_entry(&self) -> EpochEntry {
            let sig_prev = if self.epoch == 0 {
                Vec::new()
            } else {
                vec![0x5E; SIG_PREV_LEN]
            };
            EntryFields {
                epoch: self.epoch,
                pk_att: g2_to_eip2537(&self.group_key()).expect("the stand-in key is a key"),
                dst: self.dst.clone(),
                start_wwd: u32::try_from(self.worldwide_day).unwrap_or(u32::MAX),
                members_hash: [0x5A; 32],
                prev_hash: [0; 32],
            }
            .delivered(sig_prev)
            .expect("the stand-in tag fits the layout")
        }

        pub fn sign(&self, msg: &[u8]) -> Vec<u8> {
            let h = hash_to_g1(msg, &self.dst).expect("the stand-in tag is a well-formed DST");
            let sig = (h * self.sk).into_affine();
            let mut out = Vec::new();
            sig.serialize_compressed(&mut out)
                .expect("a G1 point serialises into a Vec");
            out
        }

        /// The handle this committee returns for `request`, carrying the
        /// key and tag it signed under, as a real service will.
        pub fn handle(&self, request: &SealRequest) -> CommitteeHandle {
            CommitteeHandle {
                attester: request.attester,
                ctx: request.ctx,
                seal_id: request.seal_id.to_vec(),
                count: request.count,
                f_fold: request.f_fold,
                fs_epoch: self.epoch,
                group_key: self.group_key(),
                dst: self.dst.clone(),
                signature: self.sign(&handle_message(
                    &request.attester,
                    &request.ctx,
                    &request.seal_id,
                    request.count,
                    &request.f_fold,
                    self.epoch,
                    self.worldwide_day,
                )),
                worldwide_day: self.worldwide_day,
                epoch_entry: Some(self.epoch_entry()),
            }
        }
    }

    impl CommitteeSealer for StandInCommittee {
        fn seal<'a>(
            &'a self,
            request: &'a SealRequest,
        ) -> Pin<Box<dyn Future<Output = Result<CommitteeHandle, SealError>> + Send + 'a>> {
            Box::pin(async move { Ok(self.handle(request)) })
        }
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)] // test code: a panic is the report

    use super::stand_in::{StandInCommittee, STAND_IN_HANDLE_DST};
    use super::*;

    const ATTESTER: [u8; 20] = [0xA7; 20];

    /// A registered deployment's request signer.
    fn signer() -> RequestSigner {
        crate::request_signer::test_util::registered_signer(
            Arc::new(crate::request_signer::test_util::StandInEnclave::new(
                [0x21; 32],
            )),
            &crate::registration::AttesterKey::from_seed([0x11; 32]).unwrap(),
        )
    }

    /// What a sealer misreports about the request it was given.
    enum Swap {
        Attester,
        Ctx,
        SealId,
        Count,
        Fold,
    }

    /// A committee that signs a valid handle — for another request than the
    /// one it was asked to seal.
    struct SealsAnotherRequest {
        committee: StandInCommittee,
        swap: Swap,
    }

    impl CommitteeSealer for SealsAnotherRequest {
        fn seal<'a>(
            &'a self,
            request: &'a SealRequest,
        ) -> Pin<Box<dyn Future<Output = Result<CommitteeHandle, SealError>> + Send + 'a>> {
            let mut other = request.clone();
            match self.swap {
                Swap::Attester => other.attester = [0xB0; 20],
                Swap::Ctx => other.ctx[0] ^= 0xFF,
                Swap::SealId => other.seal_id = seal_id(&other.ctx, other.pool_epoch, u64::MAX),
                Swap::Count => other.count += 1,
                Swap::Fold => other.f_fold[0] ^= 0xFF,
            }
            Box::pin(async move { Ok(self.committee.handle(&other)) })
        }
    }

    /// A committee that signs with one key and names another in the
    /// handle: what a broken or dishonest service looks like now that the
    /// key travels with the seal.
    struct SignsUnderAnotherKey {
        committee: StandInCommittee,
        other: StandInCommittee,
    }

    impl CommitteeSealer for SignsUnderAnotherKey {
        fn seal<'a>(
            &'a self,
            request: &'a SealRequest,
        ) -> Pin<Box<dyn Future<Output = Result<CommitteeHandle, SealError>> + Send + 'a>> {
            let handle = CommitteeHandle {
                group_key: self.other.group_key(),
                ..self.committee.handle(request)
            };
            Box::pin(async move { Ok(handle) })
        }
    }

    /// A committee that refuses the batch.
    struct RefusingCommittee;

    impl CommitteeSealer for RefusingCommittee {
        fn seal<'a>(
            &'a self,
            _request: &'a SealRequest,
        ) -> Pin<Box<dyn Future<Output = Result<CommitteeHandle, SealError>> + Send + 'a>> {
            Box::pin(async { Err(SealError::Committee("seal conflict".into())) })
        }
    }

    /// A committee that could not answer within the sealer's budget.
    struct UnavailableCommittee;

    impl CommitteeSealer for UnavailableCommittee {
        fn seal<'a>(
            &'a self,
            _request: &'a SealRequest,
        ) -> Pin<Box<dyn Future<Output = Result<CommitteeHandle, SealError>> + Send + 'a>> {
            Box::pin(async { Err(SealError::Unavailable("connection refused".into())) })
        }
    }

    /// The default future skew (`bdp_fingerprint::Window`), which this
    /// crate cannot depend on.
    const SKEW: i64 = 300;

    /// When the records of a test batch settled. Fixed rather than
    /// `Utc::now()`-relative: the day check compares a span against
    /// `[earliest settlement, now + skew]`, and only a pinned settlement
    /// makes a pinned day's verdict the same next year as today.
    fn settled_at() -> DateTime<Utc> {
        "2026-09-10T09:00:00Z"
            .parse::<DateTime<Utc>>()
            .expect("a valid instant")
    }

    /// The settlement currency every test batch totals in (GBP).
    const GBP: u16 = 826;

    /// A claim of one record, with a fingerprint distinct per `n`.
    fn claim(ctx: [u8; 32], n: u8, units: u64, atto: u64) -> Claim {
        claim_settled(ctx, n, units, atto, settled_at())
    }

    /// The pool every test claim is recorded in unless a test says otherwise.
    const POOL: u32 = 9;

    fn claim_settled(
        ctx: [u8; 32],
        n: u8,
        units: u64,
        atto: u64,
        settlement: DateTime<Utc>,
    ) -> Claim {
        Claim {
            ctx,
            pool_epoch: POOL,
            fingerprint: [n; 32],
            units,
            atto,
            settlement,
        }
    }

    fn one_batch() -> ClaimedBatch {
        tally_claimed(GBP, [claim([0xC7; 32], 1, 42, 0)])
            .pop()
            .expect("one context")
    }

    /// **Byte-for-byte pin of the handle message (v3).** The fingerprint
    /// service builds the same bytes from its own finalized claims and signs
    /// them; a byte of drift refuses every certificate, so the layout is
    /// pinned field by field and as a whole.
    #[test]
    fn test_seal_id_and_handle_message_are_pinned() {
        let ctx = [0xC7; 32];
        let id = seal_id(&ctx, 9, 5);
        let mut h = Sha256::new();
        h.update(b"bdp-seal-id-v2");
        h.update(ctx);
        h.update(5u64.to_le_bytes());
        h.update(9u32.to_le_bytes());
        assert_eq!(id, <[u8; 32]>::from(h.finalize()));
        assert_ne!(id, seal_id(&ctx, 9, 6), "another sequence");
        assert_ne!(id, seal_id(&ctx, 10, 5), "another pool");
        // The message pin uses the vector's seal id, shared with the service
        // as opaque bytes (`seal_id(ctx, 5)` under the v1 derivation).
        let id: [u8; 32] =
            hex::decode("10c3e8b104695f5a9ec6401c657e31d8f7bccd06bdd6e0878a1f5f34fe05369b")
                .expect("hex")
                .try_into()
                .expect("32 bytes");
        let msg = handle_message(&ATTESTER, &ctx, &id, 42, &[0xF0; 32], 9, 20_331);
        assert_eq!(msg.len(), 16 + 20 + 32 + 4 + 32 + 8 + 32 + 4 + 8);
        assert_eq!(&msg[..16], b"bdp-fs-handle-v3");
        assert_eq!(&msg[16..36], &ATTESTER);
        assert_eq!(&msg[36..68], &ctx);
        assert_eq!(&msg[68..72], &32u32.to_le_bytes());
        assert_eq!(&msg[72..104], &id);
        assert_eq!(&msg[104..112], &42u64.to_le_bytes(), "u64le count");
        assert_eq!(&msg[112..144], &[0xF0; 32], "f_fold");
        assert_eq!(&msg[144..148], &9u32.to_le_bytes());
        assert_eq!(&msg[148..], &20_331u64.to_le_bytes());
        assert_eq!(
            hex::encode(&msg),
            "6264702d66732d68616e646c652d7633\
             a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7\
             c7c7c7c7c7c7c7c7c7c7c7c7c7c7c7c7c7c7c7c7c7c7c7c7c7c7c7c7c7c7c7c7\
             20000000\
             10c3e8b104695f5a9ec6401c657e31d8f7bccd06bdd6e0878a1f5f34fe05369b\
             2a00000000000000\
             f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0\
             09000000\
             6b4f000000000000"
                .replace(['\n', ' '], "")
        );
    }

    #[test]
    fn test_every_field_of_the_handle_message_moves_the_bytes() {
        // Nothing the committee certifies rides outside the signature: the
        // batch's contents move the message exactly as the cursor and the
        // attempt do.
        let ctx = [0xC7; 32];
        let id = seal_id(&ctx, 9, 5);
        let base = handle_message(&ATTESTER, &ctx, &id, 42, &[0xF0; 32], 9, 20_331);
        for other in [
            handle_message(&[0xA8; 20], &ctx, &id, 42, &[0xF0; 32], 9, 20_331),
            handle_message(&ATTESTER, &[0xC8; 32], &id, 42, &[0xF0; 32], 9, 20_331),
            handle_message(
                &ATTESTER,
                &ctx,
                &seal_id(&ctx, 9, 6),
                42,
                &[0xF0; 32],
                9,
                20_331,
            ),
            handle_message(&ATTESTER, &ctx, &id, 43, &[0xF0; 32], 9, 20_331),
            handle_message(&ATTESTER, &ctx, &id, 42, &[0xF1; 32], 9, 20_331),
            handle_message(&ATTESTER, &ctx, &id, 42, &[0xF0; 32], 10, 20_331),
            handle_message(&ATTESTER, &ctx, &id, 42, &[0xF0; 32], 9, 20_332),
        ] {
            assert_ne!(base, other);
        }
    }

    /// The hash-to-curve point the fingerprint service signs: pinned so the two
    /// implementations cannot drift apart. The service (`fingerprint-service-next`,
    /// `fp-core/tests/seal_handle.rs`) computes this same vector with blst
    /// (`blst_hash_to_g1`, RFC 9380 `BLS12381G1_XMD:SHA-256_SSWU_RO_`) under its
    /// `DST_SEAL`; this side computes it with arkworks. Message (v3): attester
    /// `0xA7`×20, ctx `0xC7`×32, `seal_id(ctx, 5)`, count 42, fold `0xF0`×32,
    /// epoch 9, day 20331.
    #[test]
    fn test_handle_point_matches_the_fingerprint_service_vector() {
        use ark_serialize::CanonicalSerialize;
        const DST_SEAL: &[u8] = b"PSO-FP-v1-SEAL_BLS12381G1_XMD:SHA-256_SSWU_RO_";
        let ctx = [0xC7; 32];
        // The vector's seal id, shared with the service's test as opaque
        // bytes (it was `seal_id(ctx, 5)` under the v1 derivation).
        let id: [u8; 32] =
            hex::decode("10c3e8b104695f5a9ec6401c657e31d8f7bccd06bdd6e0878a1f5f34fe05369b")
                .expect("hex")
                .try_into()
                .expect("32 bytes");
        let msg = handle_message(&[0xA7; 20], &ctx, &id, 42, &[0xF0; 32], 9, 20_331);
        assert_eq!(msg.len(), 156);
        let point = hash_to_g1(&msg, DST_SEAL).expect("hash-to-curve");
        let mut compressed = Vec::new();
        point
            .serialize_compressed(&mut compressed)
            .expect("serialize");
        assert_eq!(
            hex::encode(compressed),
            "b2a65457b260a50c91dc8a9ce8e224b6a922bb9f4d8503d4464ba6304b79a9b1\
             084ef6c22fb0702f20455b4bd7ce9e0e"
                .replace(['\n', ' '], "")
        );
    }

    #[test]
    fn test_handle_verifies_under_the_key_and_tag_it_carries_only() {
        let committee = StandInCommittee::new(1, 7);
        let other = StandInCommittee::new(2, 7);
        let request = SealRequest {
            attester: ATTESTER,
            ctx: [0xC7; 32],
            pool_epoch: 1,
            seal_id: seal_id(&[0xC7; 32], 1, 1),
            count: 3,
            f_fold: [0xF0; 32],
            enclave_pk: [0; 32],
            enclave_sig: [0; 64],
        };
        let handle = committee.handle(&request);
        assert_eq!(handle.group_key, committee.group_key());
        assert_eq!(handle.dst, STAND_IN_HANDLE_DST.to_vec());
        assert!(verify_handle(&handle).is_ok());

        // A handle whose key is not the one that signed it: well formed,
        // and not this signature's key.
        assert!(matches!(
            verify_handle(&CommitteeHandle {
                group_key: other.group_key(),
                ..handle.clone()
            }),
            Err(SealError::HandleInvalid(_))
        ));

        // Tampering with a signed field, and with the tag the signature was
        // made under, both break the pairing.
        let mut tampered = handle.clone();
        tampered.ctx[0] ^= 1;
        assert!(verify_handle(&tampered).is_err());
        // The day and the epoch are covered: a host that edits the response
        // breaks the committee's signature.
        let mut other_day = handle.clone();
        other_day.worldwide_day += 1;
        assert!(verify_handle(&other_day).is_err());
        let mut other_epoch = handle.clone();
        other_epoch.fs_epoch += 1;
        assert!(verify_handle(&other_epoch).is_err());
        // The batch's contents are certified, not echoed: a certificate read
        // as covering another count or another set of fingerprints does not
        // verify.
        let mut other_count = handle.clone();
        other_count.count += 1;
        assert!(verify_handle(&other_count).is_err());
        let mut other_fold = handle.clone();
        other_fold.f_fold[0] ^= 1;
        assert!(verify_handle(&other_fold).is_err());
        let mut other_attester = handle.clone();
        other_attester.attester[0] ^= 1;
        assert!(verify_handle(&other_attester).is_err());
        let mut other_id = handle.clone();
        other_id.seal_id[0] ^= 1;
        assert!(verify_handle(&other_id).is_err());
        let mut bad_sig = handle.clone();
        bad_sig.signature[5] ^= 1;
        assert!(verify_handle(&bad_sig).is_err());
        let mut short_sig = handle.clone();
        short_sig.signature.pop();
        assert!(verify_handle(&short_sig).is_err());
        assert!(verify_handle(&tampered).is_err());
        assert!(verify_handle(&CommitteeHandle {
            dst: b"other-dst".to_vec(),
            ..handle.clone()
        })
        .is_err());
    }

    /// A certificate the committee really made — over a batch of another
    /// size, or another set of fingerprints — verifies as what it is: a
    /// statement about something else. Since the v3 handle message the
    /// batch's contents are inside the signature, so this is a pairing
    /// failure and not a matter of trusting an echoed field.
    #[test]
    fn test_a_certificate_over_another_count_or_fold_does_not_verify() {
        let committee = StandInCommittee::new(1, 7);
        let request = SealRequest {
            attester: ATTESTER,
            ctx: [0xC7; 32],
            pool_epoch: 1,
            seal_id: seal_id(&[0xC7; 32], 1, 1),
            count: 3,
            f_fold: [0xF0; 32],
            enclave_pk: [0; 32],
            enclave_sig: [0; 64],
        };
        assert!(verify_handle(&committee.handle(&request)).is_ok());

        // The committee signed another batch; the handle reports this one's
        // count and fold beside that signature.
        for other in [
            SealRequest {
                count: 4,
                ..request.clone()
            },
            SealRequest {
                f_fold: [0xF1; 32],
                ..request.clone()
            },
        ] {
            let handle = CommitteeHandle {
                count: request.count,
                f_fold: request.f_fold,
                ..committee.handle(&other)
            };
            let err = verify_handle(&handle)
                .expect_err("a certificate for another batch certifies this one of nothing");
            assert!(matches!(err, SealError::HandleInvalid(_)), "{err}");
        }
    }

    #[test]
    fn test_a_handle_whose_key_is_not_a_g2_point_is_refused() {
        // The key travels with the handle, so a service that sends
        // something that is not a point must not reach the pairing: it is
        // rejected as an invalid handle, naming the key.
        let committee = StandInCommittee::new(1, 7);
        let handle = committee.handle(&SealRequest {
            attester: ATTESTER,
            ctx: [0xC7; 32],
            pool_epoch: 1,
            seal_id: seal_id(&[0xC7; 32], 1, 1),
            count: 3,
            f_fold: [0xF0; 32],
            enclave_pk: [0; 32],
            enclave_sig: [0; 64],
        });
        for key in [
            Vec::new(),
            vec![0u8; 10],
            vec![0xAAu8; 96],
            vec![0u8; 96],
            committee.group_key()[..95].to_vec(),
        ] {
            let err = verify_handle(&CommitteeHandle {
                group_key: key,
                ..handle.clone()
            })
            .expect_err("a key that is not a compressed G2 point verifies nothing");
            assert!(matches!(err, SealError::HandleInvalid(_)), "{err}");
        }
    }

    #[test]
    fn test_a_handle_without_a_usable_tag_is_refused() {
        // RFC 9380 forbids an empty tag and no committee publishes a
        // non-ASCII one; either would otherwise be signed into the seal.
        let committee = StandInCommittee::new(1, 7);
        let handle = committee.handle(&SealRequest {
            attester: ATTESTER,
            ctx: [0xC7; 32],
            pool_epoch: 1,
            seal_id: seal_id(&[0xC7; 32], 1, 1),
            count: 3,
            f_fold: [0xF0; 32],
            enclave_pk: [0; 32],
            enclave_sig: [0; 64],
        });
        for dst in [Vec::new(), "BDP-FS-HANDLE-Vé".as_bytes().to_vec()] {
            let err = verify_handle(&CommitteeHandle {
                dst,
                ..handle.clone()
            })
            .expect_err("a malformed tag is refused");
            assert!(matches!(err, SealError::HandleInvalid(_)), "{err}");
        }
    }

    #[test]
    fn test_a_worldwide_day_spans_from_utc_plus_14_to_utc_minus_12() {
        // 2026-09-10 exists somewhere on Earth from 2026-09-09 10:00Z (the
        // date opening in UTC+14) until 2026-09-11 12:00Z (it closing in
        // UTC−12): 50 hours.
        let (start, end) = worldwide_day_span(20_260_910).expect("a date");
        assert_eq!(start.to_rfc3339(), "2026-09-09T10:00:00+00:00");
        assert_eq!(end.to_rfc3339(), "2026-09-11T12:00:00+00:00");
        assert_eq!((end - start).num_hours(), 50);
        // Consecutive days overlap by 26 hours, which is why one instant
        // belongs to two days.
        let (next_start, _) = worldwide_day_span(20_260_911).expect("a date");
        assert!(next_start < end);
        // Leap days exist, invented dates do not.
        assert!(worldwide_day_span(20_240_229).is_some());
        for not_a_date in [
            20_331, // the genesis-relative index the service used to send
            0,
            19_691_231,  // before 1970
            20_260_931,  // September has 30 days
            20_261_301,  // no thirteenth month
            20_260_900,  // no zeroth day
            20_250_229,  // 2025 is not a leap year
            202_609_100, // not a four-digit year
            u64::MAX,
        ] {
            assert!(
                worldwide_day_span(not_a_date).is_none(),
                "{not_a_date} is not a YYYYMMDD date",
            );
        }
    }

    #[test]
    fn test_the_day_check_takes_any_day_the_batch_could_have_settled_on() {
        let settled = settled_at(); // 2026-09-10T09:00:00Z
        let now = "2026-09-11T00:00:00Z".parse::<DateTime<Utc>>().unwrap();
        // The day the batch settled on, and its neighbours whose spans still
        // cover the batch.
        for day in [20_260_910, 20_260_911, 20_260_909] {
            assert_eq!(check_worldwide_day(day, settled, now, SKEW), Ok(()));
        }
        // Not a date: refused by name, whatever the batch.
        let err = check_worldwide_day(20_331, settled, now, SKEW)
            .expect_err("20331 is an index, not a date");
        assert!(
            format!("{err}").contains("worldwide day 20331 is not a YYYYMMDD date"),
            "{err}",
        );
        // Two weeks before the earliest record settled: that span closed
        // before this batch existed.
        let err = check_worldwide_day(20_260_827, settled, now, SKEW)
            .expect_err("a fortnight before the batch");
        assert!(format!("{err}").contains("cannot date this batch"), "{err}");
        // A day whose span has not opened yet: the batch has not happened.
        let err = check_worldwide_day(20_260_913, settled, now, SKEW)
            .expect_err("a span that starts after now + skew");
        assert!(format!("{err}").contains("cannot date this batch"), "{err}");
        // The skew is the only future tolerance: a span opening one second
        // inside it is taken, one second outside it is not.
        let opens = worldwide_day_span(20_260_913).expect("a date").0;
        assert!(
            check_worldwide_day(20_260_913, settled, opens - Duration::seconds(SKEW), SKEW).is_ok()
        );
        assert!(check_worldwide_day(
            20_260_913,
            settled,
            opens - Duration::seconds(SKEW + 1),
            SKEW
        )
        .is_err());
    }

    #[test]
    fn test_an_instant_that_belongs_to_two_days_is_dated_by_either() {
        // 2026-09-10T11:00Z is 2026-09-10 in UTC−12 and already 2026-09-11
        // in UTC+14. Both days date it, and the enclave takes both.
        let settled = "2026-09-10T11:00:00Z".parse::<DateTime<Utc>>().unwrap();
        let now = "2026-09-10T12:00:00Z".parse::<DateTime<Utc>>().unwrap();
        for day in [20_260_910, 20_260_911] {
            let (start, end) = worldwide_day_span(day).expect("a date");
            assert!(start <= settled && settled < end, "{day} spans the instant");
            assert_eq!(check_worldwide_day(day, settled, now, SKEW), Ok(()));
        }
    }

    #[tokio::test]
    async fn test_a_day_that_cannot_date_the_batch_is_sealed_through_and_reported() {
        // End to end through the seal source: the committee signs the day,
        // so it is not the host's to edit, and the enclave signs it through
        // as received — a provider that delivers late must not lose its seal
        // to the enclave's own calendar. The mismatch rides on the attempt
        // for the log and the metric.
        async fn day_of(batch: &ClaimedBatch, day: u64) -> Vec<SealAttempt> {
            let mut committee = StandInCommittee::new(5, 9);
            committee.worldwide_day = day;
            CommitteeSealSource::new(Arc::new(committee), signer(), SKEW)
                .seals_for(std::slice::from_ref(batch), 4)
                .await
        }

        let batch = one_batch(); // settled 2026-09-10T09:00:00Z
                                 // Two days whose spans already opened and still cover the batch.
        for good in [20_260_910, 20_260_909] {
            let attempts = day_of(&batch, good).await;
            assert_eq!(
                attempts[0].outcome(),
                "sealed",
                "day {good} dates the batch"
            );
            assert_eq!(attempts[0].day_mismatch, None, "day {good}");
        }
        for (bad, label) in [
            (20_331, "not_a_date"),      // the genesis-relative index: not a date
            (20_260_827, "out_of_span"), // a fortnight before the batch settled
            (stand_in::today() + 10_000_000, "out_of_span"), // a decade from now
        ] {
            let attempts = day_of(&batch, bad).await;
            assert_eq!(
                attempts[0].outcome(),
                "sealed",
                "day {bad} is signed through"
            );
            let input = attempts[0].result.as_ref().unwrap();
            assert_eq!(input.worldwide_day, bad, "as the committee stated it");
            assert_eq!(
                attempts[0].day_mismatch.as_ref().map(DayMismatch::label),
                Some(label),
                "day {bad}"
            );
        }
    }

    #[test]
    fn test_the_tally_reports_the_earliest_settlement_of_the_batch() {
        let early = "2026-09-08T00:00:00Z".parse::<DateTime<Utc>>().unwrap();
        let late = "2026-09-12T00:00:00Z".parse::<DateTime<Utc>>().unwrap();
        let batches = tally_claimed(
            GBP,
            [
                claim_settled([7u8; 32], 1, 1, 0, late),
                claim_settled([7u8; 32], 2, 1, 0, early),
                claim_settled([7u8; 32], 2, 1, 0, early - Duration::days(1)),
            ],
        );
        assert_eq!(batches.len(), 1);
        assert_eq!(
            batches[0].earliest_settlement, early,
            "a re-claimed fingerprint contributes nothing, its settlement included",
        );
    }

    #[test]
    fn test_tally_sums_per_context_in_the_settlement_currency() {
        const ATTO: u64 = 1_000_000_000_000_000_000;
        let batches = tally_claimed(
            GBP,
            [
                claim([1u8; 32], 1, 10, ATTO - 1),
                claim([1u8; 32], 2, 5, 2),
                claim([2u8; 32], 3, 1, 0),
                claim([2u8; 32], 4, 1, 0),
            ],
        );
        assert_eq!(batches.len(), 2);
        let one = &batches[0];
        assert_eq!(
            (one.count, one.currency, one.units, one.atto),
            (2, GBP, 16, 1)
        );
        let two = &batches[1];
        assert_eq!((two.count, two.currency, two.units), (2, GBP, 2));
        assert_ne!(
            one.f_fold, two.f_fold,
            "the context is inside every leaf, so two batches never share a fold",
        );
    }

    #[test]
    fn test_a_record_claimed_twice_counts_folds_and_totals_once() {
        // The same fingerprint under one context is one claim to the
        // committee (`Idempotent`), so a seal that counted, folded or
        // totalled it twice would describe a batch the service does not hold.
        let twice = tally_claimed(GBP, [claim([5u8; 32], 1, 7, 0), claim([5u8; 32], 1, 7, 0)]);
        let once = tally_claimed(GBP, [claim([5u8; 32], 1, 7, 0)]);
        assert_eq!(twice.len(), 1);
        assert_eq!(twice[0].count, 1);
        assert_eq!(twice[0].units, 7);
        assert_eq!(twice[0], once[0]);

        // Two records that really are two still count and fold as two.
        let two = tally_claimed(GBP, [claim([5u8; 32], 1, 7, 0), claim([5u8; 32], 2, 7, 0)]);
        assert_eq!((two[0].count, two[0].units), (2, 14));
        assert_ne!(two[0].f_fold, once[0].f_fold);
    }

    #[test]
    fn test_the_tally_folds_what_the_service_folds() {
        // The fold a batch declares is the fold of its own won fingerprints
        // under its own context — the value the committee recomputes from its
        // pool. Checked against the module that owns the layout so the tally
        // cannot quietly fold something else (a different order, the amounts,
        // no context).
        let ctx = [0xC7u8; 32];
        let batches = tally_claimed(GBP, [claim(ctx, 0x22, 1, 0), claim(ctx, 0x11, 2, 0)]);
        let mut expected = crate::fold::FoldAccumulator::new();
        expected.add(&[0x11; 32], &ctx);
        expected.add(&[0x22; 32], &ctx);
        assert_eq!(batches[0].f_fold, expected.root_bytes());
    }

    #[tokio::test]
    async fn test_tally_refuses_to_wrap_or_accept_malformed_amounts() {
        const ATTO: u64 = 1_000_000_000_000_000_000;
        let over = tally_claimed(
            GBP,
            [claim([3u8; 32], 1, u64::MAX, 0), claim([3u8; 32], 2, 1, 0)],
        );
        assert!(over[0].invalid.as_deref().unwrap().contains("exceeds"));
        let bad_atto = tally_claimed(GBP, [claim([4u8; 32], 1, 1, ATTO)]);
        assert!(bad_atto[0].invalid.as_deref().unwrap().contains("10^18"));
        // A bad batch is reported as such by the seal source, not sealed.
        let committee = Arc::new(StandInCommittee::new(3, 9));
        let source = CommitteeSealSource::new(committee, signer(), SKEW);
        let attempts = source.seals_for(&over, 1).await;
        assert!(matches!(
            attempts[0].result,
            Err(SealError::InvalidAmount(_))
        ));
        assert_eq!(attempts[0].outcome(), "invalid_amount");
    }

    #[tokio::test]
    async fn test_seal_source_verifies_then_hands_over_the_facts() {
        let committee = Arc::new(StandInCommittee::new(3, 9));
        let source =
            CommitteeSealSource::new(Arc::<StandInCommittee>::clone(&committee), signer(), SKEW);
        let claimed = tally_claimed(
            GBP,
            [
                claim([0xC7; 32], 1, 42, 0),
                claim([0xC8; 32], 2, 1, 0),
                claim([0xC8; 32], 3, 1, 0),
            ],
        );
        let attempts = source.seals_for(&claimed, 4).await;
        // One seal per context, each in the settlement currency.
        assert_eq!(attempts.len(), 2);
        let seals: Vec<&SealInput> = attempts
            .iter()
            .filter_map(|a| a.result.as_ref().ok())
            .collect();
        assert_eq!(seals.len(), 2);
        assert!(attempts.iter().all(|a| a.outcome() == "sealed"));
        let s = seals[0];
        assert_eq!(s.context, [0xC7; 32]);
        assert_eq!(s.seal_id, seal_id(&[0xC7; 32], POOL, 4).to_vec());
        assert_eq!(s.fs_epoch, 9);
        assert_eq!(
            (s.fs_group_key.clone(), s.handle_dst.clone()),
            (committee.group_key(), STAND_IN_HANDLE_DST.to_vec()),
            "the seal discloses the key and tag the handle was verified under",
        );
        assert_eq!(
            (s.currency, s.units, s.atto, s.worldwide_day),
            (826, 42, 0, committee.worldwide_day)
        );
        assert_eq!(
            s.epoch_entry,
            Some(committee.epoch_entry().signed()),
            "the seal carries the entry that names the key it was verified under",
        );

        let sealed =
            |attempts: Vec<SealAttempt>| attempts.iter().filter(|a| a.result.is_ok()).count();
        // A committee whose signature does not match the key it delivered
        // seals nothing.
        let liar = Arc::new(SignsUnderAnotherKey {
            committee: StandInCommittee::new(3, 9),
            other: StandInCommittee::new(4, 9),
        });
        let source = CommitteeSealSource::new(liar, signer(), SKEW);
        let attempts = source.seals_for(&claimed, 4).await;
        assert!(attempts.iter().any(|a| a.outcome() == "handle_invalid"));
        assert_eq!(sealed(attempts), 0);
    }

    /// A committee that signs and names one key but delivers another
    /// epoch's entry beside it, or an entry whose digest does not match
    /// its bytes.
    struct DeliversAnotherEntry {
        committee: StandInCommittee,
        entry: Option<EpochEntry>,
    }

    impl CommitteeSealer for DeliversAnotherEntry {
        fn seal<'a>(
            &'a self,
            request: &'a SealRequest,
        ) -> Pin<Box<dyn Future<Output = Result<CommitteeHandle, SealError>> + Send + 'a>> {
            let handle = CommitteeHandle {
                epoch_entry: self.entry.clone(),
                ..self.committee.handle(request)
            };
            Box::pin(async move { Ok(handle) })
        }
    }

    #[tokio::test]
    async fn test_an_entry_that_does_not_certify_the_handles_key_refuses_the_seal() {
        let claimed = tally_claimed(GBP, [claim([0xC7; 32], 1, 42, 0)]);
        let seal_with = |entry: Option<EpochEntry>| async {
            let sealer = Arc::new(DeliversAnotherEntry {
                committee: StandInCommittee::new(3, 9),
                entry,
            });
            CommitteeSealSource::new(sealer, signer(), SKEW)
                .seals_for(&claimed, 4)
                .await
                .pop()
                .expect("one attempt")
        };

        // Another committee's entry: consistent, but for another key.
        let other = StandInCommittee::new(4, 9).epoch_entry();
        let attempt = seal_with(Some(other)).await;
        assert_eq!(attempt.outcome(), "epoch_entry_invalid");
        assert!(matches!(
            attempt.result,
            Err(SealError::EpochEntryInvalid(EpochEntryError::KeyMismatch))
        ));

        // The right key, wrong digest.
        let mut tampered = StandInCommittee::new(3, 9).epoch_entry();
        tampered.digest[0] ^= 1;
        let attempt = seal_with(Some(tampered)).await;
        assert!(matches!(
            attempt.result,
            Err(SealError::EpochEntryInvalid(EpochEntryError::Digest))
        ));

        // An entry for another epoch than the certificate's.
        let attempt = seal_with(Some(StandInCommittee::new(3, 10).epoch_entry())).await;
        assert!(matches!(
            attempt.result,
            Err(SealError::EpochEntryInvalid(EpochEntryError::Epoch { .. }))
        ));

        // The right key and epoch, another tag: the handle verified under
        // one tag and the entry names another, so a verifier reading the
        // entry back off the registry could not re-check this seal.
        let mut committee = StandInCommittee::new(3, 9);
        committee.dst = b"BDP-FS-HANDLE-V2-BLS12381G1_XMD:SHA-256_SSWU_RO_".to_vec();
        let attempt = seal_with(Some(committee.epoch_entry())).await;
        assert!(matches!(
            attempt.result,
            Err(SealError::EpochEntryInvalid(EpochEntryError::TagMismatch))
        ));

        // No entry at all is an answer: sealed, and the seal carries none.
        let attempt = seal_with(None).await;
        let input = attempt.result.expect("sealed");
        assert_eq!(input.epoch_entry, None);
    }

    #[tokio::test]
    async fn test_handle_for_another_request_is_rejected() {
        let batch = one_batch();
        for swap in [
            Swap::Attester,
            Swap::Ctx,
            Swap::SealId,
            Swap::Count,
            Swap::Fold,
        ] {
            let committee = StandInCommittee::new(5, 9);
            let sealer = Arc::new(SealsAnotherRequest { committee, swap });
            let source = CommitteeSealSource::new(sealer, signer(), SKEW);
            // The handle is validly signed — for something else.
            assert!(
                matches!(
                    source.seal_one(&batch, 4).await,
                    Err(SealError::HandleInvalid(_))
                ),
                "a handle over another request must not seal this one"
            );
            let attempts = source.seals_for(std::slice::from_ref(&batch), 4).await;
            assert_eq!(attempts.len(), 1);
            assert_eq!(attempts[0].outcome(), "handle_invalid");
            assert!(attempts[0].result.is_err());
        }
    }

    #[tokio::test]
    async fn test_a_committee_that_refuses_is_a_committee_error() {
        let source = CommitteeSealSource::new(Arc::new(RefusingCommittee), signer(), SKEW);
        let batch = one_batch();
        assert!(matches!(
            source.seal_one(&batch, 4).await,
            Err(SealError::Committee(_))
        ));
        let attempts = source.seals_for(std::slice::from_ref(&batch), 4).await;
        assert_eq!(attempts.len(), 1);
        assert_eq!(attempts[0].outcome(), "committee_error");
        assert!(
            !attempts[0].result.as_ref().unwrap_err().is_retryable(),
            "a refusal is final: no later sync seals this batch"
        );
    }

    /// A sealer that records what it was asked and certifies it.
    struct Recording {
        committee: StandInCommittee,
        asked: std::sync::Mutex<Vec<SealRequest>>,
    }

    impl CommitteeSealer for Recording {
        fn seal<'a>(
            &'a self,
            request: &'a SealRequest,
        ) -> Pin<Box<dyn Future<Output = Result<CommitteeHandle, SealError>> + Send + 'a>> {
            self.asked.lock().unwrap().push(request.clone());
            Box::pin(async move { Ok(self.committee.handle(request)) })
        }
    }

    /// The proposal carries the enclave's signature over exactly the fields
    /// it proposes, under the key it names: what the service verifies.
    #[tokio::test]
    async fn test_a_proposal_is_signed_by_the_enclave() {
        use ed25519_dalek::{Signature, VerifyingKey};

        let sealer = Arc::new(Recording {
            committee: StandInCommittee::new(5, 9),
            asked: std::sync::Mutex::new(Vec::new()),
        });
        let signer = signer();
        let source = CommitteeSealSource::new(
            Arc::<Recording>::clone(&sealer) as Arc<dyn CommitteeSealer>,
            signer.clone(),
            SKEW,
        );
        let attempts = source.seals_for(&[one_batch()], 4).await;
        assert_eq!(attempts[0].outcome(), "sealed");

        let asked = sealer.asked.lock().unwrap();
        let request = &asked[0];
        assert_eq!(request.attester, signer.attester());
        assert_eq!(request.enclave_pk, signer.enclave_pk());
        VerifyingKey::from_bytes(&request.enclave_pk)
            .unwrap()
            .verify_strict(
                &request.fields().signing_message(),
                &Signature::from_bytes(&request.enclave_sig),
            )
            .expect("the service verifies this signature");
    }

    /// Unregistered, nothing is proposed and the sync fails retryably: the
    /// service would refuse the proposal, and a refused pool is never sealed.
    #[tokio::test]
    async fn test_an_unregistered_deployment_proposes_nothing() {
        let sealer = Arc::new(Recording {
            committee: StandInCommittee::new(5, 9),
            asked: std::sync::Mutex::new(Vec::new()),
        });
        let source = CommitteeSealSource::new(
            Arc::<Recording>::clone(&sealer) as Arc<dyn CommitteeSealer>,
            RequestSigner::new(
                Arc::new(crate::request_signer::test_util::StandInEnclave::new(
                    [0x21; 32],
                )),
                crate::registration::RegistrationSlot::empty(),
                ATTESTER,
            ),
            SKEW,
        );
        let attempts = source.seals_for(&[one_batch()], 4).await;
        assert_eq!(attempts[0].outcome(), "unavailable");
        assert!(attempts[0].result.as_ref().unwrap_err().is_retryable());
        assert!(sealer.asked.lock().unwrap().is_empty(), "nothing was sent");
    }

    #[tokio::test]
    async fn test_a_committee_that_cannot_answer_is_retryable() {
        let source = CommitteeSealSource::new(Arc::new(UnavailableCommittee), signer(), SKEW);
        let batch = one_batch();
        let attempts = source.seals_for(std::slice::from_ref(&batch), 4).await;
        assert_eq!(attempts.len(), 1);
        assert_eq!(attempts[0].outcome(), "unavailable");
        assert_eq!(attempts[0].pool_epoch, batch.pool_epoch);
        assert!(attempts[0].result.as_ref().unwrap_err().is_retryable());
    }

    #[test]
    fn test_only_an_unavailable_committee_is_retryable() {
        assert!(SealError::Unavailable("timed out".into()).is_retryable());
        for permanent in [
            SealError::Committee("seal conflict".into()),
            SealError::HandleInvalid("pairing".into()),
            SealError::InvalidAmount("overflow".into()),
            SealError::EpochEntryInvalid(EpochEntryError::Digest),
        ] {
            assert!(!permanent.is_retryable(), "{permanent}");
        }
    }

    #[test]
    fn test_handle_signature_negatives() {
        use ark_serialize::CanonicalSerialize;

        let committee = StandInCommittee::new(7, 9);
        let request = SealRequest {
            attester: ATTESTER,
            ctx: [0xC7; 32],
            pool_epoch: 1,
            seal_id: seal_id(&[0xC7; 32], 1, 1),
            count: 1,
            f_fold: [0xF0; 32],
            enclave_pk: [0; 32],
            enclave_sig: [0; 64],
        };
        let handle = committee.handle(&request);
        assert!(verify_handle(&handle).is_ok());

        // The identity element: `e(1, G2) == e(H(m), pk)` never holds for a
        // real message, but a verifier that skipped the check would accept
        // it under a group key that is also the identity.
        let mut identity = Vec::new();
        G1Affine::zero()
            .serialize_compressed(&mut identity)
            .expect("the identity serializes");
        let zero_sig = CommitteeHandle {
            signature: identity,
            ..handle.clone()
        };
        assert!(matches!(
            verify_handle(&zero_sig),
            Err(SealError::HandleInvalid(_))
        ));

        // x = 1 is not the x coordinate of any G1 point (5 is a quadratic
        // non-residue mod q), so this is a well-formed field element that
        // decodes to nothing.
        let mut off_curve = vec![0u8; 48];
        off_curve[0] = 1;
        assert!(matches!(
            verify_handle(&CommitteeHandle {
                signature: off_curve,
                ..handle.clone()
            }),
            Err(SealError::HandleInvalid(_))
        ));

        // A truncated encoding, and one byte flipped in a valid signature.
        let mut truncated = handle.signature.clone();
        truncated.pop();
        assert!(verify_handle(&CommitteeHandle {
            signature: truncated,
            ..handle.clone()
        })
        .is_err());
        let mut flipped = handle.signature.clone();
        flipped[10] ^= 0x01;
        assert!(verify_handle(&CommitteeHandle {
            signature: flipped,
            ..handle
        })
        .is_err());
    }
}
