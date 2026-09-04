//! The enclave side of a batch seal (RFC-0015 stage 2).
//!
//! A sealed batch needs three things the enclave establishes before it
//! signs `settle_sig`: the deduplication committee's **handle** over the
//! batch, verified here against the committee key for the handle's epoch;
//! the **certified total**, the sum of the records this sync claimed, in one
//! currency; and a **seal id** distinct per attempt. The id is not a
//! secret — it is derived from the context and the account's commitment
//! sequence, both of which whoever holds the stream can compute — what
//! binds it is the committee's signature over it and the enclave's over the
//! seal. The committee key set is pinned in the runtime manifest
//! ([`CommitteeKeys::pin`]); a verifier's registry names the committee and
//! recomputes the same pin (RFC-0015), so a verifier of any stream sees
//! which committee this deployment seals against, and the key used is bound
//! into `settle_sig` as well.
//!
//! The committee's two-step seal is not served yet; [`NotServedYet`] is the
//! production sealer until it is, and [`CommitteeSealSource`] is what will
//! consume it. The handle format is what this crate will accept:
//!
//! ```text
//! handle_message = "bdp-fs-handle-v2" ‖ attester(20) ‖ ctx(32) ‖ lp(seal_id)
//!                                     ‖ u32le(fs_epoch) ‖ u64le(worldwide_day)
//! lp(x)            = u32le(len x) ‖ x
//! handle.signature = BLS12-381 threshold signature over handle_message (G1, 48 bytes compressed)
//! group_key        = the committee's public key for handle.fs_epoch (G2, 96 bytes compressed)
//! verify:  e(signature, G2) == e(H2C(handle_message), group_key),  H2C per RFC 9380 with `dst`
//! ```
//!
//! The epoch and the day are in the message (v2, RFC-0015) so the enclave
//! certifies a day the committee stated rather than one the host put in
//! the response, and so a handle cannot be replayed under another epoch's
//! key.

use std::collections::BTreeMap;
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
use sha2::{Digest, Sha256};
use tracing::{info, warn};

use crate::prover::{SealInput, SealSource};

/// Domain of the handle message.
pub const HANDLE_DOMAIN: &[u8] = b"bdp-fs-handle-v2";
/// Default hash-to-curve domain separation tag for handle signatures; pinned
/// with the committee's implementation.
pub const DEFAULT_HANDLE_DST: &[u8] = b"BDP-FS-HANDLE-V1-BLS12381G1_XMD:SHA-256_SSWU_RO_";
/// Domain of the seal id derivation.
const SEAL_ID_DOMAIN: &[u8] = b"bdp-seal-id-v1";
/// Domain of the manifest pin over the committee key set.
const COMMITTEE_PIN_DOMAIN: &[u8] = b"bdp-fs-committee-v1";

/// Why a batch was not sealed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SealError {
    /// The committee has no key for the handle's epoch in this deployment.
    UnknownEpoch(u32),
    /// The handle's signature does not verify under the committee key.
    HandleInvalid(String),
    /// The committee could not be reached or refused.
    Committee(String),
    /// The committee this deployment is configured with is not usable: a
    /// boot-time refusal (AR-2), never the outcome of a seal attempt.
    Config(String),
    /// The batch spans currencies; no total until they are converted.
    MixedCurrencies,
    /// A record's amount is malformed (`atto` not below 10^18) or the
    /// batch total does not fit a u64; the enclave signs no total it did
    /// not compute exactly.
    InvalidAmount(String),
}

impl fmt::Display for SealError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::UnknownEpoch(e) => write!(f, "no committee key for epoch {e}"),
            Self::HandleInvalid(why) => write!(f, "committee handle does not verify: {why}"),
            Self::Committee(why) => write!(f, "committee: {why}"),
            Self::Config(why) => write!(f, "committee configuration: {why}"),
            Self::MixedCurrencies => f.write_str("claimed records span currencies; no total"),
            Self::InvalidAmount(why) => write!(f, "amount: {why}"),
        }
    }
}

impl std::error::Error for SealError {}

/// `SHA-256("bdp-seal-id-v1" ‖ ctx ‖ u64le(sequence))`: distinct per attempt
/// of a batch.
///
/// Both inputs are known outside the enclave — the context is rederivable
/// and `sequence` is on the wire in the commitment — so the id is not a
/// secret. What binds it is the committee's signature over it and the
/// enclave's over the seal.
pub fn seal_id(ctx: &[u8; 32], sequence: u64) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(SEAL_ID_DOMAIN);
    h.update(ctx);
    h.update(sequence.to_le_bytes());
    h.finalize().into()
}

/// The bytes the committee signs for a handle.
pub fn handle_message(
    attester: &[u8; 20],
    ctx: &[u8; 32],
    seal_id: &[u8],
    fs_epoch: u32,
    worldwide_day: u64,
) -> Vec<u8> {
    let mut out = Vec::with_capacity(HANDLE_DOMAIN.len() + 20 + 32 + 4 + seal_id.len() + 12);
    out.extend_from_slice(HANDLE_DOMAIN);
    out.extend_from_slice(attester);
    out.extend_from_slice(ctx);
    out.extend_from_slice(
        &u32::try_from(seal_id.len())
            .expect("length fits")
            .to_le_bytes(),
    );
    out.extend_from_slice(seal_id);
    // The committee signs the epoch it verified the batch in and the day it
    // dated the batch to: the enclave then certifies a day the committee
    // stated, not one an untrusted host put in the response (stack review).
    out.extend_from_slice(&fs_epoch.to_le_bytes());
    out.extend_from_slice(&worldwide_day.to_le_bytes());
    out
}

/// The committee's answer to a seal proposal.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CommitteeHandle {
    pub attester: [u8; 20],
    pub ctx: [u8; 32],
    pub seal_id: Vec<u8>,
    /// The committee signing epoch that produced `signature`.
    pub fs_epoch: u32,
    /// BLS12-381 G1, compressed.
    pub signature: Vec<u8>,
    /// The settlement day the committee dated the batch to.
    pub worldwide_day: u64,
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

/// Verify a committee handle against `group_key` (G2, compressed).
///
/// `deserialize_compressed` is what makes the rest sound: it rejects bytes
/// that are not on the curve and points outside the prime-order subgroup,
/// so the only degenerate point that can reach the pairing is the identity
/// — which is why refusing it here is enough. Do not reach for
/// `deserialize_compressed_unchecked`: it drops both checks, and a
/// small-subgroup key or an off-curve signature would then be handed
/// straight to the pairing.
pub fn verify_handle(
    handle: &CommitteeHandle,
    group_key: &[u8],
    dst: &[u8],
) -> Result<(), SealError> {
    let pk = decode_group_key(group_key).map_err(SealError::HandleInvalid)?;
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
        handle.fs_epoch,
        handle.worldwide_day,
    );
    let h = hash_to_g1(&msg, dst)?;
    // e(sig, G2) == e(H(msg), pk)
    let lhs = Bls12_381::pairing(sig, G2Affine::generator());
    let rhs = Bls12_381::pairing(h, pk);
    if lhs == rhs {
        Ok(())
    } else {
        Err(SealError::HandleInvalid(
            "pairing check failed: not this committee's signature over this handle".into(),
        ))
    }
}

/// A committee public key: exactly 96 bytes, a valid compressed G2 point in
/// the prime-order subgroup, not the identity.
fn decode_group_key(bytes: &[u8]) -> Result<G2Affine, String> {
    if bytes.len() != 96 {
        return Err(format!(
            "group key is {} bytes, a compressed G2 point is 96",
            bytes.len()
        ));
    }
    let pk = G2Affine::deserialize_compressed(bytes).map_err(|e| format!("group key: {e}"))?;
    if pk.is_zero() {
        return Err("group key is the identity element".into());
    }
    Ok(pk)
}

/// The deduplication committee a deployment seals against: its identity,
/// its public key per signing epoch, and the hash-to-curve tag. Pinned in
/// the runtime manifest through [`CommitteeKeys::pin`].
#[derive(Clone, PartialEq, Eq)]
pub struct CommitteeKeys {
    pub id: String,
    /// G2 compressed keys by epoch.
    pub group_keys: BTreeMap<u32, Vec<u8>>,
    pub dst: Vec<u8>,
}

impl fmt::Debug for CommitteeKeys {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CommitteeKeys")
            .field("id", &self.id)
            .field("epochs", &self.group_keys.keys().collect::<Vec<_>>())
            .finish()
    }
}

impl CommitteeKeys {
    /// The committee a deployment seals against; `dst` defaults to
    /// [`DEFAULT_HANDLE_DST`] and must otherwise be the committee's
    /// published tag byte for byte, since it is what the handle signature
    /// is verified under and what the manifest pins.
    ///
    /// Validates every key at construction (AR-2): a mistyped key would
    /// otherwise be pinned into the manifest, disclosed and registered, and
    /// found wanting only at the first seal.
    ///
    /// # Errors
    ///
    /// [`SealError::Config`] when `dst` is empty (RFC 9380 forbids an
    /// empty domain separation tag) or is not ASCII (no published tag is).
    /// Validated here rather than at the first seal, so a mistyped tag
    /// fails the boot that would otherwise pin it into the manifest (AR-2);
    /// the variant says so, since no seal attempt can produce it.
    pub fn new(
        id: impl Into<String>,
        group_keys: BTreeMap<u32, Vec<u8>>,
        dst: Option<Vec<u8>>,
    ) -> Result<Self, SealError> {
        if group_keys.is_empty() {
            return Err(SealError::HandleInvalid(
                "a committee needs at least one signing-epoch key".into(),
            ));
        }
        for (epoch, key) in &group_keys {
            let _ = decode_group_key(key)
                .map_err(|e| SealError::HandleInvalid(format!("epoch {epoch}: {e}")))?;
        }
        let dst = dst.unwrap_or_else(|| DEFAULT_HANDLE_DST.to_vec());
        if dst.is_empty() {
            return Err(SealError::Config(
                "handle DST is empty; RFC 9380 forbids an empty domain separation tag".into(),
            ));
        }
        if !dst.is_ascii() {
            return Err(SealError::Config(
                "handle DST is not ASCII; it cannot be the committee's published tag".into(),
            ));
        }
        Ok(Self {
            id: id.into(),
            group_keys,
            dst,
        })
    }

    pub fn group_key(&self, epoch: u32) -> Option<&[u8]> {
        self.group_keys.get(&epoch).map(Vec::as_slice)
    }

    /// `SHA-256("bdp-fs-committee-v1" ‖ lp(id) ‖ lp(dst) ‖ [u32le(epoch) ‖ lp(key)]*)`:
    /// the runtime manifest's `fs_committee`. Any change to the committee a
    /// deployment trusts changes `rm_digest`, hence the registration.
    pub fn pin(&self) -> [u8; 32] {
        let mut h = Sha256::new();
        h.update(COMMITTEE_PIN_DOMAIN);
        let lp = |h: &mut Sha256, bytes: &[u8]| {
            h.update(
                u32::try_from(bytes.len())
                    .expect("length fits")
                    .to_le_bytes(),
            );
            h.update(bytes);
        };
        lp(&mut h, self.id.as_bytes());
        lp(&mut h, &self.dst);
        for (epoch, key) in &self.group_keys {
            h.update(epoch.to_le_bytes());
            lp(&mut h, key);
        }
        h.finalize().into()
    }
}

/// What the enclave asks the committee to seal.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SealRequest {
    pub attester: [u8; 20],
    pub ctx: [u8; 32],
    pub seal_id: [u8; 32],
    /// Records this sync claimed under `ctx`.
    pub count: u64,
}

/// The committee's two-step seal, as the enclave consumes it.
///
/// # Implementation Contract
///
/// `Ok(None)` means the committee does not seal this batch (or does not
/// serve seals yet); the sync completes without a certificate. The
/// implementation **bounds the call itself** — a deadline and a retry
/// budget — because it runs inside the sync's RFC-0012 lease: a call that
/// does not return holds the account's lease until it expires, and no other
/// instance can sync that account meanwhile.
pub trait CommitteeSealer: Send + Sync {
    /// Ask the committee to seal `request`; see the contract above.
    fn seal<'a>(
        &'a self,
        request: &'a SealRequest,
    ) -> Pin<Box<dyn Future<Output = Result<Option<CommitteeHandle>, SealError>> + Send + 'a>>;
}

/// The production sealer until the committee serves its two-step seal:
/// holds the organisation's attester address (the identity whose key will
/// sign proposals), seals nothing, and says so once.
pub struct NotServedYet {
    attester: [u8; 20],
    logged: std::sync::atomic::AtomicBool,
}

impl NotServedYet {
    pub fn new(attester: [u8; 20]) -> Self {
        Self {
            attester,
            logged: std::sync::atomic::AtomicBool::new(false),
        }
    }
}

impl CommitteeSealer for NotServedYet {
    fn seal<'a>(
        &'a self,
        request: &'a SealRequest,
    ) -> Pin<Box<dyn Future<Output = Result<Option<CommitteeHandle>, SealError>> + Send + 'a>> {
        Box::pin(async move {
            if request.attester != self.attester {
                return Err(SealError::Committee(
                    "request is for another attester".into(),
                ));
            }
            if !self.logged.swap(true, std::sync::atomic::Ordering::Relaxed) {
                info!(
                    "the deduplication committee does not serve seals yet: syncs complete \
                     without a settlement certificate"
                );
            }
            Ok(None)
        })
    }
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
    /// How many records this sync claimed under `ctx`.
    pub count: u64,
    /// ISO 4217 numeric code, or `None` when the records span currencies.
    pub currency: Option<u16>,
    /// Whole units of the batch total.
    pub units: u64,
    /// The total's fraction, in units of 10^-18.
    pub atto: u64,
    /// Why the batch cannot be totalled exactly (a malformed amount, an
    /// overflow); such a batch is never sealed.
    pub invalid: Option<String>,
}

/// [`SealSource`] over the committee: derives the seal id, proposes, verifies
/// the handle against the pinned committee key for its epoch, and hands the
/// prover the facts to sign.
pub struct CommitteeSealSource {
    keys: Arc<CommitteeKeys>,
    sealer: Arc<dyn CommitteeSealer>,
    attester: [u8; 20],
}

impl CommitteeSealSource {
    pub fn new(
        keys: Arc<CommitteeKeys>,
        sealer: Arc<dyn CommitteeSealer>,
        attester: [u8; 20],
    ) -> Self {
        Self {
            keys,
            sealer,
            attester,
        }
    }

    async fn seal_one(
        &self,
        batch: &ClaimedBatch,
        sequence: u64,
    ) -> Result<Option<SealInput>, SealError> {
        // The enclave certifies a total only over records whose amounts it
        // could add exactly.
        if let Some(reason) = &batch.invalid {
            return Err(SealError::InvalidAmount(reason.clone()));
        }
        let Some(currency) = batch.currency else {
            return Err(SealError::MixedCurrencies);
        };
        let id = seal_id(&batch.ctx, sequence);
        let request = SealRequest {
            attester: self.attester,
            ctx: batch.ctx,
            seal_id: id,
            count: batch.count,
        };
        let Some(handle) = self.sealer.seal(&request).await? else {
            return Ok(None);
        };
        if handle.ctx != batch.ctx || handle.seal_id != id || handle.attester != self.attester {
            return Err(SealError::HandleInvalid(
                "handle is for another attester, context or attempt".into(),
            ));
        }
        let group_key = self
            .keys
            .group_key(handle.fs_epoch)
            .ok_or(SealError::UnknownEpoch(handle.fs_epoch))?;
        verify_handle(&handle, group_key, &self.keys.dst)?;
        Ok(Some(SealInput {
            context: batch.ctx,
            seal_id: id.to_vec(),
            fs_epoch: handle.fs_epoch,
            fs_group_key: group_key.to_vec(),
            currency,
            units: batch.units,
            atto: batch.atto,
            worldwide_day: handle.worldwide_day,
        }))
    }
}

impl SealSource for CommitteeSealSource {
    fn seals_for<'a>(
        &'a self,
        claimed: &'a [ClaimedBatch],
        sequence: u64,
    ) -> Pin<Box<dyn Future<Output = Vec<SealAttempt>> + Send + 'a>> {
        Box::pin(async move {
            let mut out = Vec::with_capacity(claimed.len());
            for batch in claimed {
                let result = self.seal_one(batch, sequence).await;
                if let Err(e) = &result {
                    warn!(
                        ctx = %hex_short(&batch.ctx),
                        count = batch.count,
                        error = %e,
                        "batch not sealed"
                    );
                }
                out.push(SealAttempt {
                    ctx: batch.ctx,
                    result,
                });
            }
            out
        })
    }
}

/// One claimed batch's seal outcome: the facts to sign, nothing (the
/// committee does not seal it, or does not serve seals yet), or why not.
pub struct SealAttempt {
    pub ctx: [u8; 32],
    pub result: Result<Option<SealInput>, SealError>,
}

impl SealAttempt {
    /// A label for the `prover_seals` metric.
    pub fn outcome(&self) -> &'static str {
        match &self.result {
            Ok(Some(_)) => "sealed",
            Ok(None) => "not_served",
            Err(SealError::MixedCurrencies) => "mixed_currencies",
            Err(SealError::InvalidAmount(_)) => "invalid_amount",
            Err(SealError::HandleInvalid(_)) => "handle_invalid",
            Err(SealError::UnknownEpoch(_)) => "unknown_epoch",
            Err(SealError::Committee(_)) => "committee_error",
            Err(SealError::Config(_)) => "config_error",
        }
    }
}

fn hex_short(bytes: &[u8]) -> String {
    bytes.iter().take(8).map(|b| format!("{b:02x}")).collect()
}

/// Tally claimed records into one [`ClaimedBatch`] per context.
pub fn tally_claimed(
    records: impl IntoIterator<Item = ([u8; 32], u16, u64, u64)>,
) -> Vec<ClaimedBatch> {
    const ATTO: u64 = 1_000_000_000_000_000_000;
    let mut by_ctx: BTreeMap<[u8; 32], ClaimedBatch> = BTreeMap::new();
    for (ctx, currency, units, atto) in records {
        let entry = by_ctx.entry(ctx).or_insert(ClaimedBatch {
            ctx,
            count: 0,
            currency: Some(currency),
            units: 0,
            atto: 0,
            invalid: None,
        });
        entry.count += 1;
        if entry.currency != Some(currency) {
            entry.currency = None;
        }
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
    by_ctx.into_values().collect()
}

/// A stand-in committee for tests: one BLS12-381 key signs every handle.
#[cfg(any(test, feature = "test-util"))]
pub mod stand_in {
    use super::*;
    use ark_ec::CurveGroup;
    use ark_ff::{PrimeField, UniformRand};
    use ark_serialize::CanonicalSerialize;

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
                worldwide_day: 20_331,
                dst: DEFAULT_HANDLE_DST.to_vec(),
            }
        }

        pub fn random(epoch: u32) -> Self {
            Self {
                sk: ark_bls12_381::Fr::rand(&mut ark_std::rand::rngs::OsRng),
                epoch,
                worldwide_day: 20_331,
                dst: DEFAULT_HANDLE_DST.to_vec(),
            }
        }

        /// The committee's public key, G2 compressed.
        pub fn group_key(&self) -> Vec<u8> {
            let pk = (G2Affine::generator() * self.sk).into_affine();
            let mut out = Vec::new();
            pk.serialize_compressed(&mut out).unwrap();
            out
        }

        pub fn keys(&self) -> CommitteeKeys {
            CommitteeKeys::new(
                "stand-in",
                [(self.epoch, self.group_key())].into_iter().collect(),
                Some(self.dst.clone()),
            )
            .expect("the stand-in committee's DST is the default one")
        }

        pub fn sign(&self, msg: &[u8]) -> Vec<u8> {
            let h = hash_to_g1(msg, &self.dst).unwrap();
            let sig = (h * self.sk).into_affine();
            let mut out = Vec::new();
            sig.serialize_compressed(&mut out).unwrap();
            out
        }

        pub fn handle(&self, request: &SealRequest) -> CommitteeHandle {
            CommitteeHandle {
                attester: request.attester,
                ctx: request.ctx,
                seal_id: request.seal_id.to_vec(),
                fs_epoch: self.epoch,
                signature: self.sign(&handle_message(
                    &request.attester,
                    &request.ctx,
                    &request.seal_id,
                    self.epoch,
                    self.worldwide_day,
                )),
                worldwide_day: self.worldwide_day,
            }
        }
    }

    impl CommitteeSealer for StandInCommittee {
        fn seal<'a>(
            &'a self,
            request: &'a SealRequest,
        ) -> Pin<Box<dyn Future<Output = Result<Option<CommitteeHandle>, SealError>> + Send + 'a>>
        {
            Box::pin(async move { Ok(Some(self.handle(request))) })
        }
    }
}

#[cfg(test)]
mod tests {
    use super::stand_in::StandInCommittee;
    use super::*;

    const ATTESTER: [u8; 20] = [0xA7; 20];

    /// What a sealer misreports about the request it was given.
    enum Swap {
        Attester,
        Ctx,
        SealId,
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
        ) -> Pin<Box<dyn Future<Output = Result<Option<CommitteeHandle>, SealError>> + Send + 'a>>
        {
            let mut other = request.clone();
            match self.swap {
                Swap::Attester => other.attester = [0xB0; 20],
                Swap::Ctx => other.ctx[0] ^= 0xFF,
                Swap::SealId => other.seal_id = seal_id(&other.ctx, u64::MAX),
            }
            Box::pin(async move { Ok(Some(self.committee.handle(&other))) })
        }
    }

    /// A committee that cannot be reached.
    struct RefusingCommittee;

    impl CommitteeSealer for RefusingCommittee {
        fn seal<'a>(
            &'a self,
            _request: &'a SealRequest,
        ) -> Pin<Box<dyn Future<Output = Result<Option<CommitteeHandle>, SealError>> + Send + 'a>>
        {
            Box::pin(async { Err(SealError::Committee("connection refused".into())) })
        }
    }

    fn one_batch() -> ClaimedBatch {
        ClaimedBatch {
            ctx: [0xC7; 32],
            count: 1,
            currency: Some(826),
            units: 42,
            atto: 0,
            invalid: None,
        }
    }

    #[test]
    fn test_seal_id_and_handle_message_are_pinned() {
        let ctx = [0xC7; 32];
        let id = seal_id(&ctx, 5);
        let mut h = Sha256::new();
        h.update(b"bdp-seal-id-v1");
        h.update(ctx);
        h.update(5u64.to_le_bytes());
        assert_eq!(id, <[u8; 32]>::from(h.finalize()));
        assert_ne!(id, seal_id(&ctx, 6));
        let msg = handle_message(&ATTESTER, &ctx, &id, 9, 20_331);
        assert_eq!(&msg[..16], b"bdp-fs-handle-v2");
        assert_eq!(&msg[16..36], &ATTESTER);
        assert_eq!(&msg[36..68], &ctx);
        assert_eq!(&msg[68..72], &32u32.to_le_bytes());
        assert_eq!(&msg[72..104], &id);
        assert_eq!(&msg[104..108], &9u32.to_le_bytes());
        assert_eq!(&msg[108..], &20_331u64.to_le_bytes());
    }

    #[test]
    fn test_handle_verifies_under_its_committee_only() {
        let committee = StandInCommittee::new(1, 7);
        let other = StandInCommittee::new(2, 7);
        let request = SealRequest {
            attester: ATTESTER,
            ctx: [0xC7; 32],
            seal_id: seal_id(&[0xC7; 32], 1),
            count: 3,
        };
        let handle = committee.handle(&request);
        assert!(verify_handle(&handle, &committee.group_key(), DEFAULT_HANDLE_DST).is_ok());
        assert!(matches!(
            verify_handle(&handle, &other.group_key(), DEFAULT_HANDLE_DST),
            Err(SealError::HandleInvalid(_))
        ));
        let mut tampered = handle.clone();
        tampered.ctx[0] ^= 1;
        assert!(verify_handle(&tampered, &committee.group_key(), DEFAULT_HANDLE_DST).is_err());
        // The day and the epoch are covered: a host that edits the response
        // breaks the committee's signature.
        let mut other_day = handle.clone();
        other_day.worldwide_day += 1;
        assert!(verify_handle(&other_day, &committee.group_key(), DEFAULT_HANDLE_DST).is_err());
        let mut other_epoch = handle.clone();
        other_epoch.fs_epoch += 1;
        assert!(verify_handle(&other_epoch, &committee.group_key(), DEFAULT_HANDLE_DST).is_err());
        let mut other_attester = handle.clone();
        other_attester.attester[0] ^= 1;
        assert!(
            verify_handle(&other_attester, &committee.group_key(), DEFAULT_HANDLE_DST).is_err()
        );
        let mut other_id = handle.clone();
        other_id.seal_id[0] ^= 1;
        assert!(verify_handle(&other_id, &committee.group_key(), DEFAULT_HANDLE_DST).is_err());
        let mut bad_sig = handle.clone();
        bad_sig.signature[5] ^= 1;
        assert!(verify_handle(&bad_sig, &committee.group_key(), DEFAULT_HANDLE_DST).is_err());
        let mut short_sig = handle.clone();
        short_sig.signature.pop();
        assert!(verify_handle(&short_sig, &committee.group_key(), DEFAULT_HANDLE_DST).is_err());
        assert!(verify_handle(&handle, &committee.group_key(), b"other-dst").is_err());
        assert!(verify_handle(&handle, &[0u8; 10], DEFAULT_HANDLE_DST).is_err());
        // Keys are validated when the committee is configured, not at the
        // first seal.
        assert!(
            CommitteeKeys::new("x", [(1u32, vec![0u8; 10])].into_iter().collect(), None).is_err()
        );
        assert!(CommitteeKeys::new("x", BTreeMap::new(), None).is_err());
    }

    #[test]
    fn test_committee_pin_changes_with_any_key() {
        let a = StandInCommittee::new(1, 7).keys();
        let b = StandInCommittee::new(2, 7).keys();
        assert_ne!(a.pin(), b.pin());
        let mut c = a.clone();
        c.id = "another".into();
        assert_ne!(a.pin(), c.pin());
        assert_eq!(a.pin(), a.clone().pin());
    }

    #[test]
    fn test_tally_sums_per_context_and_flags_mixed_currencies() {
        const ATTO: u64 = 1_000_000_000_000_000_000;
        let batches = tally_claimed([
            ([1u8; 32], 826, 10, ATTO - 1),
            ([1u8; 32], 826, 5, 2),
            ([2u8; 32], 826, 1, 0),
            ([2u8; 32], 978, 1, 0),
        ]);
        assert_eq!(batches.len(), 2);
        let one = &batches[0];
        assert_eq!(
            (one.count, one.currency, one.units, one.atto),
            (2, Some(826), 16, 1)
        );
        let two = &batches[1];
        assert_eq!((two.count, two.currency), (2, None));
    }

    #[tokio::test]
    async fn test_tally_refuses_to_wrap_or_accept_malformed_amounts() {
        const ATTO: u64 = 1_000_000_000_000_000_000;
        let over = tally_claimed([([3u8; 32], 826, u64::MAX, 0), ([3u8; 32], 826, 1, 0)]);
        assert!(over[0].invalid.as_deref().unwrap().contains("exceeds"));
        let bad_atto = tally_claimed([([4u8; 32], 826, 1, ATTO)]);
        assert!(bad_atto[0].invalid.as_deref().unwrap().contains("10^18"));
        // A bad batch is reported as such by the seal source, not sealed.
        let committee = Arc::new(StandInCommittee::new(3, 9));
        let source = CommitteeSealSource::new(Arc::new(committee.keys()), committee, ATTESTER);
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
        let keys = Arc::new(committee.keys());
        let source = CommitteeSealSource::new(keys.clone(), committee.clone(), ATTESTER);
        let claimed = tally_claimed([
            ([0xC7; 32], 826, 42, 0),
            ([0xC8; 32], 826, 1, 0),
            ([0xC8; 32], 978, 1, 0),
        ]);
        let attempts = source.seals_for(&claimed, 4).await;
        // The mixed-currency batch is not sealed, and says so; the other is.
        assert_eq!(attempts.len(), 2);
        let seals: Vec<&SealInput> = attempts
            .iter()
            .filter_map(|a| a.result.as_ref().ok().and_then(|o| o.as_ref()))
            .collect();
        assert_eq!(seals.len(), 1);
        assert!(attempts.iter().any(|a| a.outcome() == "mixed_currencies"));
        let s = seals[0];
        assert_eq!(s.context, [0xC7; 32]);
        assert_eq!(s.seal_id, seal_id(&[0xC7; 32], 4).to_vec());
        assert_eq!(s.fs_epoch, 9);
        assert_eq!(s.fs_group_key, committee.group_key());
        assert_eq!(
            (s.currency, s.units, s.atto, s.worldwide_day),
            (826, 42, 0, 20_331)
        );

        let sealed = |attempts: Vec<SealAttempt>| {
            attempts
                .iter()
                .filter(|a| matches!(a.result, Ok(Some(_))))
                .count()
        };
        // A committee whose key is not the pinned one seals nothing.
        let wrong = Arc::new(StandInCommittee::new(4, 9));
        let source = CommitteeSealSource::new(keys, wrong, ATTESTER);
        let attempts = source.seals_for(&claimed, 4).await;
        assert!(attempts.iter().any(|a| a.outcome() == "handle_invalid"));
        assert_eq!(sealed(attempts), 0);
        // An epoch the deployment has no key for seals nothing.
        let unknown_epoch = Arc::new(StandInCommittee::new(3, 10));
        let source = CommitteeSealSource::new(Arc::new(committee.keys()), unknown_epoch, ATTESTER);
        let attempts = source.seals_for(&claimed, 4).await;
        assert!(attempts.iter().any(|a| a.outcome() == "unknown_epoch"));
        assert_eq!(sealed(attempts), 0);
        // Not served yet: nothing, no error.
        let source = CommitteeSealSource::new(
            Arc::new(committee.keys()),
            Arc::new(NotServedYet::new(ATTESTER)),
            ATTESTER,
        );
        let attempts = source.seals_for(&claimed, 4).await;
        // The single-currency batch is not served; the mixed one is refused
        // before the committee is asked.
        assert!(attempts
            .iter()
            .all(|a| matches!(a.outcome(), "not_served" | "mixed_currencies")));
        assert!(attempts.iter().any(|a| a.outcome() == "not_served"));
        assert_eq!(sealed(attempts), 0);
    }

    #[test]
    fn test_committee_keys_reject_an_empty_or_non_ascii_dst() {
        let keys = || StandInCommittee::new(1, 7).keys().group_keys;
        assert!(matches!(
            CommitteeKeys::new("c", keys(), Some(Vec::new())),
            Err(SealError::Config(_))
        ));
        assert!(matches!(
            CommitteeKeys::new("c", keys(), Some("BDP-FS-HANDLE-Vé".as_bytes().to_vec())),
            Err(SealError::Config(_))
        ));
        // The default tag and any ASCII tag are accepted.
        assert_eq!(
            CommitteeKeys::new("c", keys(), None)
                .expect("the default tag is valid")
                .dst,
            DEFAULT_HANDLE_DST.to_vec()
        );
        assert!(CommitteeKeys::new("c", keys(), Some(b"OTHER-TAG".to_vec())).is_ok());
    }

    #[tokio::test]
    async fn test_not_served_yet_refuses_a_request_for_another_attester() {
        let sealer = NotServedYet::new(ATTESTER);
        let request = SealRequest {
            attester: ATTESTER,
            ctx: [0xC7; 32],
            seal_id: seal_id(&[0xC7; 32], 1),
            count: 1,
        };
        assert_eq!(sealer.seal(&request).await, Ok(None));
        let other = SealRequest {
            attester: [0xB0; 20],
            ..request
        };
        assert!(matches!(
            sealer.seal(&other).await,
            Err(SealError::Committee(_))
        ));
    }

    #[tokio::test]
    async fn test_handle_for_another_request_is_rejected() {
        let batch = one_batch();
        for swap in [Swap::Attester, Swap::Ctx, Swap::SealId] {
            let committee = StandInCommittee::new(5, 9);
            let keys = Arc::new(committee.keys());
            let sealer = Arc::new(SealsAnotherRequest { committee, swap });
            let source = CommitteeSealSource::new(keys, sealer, ATTESTER);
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
        let committee = StandInCommittee::new(6, 9);
        let source = CommitteeSealSource::new(
            Arc::new(committee.keys()),
            Arc::new(RefusingCommittee),
            ATTESTER,
        );
        let batch = one_batch();
        assert!(matches!(
            source.seal_one(&batch, 4).await,
            Err(SealError::Committee(_))
        ));
        let attempts = source.seals_for(std::slice::from_ref(&batch), 4).await;
        assert_eq!(attempts.len(), 1);
        assert_eq!(attempts[0].outcome(), "committee_error");
    }

    #[test]
    fn test_handle_signature_negatives() {
        use ark_serialize::CanonicalSerialize;

        let committee = StandInCommittee::new(7, 9);
        let request = SealRequest {
            attester: ATTESTER,
            ctx: [0xC7; 32],
            seal_id: seal_id(&[0xC7; 32], 1),
            count: 1,
        };
        let handle = committee.handle(&request);
        assert!(verify_handle(&handle, &committee.group_key(), DEFAULT_HANDLE_DST).is_ok());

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
            verify_handle(&zero_sig, &committee.group_key(), DEFAULT_HANDLE_DST),
            Err(SealError::HandleInvalid(_))
        ));

        // x = 1 is not the x coordinate of any G1 point (5 is a quadratic
        // non-residue mod q), so this is a well-formed field element that
        // decodes to nothing.
        let mut off_curve = vec![0u8; 48];
        off_curve[0] = 1;
        assert!(matches!(
            verify_handle(
                &CommitteeHandle {
                    signature: off_curve,
                    ..handle.clone()
                },
                &committee.group_key(),
                DEFAULT_HANDLE_DST
            ),
            Err(SealError::HandleInvalid(_))
        ));

        // A truncated encoding, and one byte flipped in a valid signature.
        let mut truncated = handle.signature.clone();
        truncated.pop();
        assert!(verify_handle(
            &CommitteeHandle {
                signature: truncated,
                ..handle.clone()
            },
            &committee.group_key(),
            DEFAULT_HANDLE_DST
        )
        .is_err());
        let mut flipped = handle.signature.clone();
        flipped[10] ^= 0x01;
        assert!(verify_handle(
            &CommitteeHandle {
                signature: flipped,
                ..handle
            },
            &committee.group_key(),
            DEFAULT_HANDLE_DST
        )
        .is_err());
    }
}
