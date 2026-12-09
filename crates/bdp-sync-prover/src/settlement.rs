//! A sync's settlement (RFC-0015): one enclave signature over the totals of
//! every claim pool the sync sealed.
//!
//! A sync claims records under one context, and the fingerprint service
//! certifies each claim pool separately, so a sync whose records settled
//! across a key-epoch boundary carries several seals. It settles **once**:
//! [`settle`] sums the seals into the batch's totals, signs them under tag
//! `0x12` (`bdp_seal_codec::settlement`) with the worldwide day the request
//! named (RFC-0019), and L2 checks the seals it is handed add up to what
//! the enclave signed before it records the context as settled.
//!
//! **No partial batch is ever signed.** [`settle`] takes every seal attempt
//! of the sync and refuses while any of them failed in a way a later sync
//! can still fix, so the sync fails and a re-run seals again under a new
//! sequence. A pool the committee refused for good is left out: its
//! records are spent either way. Because L2 settles a context once, a
//! settlement missing a pool that could still be sealed would lose that
//! pool for good; refusing here, in the function that signs, rather than in
//! the orchestration around it, is what makes that impossible.
//!
//! With the settlement the enclave signs the sync's claim (RFC-0023): the same
//! total and day, bound to the settlement and to the referrer the request named.

use std::fmt;

use bdp_seal_codec::claim::{NO_REFERRER, REFERRER_LEN};
use bdp_seal_codec::settlement::{settlement_id, MAX_SEALS};
use tracing::info;

use crate::attestation::{BatchSeal, BatchSettlement};
use crate::enclave::EnclaveOperations;
use crate::fold::sum_folds;
use crate::identity::{
    settlement_claim_signing_message, settlement_signing_message, SettlementClaimPayload,
    SettlementPayload,
};
use crate::prover::SealInput;
use crate::seal::{SealAttempt, SealError};

/// A settlement the enclave signed, and the seals it covers in ascending
/// `pool_epoch`, the order L2 requires.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Settled {
    pub seals: Vec<BatchSeal>,
    pub settlement: BatchSettlement,
}

/// Why a sync's seals were not settled. Every variant fails the sync.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SettleError {
    /// A pool a later sync can still seal: signing without it would settle
    /// the context without its records for good. Retry the sync.
    Unsealed { pool_epoch: u32, error: SealError },
    /// More claim pools than one settlement carries ([`MAX_SEALS`]). The
    /// eligibility window keeps a sync within the bound, so this is a
    /// window or a calendar that changed, not a sync to settle in part.
    TooManyPools(usize),
    /// The seals do not describe one batch: another context or another
    /// currency than the first seal's, or totals that do not fit a `u64`.
    /// The tally produces neither, so this is a bug, not a retry.
    Inconsistent(String),
    /// The enclave did not sign.
    Signing(String),
}

impl SettleError {
    /// Whether a re-run of the sync can settle it.
    pub fn is_retryable(&self) -> bool {
        matches!(self, Self::Unsealed { .. })
    }
}

impl fmt::Display for SettleError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Unsealed { pool_epoch, error } => {
                write!(f, "batch seal for claim pool {pool_epoch}: {error}")
            }
            Self::TooManyPools(n) => write!(
                f,
                "the sync claimed in {n} pools; one settlement carries at most {MAX_SEALS}"
            ),
            Self::Inconsistent(why) => write!(f, "seals are not one batch: {why}"),
            Self::Signing(why) => write!(f, "settlement signing: {why}"),
        }
    }
}

impl std::error::Error for SettleError {}

/// Settle a sync: refuse if any pool can still be sealed by a later sync,
/// then sign one settlement over the pools that were sealed.
///
/// `attempts` is **every** seal attempt of the sync, one per claimed pool,
/// failed ones included: the check that no pool is missing for a reason a
/// retry could fix needs all of them. `commitment_root` and `sequence` are
/// the enclosing commitment's; `worldwide_day` is the day the request named,
/// which the gRPC layer checked the request's window against and the
/// adapter the cursor (RFC-0019), and which the settlement signs as is.
/// `referrer` is the address the request named, which the claim signs as
/// is (RFC-0023).
///
/// `Ok(None)` when no pool was sealed: there is nothing to settle, and the
/// sync is delivered without a settlement.
///
/// # Errors
///
/// [`SettleError::Unsealed`] (retryable) when an attempt failed retryably;
/// [`SettleError::TooManyPools`] when the sync claimed in more pools than
/// [`MAX_SEALS`]; [`SettleError::Inconsistent`] and
/// [`SettleError::Signing`] for a batch the enclave cannot state or sign.
pub fn settle<E: EnclaveOperations + ?Sized>(
    enclave: &E,
    attempts: Vec<SealAttempt>,
    commitment_root: &[u8],
    sequence: u64,
    worldwide_day: u64,
    referrer: Option<[u8; REFERRER_LEN]>,
) -> Result<Option<Settled>, SettleError> {
    if attempts.len() > MAX_SEALS {
        return Err(SettleError::TooManyPools(attempts.len()));
    }
    let mut inputs = Vec::with_capacity(attempts.len());
    for attempt in attempts {
        match attempt.result {
            Ok(input) => inputs.push(input),
            Err(error) if error.is_retryable() => {
                return Err(SettleError::Unsealed {
                    pool_epoch: attempt.pool_epoch,
                    error,
                })
            }
            // Refused for good: the pool is left out, its records spent.
            Err(_) => {}
        }
    }
    let Some(first) = inputs.first() else {
        return Ok(None);
    };
    let (context, currency) = (first.context, first.currency);
    inputs.sort_by_key(|i| i.pool_epoch);
    let totals = Totals::of(&inputs, &context, currency)?;
    let rm_digest = *enclave.rm_digest();
    let payload = SettlementPayload {
        context: &context,
        rm_digest: &rm_digest,
        commitment_root,
        sequence,
        currency,
        units: totals.units,
        atto: totals.atto,
        worldwide_day,
        count: totals.count,
        f_fold: &totals.f_fold,
    };
    let settle_sig = enclave
        .sign(&settlement_signing_message(&payload))
        .map_err(|e| SettleError::Signing(e.to_string()))?;
    let id = settlement_id(&context, sequence);
    let claim = SettlementClaimPayload {
        context: &context,
        settlement_id: &id,
        rm_digest: &rm_digest,
        currency,
        units: totals.units,
        atto: totals.atto,
        worldwide_day,
        referrer: referrer.as_ref().unwrap_or(&NO_REFERRER),
    };
    let claim_sig = enclave
        .sign(&settlement_claim_signing_message(&claim))
        .map_err(|e| SettleError::Signing(e.to_string()))?;
    let settlement = BatchSettlement {
        context,
        settlement_id: id,
        currency,
        units: totals.units,
        atto: totals.atto,
        worldwide_day,
        count: totals.count,
        f_fold: totals.f_fold,
        settle_sig,
        referrer,
        claim_sig,
    };
    info!(
        context = hex::encode(context),
        pools = inputs.len(),
        count = settlement.count,
        worldwide_day = settlement.worldwide_day,
        "Batch settlement signed",
    );
    let seals = inputs
        .into_iter()
        .map(|input| BatchSeal {
            seal_id: input.seal_id,
            count: input.count,
            f_fold: input.f_fold,
            pool_epoch: input.pool_epoch,
            // The seal discloses the committee key and tag the enclave
            // verified the handle under (RFC-0015). `verify_handle` refused
            // a non-ASCII tag, so the tag is exactly these bytes as text.
            handle_dst: String::from_utf8_lossy(&input.handle_dst).into_owned(),
            fs_group_key: input.fs_group_key,
            epoch_entry: input.epoch_entry,
        })
        .collect();
    Ok(Some(Settled { seals, settlement }))
}

/// The batch totals over its seals: the sums of the counts, the folds and
/// the amounts.
struct Totals {
    count: u64,
    f_fold: [u8; 32],
    units: u64,
    atto: u64,
}

impl Totals {
    fn of(inputs: &[SealInput], context: &[u8; 32], currency: u16) -> Result<Self, SettleError> {
        const ATTO: u64 = 1_000_000_000_000_000_000;
        let overflow = || SettleError::Inconsistent("batch totals exceed u64".into());
        let mut totals = Self {
            count: 0,
            f_fold: sum_folds(inputs.iter().map(|i| &i.f_fold)),
            units: 0,
            atto: 0,
        };
        for input in inputs {
            if input.context != *context {
                return Err(SettleError::Inconsistent(
                    "seals under more than one context".into(),
                ));
            }
            if input.currency != currency {
                return Err(SettleError::Inconsistent(
                    "seals in more than one currency".into(),
                ));
            }
            if input.atto >= ATTO {
                return Err(SettleError::Inconsistent(format!(
                    "seal atto {} is not below 10^18",
                    input.atto
                )));
            }
            totals.count = totals.count.checked_add(input.count).ok_or_else(overflow)?;
            let atto = totals.atto + input.atto; // both below 10^18: no overflow
            totals.units = totals
                .units
                .checked_add(input.units)
                .and_then(|u| u.checked_add(atto / ATTO))
                .ok_or_else(overflow)?;
            totals.atto = atto % ATTO;
        }
        Ok(totals)
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)] // test code: a panic is the report

    use super::*;
    use crate::request_signer::test_util::StandInEnclave;
    use bdp_seal_codec::settlement::seal_id;

    const CTX: [u8; 32] = [0xC7; 32];
    const ROOT: [u8; 48] = [0x11; 48];
    const SEQUENCE: u64 = 4;

    /// The day every test settlement is requested for.
    const DAY: u64 = 20_260_924;

    const REFERRER: [u8; REFERRER_LEN] = [0xAB; REFERRER_LEN];

    /// A pool sealed with `count` records worth `units`.
    fn sealed(pool_epoch: u32, count: u64, units: u64) -> SealAttempt {
        let f_fold = [pool_epoch as u8; 32];
        SealAttempt {
            ctx: CTX,
            pool_epoch,
            result: Ok(SealInput {
                context: CTX,
                seal_id: seal_id(&CTX, SEQUENCE, pool_epoch, count, &f_fold).to_vec(),
                count,
                f_fold,
                pool_epoch,
                fs_group_key: vec![0xAA; 96],
                handle_dst: b"DST".to_vec(),
                epoch_entry: None,
                currency: 826,
                units,
                atto: 600_000_000_000_000_000,
            }),
        }
    }

    fn failed(pool_epoch: u32, error: SealError) -> SealAttempt {
        SealAttempt {
            ctx: CTX,
            pool_epoch,
            result: Err(error),
        }
    }

    #[test]
    fn test_one_settlement_signs_the_totals_of_every_sealed_pool() {
        let enclave = StandInEnclave::new([0x42; 32]);
        // Out of order on purpose: the seals come back ascending.
        let attempts = vec![
            sealed(6, 1, 5),
            sealed(5, 2, 10),
            failed(7, SealError::Committee("seal conflict".into())),
        ];
        let Settled { seals, settlement } =
            settle(&enclave, attempts, &ROOT, SEQUENCE, DAY, Some(REFERRER))
                .unwrap()
                .unwrap();
        assert_eq!(
            seals.iter().map(|s| s.pool_epoch).collect::<Vec<_>>(),
            [5, 6],
            "the refused pool is left out, the rest ascend"
        );
        assert_eq!(settlement.context, CTX);
        assert_eq!(settlement.settlement_id, settlement_id(&CTX, SEQUENCE));
        assert_eq!(settlement.count, 3);
        assert_eq!(settlement.worldwide_day, DAY, "the day the request named");
        assert_eq!(
            (settlement.currency, settlement.units, settlement.atto),
            (826, 16, 200_000_000_000_000_000),
            "10.6 + 5.6, the atto carried"
        );
        assert_eq!(settlement.f_fold, sum_folds(&[[5; 32], [6; 32]]));
        let expected = settlement_signing_message(&SettlementPayload {
            context: &CTX,
            rm_digest: enclave.rm_digest(),
            commitment_root: &ROOT,
            sequence: SEQUENCE,
            currency: 826,
            units: 16,
            atto: 200_000_000_000_000_000,
            worldwide_day: DAY,
            count: 3,
            f_fold: &settlement.f_fold,
        });
        assert_eq!(settlement.settle_sig, enclave.sign(&expected).unwrap());
        assert_eq!(settlement.referrer, Some(REFERRER));
        let claim = settlement_claim_signing_message(&SettlementClaimPayload {
            context: &CTX,
            settlement_id: &settlement_id(&CTX, SEQUENCE),
            rm_digest: enclave.rm_digest(),
            currency: 826,
            units: 16,
            atto: 200_000_000_000_000_000,
            worldwide_day: DAY,
            referrer: &REFERRER,
        });
        assert_eq!(settlement.claim_sig, enclave.sign(&claim).unwrap());
    }

    /// A request that named no referrer is claimed for the all-zero one.
    #[test]
    fn test_a_claim_without_a_referrer_states_none() {
        let enclave = StandInEnclave::new([0x42; 32]);
        let Settled { settlement, .. } =
            settle(&enclave, vec![sealed(5, 1, 1)], &ROOT, SEQUENCE, DAY, None)
                .unwrap()
                .unwrap();
        assert_eq!(settlement.referrer, None);
        let claim = settlement_claim_signing_message(&SettlementClaimPayload {
            context: &CTX,
            settlement_id: &settlement_id(&CTX, SEQUENCE),
            rm_digest: enclave.rm_digest(),
            currency: 826,
            units: 1,
            atto: 600_000_000_000_000_000,
            worldwide_day: DAY,
            referrer: &NO_REFERRER,
        });
        assert_eq!(settlement.claim_sig, enclave.sign(&claim).unwrap());
    }

    /// The enclave never signs a batch a re-run could complete: one
    /// retryable failure, among any number of sealed pools, refuses it.
    #[test]
    fn test_a_pool_a_later_sync_can_still_seal_refuses_the_settlement() {
        let enclave = StandInEnclave::new([0x42; 32]);
        let attempts = vec![
            sealed(5, 2, 10),
            failed(6, SealError::Unavailable("timed out".into())),
        ];
        let err = settle(&enclave, attempts, &ROOT, SEQUENCE, DAY, None).unwrap_err();
        assert!(err.is_retryable());
        assert!(
            matches!(err, SettleError::Unsealed { pool_epoch: 6, .. }),
            "{err}"
        );
    }

    #[test]
    fn test_nothing_sealed_is_nothing_to_settle() {
        let enclave = StandInEnclave::new([0x42; 32]);
        assert_eq!(
            settle(&enclave, Vec::new(), &ROOT, SEQUENCE, DAY, None),
            Ok(None)
        );
        let refused = vec![failed(5, SealError::Committee("refused".into()))];
        assert_eq!(
            settle(&enclave, refused, &ROOT, SEQUENCE, DAY, None),
            Ok(None)
        );
    }

    /// More pools than L2 accepts fail the sync rather than settle some of
    /// them: whichever were dropped would never settle.
    #[test]
    fn test_more_pools_than_max_seals_fail_the_sync() {
        let enclave = StandInEnclave::new([0x42; 32]);
        let pools = |n: u32| (0..n).map(|p| sealed(p, 1, 1)).collect();
        let max = u32::try_from(MAX_SEALS).unwrap();
        assert!(settle(&enclave, pools(max), &ROOT, SEQUENCE, DAY, None)
            .unwrap()
            .is_some());
        let err = settle(&enclave, pools(max + 1), &ROOT, SEQUENCE, DAY, None).unwrap_err();
        assert_eq!(err, SettleError::TooManyPools(MAX_SEALS + 1));
        assert!(!err.is_retryable());
    }

    #[test]
    fn test_seals_of_two_batches_are_not_settled_together() {
        let enclave = StandInEnclave::new([0x42; 32]);
        let mut other = sealed(6, 1, 1);
        if let Ok(input) = &mut other.result {
            input.context = [0xC8; 32];
        }
        let err = settle(
            &enclave,
            vec![sealed(5, 1, 1), other],
            &ROOT,
            SEQUENCE,
            DAY,
            None,
        )
        .unwrap_err();
        assert!(matches!(err, SettleError::Inconsistent(_)), "{err}");
        let mut overflow = sealed(6, u64::MAX, 1);
        if let Ok(input) = &mut overflow.result {
            input.units = u64::MAX;
        }
        let err = settle(
            &enclave,
            vec![sealed(5, 1, 1), overflow],
            &ROOT,
            SEQUENCE,
            DAY,
            None,
        )
        .unwrap_err();
        assert!(matches!(err, SettleError::Inconsistent(_)), "{err}");
    }
}
