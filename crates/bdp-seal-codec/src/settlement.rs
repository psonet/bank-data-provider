//! The settlement of a sync (RFC-0015): the identifiers of its seals and of
//! the settlement itself, and the statement the enclave signs once over the
//! batch.
//!
//! ```text
//! seal_id       = SHA-256("bdp-seal-id-v3" ‖ ctx(32) ‖ u64le(sequence) ‖ u32le(pool_epoch)
//!                         ‖ u64le(count) ‖ f_fold(32))
//! settlement_id = SHA-256("bdp-settlement-id-v1" ‖ ctx(32) ‖ u64le(sequence))
//!
//! settle_sig = Ed25519( DST ‖ 0x12
//!                       ‖ ctx(32) ‖ rm_digest(32)
//!                       ‖ lp(commitment_root) ‖ u64le(sequence)
//!                       ‖ u16le(currency) ‖ u64le(units) ‖ u64le(atto)
//!                       ‖ u64le(worldwide_day) ‖ u64le(count) ‖ f_fold(32) )
//! ```
//!
//! A sync claims records under one context and the fingerprint service
//! records each claim in a **claim pool**, so a sync whose records settled
//! across a key-epoch boundary is sealed once per pool. It is settled
//! **once**: the enclave signs the batch's totals over every pool it sealed
//! — `count` the sum of the seals', and `f_fold` their sum in the BN254
//! scalar field, since the fold is a sum of leaves in that field — and the
//! worldwide day the request named (RFC-0019), and L2 checks that the seals
//! it is handed add up to them. The day is the submitter's, checked by the
//! enclave against the request's window and cursor; no seal carries one.
//! L2 recomputes every `seal_id` from the seal's own contents, so for one
//! `(ctx, sequence)` each pool has exactly one id the chain accepts, and
//! leaving a pool out, adding one or swapping in another sync's changes the
//! ids or the sums the enclave signed.
//!
//! The settlement is named by `settlement_id`, which L2 stores per context,
//! settle-once. A re-run of the sync from the same cursor keeps the context
//! and advances `sequence`, so it is a sibling settlement of the same
//! context, and only one of them settles.
//!
//! **A cross-repo wire contract**: the L2 `SpendingUnitV2` rebuilds the
//! same identifiers and bytes, and `tests/fixtures/settlement_parity.json`,
//! which this crate writes and the contract's parity test consumes, pins
//! them on both sides. There is no version number inside the statement: it
//! is versioned by the domain separator and the tag (RFC-0008). This
//! layout replaces the per-pool one that carried `seal_id`, `fs_epoch`,
//! `fs_group_key` and `pool_epoch`; the two differ in length, so a
//! signature under one never verifies under the other.
//!
//! The committee keys the seals were certified under are not in the
//! statement: L2 verifies every seal's handle under the key its own epoch
//! directory holds, so the enclave restating the key would add nothing.

use sha2::{Digest, Sha256};

use crate::domain::{tagged_message, TAG_SETTLEMENT};
use crate::wire::push_len_prefixed;

/// Domain of the seal id derivation.
pub const SEAL_ID_DOMAIN: &[u8] = b"bdp-seal-id-v3";

/// Domain of the settlement id derivation.
pub const SETTLEMENT_ID_DOMAIN: &[u8] = b"bdp-settlement-id-v1";

/// The most pool seals one settlement carries; L2 refuses more.
///
/// The fingerprint service claims a record into its pool's epoch while
/// that epoch is within its retention (the pool's epoch and the three
/// after it, RFC-0019), and the provider claims nothing settled after the
/// request's end, so one sync claims into at most the current weekly pool
/// and the three before it, and the next one at an epoch boundary: five.
/// A sync that would need more seals fails rather than settle without
/// some of its pools.
pub const MAX_SEALS: usize = 5;

/// `SHA-256("bdp-seal-id-v3" ‖ ctx ‖ u64le(sequence) ‖ u32le(pool_epoch)
/// ‖ u64le(count) ‖ f_fold)`: the id of one pool's seal in one sync.
///
/// `sequence` is the account's commitment sequence, shared by every seal of
/// the sync and advanced by the commitment stage before anything is sealed
/// (RFC-0012), so a re-run from the same cursor derives new ids. `count`
/// and `f_fold` are the pool's tally, known before the proposal, so within
/// one sync the id is fixed and a retried proposal re-sends the identical
/// tuple; and since the id is a function of the contents, the same id with
/// other contents cannot exist. L2 recomputes it rather than reading it.
pub fn seal_id(
    ctx: &[u8; 32],
    sequence: u64,
    pool_epoch: u32,
    count: u64,
    f_fold: &[u8; 32],
) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(SEAL_ID_DOMAIN);
    h.update(ctx);
    h.update(sequence.to_le_bytes());
    h.update(pool_epoch.to_le_bytes());
    h.update(count.to_le_bytes());
    h.update(f_fold);
    h.finalize().into()
}

/// `SHA-256("bdp-settlement-id-v1" ‖ ctx ‖ u64le(sequence))`: the id of a
/// sync's settlement, what L2 records against `ctx` once it settles.
pub fn settlement_id(ctx: &[u8; 32], sequence: u64) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(SETTLEMENT_ID_DOMAIN);
    h.update(ctx);
    h.update(sequence.to_le_bytes());
    h.finalize().into()
}

/// The settlement facts of one sync, borrowed from wherever the caller
/// holds them: the settlement on the wire, the enclosing commitment and the
/// deployment registration.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SettlementFields<'a> {
    /// The deduplication context every seal of the sync was made under.
    pub context: &'a [u8; 32],
    /// Digest of the runtime manifest the enclave booted with: registered
    /// at L2, or recomputed by a consumer from the disclosed manifest, so a
    /// settlement by this key under another manifest (another data source)
    /// fails.
    pub rm_digest: &'a [u8; 32],
    /// The enclosing commitment's root: the committed state the total was
    /// computed from.
    pub commitment_root: &'a [u8],
    /// The enclosing commitment's per-account sequence (RFC-0012).
    pub sequence: u64,
    /// ISO 4217 numeric currency code of the batch total.
    pub currency: u16,
    /// Whole units of the batch total.
    pub units: u64,
    /// Atto (10⁻¹⁸) units of the batch total.
    pub atto: u64,
    /// The worldwide day (`YYYYMMDD`) the request named and the enclave
    /// checked the sync's window and cursor against (RFC-0019).
    pub worldwide_day: u64,
    /// Distinct fingerprints the batch claimed: the sum of the seals'
    /// certified counts.
    pub count: u64,
    /// The fold of those fingerprints: the sum of the seals' certified
    /// folds modulo the BN254 scalar field order, 32 bytes big-endian.
    pub f_fold: &'a [u8; 32],
}

impl SettlementFields<'_> {
    /// The statement body, before the domain separator and tag.
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out =
            Vec::with_capacity(32 + 32 + 4 + self.commitment_root.len() + 8 + 2 + 8 * 5 + 32);
        out.extend_from_slice(self.context);
        out.extend_from_slice(self.rm_digest);
        push_len_prefixed(&mut out, self.commitment_root);
        out.extend_from_slice(&self.sequence.to_le_bytes());
        out.extend_from_slice(&self.currency.to_le_bytes());
        out.extend_from_slice(&self.units.to_le_bytes());
        out.extend_from_slice(&self.atto.to_le_bytes());
        out.extend_from_slice(&self.worldwide_day.to_le_bytes());
        out.extend_from_slice(&self.count.to_le_bytes());
        out.extend_from_slice(self.f_fold);
        out
    }

    /// The exact bytes the enclave signs: `DST ‖ 0x12 ‖ body`. No session
    /// context: L2 knows no consent or account, and `context` already binds
    /// the attester and the cursor.
    pub fn signing_message(&self) -> Vec<u8> {
        tagged_message(TAG_SETTLEMENT, &self.to_bytes())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_layout_is_pinned() {
        let fields = SettlementFields {
            context: &[0xC7; 32],
            rm_digest: &[0x5A; 32],
            commitment_root: &[0x11; 1],
            sequence: 4,
            currency: 826,
            units: 42,
            atto: 5,
            worldwide_day: 20_000,
            count: 2,
            f_fold: &[0xF0; 32],
        };
        let body = fields.to_bytes();
        let mut expected = Vec::new();
        expected.extend_from_slice(&[0xC7; 32]);
        expected.extend_from_slice(&[0x5A; 32]);
        expected.extend_from_slice(&[1, 0, 0, 0, 0x11]);
        expected.extend_from_slice(&4u64.to_le_bytes());
        expected.extend_from_slice(&826u16.to_le_bytes());
        expected.extend_from_slice(&42u64.to_le_bytes());
        expected.extend_from_slice(&5u64.to_le_bytes());
        expected.extend_from_slice(&20_000u64.to_le_bytes());
        expected.extend_from_slice(&2u64.to_le_bytes());
        expected.extend_from_slice(&[0xF0; 32]);
        assert_eq!(body, expected);
        let msg = fields.signing_message();
        assert_eq!(&msg[..14], b"bdp-enclave-v1");
        assert_eq!(msg[14], TAG_SETTLEMENT);
        assert_eq!(&msg[15..], &body[..]);
    }

    /// `MAX_SEALS` follows from the fingerprint service's calendar (RFC-0019
    /// C1): 7-day epochs, a claim into epoch `e` refused after genesis day
    /// `7e + 27`, and one epoch of slack ahead of its consensus clock. The
    /// provider claims nothing settled after the request's end, which is at
    /// most the provider's clock, so no record's epoch is past the epoch of
    /// "now". Whatever day of its epoch the service is on, and whether its
    /// clock is current or behind by the slack, the pools one sync can claim
    /// into number at most `MAX_SEALS`, and at most is reached.
    #[test]
    fn test_one_sync_claims_into_no_more_pools_than_a_settlement_carries() {
        const EPOCH_DAYS: i64 = 7;
        const LAST_CLAIM_DAY: i64 = 27;
        const FUTURE_EPOCH_SLACK: i64 = 1;

        let now_epoch: i64 = 100;
        let mut most = 0;
        for service_epoch in now_epoch - FUTURE_EPOCH_SLACK..=now_epoch {
            for service_day in EPOCH_DAYS * service_epoch..EPOCH_DAYS * (service_epoch + 1) {
                let pools = (0..=now_epoch)
                    .filter(|&e| e <= service_epoch + FUTURE_EPOCH_SLACK)
                    .filter(|&e| service_day <= EPOCH_DAYS * e + LAST_CLAIM_DAY)
                    .count();
                most = most.max(pools);
            }
        }
        assert_eq!(most, MAX_SEALS);
    }

    #[test]
    fn test_every_input_moves_the_ids() {
        let ctx = [0xC7; 32];
        let id = seal_id(&ctx, 9, 5, 42, &[0xF0; 32]);
        assert_ne!(id, seal_id(&[0xC8; 32], 9, 5, 42, &[0xF0; 32]));
        assert_ne!(id, seal_id(&ctx, 10, 5, 42, &[0xF0; 32]));
        assert_ne!(id, seal_id(&ctx, 9, 6, 42, &[0xF0; 32]));
        assert_ne!(id, seal_id(&ctx, 9, 5, 43, &[0xF0; 32]));
        assert_ne!(id, seal_id(&ctx, 9, 5, 42, &[0xF1; 32]));
        assert_ne!(settlement_id(&ctx, 9), settlement_id(&ctx, 10));
        assert_ne!(settlement_id(&ctx, 9), settlement_id(&[0xC8; 32], 9));
    }
}
