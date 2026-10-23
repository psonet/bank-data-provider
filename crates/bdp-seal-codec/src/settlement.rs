//! The settlement statement of a `BatchSeal` (RFC-0015).
//!
//! ```text
//! settle_sig = Ed25519( DST ‖ 0x12
//!                       ‖ ctx(32) ‖ lp(seal_id) ‖ u32le(fs_epoch) ‖ lp(fs_group_key) ‖ rm_digest(32)
//!                       ‖ lp(commitment_root) ‖ u64le(sequence)
//!                       ‖ u16le(currency) ‖ u64le(units) ‖ u64le(atto) ‖ u64le(worldwide_day)
//!                       ‖ u64le(count) ‖ f_fold(32) ‖ u32le(pool_epoch) )
//! ```
//!
//! The enclave signs these bytes and every verifier rebuilds them from the
//! seal and the enclosing commitment; nothing is parsed. **A cross-repo
//! wire contract**: the L2 `SpendingUnitV2` rebuilds the same bytes to
//! verify `settle_sig`, and `tests/fixtures/settlement_parity.json`, which
//! this crate writes and the contract's parity test consumes, pins the
//! layout on both sides. There is no
//! version number inside: the statement is versioned by the domain
//! separator and the tag (RFC-0008), and `count` and `f_fold` were
//! appended, not interleaved, when the v3 seal added them, so the rest of
//! the message is byte-identical to the v2 one. `pool_epoch` was appended
//! after them the same way. A seal that discloses no fold is refused at
//! the wire boundary rather than rebuilt under a guessed layout.
//!
//! Two epochs are signed, and they answer different questions. `fs_epoch`
//! is the committee's *signing* epoch: which key vouched for the batch.
//! `pool_epoch` is the claim pool the batch was accumulated in: which set
//! of records is settled. A sync whose records settled in two epochs is
//! sealed once per pool under one `context`, and an attempt re-run from the
//! same cursor proposes a sibling over the same pool under a new `seal_id`,
//! so L2's settle-once rule keys on `(context, pool_epoch)`. Signing the
//! pool is what lets it: unsigned, a submitter could relabel a sibling
//! attempt with another pool and settle the same records twice.
//!
//! The committee's hash-to-curve tag (`handle_dst`) travels beside the key
//! on the wire but is **not** in the signed bytes: it says how the enclave
//! checked the handle signature, and the key it checked against is what
//! the statement binds.
//!
//! Neither is the signing epoch's directory entry (`epoch_entry_canonical`
//! and `epoch_entry_sig_prev` on the wire, [`crate::epoch_entry`]). The
//! enclave checked the entry names `fs_group_key` and carries it, but
//! what makes the entry true is the previous epoch's committee signature
//! over it, which L2 verifies under the previous epoch's key and this side
//! cannot. An enclave signature over the entry would add nothing to that:
//! the statement bound here is *which key the handle was verified under*,
//! and the entry is the chain's evidence that the key is the committee's.
//! Because `settle_sig` covers neither field, a consumer must re-check
//! `pk_att == fs_group_key` on the entry it received; the enclave's check is
//! fail-fast for a broken service, not a binding a verifier can lean on.

use crate::domain::{tagged_message, TAG_SETTLEMENT};
use crate::wire::push_len_prefixed;

/// The settlement facts of one `BatchSeal`, borrowed from wherever the
/// caller holds them: the seal itself, the enclosing commitment and the
/// deployment registration.
///
/// Every value is on the wire or recomputed by the verifier: `fs_group_key`
/// is the key the enclave verified the committee's handle under, as the
/// seal discloses it — a verifier holds no committee configuration to
/// compare it against, and whether it is the committee's key for `fs_epoch`
/// is answered at L2 against the epoch directory.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SettlementFields<'a> {
    /// The deduplication context the seal covers.
    pub context: &'a [u8; 32],
    /// This batch's seal id.
    pub seal_id: &'a [u8],
    /// The committee signing epoch that certified the batch: the epoch of
    /// the key the handle verified under, not of the claim pool.
    pub fs_epoch: u32,
    /// The committee's public key for that epoch, compressed BLS12-381 G2,
    /// as the enclave verified the handle against it.
    pub fs_group_key: &'a [u8],
    /// Digest of the runtime manifest the enclave booted with: registered
    /// at L2, or recomputed by a consumer from the disclosed manifest, so a
    /// seal by this key under another manifest (another data source) fails.
    pub rm_digest: &'a [u8; 32],
    /// The enclosing commitment's root: the committed state the total was
    /// computed from.
    pub commitment_root: &'a [u8],
    /// The enclosing commitment's per-account sequence (RFC-0012).
    pub sequence: u64,
    /// ISO 4217 numeric currency code of the certified total.
    pub currency: u16,
    /// Whole units of the certified total.
    pub units: u64,
    /// Atto (10⁻¹⁸) units of the certified total.
    pub atto: u64,
    /// The settlement day the batch is dated to.
    pub worldwide_day: u64,
    /// Distinct fingerprints the batch claimed under `context`, as the
    /// committee's handle certified them (`BatchSeal.count`).
    pub count: u64,
    /// The fold of those fingerprints under `context`, likewise certified
    /// (`BatchSeal.f_fold`).
    pub f_fold: &'a [u8; 32],
    /// The claim pool the batch was accumulated in: the key epoch its
    /// records were claimed under (`BatchSeal.pool_epoch`). Not `fs_epoch`,
    /// which is the epoch of the key that certified it.
    pub pool_epoch: u32,
}

impl SettlementFields<'_> {
    /// The statement body, before the domain separator and tag.
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(
            32 + 4
                + self.seal_id.len()
                + 4
                + 4
                + self.fs_group_key.len()
                + 32
                + 4
                + self.commitment_root.len()
                + 8
                + 2
                + 8
                + 8
                + 8
                + 8
                + 32
                + 4,
        );
        out.extend_from_slice(self.context);
        push_len_prefixed(&mut out, self.seal_id);
        out.extend_from_slice(&self.fs_epoch.to_le_bytes());
        push_len_prefixed(&mut out, self.fs_group_key);
        out.extend_from_slice(self.rm_digest);
        push_len_prefixed(&mut out, self.commitment_root);
        out.extend_from_slice(&self.sequence.to_le_bytes());
        out.extend_from_slice(&self.currency.to_le_bytes());
        out.extend_from_slice(&self.units.to_le_bytes());
        out.extend_from_slice(&self.atto.to_le_bytes());
        out.extend_from_slice(&self.worldwide_day.to_le_bytes());
        out.extend_from_slice(&self.count.to_le_bytes());
        out.extend_from_slice(self.f_fold);
        out.extend_from_slice(&self.pool_epoch.to_le_bytes());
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
            seal_id: &[0x51; 3],
            fs_epoch: 9,
            fs_group_key: &[0xAB; 2],
            rm_digest: &[0x5A; 32],
            commitment_root: &[0x11; 1],
            sequence: 4,
            currency: 826,
            units: 42,
            atto: 5,
            worldwide_day: 20_000,
            count: 2,
            f_fold: &[0xF0; 32],
            pool_epoch: 8,
        };
        let body = fields.to_bytes();
        let mut expected = Vec::new();
        expected.extend_from_slice(&[0xC7; 32]);
        expected.extend_from_slice(&[3, 0, 0, 0, 0x51, 0x51, 0x51]);
        expected.extend_from_slice(&9u32.to_le_bytes());
        expected.extend_from_slice(&[2, 0, 0, 0, 0xAB, 0xAB]);
        expected.extend_from_slice(&[0x5A; 32]);
        expected.extend_from_slice(&[1, 0, 0, 0, 0x11]);
        expected.extend_from_slice(&4u64.to_le_bytes());
        expected.extend_from_slice(&826u16.to_le_bytes());
        expected.extend_from_slice(&42u64.to_le_bytes());
        expected.extend_from_slice(&5u64.to_le_bytes());
        expected.extend_from_slice(&20_000u64.to_le_bytes());
        expected.extend_from_slice(&2u64.to_le_bytes());
        expected.extend_from_slice(&[0xF0; 32]);
        expected.extend_from_slice(&8u32.to_le_bytes());
        assert_eq!(body, expected);
        let msg = fields.signing_message();
        assert_eq!(&msg[..14], b"bdp-enclave-v1");
        assert_eq!(msg[14], TAG_SETTLEMENT);
        assert_eq!(&msg[15..], &body[..]);
    }
}
