//! The claim statement of a settled sync (RFC-0023): its total and day, bound
//! to the settlement and to the referrer the request named, all fixed width.

use crate::domain::{tagged_message, TAG_SETTLEMENT_CLAIM};

pub const REFERRER_LEN: usize = 20;

/// The referrer a claim states when the request named none.
pub const NO_REFERRER: [u8; REFERRER_LEN] = [0; REFERRER_LEN];

/// The claim facts of one settled sync, borrowed from wherever the caller
/// holds them: the settlement on the wire, the deployment registration and
/// the request.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SettlementClaimFields<'a> {
    /// The deduplication context the sync was settled under.
    pub context: &'a [u8; 32],
    /// The settlement this claim is made from.
    pub settlement_id: &'a [u8; 32],
    /// Digest of the runtime manifest the enclave booted with.
    pub rm_digest: &'a [u8; 32],
    /// ISO 4217 numeric currency code of the batch total.
    pub currency: u16,
    /// Whole units of the batch total.
    pub units: u64,
    /// Atto (10⁻¹⁸) units of the batch total.
    pub atto: u64,
    /// The worldwide day (`YYYYMMDD`) the settlement signs.
    pub worldwide_day: u64,
    /// The referrer the request named, or [`NO_REFERRER`].
    pub referrer: &'a [u8; REFERRER_LEN],
}

impl SettlementClaimFields<'_> {
    /// The statement body, before the domain separator and tag.
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(32 * 3 + 2 + 8 * 3 + REFERRER_LEN);
        out.extend_from_slice(self.context);
        out.extend_from_slice(self.settlement_id);
        out.extend_from_slice(self.rm_digest);
        out.extend_from_slice(&self.currency.to_le_bytes());
        out.extend_from_slice(&self.units.to_le_bytes());
        out.extend_from_slice(&self.atto.to_le_bytes());
        out.extend_from_slice(&self.worldwide_day.to_le_bytes());
        out.extend_from_slice(self.referrer);
        out
    }

    /// The exact bytes the enclave signs: `DST ‖ 0x1A ‖ body`.
    pub fn signing_message(&self) -> Vec<u8> {
        tagged_message(TAG_SETTLEMENT_CLAIM, &self.to_bytes())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_layout_is_pinned() {
        let fields = SettlementClaimFields {
            context: &[0xC7; 32],
            settlement_id: &[0x5E; 32],
            rm_digest: &[0x5A; 32],
            currency: 826,
            units: 42,
            atto: 5,
            worldwide_day: 20_261_208,
            referrer: &[0xAB; REFERRER_LEN],
        };
        let body = fields.to_bytes();
        let mut expected = Vec::new();
        expected.extend_from_slice(&[0xC7; 32]);
        expected.extend_from_slice(&[0x5E; 32]);
        expected.extend_from_slice(&[0x5A; 32]);
        expected.extend_from_slice(&826u16.to_le_bytes());
        expected.extend_from_slice(&42u64.to_le_bytes());
        expected.extend_from_slice(&5u64.to_le_bytes());
        expected.extend_from_slice(&20_261_208u64.to_le_bytes());
        expected.extend_from_slice(&[0xAB; REFERRER_LEN]);
        assert_eq!(body, expected);
        assert_eq!(body.len(), 142);
        let msg = fields.signing_message();
        assert_eq!(&msg[..14], b"bdp-enclave-v1");
        assert_eq!(msg[14], 0x1A);
        assert_eq!(&msg[15..], &body[..]);
    }

    #[test]
    fn test_no_referrer_is_twenty_zero_bytes() {
        let fields = SettlementClaimFields {
            context: &[1; 32],
            settlement_id: &[2; 32],
            rm_digest: &[3; 32],
            currency: 978,
            units: 1,
            atto: 0,
            worldwide_day: 20_261_208,
            referrer: &NO_REFERRER,
        };
        assert_eq!(fields.to_bytes()[122..], [0; REFERRER_LEN]);
    }
}
