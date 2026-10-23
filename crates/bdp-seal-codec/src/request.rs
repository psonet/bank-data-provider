//! What the enclave signs to authorise the requests it sends the
//! deduplication service (the fingerprint service's `fingerprint.v2`).
//!
//! ```text
//! page_sig    = Ed25519( DST ‖ 0x16 ‖ attester(20) ‖ loader_context(32) ‖ u32le(n)
//!                        ‖ for each item, in request order:
//!                            lp(item_id) ‖ lp(bank_identifier) ‖ u32le(currency)
//!                            ‖ u64le(units) ‖ u64le(atto) ‖ u64le(settlement_date)
//!                            ‖ u8(direction) )
//! enclave_sig = Ed25519( DST ‖ 0x17 ‖ attester(20) ‖ ctx(32) ‖ seal_id(32)
//!                        ‖ u64le(count) ‖ f_fold(32) ‖ u32le(pool_epoch) )
//! ```
//!
//! `pool_epoch` is the claim pool being sealed, which the service's
//! `SealBatchRequest` names `fs_epoch`; it is not the committee's signing
//! epoch.
//!
//! Both requests write to the service's replicated state — a claim page
//! records who claimed each fingerprint first, a seal closes a batch's claim
//! pool — so both are authenticated, and by the **enclave**, not by the
//! organisation's attester key: the service verifies the signature under the
//! request's `enclave_pk` and then requires that key to be an active L2
//! `EnclaveRegistry` deployment of the declared `attester`. A key that only
//! the measured code holds is what makes the numbers inside trustworthy; an
//! attester key, held by every system of the organisation, would let any of
//! them claim or seal anything.
//!
//! **A cross-repo wire contract.** The service rebuilds these bytes from the
//! request's own decoded fields; a byte of drift refuses every request. The
//! claim page carries the request's values exactly as sent — no
//! bank-identifier normalisation, no scheme policy — so the producer never has
//! to reproduce the service's canonicalisation to sign a page. `currency` and
//! `direction` are the proto enum numbers, and an absent `transaction_data` or
//! `amount` contributes its proto3 defaults. Integers are little-endian, like
//! the handle message, because this is the consumer-facing format.
//!
//! `attester` is inside both bodies although the service learns the attester
//! from L2: Ed25519 recovers no signer, so the request names who it speaks for
//! and the signature has to cover that name.

use crate::domain::{tagged_message, TAG_CLAIM_PAGE, TAG_SEAL_REQUEST};
use crate::wire::{push_len_prefixed, push_u32};

/// One item of a claim page, as it travels on the wire.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ClaimPageItem<'a> {
    /// The item's correlation id (`Item.item_id`).
    pub item_id: &'a str,
    /// The scheme-prefixed bank identifier, verbatim.
    pub bank_identifier: &'a str,
    /// The `Currency` enum number: the ISO 4217 numeric code.
    pub currency: u32,
    /// Whole units of the amount.
    pub units: u64,
    /// Atto (10⁻¹⁸) units of the amount.
    pub atto: u64,
    /// Settlement instant, Unix seconds.
    pub settlement_date: u64,
    /// The `Direction` enum number.
    pub direction: u8,
}

/// One claim page: the batch cursor it is claimed under and its items in
/// request order.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ClaimPageFields<'a> {
    /// The attester the page is claimed for.
    pub attester: &'a [u8; 20],
    /// The batch cursor (`loader_context`).
    pub loader_context: &'a [u8; 32],
    /// The page's items, in the order the request lists them.
    pub items: &'a [ClaimPageItem<'a>],
}

impl ClaimPageFields<'_> {
    /// The statement body, before the domain separator and tag.
    pub fn to_bytes(&self) -> Vec<u8> {
        let items: usize = self
            .items
            .iter()
            .map(|item| 4 + item.item_id.len() + 4 + item.bank_identifier.len() + 4 + 8 * 3 + 1)
            .sum();
        let mut out = Vec::with_capacity(20 + 32 + 4 + items);
        out.extend_from_slice(self.attester);
        out.extend_from_slice(self.loader_context);
        push_u32(&mut out, self.items.len());
        for item in self.items {
            push_len_prefixed(&mut out, item.item_id.as_bytes());
            push_len_prefixed(&mut out, item.bank_identifier.as_bytes());
            out.extend_from_slice(&item.currency.to_le_bytes());
            out.extend_from_slice(&item.units.to_le_bytes());
            out.extend_from_slice(&item.atto.to_le_bytes());
            out.extend_from_slice(&item.settlement_date.to_le_bytes());
            out.push(item.direction);
        }
        out
    }

    /// The exact bytes the enclave signs: `DST ‖ 0x16 ‖ body`.
    pub fn signing_message(&self) -> Vec<u8> {
        tagged_message(TAG_CLAIM_PAGE, &self.to_bytes())
    }
}

/// One seal proposal: every value that decides what the seal is.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SealRequestFields<'a> {
    /// The attester the seal is proposed for.
    pub attester: &'a [u8; 20],
    /// The batch cursor being sealed (`loader_context`).
    pub ctx: &'a [u8; 32],
    /// The attempt's id.
    pub seal_id: &'a [u8; 32],
    /// Distinct fingerprints the batch claimed in the pool.
    pub count: u64,
    /// The fold of those fingerprints under `ctx`.
    pub f_fold: &'a [u8; 32],
    /// The claim pool being sealed.
    pub pool_epoch: u32,
}

impl SealRequestFields<'_> {
    /// The statement body, before the domain separator and tag.
    ///
    /// `seal_id` is fixed-width, not length-prefixed as in the handle
    /// message: the service requires exactly 32 bytes before anything is
    /// verified.
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(20 + 32 + 32 + 8 + 32 + 4);
        out.extend_from_slice(self.attester);
        out.extend_from_slice(self.ctx);
        out.extend_from_slice(self.seal_id);
        out.extend_from_slice(&self.count.to_le_bytes());
        out.extend_from_slice(self.f_fold);
        out.extend_from_slice(&self.pool_epoch.to_le_bytes());
        out
    }

    /// The exact bytes the enclave signs: `DST ‖ 0x17 ‖ body`.
    pub fn signing_message(&self) -> Vec<u8> {
        tagged_message(TAG_SEAL_REQUEST, &self.to_bytes())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const ATTESTER: [u8; 20] = [0xA7; 20];
    const CTX: [u8; 32] = [0xC7; 32];

    fn items() -> [ClaimPageItem<'static>; 2] {
        [
            ClaimPageItem {
                item_id: "item-1",
                bank_identifier: "dbc:GB:BARC20000",
                currency: 826,
                units: 12,
                atto: 500_000_000_000_000_000,
                settlement_date: 1_760_000_000,
                direction: 1,
            },
            ClaimPageItem {
                item_id: "item-2",
                bank_identifier: "aba:021000021",
                currency: 840,
                units: 7,
                atto: 0,
                settlement_date: 1_760_086_400,
                direction: 2,
            },
        ]
    }

    /// **The cross-repo pin of a claim page.** The fingerprint service pins
    /// the identical bytes for the identical page; if the two disagree, every
    /// page this provider sends is refused.
    #[test]
    fn test_claim_page_message_matches_the_service_vector() {
        let items = items();
        let msg = ClaimPageFields {
            attester: &ATTESTER,
            loader_context: &CTX,
            items: &items,
        }
        .signing_message();
        assert_eq!(msg.len(), 186);
        assert_eq!(&msg[..14], b"bdp-enclave-v1");
        assert_eq!(msg[14], 0x16);
        assert_eq!(
            hex::encode(&msg),
            "6264702d656e636c6176652d763116\
             a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7\
             c7c7c7c7c7c7c7c7c7c7c7c7c7c7c7c7c7c7c7c7c7c7c7c7c7c7c7c7c7c7c7c7\
             02000000\
             06000000\
             6974656d2d31\
             10000000\
             6462633a47423a424152433230303030\
             3a030000\
             0c00000000000000\
             0000b2d3595bf006\
             0078e76800000000\
             01\
             06000000\
             6974656d2d32\
             0d000000\
             6162613a303231303030303231\
             48030000\
             0700000000000000\
             0000000000000000\
             80c9e86800000000\
             02"
        );
    }

    /// **The cross-repo pin of a seal request**, likewise pinned by the
    /// service.
    #[test]
    fn test_seal_request_message_matches_the_service_vector() {
        let msg = SealRequestFields {
            attester: &ATTESTER,
            ctx: &CTX,
            seal_id: &[0x51; 32],
            count: 42,
            f_fold: &[0xF0; 32],
            pool_epoch: 9,
        }
        .signing_message();
        assert_eq!(msg.len(), 143);
        assert_eq!(&msg[..14], b"bdp-enclave-v1");
        assert_eq!(msg[14], 0x17);
        assert_eq!(
            hex::encode(&msg),
            "6264702d656e636c6176652d763117\
             a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7\
             c7c7c7c7c7c7c7c7c7c7c7c7c7c7c7c7c7c7c7c7c7c7c7c7c7c7c7c7c7c7c7c7\
             5151515151515151515151515151515151515151515151515151515151515151\
             2a00000000000000\
             f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0\
             09000000"
        );
    }

    /// No value that decides what a seal is can change under one signature.
    #[test]
    fn test_every_field_of_the_seal_request_is_bound() {
        let base = SealRequestFields {
            attester: &ATTESTER,
            ctx: &CTX,
            seal_id: &[0x51; 32],
            count: 42,
            f_fold: &[0xF0; 32],
            pool_epoch: 9,
        };
        let msg = base.signing_message();
        for other in [
            SealRequestFields {
                attester: &[0xB0; 20],
                ..base
            },
            SealRequestFields {
                ctx: &[0xC8; 32],
                ..base
            },
            SealRequestFields {
                seal_id: &[0x52; 32],
                ..base
            },
            SealRequestFields { count: 43, ..base },
            SealRequestFields {
                f_fold: &[0xF1; 32],
                ..base
            },
            SealRequestFields {
                pool_epoch: 10,
                ..base
            },
        ] {
            assert_ne!(other.signing_message(), msg);
        }
    }

    /// Lengths are prefixed, so moving bytes between two strings, or
    /// reordering items, changes the message.
    #[test]
    fn test_claim_page_items_are_framed_and_ordered() {
        let [one, two] = items();
        let page = |items: &[ClaimPageItem<'_>]| {
            ClaimPageFields {
                attester: &ATTESTER,
                loader_context: &CTX,
                items,
            }
            .signing_message()
        };
        assert_ne!(page(&[one, two]), page(&[two, one]));
        let shifted = ClaimPageItem {
            item_id: "item-1d",
            bank_identifier: "bc:GB:BARC20000",
            ..one
        };
        assert_ne!(page(&[one]), page(&[shifted]));
        assert_ne!(page(&[one]), page(&[]));
    }

    /// The two statements, and every other the enclave makes, are told apart
    /// by their tag.
    #[test]
    fn test_the_two_requests_are_distinct_statements() {
        let page = ClaimPageFields {
            attester: &ATTESTER,
            loader_context: &CTX,
            items: &[],
        }
        .signing_message();
        let seal = SealRequestFields {
            attester: &ATTESTER,
            ctx: &CTX,
            seal_id: &[0x51; 32],
            count: 42,
            f_fold: &[0xF0; 32],
            pool_epoch: 9,
        }
        .signing_message();
        assert_eq!(page[..14], seal[..14]);
        assert_ne!(page[14], seal[14]);
    }
}
