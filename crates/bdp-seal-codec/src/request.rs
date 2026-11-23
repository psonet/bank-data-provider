//! What the enclave signs to authorise a seal proposal it sends the
//! deduplication service (the fingerprint service's `fingerprint.v2`).
//!
//! ```text
//! enclave_sig = Ed25519( DST ‖ 0x17 ‖ attester(20) ‖ ctx(32) ‖ seal_id(32)
//!                        ‖ u64le(count) ‖ f_fold(32) ‖ u32le(pool_epoch) )
//! ```
//!
//! `pool_epoch` is the claim pool being sealed, which the service's
//! `SealBatchRequest` names `fs_epoch`; it is not the committee's signing
//! epoch.
//!
//! A seal closes a batch's claim pool in the service's replicated state, so
//! it is authenticated, and by the **enclave**, not by the organisation's
//! attester key: the service verifies the signature under the request's
//! `enclave_pk` and then requires that key to be an active L2
//! `EnclaveRegistry` deployment of the declared `attester`. A key that only
//! the measured code holds is what makes the numbers inside trustworthy; an
//! attester key, held by every system of the organisation, would let any of
//! them seal anything.
//!
//! **A cross-repo wire contract.** The service rebuilds these bytes from the
//! request's own decoded fields; a byte of drift refuses every request.
//! Integers are little-endian, like the handle message, because this is the
//! consumer-facing format.
//!
//! `attester` is inside the body although the service learns the attester
//! from L2: Ed25519 recovers no signer, so the request names who it speaks for
//! and the signature has to cover that name.
//!
//! The two requests that record fingerprints — an evaluate page (`0x18`) and
//! a fingerprint claim (`0x19`, RFC-0020) — are laid out by the service's own
//! `fp-canonical` crate, which the fingerprint client builds them with; only
//! their tags live in [`crate::domain`].

use crate::domain::{tagged_message, TAG_SEAL_REQUEST};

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

    /// **The cross-repo pin of a seal request.** The fingerprint service
    /// pins the identical bytes for the identical proposal; if the two
    /// disagree, every seal this provider proposes is refused.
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
}
