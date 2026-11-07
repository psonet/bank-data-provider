//! The message the deduplication committee signs for a seal (RFC-0019,
//! handle message v4).
//!
//! ```text
//! handle_message = "bdp-fs-handle-v4" ‖ attester(20) ‖ ctx(32) ‖ lp(seal_id)
//!                                     ‖ u64le(count) ‖ f_fold(32)
//!                                     ‖ u32le(pool_epoch)
//! ```
//!
//! The committee signs a pool's handle with the attestation key of the
//! pool's own epoch, `PK_att(pool_epoch)`, so the epoch in the message names
//! both the claim pool and the key. The message carries no day: the day a
//! settlement is offered under is the one the submitter named and the
//! enclave signed, not one derived from when the seal applied.
//!
//! The enclave builds it to verify the committee's BLS signature before it
//! settles the seal; a verifier that holds the committee's signature (L2,
//! or an operator comparing with the fingerprint service) rebuilds it from
//! the seal alone, since every value but `attester` is on the wire and
//! `attester` is what the deployment registration recovers to.

use crate::wire::push_len_prefixed;

/// Domain of the handle message.
pub const HANDLE_DOMAIN: &[u8] = b"bdp-fs-handle-v4";

/// Build the handle message for a seal of the claim pool `pool_epoch`.
pub fn handle_message(
    attester: &[u8; 20],
    ctx: &[u8; 32],
    seal_id: &[u8],
    count: u64,
    f_fold: &[u8; 32],
    pool_epoch: u32,
) -> Vec<u8> {
    let mut out =
        Vec::with_capacity(HANDLE_DOMAIN.len() + 20 + 32 + 4 + seal_id.len() + 8 + 32 + 4);
    out.extend_from_slice(HANDLE_DOMAIN);
    out.extend_from_slice(attester);
    out.extend_from_slice(ctx);
    push_len_prefixed(&mut out, seal_id);
    out.extend_from_slice(&count.to_le_bytes());
    out.extend_from_slice(f_fold);
    out.extend_from_slice(&pool_epoch.to_le_bytes());
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_layout_is_pinned() {
        let msg = handle_message(&[0xA7; 20], &[0xC7; 32], &[0x51; 2], 3, &[0xF0; 32], 9);
        let mut expected = b"bdp-fs-handle-v4".to_vec();
        expected.extend_from_slice(&[0xA7; 20]);
        expected.extend_from_slice(&[0xC7; 32]);
        expected.extend_from_slice(&[2, 0, 0, 0, 0x51, 0x51]);
        expected.extend_from_slice(&3u64.to_le_bytes());
        expected.extend_from_slice(&[0xF0; 32]);
        expected.extend_from_slice(&9u32.to_le_bytes());
        assert_eq!(msg, expected);
    }

    /// **The cross-repo pin of the v4 handle message**: the fingerprint
    /// service signs, and L2 and the attester library verify, these exact
    /// bytes for these inputs. Attester `0xA7`×20, ctx `0xC7`×32, the
    /// 32-byte seal id below, count 42, fold `0xF0`×32, pool epoch 9.
    #[test]
    fn test_v4_message_matches_the_shared_vector() {
        let seal_id: [u8; 32] =
            hex::decode("10c3e8b104695f5a9ec6401c657e31d8f7bccd06bdd6e0878a1f5f34fe05369b")
                .expect("hex")
                .try_into()
                .expect("32 bytes");
        let msg = handle_message(&[0xA7; 20], &[0xC7; 32], &seal_id, 42, &[0xF0; 32], 9);
        assert_eq!(msg.len(), 16 + 20 + 32 + 4 + 32 + 8 + 32 + 4);
        assert_eq!(
            hex::encode(&msg),
            "6264702d66732d68616e646c652d7634\
             a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7\
             c7c7c7c7c7c7c7c7c7c7c7c7c7c7c7c7c7c7c7c7c7c7c7c7c7c7c7c7c7c7c7c7\
             20000000\
             10c3e8b104695f5a9ec6401c657e31d8f7bccd06bdd6e0878a1f5f34fe05369b\
             2a00000000000000\
             f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0\
             09000000"
        );
    }
}
