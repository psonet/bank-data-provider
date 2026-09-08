//! The message the deduplication committee signs for a seal (RFC-0015,
//! handle message v3).
//!
//! ```text
//! handle_message = "bdp-fs-handle-v3" ‖ attester(20) ‖ ctx(32) ‖ lp(seal_id)
//!                                     ‖ u64le(count) ‖ f_fold(32)
//!                                     ‖ u32le(fs_epoch) ‖ u64le(worldwide_day)
//! ```
//!
//! The enclave builds it to verify the committee's BLS signature before it
//! signs `settle_sig`; a verifier that holds the committee's signature (L2,
//! or an operator comparing with the fingerprint service) rebuilds it from
//! the seal alone, since every value but `attester` is on the wire and
//! `attester` is what the deployment registration recovers to.

use crate::wire::push_len_prefixed;

/// Domain of the handle message.
pub const HANDLE_DOMAIN: &[u8] = b"bdp-fs-handle-v3";

/// Build the handle message for a seal.
pub fn handle_message(
    attester: &[u8; 20],
    ctx: &[u8; 32],
    seal_id: &[u8],
    count: u64,
    f_fold: &[u8; 32],
    fs_epoch: u32,
    worldwide_day: u64,
) -> Vec<u8> {
    let mut out =
        Vec::with_capacity(HANDLE_DOMAIN.len() + 20 + 32 + 4 + seal_id.len() + 8 + 32 + 4 + 8);
    out.extend_from_slice(HANDLE_DOMAIN);
    out.extend_from_slice(attester);
    out.extend_from_slice(ctx);
    push_len_prefixed(&mut out, seal_id);
    out.extend_from_slice(&count.to_le_bytes());
    out.extend_from_slice(f_fold);
    out.extend_from_slice(&fs_epoch.to_le_bytes());
    out.extend_from_slice(&worldwide_day.to_le_bytes());
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_layout_is_pinned() {
        let msg = handle_message(
            &[0xA7; 20],
            &[0xC7; 32],
            &[0x51; 2],
            3,
            &[0xF0; 32],
            9,
            20_000,
        );
        let mut expected = b"bdp-fs-handle-v3".to_vec();
        expected.extend_from_slice(&[0xA7; 20]);
        expected.extend_from_slice(&[0xC7; 32]);
        expected.extend_from_slice(&[2, 0, 0, 0, 0x51, 0x51]);
        expected.extend_from_slice(&3u64.to_le_bytes());
        expected.extend_from_slice(&[0xF0; 32]);
        expected.extend_from_slice(&9u32.to_le_bytes());
        expected.extend_from_slice(&20_000u64.to_le_bytes());
        assert_eq!(msg, expected);
    }
}
