//! Compact, tamper-evident sync cursor for the Teller provider.
//!
//! Teller has no native delta-sync endpoint, so this is a Path A provider:
//! every sync re-fetches the transaction window and the `TransactionSyncAdapter`
//! diffs it against the previous snapshot. The cursor therefore only needs to
//! carry enough state to resume the window on the next sync — the scope it is
//! bound to, the lower bound to re-fetch from, the window end, and a sequence
//! counter so successive cursors differ. It mirrors the Yapily cursor layout.

use bdp_core::integration::transaction::Cursor;
use chrono::{DateTime, TimeZone, Utc};
use hmac::{Hmac, Mac};
use sha2::Sha256;

/// HMAC key for the cursor integrity tag. A dedicated, provider-scoped key keeps
/// Teller cursors from validating against another provider's cursors.
const PREFIX: &[u8] = b"bdp-teller-cursor:";
const DATA_SIZE: usize = 28;
const HMAC_SIZE: usize = 16;
const CURSOR_SIZE: usize = DATA_SIZE + HMAC_SIZE;

/// Decoded cursor state.
///
/// Layout (little-endian), HMAC-SHA256 truncated to 16 bytes appended:
///   [0..8)   scope_hash      u64 - hash(consent_id || account_id)
///   [8..16)  oldest_mutable  i64 - oldest mutable tx timestamp; 0 = none
///   [16..24) end_timestamp   i64 - window end timestamp
///   [24..28) sequence        u32 - monotonic sync counter
///   [28..44) hmac           [u8;16]
#[derive(Debug, Clone)]
pub struct CursorState {
    pub scope_hash: u64,
    pub oldest_mutable_tx: Option<DateTime<Utc>>,
    pub end_timestamp: DateTime<Utc>,
    pub sequence: u32,
}

impl CursorState {
    pub fn new(
        scope_hash: u64,
        oldest_mutable_tx: Option<DateTime<Utc>>,
        end_timestamp: DateTime<Utc>,
        sequence: u32,
    ) -> Self {
        Self {
            scope_hash,
            oldest_mutable_tx,
            end_timestamp,
            sequence,
        }
    }

    pub fn new_from_consent(
        consent_id: &str,
        account_id: &str,
        oldest_mutable_tx: Option<DateTime<Utc>>,
        end_timestamp: DateTime<Utc>,
        sequence: u32,
    ) -> Self {
        let scope_hash = compute_scope_hash(consent_id, account_id);
        Self::new(scope_hash, oldest_mutable_tx, end_timestamp, sequence)
    }

    /// True if this cursor was issued for the same (consent, account) pair.
    pub fn validate_scope(&self, consent_id: &str, account_id: &str) -> bool {
        self.scope_hash == compute_scope_hash(consent_id, account_id)
    }

    pub fn encode(&self) -> Cursor {
        let oldest_ts = self.oldest_mutable_tx.map_or(0, |ts| ts.timestamp());

        let mut buf = [0u8; CURSOR_SIZE];
        buf[0..8].copy_from_slice(&self.scope_hash.to_le_bytes());
        buf[8..16].copy_from_slice(&oldest_ts.to_le_bytes());
        buf[16..24].copy_from_slice(&self.end_timestamp.timestamp().to_le_bytes());
        buf[24..28].copy_from_slice(&self.sequence.to_le_bytes());

        let mut mac = Hmac::<Sha256>::new_from_slice(PREFIX).expect("valid HMAC key");
        mac.update(&buf[..DATA_SIZE]);
        let tag = mac.finalize().into_bytes();
        buf[DATA_SIZE..].copy_from_slice(&tag[..HMAC_SIZE]);

        b58::encode(&buf)
    }

    pub fn decode(encoded: &Cursor) -> Result<Self, CursorError> {
        let bytes = b58::decode(encoded).map_err(|_| CursorError::InvalidEncoding)?;
        if bytes.len() != CURSOR_SIZE {
            return Err(CursorError::InvalidSize);
        }

        let mut mac =
            Hmac::<Sha256>::new_from_slice(PREFIX).map_err(|_| CursorError::HmacKeyInvalid)?;
        mac.update(&bytes[..DATA_SIZE]);
        let expected = mac.finalize().into_bytes();
        if expected[..HMAC_SIZE] != bytes[DATA_SIZE..] {
            return Err(CursorError::HmacMismatch);
        }

        // Sizes were validated above, so the slice conversions cannot fail.
        let scope_hash =
            u64::from_le_bytes(bytes[0..8].try_into().expect("validated cursor length"));
        let oldest_ts =
            i64::from_le_bytes(bytes[8..16].try_into().expect("validated cursor length"));
        let end_ts = i64::from_le_bytes(bytes[16..24].try_into().expect("validated cursor length"));
        let sequence =
            u32::from_le_bytes(bytes[24..28].try_into().expect("validated cursor length"));

        let end_timestamp = Utc
            .timestamp_opt(end_ts, 0)
            .single()
            .ok_or(CursorError::InvalidEncoding)?;
        let oldest_mutable_tx = match oldest_ts {
            0 => None,
            secs => Utc.timestamp_opt(secs, 0).single(),
        };

        Ok(CursorState {
            scope_hash,
            oldest_mutable_tx,
            end_timestamp,
            sequence,
        })
    }
}

/// Dedicated HMAC key for deterministic scope hashing across restarts.
const SCOPE_HASH_HMAC_KEY: &[u8] = b"teller-scope-hash-v1";

/// Deterministic scope hash from `consent_id` and `account_id`.
///
/// A separator byte prevents collisions between `("ab", "cd")` and
/// `("a", "bcd")`.
fn compute_scope_hash(consent_id: &str, account_id: &str) -> u64 {
    let mut mac =
        Hmac::<Sha256>::new_from_slice(SCOPE_HASH_HMAC_KEY).expect("HMAC key length is valid");
    mac.update(consent_id.as_bytes());
    mac.update(b"|");
    mac.update(account_id.as_bytes());
    let tag = mac.finalize().into_bytes();
    u64::from_le_bytes([
        tag[0], tag[1], tag[2], tag[3], tag[4], tag[5], tag[6], tag[7],
    ])
}

#[derive(Debug, thiserror::Error)]
pub enum CursorError {
    #[error("invalid cursor encoding")]
    InvalidEncoding,
    #[error("invalid cursor size")]
    InvalidSize,
    #[error("cursor integrity check failed")]
    HmacMismatch,
    #[error("cursor hmac key invalid")]
    HmacKeyInvalid,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn roundtrip() {
        let ts = Utc.timestamp_opt(1_671_234_567, 0).single().unwrap();
        let state = CursorState::new_from_consent("consent-123", "acc-456", Some(ts), ts, 7);

        let encoded = state.encode();
        assert!(encoded.len() <= 64, "cursor should stay compact");

        let decoded = CursorState::decode(&encoded).unwrap();
        assert_eq!(decoded.scope_hash, state.scope_hash);
        assert_eq!(decoded.oldest_mutable_tx, state.oldest_mutable_tx);
        assert_eq!(decoded.end_timestamp, state.end_timestamp);
        assert_eq!(decoded.sequence, 7);
    }

    #[test]
    fn scope_validation_matches_only_same_pair() {
        let ts = Utc.timestamp_opt(1_671_234_567, 0).single().unwrap();
        let state = CursorState::new_from_consent("c-1", "a-1", None, ts, 0);
        assert!(state.validate_scope("c-1", "a-1"));
        assert!(!state.validate_scope("c-1", "a-2"));
        assert!(!state.validate_scope("c-2", "a-1"));
    }

    #[test]
    fn different_sequence_produces_different_cursor() {
        let ts = Utc.timestamp_opt(1_671_234_567, 0).single().unwrap();
        let a = CursorState::new_from_consent("c-1", "a-1", Some(ts), ts, 0).encode();
        let b = CursorState::new_from_consent("c-1", "a-1", Some(ts), ts, 1).encode();
        assert_ne!(a, b);
    }

    #[test]
    fn tampered_cursor_rejected() {
        let ts = Utc.timestamp_opt(1_671_234_567, 0).single().unwrap();
        let encoded = CursorState::new_from_consent("c-1", "a-1", None, ts, 0).encode();
        // Flip a byte in the decoded payload and re-encode (no `unsafe` needed):
        // the HMAC tag must then fail to verify.
        let mut bytes = b58::decode(&encoded).unwrap();
        bytes[5] ^= 0x01;
        let tampered = b58::encode(&bytes);
        assert!(CursorState::decode(&tampered).is_err());
    }

    #[test]
    fn separator_prevents_scope_collision() {
        assert_ne!(
            compute_scope_hash("ab", "cd"),
            compute_scope_hash("a", "bcd")
        );
    }
}
