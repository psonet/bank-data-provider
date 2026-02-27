use chrono::{DateTime, TimeZone, Utc};
use std::hash::{Hash, Hasher};

use bdp_core::integration::transaction::Cursor;
use hmac::{Hmac, Mac};
use sha2::Sha256;

// In production, load from config/env.
const PREFIX: &[u8] = b"bdp-yapily-prefix:";
const DATA_SIZE: usize = 24;
const HMAC_SIZE: usize = 16;
const CURSOR_SIZE: usize = DATA_SIZE + HMAC_SIZE;

/// Compact binary cursor — 40 bytes total, ~54 chars base64url.
///
/// Layout:
///   [0..8)   scope_hash     u64 LE - hash(consent_id || account_id)
///   [8..16)  oldest_mutable i64 LE - oldest mutable transaction start; 0 = none
///   [16..24) end_timestamp  i64 LE - end of period timestamp
///   [24..40) hmac          [u8;16] - truncated HMAC-SHA256
#[derive(Debug, Clone)]
pub struct CursorState {
    pub scope_hash: u64,
    pub oldest_mutable_tx: Option<DateTime<Utc>>,
    pub end_timestamp: DateTime<Utc>,
}

impl CursorState {
    pub fn new(
        scope_hash: u64,
        oldest_mutable_tx: Option<DateTime<Utc>>,
        end_timestamp: DateTime<Utc>,
    ) -> Self {
        Self {
            scope_hash,
            oldest_mutable_tx,
            end_timestamp,
        }
    }
    pub fn new_from_consent(
        consent_id: &str,
        account_id: &str,
        oldest_mutable_tx: Option<DateTime<Utc>>,
        end_timestamp: DateTime<Utc>,
    ) -> Self {
        let scope_hash = compute_scope_hash(consent_id, account_id);

        Self::new(scope_hash, oldest_mutable_tx, end_timestamp)
    }

    pub fn validate_scope(&self, consent_id: &str, account_id: &str) -> bool {
        self.scope_hash == compute_scope_hash(consent_id, account_id)
    }

    pub fn encode(&self) -> Cursor {
        let oldest_mutable_tx_ts = match &self.oldest_mutable_tx {
            None => 0,
            Some(ts) => ts.timestamp(),
        };

        let mut buf = [0u8; CURSOR_SIZE];
        buf[0..8].copy_from_slice(&self.scope_hash.to_le_bytes());
        buf[8..16].copy_from_slice(&oldest_mutable_tx_ts.to_le_bytes());
        buf[16..24].copy_from_slice(&self.end_timestamp.timestamp().to_le_bytes());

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
        // Since we checked size already it's safe to unwrap.
        let scope_hash = u64::from_le_bytes(bytes[0..8].try_into().unwrap());
        let oldest_mutable_tx_ts = i64::from_le_bytes(bytes[8..16].try_into().unwrap());
        let end_timestamp_ts = i64::from_le_bytes(bytes[16..24].try_into().unwrap());

        let end_timestamp = Utc
            .timestamp_opt(end_timestamp_ts, 0)
            .single()
            .ok_or(CursorError::InvalidEncoding)?;

        let oldest_mutable_tx = match oldest_mutable_tx_ts {
            0 => None,
            secs => Utc.timestamp_opt(secs, 0).single(),
        };

        Ok(CursorState {
            scope_hash,
            oldest_mutable_tx,
            end_timestamp,
        })
    }
}

fn compute_scope_hash(consent_id: &str, account_id: &str) -> u64 {
    let mut hasher = std::collections::hash_map::DefaultHasher::new();
    consent_id.hash(&mut hasher);
    "|".hash(&mut hasher);
    account_id.hash(&mut hasher);
    hasher.finish()
}

#[derive(Debug)]
pub enum CursorError {
    InvalidEncoding,
    InvalidSize,
    HmacMismatch,
    HmacKeyInvalid,
}

impl std::fmt::Display for CursorError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::InvalidEncoding => write!(f, "invalid cursor base64 encoding"),
            Self::InvalidSize => write!(f, "invalid cursor size"),
            Self::HmacMismatch => write!(f, "cursor integrity check failed"),
            Self::HmacKeyInvalid => write!(f, "cursor hmac key invalid"),
        }
    }
}

impl std::error::Error for CursorError {}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn roundtrip() {
        let ts = Utc.timestamp_opt(1671234567, 0).single().unwrap();

        let state = CursorState::new_from_consent("consent-123", "acc-456", Some(ts), ts);

        let encoded = state.encode();

        assert!(
            encoded.len() <= 56,
            "cursor should be compact: {} chars",
            encoded.len()
        );

        let decoded = CursorState::decode(&encoded).unwrap();

        assert_eq!(decoded.scope_hash, state.scope_hash);
        assert_eq!(decoded.oldest_mutable_tx, state.oldest_mutable_tx);
        assert_eq!(decoded.end_timestamp, state.end_timestamp);
    }

    #[test]
    #[allow(unsafe_code)] // intentional bit-flip to test HMAC tamper detection
    fn tampered_cursor_rejected() {
        let state = CursorState {
            scope_hash: 42,
            oldest_mutable_tx: None,
            end_timestamp: Utc::now(),
        };
        let mut encoded = state.encode();
        unsafe {
            encoded.as_bytes_mut()[10] ^= 0x01;
        }
        assert!(CursorState::decode(&encoded).is_err());
    }
}
