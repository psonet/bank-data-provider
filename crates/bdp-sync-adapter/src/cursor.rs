//! Compact, tamper-evident sync cursor shared by the time-windowed providers.
//!
//! Path A providers (Teller, Yapily) have no native delta-sync endpoint: every
//! sync re-fetches the transaction window and the [`TransactionSyncAdapter`]
//! diffs it against the previous snapshot. The cursor therefore only needs to
//! carry enough state to resume the window on the next sync — the scope it is
//! bound to, the lower bound to re-fetch from, the window end, and a sequence
//! counter so successive cursors differ.
//!
//! The wire format is identical across providers; only the two HMAC keys
//! differ, so a cursor issued by one provider never validates against another.
//! Those keys are wire format, not configuration: changing one invalidates
//! every cursor in the field.
//!
//! [`TransactionSyncAdapter`]: crate::TransactionSyncAdapter

use std::marker::PhantomData;

use bdp_core::integration::transaction::Cursor;
use chrono::{DateTime, TimeZone, Utc};
use hmac::{Hmac, Mac};
use sha2::Sha256;

const DATA_SIZE: usize = 28;
const HMAC_SIZE: usize = 16;
const CURSOR_SIZE: usize = DATA_SIZE + HMAC_SIZE;

/// Per-provider key material binding a cursor to the provider that issued it.
pub trait CursorDomain {
    /// HMAC key for the cursor integrity tag.
    const TAG_KEY: &'static [u8];
    /// HMAC key for deterministic scope hashing.
    const SCOPE_KEY: &'static [u8];
}

/// Teller cursor domain.
#[derive(Debug, Clone, Copy)]
pub struct Teller;

impl CursorDomain for Teller {
    const TAG_KEY: &'static [u8] = b"bdp-teller-cursor:";
    const SCOPE_KEY: &'static [u8] = b"teller-scope-hash-v1";
}

/// Yapily cursor domain.
#[derive(Debug, Clone, Copy)]
pub struct Yapily;

impl CursorDomain for Yapily {
    const TAG_KEY: &'static [u8] = b"bdp-yapily-prefix:";
    const SCOPE_KEY: &'static [u8] = b"yapily-scope-hash-v1";
}

/// Cursor state for the Teller provider.
pub type TellerCursor = CursorState<Teller>;

/// Cursor state for the Yapily provider.
pub type YapilyCursor = CursorState<Yapily>;

/// Decoded cursor state — 44 bytes on the wire, ~60 chars base58.
///
/// Layout (little-endian), HMAC-SHA256 truncated to 16 bytes appended:
///   [0..8)   scope_hash      u64 - hash(consent_id || account_id)
///   [8..16)  oldest_mutable  i64 - oldest mutable tx timestamp; 0 = none
///   [16..24) end_timestamp   i64 - window end timestamp
///   [24..28) sequence        u32 - monotonic sync counter
///   [28..44) hmac           [u8;16]
#[derive(Debug, Clone)]
pub struct CursorState<D: CursorDomain> {
    pub scope_hash: u64,
    pub oldest_mutable_tx: Option<DateTime<Utc>>,
    pub end_timestamp: DateTime<Utc>,
    pub sequence: u32,
    domain: PhantomData<D>,
}

impl<D: CursorDomain> CursorState<D> {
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
            domain: PhantomData,
        }
    }

    pub fn new_from_consent(
        consent_id: &str,
        account_id: &str,
        oldest_mutable_tx: Option<DateTime<Utc>>,
        end_timestamp: DateTime<Utc>,
        sequence: u32,
    ) -> Self {
        let scope_hash = compute_scope_hash::<D>(consent_id, account_id);
        Self::new(scope_hash, oldest_mutable_tx, end_timestamp, sequence)
    }

    /// True if this cursor was issued for the same (consent, account) pair.
    pub fn validate_scope(&self, consent_id: &str, account_id: &str) -> bool {
        self.scope_hash == compute_scope_hash::<D>(consent_id, account_id)
    }

    pub fn encode(&self) -> Cursor {
        let oldest_ts = self.oldest_mutable_tx.map_or(0, |ts| ts.timestamp());

        let mut buf = [0u8; CURSOR_SIZE];
        buf[0..8].copy_from_slice(&self.scope_hash.to_le_bytes());
        buf[8..16].copy_from_slice(&oldest_ts.to_le_bytes());
        buf[16..24].copy_from_slice(&self.end_timestamp.timestamp().to_le_bytes());
        buf[24..28].copy_from_slice(&self.sequence.to_le_bytes());

        let mut mac = Hmac::<Sha256>::new_from_slice(D::TAG_KEY).expect("valid HMAC key");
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
            Hmac::<Sha256>::new_from_slice(D::TAG_KEY).map_err(|_| CursorError::HmacKeyInvalid)?;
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

        Ok(Self::new(
            scope_hash,
            oldest_mutable_tx,
            end_timestamp,
            sequence,
        ))
    }
}

/// Deterministic scope hash from `consent_id` and `account_id`.
///
/// HMAC-SHA256 truncated to `u64` for determinism across process restarts.
/// A separator byte prevents collisions between `("ab", "cd")` and
/// `("a", "bcd")`.
fn compute_scope_hash<D: CursorDomain>(consent_id: &str, account_id: &str) -> u64 {
    let mut mac = Hmac::<Sha256>::new_from_slice(D::SCOPE_KEY).expect("HMAC key length is valid");
    mac.update(consent_id.as_bytes());
    mac.update(b"|");
    mac.update(account_id.as_bytes());
    let tag = mac.finalize().into_bytes();
    u64::from_le_bytes([
        tag[0], tag[1], tag[2], tag[3], tag[4], tag[5], tag[6], tag[7],
    ])
}

/// Why a cursor could not be decoded.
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

    fn ts() -> DateTime<Utc> {
        Utc.timestamp_opt(1_671_234_567, 0)
            .single()
            .expect("valid timestamp")
    }

    /// Every property below holds for both provider domains; the outer tests
    /// just instantiate this once per domain.
    fn assert_domain_roundtrips<D: CursorDomain>() {
        let state =
            CursorState::<D>::new_from_consent("consent-123", "acc-456", Some(ts()), ts(), 7);
        let encoded = state.encode();
        assert!(
            encoded.len() <= 64,
            "cursor should stay compact: {} chars",
            encoded.len()
        );

        let decoded = CursorState::<D>::decode(&encoded).expect("decodes");
        assert_eq!(decoded.scope_hash, state.scope_hash);
        assert_eq!(decoded.oldest_mutable_tx, state.oldest_mutable_tx);
        assert_eq!(decoded.end_timestamp, state.end_timestamp);
        assert_eq!(decoded.sequence, 7);

        // No oldest-mutable timestamp round-trips as `None`.
        let none = CursorState::<D>::new_from_consent("c-1", "a-1", None, ts(), 0).encode();
        assert!(CursorState::<D>::decode(&none)
            .expect("decodes")
            .oldest_mutable_tx
            .is_none());

        // Scope binding.
        assert!(state.validate_scope("consent-123", "acc-456"));
        assert!(!state.validate_scope("consent-123", "acc-457"));
        assert!(!state.validate_scope("consent-124", "acc-456"));

        // The sequence counter keeps successive cursors distinct.
        let a = CursorState::<D>::new_from_consent("c-1", "a-1", Some(ts()), ts(), 0).encode();
        let b = CursorState::<D>::new_from_consent("c-1", "a-1", Some(ts()), ts(), 1).encode();
        assert_ne!(a, b);

        // Tampering with the payload invalidates the tag.
        let mut bytes = b58::decode(&a).expect("valid base58");
        bytes[5] ^= 0x01;
        assert!(CursorState::<D>::decode(&b58::encode(&bytes)).is_err());

        // Scope hashing is deterministic and unambiguous.
        assert_eq!(
            compute_scope_hash::<D>("c", "a"),
            compute_scope_hash::<D>("c", "a")
        );
        assert_ne!(
            compute_scope_hash::<D>("ab", "cd"),
            compute_scope_hash::<D>("a", "bcd")
        );
    }

    #[test]
    fn teller_cursor_roundtrips() {
        assert_domain_roundtrips::<Teller>();
    }

    #[test]
    fn yapily_cursor_roundtrips() {
        assert_domain_roundtrips::<Yapily>();
    }

    #[test]
    fn cursor_does_not_validate_across_domains() {
        let teller = TellerCursor::new_from_consent("c-1", "a-1", None, ts(), 0).encode();
        assert!(YapilyCursor::decode(&teller).is_err());
    }

    /// Wire-format guard: these encodings were produced by the per-provider
    /// `cursor.rs` modules this shared one replaced. Cursors issued by the
    /// current release must keep decoding.
    #[test]
    fn wire_format_is_unchanged() {
        let teller = TellerCursor::new_from_consent("consent-123", "acc-456", Some(ts()), ts(), 7);
        assert_eq!(
            teller.encode(),
            "6LFMENckj1jSBV3ZBHbs9MJzmHNJRkQLc5HZU5iBKC61EorJby2ZUKEwZ2sV"
        );
        let yapily = YapilyCursor::new_from_consent("consent-123", "acc-456", Some(ts()), ts(), 0);
        assert_eq!(
            yapily.encode(),
            "2EbGCDkGEVyNSMRo87TeYoEeLVngzwECF96pu3168Spagnf43zVZr5UEY9gA2"
        );
    }
}
