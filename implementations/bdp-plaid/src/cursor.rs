//! Compact binary cursor encoding for Plaid transaction sync.
//!
//! The cursor carries the Plaid `/transactions/sync` cursor as an opaque
//! byte string with a scope hash for consent/account binding and a
//! truncated HMAC-SHA256 tag for tamper detection.
//!
//! ## Wire format
//!
//! ```text
//! base58( scope_hash_8bytes || plaid_cursor_utf8_bytes || hmac_tag_16bytes )
//! ```
//!
//! - `scope_hash` (u64 LE, 8 bytes): hash of `consent_id || "|" || account_id`
//! - `plaid_cursor` (variable bytes): raw Plaid sync cursor as UTF-8
//! - `hmac_tag` (16 bytes): truncated HMAC-SHA256 over the data portion
//!
//! This mirrors the compact binary format used by the Yapily cursor
//! (`bdp-yapily::cursor`), avoiding JSON serialization overhead and
//! double-encoding.

use hmac::{Hmac, Mac};
use sha2::Sha256;

use bdp_integration::error::DomainError;

type HmacSha256 = Hmac<Sha256>;

/// Length of the scope hash in bytes (u64 LE).
const SCOPE_HASH_SIZE: usize = 8;

/// Length of the truncated HMAC tag in bytes.
const HMAC_TAG_SIZE: usize = 16;

/// Minimum cursor byte length: scope_hash + at least 1 byte cursor + HMAC.
const MIN_CURSOR_BYTES: usize = SCOPE_HASH_SIZE + 1 + HMAC_TAG_SIZE;

/// Static HMAC key for cursor signing.
///
/// In a production system this would be derived from the TEE sealing key.
/// For now, a static key is sufficient since cursor tampering only risks
/// a scope validation error (defense-in-depth).
const CURSOR_HMAC_KEY: &[u8] = b"plaid-cursor-integrity-key-v1";

/// Compact cursor state carrying the Plaid sync cursor and a scope hash.
///
/// Unlike the JSON-based predecessor, this struct does not store the full
/// consent_id/account_id strings — only their hash. The full strings are
/// validated via [`validate_scope`](Self::validate_scope) at the call site.
#[derive(Debug, Clone)]
pub(crate) struct PlaidCursorState {
    /// The Plaid `/transactions/sync` cursor (opaque string).
    pub plaid_cursor: String,
    /// Hash of `consent_id || "|" || account_id`.
    pub scope_hash: u64,
}

impl PlaidCursorState {
    /// Create a new cursor state from consent and account identifiers.
    pub fn new_from_consent(plaid_cursor: String, consent_id: &str, account_id: &str) -> Self {
        Self {
            plaid_cursor,
            scope_hash: compute_scope_hash(consent_id, account_id),
        }
    }

    /// Encode the cursor state into a compact base58 string.
    ///
    /// Layout: `scope_hash (8) || plaid_cursor (N) || hmac_tag (16)`
    pub fn encode(&self) -> String {
        let cursor_bytes = self.plaid_cursor.as_bytes();
        let data_size = SCOPE_HASH_SIZE + cursor_bytes.len();

        let mut buf = Vec::with_capacity(data_size + HMAC_TAG_SIZE);
        buf.extend_from_slice(&self.scope_hash.to_le_bytes());
        buf.extend_from_slice(cursor_bytes);

        let mut mac =
            HmacSha256::new_from_slice(CURSOR_HMAC_KEY).expect("HMAC key length is valid");
        mac.update(&buf[..data_size]);
        let tag = mac.finalize().into_bytes();
        buf.extend_from_slice(&tag[..HMAC_TAG_SIZE]);

        b58::encode(&buf)
    }

    /// Decode and verify a base58-encoded cursor string.
    ///
    /// Returns an error if the encoding is invalid, the HMAC tag does
    /// not verify, or the embedded cursor is not valid UTF-8.
    pub fn decode(encoded: &str) -> Result<Self, DomainError> {
        let bytes = b58::decode(encoded).map_err(|_| DomainError::InvalidCursor {
            message: "cursor is not valid base58".into(),
        })?;

        if bytes.len() < MIN_CURSOR_BYTES {
            return Err(DomainError::InvalidCursor {
                message: format!(
                    "cursor too short: {} bytes (minimum {})",
                    bytes.len(),
                    MIN_CURSOR_BYTES,
                ),
            });
        }

        let data_end = bytes.len() - HMAC_TAG_SIZE;

        // Verify HMAC before extracting any data
        let mut mac =
            HmacSha256::new_from_slice(CURSOR_HMAC_KEY).expect("HMAC key length is valid");
        mac.update(&bytes[..data_end]);
        let computed_tag = mac.finalize().into_bytes();

        if computed_tag[..HMAC_TAG_SIZE] != bytes[data_end..] {
            return Err(DomainError::InvalidCursor {
                message: "cursor HMAC verification failed".into(),
            });
        }

        // Extract scope hash (first 8 bytes)
        let scope_hash = u64::from_le_bytes(
            bytes[..SCOPE_HASH_SIZE]
                .try_into()
                .expect("slice is exactly 8 bytes"),
        );

        // Extract plaid cursor (middle bytes, between scope_hash and HMAC)
        let plaid_cursor =
            std::str::from_utf8(&bytes[SCOPE_HASH_SIZE..data_end]).map_err(|_| {
                DomainError::InvalidCursor {
                    message: "cursor payload is not valid UTF-8".into(),
                }
            })?;

        Ok(Self {
            plaid_cursor: plaid_cursor.to_string(),
            scope_hash,
        })
    }

    /// Validate that this cursor matches the expected consent and account.
    pub fn validate_scope(&self, consent_id: &str, account_id: &str) -> bool {
        self.scope_hash == compute_scope_hash(consent_id, account_id)
    }
}

/// Compute a deterministic scope hash from consent_id and account_id.
///
/// Uses HMAC-SHA256 (keyed on [`CURSOR_HMAC_KEY`]) truncated to `u64`
/// for determinism across process restarts. A separator byte prevents
/// collisions between `("ab", "cd")` and `("a", "bcd")`.
pub(crate) fn compute_scope_hash(consent_id: &str, account_id: &str) -> u64 {
    let mut mac = HmacSha256::new_from_slice(CURSOR_HMAC_KEY).expect("HMAC key length is valid");
    mac.update(consent_id.as_bytes());
    mac.update(b"|");
    mac.update(account_id.as_bytes());
    let tag = mac.finalize().into_bytes();
    u64::from_le_bytes([
        tag[0], tag[1], tag[2], tag[3], tag[4], tag[5], tag[6], tag[7],
    ])
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_encode_decode_roundtrip() {
        let state = PlaidCursorState::new_from_consent(
            "CAESJXdFWHpHN0o0YkFIMzR4SnlCQnF6Zm5sUERiNW1LNmlQNEI=".into(),
            "consent-123",
            "account-456",
        );

        let encoded = state.encode();
        let decoded = PlaidCursorState::decode(&encoded).unwrap();

        assert_eq!(decoded.plaid_cursor, state.plaid_cursor);
        assert_eq!(decoded.scope_hash, state.scope_hash);
        assert!(decoded.validate_scope("consent-123", "account-456"));
    }

    #[test]
    fn test_encode_is_deterministic() {
        let state = PlaidCursorState::new_from_consent("cursor-x".into(), "consent-1", "account-2");

        let a = state.encode();
        let b = state.encode();
        assert_eq!(a, b);
    }

    #[test]
    fn test_cursor_is_compact() {
        // A realistic Plaid cursor (~130 chars base64)
        let plaid_cursor = "CAESJXdFWHpHN0o0YkFIMzR4SnlCQnF6Zm5sUERiNW1LNmlQNEI0YkIaCwixgpjNBhDQ9Mg-IgsIsYKYzQYQ0PTIPioLCLGCmM0GEND0yD4";
        let state = PlaidCursorState::new_from_consent(
            plaid_cursor.into(),
            "15549173-460b-434c-ae50-2198ba23cd9a",
            "NKjeBxg47wTRmnyzKKd3s41WVq6wD9Cy1PbJD",
        );

        let encoded = state.encode();
        // Should be significantly smaller than the old JSON-based format (~367 chars)
        assert!(
            encoded.len() < 250,
            "encoded cursor should be compact: {} chars",
            encoded.len()
        );
    }

    #[test]
    fn test_decode_tampered_payload_fails() {
        let state = PlaidCursorState::new_from_consent("cursor-x".into(), "consent-1", "account-2");
        let encoded = state.encode();

        // Tamper with the encoded string (flip a character)
        let mut chars: Vec<char> = encoded.chars().collect();
        // Flip a character in the middle (away from base58 encoding edges)
        let mid = chars.len() / 2;
        chars[mid] = if chars[mid] == 'A' { 'B' } else { 'A' };
        let tampered: String = chars.into_iter().collect();

        assert!(PlaidCursorState::decode(&tampered).is_err());
    }

    #[test]
    fn test_decode_invalid_encoding_fails() {
        // Not valid base58
        assert!(PlaidCursorState::decode("!!!invalid!!!").is_err());
        // Empty string
        assert!(PlaidCursorState::decode("").is_err());
        // Too short (valid base58 but fewer than MIN_CURSOR_BYTES)
        assert!(PlaidCursorState::decode("1111").is_err());
    }

    #[test]
    fn test_validate_scope_correct() {
        let state = PlaidCursorState::new_from_consent("cursor".into(), "consent-1", "account-2");

        assert!(state.validate_scope("consent-1", "account-2"));
    }

    #[test]
    fn test_validate_scope_wrong_consent() {
        let state = PlaidCursorState::new_from_consent("cursor".into(), "consent-1", "account-2");

        assert!(!state.validate_scope("consent-wrong", "account-2"));
    }

    #[test]
    fn test_validate_scope_wrong_account() {
        let state = PlaidCursorState::new_from_consent("cursor".into(), "consent-1", "account-2");

        assert!(!state.validate_scope("consent-1", "account-wrong"));
    }

    #[test]
    fn test_compute_scope_hash_deterministic() {
        let hash1 = compute_scope_hash("consent-123", "account-456");
        let hash2 = compute_scope_hash("consent-123", "account-456");
        assert_eq!(hash1, hash2, "scope hash must be deterministic");
    }

    #[test]
    fn test_scope_hash_different_inputs() {
        let hash1 = compute_scope_hash("consent-123", "account-456");
        let hash2 = compute_scope_hash("consent-123", "account-789");
        let hash3 = compute_scope_hash("consent-999", "account-456");

        assert_ne!(
            hash1, hash2,
            "different account_ids must produce different hashes"
        );
        assert_ne!(
            hash1, hash3,
            "different consent_ids must produce different hashes"
        );
    }

    #[test]
    fn test_scope_hash_separator_prevents_collision() {
        let hash1 = compute_scope_hash("ab", "cd");
        let hash2 = compute_scope_hash("a", "bcd");
        assert_ne!(hash1, hash2, "separator should prevent ambiguous splits");
    }
}
