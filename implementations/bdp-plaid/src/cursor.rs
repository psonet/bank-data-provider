//! HMAC-protected cursor encoding for Plaid transaction sync.
//!
//! The cursor carries the Plaid sync cursor alongside consent_id and
//! account_id for scope validation. It is base64-encoded JSON with a
//! truncated HMAC-SHA256 tag appended for tamper detection.
//!
//! Format: `base64url(json) + "." + base64url(hmac_tag_16bytes)`

use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use hmac::{Hmac, Mac};
use sha2::Sha256;

use bdp_integration::error::DomainError;

type HmacSha256 = Hmac<Sha256>;

/// Length of the truncated HMAC tag in bytes.
const TAG_LEN: usize = 16;

/// Static HMAC key for cursor signing.
///
/// In a production system this would be derived from the TEE sealing key.
/// For now, a static key is sufficient since cursor tampering only risks
/// a scope validation error (defense-in-depth).
const CURSOR_HMAC_KEY: &[u8] = b"plaid-cursor-integrity-key-v1";

/// Internal cursor state serialized into the opaque cursor string.
///
/// Contains the Plaid sync cursor plus request scope fields for
/// validation on decode.
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub(crate) struct PlaidCursorState {
    /// The Plaid `/transactions/sync` cursor.
    pub plaid_cursor: String,
    /// The consent_id this cursor belongs to.
    pub consent_id: String,
    /// The account_id this cursor is scoped to.
    pub account_id: String,
}

impl PlaidCursorState {
    /// Create a new cursor state.
    pub fn new(plaid_cursor: String, consent_id: String, account_id: String) -> Self {
        Self {
            plaid_cursor,
            consent_id,
            account_id,
        }
    }

    /// Encode the cursor state into an opaque cursor string.
    ///
    /// Format: `base64url(json).base64url(hmac_tag_16)`
    pub fn encode(&self) -> String {
        let json = serde_json::to_string(self).expect("cursor serialization cannot fail");
        let payload = URL_SAFE_NO_PAD.encode(json.as_bytes());

        let mut mac =
            HmacSha256::new_from_slice(CURSOR_HMAC_KEY).expect("HMAC key length is valid");
        mac.update(payload.as_bytes());
        let tag = mac.finalize().into_bytes();
        let tag_b64 = URL_SAFE_NO_PAD.encode(&tag[..TAG_LEN]);

        format!("{}.{}", payload, tag_b64)
    }

    /// Decode and verify an opaque cursor string.
    ///
    /// Returns an error if the format is invalid, the HMAC tag does
    /// not verify, or the JSON payload cannot be deserialized.
    pub fn decode(cursor: &str) -> Result<Self, DomainError> {
        let (payload, tag_b64) =
            cursor
                .rsplit_once('.')
                .ok_or_else(|| DomainError::InvalidCursor {
                    message: "cursor missing HMAC separator".into(),
                })?;

        // Verify HMAC
        let expected_tag =
            URL_SAFE_NO_PAD
                .decode(tag_b64)
                .map_err(|_| DomainError::InvalidCursor {
                    message: "cursor HMAC tag is not valid base64".into(),
                })?;

        let mut mac =
            HmacSha256::new_from_slice(CURSOR_HMAC_KEY).expect("HMAC key length is valid");
        mac.update(payload.as_bytes());
        let computed_tag = mac.finalize().into_bytes();

        if expected_tag.len() != TAG_LEN || computed_tag[..TAG_LEN] != expected_tag[..] {
            return Err(DomainError::InvalidCursor {
                message: "cursor HMAC verification failed".into(),
            });
        }

        // Decode payload
        let json_bytes =
            URL_SAFE_NO_PAD
                .decode(payload)
                .map_err(|_| DomainError::InvalidCursor {
                    message: "cursor payload is not valid base64".into(),
                })?;

        serde_json::from_slice(&json_bytes).map_err(|e| DomainError::InvalidCursor {
            message: format!("cursor JSON deserialization failed: {e}"),
        })
    }

    /// Validate that this cursor matches the expected consent and account.
    pub fn validate_scope(&self, consent_id: &str, account_id: &str) -> bool {
        self.consent_id == consent_id && self.account_id == account_id
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_encode_decode_roundtrip() {
        let state = PlaidCursorState::new(
            "plaid-cursor-abc".into(),
            "consent-123".into(),
            "account-456".into(),
        );

        let encoded = state.encode();
        let decoded = PlaidCursorState::decode(&encoded).unwrap();

        assert_eq!(decoded.plaid_cursor, "plaid-cursor-abc");
        assert_eq!(decoded.consent_id, "consent-123");
        assert_eq!(decoded.account_id, "account-456");
    }

    #[test]
    fn test_encode_is_deterministic() {
        let state =
            PlaidCursorState::new("cursor-x".into(), "consent-1".into(), "account-2".into());

        let a = state.encode();
        let b = state.encode();
        assert_eq!(a, b);
    }

    #[test]
    fn test_decode_tampered_payload_fails() {
        let state =
            PlaidCursorState::new("cursor-x".into(), "consent-1".into(), "account-2".into());
        let encoded = state.encode();

        // Tamper with the payload portion (flip first character)
        let mut chars: Vec<char> = encoded.chars().collect();
        chars[0] = if chars[0] == 'e' { 'f' } else { 'e' };
        let tampered: String = chars.into_iter().collect();

        assert!(PlaidCursorState::decode(&tampered).is_err());
    }

    #[test]
    fn test_decode_invalid_format_fails() {
        assert!(PlaidCursorState::decode("no-separator").is_err());
        assert!(PlaidCursorState::decode("").is_err());
        assert!(PlaidCursorState::decode("a.b.c").is_err()); // rsplit_once takes last dot
    }

    #[test]
    fn test_validate_scope_correct() {
        let state = PlaidCursorState::new("cursor".into(), "consent-1".into(), "account-2".into());

        assert!(state.validate_scope("consent-1", "account-2"));
    }

    #[test]
    fn test_validate_scope_wrong_consent() {
        let state = PlaidCursorState::new("cursor".into(), "consent-1".into(), "account-2".into());

        assert!(!state.validate_scope("consent-wrong", "account-2"));
    }

    #[test]
    fn test_validate_scope_wrong_account() {
        let state = PlaidCursorState::new("cursor".into(), "consent-1".into(), "account-2".into());

        assert!(!state.validate_scope("consent-1", "account-wrong"));
    }
}
