//! Compact binary cursor encoding for Plaid transaction sync.
//!
//! The cursor carries the Plaid `/transactions/sync` cursor as an opaque
//! byte string with a scope hash for consent/account binding, the worldwide
//! day of the sync that issued it, and a truncated HMAC-SHA256 tag under the
//! enclave-held cursor key.
//!
//! ## Wire format
//!
//! ```text
//! base58( scope_hash_8bytes || worldwide_day_4bytes || plaid_cursor_utf8_bytes || hmac_tag_16bytes )
//! ```
//!
//! - `scope_hash` (u64 LE, 8 bytes): hash of `consent_id || "|" || account_id`
//! - `worldwide_day` (u32 LE, 4 bytes): the `YYYYMMDD` day of the sync that
//!   issued the cursor (RFC-0019 B3)
//! - `plaid_cursor` (variable bytes): raw Plaid sync cursor as UTF-8; empty
//!   means "from the beginning of the changelog". In place of an empty one,
//!   a cursor may carry a start bound instead: `0x00 || start_secs (i64 LE)
//!   || start_nanos (u32 LE)`. A Plaid cursor never starts with a NUL byte.
//! - `hmac_tag` (16 bytes): truncated HMAC-SHA256 over the data portion,
//!   under the key the enclave derives (`bdp_sync_adapter::cursor::CursorKeys`)
//!
//! The start bound is the `start_timestamp` of the first sync that issued
//! the cursor before Plaid gave it any cursor: one whose first page held only
//! changes settled after its end (RFC-0019 B4). The next sync reads the
//! changelog from its beginning, as that first sync did, so it filters by
//! the same lower bound.
//!
//! A request must name a later day than its cursor carries, so a cursor
//! chain settles at most one sync per day; the tag is what keeps the
//! submitter from writing another day into it.

use chrono::{DateTime, Utc};
use hmac::{Hmac, Mac};
use sha2::Sha256;

use bdp_integration::error::DomainError;
use bdp_integration::transaction::Cursor;
use bdp_integration::worldwide_day::local_day_ends;
use bdp_sync_adapter::cursor::{ensure_later_day, CursorKeys, PlaidCursor, TAG_SIZE};

use crate::sync_state::Lower;

type HmacSha256 = Hmac<Sha256>;

/// Length of the scope hash in bytes (u64 LE).
const SCOPE_HASH_SIZE: usize = 8;

/// Length of the worldwide day in bytes (u32 LE).
const DAY_SIZE: usize = 4;

/// Minimum cursor byte length: scope_hash + day + HMAC (the Plaid cursor
/// may be empty).
const MIN_CURSOR_BYTES: usize = SCOPE_HASH_SIZE + DAY_SIZE + TAG_SIZE;

/// Marks a payload that carries a start bound in place of a Plaid cursor.
const START_BOUND_MARKER: u8 = 0x00;

/// Length of a start-bound payload: marker + seconds (i64 LE) + nanoseconds
/// (u32 LE).
const START_BOUND_SIZE: usize = 1 + 8 + 4;

/// This provider's label under the enclave-held cursor key.
const CURSOR_DOMAIN: &[u8] = b"bdp-plaid-cursor:";

/// The key the scope hash is computed under. Public: it is in the source,
/// and a hash needs no secret.
const SCOPE_HASH_KEY: &[u8] = b"plaid-cursor-integrity-key-v1";

/// Compact cursor state carrying the Plaid sync cursor, a scope hash and the
/// day of the sync that issued it.
///
/// Unlike the JSON-based predecessor, this struct does not store the full
/// consent_id/account_id strings — only their hash. The full strings are
/// validated via [`validate_scope`](Self::validate_scope) at the call site.
#[derive(Debug, Clone)]
pub(crate) struct PlaidCursorState {
    /// The Plaid `/transactions/sync` cursor (opaque string); empty for the
    /// beginning of the changelog.
    pub plaid_cursor: String,
    /// Hash of `consent_id || "|" || account_id`.
    pub scope_hash: u64,
    /// The `YYYYMMDD` day of the sync that issued the cursor.
    pub worldwide_day: u32,
    /// The lower bound a sync from the beginning of the changelog filters by,
    /// carried only with an empty `plaid_cursor` (see the module docs).
    pub start_bound: Option<DateTime<Utc>>,
}

impl PlaidCursorState {
    /// Create a new cursor state from consent and account identifiers.
    pub fn new_from_consent(
        plaid_cursor: String,
        consent_id: &str,
        account_id: &str,
        worldwide_day: u32,
    ) -> Self {
        Self {
            plaid_cursor,
            scope_hash: compute_scope_hash(consent_id, account_id),
            worldwide_day,
            start_bound: None,
        }
    }

    /// A cursor that resumes from the beginning of the changelog and filters
    /// by `start`: issued by a first sync that holds back everything it read
    /// before Plaid gave it a cursor.
    pub fn from_start(
        start: DateTime<Utc>,
        consent_id: &str,
        account_id: &str,
        worldwide_day: u32,
    ) -> Self {
        Self {
            start_bound: Some(start),
            ..Self::new_from_consent(String::new(), consent_id, account_id, worldwide_day)
        }
    }

    /// The Plaid cursor to resume from, or `None` for the beginning.
    pub fn resume_from(&self) -> Option<String> {
        Some(self.plaid_cursor.clone()).filter(|c| !c.is_empty())
    }

    /// Encode the cursor state into a compact base58 string, tagged under the
    /// enclave-held key.
    ///
    /// Layout: `scope_hash (8) || worldwide_day (4) || plaid_cursor (N) || hmac_tag (16)`,
    /// with the start bound in place of an empty `plaid_cursor` when it has
    /// one.
    pub fn encode(&self, keys: &CursorKeys) -> Result<String, DomainError> {
        let cursor_bytes = self.plaid_cursor.as_bytes();
        let mut buf = Vec::with_capacity(MIN_CURSOR_BYTES + cursor_bytes.len());
        buf.extend_from_slice(&self.scope_hash.to_le_bytes());
        buf.extend_from_slice(&self.worldwide_day.to_le_bytes());
        match self.start_bound {
            Some(start) if cursor_bytes.is_empty() => {
                buf.push(START_BOUND_MARKER);
                buf.extend_from_slice(&start.timestamp().to_le_bytes());
                buf.extend_from_slice(&start.timestamp_subsec_nanos().to_le_bytes());
            }
            _ => buf.extend_from_slice(cursor_bytes),
        }
        let tag = keys.tag(CURSOR_DOMAIN, &buf)?;
        buf.extend_from_slice(&tag);
        Ok(b58::encode(&buf))
    }

    /// Decode and authenticate a base58-encoded cursor string tagged under
    /// the enclave-held key.
    ///
    /// Returns an error if the encoding is invalid, the cursor is too short,
    /// the tag does not verify, or the embedded cursor is not valid UTF-8.
    pub fn decode(encoded: &str, keys: &CursorKeys) -> Result<Self, DomainError> {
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
        let data_end = bytes.len() - TAG_SIZE;
        keys.verify(CURSOR_DOMAIN, &bytes[..data_end], &bytes[data_end..])?;
        Self::parse(&bytes[..data_end])
    }

    fn parse(data: &[u8]) -> Result<Self, DomainError> {
        let scope_hash = u64::from_le_bytes(
            data[..SCOPE_HASH_SIZE]
                .try_into()
                .expect("slice is exactly 8 bytes"),
        );
        let worldwide_day = u32::from_le_bytes(
            data[SCOPE_HASH_SIZE..SCOPE_HASH_SIZE + DAY_SIZE]
                .try_into()
                .expect("slice is exactly 4 bytes"),
        );
        let payload = &data[SCOPE_HASH_SIZE + DAY_SIZE..];
        if payload.first() == Some(&START_BOUND_MARKER) {
            let start = (payload.len() == START_BOUND_SIZE)
                .then(|| {
                    let secs = i64::from_le_bytes(payload[1..9].try_into().expect("8 bytes"));
                    let nanos = u32::from_le_bytes(payload[9..13].try_into().expect("4 bytes"));
                    DateTime::from_timestamp(secs, nanos)
                })
                .flatten()
                .ok_or_else(|| DomainError::InvalidCursor {
                    message: "cursor start bound is malformed".into(),
                })?;
            return Ok(Self {
                plaid_cursor: String::new(),
                scope_hash,
                worldwide_day,
                start_bound: Some(start),
            });
        }
        let plaid_cursor =
            std::str::from_utf8(payload).map_err(|_| DomainError::InvalidCursor {
                message: "cursor payload is not valid UTF-8".into(),
            })?;
        Ok(Self {
            plaid_cursor: plaid_cursor.to_string(),
            scope_hash,
            worldwide_day,
            start_bound: None,
        })
    }

    /// Validate that this cursor matches the expected consent and account.
    pub fn validate_scope(&self, consent_id: &str, account_id: &str) -> bool {
        self.scope_hash == compute_scope_hash(consent_id, account_id)
    }

    /// Refuse a request of `consent_id` whose day is not later than this
    /// cursor's (RFC-0019 B3).
    pub fn ensure_before(&self, consent_id: &str, request_day: u64) -> Result<(), DomainError> {
        ensure_later_day(consent_id, self.worldwide_day, request_day)
    }
}

/// A request's cursor: the date filter's own ([`PlaidCursor`]), or one in
/// the format above, accepted for one sync (RFC-0020 "Compatibility").
#[derive(Debug, Clone)]
pub(crate) enum IncomingCursor {
    Current(PlaidCursor),
    Legacy(PlaidCursorState),
}

impl IncomingCursor {
    /// Decode and authenticate `encoded` in either format.
    pub(crate) fn decode(encoded: &Cursor, keys: &CursorKeys) -> Result<Self, DomainError> {
        match PlaidCursor::decode(encoded, keys) {
            Ok(cursor) => Ok(Self::Current(cursor)),
            Err(_) => PlaidCursorState::decode(encoded, keys).map(Self::Legacy),
        }
    }

    pub(crate) fn validate_scope(&self, consent_id: &str, account_id: &str) -> bool {
        match self {
            Self::Current(cursor) => cursor.validate_scope(consent_id, account_id),
            Self::Legacy(cursor) => cursor.validate_scope(consent_id, account_id),
        }
    }

    /// Refuse a request of `consent_id` whose day is not later than this
    /// cursor's (RFC-0019 B3).
    pub(crate) fn ensure_before(
        &self,
        consent_id: &str,
        request_day: u64,
    ) -> Result<(), DomainError> {
        match self {
            Self::Current(cursor) => cursor.ensure_before(consent_id, request_day),
            Self::Legacy(cursor) => cursor.ensure_before(consent_id, request_day),
        }
    }

    /// The lower bound of a sync that finds no state under this cursor. An
    /// earlier-format cursor carries no window end: the earliest its day allows.
    pub(crate) fn fresh_lower(&self) -> Result<Lower, DomainError> {
        match self {
            Self::Current(cursor) => Ok(Lower::Delivered(cursor.end_timestamp)),
            Self::Legacy(PlaidCursorState {
                start_bound: Some(start),
                ..
            }) => Ok(Lower::Start(*start)),
            Self::Legacy(cursor) => local_day_ends(u64::from(cursor.worldwide_day))
                .map(|(earliest, _)| Lower::Delivered(earliest))
                .ok_or_else(|| DomainError::InvalidCursor {
                    message: "cursor day is not a date".into(),
                }),
        }
    }

    /// The sequence of the cursor a sync from this one issues.
    pub(crate) fn next_sequence(&self) -> u32 {
        match self {
            Self::Current(cursor) => cursor.sequence.saturating_add(1),
            Self::Legacy(_) => 1,
        }
    }
}

/// Compute a deterministic scope hash from consent_id and account_id.
///
/// Uses HMAC-SHA256 (keyed on [`SCOPE_HASH_KEY`]) truncated to `u64`
/// for determinism across process restarts. A separator byte prevents
/// collisions between `("ab", "cd")` and `("a", "bcd")`. A hash, not an
/// integrity tag: its key may be public.
pub(crate) fn compute_scope_hash(consent_id: &str, account_id: &str) -> u64 {
    let mut mac = HmacSha256::new_from_slice(SCOPE_HASH_KEY).expect("HMAC key length is valid");
    mac.update(consent_id.as_bytes());
    mac.update(b"|");
    mac.update(account_id.as_bytes());
    let tag = mac.finalize().into_bytes();
    u64::from_le_bytes([
        tag[0], tag[1], tag[2], tag[3], tag[4], tag[5], tag[6], tag[7],
    ])
}

/// The key every test cursor is issued and read under.
#[cfg(test)]
pub(crate) fn test_keys() -> CursorKeys {
    CursorKeys::installed([0x5C; 32])
}

#[cfg(test)]
mod tests {
    use super::*;

    const DAY: u32 = 20_260_910;

    #[test]
    fn test_encode_decode_roundtrip() {
        let state = PlaidCursorState::new_from_consent(
            "CAESJXdFWHpHN0o0YkFIMzR4SnlCQnF6Zm5sUERiNW1LNmlQNEI=".into(),
            "consent-123",
            "account-456",
            DAY,
        );

        let encoded = state.encode(&test_keys()).unwrap();
        let decoded = PlaidCursorState::decode(&encoded, &test_keys()).unwrap();

        assert_eq!(decoded.plaid_cursor, state.plaid_cursor);
        assert_eq!(decoded.scope_hash, state.scope_hash);
        assert_eq!(decoded.worldwide_day, DAY);
        assert!(decoded.validate_scope("consent-123", "account-456"));
    }

    #[test]
    fn test_an_empty_plaid_cursor_resumes_from_the_beginning() {
        let state = PlaidCursorState::new_from_consent(String::new(), "c-1", "a-1", DAY);
        let decoded =
            PlaidCursorState::decode(&state.encode(&test_keys()).unwrap(), &test_keys()).unwrap();
        assert_eq!(decoded.resume_from(), None);
        assert_eq!(decoded.worldwide_day, DAY);
        assert_eq!(decoded.start_bound, None);
    }

    #[test]
    fn test_a_start_bound_travels_in_place_of_an_empty_plaid_cursor() {
        let start = DateTime::from_timestamp(1_789_000_000, 123_456_789).unwrap();
        let state = PlaidCursorState::from_start(start, "c-1", "a-1", DAY);
        let decoded =
            PlaidCursorState::decode(&state.encode(&test_keys()).unwrap(), &test_keys()).unwrap();
        assert_eq!(decoded.resume_from(), None);
        assert_eq!(decoded.start_bound, Some(start));
        assert_eq!(decoded.worldwide_day, DAY);
        assert!(decoded.validate_scope("c-1", "a-1"));
    }

    #[test]
    fn test_encode_is_deterministic() {
        let state =
            PlaidCursorState::new_from_consent("cursor-x".into(), "consent-1", "account-2", DAY);

        let a = state.encode(&test_keys()).unwrap();
        let b = state.encode(&test_keys()).unwrap();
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
            DAY,
        );

        let encoded = state.encode(&test_keys()).unwrap();
        // Should be significantly smaller than the old JSON-based format (~367 chars)
        assert!(
            encoded.len() < 250,
            "encoded cursor should be compact: {} chars",
            encoded.len()
        );
    }

    #[test]
    fn test_decode_tampered_payload_fails() {
        let state =
            PlaidCursorState::new_from_consent("cursor-x".into(), "consent-1", "account-2", DAY);
        let encoded = state.encode(&test_keys()).unwrap();

        // Tamper with the day, and with the Plaid cursor.
        for byte in [9, 14] {
            let mut bytes = b58::decode(&encoded).unwrap();
            bytes[byte] ^= 0x01;
            assert!(PlaidCursorState::decode(&b58::encode(&bytes), &test_keys()).is_err());
        }
    }

    #[test]
    fn test_another_key_verifies_nothing() {
        let state =
            PlaidCursorState::new_from_consent("cursor-x".into(), "consent-1", "account-2", DAY);
        let encoded = state.encode(&test_keys()).unwrap();
        let other = CursorKeys::installed([0x5D; 32]);
        assert!(PlaidCursorState::decode(&encoded, &other).is_err());
        assert!(matches!(
            PlaidCursorState::new_from_consent("c".into(), "c-1", "a-1", DAY)
                .encode(&CursorKeys::empty()),
            Err(DomainError::Internal { .. })
        ));
    }

    #[test]
    fn test_decode_invalid_encoding_fails() {
        // Not valid base58
        assert!(PlaidCursorState::decode("!!!invalid!!!", &test_keys()).is_err());
        // Empty string
        assert!(PlaidCursorState::decode("", &test_keys()).is_err());
        // Too short (valid base58 but fewer than MIN_CURSOR_BYTES)
        assert!(PlaidCursorState::decode("1111", &test_keys()).is_err());
    }

    /// A cursor tagged under anything but the enclave-held key, such as
    /// one carrying no day under a key compiled into the source, is an
    /// invalid cursor: there is no other format to fall back to.
    #[test]
    fn test_a_cursor_not_tagged_under_the_enclave_key_is_invalid() {
        let mut buf = compute_scope_hash("c-1", "a-2").to_le_bytes().to_vec();
        buf.extend_from_slice(b"plaid-cursor-abc");
        let mut mac = HmacSha256::new_from_slice(SCOPE_HASH_KEY).expect("valid key");
        mac.update(&buf);
        buf.extend_from_slice(&mac.finalize().into_bytes()[..TAG_SIZE]);
        let err = PlaidCursorState::decode(&b58::encode(&buf), &test_keys())
            .expect_err("not this enclave's tag");
        assert!(matches!(err, DomainError::InvalidCursor { .. }), "{err}");
    }

    #[test]
    fn test_a_request_must_name_a_later_day() {
        let state = PlaidCursorState::new_from_consent("c".into(), "c-1", "a-1", DAY);
        assert!(state.ensure_before("c-1", u64::from(DAY) + 1).is_ok());
        assert!(matches!(
            state.ensure_before("c-1", u64::from(DAY)),
            Err(DomainError::WorldwideDayNotAfterCursor {
                cursor_day: DAY,
                requested_day: DAY,
                ..
            })
        ));
    }

    #[test]
    fn test_validate_scope_correct() {
        let state =
            PlaidCursorState::new_from_consent("cursor".into(), "consent-1", "account-2", DAY);

        assert!(state.validate_scope("consent-1", "account-2"));
    }

    #[test]
    fn test_validate_scope_wrong_consent() {
        let state =
            PlaidCursorState::new_from_consent("cursor".into(), "consent-1", "account-2", DAY);

        assert!(!state.validate_scope("consent-wrong", "account-2"));
    }

    #[test]
    fn test_validate_scope_wrong_account() {
        let state =
            PlaidCursorState::new_from_consent("cursor".into(), "consent-1", "account-2", DAY);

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

    fn window_end() -> DateTime<Utc> {
        DateTime::from_timestamp(1_789_100_000, 0).unwrap()
    }

    fn v2(sequence: u32) -> String {
        PlaidCursor::new_from_consent("c-1", "a-1", None, window_end(), sequence, DAY)
            .encode(&test_keys())
            .unwrap()
    }

    fn legacy(plaid_cursor: &str) -> String {
        PlaidCursorState::new_from_consent(plaid_cursor.into(), "c-1", "a-1", DAY)
            .encode(&test_keys())
            .unwrap()
    }

    #[test]
    fn a_v2_cursor_decodes_as_current() {
        let cursor = IncomingCursor::decode(&v2(7), &test_keys()).unwrap();

        assert!(matches!(cursor, IncomingCursor::Current(_)));
        assert!(cursor.validate_scope("c-1", "a-1"));
        assert!(!cursor.validate_scope("c-1", "a-2"));
        assert_eq!(cursor.next_sequence(), 8);
        assert_eq!(
            cursor.fresh_lower().unwrap(),
            Lower::Delivered(window_end())
        );
    }

    #[test]
    fn a_legacy_cursor_decodes_as_legacy() {
        let start = DateTime::from_timestamp(1_789_000_000, 0).unwrap();
        let from_start = PlaidCursorState::from_start(start, "c-1", "a-1", DAY)
            .encode(&test_keys())
            .unwrap();
        let earliest_end = DateTime::parse_from_rfc3339("2026-09-10T10:00:00Z")
            .unwrap()
            .to_utc();
        for (encoded, lower) in [
            (legacy("item-wide-cursor"), Lower::Delivered(earliest_end)),
            (from_start, Lower::Start(start)),
        ] {
            let cursor = IncomingCursor::decode(&encoded, &test_keys()).unwrap();

            assert!(matches!(cursor, IncomingCursor::Legacy(_)));
            assert!(cursor.validate_scope("c-1", "a-1"));
            assert_eq!(cursor.next_sequence(), 1);
            assert_eq!(cursor.fresh_lower().unwrap(), lower);
        }
    }

    #[test]
    fn a_tampered_cursor_is_invalid() {
        for encoded in [v2(1), legacy("p")] {
            let mut bytes = b58::decode(&encoded).unwrap();
            bytes[0] ^= 1;

            let err = IncomingCursor::decode(&b58::encode(&bytes), &test_keys()).unwrap_err();

            assert!(matches!(err, DomainError::InvalidCursor { .. }), "{err:?}");
        }
    }

    #[test]
    fn a_legacy_cursor_never_verifies_as_v2() {
        let encoded = legacy(&"x".repeat(20));
        assert_eq!(b58::decode(&encoded).unwrap().len(), 48, "the v2 size");

        let cursor = IncomingCursor::decode(&encoded, &test_keys()).unwrap();

        assert!(matches!(cursor, IncomingCursor::Legacy(_)));
    }

    #[test]
    fn either_format_needs_a_later_request_day() {
        for encoded in [v2(1), legacy("p")] {
            let cursor = IncomingCursor::decode(&encoded, &test_keys()).unwrap();

            assert!(cursor.ensure_before("c-1", u64::from(DAY)).is_err());
            assert!(cursor.ensure_before("c-1", u64::from(DAY) + 1).is_ok());
        }
    }
}
