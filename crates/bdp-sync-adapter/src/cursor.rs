//! Compact, tamper-evident sync cursor shared by the time-windowed providers,
//! and the enclave-held key every provider's cursor is authenticated under.
//!
//! Path A providers (Teller, Yapily) have no native delta-sync endpoint: every
//! sync re-fetches the transaction window and the [`TransactionSyncAdapter`]
//! diffs it against the previous snapshot. The cursor therefore only needs to
//! carry enough state to resume the window on the next sync — the scope it is
//! bound to, the lower bound to re-fetch from, the window end, a sequence
//! counter so successive cursors differ, and the worldwide day of the sync
//! that issued it.
//!
//! # The day, and the key that makes it a fact (RFC-0019 B3)
//!
//! Every cursor a provider issues carries the day (`YYYYMMDD`) its sync
//! settled under, and a request must name a later day than its cursor
//! carries, so a cursor chain settles at most one sync per day. A day retried
//! from the same cursor passes as often as needed, and a cursor the submitter
//! never moved past still carries the last day it saved.
//!
//! The rule rests on a value inside the cursor, so the cursor is MACed under
//! a key only the enclave holds: [`CURSOR_MAC_LABEL`] through
//! `EnclaveOperations::derive_key` (RFC-0010), installed into a
//! [`CursorKeys`] at boot the way the store envelope keys are. A cursor that
//! does not decode or verify under it is an invalid cursor, whatever it was
//! meant to be.
//!
//! The wire format is identical across the time-windowed providers; each MACs
//! under its own label, so a cursor issued by one provider never validates
//! against another.
//!
//! [`TransactionSyncAdapter`]: crate::TransactionSyncAdapter

use std::marker::PhantomData;
use std::sync::{Arc, OnceLock};

use bdp_core::integration::error::DomainError;
use bdp_core::integration::transaction::Cursor;
use chrono::{DateTime, TimeZone, Utc};
use hmac::{Hmac, Mac};
use sha2::Sha256;

/// The derivation label of the cursor MAC key (RFC-0019 B3), passed to
/// `EnclaveOperations::derive_key`. Changing it invalidates every cursor in
/// the field.
pub const CURSOR_MAC_LABEL: &[u8] = b"bdp-cursor-mac-v1";

/// Length of a cursor's truncated HMAC-SHA256 tag.
pub const TAG_SIZE: usize = 16;

/// The cursor MAC key, shared between the boot that installs it and every
/// provider that issues or reads a cursor (RFC-0019 B3).
///
/// Built empty and installed once, after the enclave exists: the key is
/// derived from the enclave secret, so it exists only where the enclave key
/// does. A provider asked to issue or read a cursor before then fails the
/// request rather than fall back to a key anyone could compute.
#[derive(Clone, Default)]
pub struct CursorKeys {
    inner: Arc<Installed>,
}

#[derive(Default)]
struct Installed {
    key: OnceLock<[u8; 32]>,
}

impl std::fmt::Debug for CursorKeys {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CursorKeys")
            .field("installed", &self.inner.key.get().is_some())
            .finish_non_exhaustive()
    }
}

/// Why the cursor keys were not installed.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum CursorKeysError {
    #[error("the cursor MAC key is already installed")]
    AlreadyInstalled,
}

impl CursorKeys {
    /// An empty slot, for [`install`](Self::install) at boot.
    pub fn empty() -> Self {
        Self::default()
    }

    /// A slot holding `mac`: for tests and tools that hold no enclave.
    pub fn installed(mac: [u8; 32]) -> Self {
        let keys = Self::empty();
        // A fresh slot takes its first install.
        let _ = keys.install(mac);
        keys
    }

    /// Install the key derived under [`CURSOR_MAC_LABEL`]. Once.
    ///
    /// # Errors
    ///
    /// [`CursorKeysError::AlreadyInstalled`] on a second install: a key that
    /// changed under a running process would refuse every cursor it issued.
    pub fn install(&self, mac: [u8; 32]) -> Result<(), CursorKeysError> {
        self.inner
            .key
            .set(mac)
            .map_err(|_| CursorKeysError::AlreadyInstalled)
    }

    fn mac(&self, domain: &[u8], data: &[u8]) -> Result<Hmac<Sha256>, CursorError> {
        let key = self.inner.key.get().ok_or(CursorError::KeyNotInstalled)?;
        let mut mac =
            Hmac::<Sha256>::new_from_slice(key).map_err(|_| CursorError::HmacKeyInvalid)?;
        // The provider's label, length-prefixed, then the cursor's data.
        mac.update(
            &u32::try_from(domain.len())
                .unwrap_or(u32::MAX)
                .to_le_bytes(),
        );
        mac.update(domain);
        mac.update(data);
        Ok(mac)
    }

    /// The truncated tag of `data` under the provider label `domain`.
    ///
    /// # Errors
    ///
    /// [`CursorError::KeyNotInstalled`] before boot installed the key.
    pub fn tag(&self, domain: &[u8], data: &[u8]) -> Result<[u8; TAG_SIZE], CursorError> {
        let full = self.mac(domain, data)?.finalize().into_bytes();
        let mut tag = [0u8; TAG_SIZE];
        tag.copy_from_slice(&full[..TAG_SIZE]);
        Ok(tag)
    }

    /// Whether `tag` is the truncated tag of `data` under `domain`, compared
    /// in constant time.
    ///
    /// # Errors
    ///
    /// [`CursorError::KeyNotInstalled`] before boot installed the key, and
    /// [`CursorError::HmacMismatch`] for any other tag.
    pub fn verify(&self, domain: &[u8], data: &[u8], tag: &[u8]) -> Result<(), CursorError> {
        if tag.len() != TAG_SIZE {
            return Err(CursorError::HmacMismatch);
        }
        self.mac(domain, data)?
            .verify_truncated_left(tag)
            .map_err(|_| CursorError::HmacMismatch)
    }
}

/// Refuse a request of `consent_id` whose day is not later than its
/// cursor's (RFC-0019 B3).
///
/// # Errors
///
/// [`DomainError::WorldwideDayNotAfterCursor`] (`INVALID_ARGUMENT`, typed
/// `WorldwideDayNotAfterCursorError`) when `request_day` is at or before
/// `cursor_day`.
pub fn ensure_later_day(
    consent_id: &str,
    cursor_day: u32,
    request_day: u64,
) -> Result<(), DomainError> {
    match u32::try_from(request_day) {
        // At or before a `u32` day, so it fits one.
        Ok(requested_day) if requested_day <= cursor_day => {
            Err(DomainError::WorldwideDayNotAfterCursor {
                consent_id: consent_id.to_string(),
                cursor_day,
                requested_day,
            })
        }
        _ => Ok(()),
    }
}

/// The request's day as a cursor stores it.
///
/// # Errors
///
/// [`DomainError::InvalidRequest`] for a day that does not fit, which the
/// gRPC layer's date check already refused.
pub fn cursor_day(request_day: u64) -> Result<u32, DomainError> {
    u32::try_from(request_day).map_err(|_| DomainError::InvalidRequest {
        message: format!("worldwide_day {request_day} is not a YYYYMMDD date"),
    })
}

/// Size of the data a cursor carries.
const DATA_SIZE: usize = 32;
/// Size of a cursor.
const CURSOR_SIZE: usize = DATA_SIZE + TAG_SIZE;

/// Per-provider labels binding a cursor to the provider that issued it.
pub trait CursorDomain {
    /// The provider's label under the enclave-held MAC key.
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

/// Plaid cursor domain (RFC-0020). Its label differs from the earlier Plaid
/// cursor's, so neither format ever verifies as the other.
#[derive(Debug, Clone, Copy)]
pub struct Plaid;

impl CursorDomain for Plaid {
    const TAG_KEY: &'static [u8] = b"bdp-plaid-cursor-v2:";
    const SCOPE_KEY: &'static [u8] = b"plaid-scope-hash-v1";
}

/// Cursor state for the Teller provider.
pub type TellerCursor = CursorState<Teller>;

/// Cursor state for the Yapily provider.
pub type YapilyCursor = CursorState<Yapily>;

/// Cursor state for the Plaid provider (RFC-0020).
pub type PlaidCursor = CursorState<Plaid>;

/// Decoded cursor state — 48 bytes on the wire, ~66 chars base58.
///
/// Layout (little-endian), HMAC-SHA256 under the enclave-held cursor key
/// ([`CursorKeys`]) truncated to 16 bytes appended:
///   [0..8)   scope_hash      u64 - hash(consent_id || account_id)
///   [8..16)  oldest_mutable  i64 - oldest mutable tx timestamp; 0 = none
///   [16..24) end_timestamp   i64 - window end timestamp
///   [24..28) sequence        u32 - monotonic sync counter
///   [28..32) worldwide_day   u32 - YYYYMMDD day of the sync that issued it
///   [32..48) hmac           [u8;16]
#[derive(Debug, Clone)]
pub struct CursorState<D: CursorDomain> {
    pub scope_hash: u64,
    pub oldest_mutable_tx: Option<DateTime<Utc>>,
    pub end_timestamp: DateTime<Utc>,
    pub sequence: u32,
    /// The worldwide day (`YYYYMMDD`) of the sync that issued the cursor.
    pub worldwide_day: u32,
    domain: PhantomData<D>,
}

impl<D: CursorDomain> CursorState<D> {
    pub fn new(
        scope_hash: u64,
        oldest_mutable_tx: Option<DateTime<Utc>>,
        end_timestamp: DateTime<Utc>,
        sequence: u32,
        worldwide_day: u32,
    ) -> Self {
        Self {
            scope_hash,
            oldest_mutable_tx,
            end_timestamp,
            sequence,
            worldwide_day,
            domain: PhantomData,
        }
    }

    pub fn new_from_consent(
        consent_id: &str,
        account_id: &str,
        oldest_mutable_tx: Option<DateTime<Utc>>,
        end_timestamp: DateTime<Utc>,
        sequence: u32,
        worldwide_day: u32,
    ) -> Self {
        let scope_hash = compute_scope_hash::<D>(consent_id, account_id);
        Self::new(
            scope_hash,
            oldest_mutable_tx,
            end_timestamp,
            sequence,
            worldwide_day,
        )
    }

    /// True if this cursor was issued for the same (consent, account) pair.
    pub fn validate_scope(&self, consent_id: &str, account_id: &str) -> bool {
        self.scope_hash == compute_scope_hash::<D>(consent_id, account_id)
    }

    /// Refuse a request of `consent_id` whose day is not later than this
    /// cursor's ([`ensure_later_day`]).
    ///
    /// # Errors
    ///
    /// [`DomainError::WorldwideDayNotAfterCursor`] when `request_day` is not
    /// later.
    pub fn ensure_before(&self, consent_id: &str, request_day: u64) -> Result<(), DomainError> {
        ensure_later_day(consent_id, self.worldwide_day, request_day)
    }

    fn data(&self) -> [u8; DATA_SIZE] {
        let oldest_ts = self.oldest_mutable_tx.map_or(0, |ts| ts.timestamp());
        let mut buf = [0u8; DATA_SIZE];
        buf[0..8].copy_from_slice(&self.scope_hash.to_le_bytes());
        buf[8..16].copy_from_slice(&oldest_ts.to_le_bytes());
        buf[16..24].copy_from_slice(&self.end_timestamp.timestamp().to_le_bytes());
        buf[24..28].copy_from_slice(&self.sequence.to_le_bytes());
        buf[28..32].copy_from_slice(&self.worldwide_day.to_le_bytes());
        buf
    }

    /// Encode and tag under the enclave-held key.
    ///
    /// # Errors
    ///
    /// [`CursorError::KeyNotInstalled`] before boot installed the key.
    pub fn encode(&self, keys: &CursorKeys) -> Result<Cursor, CursorError> {
        let data = self.data();
        let tag = keys.tag(D::TAG_KEY, &data)?;
        let mut buf = [0u8; CURSOR_SIZE];
        buf[..DATA_SIZE].copy_from_slice(&data);
        buf[DATA_SIZE..].copy_from_slice(&tag);
        Ok(b58::encode(&buf))
    }

    /// Decode and authenticate a cursor tagged under the enclave-held key.
    ///
    /// # Errors
    ///
    /// A cursor that does not decode or verify.
    pub fn decode(encoded: &Cursor, keys: &CursorKeys) -> Result<Self, CursorError> {
        let bytes = b58::decode(encoded).map_err(|_| CursorError::InvalidEncoding)?;
        if bytes.len() != CURSOR_SIZE {
            return Err(CursorError::InvalidSize);
        }
        keys.verify(D::TAG_KEY, &bytes[..DATA_SIZE], &bytes[DATA_SIZE..])?;
        Self::parse(&bytes)
    }

    /// Read a cursor's fields **without authenticating it**: for a batch
    /// state built before the provider, which holds the key, sees the
    /// request. A provider [`decode`](Self::decode)s the same cursor before
    /// it acts on anything read here.
    ///
    /// # Errors
    ///
    /// A cursor that does not decode.
    pub fn peek(encoded: &Cursor) -> Result<Self, CursorError> {
        let bytes = b58::decode(encoded).map_err(|_| CursorError::InvalidEncoding)?;
        Self::parse(&bytes)
    }

    fn parse(bytes: &[u8]) -> Result<Self, CursorError> {
        if bytes.len() != CURSOR_SIZE {
            return Err(CursorError::InvalidSize);
        }
        let worldwide_day = u32::from_le_bytes(
            bytes[28..32]
                .try_into()
                .map_err(|_| CursorError::InvalidSize)?,
        );
        let field = |range: std::ops::Range<usize>| -> Result<[u8; 8], CursorError> {
            bytes[range]
                .try_into()
                .map_err(|_| CursorError::InvalidSize)
        };
        let scope_hash = u64::from_le_bytes(field(0..8)?);
        let oldest_ts = i64::from_le_bytes(field(8..16)?);
        let end_ts = i64::from_le_bytes(field(16..24)?);
        let sequence = u32::from_le_bytes(
            bytes[24..28]
                .try_into()
                .map_err(|_| CursorError::InvalidSize)?,
        );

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
            worldwide_day,
        ))
    }
}

/// Deterministic scope hash from `consent_id` and `account_id`.
///
/// HMAC-SHA256 truncated to `u64` for determinism across process restarts.
/// A separator byte prevents collisions between `("ab", "cd")` and
/// `("a", "bcd")`. A hash, not an integrity tag: its key may be public.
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

/// Why a cursor could not be decoded or issued.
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
    /// The enclave-held key is not installed yet.
    #[error("the cursor key is not installed")]
    KeyNotInstalled,
}

impl From<CursorError> for DomainError {
    fn from(e: CursorError) -> Self {
        match e {
            // The deployment's fault, not the request's.
            CursorError::KeyNotInstalled | CursorError::HmacKeyInvalid => DomainError::Internal {
                message: e.to_string(),
            },
            _ => DomainError::InvalidCursor {
                message: e.to_string(),
            },
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ts() -> DateTime<Utc> {
        Utc.timestamp_opt(1_671_234_567, 0)
            .single()
            .expect("valid timestamp")
    }

    const DAY: u32 = 20_260_910;

    fn keys() -> CursorKeys {
        CursorKeys::installed([0x5C; 32])
    }

    /// Every property below holds for both provider domains; the outer tests
    /// just instantiate this once per domain.
    fn assert_domain_roundtrips<D: CursorDomain>() {
        let keys = keys();
        let state =
            CursorState::<D>::new_from_consent("consent-123", "acc-456", Some(ts()), ts(), 7, DAY);
        let encoded = state.encode(&keys).expect("installed");
        assert!(
            encoded.len() <= 70,
            "cursor should stay compact: {} chars",
            encoded.len()
        );

        let decoded = CursorState::<D>::decode(&encoded, &keys).expect("decodes");
        assert_eq!(decoded.scope_hash, state.scope_hash);
        assert_eq!(decoded.oldest_mutable_tx, state.oldest_mutable_tx);
        assert_eq!(decoded.end_timestamp, state.end_timestamp);
        assert_eq!(decoded.sequence, 7);
        assert_eq!(decoded.worldwide_day, DAY);
        let peeked = CursorState::<D>::peek(&encoded).expect("parses");
        assert_eq!(peeked.worldwide_day, DAY);

        // No oldest-mutable timestamp round-trips as `None`.
        let none = CursorState::<D>::new_from_consent("c-1", "a-1", None, ts(), 0, DAY)
            .encode(&keys)
            .expect("installed");
        assert!(CursorState::<D>::decode(&none, &keys)
            .expect("decodes")
            .oldest_mutable_tx
            .is_none());

        // Scope binding.
        assert!(state.validate_scope("consent-123", "acc-456"));
        assert!(!state.validate_scope("consent-123", "acc-457"));
        assert!(!state.validate_scope("consent-124", "acc-456"));

        // The sequence counter keeps successive cursors distinct.
        let a = CursorState::<D>::new_from_consent("c-1", "a-1", Some(ts()), ts(), 0, DAY)
            .encode(&keys)
            .expect("installed");
        let b = CursorState::<D>::new_from_consent("c-1", "a-1", Some(ts()), ts(), 1, DAY)
            .encode(&keys)
            .expect("installed");
        assert_ne!(a, b);

        // Tampering with the payload — the day included — invalidates the tag.
        for byte in [5, 29] {
            let mut bytes = b58::decode(&a).expect("valid base58");
            bytes[byte] ^= 0x01;
            assert!(CursorState::<D>::decode(&b58::encode(&bytes), &keys).is_err());
        }

        // Another key — a submitter's guess, or another deployment's enclave —
        // verifies nothing.
        let other = CursorKeys::installed([0x5D; 32]);
        assert!(matches!(
            CursorState::<D>::decode(&a, &other),
            Err(CursorError::HmacMismatch)
        ));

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
        let keys = keys();
        let teller = TellerCursor::new_from_consent("c-1", "a-1", None, ts(), 0, DAY)
            .encode(&keys)
            .expect("installed");
        assert!(YapilyCursor::decode(&teller, &keys).is_err());
    }

    #[test]
    fn nothing_is_issued_or_read_before_the_key_is_installed() {
        let empty = CursorKeys::empty();
        let state = TellerCursor::new_from_consent("c-1", "a-1", None, ts(), 0, DAY);
        assert!(matches!(
            state.encode(&empty),
            Err(CursorError::KeyNotInstalled)
        ));
        let encoded = state.encode(&keys()).expect("installed");
        assert!(matches!(
            TellerCursor::decode(&encoded, &empty),
            Err(CursorError::KeyNotInstalled)
        ));
        // Installed once; a second key would refuse every cursor the first
        // issued.
        empty.install([1; 32]).expect("first install");
        assert_eq!(
            empty.install([2; 32]),
            Err(CursorKeysError::AlreadyInstalled)
        );
    }

    /// A cursor of any other length, such as one carrying no day, is an
    /// invalid cursor: there is no other format to fall back to.
    #[test]
    fn a_cursor_of_another_size_is_invalid() {
        let encoded = TellerCursor::new_from_consent("c-1", "a-1", None, ts(), 0, DAY)
            .encode(&keys())
            .expect("installed");
        let mut bytes = b58::decode(&encoded).expect("valid base58");
        bytes.truncate(28);
        bytes.extend_from_slice(&[0; TAG_SIZE]);
        let err = TellerCursor::decode(&b58::encode(&bytes), &keys()).expect_err("44 bytes");
        assert!(matches!(err, CursorError::InvalidSize), "{err}");
        assert!(matches!(
            DomainError::from(err),
            DomainError::InvalidCursor { .. }
        ));
    }

    /// RFC-0019 B3: days move forward along a cursor chain.
    #[test]
    fn a_request_must_name_a_later_day_than_its_cursor() {
        let state = TellerCursor::new_from_consent("c-1", "a-1", None, ts(), 0, DAY);
        assert!(state.ensure_before("c-1", u64::from(DAY) + 1).is_ok());
        // A day past what a cursor can hold is later than any cursor's.
        assert!(state.ensure_before("c-1", u64::MAX).is_ok());
        for day in [DAY, DAY - 1] {
            let err = state
                .ensure_before("c-1", u64::from(day))
                .expect_err("not later");
            assert!(
                matches!(
                    &err,
                    DomainError::WorldwideDayNotAfterCursor {
                        consent_id,
                        cursor_day: DAY,
                        requested_day,
                    } if consent_id == "c-1" && *requested_day == day
                ),
                "{err:?}"
            );
        }
    }
}
