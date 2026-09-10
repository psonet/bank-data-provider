//! Protobuf on-disk representation for consent records.
//!
//! `ConsentRecord` is persisted as a hand-written [`prost`] message
//! ([`ConsentRecordProto`]) rather than via a `.proto` file. Field-number
//! evolution gives non-breaking schema changes: add a field with a new tag and
//! old readers skip it while new readers default it.
//!
//! Representation decisions (see design discussion):
//! - timestamps → `int64` epoch **milliseconds**
//! - `consent_id` / `installation_id` / `institution_id` → `string`
//! - `provider_data` → opaque `bytes` (each provider serializes its own `D`;
//!   here it round-trips through self-describing CBOR under the same format
//!   tag as other stored records — `PDAT` ‖ version 1 ‖ CBOR body — and is
//!   never interpreted by the store. Self-describing means a provider can add
//!   a field or drop an `Option` one without a format version bump: an
//!   unknown field is skipped and an absent `Option` defaults to `None`.)
//! - durations → `int64` **seconds**
//! - domain enums → proto enums carried as `i32`
//!
//! Proto enum numbers are independent of the domain `repr` discriminants; the
//! mapping is explicit in this module.

use chrono::{DateTime, Duration, Utc};
use prost::Message;
use url::Url;

use bdp_core::consent::{
    AuthorizedConsentState, AwaitingAuthorizationConsentState, ConsentErrorCode, ConsentFeature,
    ConsentRecord, ConsentRecordState, ErrorConsentState, ExpiredConsentState,
    ReauthorizationRequiredConsentState, RevokedConsentState,
};
use bdp_integration::bank_identifier::BankIdentifierScheme;
use bdp_integration::error::DomainError;
use bdp_integration::processing_version::ProcessingVersion;

use crate::versioned;

/// Format tag of the opaque `provider_data` body (AR-5).
const PROVIDER_DATA_MAGIC: &[u8; 4] = b"PDAT";
/// Body version: bumped only if the framing changes, not the provider's fields.
const PROVIDER_DATA_VERSION: u8 = 1;

// ── Proto messages ────────────────────────────────────────────────────────

#[derive(Clone, PartialEq, Message)]
pub struct ConsentRecordProto {
    #[prost(string, tag = "1")]
    pub consent_id: String,
    #[prost(string, tag = "2")]
    pub installation_id: String,
    #[prost(string, tag = "3")]
    pub institution_id: String,
    #[prost(int64, tag = "4")]
    pub created_at_ms: i64,
    #[prost(int64, tag = "5")]
    pub updated_at_ms: i64,
    #[prost(enumeration = "ProcessingVersionProto", tag = "6")]
    pub processing_version: i32,
    #[prost(enumeration = "BankSchemeProto", tag = "7")]
    pub bank_identifier_scheme: i32,
    #[prost(string, tag = "8")]
    pub redirect_url: String,
    #[prost(enumeration = "ConsentFeatureProto", repeated, tag = "9")]
    pub features: Vec<i32>,
    #[prost(bytes = "vec", tag = "10")]
    pub provider_data: Vec<u8>, // opaque
    #[prost(oneof = "ConsentStateProto", tags = "20, 21, 22, 23, 24, 25")]
    pub state: Option<ConsentStateProto>,
}

#[derive(Clone, PartialEq, prost::Oneof)]
pub enum ConsentStateProto {
    #[prost(message, tag = "20")]
    AwaitingAuthorization(AwaitingAuthProto),
    #[prost(message, tag = "21")]
    Authorized(AuthorizedProto),
    #[prost(message, tag = "22")]
    Error(ErrorProto),
    #[prost(message, tag = "23")]
    Revoked(RevokedProto),
    #[prost(message, tag = "24")]
    Expired(ExpiredProto),
    #[prost(message, tag = "25")]
    ReauthorizationRequired(ReauthProto),
}

#[derive(Clone, PartialEq, Message)]
pub struct AwaitingAuthProto {
    #[prost(string, tag = "1")]
    pub provider_ref: String,
    #[prost(int64, tag = "2")]
    pub authorization_url_expires_at_ms: i64,
}

#[derive(Clone, PartialEq, Message)]
pub struct AuthorizedProto {
    #[prost(int64, tag = "1")]
    pub authorized_at_ms: i64,
    #[prost(int64, tag = "2")]
    pub expires_at_ms: i64,
}

#[derive(Clone, PartialEq, Message)]
pub struct ErrorProto {
    #[prost(int64, tag = "1")]
    pub failed_at_ms: i64,
    #[prost(enumeration = "ConsentErrorCodeProto", tag = "2")]
    pub error_code: i32,
    #[prost(string, tag = "3")]
    pub error_detail: String,
}

#[derive(Clone, PartialEq, Message)]
pub struct RevokedProto {
    #[prost(int64, tag = "1")]
    pub revoked_at_ms: i64,
    #[prost(int64, tag = "2")]
    pub was_active_for_secs: i64,
}

#[derive(Clone, PartialEq, Message)]
pub struct ExpiredProto {
    #[prost(int64, tag = "1")]
    pub expired_at_ms: i64,
    #[prost(int64, tag = "2")]
    pub was_active_for_secs: i64,
}

#[derive(Clone, PartialEq, Message)]
pub struct ReauthProto {
    #[prost(int64, tag = "1")]
    pub requested_at_ms: i64,
    #[prost(int64, tag = "2")]
    pub was_active_for_secs: i64,
}

// ── Proto enums ─────────────────────────────────────────────────────────────

#[derive(Clone, Copy, Debug, PartialEq, Eq, prost::Enumeration)]
#[repr(i32)]
pub enum ProcessingVersionProto {
    Unspecified = 0,
    // 1 reserved: the retired V0 ("legacy") processing version.
    WithBankIdentifierScheme = 2,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, prost::Enumeration)]
#[repr(i32)]
pub enum BankSchemeProto {
    Unspecified = 0,
    Bic = 1,
    Aba = 2,
    Aubsb = 3,
    Cacpa = 4,
    Cnaps = 5,
    Hkncc = 6,
    Infsc = 7,
    Jpzgn = 8,
    Nzncc = 9,
    Rucbc = 10,
    Sgibg = 11,
    Zancc = 12,
    Twncc = 13,
    Clabe = 14,
    Cbu = 15,
    Dbc = 16,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, prost::Enumeration)]
#[repr(i32)]
pub enum ConsentFeatureProto {
    Unspecified = 0,
    Extension = 1,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, prost::Enumeration)]
#[repr(i32)]
pub enum ConsentErrorCodeProto {
    Unspecified = 0,
    Unknown = 1,
    UrlExpired = 2,
    UnexpectedBank = 3,
    ProviderError = 4,
    UserActionRequired = 5,
    UserCancelled = 6,
    BankRejected = 7,
    BankUnavailable = 8,
    UnsupportedInstitution = 9,
}

// ── Public codec entry points ─────────────────────────────────────────────

/// Encode a consent record to its protobuf on-disk form.
pub fn encode<D: serde::Serialize + Clone>(
    record: &ConsentRecord<D>,
) -> Result<Vec<u8>, DomainError> {
    Ok(to_proto(record)?.encode_to_vec())
}

/// Decode a consent record from its protobuf on-disk form.
pub fn decode<D: serde::de::DeserializeOwned + Clone>(
    bytes: &[u8],
) -> Result<ConsentRecord<D>, DomainError> {
    let proto = ConsentRecordProto::decode(bytes).map_err(|e| DomainError::Internal {
        message: format!("consent proto decode: {e}"),
    })?;
    from_proto(proto)
}

// ── Record conversions ──────────────────────────────────────────────────────

fn to_proto<D: serde::Serialize + Clone>(
    r: &ConsentRecord<D>,
) -> Result<ConsentRecordProto, DomainError> {
    Ok(ConsentRecordProto {
        consent_id: r.consent_id.clone(),
        installation_id: r.installation_id.clone(),
        institution_id: r.institution_id.clone(),
        created_at_ms: r.created_at.timestamp_millis(),
        updated_at_ms: r.updated_at.timestamp_millis(),
        processing_version: processing_version_to_proto(r.processing_version) as i32,
        bank_identifier_scheme: bank_scheme_to_proto(r.bank_identifier_scheme) as i32,
        redirect_url: r.redirect_url.to_string(),
        features: r
            .features
            .iter()
            .map(|f| feature_to_proto(*f) as i32)
            .collect(),
        provider_data: versioned::serialize_cbor(
            PROVIDER_DATA_MAGIC,
            PROVIDER_DATA_VERSION,
            &r.provider_data,
        )?,
        state: Some(state_to_proto(&r.state)),
    })
}

fn from_proto<D: serde::de::DeserializeOwned + Clone>(
    p: ConsentRecordProto,
) -> Result<ConsentRecord<D>, DomainError> {
    Ok(ConsentRecord {
        consent_id: p.consent_id,
        installation_id: p.installation_id,
        institution_id: p.institution_id,
        created_at: ms_to_datetime(p.created_at_ms, "created_at")?,
        updated_at: ms_to_datetime(p.updated_at_ms, "updated_at")?,
        processing_version: processing_version_from_proto(p.processing_version)?,
        bank_identifier_scheme: bank_scheme_from_proto(p.bank_identifier_scheme)?,
        redirect_url: Url::parse(&p.redirect_url).map_err(|e| DomainError::Internal {
            message: format!("stored redirect_url is invalid: {e}"),
        })?,
        features: p
            .features
            .into_iter()
            .map(feature_from_proto)
            .collect::<Result<Vec<_>, _>>()?,
        provider_data: versioned::deserialize_cbor(
            PROVIDER_DATA_MAGIC,
            PROVIDER_DATA_VERSION,
            &p.provider_data,
        )?,
        state: state_from_proto(p.state.ok_or_else(|| DomainError::Internal {
            message: "consent record missing state".to_string(),
        })?)?,
    })
}

// ── State conversions ─────────────────────────────────────────────────────

fn state_to_proto(s: &ConsentRecordState) -> ConsentStateProto {
    match s {
        ConsentRecordState::AwaitingAuthorization(a) => {
            ConsentStateProto::AwaitingAuthorization(AwaitingAuthProto {
                provider_ref: a.provider_ref.clone(),
                authorization_url_expires_at_ms: a.authorization_url_expires_at.timestamp_millis(),
            })
        }
        ConsentRecordState::Authorized(a) => ConsentStateProto::Authorized(AuthorizedProto {
            authorized_at_ms: a.authorized_at.timestamp_millis(),
            expires_at_ms: a.expires_at.timestamp_millis(),
        }),
        ConsentRecordState::Error(e) => ConsentStateProto::Error(ErrorProto {
            failed_at_ms: e.failed_at.timestamp_millis(),
            error_code: error_code_to_proto(e.error_code) as i32,
            error_detail: e.error_detail.clone(),
        }),
        ConsentRecordState::Revoked(r) => ConsentStateProto::Revoked(RevokedProto {
            revoked_at_ms: r.revoked_at.timestamp_millis(),
            was_active_for_secs: r.was_active_for.num_seconds(),
        }),
        ConsentRecordState::Expired(e) => ConsentStateProto::Expired(ExpiredProto {
            expired_at_ms: e.expired_at.timestamp_millis(),
            was_active_for_secs: e.was_active_for.num_seconds(),
        }),
        ConsentRecordState::ReauthorizationRequired(r) => {
            ConsentStateProto::ReauthorizationRequired(ReauthProto {
                requested_at_ms: r.requested_at.timestamp_millis(),
                was_active_for_secs: r.was_active_for.num_seconds(),
            })
        }
    }
}

fn state_from_proto(s: ConsentStateProto) -> Result<ConsentRecordState, DomainError> {
    Ok(match s {
        ConsentStateProto::AwaitingAuthorization(a) => {
            ConsentRecordState::AwaitingAuthorization(AwaitingAuthorizationConsentState {
                provider_ref: a.provider_ref,
                authorization_url_expires_at: ms_to_datetime(
                    a.authorization_url_expires_at_ms,
                    "authorization_url_expires_at",
                )?,
            })
        }
        ConsentStateProto::Authorized(a) => {
            ConsentRecordState::Authorized(AuthorizedConsentState {
                authorized_at: ms_to_datetime(a.authorized_at_ms, "authorized_at")?,
                expires_at: ms_to_datetime(a.expires_at_ms, "expires_at")?,
            })
        }
        ConsentStateProto::Error(e) => ConsentRecordState::Error(ErrorConsentState {
            failed_at: ms_to_datetime(e.failed_at_ms, "failed_at")?,
            error_code: error_code_from_proto(e.error_code)?,
            error_detail: e.error_detail,
        }),
        ConsentStateProto::Revoked(r) => ConsentRecordState::Revoked(RevokedConsentState {
            revoked_at: ms_to_datetime(r.revoked_at_ms, "revoked_at")?,
            was_active_for: Duration::seconds(r.was_active_for_secs),
        }),
        ConsentStateProto::Expired(e) => ConsentRecordState::Expired(ExpiredConsentState {
            expired_at: ms_to_datetime(e.expired_at_ms, "expired_at")?,
            was_active_for: Duration::seconds(e.was_active_for_secs),
        }),
        ConsentStateProto::ReauthorizationRequired(r) => {
            ConsentRecordState::ReauthorizationRequired(ReauthorizationRequiredConsentState {
                requested_at: ms_to_datetime(r.requested_at_ms, "requested_at")?,
                was_active_for: Duration::seconds(r.was_active_for_secs),
            })
        }
    })
}

// ── Scalar helpers ──────────────────────────────────────────────────────────

fn ms_to_datetime(ms: i64, field: &str) -> Result<DateTime<Utc>, DomainError> {
    DateTime::<Utc>::from_timestamp_millis(ms).ok_or_else(|| DomainError::Internal {
        message: format!("stored {field} timestamp out of range: {ms}"),
    })
}

// ── Enum mappings ─────────────────────────────────────────────────────────

fn processing_version_to_proto(v: ProcessingVersion) -> ProcessingVersionProto {
    match v {
        ProcessingVersion::WithBankIdentifierScheme => {
            ProcessingVersionProto::WithBankIdentifierScheme
        }
    }
}

fn processing_version_from_proto(i: i32) -> Result<ProcessingVersion, DomainError> {
    match ProcessingVersionProto::try_from(i) {
        Ok(ProcessingVersionProto::WithBankIdentifierScheme) => {
            Ok(ProcessingVersion::WithBankIdentifierScheme)
        }
        _ => Err(DomainError::Internal {
            message: format!("unknown processing_version: {i}"),
        }),
    }
}

fn bank_scheme_to_proto(s: BankIdentifierScheme) -> BankSchemeProto {
    match s {
        BankIdentifierScheme::Bic => BankSchemeProto::Bic,
        BankIdentifierScheme::Aba => BankSchemeProto::Aba,
        BankIdentifierScheme::Aubsb => BankSchemeProto::Aubsb,
        BankIdentifierScheme::Cacpa => BankSchemeProto::Cacpa,
        BankIdentifierScheme::Cnaps => BankSchemeProto::Cnaps,
        BankIdentifierScheme::Hkncc => BankSchemeProto::Hkncc,
        BankIdentifierScheme::Infsc => BankSchemeProto::Infsc,
        BankIdentifierScheme::Jpzgn => BankSchemeProto::Jpzgn,
        BankIdentifierScheme::Nzncc => BankSchemeProto::Nzncc,
        BankIdentifierScheme::Rucbc => BankSchemeProto::Rucbc,
        BankIdentifierScheme::Sgibg => BankSchemeProto::Sgibg,
        BankIdentifierScheme::Zancc => BankSchemeProto::Zancc,
        BankIdentifierScheme::Twncc => BankSchemeProto::Twncc,
        BankIdentifierScheme::Clabe => BankSchemeProto::Clabe,
        BankIdentifierScheme::Cbu => BankSchemeProto::Cbu,
        BankIdentifierScheme::Dbc => BankSchemeProto::Dbc,
    }
}

fn bank_scheme_from_proto(i: i32) -> Result<BankIdentifierScheme, DomainError> {
    let p = BankSchemeProto::try_from(i).map_err(|_| DomainError::Internal {
        message: format!("unknown bank_identifier_scheme: {i}"),
    })?;
    Ok(match p {
        BankSchemeProto::Unspecified => {
            return Err(DomainError::Internal {
                message: "bank_identifier_scheme is UNSPECIFIED".to_string(),
            })
        }
        BankSchemeProto::Bic => BankIdentifierScheme::Bic,
        BankSchemeProto::Aba => BankIdentifierScheme::Aba,
        BankSchemeProto::Aubsb => BankIdentifierScheme::Aubsb,
        BankSchemeProto::Cacpa => BankIdentifierScheme::Cacpa,
        BankSchemeProto::Cnaps => BankIdentifierScheme::Cnaps,
        BankSchemeProto::Hkncc => BankIdentifierScheme::Hkncc,
        BankSchemeProto::Infsc => BankIdentifierScheme::Infsc,
        BankSchemeProto::Jpzgn => BankIdentifierScheme::Jpzgn,
        BankSchemeProto::Nzncc => BankIdentifierScheme::Nzncc,
        BankSchemeProto::Rucbc => BankIdentifierScheme::Rucbc,
        BankSchemeProto::Sgibg => BankIdentifierScheme::Sgibg,
        BankSchemeProto::Zancc => BankIdentifierScheme::Zancc,
        BankSchemeProto::Twncc => BankIdentifierScheme::Twncc,
        BankSchemeProto::Clabe => BankIdentifierScheme::Clabe,
        BankSchemeProto::Cbu => BankIdentifierScheme::Cbu,
        BankSchemeProto::Dbc => BankIdentifierScheme::Dbc,
    })
}

fn feature_to_proto(f: ConsentFeature) -> ConsentFeatureProto {
    match f {
        ConsentFeature::Extension => ConsentFeatureProto::Extension,
    }
}

fn feature_from_proto(i: i32) -> Result<ConsentFeature, DomainError> {
    match ConsentFeatureProto::try_from(i) {
        Ok(ConsentFeatureProto::Extension) => Ok(ConsentFeature::Extension),
        _ => Err(DomainError::Internal {
            message: format!("unknown consent feature: {i}"),
        }),
    }
}

fn error_code_to_proto(c: ConsentErrorCode) -> ConsentErrorCodeProto {
    match c {
        ConsentErrorCode::Unspecified => ConsentErrorCodeProto::Unspecified,
        ConsentErrorCode::Unknown => ConsentErrorCodeProto::Unknown,
        ConsentErrorCode::UrlExpired => ConsentErrorCodeProto::UrlExpired,
        ConsentErrorCode::UnexpectedBank => ConsentErrorCodeProto::UnexpectedBank,
        ConsentErrorCode::ProviderError => ConsentErrorCodeProto::ProviderError,
        ConsentErrorCode::UserActionRequired => ConsentErrorCodeProto::UserActionRequired,
        ConsentErrorCode::UserCancelled => ConsentErrorCodeProto::UserCancelled,
        ConsentErrorCode::BankRejected => ConsentErrorCodeProto::BankRejected,
        ConsentErrorCode::BankUnavailable => ConsentErrorCodeProto::BankUnavailable,
        ConsentErrorCode::UnsupportedInstitution => ConsentErrorCodeProto::UnsupportedInstitution,
    }
}

fn error_code_from_proto(i: i32) -> Result<ConsentErrorCode, DomainError> {
    let p = ConsentErrorCodeProto::try_from(i).map_err(|_| DomainError::Internal {
        message: format!("unknown consent error_code: {i}"),
    })?;
    Ok(match p {
        ConsentErrorCodeProto::Unspecified => ConsentErrorCode::Unspecified,
        ConsentErrorCodeProto::Unknown => ConsentErrorCode::Unknown,
        ConsentErrorCodeProto::UrlExpired => ConsentErrorCode::UrlExpired,
        ConsentErrorCodeProto::UnexpectedBank => ConsentErrorCode::UnexpectedBank,
        ConsentErrorCodeProto::ProviderError => ConsentErrorCode::ProviderError,
        ConsentErrorCodeProto::UserActionRequired => ConsentErrorCode::UserActionRequired,
        ConsentErrorCodeProto::UserCancelled => ConsentErrorCode::UserCancelled,
        ConsentErrorCodeProto::BankRejected => ConsentErrorCode::BankRejected,
        ConsentErrorCodeProto::BankUnavailable => ConsentErrorCode::BankUnavailable,
        ConsentErrorCodeProto::UnsupportedInstitution => ConsentErrorCode::UnsupportedInstitution,
    })
}

// ── Tests ─────────────────────────────────────────────────────────────────

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::TimeZone;

    /// Stand-in for a provider's data type: optional and nested fields,
    /// strings and a timestamp.
    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    struct Pd {
        token: Option<String>,
        user_id: String,
        accounts: Vec<String>,
        reconfirm: Option<Reconfirm>,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    struct Reconfirm {
        by: DateTime<Utc>,
        last_confirmed_at: Option<DateTime<Utc>>,
    }

    fn pd() -> Pd {
        Pd {
            token: Some("tok-123".to_string()),
            user_id: "u-1".to_string(),
            accounts: vec!["acc-1".to_string(), "acc-2".to_string()],
            reconfirm: Some(Reconfirm {
                by: ts(1_700_100_000_000),
                last_confirmed_at: None,
            }),
        }
    }

    /// ms-aligned timestamp so equality holds across the i64-millis encoding.
    fn ts(ms: i64) -> DateTime<Utc> {
        Utc.timestamp_millis_opt(ms).single().unwrap()
    }

    fn base(state: ConsentRecordState) -> ConsentRecord<Pd> {
        ConsentRecord {
            consent_id: "consent-abc-123".to_string(),
            institution_id: "BCEELU21".to_string(),
            installation_id: "install-opaque-99".to_string(),
            created_at: ts(1_700_000_000_000),
            updated_at: ts(1_700_000_500_000),
            // Exercise a non-default scheme so the enum mapping is covered.
            processing_version: ProcessingVersion::WithBankIdentifierScheme,
            bank_identifier_scheme: BankIdentifierScheme::Clabe,
            redirect_url: "https://app.example.com/cb".parse().unwrap(),
            features: vec![ConsentFeature::Extension],
            provider_data: pd(),
            state,
        }
    }

    fn assert_roundtrip(record: ConsentRecord<Pd>) {
        let bytes = encode(&record).expect("encode");
        let back: ConsentRecord<Pd> = decode(&bytes).expect("decode");
        assert_eq!(record.consent_id, back.consent_id);
        assert_eq!(record.institution_id, back.institution_id);
        assert_eq!(record.installation_id, back.installation_id);
        assert_eq!(record.created_at, back.created_at);
        assert_eq!(record.updated_at, back.updated_at);
        assert_eq!(record.processing_version, back.processing_version);
        assert_eq!(record.bank_identifier_scheme, back.bank_identifier_scheme);
        assert_eq!(record.redirect_url, back.redirect_url);
        assert_eq!(record.features, back.features);
        assert_eq!(record.provider_data, back.provider_data);
        assert_eq!(record.status(), back.status());
    }

    #[test]
    fn roundtrip_awaiting() {
        assert_roundtrip(base(ConsentRecordState::AwaitingAuthorization(
            AwaitingAuthorizationConsentState {
                provider_ref: "ref-abc".to_string(),
                authorization_url_expires_at: ts(1_700_001_000_000),
            },
        )));
    }

    #[test]
    fn roundtrip_authorized() {
        let r = base(ConsentRecordState::Authorized(AuthorizedConsentState {
            authorized_at: ts(1_700_002_000_000),
            expires_at: ts(1_700_999_000_000),
        }));
        let bytes = encode(&r).unwrap();
        let back: ConsentRecord<Pd> = decode(&bytes).unwrap();
        match back.state {
            ConsentRecordState::Authorized(s) => {
                assert_eq!(s.authorized_at, ts(1_700_002_000_000));
                assert_eq!(s.expires_at, ts(1_700_999_000_000));
            }
            other => panic!("expected Authorized, got {other:?}"),
        }
        assert_roundtrip(r);
    }

    #[test]
    fn roundtrip_error_carries_code_and_detail() {
        let r = base(ConsentRecordState::Error(ErrorConsentState {
            failed_at: ts(1_700_003_000_000),
            error_code: ConsentErrorCode::BankUnavailable,
            error_detail: "bank timed out".to_string(),
        }));
        let bytes = encode(&r).unwrap();
        let back: ConsentRecord<Pd> = decode(&bytes).unwrap();
        match back.state {
            ConsentRecordState::Error(s) => {
                assert_eq!(s.error_code, ConsentErrorCode::BankUnavailable);
                assert_eq!(s.error_detail, "bank timed out");
                assert_eq!(s.failed_at, ts(1_700_003_000_000));
            }
            other => panic!("expected Error, got {other:?}"),
        }
    }

    #[test]
    fn roundtrip_revoked_expired_reauth_durations() {
        // Durations are stored as whole seconds — use second-aligned values.
        for state in [
            ConsentRecordState::Revoked(RevokedConsentState {
                revoked_at: ts(1_700_004_000_000),
                was_active_for: Duration::seconds(3600),
            }),
            ConsentRecordState::Expired(ExpiredConsentState {
                expired_at: ts(1_700_005_000_000),
                was_active_for: Duration::seconds(86_400),
            }),
            ConsentRecordState::ReauthorizationRequired(ReauthorizationRequiredConsentState {
                requested_at: ts(1_700_006_000_000),
                was_active_for: Duration::seconds(120),
            }),
        ] {
            let want_secs = match &state {
                ConsentRecordState::Revoked(s) => s.was_active_for.num_seconds(),
                ConsentRecordState::Expired(s) => s.was_active_for.num_seconds(),
                ConsentRecordState::ReauthorizationRequired(s) => s.was_active_for.num_seconds(),
                _ => unreachable!(),
            };
            let r = base(state);
            let status = r.status();
            let bytes = encode(&r).unwrap();
            let back: ConsentRecord<Pd> = decode(&bytes).unwrap();
            assert_eq!(back.status(), status);
            let got_secs = match &back.state {
                ConsentRecordState::Revoked(s) => s.was_active_for.num_seconds(),
                ConsentRecordState::Expired(s) => s.was_active_for.num_seconds(),
                ConsentRecordState::ReauthorizationRequired(s) => s.was_active_for.num_seconds(),
                _ => unreachable!(),
            };
            assert_eq!(got_secs, want_secs);
        }
    }

    /// The provider_data body is framed like every other stored record:
    /// magic, version, then the CBOR body.
    #[test]
    fn provider_data_is_tagged_cbor() {
        let bytes = encode(&base(ConsentRecordState::Authorized(
            AuthorizedConsentState {
                authorized_at: ts(0),
                expires_at: ts(1000),
            },
        )))
        .unwrap();
        let proto = ConsentRecordProto::decode(bytes.as_slice()).unwrap();
        assert_eq!(&proto.provider_data[..4], PROVIDER_DATA_MAGIC);
        assert_eq!(proto.provider_data[4], PROVIDER_DATA_VERSION);
        // CBOR map with 4 entries (major type 5, count 4) — self-describing.
        assert_eq!(proto.provider_data[5], 0xa4);
    }

    /// Re-encode a record's provider_data from `pd`, keeping the rest.
    fn with_provider_data<T: serde::Serialize>(pd: &T, magic: &[u8; 4], version: u8) -> Vec<u8> {
        let bytes = encode(&base(ConsentRecordState::Authorized(
            AuthorizedConsentState {
                authorized_at: ts(0),
                expires_at: ts(1000),
            },
        )))
        .unwrap();
        let mut proto = ConsentRecordProto::decode(bytes.as_slice()).unwrap();
        proto.provider_data = versioned::serialize_cbor(magic, version, pd).unwrap();
        proto.encode_to_vec()
    }

    /// A body written by a provider build that carries a field this build
    /// does not know decodes: the unknown field is skipped.
    #[test]
    fn provider_data_with_an_unknown_field_decodes() {
        #[derive(serde::Serialize)]
        struct PdNext {
            token: Option<String>,
            user_id: String,
            accounts: Vec<String>,
            reconfirm: Option<Reconfirm>,
            scopes: Vec<String>, // added by a later build
        }
        let next = PdNext {
            token: Some("tok-123".to_string()),
            user_id: "u-1".to_string(),
            accounts: vec!["acc-1".to_string(), "acc-2".to_string()],
            reconfirm: Some(Reconfirm {
                by: ts(1_700_100_000_000),
                last_confirmed_at: None,
            }),
            scopes: vec!["accounts".to_string()],
        };
        let back: ConsentRecord<Pd> = decode(&with_provider_data(
            &next,
            PROVIDER_DATA_MAGIC,
            PROVIDER_DATA_VERSION,
        ))
        .expect("an unknown field must be skipped");
        assert_eq!(back.provider_data, pd());
    }

    /// A body written before an `Option` field existed decodes: the absent
    /// field defaults to `None`.
    #[test]
    fn provider_data_missing_an_option_field_decodes() {
        #[derive(serde::Serialize)]
        struct PdPrev {
            user_id: String,
            accounts: Vec<String>,
        }
        let prev = PdPrev {
            user_id: "u-1".to_string(),
            accounts: vec![],
        };
        let back: ConsentRecord<Pd> = decode(&with_provider_data(
            &prev,
            PROVIDER_DATA_MAGIC,
            PROVIDER_DATA_VERSION,
        ))
        .expect("an absent Option field must default");
        assert_eq!(back.provider_data.token, None);
        assert_eq!(back.provider_data.reconfirm, None);
        assert_eq!(back.provider_data.user_id, "u-1");
    }

    #[test]
    fn provider_data_with_a_wrong_magic_or_version_fails() {
        let err =
            decode::<Pd>(&with_provider_data(&pd(), b"BDPH", PROVIDER_DATA_VERSION)).unwrap_err();
        assert!(err.to_string().contains("not tagged PDAT"), "{err}");

        let err = decode::<Pd>(&with_provider_data(&pd(), PROVIDER_DATA_MAGIC, 2)).unwrap_err();
        assert!(
            err.to_string().contains("PDAT is format version 2"),
            "{err}"
        );
    }

    #[test]
    fn unknown_enum_value_is_rejected() {
        let mut proto = ConsentRecordProto::decode(
            encode(&base(ConsentRecordState::Authorized(
                AuthorizedConsentState {
                    authorized_at: ts(0),
                    expires_at: ts(1000),
                },
            )))
            .unwrap()
            .as_slice(),
        )
        .unwrap();
        proto.bank_identifier_scheme = 9999; // not a known scheme
        let err = decode::<Pd>(&proto.encode_to_vec()).unwrap_err();
        assert!(matches!(err, DomainError::Internal { .. }));
    }
}
