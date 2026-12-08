//! The on-disk form of a consent record: one tagged, self-describing CBOR
//! document.
//!
//! ```text
//! record = "CREC" ‖ 0x01 ‖ CBOR(ConsentRecord<D>)
//! ```
//!
//! CBOR through serde carries field names, so a field added with a default
//! or an `Option` decodes from an older record and an unknown field in a
//! newer one is ignored; the provider's `D` is encoded inline by the same
//! rules, so a provider evolves its own data without touching the store.
//! The tag and version follow AR-5 like every other stored record: a blob
//! of another kind, or of a version this build does not read, fails by name
//! instead of being misread. There is no second codec and no field-number
//! mapping to maintain: the Rust types are the schema.

use bdp_core::consent::ConsentRecord;
use bdp_core::integration::error::DomainError;

use crate::versioned;

/// Kind tag of a stored consent record.
pub const CONSENT_RECORD_MAGIC: &[u8; 4] = b"CREC";
/// Version of the record layout this build writes and reads.
pub const CONSENT_RECORD_VERSION: u8 = 1;

/// Encode a consent record to its on-disk form.
pub fn encode<D: serde::Serialize + Clone>(
    record: &ConsentRecord<D>,
) -> Result<Vec<u8>, DomainError> {
    versioned::serialize_cbor(CONSENT_RECORD_MAGIC, CONSENT_RECORD_VERSION, record)
}

/// Decode a consent record from its on-disk form.
pub fn decode<D: serde::de::DeserializeOwned + Clone>(
    bytes: &[u8],
) -> Result<ConsentRecord<D>, DomainError> {
    versioned::deserialize_cbor(CONSENT_RECORD_MAGIC, CONSENT_RECORD_VERSION, bytes)
}

#[cfg(test)]
mod tests {
    use super::*;
    use bdp_core::consent::{
        AuthorizedConsentState, AwaitingAuthorizationConsentState, ConsentErrorCode,
        ConsentFeature, ConsentRecordState, ErrorConsentState, ExpiredConsentState,
        ReauthorizationRequiredConsentState, RevokedConsentState,
    };
    use bdp_integration::bank_identifier::{BankIdentifier, BankIdentifierScheme};
    use bdp_integration::processing_version::ProcessingVersion;
    use chrono::{DateTime, Duration, TimeZone, Utc};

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
            processing_version: ProcessingVersion::WithBankIdentifierScheme,
            bank_identifiers: [(
                "acc-1".to_string(),
                BankIdentifier::new(BankIdentifierScheme::Plaid, "ins_3".to_string()),
            )]
            .into(),
            bank_identifier_scheme: BankIdentifierScheme::Clabe,
            redirect_url: "https://app.example.com/cb".parse().unwrap(),
            features: vec![ConsentFeature::Extension],
            provider_data: pd(),
            state,
        }
    }

    fn assert_roundtrip(record: &ConsentRecord<Pd>) {
        let bytes = encode(record).expect("encode");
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
        assert_eq!(record.bank_identifiers, back.bank_identifiers);
        assert_eq!(record.provider_data, back.provider_data);
        assert_eq!(record.status(), back.status());
    }

    #[test]
    fn every_state_round_trips() {
        assert_roundtrip(&base(ConsentRecordState::AwaitingAuthorization(
            AwaitingAuthorizationConsentState {
                provider_ref: "ref-1".to_string(),
                authorization_url_expires_at: ts(1_700_001_000_000),
            },
        )));
        assert_roundtrip(&base(ConsentRecordState::Authorized(
            AuthorizedConsentState {
                authorized_at: ts(1_700_002_000_000),
                expires_at: ts(1_700_003_000_000),
            },
        )));
        assert_roundtrip(&base(ConsentRecordState::Error(ErrorConsentState {
            failed_at: ts(1_700_004_000_000),
            error_code: ConsentErrorCode::UserCancelled,
            error_detail: "the user cancelled at the bank".to_string(),
        })));
        for (state, secs) in [
            (
                ConsentRecordState::Revoked(RevokedConsentState {
                    revoked_at: ts(1_700_004_000_000),
                    was_active_for: Duration::seconds(3600),
                }),
                3600,
            ),
            (
                ConsentRecordState::Expired(ExpiredConsentState {
                    expired_at: ts(1_700_005_000_000),
                    was_active_for: Duration::seconds(86_400),
                }),
                86_400,
            ),
            (
                ConsentRecordState::ReauthorizationRequired(ReauthorizationRequiredConsentState {
                    requested_at: ts(1_700_006_000_000),
                    was_active_for: Duration::seconds(120),
                }),
                120,
            ),
        ] {
            let record = base(state);
            let back: ConsentRecord<Pd> = decode(&encode(&record).unwrap()).unwrap();
            assert_eq!(back.status(), record.status());
            let got = match &back.state {
                ConsentRecordState::Revoked(s) => s.was_active_for.num_seconds(),
                ConsentRecordState::Expired(s) => s.was_active_for.num_seconds(),
                ConsentRecordState::ReauthorizationRequired(s) => s.was_active_for.num_seconds(),
                _ => unreachable!(),
            };
            assert_eq!(got, secs);
        }
    }

    /// The record is framed like every other stored record: magic, version,
    /// then a CBOR map keyed by field name.
    #[test]
    fn record_is_tagged_cbor() {
        let bytes = encode(&base(ConsentRecordState::Authorized(
            AuthorizedConsentState {
                authorized_at: ts(0),
                expires_at: ts(1000),
            },
        )))
        .unwrap();
        assert_eq!(&bytes[..4], CONSENT_RECORD_MAGIC);
        assert_eq!(bytes[4], CONSENT_RECORD_VERSION);
        let value: ciborium::Value = ciborium::de::from_reader(&bytes[5..]).unwrap();
        let map = value.as_map().expect("a CBOR map");
        let keys: Vec<&str> = map.iter().filter_map(|(k, _)| k.as_text()).collect();
        assert!(
            keys.contains(&"consent_id") && keys.contains(&"provider_data"),
            "{keys:?}"
        );
    }

    /// A newer writer's extra field, at the record level and inside the
    /// provider data, is ignored by this reader.
    #[test]
    fn unknown_fields_decode() {
        let record = base(ConsentRecordState::Authorized(AuthorizedConsentState {
            authorized_at: ts(0),
            expires_at: ts(1000),
        }));
        let bytes = encode(&record).unwrap();
        let mut value: ciborium::Value = ciborium::de::from_reader(&bytes[5..]).unwrap();
        let map = value.as_map_mut().unwrap();
        map.push((
            ciborium::Value::Text("added_later".into()),
            ciborium::Value::Integer(7.into()),
        ));
        let pd_value = map
            .iter_mut()
            .find(|(k, _)| k.as_text() == Some("provider_data"))
            .map(|(_, v)| v)
            .unwrap();
        pd_value.as_map_mut().unwrap().push((
            ciborium::Value::Text("provider_added_later".into()),
            ciborium::Value::Bool(true),
        ));
        let mut edited = bytes[..5].to_vec();
        ciborium::ser::into_writer(&value, &mut edited).unwrap();
        let back: ConsentRecord<Pd> = decode(&edited).expect("unknown fields are ignored");
        assert_eq!(back.provider_data, record.provider_data);
    }

    /// An `Option` the writer left out decodes as `None`.
    /// A record written before accounts kept their bank identifiers decodes
    /// with none kept.
    #[test]
    fn a_record_with_no_kept_identifiers_decodes() {
        let record = base(ConsentRecordState::Authorized(AuthorizedConsentState {
            authorized_at: ts(0),
            expires_at: ts(1000),
        }));
        let bytes = encode(&record).unwrap();
        let mut value: ciborium::Value = ciborium::de::from_reader(&bytes[5..]).unwrap();
        value
            .as_map_mut()
            .unwrap()
            .retain(|(k, _)| k.as_text() != Some("bank_identifiers"));
        let mut edited = bytes[..5].to_vec();
        ciborium::ser::into_writer(&value, &mut edited).unwrap();
        let back: ConsentRecord<Pd> = decode(&edited).expect("an older record decodes");
        assert!(back.bank_identifiers.is_empty());
    }

    #[test]
    fn missing_option_decodes() {
        #[derive(serde::Serialize)]
        struct OlderPd {
            user_id: String,
            accounts: Vec<String>,
        }
        let record = base(ConsentRecordState::Authorized(AuthorizedConsentState {
            authorized_at: ts(0),
            expires_at: ts(1000),
        }));
        let bytes = encode(&record).unwrap();
        let mut value: ciborium::Value = ciborium::de::from_reader(&bytes[5..]).unwrap();
        let older = ciborium::Value::serialized(&OlderPd {
            user_id: "u-1".into(),
            accounts: vec![],
        })
        .unwrap();
        for (k, v) in value.as_map_mut().unwrap().iter_mut() {
            if k.as_text() == Some("provider_data") {
                *v = older.clone();
            }
        }
        let mut edited = bytes[..5].to_vec();
        ciborium::ser::into_writer(&value, &mut edited).unwrap();
        let back: ConsentRecord<Pd> = decode(&edited).expect("missing options default");
        assert_eq!(back.provider_data.token, None);
        assert_eq!(back.provider_data.reconfirm, None);
    }

    #[test]
    fn wrong_magic_or_version_fails_by_name() {
        let bytes = encode(&base(ConsentRecordState::Authorized(
            AuthorizedConsentState {
                authorized_at: ts(0),
                expires_at: ts(1000),
            },
        )))
        .unwrap();
        let mut other_kind = bytes.clone();
        other_kind[..4].copy_from_slice(b"HEAD");
        let err = decode::<Pd>(&other_kind).unwrap_err();
        assert!(err.to_string().contains("CREC"), "{err}");
        let mut newer = bytes;
        newer[4] = CONSENT_RECORD_VERSION + 1;
        let err = decode::<Pd>(&newer).unwrap_err();
        assert!(err.to_string().contains("version"), "{err}");
    }
}
