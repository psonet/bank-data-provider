//! gRPC rich error detail support.
//!
//! Packs typed error details (e.g. `ConsentNotFoundError`) into a
//! `google.protobuf.Any` inside a `google.rpc.Status`, attached to
//! `volo_grpc::Status` via the `grpc-status-details-bin` trailer.
//!
//! Error metadata (retryability, error category, gRPC status code) is declared
//! in the proto `server_error` annotation on each error message. The status code
//! a typed error is sent with is read from it; the rest is not sent at runtime.
//!
//! # Usage
//!
//! ```ignore
//! use bdp_grpc::error::build_status_typed;
//! use bdp_grpc::net::pso::sra::provider::common::v1::ConsentNotFoundError;
//!
//! let status = build_status_typed(
//!     "Consent not found: abc-123",
//!     &ConsentNotFoundError { consent_id: "abc-123".into(), ..Default::default() },
//! );
//! ```

use crate::google::protobuf::Timestamp;
use crate::net::pso::common::v1::OperationError;
use crate::net::pso::sra::provider::common::v1::{
    file_descriptor_proto_errors, BankIdentifierUnavailableError, ConsentFeatureNotSupportedError,
    ConsentNotFoundError, CursorStateNotHeldError, DayNotEndedError, InvalidConsentStatus,
    InvalidRequestError, OperationNotSupportedError, PendingConsentExists, ReauthorizationRequired,
    WorldwideDayNotAfterCursorError,
};
use bdp_core::account::is_well_formed_account_id;
use bdp_core::consent::is_well_formed_consent_id;
use bdp_core::integration::error::DomainError;
use pilota::pb::descriptor::DescriptorProto;
use pilota::pb::encoding::{self, DecodeContext, WireType};
use pilota::pb::well_known_types::any::Any;
use pilota::pb::{Message, PbMessage, UnknownValueRef};
use pilota::{FastStr, LinkedBytes};
use volo_grpc::codegen::Bytes;
use volo_grpc::{Code, Status};

use bdp_core::consent::ConsentStatus as DomainStatus;

/// Trait for proto messages with a known `type.googleapis.com/...` URL.
///
/// Implementations are generated via [`impl_typed_error!`] which derives the
/// URL from the proto file descriptor (package) and message descriptor (name).
pub trait ProtoTypeUrl {
    /// Returns the fully-qualified `type.googleapis.com/<package>.<MessageName>` URL.
    fn type_url() -> &'static str;
}

/// Trait for typed error details with the gRPC status code their proto
/// `server_error` option declares.
pub trait DeclaredCode {
    fn grpc_code() -> Code;
}

/// Field number of the `net.pso.common.v1.server_error` message option.
const SERVER_ERROR_OPTION: u32 = 50000;

/// `None` when the option is missing, malformed, or names no usable status code.
fn declared_grpc_code(descriptor: &DescriptorProto) -> Option<Code> {
    let UnknownValueRef::LengthDelimited(option) = descriptor
        .options
        .special_fields
        .unknown_fields()
        .get(SERVER_ERROR_OPTION)?
    else {
        return None;
    };
    let declared = OperationError::decode(Bytes::copy_from_slice(option)).ok()?;
    Some(Code::from(i32::from(declared.grpc_status_code)))
        .filter(|code| !matches!(code, Code::Ok | Code::Unknown))
}

/// An instant as a `google.protobuf.Timestamp`.
fn timestamp_of(at: chrono::DateTime<chrono::Utc>) -> Timestamp {
    Timestamp {
        seconds: at.timestamp(),
        nanos: i32::try_from(at.timestamp_subsec_nanos()).unwrap_or_default(),
        _unknown_fields: Default::default(),
    }
}

pub fn domain_error_to_status(err: DomainError) -> Status {
    match err {
        DomainError::PendingConsentExists {
            installation_id,
            institution_id,
        } => build_status_typed(
            &format!(
                "Pending consent already exists for installation {installation_id} and institution {institution_id}"
            ),
            &PendingConsentExists {
                installation_id: FastStr::from(installation_id),
                institution_id: FastStr::from(institution_id),
                ..Default::default()
            },
        ),
        DomainError::ConsentNotFound { consent_id } => build_status_typed(
            &format!("Consent not found: {consent_id}"),
            &ConsentNotFoundError {
                consent_id: FastStr::from(consent_id),
                ..Default::default()
            },
        ),
        DomainError::InvalidConsentStatus { consent_id, .. } => build_status_typed(
            &format!("Invalid consent status for consent {consent_id}"),
            &InvalidConsentStatus {
                consent_id: FastStr::from(consent_id),
                ..Default::default()
            },
        ),
        DomainError::ReauthorizationRequired { consent_id } => build_status_typed(
            &format!("Reauthorization required for consent {consent_id}"),
            &ReauthorizationRequired {
                consent_id: FastStr::from(consent_id),
                ..Default::default()
            },
        ),
        DomainError::InvalidCursor { message } | DomainError::InvalidRequest { message } => {
            let detail = InvalidRequestError {
                message: FastStr::from(message.clone()),
                ..Default::default()
            };
            build_status_typed(&message, &detail)
        }
        // RFC-0019 B3: not retryable; the cursor holder moves on to a later
        // day.
        DomainError::WorldwideDayNotAfterCursor {
            ref consent_id,
            cursor_day,
            requested_day,
        } => build_status_typed(
            &err.to_string(),
            &WorldwideDayNotAfterCursorError {
                consent_id: FastStr::from(consent_id.clone()),
                cursor_day,
                requested_day,
                ..Default::default()
            },
        ),
        DomainError::CursorStateNotHeld {
            ref consent_id,
            ref account_id,
        } => build_status_typed(
            &err.to_string(),
            &CursorStateNotHeldError {
                consent_id: FastStr::from(consent_id.clone()),
                account_id: FastStr::from(account_id.clone()),
                ..Default::default()
            },
        ),
        // RFC-0019 B5: retryable once the day has ended.
        DomainError::DayNotEnded {
            worldwide_day,
            end_timestamp,
            provider_time,
            ..
        } => build_status_typed(
            &err.to_string(),
            &DayNotEndedError {
                worldwide_day,
                end_timestamp: Some(timestamp_of(end_timestamp)),
                provider_time: Some(timestamp_of(provider_time)),
                ..Default::default()
            },
        ),
        DomainError::NotSupported { message } => {
            let detail = OperationNotSupportedError {
                message: FastStr::from(message.clone()),
                ..Default::default()
            };
            build_status_typed(&message, &detail)
        }
        DomainError::ConsentFeatureNotSupported {
            consent_id,
            feature,
        } => build_status_typed(
            &format!("Consent {consent_id} does not support feature: {feature}"),
            &ConsentFeatureNotSupportedError {
                consent_id: FastStr::from(consent_id),
                feature: FastStr::from(feature),
                ..Default::default()
            },
        ),
        DomainError::BankIdentifierUnavailable {
            consent_id,
            institution_id,
            account_id,
            reason,
        } => build_status_typed(
            &format!(
                "No bank identifier for account {account_id} \
                 (consent {consent_id}, institution {institution_id}): {reason}"
            ),
            &BankIdentifierUnavailableError {
                account_id: FastStr::from(account_id),
                ..Default::default()
            },
        ),
        // These three carry store and provider text (response bodies, at
        // worst credentials): the caller gets the class, the call site logs.
        DomainError::CommitmentError { .. } => internal_error("Commitment error"),
        DomainError::TemporarilyUnavailable { message } => unavailable_error(message),
        // ABORTED: the client retries after the lease window (RFC-0012).
        DomainError::SyncInProgress {
            consent_id,
            account_id,
            retry_after_secs,
        } => Status::new(
            Code::Aborted,
            format!(
                "a sync of consent {consent_id} account {account_id} is in progress; \
                 retry in {retry_after_secs}s"
            ),
        ),
        // UNAVAILABLE: another instance of the deployment serves; this one
        // waits for an operator.
        DomainError::Quarantined { reason } => {
            unavailable_error(format!("instance quarantined: {reason}"))
        }
        // Not retryable: the deployment's store went backwards.
        DomainError::StateRegressed {
            consent_id,
            account_id,
            expected,
            actual,
        } => Status::new(
            Code::FailedPrecondition,
            format!(
                "sync head of consent {consent_id} account {account_id} regressed: \
                 this enclave advanced it to {expected}, the store holds {actual}"
            ),
        ),

        DomainError::ProviderError { .. } => internal_error("Provider error"),
        DomainError::Internal { .. } => internal_error("Internal error"),
    }
}

/// Map a domain `ConsentStatus` to the proto `ConsentStatus` enum.
pub fn domain_status_to_proto(
    status: DomainStatus,
) -> crate::net::pso::sra::provider::consent::v1::ConsentStatus {
    match status {
        DomainStatus::Unspecified => {
            crate::net::pso::sra::provider::consent::v1::ConsentStatus::CONSENT_STATUS_UNSPECIFIED
        }
        DomainStatus::Pending => {
            crate::net::pso::sra::provider::consent::v1::ConsentStatus::CONSENT_STATUS_PENDING
        }
        DomainStatus::Active => {
            crate::net::pso::sra::provider::consent::v1::ConsentStatus::CONSENT_STATUS_ACTIVE
        }
        DomainStatus::Revoked => {
            crate::net::pso::sra::provider::consent::v1::ConsentStatus::CONSENT_STATUS_REVOKED
        }
        DomainStatus::Expired => {
            crate::net::pso::sra::provider::consent::v1::ConsentStatus::CONSENT_STATUS_EXPIRED
        }
        DomainStatus::Error => {
            crate::net::pso::sra::provider::consent::v1::ConsentStatus::CONSENT_STATUS_ERROR
        }
        DomainStatus::ReauthorizationRequired => {
            crate::net::pso::sra::provider::consent::v1::ConsentStatus::CONSENT_STATUS_REAUTHORIZATION_REQUIRED
        }
    }
}

/// Derives [`ProtoTypeUrl`] by composing `package` + `name` from the generated
/// `FileDescriptorProto` and `DescriptorProto`, and [`DeclaredCode`] from the
/// message's `server_error` option.
///
/// Panics on first access if the message descriptor or its option doesn't
/// exist — catches proto-to-Rust mismatches rather than sending wrong metadata.
macro_rules! impl_typed_error {
    ($type:ty, $file_descriptor_proto_fn:path) => {
        impl ProtoTypeUrl for $type {
            fn type_url() -> &'static str {
                static URL: std::sync::LazyLock<String> = std::sync::LazyLock::new(|| {
                    let name = <$type>::get_descriptor_proto()
                        .expect(concat!("descriptor not found for ", stringify!($type)))
                        .name();
                    let package = $file_descriptor_proto_fn().package();
                    format!("type.googleapis.com/{package}.{name}")
                });
                &URL
            }
        }

        impl DeclaredCode for $type {
            fn grpc_code() -> Code {
                static CODE: std::sync::LazyLock<Code> = std::sync::LazyLock::new(|| {
                    <$type>::get_descriptor_proto()
                        .and_then(declared_grpc_code)
                        .expect(concat!(
                            stringify!($type),
                            " declares no server_error grpc_status_code"
                        ))
                });
                *CODE
            }
        }
    };
}

impl_typed_error!(ConsentNotFoundError, file_descriptor_proto_errors);
impl_typed_error!(InvalidConsentStatus, file_descriptor_proto_errors);
impl_typed_error!(PendingConsentExists, file_descriptor_proto_errors);
impl_typed_error!(InvalidRequestError, file_descriptor_proto_errors);
impl_typed_error!(ReauthorizationRequired, file_descriptor_proto_errors);
impl_typed_error!(OperationNotSupportedError, file_descriptor_proto_errors);
impl_typed_error!(
    ConsentFeatureNotSupportedError,
    file_descriptor_proto_errors
);
impl_typed_error!(BankIdentifierUnavailableError, file_descriptor_proto_errors);
impl_typed_error!(
    WorldwideDayNotAfterCursorError,
    file_descriptor_proto_errors
);
impl_typed_error!(CursorStateNotHeldError, file_descriptor_proto_errors);
impl_typed_error!(DayNotEndedError, file_descriptor_proto_errors);

/// Builds a `volo_grpc::Status` whose `grpc-status-details-bin` trailer is a
/// `google.rpc.Status` carrying the typed error detail as its one
/// `google.protobuf.Any`.
///
/// `type_url` is the fully-qualified proto type URL (e.g.
/// `"type.googleapis.com/net.pso.sra.provider.common.v1.ConsentNotFoundError"`).
///
/// `detail` is any generated proto message that implements `pilota::pb::Message`.
fn build_status(code: Code, message: &str, type_url: &str, detail: &impl Message) -> Status {
    let value = detail.encode_to_vec(&mut Default::default());
    let any = Any {
        type_url: type_url.to_string(),
        value,
        ..Default::default()
    };
    let any = any
        .write_to_bytes()
        .expect("Any serialization should not fail");

    // google.rpc.Status: `int32 code = 1; string message = 2; repeated Any details = 3;`.
    // gRPC clients reject a trailer whose code differs from the status code.
    let mut details = LinkedBytes::new();
    encoding::int32::encode(1, &i32::from(code), &mut details);
    encoding::string::encode(2, &message, &mut details);
    encoding::bytes::encode(3, &any, &mut details);
    Status::with_details(code, message, details.concat().freeze())
}

/// Returns the first typed error detail of a status built by [`build_status_typed`],
/// or `None` when its trailer carries no well-formed `google.rpc.Status`.
pub fn status_detail(status: &Status) -> Option<Any> {
    let mut buf = Bytes::copy_from_slice(status.details());
    let mut ctx = DecodeContext::new(buf.clone());
    while !buf.is_empty() {
        let (tag, wire_type) = encoding::decode_key(&mut buf).ok()?;
        if tag == 3 && wire_type == WireType::LengthDelimited {
            let len = usize::try_from(encoding::decode_varint(&mut buf).ok()?).ok()?;
            if len > buf.len() {
                return None;
            }
            return Any::parse_from_bytes(&buf.split_to(len)).ok();
        }
        encoding::skip_field(wire_type, tag, &mut buf, &mut ctx).ok()?;
    }
    None
}

/// Builds a `volo_grpc::Status` with the code and `type_url` the detail's
/// proto declares.
pub fn build_status_typed<M: Message + ProtoTypeUrl + DeclaredCode>(
    message: &str,
    detail: &M,
) -> Status {
    build_status(M::grpc_code(), message, M::type_url(), detail)
}

// ── Public error helpers ──────────────────────────────────────────────────────

/// Returns `INVALID_ARGUMENT` with `InvalidRequestError` detail.
pub fn invalid_request(message: impl Into<String>) -> Status {
    let message = message.into();
    let detail = InvalidRequestError {
        message: FastStr::from(message.clone()),
        ..Default::default()
    };
    build_status_typed(&message, &detail)
}

/// `INVALID_ARGUMENT` unless `consent_id` is a consent id as this service
/// issues them; store keys are built from it.
#[expect(
    clippy::result_large_err,
    reason = "volo_grpc::Status is the transport's own error type and the handler returns it as is"
)]
pub fn require_consent_id(consent_id: &str) -> Result<(), Status> {
    if consent_id.is_empty() {
        return Err(invalid_request("consent_id is required"));
    }
    if !is_well_formed_consent_id(consent_id) {
        return Err(invalid_request("consent_id is not a valid UUID"));
    }
    Ok(())
}

/// `INVALID_ARGUMENT` unless `account_id` can be part of a store key.
#[expect(
    clippy::result_large_err,
    reason = "volo_grpc::Status is the transport's own error type and the handler returns it as is"
)]
pub fn require_account_id(account_id: &str) -> Result<(), Status> {
    if account_id.is_empty() {
        return Err(invalid_request("account_id is required"));
    }
    if !is_well_formed_account_id(account_id) {
        return Err(invalid_request("account_id is not a valid account id"));
    }
    Ok(())
}

/// Returns `INTERNAL` — no typed detail.
pub fn internal_error(message: impl Into<String>) -> Status {
    Status::new(Code::Internal, message)
}

/// Returns `UNAVAILABLE` — no typed detail.
///
/// The status a client's retry policy acts on, so it belongs only to failures a
/// retry can actually clear.
pub fn unavailable_error(message: impl Into<String>) -> Status {
    Status::new(Code::Unavailable, message)
}

#[cfg(test)]
mod tests {
    use super::*;

    // ── domain_error_to_status mapping tests ────────────────────────────

    /// A transient failure must arrive as the status a retry policy acts on.
    /// `INTERNAL` would tell a conforming client the request is not worth
    /// repeating, which is the opposite of what this variant means.
    #[test]
    fn temporarily_unavailable_maps_to_unavailable() {
        let status = domain_error_to_status(DomainError::TemporarilyUnavailable {
            message: "fingerprinting unavailable".into(),
        });
        assert_eq!(status.code(), Code::Unavailable);
        assert!(status.message().contains("fingerprinting unavailable"));
    }

    #[test]
    fn test_pending_consent_exists_maps_to_already_exists() {
        let err = DomainError::PendingConsentExists {
            installation_id: "inst-1".into(),
            institution_id: "bank-1".into(),
        };
        let status = domain_error_to_status(err);
        assert_eq!(status.code(), Code::AlreadyExists);
    }

    #[test]
    fn test_consent_not_found_maps_to_not_found() {
        let err = DomainError::ConsentNotFound {
            consent_id: "c-1".into(),
        };
        let status = domain_error_to_status(err);
        assert_eq!(status.code(), Code::NotFound);
    }

    #[test]
    fn test_invalid_consent_status_maps_to_failed_precondition() {
        let err = DomainError::InvalidConsentStatus {
            consent_id: "c-1".into(),
            status: DomainStatus::Revoked,
        };
        let status = domain_error_to_status(err);
        assert_eq!(status.code(), Code::FailedPrecondition);
    }

    #[test]
    fn test_reauthorization_required_maps_to_unauthenticated() {
        let err = DomainError::ReauthorizationRequired {
            consent_id: "c-1".into(),
        };
        let status = domain_error_to_status(err);
        assert_eq!(status.code(), Code::Unauthenticated);
    }

    #[test]
    fn test_invalid_cursor_maps_to_invalid_argument() {
        let err = DomainError::InvalidCursor {
            message: "bad cursor".into(),
        };
        let status = domain_error_to_status(err);
        assert_eq!(status.code(), Code::InvalidArgument);
    }

    #[test]
    fn test_invalid_request_maps_to_invalid_argument() {
        let err = DomainError::InvalidRequest {
            message: "bad request".into(),
        };
        let status = domain_error_to_status(err);
        assert_eq!(status.code(), Code::InvalidArgument);
    }

    #[test]
    fn test_typed_errors_carry_the_code_their_proto_declares() {
        assert_eq!(PendingConsentExists::grpc_code(), Code::AlreadyExists);
        assert_eq!(ConsentNotFoundError::grpc_code(), Code::NotFound);
        assert_eq!(InvalidConsentStatus::grpc_code(), Code::FailedPrecondition);
        assert_eq!(ReauthorizationRequired::grpc_code(), Code::Unauthenticated);
        assert_eq!(InvalidRequestError::grpc_code(), Code::InvalidArgument);
        assert_eq!(OperationNotSupportedError::grpc_code(), Code::Unimplemented);
        assert_eq!(
            ConsentFeatureNotSupportedError::grpc_code(),
            Code::FailedPrecondition
        );
        assert_eq!(
            BankIdentifierUnavailableError::grpc_code(),
            Code::FailedPrecondition
        );
        assert_eq!(
            WorldwideDayNotAfterCursorError::grpc_code(),
            Code::InvalidArgument
        );
        assert_eq!(CursorStateNotHeldError::grpc_code(), Code::InvalidArgument);
        assert_eq!(DayNotEndedError::grpc_code(), Code::FailedPrecondition);
    }

    /// A cursor with no state behind it is told apart from any other invalid
    /// request by its typed detail, so the submitter can start again.
    #[test]
    fn a_cursor_without_state_is_a_typed_invalid_argument() {
        let status = domain_error_to_status(DomainError::CursorStateNotHeld {
            consent_id: "consent-1".into(),
            account_id: "account-1".into(),
        });
        assert_eq!(status.code(), Code::InvalidArgument);

        let any = status_detail(&status).expect("status carries a typed detail");
        assert_eq!(any.type_url, CursorStateNotHeldError::type_url());
        let detail =
            CursorStateNotHeldError::decode(Bytes::from(any.value)).expect("detail decodes");
        assert_eq!(detail.consent_id, "consent-1");
        assert_eq!(detail.account_id, "account-1");
    }

    /// RFC-0019 B3: the submitter reads the refusal from the typed detail,
    /// with both days, rather than from the message.
    #[test]
    fn a_day_not_after_the_cursor_is_a_typed_invalid_argument() {
        let status = domain_error_to_status(DomainError::WorldwideDayNotAfterCursor {
            consent_id: "consent-1".into(),
            cursor_day: 20_260_910,
            requested_day: 20_260_909,
        });
        assert_eq!(status.code(), Code::InvalidArgument);

        let any = status_detail(&status).expect("status carries a typed detail");
        assert_eq!(any.type_url, WorldwideDayNotAfterCursorError::type_url());
        let detail = WorldwideDayNotAfterCursorError::decode(Bytes::from(any.value))
            .expect("detail decodes");
        assert_eq!(detail.consent_id, "consent-1");
        assert_eq!(detail.cursor_day, 20_260_910);
        assert_eq!(detail.requested_day, 20_260_909);
    }

    /// RFC-0019 B5: a day that has not ended is a typed precondition, with
    /// the two instants it was judged on.
    #[test]
    fn a_day_not_ended_is_a_typed_failed_precondition() {
        let end = chrono::DateTime::from_timestamp(1_789_084_800, 0).expect("an instant");
        let now = chrono::DateTime::from_timestamp(1_789_077_600, 5).expect("an instant");
        let status = domain_error_to_status(DomainError::DayNotEnded {
            worldwide_day: 20_260_910,
            end_timestamp: end,
            provider_time: now,
            tolerance_secs: 3_600,
        });
        assert_eq!(status.code(), Code::FailedPrecondition);

        let any = status_detail(&status).expect("status carries a typed detail");
        assert_eq!(any.type_url, DayNotEndedError::type_url());
        let detail = DayNotEndedError::decode(Bytes::from(any.value)).expect("detail decodes");
        assert_eq!(detail.worldwide_day, 20_260_910);
        let end_ts = detail.end_timestamp.expect("end_timestamp");
        assert_eq!((end_ts.seconds, end_ts.nanos), (1_789_084_800, 0));
        let now_ts = detail.provider_time.expect("provider_time");
        assert_eq!((now_ts.seconds, now_ts.nanos), (1_789_077_600, 5));
    }

    #[test]
    fn test_details_trailer_is_a_google_rpc_status_with_the_status_code() {
        let status = invalid_request("bad request");

        let mut buf = Bytes::copy_from_slice(status.details());
        assert_eq!(
            encoding::decode_key(&mut buf).expect("code key"),
            (1, WireType::Varint)
        );
        assert_eq!(status.code(), Code::InvalidArgument);
        assert_eq!(encoding::decode_varint(&mut buf).expect("code"), 3);
        assert_eq!(
            encoding::decode_key(&mut buf).expect("message key"),
            (2, WireType::LengthDelimited)
        );
        let len = usize::try_from(encoding::decode_varint(&mut buf).expect("message length"))
            .expect("length fits usize");
        assert_eq!(&buf.split_to(len)[..], b"bad request");

        let any = status_detail(&status).expect("status carries a typed detail");
        assert_eq!(any.type_url, InvalidRequestError::type_url());
    }

    /// Retrying the same account cannot produce an identifier, so this must
    /// not arrive as `INTERNAL`, which clients retry.
    #[test]
    fn test_bank_identifier_unavailable_maps_to_failed_precondition() {
        let status = domain_error_to_status(DomainError::BankIdentifierUnavailable {
            consent_id: "consent-1".into(),
            institution_id: "bank-1".into(),
            account_id: "acct-1".into(),
            reason: "no IBAN".into(),
        });
        assert_eq!(status.code(), Code::FailedPrecondition);
        assert_eq!(
            status.message(),
            "No bank identifier for account acct-1 (consent consent-1, institution bank-1): no IBAN"
        );

        let any = status_detail(&status).expect("status carries a typed detail");
        assert_eq!(any.type_url, BankIdentifierUnavailableError::type_url());
        let detail =
            BankIdentifierUnavailableError::decode(Bytes::from(any.value)).expect("detail decodes");
        assert_eq!(detail.account_id, "acct-1");
    }

    #[test]
    fn test_commitment_error_maps_to_internal_without_its_detail() {
        let err = DomainError::CommitmentError {
            message: "error returned from database: relation \"sync_state\" does not exist".into(),
        };
        let status = domain_error_to_status(err);
        assert_eq!(status.code(), Code::Internal);
        assert_eq!(status.message(), "Commitment error");
        assert!(status.details().is_empty());
    }

    #[test]
    fn test_provider_error_maps_to_internal_without_its_detail() {
        let err = DomainError::ProviderError {
            message: r#"Plaid API error: {"error_code":"ITEM_LOGIN_REQUIRED","access_token":"access-sandbox-1"}"#
                .into(),
        };
        let status = domain_error_to_status(err);
        assert_eq!(status.code(), Code::Internal);
        assert_eq!(status.message(), "Provider error");
        assert!(status.details().is_empty());
    }

    #[test]
    fn test_internal_error_maps_to_internal_without_its_detail() {
        let err = DomainError::Internal {
            message: "pool timed out while waiting for an open connection".into(),
        };
        let status = domain_error_to_status(err);
        assert_eq!(status.code(), Code::Internal);
        assert_eq!(status.message(), "Internal error");
        assert!(status.details().is_empty());
    }

    // ── request id validation tests ─────────────────────────────────────

    #[test]
    fn test_require_consent_id_accepts_only_a_uuid() {
        require_consent_id("0f8fad5b-d9cb-469f-a165-70867728950e").expect("a UUID");
        for (consent_id, message) in [
            ("", "consent_id is required"),
            (
                "0f8fad5b-d9cb-469f-a165-70867728950e:acc_1",
                "consent_id is not a valid UUID",
            ),
            ("c-1", "consent_id is not a valid UUID"),
        ] {
            let status = require_consent_id(consent_id).expect_err(consent_id);
            assert_eq!(status.code(), Code::InvalidArgument);
            assert_eq!(status.message(), message);
        }
    }

    #[test]
    fn test_require_account_id_refuses_empty_whitespace_and_control_characters() {
        require_account_id("acc_oiin624kqjrg2mp2ea000").expect("a provider account id");
        require_account_id("acc:1").expect("an id with the store key delimiter");
        for (account_id, message) in [
            ("", "account_id is required"),
            ("acc 1", "account_id is not a valid account id"),
            ("acc\n1", "account_id is not a valid account id"),
        ] {
            let status = require_account_id(account_id).expect_err(account_id);
            assert_eq!(status.code(), Code::InvalidArgument);
            assert_eq!(status.message(), message);
        }
    }

    // ── domain_status_to_proto mapping tests ────────────────────────────

    #[test]
    fn test_domain_status_to_proto_all_variants() {
        use crate::net::pso::sra::provider::consent::v1::ConsentStatus as ProtoStatus;

        assert_eq!(
            domain_status_to_proto(DomainStatus::Unspecified),
            ProtoStatus::CONSENT_STATUS_UNSPECIFIED,
        );
        assert_eq!(
            domain_status_to_proto(DomainStatus::Pending),
            ProtoStatus::CONSENT_STATUS_PENDING,
        );
        assert_eq!(
            domain_status_to_proto(DomainStatus::Active),
            ProtoStatus::CONSENT_STATUS_ACTIVE,
        );
        assert_eq!(
            domain_status_to_proto(DomainStatus::Revoked),
            ProtoStatus::CONSENT_STATUS_REVOKED,
        );
        assert_eq!(
            domain_status_to_proto(DomainStatus::Expired),
            ProtoStatus::CONSENT_STATUS_EXPIRED,
        );
        assert_eq!(
            domain_status_to_proto(DomainStatus::Error),
            ProtoStatus::CONSENT_STATUS_ERROR,
        );
        assert_eq!(
            domain_status_to_proto(DomainStatus::ReauthorizationRequired),
            ProtoStatus::CONSENT_STATUS_REAUTHORIZATION_REQUIRED,
        );
    }

    // ── ProtoTypeUrl tests ──────────────────────────────────────────────

    #[test]
    fn type_url_derived_from_descriptor() {
        assert_eq!(
            ConsentNotFoundError::type_url(),
            "type.googleapis.com/net.pso.sra.provider.common.v1.ConsentNotFoundError"
        );
        assert_eq!(
            InvalidConsentStatus::type_url(),
            "type.googleapis.com/net.pso.sra.provider.common.v1.InvalidConsentStatus"
        );
        assert_eq!(
            PendingConsentExists::type_url(),
            "type.googleapis.com/net.pso.sra.provider.common.v1.PendingConsentExists"
        );
        assert_eq!(
            InvalidRequestError::type_url(),
            "type.googleapis.com/net.pso.sra.provider.common.v1.InvalidRequestError"
        );
        assert_eq!(
            ReauthorizationRequired::type_url(),
            "type.googleapis.com/net.pso.sra.provider.common.v1.ReauthorizationRequired"
        );
    }
}
