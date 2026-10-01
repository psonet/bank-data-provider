//! gRPC rich error detail support.
//!
//! Packs typed error details (e.g. `ConsentNotFoundError`) into a
//! `google.protobuf.Any` and attaches them to `volo_grpc::Status` via the
//! `grpc-status-details-bin` trailer.
//!
//! Error metadata (retryability, error category, gRPC status code) is declared
//! in the proto `server_error` annotation on each error message and is not sent
//! at runtime.
//!
//! # Usage
//!
//! ```ignore
//! use bdp_grpc::error::build_status_typed;
//! use bdp_grpc::net::pso::sra::provider::common::v1::ConsentNotFoundError;
//!
//! let status = build_status_typed(
//!     Code::NotFound,
//!     "Consent not found: abc-123",
//!     &ConsentNotFoundError { consent_id: "abc-123".into(), ..Default::default() },
//! );
//! ```

use crate::net::pso::sra::provider::common::v1::{
    file_descriptor_proto_errors, BankIdentifierUnavailableError, ConsentFeatureNotSupportedError,
    ConsentNotFoundError, InvalidConsentStatus, InvalidRequestError, OperationNotSupportedError,
    PendingConsentExists, ReauthorizationRequired,
};
use bdp_core::integration::error::DomainError;
use pilota::pb::well_known_types::any::Any;
use pilota::pb::{Message, PbMessage};
use pilota::FastStr;
use volo_grpc::codegen::Bytes;
use volo_grpc::{Code, Status};

use bdp_core::consent::ConsentStatus as DomainStatus;

/// Trait for proto messages with a known `type.googleapis.com/...` URL.
///
/// Implementations are generated via [`impl_proto_type_url!`] which derives the
/// URL from the proto file descriptor (package) and message descriptor (name).
pub trait ProtoTypeUrl {
    /// Returns the fully-qualified `type.googleapis.com/<package>.<MessageName>` URL.
    fn type_url() -> &'static str;
}

pub fn domain_error_to_status(err: DomainError) -> Status {
    match err {
        DomainError::PendingConsentExists {
            installation_id,
            institution_id,
        } => build_status_typed(
            Code::AlreadyExists,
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
            Code::NotFound,
            &format!("Consent not found: {consent_id}"),
            &ConsentNotFoundError {
                consent_id: FastStr::from(consent_id),
                ..Default::default()
            },
        ),
        DomainError::InvalidConsentStatus { consent_id, .. } => build_status_typed(
            Code::FailedPrecondition,
            &format!("Invalid consent status for consent {consent_id}"),
            &InvalidConsentStatus {
                consent_id: FastStr::from(consent_id),
                ..Default::default()
            },
        ),
        DomainError::ReauthorizationRequired { consent_id } => build_status_typed(
            Code::Unauthenticated,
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
            build_status_typed(Code::InvalidArgument, &message, &detail)
        }
        DomainError::NotSupported { message } => {
            let detail = OperationNotSupportedError {
                message: FastStr::from(message.clone()),
                ..Default::default()
            };
            build_status_typed(Code::Unimplemented, &message, &detail)
        }
        DomainError::ConsentFeatureNotSupported {
            consent_id,
            feature,
        } => build_status_typed(
            Code::FailedPrecondition,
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
            Code::FailedPrecondition,
            &format!(
                "No bank identifier for account {account_id} \
                 (consent {consent_id}, institution {institution_id}): {reason}"
            ),
            &BankIdentifierUnavailableError {
                account_id: FastStr::from(account_id),
                ..Default::default()
            },
        ),
        DomainError::CommitmentError { message } => {
            internal_error(format!("Commitment error: {message}"))
        }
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

        DomainError::ProviderError { message } | DomainError::Internal { message } => {
            internal_error(message)
        }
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
/// `FileDescriptorProto` and `DescriptorProto`.
///
/// Panics on first access if the message descriptor doesn't exist — catches
/// proto-to-Rust mismatches at startup rather than silently producing wrong URLs.
macro_rules! impl_proto_type_url {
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
    };
}

impl_proto_type_url!(ConsentNotFoundError, file_descriptor_proto_errors);
impl_proto_type_url!(InvalidConsentStatus, file_descriptor_proto_errors);
impl_proto_type_url!(PendingConsentExists, file_descriptor_proto_errors);
impl_proto_type_url!(InvalidRequestError, file_descriptor_proto_errors);
impl_proto_type_url!(ReauthorizationRequired, file_descriptor_proto_errors);
impl_proto_type_url!(OperationNotSupportedError, file_descriptor_proto_errors);
impl_proto_type_url!(
    ConsentFeatureNotSupportedError,
    file_descriptor_proto_errors
);
impl_proto_type_url!(BankIdentifierUnavailableError, file_descriptor_proto_errors);

/// Builds a `volo_grpc::Status` with a typed error detail packed as
/// `google.protobuf.Any` in the `grpc-status-details-bin` trailer.
///
/// `type_url` is the fully-qualified proto type URL (e.g.
/// `"type.googleapis.com/net.pso.sra.provider.common.v1.ConsentNotFoundError"`).
///
/// `detail` is any generated proto message that implements `pilota::pb::Message`.
pub fn build_status(code: Code, message: &str, type_url: &str, detail: &impl Message) -> Status {
    let value = detail.encode_to_vec(&mut Default::default());
    let any = Any {
        type_url: type_url.to_string(),
        value,
        ..Default::default()
    };
    let details = any
        .write_to_bytes()
        .expect("Any serialization should not fail");
    Status::with_details(code, message, Bytes::from(details))
}

/// Builds a `volo_grpc::Status` with `type_url` auto-derived from the
/// message's [`ProtoTypeUrl`] implementation.
pub fn build_status_typed<M: Message + ProtoTypeUrl>(
    code: Code,
    message: &str,
    detail: &M,
) -> Status {
    build_status(code, message, M::type_url(), detail)
}

// ── Public error helpers ──────────────────────────────────────────────────────

/// Returns `INVALID_ARGUMENT` with `InvalidRequestError` detail.
pub fn invalid_request(message: impl Into<String>) -> Status {
    let message = message.into();
    let detail = InvalidRequestError {
        message: FastStr::from(message.clone()),
        ..Default::default()
    };
    build_status_typed(Code::InvalidArgument, &message, &detail)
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

        let any = Any::parse_from_bytes(status.details()).expect("status carries an Any detail");
        assert_eq!(any.type_url, BankIdentifierUnavailableError::type_url());
        let detail =
            BankIdentifierUnavailableError::decode(Bytes::from(any.value)).expect("detail decodes");
        assert_eq!(detail.account_id, "acct-1");
    }

    #[test]
    fn test_commitment_error_maps_to_internal() {
        let err = DomainError::CommitmentError {
            message: "tree error".into(),
        };
        let status = domain_error_to_status(err);
        assert_eq!(status.code(), Code::Internal);
    }

    #[test]
    fn test_provider_error_maps_to_internal() {
        let err = DomainError::ProviderError {
            message: "api error".into(),
        };
        let status = domain_error_to_status(err);
        assert_eq!(status.code(), Code::Internal);
    }

    #[test]
    fn test_internal_error_maps_to_internal() {
        let err = DomainError::Internal {
            message: "internal error".into(),
        };
        let status = domain_error_to_status(err);
        assert_eq!(status.code(), Code::Internal);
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
