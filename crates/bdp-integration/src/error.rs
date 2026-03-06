//! Unified domain error type.
//!
//! All service-layer operations (`ConsentOperations`, `AccountOperations`,
//! `TransactionSyncOrchestrator`) return `Result<T, DomainError>`. The gRPC
//! wrapper layer maps `DomainError` variants to typed gRPC error details.

use crate::consent::ConsentStatus;

/// Domain-level error shared across consent, account, and transaction services.
///
/// Each variant maps to a specific gRPC status code and typed error detail
/// in the gRPC wrapper layer (see `bdp-grpc::domain_error`).
#[derive(Debug, Clone, thiserror::Error)]
pub enum DomainError {
    /// The bank_id is not supported by this provider.
    #[error("Bank not supported: {bank_id}")]
    BankNotSupported { bank_id: String },

    /// A pending consent already exists for this installation + bank.
    #[error(
        "Pending consent already exists for installation {installation_id} and bank {bank_id}"
    )]
    PendingConsentExists {
        installation_id: String,
        bank_id: String,
    },

    /// The consent was not found.
    #[error("Consent not found: {consent_id}")]
    ConsentNotFound { consent_id: String },

    /// The consent is in an invalid status for the requested operation.
    #[error("Invalid consent status for consent {consent_id}: {status:?}")]
    InvalidConsentStatus {
        consent_id: String,
        status: ConsentStatus,
    },

    /// The consent token is not available (user has not completed authorization).
    #[error("Consent token unavailable for consent {consent_id}")]
    ConsentTokenUnavailable { consent_id: String },

    /// The cursor is malformed or does not match the request scope.
    #[error("Invalid cursor: {message}")]
    InvalidCursor { message: String },

    /// The request parameters are invalid.
    #[error("{message}")]
    InvalidRequest { message: String },

    /// The user must re-authenticate at the institution.
    ///
    /// Returned when a provider detects that the user's credentials are no
    /// longer valid (e.g. Plaid `ITEM_LOGIN_REQUIRED`). The caller should
    /// transition the consent to `ReauthenticationRequired` and prompt the
    /// user to recover via a new authorization flow.
    #[error("Reauthentication required for consent {consent_id}")]
    ReauthenticationRequired { consent_id: String },

    /// The bank/aggregator API returned an error.
    #[error("Provider error: {message}")]
    ProviderError { message: String },

    /// An error occurred in the sync commitment layer (e.g. proof
    /// generation or state deserialization failed).
    #[error("Commitment error: {message}")]
    CommitmentError { message: String },

    /// The requested operation is not supported by this provider.
    ///
    /// Returned by the default [`ConsentIntegration::extend_consent`](crate::integration::ConsentIntegration::extend_consent)
    /// implementation for providers that do not support consent extension.
    /// Maps to gRPC `UNIMPLEMENTED`.
    #[error("Operation not supported: {message}")]
    NotSupported { message: String },

    /// The consent does not have the required feature flag.
    ///
    /// Returned by `ConsentServiceOrchestrator::extend_consent` when
    /// [`ConsentRecord::features`](crate::consent::ConsentRecord) does not
    /// contain the required [`ConsentFeature`](crate::consent::ConsentFeature).
    /// Maps to gRPC `FAILED_PRECONDITION`.
    #[error("Consent {consent_id} does not support feature: {feature}")]
    ConsentFeatureNotSupported { consent_id: String, feature: String },

    /// An internal/unexpected error occurred.
    #[error("Internal error: {message}")]
    Internal { message: String },
}

impl From<anyhow::Error> for DomainError {
    fn from(err: anyhow::Error) -> Self {
        DomainError::Internal {
            message: format!("{}", err),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_reauthentication_required_display() {
        let err = DomainError::ReauthenticationRequired {
            consent_id: "consent-42".to_string(),
        };
        assert_eq!(
            err.to_string(),
            "Reauthentication required for consent consent-42"
        );
    }

    #[test]
    fn test_reauthentication_required_debug() {
        let err = DomainError::ReauthenticationRequired {
            consent_id: "c-1".to_string(),
        };
        let debug = format!("{:?}", err);
        assert!(debug.contains("ReauthenticationRequired"));
        assert!(debug.contains("c-1"));
    }

    #[test]
    fn test_from_anyhow_error() {
        let anyhow_err = anyhow::anyhow!("something went wrong");
        let domain_err: DomainError = anyhow_err.into();
        assert!(
            matches!(domain_err, DomainError::Internal { ref message } if message.contains("something went wrong"))
        );
    }

    #[test]
    fn test_all_variants_display() {
        // Verify every variant produces a non-empty Display string.
        let variants: Vec<DomainError> = vec![
            DomainError::BankNotSupported {
                bank_id: "X".into(),
            },
            DomainError::PendingConsentExists {
                installation_id: "i".into(),
                bank_id: "b".into(),
            },
            DomainError::ConsentNotFound {
                consent_id: "c".into(),
            },
            DomainError::InvalidConsentStatus {
                consent_id: "c".into(),
                status: ConsentStatus::Pending,
            },
            DomainError::ConsentTokenUnavailable {
                consent_id: "c".into(),
            },
            DomainError::InvalidCursor {
                message: "bad".into(),
            },
            DomainError::InvalidRequest {
                message: "bad".into(),
            },
            DomainError::ReauthenticationRequired {
                consent_id: "c".into(),
            },
            DomainError::ProviderError {
                message: "fail".into(),
            },
            DomainError::CommitmentError {
                message: "fail".into(),
            },
            DomainError::Internal {
                message: "fail".into(),
            },
        ];
        for variant in &variants {
            assert!(
                !variant.to_string().is_empty(),
                "Empty Display for {:?}",
                variant
            );
        }
    }
}
