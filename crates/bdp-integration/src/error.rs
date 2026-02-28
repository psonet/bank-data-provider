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

    /// An error occurred in the authenticated tree layer.
    #[error("Tree error: {message}")]
    TreeError { message: String },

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
