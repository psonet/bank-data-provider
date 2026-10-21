//! Unified domain error type.
//!
//! All service-layer operations (`ConsentOperations`, `AccountOperations`,
//! `TransactionSyncOrchestrator`) return `Result<T, DomainError>`. The gRPC
//! wrapper layer maps `DomainError` variants to typed gRPC error details.

use chrono::{DateTime, Utc};

use crate::consent::ConsentStatus;

/// Domain-level error shared across consent, account, and transaction services.
///
/// Each variant maps to a specific gRPC status code and typed error detail
/// in the gRPC wrapper layer (see `bdp-grpc::domain_error`).
#[derive(Debug, Clone, thiserror::Error)]
pub enum DomainError {
    /// A pending consent already exists for this installation + institution.
    #[error(
        "Pending consent already exists for installation {installation_id} and institution {institution_id}"
    )]
    PendingConsentExists {
        installation_id: String,
        institution_id: String,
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

    /// The cursor is malformed or does not match the request scope.
    #[error("Invalid cursor: {message}")]
    InvalidCursor { message: String },

    /// The request parameters are invalid.
    #[error("{message}")]
    InvalidRequest { message: String },

    /// The request's `worldwide_day` is not after the day its cursor was
    /// issued for (RFC-0019 B3): a cursor chain settles at most one sync per
    /// day. Days are `YYYYMMDD`. Retrying the same request cannot succeed,
    /// so this maps to gRPC `INVALID_ARGUMENT`.
    #[error(
        "the cursor of consent {consent_id} was issued by the sync of worldwide day \
         {cursor_day}; a request from it must name a later day than {cursor_day}, \
         not {requested_day}"
    )]
    WorldwideDayNotAfterCursor {
        consent_id: String,
        cursor_day: u32,
        requested_day: u32,
    },

    /// No sync state is held for the request's cursor (expired, or never
    /// issued): the caller starts again from a start date. `INVALID_ARGUMENT`.
    #[error(
        "no commitment state is held for this cursor of consent {consent_id} account \
         {account_id} (expired or never issued)"
    )]
    CursorStateNotHeld {
        consent_id: String,
        account_id: String,
    },

    /// The request's `end_timestamp` lies more than the provider's tolerance
    /// after its own clock (RFC-0019 B5): the day it names has not ended.
    /// The same request succeeds once it has, so this maps to gRPC
    /// `FAILED_PRECONDITION` and is retryable.
    #[error(
        "worldwide_day {worldwide_day} has not ended: end_timestamp {end_timestamp} is more \
         than {tolerance_secs}s after this provider's clock ({provider_time})"
    )]
    DayNotEnded {
        worldwide_day: u32,
        end_timestamp: DateTime<Utc>,
        provider_time: DateTime<Utc>,
        tolerance_secs: i64,
    },

    /// The user must re-authorize the consent at the institution.
    ///
    /// Returned when a provider detects that the user's credentials are no
    /// longer valid (e.g. Plaid `ITEM_LOGIN_REQUIRED`). The caller should
    /// transition the consent to `ReauthorizationRequired` and prompt the
    /// user to recover via a new authorization flow.
    #[error("Reauthorization required for consent {consent_id}")]
    ReauthorizationRequired { consent_id: String },

    /// The bank/aggregator API returned an error.
    #[error("Provider error: {message}")]
    ProviderError { message: String },

    /// The provider has no bank identifier for the account, so its
    /// transactions cannot be synced. Retrying the same account cannot
    /// succeed, so this maps to gRPC `FAILED_PRECONDITION`.
    #[error(
        "No bank identifier for account {account_id} \
         (consent {consent_id}, institution {institution_id}): {reason}"
    )]
    BankIdentifierUnavailable {
        consent_id: String,
        institution_id: String,
        account_id: String,
        reason: String,
    },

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

    /// A dependency this operation needs could not be reached, and the same
    /// request may succeed later.
    ///
    /// Distinct from [`Internal`](Self::Internal) because the difference is the
    /// caller's to act on: this one says "ask again", and reaches the wire as
    /// `UNAVAILABLE`, the status a client's retry policy acts on. Returning it
    /// for a fault that will repeat would turn a permanent failure into a retry
    /// loop, so it is only for the transient case.
    #[error("Temporarily unavailable: {message}")]
    TemporarilyUnavailable { message: String },

    /// Another sync of this account holds its lease (RFC-0012); retry
    /// after `retry_after_secs`.
    #[error(
        "a sync of consent {consent_id} account {account_id} is in progress; retry in {retry_after_secs}s"
    )]
    SyncInProgress {
        consent_id: String,
        account_id: String,
        retry_after_secs: i64,
    },

    /// This instance is quarantined (RFC-0012): its heartbeat found another
    /// holder of its instance id, or its record gone. It serves nothing
    /// until an operator restarts it.
    #[error("instance quarantined: {reason}")]
    Quarantined { reason: String },

    /// The store's sync head for this account is behind what this enclave
    /// already advanced it to (RFC-0012): a rollback or a replaced database.
    #[error(
        "sync head of consent {consent_id} account {account_id} regressed: this enclave advanced it to {expected}, the store holds {actual}"
    )]
    StateRegressed {
        consent_id: String,
        account_id: String,
        expected: u64,
        actual: u64,
    },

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
    fn test_reauthorization_required_display() {
        let err = DomainError::ReauthorizationRequired {
            consent_id: "consent-42".to_string(),
        };
        assert_eq!(
            err.to_string(),
            "Reauthorization required for consent consent-42"
        );
    }

    #[test]
    fn test_reauthorization_required_debug() {
        let err = DomainError::ReauthorizationRequired {
            consent_id: "c-1".to_string(),
        };
        let debug = format!("{:?}", err);
        assert!(debug.contains("ReauthorizationRequired"));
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
            DomainError::PendingConsentExists {
                installation_id: "i".into(),
                institution_id: "b".into(),
            },
            DomainError::ConsentNotFound {
                consent_id: "c".into(),
            },
            DomainError::InvalidConsentStatus {
                consent_id: "c".into(),
                status: ConsentStatus::Pending,
            },
            DomainError::InvalidCursor {
                message: "bad".into(),
            },
            DomainError::InvalidRequest {
                message: "bad".into(),
            },
            DomainError::WorldwideDayNotAfterCursor {
                consent_id: "c".into(),
                cursor_day: 20_260_910,
                requested_day: 20_260_910,
            },
            DomainError::CursorStateNotHeld {
                consent_id: "c".into(),
                account_id: "a".into(),
            },
            DomainError::DayNotEnded {
                worldwide_day: 20_260_910,
                end_timestamp: DateTime::UNIX_EPOCH,
                provider_time: DateTime::UNIX_EPOCH,
                tolerance_secs: 3_600,
            },
            DomainError::ReauthorizationRequired {
                consent_id: "c".into(),
            },
            DomainError::ProviderError {
                message: "fail".into(),
            },
            DomainError::BankIdentifierUnavailable {
                consent_id: "c".into(),
                institution_id: "i".into(),
                account_id: "a".into(),
                reason: "none".into(),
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
