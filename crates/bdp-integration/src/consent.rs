//! Consent domain types and operations trait.
//!
//! Contains domain types for consent lifecycle management.
//! The orchestration service (`ConsentService`) lives in `bdp-core`.

use std::future::Future;

use chrono::{DateTime, Utc};

use crate::bank_identifier::{BankIdentifier, BankIdentifierScheme};
use crate::error::DomainError;
use crate::processing_version::ProcessingVersion;

// ── Domain types ────────────────────────────────────────────────────────────

/// Status of a consent in the domain model.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ConsentStatus {
    Unspecified,
    Pending,
    Active,
    Revoked,
    Expired,
    Error,
    ReauthorizationRequired,
}

/// A capability feature that a consent may support.
///
/// Features are determined at `initialize` time by the provider and
/// persisted in [`ConsentRecord`]. Clients discover capabilities via
/// `GetConsent` which returns the `Consent` message with a `features` field.
///
/// # Extensibility
///
/// New variants may be added over time as providers gain capabilities.
/// Callers should check for specific features rather than assuming a
/// closed set.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub enum ConsentFeature {
    /// Consent supports lightweight extension (UK OBIE only via Yapily).
    ///
    /// When present, callers may call `ExtendConsent` to reset the
    /// `reconfirmBy` deadline without full SCA re-authentication.
    Extension,
}

/// Error classification for consents in error state.
///
/// Surfaces in two places:
///  - the gRPC `ConsentIntegrationDetails.error_code` field, and
///  - the post-authorization redirect's `errorMessage` query param (via
///    [`ConsentErrorCode::as_redirect_str`]).
///
/// Both surfaces carry the same code so a client that receives a
/// `success=false` redirect can show consistent UX with what it sees
/// when it refetches the consent record. The wire format is a stable
/// UPPER_SNAKE_CASE string; new variants are appended and clients should
/// treat unknown values as [`ConsentErrorCode::Unknown`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub enum ConsentErrorCode {
    Unspecified,
    Unknown,
    UrlExpired,
    UnexpectedBank,
    ProviderError,
    UserActionRequired,
    /// User explicitly cancelled at the bank or mock consent page.
    UserCancelled,
    /// Bank declined the consent request (institution-side denial,
    /// distinct from a transient bank outage).
    BankRejected,
    /// Bank API errored, timed out, or was unreachable. The bank may
    /// recover; the client can retry later.
    BankUnavailable,
    /// User picked an institution we don't have a BIC mapping for.
    /// Plaid-specific today, but applicable to any provider that lets
    /// the user choose the institution mid-flow.
    UnsupportedInstitution,
}

impl ConsentErrorCode {
    /// Stable wire representation for the redirect `errorMessage`
    /// query param and any other client-facing surface that needs a
    /// short opaque code. Never localized; mobile maps the code to a
    /// user-facing string on its side.
    pub fn as_redirect_str(self) -> &'static str {
        match self {
            Self::Unspecified => "UNSPECIFIED",
            Self::Unknown => "UNKNOWN",
            Self::UrlExpired => "URL_EXPIRED",
            Self::UnexpectedBank => "UNEXPECTED_BANK",
            Self::ProviderError => "PROVIDER_ERROR",
            Self::UserActionRequired => "USER_ACTION_REQUIRED",
            Self::UserCancelled => "USER_CANCELLED",
            Self::BankRejected => "BANK_REJECTED",
            Self::BankUnavailable => "BANK_UNAVAILABLE",
            Self::UnsupportedInstitution => "UNSUPPORTED_INSTITUTION",
        }
    }

    /// Default error code for a consent status that carries no more specific
    /// classification: an `Error` consent gets the generic `ProviderError`;
    /// any other status has none. Callers with a more specific code (e.g.
    /// callback handlers) set it directly.
    pub fn from_status(status: &ConsentRecordStatus) -> Option<ConsentErrorCode> {
        match status {
            ConsentRecordStatus::Error => Some(ConsentErrorCode::ProviderError),
            _ => None,
        }
    }
}

/// Result of a successful consent initialization.
#[derive(Debug, Clone)]
pub struct ConsentInitResult {
    /// Internal provider-specific consent ID.
    pub consent_id: String,
    /// Authorization URL the user should be redirected to.
    pub authorization_url: String,
    /// Optional expiration timestamp for the authorization URL.
    pub authorization_url_expires_at: Option<DateTime<Utc>>,
    /// Capabilities supported by this consent, determined at initialize time.
    ///
    /// Providers set this based on provider-specific logic (e.g. Yapily sets
    /// [`ConsentFeature::Extension`] for UK OBIE consents where
    /// `country_code == "GB"`).
    pub features: Vec<ConsentFeature>,
    /// Optional provider-specific reference for O(1) lookup in callbacks.
    ///
    /// When set, the orchestrator stores a `provider_ref → consent_id`
    /// mapping so that callback/webhook handlers can locate the consent
    /// without a full scan. E.g. Yapily's `consent_request_id`.
    pub provider_ref: Option<String>,
    /// Processing version for this consent. Controls behavioral changes
    /// in the sync pipeline (e.g. bank identifier hash format).
    pub processing_version: ProcessingVersion,
    /// Bank identifier scheme configured for this consent's deployment.
    pub bank_identifier_scheme: Option<BankIdentifierScheme>,
}

/// Full consent information, returned by `get_consent`.
#[derive(Debug, Clone)]
pub struct ConsentInfo {
    pub consent_id: String,
    pub bank_id: String,
    pub installation_id: String,
    pub status: ConsentStatus,
    pub error_code: Option<ConsentErrorCode>,
    pub error_detail: Option<String>,
    pub last_successful_transactions_update: Option<DateTime<Utc>>,
    pub last_failed_transactions_update: Option<DateTime<Utc>>,
    pub redirect_url: String,
    /// Capabilities supported by this consent.
    pub features: Vec<ConsentFeature>,
    /// Consent expiration timestamp, if known.
    pub expires_at: Option<DateTime<Utc>>,
    /// Bank identifier scheme configured for this consent.
    pub bank_identifier_scheme: Option<BankIdentifierScheme>,
}

/// Result of a successful consent recovery (reauthorization).
#[derive(Debug, Clone)]
pub struct ConsentRecoverResult {
    pub consent_id: String,
    pub authorization_url: String,
    pub authorization_url_expires_at: Option<DateTime<Utc>>,
}

/// Result of a successful consent extension.
#[derive(Debug, Clone)]
pub struct ConsentExtendResult {
    /// The consent ID that was extended.
    pub consent_id: String,
    /// Updated deadline for the next reconfirmation. May be `None` if the
    /// provider does not return this field.
    pub reconfirm_by: Option<DateTime<Utc>>,
    /// Authorization URL for user reauthentication when silent extension is not possible.
    pub authorization_url: Option<String>,
    /// Expiration timestamp for the authorization URL.
    pub authorization_url_expires_at: Option<DateTime<Utc>>,
}

/// Result of refreshing consent status from the downstream provider.
///
/// Returned by [`ConsentIntegration::refresh_consent_status`](crate::integration::ConsentIntegration::refresh_consent_status).
/// Contains the provider-reported status, updated provider data (e.g. newly
/// retrieved consent token), and optional error detail.
#[derive(Debug, Clone)]
pub struct ConsentRefreshResult<D> {
    /// The provider-reported consent status, mapped to domain status.
    pub status: ConsentRecordStatus,
    /// Updated provider-specific data (e.g. newly retrieved consent_token).
    pub provider_data: D,
    /// Optional error detail if the provider reports an error state.
    pub error_detail: Option<String>,
    /// Optional error classification if the provider reports an error state.
    pub error_code: Option<ConsentErrorCode>,
    /// Consent expiration timestamp, if known.
    pub expires_at: Option<DateTime<Utc>>,
}

// ── ConsentStore types ─────────────────────────────────────────────────────

/// Status of a consent record in the store.
#[derive(Debug, Clone, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub enum ConsentRecordStatus {
    /// Consent created, waiting for user to complete bank authorization.
    AwaitingAuthorization,
    /// User completed authorization; consent is active.
    Authorized,
    /// Consent has been revoked by user or provider.
    Revoked,
    /// Consent has expired and requires reauthorization.
    Expired,
    /// Provider credentials have changed; user must re-authorize.
    ///
    /// Distinct from `Expired` (time-based expiry): this status indicates the
    /// user's credentials at the institution are no longer valid (e.g. password
    /// reset, MFA update) and the user must complete a new authorization flow.
    /// Used by Plaid's `ITEM_LOGIN_REQUIRED` error.
    ReauthorizationRequired,
    /// An error occurred during the consent lifecycle.
    Error,
}

/// Generic consent record with provider-specific extension data.
///
/// Common fields (consent_id, bank_id, installation_id, etc.) are known
/// to the core crate and used by `ConsentService`.
/// The `provider_data` field carries whatever provider-specific state
/// the integration needs (Yapily user UUID, consent tokens, etc.).
#[derive(Debug, Clone)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
#[cfg_attr(
    feature = "serde",
    serde(bound(
        serialize = "D: serde::Serialize",
        deserialize = "D: serde::de::DeserializeOwned"
    ))
)]
pub struct ConsentRecord<D: Clone> {
    /// Internal consent ID (UUID v4, generated by ConsentService).
    pub consent_id: String,
    /// SRA bank identifier.
    pub bank_id: String,
    /// Installation identifier — opaque ID segregating consents per app installation.
    pub installation_id: String,
    /// Current consent status.
    pub status: ConsentRecordStatus,
    /// Redirect URL provided during initialization.
    pub redirect_url: String,
    /// Error detail message (populated when status is Error).
    pub error_detail: Option<String>,
    /// Provider-specific data (Yapily fields, Plaid fields, etc.).
    pub provider_data: D,
    /// Capabilities supported by this consent.
    ///
    /// Populated from [`ConsentInitResult::features`] during initialization.
    /// Uses `#[serde(default)]` so legacy records without this field
    /// deserialize to an empty vec (treat as no features supported).
    #[cfg_attr(feature = "serde", serde(default))]
    pub features: Vec<ConsentFeature>,
    /// Consent expiration timestamp, if known.
    #[cfg_attr(feature = "serde", serde(default))]
    pub expires_at: Option<DateTime<Utc>>,
    /// When the authorization URL expires. Set during initialization from
    /// [`ConsentInitResult::authorization_url_expires_at`]. Used to allow
    /// creating a new consent when the pending consent's URL has expired.
    #[cfg_attr(feature = "serde", serde(default))]
    pub authorization_url_expires_at: Option<DateTime<Utc>>,
    /// Provider-specific reference key stored in the provider_ref index.
    /// Populated from [`ConsentInitResult::provider_ref`] during initialization.
    /// Stored here so the index entry can be cleaned up when the consent expires.
    #[cfg_attr(feature = "serde", serde(default))]
    pub provider_ref: Option<String>,
    /// When this consent was created.
    pub created_at: DateTime<Utc>,
    /// When this consent was last updated.
    pub updated_at: DateTime<Utc>,
    /// Processing version controlling behavioral changes in the pipeline.
    /// Legacy records without this field deserialize to `V0`.
    /// MUST remain after `updated_at` — bincode is positional, so appending
    /// new fields at the end preserves backward compatibility with old records.
    #[cfg_attr(feature = "serde", serde(default))]
    pub processing_version: ProcessingVersion,
    /// Bank identifier scheme configured for this consent's deployment.
    /// `None` for legacy consents that predate multi-scheme support.
    #[cfg_attr(feature = "serde", serde(default))]
    pub bank_identifier_scheme: Option<BankIdentifierScheme>,
    /// Error classification, populated when `status` transitions to `Error`.
    /// Surfaces as the gRPC `ConsentIntegrationDetails.error_code`.
    /// Back-compat is handled by the storage layer (bdp-store): bincode is not
    /// self-describing, so appending this field does NOT keep older records
    /// readable on its own — they are decoded via dedicated legacy readers and
    /// re-stamped. Do not rely on append-only field addition for compatibility.
    #[cfg_attr(feature = "serde", serde(default))]
    pub error_code: Option<ConsentErrorCode>,
}

// ── ConsentOperations trait ─────────────────────────────────────────────────

pub trait ConsentOperations: Send + Sync {
    /// Initialize a new consent for the given bank and installation.
    fn initialize_consent(
        &self,
        bank_id: &str,
        installation_id: &str,
        redirect_url: &str,
        locale: &str,
    ) -> impl Future<Output = Result<ConsentInitResult, DomainError>> + Send;

    /// Retrieve the current state of a consent.
    ///
    /// When `force_refresh` is `true`, queries the downstream provider
    /// for the current consent status and reconciles any differences
    /// before returning the response.
    fn get_consent(
        &self,
        consent_id: &str,
        force_refresh: bool,
    ) -> impl Future<Output = Result<ConsentInfo, DomainError>> + Send;

    /// Revoke an active consent.
    fn revoke_consent(
        &self,
        consent_id: &str,
    ) -> impl Future<Output = Result<String, DomainError>> + Send;

    /// Recover a consent that requires reauthorization.
    fn recover_consent(
        &self,
        consent_id: &str,
        locale: &str,
    ) -> impl Future<Output = Result<ConsentRecoverResult, DomainError>> + Send;

    /// Retrieve the access token for a consent.
    fn get_auth_token(
        &self,
        consent_id: &str,
    ) -> impl Future<Output = Result<Option<String>, DomainError>> + Send;

    /// Resolve the bank identifier for a specific account under a consent.
    ///
    /// Returns `None` for legacy consents (V0) or when the provider does
    /// not support bank identifier resolution.
    fn get_bank_identifier(
        &self,
        consent_id: &str,
        account_id: &str,
    ) -> impl Future<Output = Result<Option<BankIdentifier>, DomainError>> + Send;

    /// Retrieve the processing version for a consent.
    ///
    /// Returns `ProcessingVersion::V0` for legacy consents.
    fn get_processing_version(
        &self,
        consent_id: &str,
    ) -> impl Future<Output = Result<ProcessingVersion, DomainError>> + Send;

    /// Extend a consent's reconfirmation deadline.
    ///
    /// The caller must supply a `user_confirmed_at` timestamp attesting when
    /// the payment service user (PSU) confirmed continued access. This satisfies
    /// PSD2 RTS Article 10 SCA reconfirmation requirements.
    ///
    /// Returns [`DomainError::ConsentFeatureNotSupported`] if the consent does not
    /// have the [`ConsentFeature::Extension`] feature flag. Returns
    /// [`DomainError::InvalidConsentStatus`] if the consent is not in `Authorized` status.
    fn extend_consent(
        &self,
        consent_id: &str,
        user_confirmed_at: DateTime<Utc>,
    ) -> impl Future<Output = Result<ConsentExtendResult, DomainError>> + Send;

    /// Delete a previously revoked consent and all associated data.
    fn delete_consent(
        &self,
        consent_id: &str,
    ) -> impl Future<Output = Result<String, DomainError>> + Send;
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn consent_error_code_redirect_strings_are_stable() {
        // Every variant must produce a UPPER_SNAKE_CASE wire string. Mobile
        // pattern-matches on these literals; changing one breaks the contract.
        let cases = [
            (ConsentErrorCode::Unspecified, "UNSPECIFIED"),
            (ConsentErrorCode::Unknown, "UNKNOWN"),
            (ConsentErrorCode::UrlExpired, "URL_EXPIRED"),
            (ConsentErrorCode::UnexpectedBank, "UNEXPECTED_BANK"),
            (ConsentErrorCode::ProviderError, "PROVIDER_ERROR"),
            (ConsentErrorCode::UserActionRequired, "USER_ACTION_REQUIRED"),
            (ConsentErrorCode::UserCancelled, "USER_CANCELLED"),
            (ConsentErrorCode::BankRejected, "BANK_REJECTED"),
            (ConsentErrorCode::BankUnavailable, "BANK_UNAVAILABLE"),
            (
                ConsentErrorCode::UnsupportedInstitution,
                "UNSUPPORTED_INSTITUTION",
            ),
        ];
        for (code, expected) in cases {
            assert_eq!(code.as_redirect_str(), expected, "code={code:?}");
        }
    }

    #[test]
    fn test_consent_record_status_reauthorization_required_eq() {
        assert_eq!(
            ConsentRecordStatus::ReauthorizationRequired,
            ConsentRecordStatus::ReauthorizationRequired,
        );
        assert_ne!(
            ConsentRecordStatus::ReauthorizationRequired,
            ConsentRecordStatus::Expired,
        );
        assert_ne!(
            ConsentRecordStatus::ReauthorizationRequired,
            ConsentRecordStatus::Error,
        );
    }

    #[test]
    fn test_consent_record_status_debug() {
        let status = ConsentRecordStatus::ReauthorizationRequired;
        let debug = format!("{:?}", status);
        assert!(debug.contains("ReauthorizationRequired"));
    }

    #[test]
    fn test_consent_record_status_clone() {
        let original = ConsentRecordStatus::ReauthorizationRequired;
        let cloned = original.clone();
        assert_eq!(original, cloned);
    }

    #[test]
    fn test_all_consent_record_statuses_distinct() {
        let statuses = vec![
            ConsentRecordStatus::AwaitingAuthorization,
            ConsentRecordStatus::Authorized,
            ConsentRecordStatus::Revoked,
            ConsentRecordStatus::Expired,
            ConsentRecordStatus::ReauthorizationRequired,
            ConsentRecordStatus::Error,
        ];
        // Each status must be distinct from all others.
        for (i, a) in statuses.iter().enumerate() {
            for (j, b) in statuses.iter().enumerate() {
                if i == j {
                    assert_eq!(a, b);
                } else {
                    assert_ne!(a, b, "{:?} should not equal {:?}", a, b);
                }
            }
        }
    }
}
