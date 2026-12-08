//! Consent domain types and operations trait.
//!
//! Contains domain types for consent lifecycle management.
//! The orchestration service (`ConsentService`) lives in `bdp-core`.

use std::collections::BTreeMap;
use std::future::Future;

use crate::bank_identifier::{BankIdentifier, BankIdentifierScheme};
use crate::error::DomainError;
use crate::processing_version::ProcessingVersion;
use chrono::{DateTime, Duration, Utc};
use url::Url;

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
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub enum ConsentErrorCode {
    #[default]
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
    pub institution_id: String,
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
/// Common fields (consent_id, institution_id, installation_id, etc.) are known to the
/// core crate and used by `ConsentService`. The `provider_data` field carries
/// whatever provider-specific state the integration needs (Yapily user UUID,
/// consent tokens, etc.). Status-specific data lives in [`state`](Self::state),
/// which encodes the consent lifecycle as a state machine.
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
    /// Provider-native institution identifier the consent was initialized with.
    pub institution_id: String,
    /// Installation identifier — opaque ID segregating consents per app installation.
    pub installation_id: String,
    /// When this consent was created.
    pub created_at: DateTime<Utc>,
    /// When this consent was last updated.
    pub updated_at: DateTime<Utc>,
    /// Business version of consent.
    pub processing_version: ProcessingVersion,
    /// Bank identifier scheme configured for this consent's deployment.
    pub bank_identifier_scheme: BankIdentifierScheme,
    /// Redirect URL provided during initialization.
    pub redirect_url: Url,
    /// Capabilities supported by this consent.
    ///
    /// Populated from [`ConsentInitResult::features`] during initialization;
    /// empty means no features supported.
    #[cfg_attr(feature = "serde", serde(default))]
    pub features: Vec<ConsentFeature>,
    /// Each account's bank identifier, keyed by provider account id, as it
    /// was first resolved. It enters every fingerprint of the account's
    /// records, so it is kept for good: an account whose provider later
    /// reports another one (Plaid's Auth appearing or disappearing for it)
    /// still fingerprints its records as before.
    #[cfg_attr(feature = "serde", serde(default))]
    pub bank_identifiers: BTreeMap<String, BankIdentifier>,

    pub provider_data: D,
    pub state: ConsentRecordState,
}

#[derive(Debug, Clone)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub enum ConsentRecordState {
    /// Consent created, waiting for user to complete bank authorization.
    AwaitingAuthorization(AwaitingAuthorizationConsentState),
    /// User completed authorization; consent is active.
    Authorized(AuthorizedConsentState),
    /// An error occurred during the consent lifecycle.
    Error(ErrorConsentState),
    /// Consent has been revoked by user or provider. In this state provider_data must be None.
    Revoked(RevokedConsentState),
    /// Consent has expired and requires reauthorization.
    Expired(ExpiredConsentState),
    /// Provider credentials have changed; user must re-authorize.
    ///
    /// Distinct from `Expired` (time-based expiry): this status indicates the
    /// user's credentials at the institution are no longer valid (e.g. password
    /// reset, MFA update) and the user must complete a new authorization flow.
    /// Used by Plaid's `ITEM_LOGIN_REQUIRED` error.
    ReauthorizationRequired(ReauthorizationRequiredConsentState),
}

#[derive(Debug, Clone)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub struct ReauthorizationRequiredConsentState {
    /// When the provider signalled that reauthorization is required.
    pub requested_at: DateTime<Utc>,
    /// How long the consent had been `Authorized` before reauthorization was
    /// requested; `Duration::zero()` if it was never authorized.
    pub was_active_for: Duration,
}

#[derive(Debug, Clone)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub struct ExpiredConsentState {
    pub expired_at: DateTime<Utc>,
    pub was_active_for: Duration,
}

#[derive(Debug, Clone)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub struct RevokedConsentState {
    pub revoked_at: DateTime<Utc>,
    pub was_active_for: Duration,
}

#[derive(Debug, Clone)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub struct AuthorizedConsentState {
    /// Consent authorization timestamp.
    pub authorized_at: DateTime<Utc>,
    /// Consent expiration timestamp. Populated with the provider-reported
    /// expiry at the `Authorized` transition.
    pub expires_at: DateTime<Utc>,
}

#[derive(Debug, Clone)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub struct ErrorConsentState {
    pub failed_at: DateTime<Utc>,
    /// Error classification, populated when `status` transitions to `Error`.
    /// Surfaces as the gRPC `ConsentIntegrationDetails.error_code`.
    /// The record is stored as a proto message (bdp-store), so a field added
    /// here needs a proto field of its own — this state lives in the proto,
    /// not in `provider_data`. Only `provider_data` is a tagged,
    /// self-describing CBOR blob that a provider may evolve on its own.
    #[cfg_attr(feature = "serde", serde(default))]
    pub error_code: ConsentErrorCode,
    /// Error detail message (populated when status is Error).
    pub error_detail: String,
}

#[derive(Debug, Clone)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub struct AwaitingAuthorizationConsentState {
    /// Provider-specific reference key stored in the provider_ref index.
    /// Stored here so the index entry can be cleaned up when the consent expires.
    pub provider_ref: String,

    /// When the authorization URL expires. Set during initialization from
    /// [`ConsentInitResult::authorization_url_expires_at`]. Used to allow
    /// creating a new consent when the pending consent's URL has expired.
    pub authorization_url_expires_at: DateTime<Utc>,
}

impl ConsentRecordState {
    /// The [`ConsentRecordStatus`] discriminant for this state.
    pub fn status(&self) -> ConsentRecordStatus {
        match self {
            Self::AwaitingAuthorization(_) => ConsentRecordStatus::AwaitingAuthorization,
            Self::Authorized(_) => ConsentRecordStatus::Authorized,
            Self::Error(_) => ConsentRecordStatus::Error,
            Self::Revoked(_) => ConsentRecordStatus::Revoked,
            Self::Expired(_) => ConsentRecordStatus::Expired,
            Self::ReauthorizationRequired(_) => ConsentRecordStatus::ReauthorizationRequired,
        }
    }
}

impl<D: Clone> ConsentRecord<D> {
    /// The current [`ConsentRecordStatus`], derived from [`state`](Self::state).
    pub fn status(&self) -> ConsentRecordStatus {
        self.state.status()
    }

    // ── State-specific field accessors ───────────────────────────────────────
    // Each field now lives inside the state that owns it; these return `Some`
    // only when the consent is in that state.

    /// `authorized_at`, if currently `Authorized`.
    pub fn authorized_at(&self) -> Option<DateTime<Utc>> {
        match &self.state {
            ConsentRecordState::Authorized(s) => Some(s.authorized_at),
            _ => None,
        }
    }

    /// Consent expiry, if currently `Authorized`.
    pub fn expires_at(&self) -> Option<DateTime<Utc>> {
        match &self.state {
            ConsentRecordState::Authorized(s) => Some(s.expires_at),
            _ => None,
        }
    }

    /// Error classification, if currently in `Error`.
    pub fn error_code(&self) -> Option<ConsentErrorCode> {
        match &self.state {
            ConsentRecordState::Error(s) => Some(s.error_code),
            _ => None,
        }
    }

    /// Error detail message, if currently in `Error`.
    pub fn error_detail(&self) -> Option<&str> {
        match &self.state {
            ConsentRecordState::Error(s) => Some(s.error_detail.as_str()),
            _ => None,
        }
    }

    /// Authorization-URL expiry, if currently `AwaitingAuthorization`.
    pub fn authorization_url_expires_at(&self) -> Option<DateTime<Utc>> {
        match &self.state {
            ConsentRecordState::AwaitingAuthorization(s) => Some(s.authorization_url_expires_at),
            _ => None,
        }
    }

    /// Provider reference key, if currently `AwaitingAuthorization` and set.
    pub fn provider_ref(&self) -> Option<&str> {
        match &self.state {
            ConsentRecordState::AwaitingAuthorization(s) if !s.provider_ref.is_empty() => {
                Some(s.provider_ref.as_str())
            }
            _ => None,
        }
    }

    /// Time spent `Authorized` up to `now`, or zero if not currently authorized.
    /// Used to stamp `was_active_for` on transitions out of `Authorized`.
    fn active_for(&self, now: DateTime<Utc>) -> Duration {
        self.authorized_at()
            .map_or_else(Duration::zero, |since| now - since)
    }

    // ── State transitions ─────────────────────────────────────────────────────
    // Each transition replaces `state` and stamps `updated_at`. `provider_data`
    // and other top-level fields are updated by the caller as needed.

    /// Transition into `AwaitingAuthorization` (initialize / recover / extend-reauth).
    pub fn set_awaiting_authorization(
        &mut self,
        now: DateTime<Utc>,
        provider_ref: String,
        authorization_url_expires_at: DateTime<Utc>,
    ) {
        self.state = ConsentRecordState::AwaitingAuthorization(AwaitingAuthorizationConsentState {
            provider_ref,
            authorization_url_expires_at,
        });
        self.updated_at = now;
    }

    /// Transition into `Authorized` with the provider-reported expiry.
    pub fn set_authorized(&mut self, now: DateTime<Utc>, expires_at: DateTime<Utc>) {
        self.state = ConsentRecordState::Authorized(AuthorizedConsentState {
            authorized_at: now,
            expires_at,
        });
        self.updated_at = now;
    }

    /// Reconcile an `Authorized` consent against a fresh provider report.
    ///
    /// Unlike [`set_authorized`](Self::set_authorized), this **preserves the
    /// original `authorized_at`** when the consent is already `Authorized`, so a
    /// routine status refresh is not mistaken for a brand-new authorization
    /// (which would restart the active-period clock behind `was_active_for`).
    /// When transitioning in from a non-`Authorized` state it behaves like a
    /// fresh authorization and stamps `authorized_at = now`. `expires_at` is
    /// always set to the supplied value.
    pub fn reconcile_authorized(&mut self, now: DateTime<Utc>, expires_at: DateTime<Utc>) {
        let authorized_at = self.authorized_at().unwrap_or(now);
        self.state = ConsentRecordState::Authorized(AuthorizedConsentState {
            authorized_at,
            expires_at,
        });
        self.updated_at = now;
    }

    /// Transition into `Error` with a classification and detail message.
    pub fn set_error(
        &mut self,
        now: DateTime<Utc>,
        error_code: ConsentErrorCode,
        error_detail: String,
    ) {
        self.state = ConsentRecordState::Error(ErrorConsentState {
            failed_at: now,
            error_code,
            error_detail,
        });
        self.updated_at = now;
    }

    /// Transition into `Revoked`.
    pub fn set_revoked(&mut self, now: DateTime<Utc>) {
        let was_active_for = self.active_for(now);
        self.state = ConsentRecordState::Revoked(RevokedConsentState {
            revoked_at: now,
            was_active_for,
        });
        self.updated_at = now;
    }

    /// Transition into `Expired`.
    pub fn set_expired(&mut self, now: DateTime<Utc>) {
        let was_active_for = self.active_for(now);
        self.state = ConsentRecordState::Expired(ExpiredConsentState {
            expired_at: now,
            was_active_for,
        });
        self.updated_at = now;
    }

    /// Transition into `ReauthorizationRequired`.
    pub fn set_reauthorization_required(&mut self, now: DateTime<Utc>) {
        let was_active_for = self.active_for(now);
        self.state =
            ConsentRecordState::ReauthorizationRequired(ReauthorizationRequiredConsentState {
                requested_at: now,
                was_active_for,
            });
        self.updated_at = now;
    }
}

/// Whether `consent_id` has the shape of the ids consents are issued with: a
/// lower-case hyphenated UUID. Store keys join it with `:` and match bytes
/// exactly, so no other shape may reach them.
pub fn is_well_formed_consent_id(consent_id: &str) -> bool {
    consent_id.len() == 36
        && consent_id.bytes().enumerate().all(|(i, b)| match i {
            8 | 13 | 18 | 23 => b == b'-',
            _ => matches!(b, b'0'..=b'9' | b'a'..=b'f'),
        })
}

// ── ConsentOperations trait ─────────────────────────────────────────────────

pub trait ConsentOperations: Send + Sync {
    /// Initialize a new consent for the given institution and installation.
    fn initialize_consent(
        &self,
        institution_id: &str,
        country_code: &str,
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
    /// Fails with [`DomainError::BankIdentifierUnavailable`] when the provider
    /// resolves none: identifiers are mandatory for transaction sync.
    fn get_bank_identifier(
        &self,
        consent_id: &str,
        account_id: &str,
    ) -> impl Future<Output = Result<BankIdentifier, DomainError>> + Send;

    /// Retrieve the processing version for a consent.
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
    fn only_a_hyphenated_uuid_is_a_well_formed_consent_id() {
        assert!(is_well_formed_consent_id(
            "0f8fad5b-d9cb-469f-a165-70867728950e"
        ));
        for id in [
            "",
            "0F8FAD5B-D9CB-469F-A165-70867728950E",
            "c-1",
            "0f8fad5b-d9cb-469f-a165-70867728950e:acc_1",
            "0f8fad5bd9cb469fa16570867728950e",
            "{0f8fad5b-d9cb-469f-a165-70867728950e}",
            "0f8fad5b-d9cb-469f-a165-70867728950:",
            "0f8fad5b:d9cb-469f-a165-70867728950e",
            "0f8fad5b-d9cb-469f-a165-70867728950g",
        ] {
            assert!(!is_well_formed_consent_id(id), "{id:?}");
        }
    }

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
