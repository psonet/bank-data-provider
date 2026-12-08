//! Provider-side consent integration trait.
//!
//! `ConsentIntegration` defines the bank/aggregator API interactions
//! for consent lifecycle management.
//!
//! Storage and lifecycle orchestration live in `ConsentService` (bdp-core).

use std::future::Future;

use chrono::{DateTime, Utc};

use crate::bank_identifier::{BankIdentifier, BankIdentifierScheme};
use crate::consent::{
    ConsentExtendResult, ConsentInitResult, ConsentRecoverResult, ConsentRefreshResult,
};
use crate::error::DomainError;

/// Provider-specific consent operations — talks to bank/aggregator APIs.
///
/// Implementations handle the provider-specific details of consent
/// creation, status checking, revocation, and recovery. The
/// `ProviderData` associated type carries whatever provider-specific
/// state needs to be persisted alongside the generic consent record.
///
/// # Associated Types
///
/// * `ProviderData` — provider-specific data stored alongside each
///   consent record (e.g. Yapily user UUID, consent token, institution
///   ID). The core [`ConsentRecord`](crate::consent::ConsentRecord)
///   stores this as a generic `D` parameter.
pub trait ConsentIntegration: Send + Sync {
    /// Provider-specific data persisted with each consent record.
    type ProviderData: Send + Sync + Clone;

    /// Create a new consent at the bank/aggregator.
    ///
    /// `institution_id` is the provider-native institution identifier and
    /// `country_code` its ISO 3166-1 alpha-2 country code; both are supplied
    /// by the caller and forwarded verbatim, without validation against
    /// provider configuration.
    fn initialize(
        &self,
        institution_id: &str,
        country_code: &str,
        installation_id: &str,
        redirect_url: &str,
        locale: &str,
    ) -> impl Future<Output = Result<(ConsentInitResult, Self::ProviderData), DomainError>> + Send;

    /// Query the downstream provider for the current consent status.
    fn refresh_consent_status(
        &self,
        provider_data: &Self::ProviderData,
    ) -> impl Future<Output = Result<ConsentRefreshResult<Self::ProviderData>, DomainError>> + Send;

    /// The provider's status for a consent awaiting authorization. Defaults to `Ok(None)`:
    /// the provider cannot tell a pending authorization apart from the consent's earlier grant.
    fn refresh_pending_authorization(
        &self,
        _provider_data: &Self::ProviderData,
    ) -> impl Future<Output = Result<Option<ConsentRefreshResult<Self::ProviderData>>, DomainError>> + Send
    {
        std::future::ready(Ok(None))
    }

    /// Revoke a consent at the bank/aggregator.
    fn revoke(
        &self,
        provider_data: &Self::ProviderData,
    ) -> impl Future<Output = Result<(), DomainError>> + Send;

    /// Request reauthorization for an expired or unauthorized consent.
    ///
    /// Returns the recovery result alongside updated `ProviderData` so the
    /// orchestrator can persist any new per-reauthorization state (e.g. a
    /// freshly minted Plaid `link_token` needed by the callback handler).
    /// Providers without per-reauth state should return `provider_data.clone()`.
    fn recover(
        &self,
        provider_data: &Self::ProviderData,
        locale: &str,
    ) -> impl Future<Output = Result<(ConsentRecoverResult, Self::ProviderData), DomainError>> + Send;

    /// Extract the access token from provider-specific data.
    fn consent_access_token(&self, provider_data: &Self::ProviderData) -> Option<String>;

    /// The key this consent registered in the `provider_ref` index, if any
    /// (e.g. Yapily's `consent_request_id`, Plaid's `item_id`).
    ///
    /// The orchestrator uses this to drop the `provider_ref → consent_id` entry
    /// when the consent is deleted, so stale mappings do not outlive the
    /// consent.
    ///
    /// # Default Implementation
    ///
    /// Returns `None` — the provider registers no index entry.
    fn provider_ref(&self, _provider_data: &Self::ProviderData) -> Option<String> {
        None
    }

    /// Extend a consent's reconfirmation deadline at the bank/aggregator.
    ///
    /// The `user_confirmed_at` timestamp attests when the PSU confirmed
    /// continued access (PSD2 RTS Article 10 compliance).
    ///
    /// # Default Implementation
    ///
    /// Returns `Err(DomainError::NotSupported)`. Providers that do not
    /// support consent extension (Mock, Plaid) inherit this default.
    /// Yapily overrides this with the actual `POST /consents/{id}/extend` call.
    fn extend_consent(
        &self,
        _provider_data: &Self::ProviderData,
        _user_confirmed_at: DateTime<Utc>,
    ) -> impl Future<Output = Result<(ConsentExtendResult, Self::ProviderData), DomainError>> + Send
    {
        std::future::ready(Err(DomainError::NotSupported {
            message: "Consent extension is not supported by this provider".to_string(),
        }))
    }

    /// Delete provider-side data for a consent.
    ///
    /// # Default Implementation
    ///
    /// Delegates to [`revoke`](Self::revoke) since most providers treat
    /// delete and revoke identically at the API level.
    fn delete(
        &self,
        provider_data: &Self::ProviderData,
    ) -> impl Future<Output = Result<(), DomainError>> + Send {
        self.revoke(provider_data)
    }

    /// Resolve the bank identifier for a given consent and account: its
    /// scheme and value.
    ///
    /// `institution_id` is the institution the consent was initialized with.
    /// Providers use this plus provider data to determine the identifier.
    /// This may involve calling the provider API (e.g. loading account
    /// details to extract IBAN and derive BIC). `consent_id` only identifies
    /// the consent in errors.
    ///
    /// The scheme is normally the deployment's (`scheme`, the one stored on
    /// the consent). A provider returns another only where the bank issues
    /// the account no identifier under it and the provider has an identity
    /// of its own for the bank — Plaid's [`BankIdentifierScheme::Plaid`] for
    /// a card account.
    ///
    /// The consent service keeps the first identifier an authorized consent
    /// resolves for an account and answers every later request with it, so
    /// this is asked again only until it answers once.
    ///
    /// # Default Implementation
    ///
    /// Returns `Ok(None)`. Providers that support bank identifier resolution
    /// override this.
    ///
    /// [`BankIdentifierScheme::Plaid`]: crate::bank_identifier::BankIdentifierScheme::Plaid
    fn resolve_bank_identifier(
        &self,
        _provider_data: &Self::ProviderData,
        _scheme: BankIdentifierScheme,
        _consent_id: &str,
        _institution_id: &str,
        _account_id: &str,
    ) -> impl Future<Output = Result<Option<BankIdentifier>, DomainError>> + Send {
        std::future::ready(Ok(None))
    }
}
