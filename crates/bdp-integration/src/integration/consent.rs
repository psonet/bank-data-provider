//! Provider-side consent integration trait.
//!
//! `ConsentIntegration` defines the bank/aggregator API interactions
//! for consent lifecycle management.
//!
//! Storage and lifecycle orchestration live in `ConsentService` (bdp-core).

use std::future::Future;

use crate::consent::{ConsentInitResult, ConsentRecoverResult, ConsentRefreshResult};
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
    fn initialize(
        &self,
        bank_id: &str,
        installation_id: &str,
        redirect_url: &str,
        locale: &str,
    ) -> impl Future<Output = Result<(ConsentInitResult, Self::ProviderData), DomainError>> + Send;

    /// Query the downstream provider for the current consent status.
    fn refresh_consent_status(
        &self,
        provider_data: &Self::ProviderData,
    ) -> impl Future<Output = Result<ConsentRefreshResult<Self::ProviderData>, DomainError>> + Send;

    /// Revoke a consent at the bank/aggregator.
    fn revoke(
        &self,
        provider_data: &Self::ProviderData,
    ) -> impl Future<Output = Result<(), DomainError>> + Send;

    /// Request reauthorization for an expired or unauthorized consent.
    fn recover(
        &self,
        provider_data: &Self::ProviderData,
        locale: &str,
    ) -> impl Future<Output = Result<ConsentRecoverResult, DomainError>> + Send;

    /// Extract the access token from provider-specific data.
    fn consent_access_token(&self, provider_data: &Self::ProviderData) -> Option<String>;
}
