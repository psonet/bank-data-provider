//! Consent lifecycle management.
//!
//! Domain types (`ConsentStatus`, `ConsentRecord`, etc.) and traits
//! (`ConsentOperations`) are defined in `bdp-integration` and re-exported
//! here for backward compatibility.
//!
//! This module adds the orchestration service [`ConsentServiceOrchestrator`] which
//! coordinates between the provider and storage layers.

use std::fmt::Debug;
use std::future::Future;
use std::sync::Arc;

use chrono::Utc;

use tracing::{debug, info, warn};

// Re-export all consent types from bdp-integration so that
// `use bdp_core::consent::*` keeps working.
pub use bdp_integration::consent::*;
use bdp_integration::{ConsentIntegration, DomainError};

// ── ConsentStore trait ──────────────────────────────────────────────────────

/// Generic persistence for consent records.
///
/// Designed to be backed by a database in production. The in-memory
/// implementation is enough for development and testing.
///
/// The `D` type parameter matches [`ConsentIntegration::ProviderData`](bdp_integration::integration::ConsentIntegration::ProviderData).
pub trait ConsentStore<D: Clone + Send + Sync + Debug>: Send + Sync {
    /// Save a new consent record.
    fn save(
        &self,
        record: ConsentRecord<D>,
    ) -> impl Future<Output = Result<(), DomainError>> + Send;

    /// Retrieve a consent by its internal ID.
    fn get_by_id(
        &self,
        consent_id: &str,
    ) -> impl Future<Output = Result<Option<ConsentRecord<D>>, DomainError>> + Send;

    /// Find a consent in `AwaitingAuthorization` status for the given
    /// installation and bank. Used to prevent duplicate pending consents.
    fn find_pending_by_installation_and_bank(
        &self,
        installation_id: &str,
        bank_id: &str,
    ) -> impl Future<Output = Result<Option<ConsentRecord<D>>, DomainError>> + Send;

    /// Update an existing consent record.
    fn update(
        &self,
        record: ConsentRecord<D>,
    ) -> impl Future<Output = Result<(), DomainError>> + Send;

    /// Find a consent record matching a predicate (full scan).
    ///
    /// Used by provider-specific callback handlers that need to locate a
    /// consent by provider-specific data (e.g. Yapily's `application_user_id`).
    fn find_by<F>(
        &self,
        predicate: F,
    ) -> impl Future<Output = Result<Option<ConsentRecord<D>>, DomainError>> + Send
    where
        F: Fn(&ConsentRecord<D>) -> bool + Send + Sync;
}

// ── ConsentService ──────────────────────────────────────────────────────────

/// Orchestration layer for the consent lifecycle.
///
/// Coordinates between the provider (bank API calls via
/// `ConsentIntegration`) and storage (`ConsentStore`), managing:
///
/// - Duplicate consent prevention
/// - Consent ID generation
/// - Status transitions and validation
/// - Persistence of consent records
///
/// # Type Parameters
///
/// - `P`: The provider implementation ([`ConsentIntegration`])
/// - `S`: The storage backend ([`ConsentStore`])
pub struct ConsentServiceOrchestrator<P, S>
where
    P: ConsentIntegration,
{
    provider: Arc<P>,
    store: Arc<S>,
}

impl<P, S> ConsentServiceOrchestrator<P, S>
where
    P: ConsentIntegration,
{
    pub fn new(provider: Arc<P>, store: Arc<S>) -> Self {
        Self { provider, store }
    }
}

// ── Domain mapping helpers ──────────────────────────────────────────────────

fn record_status_to_domain(status: &ConsentRecordStatus) -> ConsentStatus {
    match status {
        ConsentRecordStatus::AwaitingAuthorization => ConsentStatus::Pending,
        ConsentRecordStatus::Authorized => ConsentStatus::Active,
        ConsentRecordStatus::Revoked => ConsentStatus::Revoked,
        ConsentRecordStatus::Expired | ConsentRecordStatus::ReauthenticationRequired => {
            ConsentStatus::Expired
        }
        ConsentRecordStatus::Error => ConsentStatus::Error,
    }
}

fn record_to_consent_info<D: Clone>(record: &ConsentRecord<D>) -> ConsentInfo {
    ConsentInfo {
        consent_id: record.consent_id.clone(),
        bank_id: record.bank_id.clone(),
        installation_id: record.installation_id.clone(),
        status: record_status_to_domain(&record.status),
        error_code: None,
        error_detail: record.error_detail.clone(),
        last_successful_transactions_update: None,
        last_failed_transactions_update: None,
        redirect_url: record.redirect_url.clone(),
    }
}

// ── ConsentOperations implementation ────────────────────────────────────────

impl<P, S> ConsentOperations for ConsentServiceOrchestrator<P, S>
where
    P: ConsentIntegration + 'static,
    P::ProviderData: Debug,
    S: ConsentStore<P::ProviderData> + 'static,
{
    async fn initialize_consent(
        &self,
        bank_id: &str,
        installation_id: &str,
        redirect_url: &str,
        locale: &str,
    ) -> Result<ConsentInitResult, DomainError> {
        info!(bank_id, installation_id, "Initializing consent");

        // 1. Check for duplicate pending consent
        if self
            .store
            .find_pending_by_installation_and_bank(installation_id, bank_id)
            .await?
            .is_some()
        {
            warn!(bank_id, installation_id, "Pending consent already exists");
            return Err(DomainError::PendingConsentExists {
                installation_id: installation_id.to_string(),
                bank_id: bank_id.to_string(),
            });
        }

        // 2. Delegate to provider for bank API calls
        let (init_result, provider_data) = self
            .provider
            .initialize(bank_id, installation_id, redirect_url, locale)
            .await?;

        // 3. Persist the consent record
        let now = Utc::now();
        let consent_id = init_result.consent_id.clone();
        let record = ConsentRecord {
            consent_id: consent_id.clone(),
            bank_id: bank_id.to_string(),
            installation_id: installation_id.to_string(),
            status: ConsentRecordStatus::AwaitingAuthorization,
            redirect_url: redirect_url.to_string(),
            error_detail: None,
            provider_data,
            created_at: now,
            updated_at: now,
        };

        self.store.save(record).await?;

        info!(consent_id, bank_id, installation_id, "Consent initialized");

        Ok(init_result)
    }

    async fn get_consent(
        &self,
        consent_id: &str,
        force_refresh: bool,
    ) -> Result<ConsentInfo, DomainError> {
        debug!(consent_id, force_refresh, "Getting consent");

        let mut record = self.store.get_by_id(consent_id).await?.ok_or_else(|| {
            DomainError::ConsentNotFound {
                consent_id: consent_id.to_string(),
            }
        })?;

        if force_refresh {
            debug!(consent_id, "Force-refreshing consent status from provider");

            let refresh = self
                .provider
                .refresh_consent_status(&record.provider_data)
                .await?;

            // Only update if provider reports a different status or provider data changed
            if refresh.status != record.status {
                info!(
                    consent_id,
                    old_status = ?record.status,
                    new_status = ?refresh.status,
                    "Consent status reconciled from provider",
                );

                record.status = refresh.status;
                record.provider_data = refresh.provider_data;
                record.error_detail = refresh.error_detail;
                record.updated_at = Utc::now();
                self.store.update(record.clone()).await?;
            } else {
                // Status matches but provider data may have changed (e.g. token refresh)
                record.provider_data = refresh.provider_data;
                record.error_detail = refresh.error_detail;
                record.updated_at = Utc::now();
                self.store.update(record.clone()).await?;
            }
        }

        debug!(consent_id, status = ?record.status, "Consent retrieved");

        Ok(record_to_consent_info(&record))
    }

    async fn revoke_consent(&self, consent_id: &str) -> Result<String, DomainError> {
        info!(consent_id, "Revoking consent");

        // 1. Look up the consent
        let mut record = self.store.get_by_id(consent_id).await?.ok_or_else(|| {
            DomainError::ConsentNotFound {
                consent_id: consent_id.to_string(),
            }
        })?;

        // 2. Validate status
        if record.status != ConsentRecordStatus::Authorized {
            warn!(consent_id, status = ?record.status, "Cannot revoke consent in current status");
            return Err(DomainError::InvalidConsentStatus {
                consent_id: consent_id.to_string(),
                status: record_status_to_domain(&record.status),
            });
        }

        // 3. Revoke at provider
        self.provider.revoke(&record.provider_data).await?;

        // 4. Update local status
        record.status = ConsentRecordStatus::Revoked;
        record.updated_at = Utc::now();
        self.store.update(record).await?;

        info!(consent_id, "Consent revoked");

        Ok(consent_id.to_string())
    }

    async fn recover_consent(
        &self,
        consent_id: &str,
        locale: &str,
    ) -> Result<ConsentRecoverResult, DomainError> {
        info!(consent_id, "Recovering consent");

        // 1. Look up the consent
        let mut record = self.store.get_by_id(consent_id).await?.ok_or_else(|| {
            DomainError::ConsentNotFound {
                consent_id: consent_id.to_string(),
            }
        })?;

        // 2. Validate status (must be expired, reauth required, or error)
        match record.status {
            ConsentRecordStatus::Expired
            | ConsentRecordStatus::ReauthenticationRequired
            | ConsentRecordStatus::Error => {}
            _ => {
                warn!(consent_id, status = ?record.status, "Cannot recover consent in current status");
                return Err(DomainError::InvalidConsentStatus {
                    consent_id: consent_id.to_string(),
                    status: record_status_to_domain(&record.status),
                });
            }
        }

        // 3. Request reauthorization at provider
        let result = self.provider.recover(&record.provider_data, locale).await?;

        // 4. Update status back to awaiting authorization
        record.status = ConsentRecordStatus::AwaitingAuthorization;
        record.updated_at = Utc::now();
        self.store.update(record).await?;

        info!(consent_id, "Consent recovery initiated");

        Ok(result)
    }

    async fn get_auth_token(&self, consent_id: &str) -> Result<Option<String>, DomainError> {
        let record = self.store.get_by_id(consent_id).await?.ok_or_else(|| {
            DomainError::ConsentNotFound {
                consent_id: consent_id.to_string(),
            }
        })?;

        if record.status != ConsentRecordStatus::Authorized {
            return Err(DomainError::InvalidConsentStatus {
                consent_id: consent_id.to_string(),
                status: record_status_to_domain(&record.status),
            });
        }

        Ok(self.provider.consent_access_token(&record.provider_data))
    }
}
