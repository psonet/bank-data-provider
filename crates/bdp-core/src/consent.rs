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

#[cfg(test)]
mod tests {
    use super::*;

    // ── record_status_to_domain mapping tests ───────────────────────────

    #[test]
    fn test_record_status_to_domain_reauthentication_required_maps_to_expired() {
        assert_eq!(
            record_status_to_domain(&ConsentRecordStatus::ReauthenticationRequired),
            ConsentStatus::Expired,
        );
    }

    #[test]
    fn test_record_status_to_domain_expired_maps_to_expired() {
        assert_eq!(
            record_status_to_domain(&ConsentRecordStatus::Expired),
            ConsentStatus::Expired,
        );
    }

    #[test]
    fn test_record_status_to_domain_all_variants() {
        assert_eq!(
            record_status_to_domain(&ConsentRecordStatus::AwaitingAuthorization),
            ConsentStatus::Pending,
        );
        assert_eq!(
            record_status_to_domain(&ConsentRecordStatus::Authorized),
            ConsentStatus::Active,
        );
        assert_eq!(
            record_status_to_domain(&ConsentRecordStatus::Revoked),
            ConsentStatus::Revoked,
        );
        assert_eq!(
            record_status_to_domain(&ConsentRecordStatus::Expired),
            ConsentStatus::Expired,
        );
        assert_eq!(
            record_status_to_domain(&ConsentRecordStatus::ReauthenticationRequired),
            ConsentStatus::Expired,
        );
        assert_eq!(
            record_status_to_domain(&ConsentRecordStatus::Error),
            ConsentStatus::Error,
        );
    }

    // ── record_to_consent_info tests ────────────────────────────────────

    #[test]
    fn test_record_to_consent_info_reauthentication_required() {
        let record = ConsentRecord {
            consent_id: "c-1".to_string(),
            bank_id: "TESTBANK".to_string(),
            installation_id: "inst-1".to_string(),
            status: ConsentRecordStatus::ReauthenticationRequired,
            redirect_url: "https://example.com".to_string(),
            error_detail: Some("login required".to_string()),
            provider_data: (),
            created_at: Utc::now(),
            updated_at: Utc::now(),
        };
        let info = record_to_consent_info(&record);
        assert_eq!(info.consent_id, "c-1");
        assert_eq!(info.status, ConsentStatus::Expired);
        assert_eq!(info.error_detail, Some("login required".to_string()));
    }

    // ── Mock implementations for testing the orchestrator ────────────────

    use std::sync::Mutex;

    #[derive(Debug, Clone)]
    struct TestProviderData;

    mockall::mock! {
        Provider {}
        impl ConsentIntegration for Provider {
            type ProviderData = TestProviderData;

            fn initialize(
                &self,
                bank_id: &str,
                installation_id: &str,
                redirect_url: &str,
                locale: &str,
            ) -> impl Future<Output = Result<(ConsentInitResult, TestProviderData), DomainError>>
                     + Send;

            fn refresh_consent_status(
                &self,
                provider_data: &TestProviderData,
            ) -> impl Future<
                Output = Result<ConsentRefreshResult<TestProviderData>, DomainError>,
            > + Send;

            fn revoke(
                &self,
                provider_data: &TestProviderData,
            ) -> impl Future<Output = Result<(), DomainError>> + Send;

            fn recover(
                &self,
                provider_data: &TestProviderData,
                locale: &str,
            ) -> impl Future<Output = Result<ConsentRecoverResult, DomainError>> + Send;

            fn consent_access_token(&self, provider_data: &TestProviderData) -> Option<String>;
        }
    }

    /// Creates a `MockProvider` expecting a single `recover()` call returning success.
    fn mock_provider_for_recover() -> MockProvider {
        let mut mock = MockProvider::new();
        mock.expect_recover().times(1).returning(|_, _| {
            Box::pin(async {
                Ok(ConsentRecoverResult {
                    consent_id: "c-1".to_string(),
                    authorization_url: "https://bank.example.com/reauth".to_string(),
                    url_expiration: None,
                })
            })
        });
        mock
    }

    /// Creates a `MockProvider` expecting a single `revoke()` call returning success.
    fn mock_provider_for_revoke() -> MockProvider {
        let mut mock = MockProvider::new();
        mock.expect_revoke()
            .times(1)
            .returning(|_| Box::pin(async { Ok(()) }));
        mock
    }

    /// Creates a `MockProvider` expecting a single `refresh_consent_status()` call.
    fn mock_provider_for_refresh(result: ConsentRefreshResult<TestProviderData>) -> MockProvider {
        let mut mock = MockProvider::new();
        mock.expect_refresh_consent_status()
            .times(1)
            .returning(move |_| {
                let r = result.clone();
                Box::pin(async move { Ok(r) })
            });
        mock
    }

    /// Creates a `MockProvider` returning the given token from `consent_access_token()`.
    fn mock_provider_for_access_token(token: &str) -> MockProvider {
        let token = token.to_string();
        let mut mock = MockProvider::new();
        mock.expect_consent_access_token()
            .returning(move |_| Some(token.clone()));
        mock
    }

    /// Creates a `MockProvider` expecting a single `initialize()` call.
    fn mock_provider_for_init(result: ConsentInitResult, data: TestProviderData) -> MockProvider {
        let mut mock = MockProvider::new();
        mock.expect_initialize()
            .times(1)
            .returning(move |_, _, _, _| {
                let r = result.clone();
                let d = data.clone();
                Box::pin(async move { Ok((r, d)) })
            });
        mock
    }

    struct MockStore {
        record: Mutex<Option<ConsentRecord<TestProviderData>>>,
        has_pending: Mutex<bool>,
        saved: Mutex<Option<ConsentRecord<TestProviderData>>>,
    }

    impl MockStore {
        fn empty() -> Self {
            Self {
                record: Mutex::new(None),
                has_pending: Mutex::new(false),
                saved: Mutex::new(None),
            }
        }

        fn with_record(record: ConsentRecord<TestProviderData>) -> Self {
            Self {
                record: Mutex::new(Some(record)),
                has_pending: Mutex::new(false),
                saved: Mutex::new(None),
            }
        }

        fn with_pending(self) -> Self {
            *self.has_pending.lock().expect("lock poisoned") = true;
            self
        }
    }

    impl ConsentStore<TestProviderData> for MockStore {
        async fn save(&self, record: ConsentRecord<TestProviderData>) -> Result<(), DomainError> {
            *self.record.lock().expect("lock poisoned") = Some(record.clone());
            *self.saved.lock().expect("lock poisoned") = Some(record);
            Ok(())
        }

        async fn get_by_id(
            &self,
            _consent_id: &str,
        ) -> Result<Option<ConsentRecord<TestProviderData>>, DomainError> {
            Ok(self.record.lock().expect("lock poisoned").clone())
        }

        async fn find_pending_by_installation_and_bank(
            &self,
            _installation_id: &str,
            _bank_id: &str,
        ) -> Result<Option<ConsentRecord<TestProviderData>>, DomainError> {
            if *self.has_pending.lock().expect("lock poisoned") {
                Ok(self.record.lock().expect("lock poisoned").clone())
            } else {
                Ok(None)
            }
        }

        async fn update(&self, record: ConsentRecord<TestProviderData>) -> Result<(), DomainError> {
            *self.record.lock().expect("lock poisoned") = Some(record);
            Ok(())
        }

        async fn find_by<F>(
            &self,
            _predicate: F,
        ) -> Result<Option<ConsentRecord<TestProviderData>>, DomainError>
        where
            F: Fn(&ConsentRecord<TestProviderData>) -> bool + Send + Sync,
        {
            Ok(None)
        }
    }

    fn make_record(status: ConsentRecordStatus) -> ConsentRecord<TestProviderData> {
        ConsentRecord {
            consent_id: "c-1".to_string(),
            bank_id: "TESTBANK".to_string(),
            installation_id: "inst-1".to_string(),
            status,
            redirect_url: "https://example.com".to_string(),
            error_detail: None,
            provider_data: TestProviderData,
            created_at: Utc::now(),
            updated_at: Utc::now(),
        }
    }

    // ── recover_consent tests ───────────────────────────────────────────

    #[tokio::test]
    async fn test_recover_consent_from_reauthentication_required() {
        let record = make_record(ConsentRecordStatus::ReauthenticationRequired);
        let store = Arc::new(MockStore::with_record(record));
        // mockall verifies recover() is called exactly once (times(1)).
        let service = ConsentServiceOrchestrator::new(
            Arc::new(mock_provider_for_recover()),
            Arc::clone(&store),
        );

        let result = service.recover_consent("c-1", "en").await;
        assert!(
            result.is_ok(),
            "recover_consent should succeed from ReauthenticationRequired"
        );

        // Status should transition to AwaitingAuthorization.
        let updated = store.get_by_id("c-1").await.unwrap().unwrap();
        assert_eq!(updated.status, ConsentRecordStatus::AwaitingAuthorization);
    }

    #[tokio::test]
    async fn test_recover_consent_from_expired() {
        let record = make_record(ConsentRecordStatus::Expired);
        let store = Arc::new(MockStore::with_record(record));
        let service = ConsentServiceOrchestrator::new(
            Arc::new(mock_provider_for_recover()),
            store,
        );

        let result = service.recover_consent("c-1", "en").await;
        assert!(
            result.is_ok(),
            "recover_consent should succeed from Expired"
        );
    }

    #[tokio::test]
    async fn test_recover_consent_from_error() {
        let record = make_record(ConsentRecordStatus::Error);
        let store = Arc::new(MockStore::with_record(record));
        let service = ConsentServiceOrchestrator::new(
            Arc::new(mock_provider_for_recover()),
            store,
        );

        let result = service.recover_consent("c-1", "en").await;
        assert!(result.is_ok(), "recover_consent should succeed from Error");
    }

    #[tokio::test]
    async fn test_recover_consent_rejects_authorized() {
        let record = make_record(ConsentRecordStatus::Authorized);
        let provider = Arc::new(MockProvider::new());
        let store = Arc::new(MockStore::with_record(record));
        let service = ConsentServiceOrchestrator::new(provider, store);

        let err = service.recover_consent("c-1", "en").await.unwrap_err();
        assert!(
            matches!(err, DomainError::InvalidConsentStatus { .. }),
            "Expected InvalidConsentStatus, got: {:?}",
            err,
        );
    }

    #[tokio::test]
    async fn test_recover_consent_rejects_awaiting_authorization() {
        let record = make_record(ConsentRecordStatus::AwaitingAuthorization);
        let provider = Arc::new(MockProvider::new());
        let store = Arc::new(MockStore::with_record(record));
        let service = ConsentServiceOrchestrator::new(provider, store);

        let err = service.recover_consent("c-1", "en").await.unwrap_err();
        assert!(
            matches!(err, DomainError::InvalidConsentStatus { .. }),
            "Expected InvalidConsentStatus, got: {:?}",
            err,
        );
    }

    // ── get_consent tests ───────────────────────────────────────────────

    #[tokio::test]
    async fn test_get_consent_without_force_refresh() {
        let record = make_record(ConsentRecordStatus::Authorized);
        let provider = Arc::new(MockProvider::new());
        let store = Arc::new(MockStore::with_record(record));
        let service = ConsentServiceOrchestrator::new(provider, store);

        let info = service.get_consent("c-1", false).await.unwrap();
        assert_eq!(info.consent_id, "c-1");
        assert_eq!(info.status, ConsentStatus::Active);
    }

    #[tokio::test]
    async fn test_get_consent_missing_returns_not_found() {
        let provider = Arc::new(MockProvider::new());
        let store = Arc::new(MockStore::empty());
        let service = ConsentServiceOrchestrator::new(provider, store);

        let err = service.get_consent("c-missing", false).await.unwrap_err();
        assert!(
            matches!(err, DomainError::ConsentNotFound { .. }),
            "Expected ConsentNotFound, got: {:?}",
            err,
        );
    }

    #[tokio::test]
    async fn test_get_consent_force_refresh_status_change() {
        let record = make_record(ConsentRecordStatus::Authorized);
        let refresh = ConsentRefreshResult {
            status: ConsentRecordStatus::Expired,
            provider_data: TestProviderData,
            error_detail: Some("token expired".to_string()),
        };
        let store = Arc::new(MockStore::with_record(record));
        let service = ConsentServiceOrchestrator::new(
            Arc::new(mock_provider_for_refresh(refresh)),
            Arc::clone(&store),
        );

        let info = service.get_consent("c-1", true).await.unwrap();

        // Status should reflect the refreshed value.
        assert_eq!(info.status, ConsentStatus::Expired);
        assert_eq!(info.error_detail, Some("token expired".to_string()));

        // Store should have been updated.
        let stored = store.get_by_id("c-1").await.unwrap().unwrap();
        assert_eq!(stored.status, ConsentRecordStatus::Expired);
    }

    #[tokio::test]
    async fn test_get_consent_force_refresh_same_status_updates_store() {
        let record = make_record(ConsentRecordStatus::Authorized);
        let refresh = ConsentRefreshResult {
            status: ConsentRecordStatus::Authorized,
            provider_data: TestProviderData,
            error_detail: None,
        };
        let store = Arc::new(MockStore::with_record(record));
        let service = ConsentServiceOrchestrator::new(
            Arc::new(mock_provider_for_refresh(refresh)),
            Arc::clone(&store),
        );

        let info = service.get_consent("c-1", true).await.unwrap();

        // Status unchanged — still Active.
        assert_eq!(info.status, ConsentStatus::Active);

        // Store should still be updated (provider_data may have changed).
        let stored = store.get_by_id("c-1").await.unwrap().unwrap();
        assert_eq!(stored.status, ConsentRecordStatus::Authorized);
    }

    // ── get_auth_token tests ────────────────────────────────────────────

    #[tokio::test]
    async fn test_get_auth_token_authorized_consent() {
        let record = make_record(ConsentRecordStatus::Authorized);
        let store = Arc::new(MockStore::with_record(record));
        let service = ConsentServiceOrchestrator::new(
            Arc::new(mock_provider_for_access_token("secret-token")),
            store,
        );

        let token = service.get_auth_token("c-1").await.unwrap();
        assert_eq!(token, Some("secret-token".to_string()));
    }

    #[tokio::test]
    async fn test_get_auth_token_non_authorized_returns_invalid_status() {
        let record = make_record(ConsentRecordStatus::AwaitingAuthorization);
        let provider = Arc::new(MockProvider::new());
        let store = Arc::new(MockStore::with_record(record));
        let service = ConsentServiceOrchestrator::new(provider, store);

        let err = service.get_auth_token("c-1").await.unwrap_err();
        assert!(
            matches!(err, DomainError::InvalidConsentStatus { .. }),
            "Expected InvalidConsentStatus, got: {:?}",
            err,
        );
    }

    #[tokio::test]
    async fn test_get_auth_token_missing_consent() {
        let provider = Arc::new(MockProvider::new());
        let store = Arc::new(MockStore::empty());
        let service = ConsentServiceOrchestrator::new(provider, store);

        let err = service.get_auth_token("c-missing").await.unwrap_err();
        assert!(
            matches!(err, DomainError::ConsentNotFound { .. }),
            "Expected ConsentNotFound, got: {:?}",
            err,
        );
    }

    // ── initialize_consent tests ────────────────────────────────────────

    #[tokio::test]
    async fn test_initialize_consent_success() {
        let init_result = ConsentInitResult {
            consent_id: "c-new".to_string(),
            authorization_url: "https://bank.example.com/auth".to_string(),
            url_expiration: None,
        };
        let store = Arc::new(MockStore::empty());
        let service = ConsentServiceOrchestrator::new(
            Arc::new(mock_provider_for_init(init_result, TestProviderData)),
            Arc::clone(&store),
        );

        let result = service
            .initialize_consent("TESTBANK", "inst-1", "https://example.com", "en")
            .await
            .unwrap();

        assert_eq!(result.consent_id, "c-new");
        assert_eq!(result.authorization_url, "https://bank.example.com/auth");

        // Record should have been saved.
        let saved = store.saved.lock().expect("lock poisoned").clone().unwrap();
        assert_eq!(saved.consent_id, "c-new");
        assert_eq!(saved.status, ConsentRecordStatus::AwaitingAuthorization);
        assert_eq!(saved.bank_id, "TESTBANK");
        assert_eq!(saved.installation_id, "inst-1");
    }

    #[tokio::test]
    async fn test_initialize_consent_duplicate_pending_rejected() {
        let record = make_record(ConsentRecordStatus::AwaitingAuthorization);
        let provider = Arc::new(MockProvider::new());
        let store = Arc::new(MockStore::with_record(record).with_pending());
        let service = ConsentServiceOrchestrator::new(provider, store);

        let err = service
            .initialize_consent("TESTBANK", "inst-1", "https://example.com", "en")
            .await
            .unwrap_err();

        assert!(
            matches!(err, DomainError::PendingConsentExists { .. }),
            "Expected PendingConsentExists, got: {:?}",
            err,
        );
    }

    // ── revoke_consent tests ────────────────────────────────────────────

    #[tokio::test]
    async fn test_revoke_consent_authorized() {
        let record = make_record(ConsentRecordStatus::Authorized);
        let store = Arc::new(MockStore::with_record(record));
        // mockall verifies revoke() is called exactly once (times(1)).
        let service = ConsentServiceOrchestrator::new(
            Arc::new(mock_provider_for_revoke()),
            Arc::clone(&store),
        );

        let result = service.revoke_consent("c-1").await.unwrap();
        assert_eq!(result, "c-1");

        // Status should transition to Revoked.
        let stored = store.get_by_id("c-1").await.unwrap().unwrap();
        assert_eq!(stored.status, ConsentRecordStatus::Revoked);
    }

    #[tokio::test]
    async fn test_revoke_consent_non_authorized_rejected() {
        let record = make_record(ConsentRecordStatus::Expired);
        let provider = Arc::new(MockProvider::new());
        let store = Arc::new(MockStore::with_record(record));
        let service = ConsentServiceOrchestrator::new(provider, store);

        let err = service.revoke_consent("c-1").await.unwrap_err();
        assert!(
            matches!(err, DomainError::InvalidConsentStatus { .. }),
            "Expected InvalidConsentStatus, got: {:?}",
            err,
        );
    }

    #[tokio::test]
    async fn test_revoke_consent_missing() {
        let provider = Arc::new(MockProvider::new());
        let store = Arc::new(MockStore::empty());
        let service = ConsentServiceOrchestrator::new(provider, store);

        let err = service.revoke_consent("c-missing").await.unwrap_err();
        assert!(
            matches!(err, DomainError::ConsentNotFound { .. }),
            "Expected ConsentNotFound, got: {:?}",
            err,
        );
    }
}
