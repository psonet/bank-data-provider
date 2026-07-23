//! Account listing service.
//!
//! Domain types (`Account`) and traits (`AccountOperations`) are defined
//! in `bdp-integration` and re-exported here for backward compatibility.
//!
//! This module adds the orchestration service [`AccountServiceOrchestrator`].

use std::sync::Arc;

use tracing::{debug, info, warn};

// Re-export all account types from bdp-integration so that
// `use bdp_core::account::*` keeps working.
use crate::consent::ConsentOperations;
pub use bdp_integration::account::*;
use bdp_integration::{AccountIntegration, DomainError};

// ── AccountService ──────────────────────────────────────────────────────────

/// Orchestration layer for account listing.
///
/// Coordinates between the consent service (for auth resolution) and
/// the account integration (for bank API calls).
///
/// # Type Parameters
///
/// - `C`: [`ConsentOperations`] — resolves consent auth tokens.
/// - `A`: [`AccountIntegration`] — lists accounts from the bank API.
pub struct AccountServiceOrchestrator<C, A> {
    consent_operations: Arc<C>,
    account_integration: Arc<A>,
}

impl<C, A> AccountServiceOrchestrator<C, A> {
    pub fn new(consent_operations: Arc<C>, account_integration: Arc<A>) -> Self {
        Self {
            consent_operations,
            account_integration,
        }
    }
}

impl<C, A> AccountOperations for AccountServiceOrchestrator<C, A>
where
    C: ConsentOperations + 'static,
    A: AccountIntegration + 'static,
{
    async fn list_accounts(&self, consent_id: &str) -> Result<Vec<Account>, DomainError> {
        debug!(consent_id, "Listing accounts");

        // Resolve auth via consent service
        let consent_token = self
            .consent_operations
            .get_auth_token(consent_id)
            .await?
            .ok_or_else(|| {
                warn!(consent_id, "Consent token unavailable for account listing");
                DomainError::ReauthorizationRequired {
                    consent_id: consent_id.to_string(),
                }
            })?;

        // Delegate to provider
        let accounts = self
            .account_integration
            .list_accounts(&consent_token)
            .await
            .map_err(|e| match e {
                // Integrations signal a rejected consent token without
                // knowing the consent id; stamp it in here.
                DomainError::ReauthorizationRequired { .. } => {
                    warn!(
                        consent_id,
                        "Provider rejected consent token; reauthorization required"
                    );
                    DomainError::ReauthorizationRequired {
                        consent_id: consent_id.to_string(),
                    }
                }
                other => other,
            })?;

        info!(consent_id, count = accounts.len(), "Accounts listed");

        Ok(accounts)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::consent::{
        ConsentExtendResult, ConsentInfo, ConsentInitResult, ConsentRecoverResult,
    };
    use bdp_integration::bank_identifier::BankIdentifier;
    use bdp_integration::processing_version::ProcessingVersion;
    use chrono::{DateTime, Utc};
    use std::future::Future;

    mockall::mock! {
        ConsentOps {}

        impl ConsentOperations for ConsentOps {
            fn initialize_consent(
                &self,
                institution_id: &str,
                country_code: &str,
                installation_id: &str,
                redirect_url: &str,
                locale: &str,
            ) -> impl Future<Output = Result<ConsentInitResult, DomainError>> + Send;

            fn get_consent(
                &self,
                consent_id: &str,
                force_refresh: bool,
            ) -> impl Future<Output = Result<ConsentInfo, DomainError>> + Send;

            fn revoke_consent(
                &self,
                consent_id: &str,
            ) -> impl Future<Output = Result<String, DomainError>> + Send;

            fn recover_consent(
                &self,
                consent_id: &str,
                locale: &str,
            ) -> impl Future<Output = Result<ConsentRecoverResult, DomainError>> + Send;

            fn extend_consent(
                &self,
                consent_id: &str,
                user_confirmed_at: DateTime<Utc>,
            ) -> impl Future<Output = Result<ConsentExtendResult, DomainError>> + Send;

            fn get_auth_token(
                &self,
                consent_id: &str,
            ) -> impl Future<Output = Result<Option<String>, DomainError>> + Send;

            fn get_bank_identifier(
                &self,
                consent_id: &str,
                account_id: &str,
            ) -> impl Future<Output = Result<Option<BankIdentifier>, DomainError>> + Send;

            fn get_processing_version(
                &self,
                consent_id: &str,
            ) -> impl Future<Output = Result<ProcessingVersion, DomainError>> + Send;

            fn delete_consent(
                &self,
                consent_id: &str,
            ) -> impl Future<Output = Result<String, DomainError>> + Send;
        }
    }

    mockall::mock! {
        AccountInteg {}

        impl AccountIntegration for AccountInteg {
            fn list_accounts(
                &self,
                consent_token: &str,
            ) -> impl Future<Output = Result<Vec<Account>, DomainError>> + Send;
        }
    }

    #[tokio::test]
    async fn test_list_accounts_happy_path() {
        let mut consent_ops = MockConsentOps::new();
        consent_ops
            .expect_get_auth_token()
            .returning(|_| Box::pin(async { Ok(Some("test-token".to_string())) }));

        let mut integration = MockAccountInteg::new();
        integration.expect_list_accounts().returning(|_| {
            Box::pin(async {
                Ok(vec![
                    Account {
                        id: "acc-1".to_string(),
                        name: Some("Current Account".to_string()),
                        official_name: Some("Personal Current".to_string()),
                        mask: Some("1234".to_string()),
                        urn: Some("GB29NWBK60161331926819".to_string()),
                    },
                    Account {
                        id: "acc-2".to_string(),
                        name: None,
                        official_name: None,
                        mask: None,
                        urn: None,
                    },
                ])
            })
        });

        let service = AccountServiceOrchestrator::new(Arc::new(consent_ops), Arc::new(integration));

        let accounts = service.list_accounts("consent-123").await.unwrap();

        assert_eq!(accounts.len(), 2);
        assert_eq!(accounts[0].id, "acc-1");
        assert_eq!(accounts[0].name, Some("Current Account".to_string()));
        assert_eq!(accounts[1].id, "acc-2");
        assert_eq!(accounts[1].name, None);
    }

    #[tokio::test]
    async fn test_list_accounts_consent_not_found() {
        let mut consent_ops = MockConsentOps::new();
        consent_ops.expect_get_auth_token().returning(|_| {
            Box::pin(async {
                Err(DomainError::ConsentNotFound {
                    consent_id: "missing".to_string(),
                })
            })
        });

        let integration = MockAccountInteg::new();

        let service = AccountServiceOrchestrator::new(Arc::new(consent_ops), Arc::new(integration));

        let err = service.list_accounts("missing").await.unwrap_err();
        assert!(
            matches!(err, DomainError::ConsentNotFound { ref consent_id } if consent_id == "missing"),
            "Expected ConsentNotFound, got: {:?}",
            err
        );
    }

    /// Integrations signal a rejected consent token with
    /// `ReauthorizationRequired` but don't know the consent id; the
    /// orchestrator must stamp it in.
    #[tokio::test]
    async fn test_list_accounts_reauthorization_error_gets_consent_id() {
        let mut consent_ops = MockConsentOps::new();
        consent_ops
            .expect_get_auth_token()
            .returning(|_| Box::pin(async { Ok(Some("test-token".to_string())) }));

        let mut integration = MockAccountInteg::new();
        integration.expect_list_accounts().returning(|_| {
            Box::pin(async {
                Err(DomainError::ReauthorizationRequired {
                    consent_id: String::new(),
                })
            })
        });

        let service = AccountServiceOrchestrator::new(Arc::new(consent_ops), Arc::new(integration));

        let err = service.list_accounts("consent-123").await.unwrap_err();
        assert!(
            matches!(err, DomainError::ReauthorizationRequired { ref consent_id } if consent_id == "consent-123"),
            "Expected ReauthorizationRequired with the consent id stamped in, got: {:?}",
            err
        );
    }

    #[tokio::test]
    async fn test_list_accounts_token_unavailable() {
        let mut consent_ops = MockConsentOps::new();
        consent_ops
            .expect_get_auth_token()
            .returning(|_| Box::pin(async { Ok(None) }));

        let integration = MockAccountInteg::new();

        let service = AccountServiceOrchestrator::new(Arc::new(consent_ops), Arc::new(integration));

        let err = service.list_accounts("pending-consent").await.unwrap_err();
        assert!(
            matches!(err, DomainError::ReauthorizationRequired { ref consent_id } if consent_id == "pending-consent"),
            "Expected ReauthorizationRequired, got: {:?}",
            err
        );
    }
}
