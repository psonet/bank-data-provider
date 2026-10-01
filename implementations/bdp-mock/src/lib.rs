//! Mock bank data provider for development and integration testing.
//!
//! Lint note: the workspace rule ("library code must return Result") is
//! about code a real deployment depends on. This crate fabricates data for
//! development and for the integration suites, and a generator that hid a
//! broken invariant behind a Result would produce plausible-looking wrong
//! fixtures instead of stopping.
#![allow(
    clippy::unwrap_used,
    clippy::cast_possible_wrap,
    clippy::cast_possible_truncation,
    clippy::cast_sign_loss,
    clippy::cast_precision_loss,
    clippy::type_complexity
)]
//!
//! Data generation and integration (serving) are segregated:
//! - Generation is triggered on consent authorization and by background jobs
//! - Integration only reads from the PostgreSQL data store
//!
//! All identifiers use UUID v7 for natural time-ordering.
//! Data is keyed by `consent_id`, not `consent_token`.

pub mod background_jobs;
pub mod config;
pub mod consent_page;
pub mod consent_url;
pub mod data_lifecycle;
pub mod data_store;
pub mod generator;

use std::sync::Arc;
use std::time::Instant;

use base64::Engine;
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use tracing::{info, warn};
use uuid::Uuid;

use bdp_metrics::{Metrics, ProviderOpLabel};

use bdp_core::account::Account;
use bdp_core::consent::{
    ConsentInitResult, ConsentRecordStatus, ConsentRecoverResult, ConsentRefreshResult,
};
use bdp_core::integration::bank_identifier::BankIdentifierScheme;
use bdp_core::integration::error::DomainError;
use bdp_core::integration::processing_version::ProcessingVersion;
use bdp_core::integration::transaction::{Transaction, TransactionStatus};
use bdp_core::integration::types::{Currency, Money};
use bdp_core::integration::{
    AccountIntegration, BatchInfo, BatchLoadingState, ConsentIntegration, DataBatch,
    LoadingOptions, TransactionIntegration,
};

use crate::config::ConsentConfig;
use crate::data_store::{MockBankDataStore, SerializableTransaction};

/// Page size for transaction pagination.
const PAGE_SIZE: usize = 100;

/// Fallback dbc value (`{country_code}:{bank_code}`) returned as the
/// per-account bank identifier when provider data carries no consent_id.
const MOCK_BANK_IDENTIFIER: &str = "GB:MOCK";

// ── Provider Data ──────────────────────────────────────────────────────

/// Mock provider-specific data stored alongside consent records.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MockProviderData {
    /// Consent token (generated when user clicks "Authorize").
    pub consent_token: Option<String>,
    /// The institution id from the initialization request.
    pub institution_id: String,
    /// The consent ID (UUID v7).
    #[serde(default)]
    pub consent_id: Option<String>,
}

// ── Batch Info ─────────────────────────────────────────────────────────

#[derive(Debug, Clone)]
pub struct MockBatchInfo {
    pub offset: usize,
    pub start_date: Option<DateTime<Utc>>,
}

impl BatchInfo for MockBatchInfo {
    fn try_from_after(
        after: bdp_core::integration::transaction::After,
    ) -> Result<Self, DomainError> {
        let start_date = match after {
            bdp_core::integration::transaction::After::Cursor(ref cursor) => {
                let state = MockCursorState::decode(cursor)?;
                Some(state.end_timestamp)
            }
            bdp_core::integration::transaction::After::StartDate(dt) => Some(dt),
        };
        Ok(Self {
            offset: 0,
            start_date,
        })
    }
}

// ── Cursor ─────────────────────────────────────────────────────────────

#[derive(Debug, Clone, Serialize, Deserialize)]
struct MockCursorState {
    end_timestamp: DateTime<Utc>,
}

impl MockCursorState {
    fn encode(&self) -> String {
        let json = serde_json::to_string(self).expect("cursor serialization");
        base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(json.as_bytes())
    }

    fn decode(cursor: &str) -> Result<Self, DomainError> {
        let bytes = base64::engine::general_purpose::URL_SAFE_NO_PAD
            .decode(cursor)
            .map_err(|e| DomainError::InvalidCursor {
                message: format!("Invalid base64: {}", e),
            })?;
        serde_json::from_slice(&bytes).map_err(|e| DomainError::InvalidCursor {
            message: format!("Invalid cursor JSON: {}", e),
        })
    }
}

// ── Helpers ────────────────────────────────────────────────────────────

/// Parse a consent_id string to UUID.
fn parse_consent_id(s: &str) -> Result<Uuid, DomainError> {
    Uuid::parse_str(s).map_err(|e| DomainError::Internal {
        message: format!("Invalid consent_id UUID: {}", e),
    })
}

/// Parse an account_id string to UUID.
fn parse_account_id(s: &str) -> Result<Uuid, DomainError> {
    Uuid::parse_str(s).map_err(|e| DomainError::Internal {
        message: format!("Invalid account_id UUID: {}", e),
    })
}

// ── MockIntegration ────────────────────────────────────────────────────

/// Mock bank integration implementing all three provider traits.
///
/// Reads from the PostgreSQL data store. Data is keyed by `consent_id`.
pub struct MockIntegration {
    data_store: Arc<MockBankDataStore>,
    currency: String,
    consent_public_url: String,
    consent_config: ConsentConfig,
    bank_name: String,
    metrics: Arc<Metrics>,
    url_signing_key: [u8; 32],
}

impl MockIntegration {
    pub fn new(
        data_store: Arc<MockBankDataStore>,
        currency: String,
        consent_public_url: String,
        consent_config: ConsentConfig,
        bank_name: String,
        metrics: Arc<Metrics>,
        url_signing_key: [u8; 32],
    ) -> Self {
        Self {
            data_store,
            currency,
            consent_public_url,
            consent_config,
            bank_name,
            metrics,
            url_signing_key,
        }
    }
}

// ── ConsentIntegration ─────────────────────────────────────────────────

impl ConsentIntegration for MockIntegration {
    type ProviderData = MockProviderData;

    async fn initialize(
        &self,
        institution_id: &str,
        _country_code: &str,
        _installation_id: &str,
        _redirect_url: &str,
        _locale: &str,
    ) -> Result<(ConsentInitResult, MockProviderData), DomainError> {
        // Any caller-supplied institution id is accepted (trust model).
        let consent_id = Uuid::now_v7();
        let consent_id_str = consent_id.to_string();
        let sig = consent_url::sign(
            &self.url_signing_key,
            "consent",
            &[&consent_id_str, institution_id],
        );
        // The query param stays `bank` — external test tooling parses it.
        let authorization_url = format!(
            "{}/consent?consent_id={}&bank={}&sig={}",
            self.consent_public_url, consent_id_str, institution_id, sig
        );

        info!(
            consent_id = %consent_id_str,
            institution_id,
            %authorization_url,
            "Mock consent initialized",
        );

        let authorization_url_expires_at = Utc::now()
            + chrono::Duration::minutes(
                self.consent_config.authorization_url_expiration_mins as i64,
            );

        let init_result = ConsentInitResult {
            consent_id: consent_id_str.clone(),
            authorization_url,
            authorization_url_expires_at: Some(authorization_url_expires_at),
            features: vec![],
            provider_ref: None,
            processing_version: ProcessingVersion::current(),
            bank_identifier_scheme: Some(BankIdentifierScheme::Dbc),
        };

        let provider_data = MockProviderData {
            consent_token: None,
            institution_id: institution_id.to_string(),
            consent_id: Some(consent_id_str),
        };

        Ok((init_result, provider_data))
    }

    async fn refresh_consent_status(
        &self,
        provider_data: &MockProviderData,
    ) -> Result<ConsentRefreshResult<MockProviderData>, DomainError> {
        // Not authorized yet
        if provider_data.consent_token.is_none() {
            return Ok(ConsentRefreshResult {
                status: ConsentRecordStatus::AwaitingAuthorization,
                provider_data: provider_data.clone(),
                error_detail: None,
                error_code: None,
                expires_at: None,
            });
        }

        let consent_id = match &provider_data.consent_id {
            Some(cid) => parse_consent_id(cid)?,
            None => {
                return Ok(ConsentRefreshResult {
                    status: ConsentRecordStatus::Authorized,
                    provider_data: provider_data.clone(),
                    error_detail: None,
                    error_code: None,
                    expires_at: None,
                });
            }
        };

        // Check revocation
        if self
            .data_store
            .is_consent_revoked(consent_id)
            .await
            .unwrap_or(false)
        {
            return Ok(ConsentRefreshResult {
                status: ConsentRecordStatus::Revoked,
                provider_data: provider_data.clone(),
                error_detail: None,
                error_code: None,
                expires_at: None,
            });
        }

        // Check expiration
        let expires_at = self
            .data_store
            .get_consent_expires_at(consent_id)
            .await
            .map_err(|e| DomainError::Internal {
                message: format!("Failed to check consent expiration: {}", e),
            })?;

        let status = match expires_at {
            Some(exp) if exp <= Utc::now() => ConsentRecordStatus::Expired,
            _ => ConsentRecordStatus::Authorized,
        };

        Ok(ConsentRefreshResult {
            status,
            provider_data: provider_data.clone(),
            error_detail: None,
            error_code: None,
            expires_at,
        })
    }

    async fn revoke(&self, provider_data: &MockProviderData) -> Result<(), DomainError> {
        if let Some(ref cid_str) = provider_data.consent_id {
            let consent_id = parse_consent_id(cid_str)?;
            self.data_store
                .revoke_and_delete(consent_id)
                .await
                .map_err(|e| DomainError::Internal {
                    message: format!("Failed to revoke/delete consent data: {}", e),
                })?;
            info!(consent_id = %cid_str, "Consent revoked — all linked data deleted");
        }
        Ok(())
    }

    async fn recover(
        &self,
        provider_data: &MockProviderData,
        _locale: &str,
    ) -> Result<(ConsentRecoverResult, MockProviderData), DomainError> {
        let consent_id_str = provider_data.consent_id.as_deref().unwrap_or("");
        if consent_id_str.is_empty() {
            return Err(DomainError::Internal {
                message: "Cannot recover consent: missing consent_id".to_string(),
            });
        }

        let sig = consent_url::sign(
            &self.url_signing_key,
            "consent",
            &[consent_id_str, &provider_data.institution_id],
        );
        let authorization_url = format!(
            "{}/consent?consent_id={}&bank={}&sig={}",
            self.consent_public_url, consent_id_str, provider_data.institution_id, sig
        );

        info!(
            consent_id = %consent_id_str,
            %authorization_url,
            "Consent recovery: new authorization URL generated",
        );

        let authorization_url_expires_at = Utc::now()
            + chrono::Duration::minutes(
                self.consent_config.authorization_url_expiration_mins as i64,
            );

        // Mock provider has no per-reauthorization state to update.
        Ok((
            ConsentRecoverResult {
                consent_id: consent_id_str.to_string(),
                authorization_url,
                authorization_url_expires_at: Some(authorization_url_expires_at),
            },
            provider_data.clone(),
        ))
    }

    fn consent_access_token(&self, provider_data: &MockProviderData) -> Option<String> {
        provider_data.consent_token.clone()
    }

    // Returns the same consent-derived dbc value the generator stamps on
    // every transaction, so account-level and transaction-level bank
    // identifiers agree. Legacy provider data without a consent_id falls
    // back to a constant value.
    async fn resolve_bank_identifier(
        &self,
        provider_data: &MockProviderData,
        _consent_id: &str,
        _institution_id: &str,
        _account_id: &str,
    ) -> Result<Option<String>, DomainError> {
        let value = provider_data
            .consent_id
            .as_deref()
            .and_then(|s| Uuid::parse_str(s).ok())
            .map(generator::mock_dbc_value)
            .unwrap_or_else(|| MOCK_BANK_IDENTIFIER.to_string());
        Ok(Some(value))
    }
}

// ── TransactionIntegration ─────────────────────────────────────────────

impl TransactionIntegration for MockIntegration {
    type BatchInfo = MockBatchInfo;
    type Summary = bdp_core::integration::transaction::Cursor;

    async fn load_batch(
        &self,
        consent_id: &str,
        account_id: &str,
        _consent_token: &str,
        options: LoadingOptions<Self::BatchInfo>,
    ) -> Result<DataBatch<MockBatchInfo, Self::Summary>, DomainError> {
        let api_start = Instant::now();
        self.metrics
            .provider_api_calls_total
            .get_or_create(&ProviderOpLabel {
                provider: "mock".to_string(),
                operation: "load_batch".to_string(),
            })
            .inc();

        let cid = parse_consent_id(consent_id)?;
        let aid = parse_account_id(account_id)?;
        let batch_info = options.batch_info;
        let end_timestamp = options.end_timestamp;
        let start_date = batch_info.start_date;
        let offset = batch_info.offset;

        let page = self
            .data_store
            .load_transactions_page(
                cid,
                aid,
                start_date,
                end_timestamp,
                offset as i64,
                PAGE_SIZE as i64,
            )
            .await
            .map_err(|e| DomainError::Internal {
                message: format!("Failed to load transactions: {}", e),
            })?;

        let total = self
            .data_store
            .count_transactions(cid, aid, start_date, end_timestamp)
            .await
            .map_err(|e| DomainError::Internal {
                message: format!("Failed to count transactions: {}", e),
            })?;

        let has_more = (offset + PAGE_SIZE) < total as usize;

        info!(
            consent_id,
            account_id,
            total,
            offset,
            page_size = page.len(),
            has_more,
            "Mock transaction batch loaded",
        );

        let domain_transactions: Vec<Transaction> = page
            .iter()
            .filter_map(|tx| match map_to_domain_transaction(tx, &self.currency) {
                Ok(t) => Some(t),
                Err(e) => {
                    warn!(tx_id = %tx.id, error = %e, "Skipping transaction");
                    None
                }
            })
            .collect();

        let state = if has_more {
            BatchLoadingState::HasMore(MockBatchInfo {
                offset: offset + PAGE_SIZE,
                start_date,
            })
        } else {
            let cursor = MockCursorState { end_timestamp }.encode();
            self.metrics.provider_cursor_transitions_total.inc();
            BatchLoadingState::Finished(cursor)
        };

        self.metrics
            .provider_api_latency_seconds
            .get_or_create(&ProviderOpLabel {
                provider: "mock".to_string(),
                operation: "load_batch".to_string(),
            })
            .observe(api_start.elapsed().as_secs_f64());

        Ok(DataBatch {
            transactions: domain_transactions,
            state,
        })
    }
}

// ── AccountIntegration ─────────────────────────────────────────────────

impl AccountIntegration for MockIntegration {
    async fn list_accounts(&self, consent_token: &str) -> Result<Vec<Account>, DomainError> {
        let api_start = Instant::now();
        self.metrics
            .provider_api_calls_total
            .get_or_create(&ProviderOpLabel {
                provider: "mock".to_string(),
                operation: "list_accounts".to_string(),
            })
            .inc();

        // Resolve consent_id from consent_token
        let consent_id = self
            .data_store
            .resolve_consent_id(consent_token)
            .await
            .map_err(|e| DomainError::Internal {
                message: format!("Failed to resolve consent_id: {}", e),
            })?
            .ok_or_else(|| DomainError::Internal {
                message:
                    "No consent found for token: consent not yet authorized or data not generated"
                        .to_string(),
            })?;

        let accounts = self
            .data_store
            .load_accounts(consent_id)
            .await
            .map_err(|e| DomainError::Internal {
                message: format!("Failed to load accounts: {}", e),
            })?;

        self.metrics
            .provider_api_latency_seconds
            .get_or_create(&ProviderOpLabel {
                provider: "mock".to_string(),
                operation: "list_accounts".to_string(),
            })
            .observe(api_start.elapsed().as_secs_f64());

        info!(
            consent_token,
            count = accounts.len(),
            "Mock accounts loaded"
        );

        Ok(accounts.into_iter().map(Account::from).collect())
    }
}

// ── Domain mapping ─────────────────────────────────────────────────────

fn map_to_domain_transaction(
    tx: &SerializableTransaction,
    currency: &str,
) -> Result<Transaction, anyhow::Error> {
    let money = Money::new(
        Currency::from_str_slice(currency)
            .map_err(|_| anyhow::anyhow!("invalid currency: {currency}"))?,
        tx.amount_base,
        tx.amount_atto,
    )?;

    let status = if tx.is_cancelled {
        TransactionStatus::TransactionStatusCancelled
    } else if tx.is_pending {
        TransactionStatus::TransactionStatusPending
    } else {
        TransactionStatus::TransactionStatusPosted
    };

    Ok(Transaction::new(
        tx.id.to_string(),
        tx.bank_identifier.clone(),
        money,
        tx.initiation_date,
        tx.settlement_date,
        tx.name.clone(),
        status,
        tx.is_spending,
        tx.is_pending,
    ))
}

// ── Tests ──────────────────────────────────────────────────────────────

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_cursor_round_trip() {
        let now = Utc::now();
        let state = MockCursorState { end_timestamp: now };
        let encoded = state.encode();
        let decoded = MockCursorState::decode(&encoded).unwrap();
        assert_eq!(decoded.end_timestamp.timestamp(), now.timestamp());
    }

    #[test]
    fn test_domain_mapping_posted() {
        let tx = SerializableTransaction {
            id: Uuid::now_v7(),
            bank_identifier: "dbc:GB:MOCK".to_string(),
            currency: "GBP".to_string(),
            amount_base: 42,
            amount_atto: 500_000_000_000_000_000,
            initiation_date: Some(Utc::now()),
            settlement_date: Some(Utc::now()),
            name: "Test".to_string(),
            is_pending: false,
            is_cancelled: false,
            is_spending: true,
        };
        let domain = map_to_domain_transaction(&tx, "GBP").unwrap();
        assert_eq!(domain.status, TransactionStatus::TransactionStatusPosted);
    }

    #[test]
    fn test_domain_mapping_pending() {
        let tx = SerializableTransaction {
            id: Uuid::now_v7(),
            bank_identifier: "dbc:GB:MOCK".to_string(),
            currency: "GBP".to_string(),
            amount_base: 10,
            amount_atto: 0,
            initiation_date: Some(Utc::now()),
            settlement_date: None,
            name: "Pending".to_string(),
            is_pending: true,
            is_cancelled: false,
            is_spending: true,
        };
        let domain = map_to_domain_transaction(&tx, "GBP").unwrap();
        assert_eq!(domain.status, TransactionStatus::TransactionStatusPending);
    }

    #[test]
    fn test_domain_mapping_cancelled() {
        let tx = SerializableTransaction {
            id: Uuid::now_v7(),
            bank_identifier: "dbc:GB:MOCK".to_string(),
            currency: "GBP".to_string(),
            amount_base: 5,
            amount_atto: 0,
            initiation_date: Some(Utc::now()),
            settlement_date: None,
            name: "Cancelled".to_string(),
            is_pending: false,
            is_cancelled: true,
            is_spending: true,
        };
        let domain = map_to_domain_transaction(&tx, "GBP").unwrap();
        assert_eq!(domain.status, TransactionStatus::TransactionStatusCancelled);
    }

    #[test]
    fn test_parse_consent_id() {
        let uuid = Uuid::now_v7();
        let parsed = parse_consent_id(&uuid.to_string()).unwrap();
        assert_eq!(uuid, parsed);
    }

    /// Build a `MockIntegration` around a lazy pool that never connects —
    /// `initialize` does not touch the data store.
    fn make_integration() -> MockIntegration {
        let pool = sqlx::postgres::PgPoolOptions::new()
            .connect_lazy("postgresql://unused:unused@localhost:9/unused")
            .expect("lazy pool must build without connecting");
        MockIntegration::new(
            Arc::new(MockBankDataStore::new_unconnected(Arc::new(pool))),
            "GBP".to_string(),
            "http://localhost:8081".to_string(),
            crate::config::ConsentConfig::default(),
            "Mock Bank".to_string(),
            Arc::new(Metrics::new()),
            [0u8; 32],
        )
    }

    /// Any caller-supplied institution id is accepted (trust model) and
    /// embedded verbatim under the legacy `bank` query param.
    #[tokio::test]
    async fn test_initialize_accepts_any_institution_id() {
        let integration = make_integration();

        let (init_result, provider_data) = integration
            .initialize(
                "any-institution",
                "US",
                "inst-1",
                "https://app.example.com/done",
                "en",
            )
            .await
            .unwrap();

        assert!(
            init_result
                .authorization_url
                .contains("&bank=any-institution&"),
            "consent URL must carry the institution id under the `bank` param, got: {}",
            init_result.authorization_url
        );
        assert_eq!(provider_data.institution_id, "any-institution");
        assert!(init_result.authorization_url_expires_at.is_some());
    }

    /// Consents declare the dbc scheme, and the resolved per-account value
    /// matches the identifier the generator stamps on transactions.
    #[tokio::test]
    async fn test_bank_identifier_is_consent_consistent_dbc() {
        let integration = make_integration();

        let (init_result, provider_data) = integration
            .initialize(
                "mock-bank",
                "GB",
                "inst-1",
                "https://app.example.com/done",
                "en",
            )
            .await
            .unwrap();

        assert_eq!(
            init_result.bank_identifier_scheme,
            Some(BankIdentifierScheme::Dbc)
        );

        let consent_id = Uuid::parse_str(&init_result.consent_id).unwrap();
        let resolved = integration
            .resolve_bank_identifier(&provider_data, "consent-1", "mock-bank", "any-account")
            .await
            .unwrap()
            .unwrap();

        assert_eq!(resolved, generator::mock_dbc_value(consent_id));
        assert_eq!(
            format!("dbc:{resolved}"),
            generator::mock_bank_identifier(consent_id)
        );
    }

    /// Legacy provider data without a consent_id still resolves to a value.
    #[tokio::test]
    async fn test_resolve_bank_identifier_fallback_without_consent_id() {
        let integration = make_integration();
        let provider_data = MockProviderData {
            consent_token: None,
            institution_id: "mock-bank".to_string(),
            consent_id: None,
        };

        let resolved = integration
            .resolve_bank_identifier(&provider_data, "consent-1", "mock-bank", "any-account")
            .await
            .unwrap();

        assert_eq!(resolved.as_deref(), Some(MOCK_BANK_IDENTIFIER));
    }
}
