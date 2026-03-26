//! Fake bank data provider for development and integration testing.
//!
//! Emulates the full consent → account → transaction flow without calling
//! real banking APIs. Data is generated using the `fake` crate with seeded
//! RNGs so the same consent token always returns identical results.
//! Generated data is persisted in a separate RocksDB instance.
//!
//! Implements [`ConsentIntegration`], [`TransactionIntegration`], and
//! [`AccountIntegration`] from `bdp-core`.

pub mod config;
pub mod consent_page;
pub mod data_store;
pub mod generator;

use std::sync::Arc;
use std::time::Instant;

use base64::Engine;
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use tracing::{debug, info, warn};

use bdp_metrics::{Metrics, ProviderOpLabel};

use bdp_core::account::Account;
use bdp_core::consent::{
    ConsentInitResult, ConsentRecordStatus, ConsentRecoverResult, ConsentRefreshResult,
};
use bdp_core::integration::error::DomainError;
use bdp_core::integration::transaction::{After, Transaction, TransactionStatus};
use bdp_core::integration::types::{Currency, Money};
use bdp_core::integration::{
    AccountIntegration, BatchInfo, BatchLoadingState, ConsentIntegration, DataBatch,
    LoadingOptions, TransactionIntegration,
};

use crate::config::DataGenerationConfig;
use crate::data_store::{FakeBankDataStore, SerializableTransaction};

/// Page size for transaction pagination.
const PAGE_SIZE: usize = 100;

// ── Provider Data ──────────────────────────────────────────────────────

/// Fake provider-specific data stored alongside consent records.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FakeProviderData {
    /// Consent token (generated when user clicks "Authorize").
    pub consent_token: Option<String>,
    /// The bank ID from the initialization request.
    pub bank_id: String,
}

// ── Batch Info ─────────────────────────────────────────────────────────

/// Pagination state for the fake provider.
///
/// Tracks the current offset into the transaction list and the
/// start date for filtering.
#[derive(Debug, Clone)]
pub struct FakeBatchInfo {
    /// Current offset into the transaction list.
    pub offset: usize,
    /// Start date for transaction filtering (from `After`).
    pub start_date: Option<DateTime<Utc>>,
}

impl BatchInfo for FakeBatchInfo {
    fn try_from_after(after: After) -> Result<Self, DomainError> {
        let start_date = match after {
            After::Cursor(ref cursor) => {
                let state = FakeCursorState::decode(cursor)?;
                Some(state.end_timestamp)
            }
            After::StartDate(dt) => Some(dt),
        };

        Ok(Self {
            offset: 0,
            start_date,
        })
    }
}

// ── Cursor ─────────────────────────────────────────────────────────────

/// Simple cursor for the fake provider.
///
/// Encodes the end_timestamp as base64 JSON. No HMAC needed for testing.
#[derive(Debug, Clone, Serialize, Deserialize)]
struct FakeCursorState {
    end_timestamp: DateTime<Utc>,
}

impl FakeCursorState {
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

// ── FakeIntegration ────────────────────────────────────────────────────

/// Fake bank integration implementing all three provider traits.
///
/// Uses lazy data generation: on first access for a consent token,
/// generates accounts and transactions deterministically and stores
/// them in the bank data RocksDB. Subsequent accesses read from
/// RocksDB directly.
pub struct FakeIntegration {
    data_store: Arc<FakeBankDataStore>,
    generation_config: DataGenerationConfig,
    consent_listen_address: String,
    bank_name: String,
    supported_banks: Vec<String>,
    /// Shared metrics collector for provider-level instrumentation.
    metrics: Arc<Metrics>,
}

impl FakeIntegration {
    /// Create a new fake integration with the given data store, generation
    /// config, listen address, bank name, supported banks, and metrics collector.
    pub fn new(
        data_store: Arc<FakeBankDataStore>,
        generation_config: DataGenerationConfig,
        consent_listen_address: String,
        bank_name: String,
        supported_banks: Vec<String>,
        metrics: Arc<Metrics>,
    ) -> Self {
        Self {
            data_store,
            generation_config,
            consent_listen_address,
            bank_name,
            supported_banks,
            metrics,
        }
    }

    /// Ensure data has been generated for this consent token.
    ///
    /// If accounts already exist in the data store, this is a no-op.
    /// Otherwise, generates accounts and all their transactions.
    fn ensure_data_generated(&self, consent_token: &str) -> Result<(), DomainError> {
        if self
            .data_store
            .has_accounts(consent_token)
            .map_err(|e| DomainError::Internal {
                message: format!("Failed to check data store: {}", e),
            })?
        {
            debug!(consent_token, "Bank data already generated, skipping");
            return Ok(());
        }

        info!(consent_token, "Generating fake bank data");

        // Generate accounts
        let accounts = generator::generate_accounts(consent_token, &self.generation_config);
        self.data_store
            .store_accounts(consent_token, &accounts)
            .map_err(|e| DomainError::Internal {
                message: format!("Failed to store accounts: {}", e),
            })?;

        // Generate transactions for each account
        for account in &accounts {
            let transactions = generator::generate_transactions(
                consent_token,
                &account.id,
                &self.generation_config,
                Utc::now(),
            );
            self.data_store
                .store_transactions(consent_token, &account.id, &transactions)
                .map_err(|e| DomainError::Internal {
                    message: format!("Failed to store transactions: {}", e),
                })?;

            info!(
                consent_token,
                account_id = %account.id,
                transaction_count = transactions.len(),
                "Generated transactions for account",
            );
        }

        info!(
            consent_token,
            account_count = accounts.len(),
            "Fake bank data generation complete",
        );

        Ok(())
    }
}

// ── ConsentIntegration ─────────────────────────────────────────────────

impl ConsentIntegration for FakeIntegration {
    type ProviderData = FakeProviderData;

    async fn initialize(
        &self,
        bank_id: &str,
        _installation_id: &str,
        _redirect_url: &str,
        _locale: &str,
    ) -> Result<(ConsentInitResult, FakeProviderData), DomainError> {
        // Check if bank is supported (empty = accept all)
        if !self.supported_banks.is_empty() && !self.supported_banks.iter().any(|b| b == bank_id) {
            return Err(DomainError::BankNotSupported {
                bank_id: bank_id.to_string(),
            });
        }

        let consent_id = uuid::Uuid::new_v4().to_string();
        let authorization_url = format!(
            "http://{}/consent?consent_id={}&bank={}",
            self.consent_listen_address, consent_id, bank_id
        );

        info!(
            %consent_id,
            bank_id,
            %authorization_url,
            "Fake consent initialized",
        );

        let init_result = ConsentInitResult {
            consent_id,
            authorization_url,
            authorization_url_expires_at: None,
            features: vec![], // Fake provider does not support consent extension
            provider_ref: None,
        };

        let provider_data = FakeProviderData {
            consent_token: None,
            bank_id: bank_id.to_string(),
        };

        Ok((init_result, provider_data))
    }

    async fn refresh_consent_status(
        &self,
        provider_data: &FakeProviderData,
    ) -> Result<ConsentRefreshResult<FakeProviderData>, DomainError> {
        let status = if provider_data.consent_token.is_some() {
            ConsentRecordStatus::Authorized
        } else {
            ConsentRecordStatus::AwaitingAuthorization
        };

        Ok(ConsentRefreshResult {
            status,
            provider_data: provider_data.clone(),
            error_detail: None,
            expires_at: None,
        })
    }

    async fn revoke(&self, _provider_data: &FakeProviderData) -> Result<(), DomainError> {
        // No-op for fake provider
        Ok(())
    }

    async fn recover(
        &self,
        _provider_data: &FakeProviderData,
        _locale: &str,
    ) -> Result<ConsentRecoverResult, DomainError> {
        Err(DomainError::Internal {
            message: "Recovery not supported for fake provider".to_string(),
        })
    }

    fn consent_access_token(&self, provider_data: &FakeProviderData) -> Option<String> {
        provider_data.consent_token.clone()
    }
}

// ── TransactionIntegration ─────────────────────────────────────────────

impl TransactionIntegration for FakeIntegration {
    type BatchInfo = FakeBatchInfo;
    type Summary = bdp_core::integration::transaction::Cursor;

    async fn load_batch(
        &self,
        consent_id: &str,
        account_id: &str,
        consent_token: &str,
        options: LoadingOptions<Self::BatchInfo>,
    ) -> Result<DataBatch<FakeBatchInfo, Self::Summary>, DomainError> {
        let api_start = Instant::now();
        self.metrics
            .provider_api_calls_total
            .get_or_create(&ProviderOpLabel {
                provider: "fake".to_string(),
                operation: "load_batch".to_string(),
            })
            .inc();

        let batch_info = options.batch_info;
        let end_timestamp = options.end_timestamp;

        // Ensure data is generated
        self.ensure_data_generated(consent_token)?;

        // Load all transactions for this account
        let all_txs = self
            .data_store
            .load_transactions(consent_token, account_id)
            .map_err(|e| DomainError::Internal {
                message: format!("Failed to load transactions: {}", e),
            })?
            .unwrap_or_default();

        // Filter by date range
        let start_date = batch_info.start_date;
        let filtered: Vec<&SerializableTransaction> = all_txs
            .iter()
            .filter(|tx| {
                let tx_date = tx.initiation_date.or(tx.settlement_date);
                match (tx_date, start_date) {
                    (Some(d), Some(start)) => d >= start && d < end_timestamp,
                    (Some(d), None) => d < end_timestamp,
                    (None, _) => true, // Include transactions without dates
                }
            })
            .collect();

        let total = filtered.len();
        let offset = batch_info.offset;
        let page = &filtered[offset.min(total)..total.min(offset + PAGE_SIZE)];
        let has_more = offset + PAGE_SIZE < total;

        info!(
            consent_id,
            account_id,
            total_filtered = total,
            offset,
            page_size = page.len(),
            has_more,
            "Fake transaction batch loaded",
        );

        // Map to domain transactions
        let currency_str = &self.generation_config.currency;
        let domain_transactions: Vec<Transaction> = page
            .iter()
            .filter_map(|tx| match map_to_domain_transaction(tx, currency_str) {
                Ok(t) => Some(t),
                Err(e) => {
                    warn!(
                        tx_id = %tx.id,
                        error = %e,
                        "Skipping transaction: failed to map to domain model",
                    );
                    None
                }
            })
            .collect();

        let state = if has_more {
            BatchLoadingState::HasMore(FakeBatchInfo {
                offset: offset + PAGE_SIZE,
                start_date,
            })
        } else {
            let cursor = FakeCursorState { end_timestamp }.encode();
            self.metrics.provider_cursor_transitions_total.inc();
            BatchLoadingState::Finished(cursor)
        };

        self.metrics
            .provider_api_latency_seconds
            .get_or_create(&ProviderOpLabel {
                provider: "fake".to_string(),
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

impl AccountIntegration for FakeIntegration {
    async fn list_accounts(&self, consent_token: &str) -> Result<Vec<Account>, DomainError> {
        let api_start = Instant::now();
        self.metrics
            .provider_api_calls_total
            .get_or_create(&ProviderOpLabel {
                provider: "fake".to_string(),
                operation: "list_accounts".to_string(),
            })
            .inc();

        self.ensure_data_generated(consent_token)?;

        let accounts = self
            .data_store
            .load_accounts(consent_token)
            .map_err(|e| DomainError::Internal {
                message: format!("Failed to load accounts: {}", e),
            })?
            .unwrap_or_default();

        self.metrics
            .provider_api_latency_seconds
            .get_or_create(&ProviderOpLabel {
                provider: "fake".to_string(),
                operation: "list_accounts".to_string(),
            })
            .observe(api_start.elapsed().as_secs_f64());

        info!(
            consent_token,
            count = accounts.len(),
            "Fake accounts loaded",
        );

        Ok(accounts.into_iter().map(Account::from).collect())
    }
}

// ── Domain mapping ─────────────────────────────────────────────────────

/// Map a serializable transaction to the domain `Transaction` type.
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

    let status = if tx.is_pending {
        TransactionStatus::TransactionStatusPending
    } else {
        TransactionStatus::TransactionStatusPosted
    };

    Ok(Transaction::new(
        tx.id.clone(),
        tx.bic.clone(),
        money,
        tx.initiation_date,
        tx.settlement_date,
        tx.name.clone(),
        status,
        tx.is_spending && !tx.is_pending,
        tx.is_pending,
    ))
}

// ── Tests ──────────────────────────────────────────────────────────────

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::DataGenerationConfig;

    fn test_config() -> DataGenerationConfig {
        DataGenerationConfig {
            min_accounts: 2,
            max_accounts: 2,
            min_transactions: 10,
            max_transactions: 10,
            min_amount: 1.00,
            max_amount: 70.00,
            date_range_days: 30,
            pending_ratio: 0.1,
            funding_ratio: 0.15,
            currency: "GBP".to_string(),
        }
    }

    fn temp_integration() -> (FakeIntegration, tempfile::TempDir) {
        let dir = tempfile::tempdir().unwrap();
        let data_store = Arc::new(FakeBankDataStore::open(dir.path()).unwrap());
        let metrics = Arc::new(Metrics::new());
        let integration = FakeIntegration::new(
            data_store,
            test_config(),
            "[::1]:8081".to_string(),
            "Test Bank".to_string(),
            vec![],
            metrics,
        );
        (integration, dir)
    }

    #[tokio::test]
    async fn test_consent_initialization() {
        let (integration, _dir) = temp_integration();

        let (result, provider_data) = integration
            .initialize("bank-1", "installation-1", "https://example.com", "en")
            .await
            .unwrap();

        assert!(!result.consent_id.is_empty());
        assert!(result.authorization_url.contains("/consent?consent_id="));
        assert!(result.authorization_url.contains("bank=bank-1"));
        assert_eq!(provider_data.bank_id, "bank-1");
        assert!(provider_data.consent_token.is_none());
    }

    #[tokio::test]
    async fn test_consent_refresh_no_token() {
        let (integration, _dir) = temp_integration();

        let data = FakeProviderData {
            consent_token: None,
            bank_id: "bank-1".to_string(),
        };

        let result = integration.refresh_consent_status(&data).await.unwrap();
        assert_eq!(result.status, ConsentRecordStatus::AwaitingAuthorization);
    }

    #[tokio::test]
    async fn test_consent_refresh_with_token() {
        let (integration, _dir) = temp_integration();

        let data = FakeProviderData {
            consent_token: Some("test-token".to_string()),
            bank_id: "bank-1".to_string(),
        };

        let result = integration.refresh_consent_status(&data).await.unwrap();
        assert_eq!(result.status, ConsentRecordStatus::Authorized);
    }

    #[tokio::test]
    async fn test_consent_access_token() {
        let (integration, _dir) = temp_integration();

        let data_none = FakeProviderData {
            consent_token: None,
            bank_id: "bank-1".to_string(),
        };
        assert_eq!(integration.consent_access_token(&data_none), None);

        let data_some = FakeProviderData {
            consent_token: Some("my-token".to_string()),
            bank_id: "bank-1".to_string(),
        };
        assert_eq!(
            integration.consent_access_token(&data_some),
            Some("my-token".to_string())
        );
    }

    #[tokio::test]
    async fn test_list_accounts() {
        let (integration, _dir) = temp_integration();

        let accounts = integration.list_accounts("test-token-1").await.unwrap();
        assert_eq!(accounts.len(), 2);
        assert!(accounts[0].id.starts_with("fake-acc-"));
        assert!(accounts[0].urn.is_some());
    }

    #[tokio::test]
    async fn test_list_accounts_deterministic() {
        let (integration, _dir) = temp_integration();

        let accounts1 = integration.list_accounts("test-token-1").await.unwrap();
        let accounts2 = integration.list_accounts("test-token-1").await.unwrap();

        assert_eq!(accounts1.len(), accounts2.len());
        for (a1, a2) in accounts1.iter().zip(accounts2.iter()) {
            assert_eq!(a1.id, a2.id);
            assert_eq!(a1.name, a2.name);
            assert_eq!(a1.urn, a2.urn);
        }
    }

    #[tokio::test]
    async fn test_load_batch_initial() {
        let (integration, _dir) = temp_integration();

        let batch_info = FakeBatchInfo {
            offset: 0,
            start_date: Some(Utc::now() - chrono::Duration::days(90)),
        };

        let batch = integration
            .load_batch(
                "consent-1",
                "fake-acc-0001",
                "test-token-1",
                LoadingOptions {
                    batch_info,
                    end_timestamp: Utc::now(),
                },
            )
            .await
            .unwrap();

        assert!(!batch.transactions.is_empty());
        assert!(batch.transactions.len() <= PAGE_SIZE);
    }

    #[tokio::test]
    async fn test_supported_banks_filter() {
        let dir = tempfile::tempdir().unwrap();
        let data_store = Arc::new(FakeBankDataStore::open(dir.path()).unwrap());
        let metrics = Arc::new(Metrics::new());
        let integration = FakeIntegration::new(
            data_store,
            test_config(),
            "[::1]:8081".to_string(),
            "Test Bank".to_string(),
            vec!["bank-1".to_string(), "bank-2".to_string()],
            metrics,
        );

        // Supported bank should work
        let result = integration
            .initialize("bank-1", "installation-1", "https://example.com", "en")
            .await;
        assert!(result.is_ok());

        // Unsupported bank should fail
        let err = integration
            .initialize("bank-3", "installation-1", "https://example.com", "en")
            .await
            .unwrap_err();
        assert!(matches!(err, DomainError::BankNotSupported { .. }));
    }

    #[tokio::test]
    async fn test_cursor_round_trip() {
        let now = Utc::now();
        let state = FakeCursorState { end_timestamp: now };
        let encoded = state.encode();
        let decoded = FakeCursorState::decode(&encoded).unwrap();
        assert_eq!(decoded.end_timestamp.timestamp(), now.timestamp());
    }
}
