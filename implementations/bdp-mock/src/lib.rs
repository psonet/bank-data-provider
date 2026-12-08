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

use std::sync::{Arc, OnceLock};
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
use bdp_core::integration::bank_identifier::{BankIdentifier, BankIdentifierScheme};
use bdp_core::integration::error::DomainError;
use bdp_core::integration::processing_version::ProcessingVersion;
use bdp_core::integration::transaction::{Transaction, TransactionStatus};
use bdp_core::integration::types::{Currency, Money};
use bdp_core::integration::{
    AccountIntegration, BatchInfo, BatchLoadingState, ConsentIntegration, DataBatch, Direction,
    LoadingOptions, RawBatch, RawLoadingOptions, RawRecord, RawTransactionIntegration,
    TransactionIntegration,
};

use bdp_sync_adapter::cursor::{cursor_day, ensure_later_day, CursorError, CursorKeys, TAG_SIZE};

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
    /// The request's cursor, not yet authenticated: the integration, which
    /// holds the cursor key, decodes it and checks its day (RFC-0019 B3) on
    /// the first page, and takes `start_date` from it.
    pub incoming_cursor: Option<String>,
}

impl BatchInfo for MockBatchInfo {
    fn try_from_after(
        after: bdp_core::integration::transaction::After,
    ) -> Result<Self, DomainError> {
        Ok(match after {
            bdp_core::integration::transaction::After::Cursor(cursor) => Self {
                offset: 0,
                start_date: None,
                incoming_cursor: Some(cursor),
            },
            bdp_core::integration::transaction::After::StartDate(dt) => Self {
                offset: 0,
                start_date: Some(dt),
                incoming_cursor: None,
            },
        })
    }
}

// ── Cursor ─────────────────────────────────────────────────────────────

/// The mock provider's label under the enclave-held cursor key.
const CURSOR_DOMAIN: &[u8] = b"bdp-mock-cursor:";

/// The mock's sync cursor: base64url(JSON ‖ tag), the tag a truncated
/// HMAC-SHA256 under the enclave-held cursor key (RFC-0019 B3).
#[derive(Debug, Clone, Serialize, Deserialize)]
struct MockCursorState {
    end_timestamp: DateTime<Utc>,
    /// The `YYYYMMDD` day of the sync that issued the cursor.
    worldwide_day: u32,
}

impl MockCursorState {
    fn encode(&self, keys: &CursorKeys) -> Result<String, DomainError> {
        let mut bytes = serde_json::to_vec(self).map_err(|e| DomainError::Internal {
            message: format!("cursor serialization: {e}"),
        })?;
        let tag = keys.tag(CURSOR_DOMAIN, &bytes)?;
        bytes.extend_from_slice(&tag);
        Ok(base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(bytes))
    }

    fn decode(cursor: &str, keys: &CursorKeys) -> Result<Self, DomainError> {
        let bytes = base64::engine::general_purpose::URL_SAFE_NO_PAD
            .decode(cursor)
            .map_err(|e| DomainError::InvalidCursor {
                message: format!("Invalid base64: {}", e),
            })?;
        if bytes.len() <= TAG_SIZE {
            return Err(CursorError::InvalidSize.into());
        }
        let (data, tag) = bytes.split_at(bytes.len() - TAG_SIZE);
        keys.verify(CURSOR_DOMAIN, data, tag)?;
        serde_json::from_slice(data).map_err(|e| DomainError::InvalidCursor {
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

/// Whether a record belongs in a window ending at `end_timestamp`. One
/// settled after it is left out: the next day's sync, which starts at this
/// one's end, reads it (RFC-0019 B4). One not settled yet stays in.
fn settled_by(tx: &Transaction, end_timestamp: DateTime<Utc>) -> bool {
    tx.settlement_date.is_none_or(|d| d <= end_timestamp)
}

/// Parse an account_id string to UUID.
fn parse_account_id(s: &str) -> Result<Uuid, DomainError> {
    Uuid::parse_str(s).map_err(|e| DomainError::Internal {
        message: format!("Invalid account_id UUID: {}", e),
    })
}

/// `url` without its query, which carries the signature that authorizes it.
fn without_query(url: &str) -> &str {
    url.split_once('?').map_or(url, |(page, _)| page)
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
    /// The enclave-held key the sync cursors are tagged under (RFC-0019 B3),
    /// installed at boot.
    cursor_keys: CursorKeys,
    /// Derived from the enclave key, which exists only once the TEE booted
    /// over a pipeline that already holds this integration.
    url_signing_key: OnceLock<[u8; 32]>,
}

impl MockIntegration {
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        data_store: Arc<MockBankDataStore>,
        currency: String,
        consent_public_url: String,
        consent_config: ConsentConfig,
        bank_name: String,
        metrics: Arc<Metrics>,
        cursor_keys: CursorKeys,
    ) -> Self {
        Self {
            data_store,
            currency,
            consent_public_url,
            consent_config,
            bank_name,
            metrics,
            cursor_keys,
            url_signing_key: OnceLock::new(),
        }
    }

    /// Install the consent URL signing key, once.
    ///
    /// # Panics
    ///
    /// Panics when a key is already installed.
    pub fn set_url_signing_key(&self, key: [u8; 32]) {
        // Not `expect`: its message would print the rejected key.
        assert!(
            self.url_signing_key.set(key).is_ok(),
            "consent URL signing key is already installed"
        );
    }

    /// A signed consent page URL for `consent_id`, and when it expires.
    fn authorization_url(
        &self,
        consent_id: &str,
        institution_id: &str,
    ) -> Result<(String, DateTime<Utc>), DomainError> {
        let key = self
            .url_signing_key
            .get()
            .ok_or_else(|| DomainError::Internal {
                message: "consent URL signing key is not installed".to_string(),
            })?;
        let expires_at = Utc::now()
            + chrono::Duration::minutes(
                self.consent_config.authorization_url_expiration_mins as i64,
            );
        let expires = expires_at.timestamp();
        let sig =
            consent_url::sign_expiring(key, "consent", &[consent_id, institution_id], expires);
        // The query param stays `bank` — external test tooling parses it.
        let url = format!(
            "{}/consent?consent_id={}&bank={}&expires={}&sig={}",
            self.consent_public_url, consent_id, institution_id, expires, sig
        );
        Ok((url, expires_at))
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
        let (authorization_url, authorization_url_expires_at) =
            self.authorization_url(&consent_id_str, institution_id)?;

        info!(
            consent_id = %consent_id_str,
            institution_id,
            authorization_url = without_query(&authorization_url),
            "Mock consent initialized",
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

        let (authorization_url, authorization_url_expires_at) =
            self.authorization_url(consent_id_str, &provider_data.institution_id)?;

        info!(
            consent_id = %consent_id_str,
            authorization_url = without_query(&authorization_url),
            "Consent recovery: new authorization URL generated",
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
        scheme: BankIdentifierScheme,
        _consent_id: &str,
        _institution_id: &str,
        _account_id: &str,
    ) -> Result<Option<BankIdentifier>, DomainError> {
        let value = provider_data
            .consent_id
            .as_deref()
            .and_then(|s| Uuid::parse_str(s).ok())
            .map(generator::mock_dbc_value)
            .unwrap_or_else(|| MOCK_BANK_IDENTIFIER.to_string());
        Ok(Some(BankIdentifier::new(scheme, value)))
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
        let mut batch_info = options.batch_info;
        let end_timestamp = options.end_timestamp;
        // The request's cursor: one this enclave issued, by the sync of an
        // earlier day (RFC-0019 B3). Its window end is where this one starts.
        if let Some(incoming) = batch_info.incoming_cursor.take() {
            let state = MockCursorState::decode(&incoming, &self.cursor_keys)?;
            ensure_later_day(consent_id, state.worldwide_day, options.worldwide_day)?;
            batch_info.start_date = Some(state.end_timestamp);
        }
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
            .filter(|tx| settled_by(tx, end_timestamp))
            .collect();

        let state = if has_more {
            BatchLoadingState::HasMore(MockBatchInfo {
                offset: offset + PAGE_SIZE,
                start_date,
                incoming_cursor: None,
            })
        } else {
            let cursor = MockCursorState {
                end_timestamp,
                worldwide_day: cursor_day(options.worldwide_day)?,
            }
            .encode(&self.cursor_keys)?;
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

// ── RawTransactionIntegration ──────────────────────────────────────────

/// A raw read's position in the store: the offset of the next page.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MockRawPage {
    pub offset: usize,
}

impl RawTransactionIntegration for MockIntegration {
    type Page = MockRawPage;

    async fn load_raw(
        &self,
        consent_id: &str,
        account_id: &str,
        _consent_token: &str,
        options: RawLoadingOptions<MockRawPage>,
    ) -> Result<RawBatch<MockRawPage>, DomainError> {
        let api_start = Instant::now();
        let label = ProviderOpLabel {
            provider: "mock".to_string(),
            operation: "load_raw".to_string(),
        };
        self.metrics
            .provider_api_calls_total
            .get_or_create(&label)
            .inc();

        let cid = parse_consent_id(consent_id)?;
        let aid = parse_account_id(account_id)?;
        let offset = options.page.map_or(0, |page| page.offset);

        let page = self
            .data_store
            .load_raw_transactions_page(
                cid,
                aid,
                options.start_timestamp,
                options.end_timestamp,
                offset as i64,
                PAGE_SIZE as i64,
            )
            .await
            .map_err(|e| DomainError::Internal {
                message: format!("Failed to load raw transactions: {}", e),
            })?;

        // A full page may have a successor; a short one is the last.
        let next = (page.len() == PAGE_SIZE).then_some(MockRawPage {
            offset: offset + PAGE_SIZE,
        });

        let records: Vec<RawRecord> = page
            .iter()
            .filter_map(|tx| match map_to_domain_transaction(tx, &self.currency) {
                Ok(transaction) => Some(RawRecord {
                    direction: raw_direction(tx),
                    transaction,
                }),
                Err(e) => {
                    warn!(tx_id = %tx.id, error = %e, "Skipping transaction");
                    None
                }
            })
            .collect();

        info!(
            consent_id,
            account_id,
            offset,
            page_size = records.len(),
            has_more = next.is_some(),
            "Mock raw transaction page loaded",
        );

        self.metrics
            .provider_api_latency_seconds
            .get_or_create(&label)
            .observe(api_start.elapsed().as_secs_f64());

        Ok(RawBatch { records, next })
    }
}

/// The direction of a stored record (RFC-0021). The store keeps unsigned
/// amounts, and the generator makes spending records and funding records:
/// spending left the account, anything else entered it. A zero amount has no
/// direction.
fn raw_direction(tx: &SerializableTransaction) -> Direction {
    if tx.amount_base == 0 && tx.amount_atto == 0 {
        Direction::Unspecified
    } else if tx.is_spending {
        Direction::Outflow
    } else {
        Direction::Inflow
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

        info!(count = accounts.len(), "Mock accounts loaded");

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
    use chrono::TimeZone;

    use super::*;

    fn test_keys() -> CursorKeys {
        CursorKeys::installed([0x5C; 32])
    }

    #[test]
    fn without_query_drops_the_signed_parameters() {
        assert_eq!(
            without_query("https://bank.example/consent?consent_id=c-1&bank=b&sig=0a1b"),
            "https://bank.example/consent"
        );
        assert_eq!(
            without_query("https://bank.example/consent"),
            "https://bank.example/consent"
        );
    }

    #[test]
    fn test_cursor_round_trip() {
        let now = Utc::now();
        let state = MockCursorState {
            end_timestamp: now,
            worldwide_day: 20_260_910,
        };
        let encoded = state.encode(&test_keys()).unwrap();
        let decoded = MockCursorState::decode(&encoded, &test_keys()).unwrap();
        assert_eq!(decoded.end_timestamp.timestamp(), now.timestamp());
        assert_eq!(decoded.worldwide_day, 20_260_910);
        // Under another key it verifies nothing.
        assert!(MockCursorState::decode(&encoded, &CursorKeys::installed([1; 32])).is_err());
    }

    /// An untagged cursor is an invalid cursor: there is no other format to
    /// fall back to.
    #[test]
    fn test_an_untagged_cursor_is_invalid() {
        let untagged = base64::engine::general_purpose::URL_SAFE_NO_PAD
            .encode(br#"{"end_timestamp":"2026-09-10T00:00:00Z","worldwide_day":20260910}"#);
        assert!(matches!(
            MockCursorState::decode(&untagged, &test_keys()),
            Err(DomainError::InvalidCursor { .. })
        ));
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

    /// RFC-0021: the mock's direction comes from `is_spending`, and a zero
    /// amount has none.
    #[test]
    fn test_raw_direction_follows_is_spending() {
        let record = |amount_base: u64, is_spending: bool| SerializableTransaction {
            id: Uuid::now_v7(),
            bank_identifier: "dbc:GB:MOCK".to_string(),
            currency: "GBP".to_string(),
            amount_base,
            amount_atto: 0,
            initiation_date: Some(Utc::now()),
            settlement_date: None,
            name: "Test".to_string(),
            is_pending: false,
            is_cancelled: false,
            is_spending,
        };
        assert_eq!(raw_direction(&record(5, true)), Direction::Outflow);
        assert_eq!(raw_direction(&record(5, false)), Direction::Inflow);
        assert_eq!(raw_direction(&record(0, true)), Direction::Unspecified);
        assert_eq!(raw_direction(&record(0, false)), Direction::Unspecified);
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
        let integration = make_integration_without_key();
        integration.set_url_signing_key(TEST_URL_KEY);
        integration
    }

    fn make_integration_without_key() -> MockIntegration {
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
            test_keys(),
        )
    }

    /// RFC-0019 B3: a cursor issued by the sync of day D refuses a request
    /// for D or any earlier day, before the store is read (its pool never
    /// connects, so a read would fail as `Internal`).
    #[tokio::test]
    async fn test_load_batch_refuses_a_day_at_or_before_the_cursors() {
        let integration = make_integration();
        let end_timestamp = Utc.with_ymd_and_hms(2026, 9, 11, 0, 0, 0).unwrap();
        let cursor = MockCursorState {
            end_timestamp,
            worldwide_day: 20_260_910,
        }
        .encode(&test_keys())
        .unwrap();
        for day in [20_260_910, 20_260_909] {
            let err = integration
                .load_batch(
                    &Uuid::now_v7().to_string(),
                    &Uuid::now_v7().to_string(),
                    "token",
                    LoadingOptions {
                        batch_info: MockBatchInfo::try_from_after(
                            bdp_core::integration::transaction::After::Cursor(cursor.clone()),
                        )
                        .unwrap(),
                        end_timestamp,
                        worldwide_day: day,
                        settlement_currency: Currency::UsDollar,
                        processing_version: ProcessingVersion::current(),
                        bank_identifier: None,
                        referrer: None,
                    },
                )
                .await
                .unwrap_err();
            assert!(
                matches!(
                    err,
                    DomainError::WorldwideDayNotAfterCursor {
                        cursor_day: 20_260_910,
                        requested_day,
                        ..
                    } if u64::from(requested_day) == day
                ),
                "{day}: {err:?}"
            );
        }
    }

    /// RFC-0019 B4: a record settled after the window's end is left for the
    /// next day's sync; one settled at the end, or not settled yet, is not.
    #[test]
    fn test_a_record_settled_after_the_end_waits_for_the_next_sync() {
        let end = Utc.with_ymd_and_hms(2026, 9, 11, 0, 0, 0).unwrap();
        let record = |settled: Option<DateTime<Utc>>| {
            let mut tx = map_to_domain_transaction(
                &SerializableTransaction {
                    id: Uuid::now_v7(),
                    bank_identifier: "dbc:GB:MOCK".to_string(),
                    currency: "GBP".to_string(),
                    amount_base: 1,
                    amount_atto: 0,
                    initiation_date: Some(end - chrono::Duration::hours(1)),
                    settlement_date: None,
                    name: "Test".to_string(),
                    is_pending: false,
                    is_cancelled: false,
                    is_spending: true,
                },
                "GBP",
            )
            .unwrap();
            tx.settlement_date = settled;
            tx
        };
        assert!(settled_by(&record(Some(end)), end));
        assert!(settled_by(&record(None), end));
        assert!(!settled_by(
            &record(Some(end + chrono::Duration::seconds(1))),
            end
        ));
    }

    const TEST_URL_KEY: [u8; 32] = [0x5A; 32];

    /// The consent URL signs its institution and expiry, and expires when
    /// the init result says it does.
    #[tokio::test]
    async fn test_initialize_signs_a_fresh_expiring_url() {
        let integration = make_integration();
        let (init_result, _) = integration
            .initialize(
                "mock-bank",
                "GB",
                "inst-1",
                "https://app.example.com/done",
                "en",
            )
            .await
            .unwrap();

        let url = &init_result.authorization_url;
        let query = url.split_once('?').unwrap().1;
        let param = |name: &str| {
            query
                .split('&')
                .find_map(|kv| kv.strip_prefix(name)?.strip_prefix('='))
                .unwrap()
        };
        let expires = init_result
            .authorization_url_expires_at
            .unwrap()
            .timestamp();
        assert_eq!(param("expires"), expires.to_string());
        assert_eq!(
            consent_url::verify_url(
                &TEST_URL_KEY,
                "consent",
                &[&init_result.consent_id, "mock-bank"],
                expires,
                param("sig"),
                Utc::now(),
            ),
            consent_url::UrlStatus::Valid
        );
    }

    #[tokio::test]
    #[should_panic(expected = "consent URL signing key is already installed")]
    async fn test_url_signing_key_cannot_be_replaced() {
        let integration = make_integration();
        integration.set_url_signing_key([0x11; 32]);
    }

    #[tokio::test]
    async fn test_initialize_without_url_signing_key_fails() {
        let integration = make_integration_without_key();
        let result = integration
            .initialize(
                "mock-bank",
                "GB",
                "inst-1",
                "https://app.example.com/done",
                "en",
            )
            .await;
        assert!(matches!(result, Err(DomainError::Internal { .. })));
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
            .resolve_bank_identifier(
                &provider_data,
                BankIdentifierScheme::Dbc,
                "consent-1",
                "mock-bank",
                "any-account",
            )
            .await
            .unwrap()
            .unwrap();

        assert_eq!(resolved.value, generator::mock_dbc_value(consent_id));
        assert_eq!(
            resolved.to_wire_string(),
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
            .resolve_bank_identifier(
                &provider_data,
                BankIdentifierScheme::Dbc,
                "consent-1",
                "mock-bank",
                "any-account",
            )
            .await
            .unwrap();

        assert_eq!(
            resolved.map(|identifier| identifier.value).as_deref(),
            Some(MOCK_BANK_IDENTIFIER)
        );
    }
}
