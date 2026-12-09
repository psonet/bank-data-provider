//! Teller integration: consent, account, and transaction (Path A) traits.
//!
//! This struct is pure integration logic — it talks to the Teller API and knows
//! nothing about storage. Authentication (the enrollment access token) is
//! resolved by the service layer and passed into each call.

use std::collections::HashMap;
use std::sync::Arc;
use std::time::Instant;

use chrono::{Duration, Utc};
use tracing::{info, warn};

use bdp_core::consent::{
    ConsentInitResult, ConsentRecordStatus, ConsentRecoverResult, ConsentRefreshResult,
};
use bdp_core::integration::account::Account;
use bdp_core::integration::bank_identifier::{BankIdentifier, BankIdentifierScheme};
use bdp_core::integration::error::DomainError;
use bdp_core::integration::processing_version::ProcessingVersion;
use bdp_core::integration::transaction::{After, Cursor};
use bdp_core::integration::{
    AccountIntegration, BatchLoadingState, ConsentIntegration, DataBatch, LoadingOptions, RawBatch,
    RawLoadingOptions, RawTransactionIntegration, TransactionIntegration,
};
use bdp_metrics::{Metrics, ProviderOpLabel};

use crate::client::{TellerClient, TellerError, TransactionQuery};
use crate::{map_account, map_raw_transaction, map_transaction, TellerBatchInfo, PAGE_LIMIT};
use bdp_sync_adapter::cursor::{cursor_day, CursorKeys, TellerCursor as CursorState};

// ── Provider data & institution mapping ──────────────────────────────────────

/// Provider-specific state persisted alongside each consent record.
///
/// `Debug` is implemented manually to redact the enrollment access token —
/// deriving it would leak the credential into logs (REQ-PR2 / data privacy).
#[derive(Clone, serde::Serialize, serde::Deserialize)]
pub struct TellerProviderData {
    /// Teller enrollment access token (HTTP Basic username). Populated by the
    /// Connect callback once the user finishes enrollment.
    pub access_token: Option<String>,
    /// Teller enrollment id; also indexed as the provider_ref for webhooks.
    pub enrollment_id: Option<String>,
    /// Teller user id from the Connect flow, when supplied.
    pub user_id: Option<String>,
    /// Expected Teller institution id, supplied by the caller at init time.
    pub institution_id: String,
    /// Account ids discovered at callback time.
    #[serde(default)]
    pub available_account_ids: Vec<String>,
    /// Internal consent id, embedded for callback/webhook routing.
    pub consent_id: Option<String>,
    /// Per-consent nonce passed to Teller Connect; used by the callback to
    /// verify the enrollment signature. Not a secret (it is sent to the
    /// browser), but unique per session.
    #[serde(default)]
    pub nonce: Option<String>,
}

impl std::fmt::Debug for TellerProviderData {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("TellerProviderData")
            .field(
                "access_token",
                &self.access_token.as_ref().map(|_| "[REDACTED]"),
            )
            .field("enrollment_id", &self.enrollment_id)
            .field("user_id", &self.user_id)
            .field("institution_id", &self.institution_id)
            .field("available_account_ids", &self.available_account_ids)
            .field("consent_id", &self.consent_id)
            .field("nonce", &self.nonce)
            .finish()
    }
}

// ── Integration ──────────────────────────────────────────────────────────────

/// Teller API integration implementing the consent, account, and transaction
/// traits.
pub struct TellerIntegration {
    client: Arc<TellerClient>,
    /// Public base URL of the hosted Teller Connect page; the authorization URL
    /// returned to clients points here.
    connect_base_url: String,
    /// Self-imposed TTL (seconds) for the authorization URL — Teller issues no
    /// server-side expiry. Drives the orchestrator's duplicate-pending guard.
    authorization_url_ttl_secs: u64,
    metrics: Arc<Metrics>,
    bank_identifier_scheme: BankIdentifierScheme,
    /// The enclave-held key the sync cursors are tagged under (RFC-0019 B3),
    /// installed at boot.
    cursor_keys: CursorKeys,
}

impl TellerIntegration {
    pub fn new(
        client: Arc<TellerClient>,
        connect_base_url: String,
        authorization_url_ttl_secs: u64,
        metrics: Arc<Metrics>,
        bank_identifier_scheme: BankIdentifierScheme,
        cursor_keys: CursorKeys,
    ) -> Self {
        Self {
            client,
            connect_base_url,
            authorization_url_ttl_secs,
            metrics,
            bank_identifier_scheme,
            cursor_keys,
        }
    }

    /// Build the hosted Teller Connect URL for a consent.
    fn connect_url(&self, consent_id: &str) -> String {
        format!(
            "{}/connect?consent_id={}",
            self.connect_base_url.trim_end_matches('/'),
            consent_id
        )
    }

    /// Resolve the owning account's currency (Teller transactions carry no
    /// currency of their own). Defaults to USD if the account is not found.
    async fn resolve_account_currency(
        &self,
        access_token: &str,
        account_id: &str,
    ) -> Result<String, DomainError> {
        let accounts = self
            .client
            .list_accounts(access_token)
            .await
            .map_err(teller_to_domain)?;
        Ok(accounts
            .into_iter()
            .find(|a| a.id == account_id)
            .map(|a| a.currency)
            .unwrap_or_else(|| "USD".to_string()))
    }
}

impl ConsentIntegration for TellerIntegration {
    type ProviderData = TellerProviderData;

    async fn initialize(
        &self,
        institution_id: &str,
        // Unused: Teller serves US institutions only.
        _country_code: &str,
        _installation_id: &str,
        _redirect_url: &str,
        _locale: &str,
    ) -> Result<(ConsentInitResult, TellerProviderData), DomainError> {
        // The caller-supplied Teller institution id is trusted as-is. It
        // preselects the bank in Teller Connect and the callback re-validates
        // the user's actual selection against it.
        let consent_id = uuid::Uuid::new_v4().to_string();
        info!(%consent_id, institution_id, "Teller consent initialized");

        // Teller issues no server-side link expiry (client-side widget), so we
        // impose our own TTL. This bounds enrollment time and re-enables the
        // orchestrator's duplicate-pending guard within the window.
        let ttl = i64::try_from(self.authorization_url_ttl_secs).unwrap_or(i64::MAX);
        let authorization_url_expires_at = Some(Utc::now() + Duration::seconds(ttl));

        let init_result = ConsentInitResult {
            consent_id: consent_id.clone(),
            authorization_url: self.connect_url(&consent_id),
            authorization_url_expires_at,
            // Teller has no lightweight consent-extension API.
            features: vec![],
            // The enrollment id is unknown until the callback; the provider_ref
            // is registered there.
            provider_ref: None,
            processing_version: ProcessingVersion::current(),
            bank_identifier_scheme: Some(self.bank_identifier_scheme),
        };

        // Per-consent nonce: bound into the Teller Connect enrollment signature
        // and verified at callback time (defends against forged/replayed POSTs).
        let nonce = uuid::Uuid::new_v4().simple().to_string();

        let provider_data = TellerProviderData {
            access_token: None,
            enrollment_id: None,
            user_id: None,
            institution_id: institution_id.to_string(),
            available_account_ids: Vec::new(),
            consent_id: Some(consent_id),
            nonce: Some(nonce),
        };

        Ok((init_result, provider_data))
    }

    async fn refresh_consent_status(
        &self,
        provider_data: &TellerProviderData,
    ) -> Result<ConsentRefreshResult<TellerProviderData>, DomainError> {
        // Without a token the user has not finished enrollment yet.
        let Some(access_token) = provider_data.access_token.as_deref() else {
            return Ok(ConsentRefreshResult {
                status: ConsentRecordStatus::AwaitingAuthorization,
                provider_data: provider_data.clone(),
                error_detail: None,
                error_code: None,
                expires_at: None,
            });
        };

        // Probe the enrollment by listing accounts. A disconnected enrollment
        // surfaces as an `enrollment.disconnected.*` error → reauthorize.
        match self.client.list_accounts(access_token).await {
            Ok(_) => Ok(ConsentRefreshResult {
                status: ConsentRecordStatus::Authorized,
                provider_data: provider_data.clone(),
                error_detail: None,
                error_code: None,
                expires_at: None,
            }),
            Err(e) if e.is_enrollment_disconnected() => Ok(ConsentRefreshResult {
                status: ConsentRecordStatus::ReauthorizationRequired,
                provider_data: provider_data.clone(),
                error_detail: Some(e.to_string()),
                error_code: None,
                expires_at: None,
            }),
            Err(e) => Ok(ConsentRefreshResult {
                status: ConsentRecordStatus::Error,
                provider_data: provider_data.clone(),
                error_detail: Some(e.to_string()),
                error_code: Some(bdp_core::consent::ConsentErrorCode::ProviderError),
                expires_at: None,
            }),
        }
    }

    async fn revoke(&self, provider_data: &TellerProviderData) -> Result<(), DomainError> {
        let Some(access_token) = provider_data.access_token.as_deref() else {
            // Nothing was ever authorized at Teller; nothing to revoke.
            return Ok(());
        };
        match self.client.delete_enrollment(access_token).await {
            Ok(()) => Ok(()),
            // Already gone at Teller — treat as success.
            Err(e) if e.is_enrollment_disconnected() => Ok(()),
            Err(TellerError::Api {
                http_status: 404, ..
            }) => Ok(()),
            Err(e) => Err(teller_to_domain(e)),
        }
    }

    async fn recover(
        &self,
        provider_data: &TellerProviderData,
        _locale: &str,
    ) -> Result<(ConsentRecoverResult, TellerProviderData), DomainError> {
        // Re-issue the hosted Connect URL; the page reconnects the existing
        // enrollment in update mode when an enrollment id is present.
        let consent_id = provider_data
            .consent_id
            .clone()
            .ok_or_else(|| DomainError::Internal {
                message: "consent_id missing in Teller provider data".to_string(),
            })?;

        // Mirror initialize(): consumers require an authorization-URL expiry.
        let ttl = i64::try_from(self.authorization_url_ttl_secs).unwrap_or(i64::MAX);
        Ok((
            ConsentRecoverResult {
                consent_id: consent_id.clone(),
                authorization_url: self.connect_url(&consent_id),
                authorization_url_expires_at: Some(Utc::now() + Duration::seconds(ttl)),
            },
            provider_data.clone(),
        ))
    }

    fn consent_access_token(&self, provider_data: &TellerProviderData) -> Option<String> {
        provider_data.access_token.clone()
    }

    async fn resolve_bank_identifier(
        &self,
        provider_data: &TellerProviderData,
        scheme: BankIdentifierScheme,
        consent_id: &str,
        institution_id: &str,
        account_id: &str,
    ) -> Result<Option<BankIdentifier>, DomainError> {
        let Some(access_token) = provider_data.access_token.as_deref() else {
            // Unreachable during sync (the orchestrator resolves the token
            // first), but Ok(None) here would surface as a confusing
            // missing-identifier error downstream.
            return Err(DomainError::ProviderError {
                message: format!(
                    "Cannot resolve bank identifier for account {account_id} without an access token",
                ),
            });
        };

        let details = self
            .client
            .get_account_details(access_token, account_id)
            .await
            .map_err(|e| {
                warn!(account_id, error = %e, "Teller account details lookup failed");
                teller_to_domain(e)
            })?;

        // US accounts: the ABA routing number is the bank identifier value,
        // under the consent's scheme (aba). Identifiers feed downstream dedup,
        // so a depository account without one is a broken state — error
        // rather than degrade to None.
        if let Some(routing) = details.routing_numbers.ach {
            info!(account_id, "Resolved ABA routing number for Teller account");
            Ok(Some(BankIdentifier::new(scheme, routing)))
        } else {
            warn!(
                consent_id,
                institution_id, account_id, "Teller account has no ACH routing number",
            );
            Err(DomainError::BankIdentifierUnavailable {
                consent_id: consent_id.to_string(),
                institution_id: institution_id.to_string(),
                account_id: account_id.to_string(),
                reason: "no ACH routing number (enrollment missing the 'verify' product?)"
                    .to_string(),
            })
        }
    }
}

impl AccountIntegration for TellerIntegration {
    async fn list_accounts(&self, consent_token: &str) -> Result<Vec<Account>, DomainError> {
        let op = ProviderOpLabel {
            provider: "teller".to_string(),
            operation: "list_accounts".to_string(),
        };
        self.metrics
            .provider_api_calls_total
            .get_or_create(&op)
            .inc();
        let start = Instant::now();

        let result = self.client.list_accounts(consent_token).await;

        self.metrics
            .provider_api_latency_seconds
            .get_or_create(&op)
            .observe(start.elapsed().as_secs_f64());

        let accounts = result.map_err(|e| {
            warn!(error = %e, "Teller list accounts failed");
            teller_to_domain(e)
        })?;

        Ok(
            accounts_with_ach_routing(&self.client, consent_token, &accounts)
                .await?
                .iter()
                .map(map_account)
                .collect(),
        )
    }
}

/// Include an account iff `resolve_bank_identifier` would succeed for it:
/// identifiers feed downstream dedup, so accounts without one must not enter
/// a consent. The account type is only a free pre-filter (credit accounts
/// never have ACH routing) — depository accounts can still lack a routing
/// number, so each one is confirmed via its details. A failed details call
/// propagates rather than silently shrinking the list to zero.
///
/// Shared by `list_accounts` and the Connect callback so the stored
/// `available_account_ids` and the served account list always agree.
pub(crate) async fn accounts_with_ach_routing(
    client: &TellerClient,
    consent_token: &str,
    accounts: &[crate::client::TellerAccount],
) -> Result<Vec<crate::client::TellerAccount>, DomainError> {
    let mut included = Vec::with_capacity(accounts.len());
    for account in accounts {
        if account.account_type != "depository" {
            warn!(
                account_id = %account.id,
                account_type = %account.account_type,
                "Excluding Teller account without ACH routing support",
            );
            continue;
        }
        let details = client
            .get_account_details(consent_token, &account.id)
            .await
            .map_err(|e| {
                warn!(account_id = %account.id, error = %e, "Teller account details lookup failed");
                teller_to_domain(e)
            })?;
        if details.routing_numbers.ach.is_some() {
            included.push(account.clone());
        } else {
            warn!(
                account_id = %account.id,
                "Excluding Teller depository account without an ACH routing number",
            );
        }
    }
    Ok(included)
}

impl TransactionIntegration for TellerIntegration {
    type BatchInfo = TellerBatchInfo;
    type Summary = Cursor;

    async fn load_batch(
        &self,
        consent_id: &str,
        account_id: &str,
        consent_token: &str,
        options: LoadingOptions<Self::BatchInfo>,
    ) -> Result<DataBatch<TellerBatchInfo, Self::Summary>, DomainError> {
        // Consents carry a scheme-prefixed bank identifier.
        let bank_identifier = options
            .bank_identifier
            .as_ref()
            .map(bdp_core::integration::bank_identifier::BankIdentifier::to_wire_string)
            .unwrap_or_default();

        let TellerBatchInfo {
            current_cursor,
            start_date,
            from_id,
            currency,
            oldest_mutable_transaction_date,
            previous_sequence,
        } = options.batch_info;
        let end_timestamp = options.end_timestamp;

        // On resume, ensure the cursor is one this enclave issued, for this
        // consent+account, by the sync of an earlier day (RFC-0019 B3). The
        // batch state was read from it unauthenticated; nothing is fetched
        // before this check.
        if let After::Cursor(ref cursor) = current_cursor {
            let state = CursorState::decode(cursor, &self.cursor_keys)?;
            if !state.validate_scope(consent_id, account_id) {
                return Err(DomainError::InvalidCursor {
                    message: "Cursor does not match provided consent_id and account_id".to_string(),
                });
            }
            state.ensure_before(consent_id, options.worldwide_day)?;
        }

        // Resolve currency once per sync, then carry it across pages.
        let currency = match currency {
            Some(c) => c,
            None => {
                self.resolve_account_currency(consent_token, account_id)
                    .await?
            }
        };

        let op = ProviderOpLabel {
            provider: "teller".to_string(),
            operation: "load_batch".to_string(),
        };
        self.metrics
            .provider_api_calls_total
            .get_or_create(&op)
            .inc();
        let start = Instant::now();

        let page = self
            .client
            .list_transactions(
                consent_token,
                account_id,
                &TransactionQuery {
                    count: Some(PAGE_LIMIT),
                    from_id: from_id.clone(),
                },
            )
            .await;

        self.metrics
            .provider_api_latency_seconds
            .get_or_create(&op)
            .observe(start.elapsed().as_secs_f64());

        let page = page.map_err(|e| {
            warn!(consent_id, account_id, error = %e, "Teller list transactions failed");
            // A disconnected enrollment during sync requires reauthorization.
            if e.is_enrollment_disconnected() {
                DomainError::ReauthorizationRequired {
                    consent_id: consent_id.to_string(),
                }
            } else {
                teller_to_domain(e)
            }
        })?;

        let returned = u32::try_from(page.len()).unwrap_or(u32::MAX);

        // Teller returns newest-first. Map each transaction, then keep only
        // those inside the [start_date, end_timestamp] window.
        let mut transactions = Vec::new();
        let mut oldest_mutable_in_batch: Option<chrono::DateTime<chrono::Utc>> = None;
        let mut reached_start = false;
        let mut oldest_id_in_page: Option<String> = None;

        for tx in &page {
            oldest_id_in_page = Some(tx.id.clone());
            let domain_tx = match map_transaction(tx, &currency, &bank_identifier) {
                Ok(t) => t,
                Err(e) => {
                    warn!(consent_id, account_id, tx_id = %tx.id, error = %e, "Skipping unmappable Teller transaction");
                    continue;
                }
            };

            let date = domain_tx.settlement_date.unwrap_or(end_timestamp);
            if date > end_timestamp {
                // Newer than the requested window: the next day's sync,
                // whose window starts at this one's end, reads it (RFC-0019
                // B4).
                continue;
            }
            if date < start_date {
                reached_start = true; // older than the window — stop after this page
                continue;
            }

            if domain_tx.is_mutable {
                oldest_mutable_in_batch = Some(match oldest_mutable_in_batch {
                    Some(existing) => existing.min(date),
                    None => date,
                });
            }
            transactions.push(domain_tx);
        }

        // Continue paging only while Teller filled the page and we have not yet
        // walked past the window's lower bound.
        let has_more = returned == PAGE_LIMIT && !reached_start && oldest_id_in_page.is_some();

        info!(
            consent_id,
            account_id,
            returned,
            accepted = transactions.len(),
            has_more,
            "Teller transaction batch loaded",
        );

        let oldest_mutable_transaction =
            match (oldest_mutable_transaction_date, oldest_mutable_in_batch) {
                (Some(a), Some(b)) => Some(a.min(b)),
                (a, b) => a.or(b),
            };

        let state = if has_more {
            BatchLoadingState::HasMore(TellerBatchInfo {
                current_cursor,
                start_date,
                from_id: oldest_id_in_page,
                currency: Some(currency),
                oldest_mutable_transaction_date: oldest_mutable_transaction,
                previous_sequence,
            })
        } else {
            let cursor_state = CursorState::new_from_consent(
                consent_id,
                account_id,
                oldest_mutable_transaction,
                end_timestamp,
                previous_sequence + 1,
                cursor_day(options.worldwide_day)?,
            );
            self.metrics.provider_cursor_transitions_total.inc();
            BatchLoadingState::Finished(cursor_state.encode(&self.cursor_keys)?)
        };

        Ok(DataBatch {
            transactions,
            state,
        })
    }
}

/// A raw read's position in Teller's newest-first list.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TellerRawPage {
    /// The oldest transaction of the previous page; the next one starts
    /// after it.
    pub(crate) from_id: String,
    /// The account's currency, resolved on the first page.
    pub(crate) currency: String,
}

impl RawTransactionIntegration for TellerIntegration {
    type Page = TellerRawPage;

    /// Loads one page of the range (RFC-0021). Teller takes no dates: the
    /// list is walked newest-first, as a sync walks it, until a page reaches
    /// back past `start_timestamp`. Records newer than the range come along
    /// on the way; the caller's range filter drops them.
    async fn load_raw(
        &self,
        consent_id: &str,
        account_id: &str,
        consent_token: &str,
        options: RawLoadingOptions<TellerRawPage>,
    ) -> Result<RawBatch<TellerRawPage>, DomainError> {
        let bank_identifier = options
            .bank_identifier
            .as_ref()
            .map(bdp_core::integration::bank_identifier::BankIdentifier::to_wire_string)
            .unwrap_or_default();

        // Resolve the currency once per read, then carry it across pages.
        let (from_id, currency) = match options.page {
            Some(page) => (Some(page.from_id), page.currency),
            None => (
                None,
                self.resolve_account_currency(consent_token, account_id)
                    .await?,
            ),
        };

        let op = ProviderOpLabel {
            provider: "teller".to_string(),
            operation: "load_raw".to_string(),
        };
        self.metrics
            .provider_api_calls_total
            .get_or_create(&op)
            .inc();
        let start = Instant::now();

        let page = self
            .client
            .list_transactions(
                consent_token,
                account_id,
                &TransactionQuery {
                    count: Some(PAGE_LIMIT),
                    from_id,
                },
            )
            .await;

        self.metrics
            .provider_api_latency_seconds
            .get_or_create(&op)
            .observe(start.elapsed().as_secs_f64());

        let page = page.map_err(|e| {
            warn!(consent_id, account_id, error = %e, "Teller list transactions failed");
            if e.is_enrollment_disconnected() {
                DomainError::ReauthorizationRequired {
                    consent_id: consent_id.to_string(),
                }
            } else {
                teller_to_domain(e)
            }
        })?;

        let returned = u32::try_from(page.len()).unwrap_or(u32::MAX);
        let oldest_id_in_page = page.last().map(|tx| tx.id.clone());

        let mut records = Vec::with_capacity(page.len());
        let mut reached_start = false;
        for tx in &page {
            let record = match map_raw_transaction(tx, &currency, &bank_identifier) {
                Ok(record) => record,
                Err(e) => {
                    warn!(consent_id, account_id, tx_id = %tx.id, error = %e, "Skipping unmappable Teller transaction");
                    continue;
                }
            };
            // Teller's single `date` is both dates of the record.
            if record
                .transaction
                .settlement_date
                .is_some_and(|date| date < options.start_timestamp)
            {
                reached_start = true; // older than the range: stop after this page
                continue;
            }
            records.push(record);
        }

        // Continue only while Teller filled the page and the walk has not
        // passed the lower bound of the range.
        let next = match oldest_id_in_page {
            Some(from_id) if returned == PAGE_LIMIT && !reached_start => {
                Some(TellerRawPage { from_id, currency })
            }
            _ => None,
        };

        info!(
            consent_id,
            account_id,
            returned,
            kept = records.len(),
            has_more = next.is_some(),
            "Teller raw transaction page loaded",
        );

        Ok(RawBatch { records, next })
    }
}

/// Map a [`TellerError`] to a [`DomainError`].
pub(crate) fn teller_to_domain(err: TellerError) -> DomainError {
    match err {
        TellerError::Api {
            http_status,
            code,
            message,
        } => DomainError::ProviderError {
            message: format!("Teller {code} (HTTP {http_status}): {message}"),
        },
        TellerError::Transport(e) => DomainError::ProviderError {
            message: format!("Teller transport error: {e}"),
        },
        TellerError::Deserialization(m) => DomainError::Internal {
            message: format!("Teller deserialization error: {m}"),
        },
        TellerError::RateLimited => DomainError::ProviderError {
            message: "Teller API rate limited".to_string(),
        },
        TellerError::InvalidAccountId(id) => DomainError::InvalidRequest {
            message: format!("Invalid Teller account id: {id:?}"),
        },
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn teller_api_error_maps_to_provider_error() {
        let err = TellerError::Api {
            http_status: 400,
            code: "bad".to_string(),
            message: "nope".to_string(),
        };
        assert!(matches!(
            teller_to_domain(err),
            DomainError::ProviderError { .. }
        ));
    }

    #[test]
    fn teller_deserialization_maps_to_internal() {
        let err = TellerError::Deserialization("boom".to_string());
        assert!(matches!(
            teller_to_domain(err),
            DomainError::Internal { .. }
        ));
    }

    // ── wiremock-backed trait tests ──────────────────────────────────────────

    use bdp_core::integration::BatchInfo;
    use chrono::{DateTime, Utc};
    use wiremock::matchers::{basic_auth, method, path};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    fn make_integration(base_url: &str) -> TellerIntegration {
        TellerIntegration::new(
            Arc::new(TellerClient::new_without_cert(base_url)),
            "https://connect.example.com".to_string(),
            1800,
            Arc::new(Metrics::new()),
            BankIdentifierScheme::Aba,
            test_cursor_keys(),
        )
    }

    fn test_cursor_keys() -> CursorKeys {
        CursorKeys::installed([0x5C; 32])
    }

    fn token_data(token: &str) -> TellerProviderData {
        TellerProviderData {
            access_token: Some(token.to_string()),
            enrollment_id: Some("enr_1".to_string()),
            user_id: None,
            institution_id: "chase".to_string(),
            available_account_ids: vec!["acc_1".to_string()],
            consent_id: Some("c-1".to_string()),
            nonce: Some("nonce-1".to_string()),
        }
    }

    fn no_token_data() -> TellerProviderData {
        TellerProviderData {
            access_token: None,
            enrollment_id: None,
            user_id: None,
            institution_id: "chase".to_string(),
            available_account_ids: vec![],
            consent_id: Some("c-1".to_string()),
            nonce: Some("nonce-1".to_string()),
        }
    }

    /// Mount a `GET /accounts/{id}/details` stub with the given ACH routing.
    async fn mock_account_details(server: &MockServer, account_id: &str, ach: Option<&str>) {
        Mock::given(method("GET"))
            .and(path(format!("/accounts/{account_id}/details")))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "account_id": account_id,
                "routing_numbers": { "ach": ach, "wire": null }
            })))
            .mount(server)
            .await;
    }

    fn accounts_json() -> serde_json::Value {
        serde_json::json!([{
            "id": "acc_1",
            "enrollment_id": "enr_1",
            "name": "Checking",
            "type": "depository",
            "currency": "USD",
            "institution": { "id": "chase", "name": "Chase" }
        }])
    }

    fn disconnected_json() -> serde_json::Value {
        serde_json::json!({
            "error": {
                "code": "enrollment.disconnected.credentials_invalid",
                "message": "reconnect required"
            }
        })
    }

    fn loading_options(
        start: DateTime<Utc>,
        end: DateTime<Utc>,
    ) -> LoadingOptions<TellerBatchInfo> {
        LoadingOptions {
            batch_info: TellerBatchInfo::try_from_after(After::StartDate(start)).unwrap(),
            end_timestamp: end,
            worldwide_day: bdp_core::integration::worldwide_day::utc_day_ending_at(end),
            settlement_currency: bdp_core::integration::types::Currency::UsDollar,
            processing_version: ProcessingVersion::current(),
            bank_identifier: None,
            referrer: None,
        }
    }

    fn epoch() -> DateTime<Utc> {
        DateTime::from_timestamp(0, 0).unwrap()
    }

    #[tokio::test]
    async fn initialize_returns_connect_url_and_provider_data() {
        let integ = make_integration("https://api.example.com");
        let (res, data) = integ
            .initialize("chase", "US", "inst-1", "https://app/redir", "en")
            .await
            .unwrap();
        assert!(res
            .authorization_url
            .starts_with("https://connect.example.com/connect?consent_id="));
        assert_eq!(res.bank_identifier_scheme, Some(BankIdentifierScheme::Aba));
        assert!(res.features.is_empty());
        // A self-imposed expiry is set (Teller provides none), ~30 min out.
        assert!(res.authorization_url_expires_at.is_some());
        // The caller-supplied institution id is stored verbatim.
        assert_eq!(data.institution_id, "chase");
        assert!(data.access_token.is_none());
    }

    /// Any institution id is accepted at init — the value is trusted, not
    /// validated against configuration.
    #[tokio::test]
    async fn initialize_accepts_any_institution_id() {
        let integ = make_integration("https://api.example.com");
        let (_, data) = integ
            .initialize(
                "some-unknown-institution",
                "US",
                "inst-1",
                "https://app",
                "en",
            )
            .await
            .unwrap();
        assert_eq!(data.institution_id, "some-unknown-institution");
    }

    #[tokio::test]
    async fn list_accounts_maps_domain_accounts() {
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/accounts"))
            .and(basic_auth("tok", ""))
            .respond_with(ResponseTemplate::new(200).set_body_json(accounts_json()))
            .mount(&server)
            .await;
        mock_account_details(&server, "acc_1", Some("021000021")).await;
        let integ = make_integration(&server.uri());
        let accounts = integ.list_accounts("tok").await.unwrap();
        assert_eq!(accounts.len(), 1);
        assert_eq!(accounts[0].id, "acc_1");
        assert_eq!(accounts[0].mask, None);
    }

    #[tokio::test]
    async fn list_accounts_error_maps_to_provider_error() {
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/accounts"))
            .respond_with(ResponseTemplate::new(500).set_body_json(serde_json::json!({
                "error": { "code": "server_error", "message": "boom" }
            })))
            .mount(&server)
            .await;
        let integ = make_integration(&server.uri());
        assert!(matches!(
            integ.list_accounts("tok").await,
            Err(DomainError::ProviderError { .. })
        ));
    }

    #[tokio::test]
    async fn refresh_without_token_is_awaiting_authorization() {
        let integ = make_integration("https://api.example.com");
        let res = integ
            .refresh_consent_status(&no_token_data())
            .await
            .unwrap();
        assert_eq!(res.status, ConsentRecordStatus::AwaitingAuthorization);
    }

    #[tokio::test]
    async fn refresh_with_active_enrollment_is_authorized() {
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/accounts"))
            .respond_with(ResponseTemplate::new(200).set_body_json(accounts_json()))
            .mount(&server)
            .await;
        let integ = make_integration(&server.uri());
        let res = integ
            .refresh_consent_status(&token_data("tok"))
            .await
            .unwrap();
        assert_eq!(res.status, ConsentRecordStatus::Authorized);
    }

    #[tokio::test]
    async fn refresh_with_disconnected_enrollment_requires_reauth() {
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/accounts"))
            .respond_with(ResponseTemplate::new(404).set_body_json(disconnected_json()))
            .mount(&server)
            .await;
        let integ = make_integration(&server.uri());
        let res = integ
            .refresh_consent_status(&token_data("tok"))
            .await
            .unwrap();
        assert_eq!(res.status, ConsentRecordStatus::ReauthorizationRequired);
    }

    #[tokio::test]
    async fn revoke_calls_delete_enrollment() {
        let server = MockServer::start().await;
        Mock::given(method("DELETE"))
            .and(path("/accounts"))
            .and(basic_auth("tok", ""))
            .respond_with(ResponseTemplate::new(204))
            .expect(1)
            .mount(&server)
            .await;
        let integ = make_integration(&server.uri());
        integ.revoke(&token_data("tok")).await.unwrap();
    }

    #[tokio::test]
    async fn revoke_without_token_is_noop() {
        let integ = make_integration("https://api.example.com");
        integ.revoke(&no_token_data()).await.unwrap();
    }

    #[tokio::test]
    async fn recover_reissues_connect_url() {
        let integ = make_integration("https://api.example.com");
        let (res, _) = integ.recover(&token_data("tok"), "en").await.unwrap();
        assert_eq!(res.consent_id, "c-1");
        assert!(res.authorization_url.contains("/connect?consent_id=c-1"));
    }

    #[tokio::test]
    async fn resolve_bank_identifier_returns_ach_routing() {
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/accounts/acc_1/details"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "account_id": "acc_1",
                "routing_numbers": { "ach": "021000021", "wire": null }
            })))
            .mount(&server)
            .await;
        let integ = make_integration(&server.uri());
        let bid = integ
            .resolve_bank_identifier(
                &token_data("tok"),
                BankIdentifierScheme::Aba,
                "consent-1",
                "my-bank",
                "acc_1",
            )
            .await
            .unwrap();
        assert_eq!(
            bid,
            Some(BankIdentifier::new(
                BankIdentifierScheme::Aba,
                "021000021".to_string()
            ))
        );
    }

    /// A depository account without a routing number is a broken state
    /// (typically an enrollment missing the `verify` product) — error, not
    /// None, since identifiers feed downstream dedup.
    #[tokio::test]
    async fn resolve_bank_identifier_errors_when_routing_missing() {
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/accounts/acc_1/details"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "account_id": "acc_1",
                "routing_numbers": { "ach": null, "wire": null }
            })))
            .mount(&server)
            .await;
        let integ = make_integration(&server.uri());
        assert!(matches!(
            integ
                .resolve_bank_identifier(
                    &token_data("tok"),
                    BankIdentifierScheme::Aba,
                    "consent-1",
                    "my-bank",
                    "acc_1"
                )
                .await,
            Err(DomainError::BankIdentifierUnavailable { .. }),
        ));
    }

    #[tokio::test]
    async fn resolve_bank_identifier_errors_without_token() {
        let integ = make_integration("https://api.example.com");
        assert!(matches!(
            integ
                .resolve_bank_identifier(
                    &no_token_data(),
                    BankIdentifierScheme::Aba,
                    "consent-1",
                    "my-bank",
                    "acc_1"
                )
                .await,
            Err(DomainError::ProviderError { .. }),
        ));
    }

    /// Credit accounts can never resolve an ACH routing number, so they must
    /// not enter a consent.
    #[tokio::test]
    async fn list_accounts_filters_non_depository_accounts() {
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/accounts"))
            .and(basic_auth("tok", ""))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!([
                {
                    "id": "acc_1",
                    "enrollment_id": "enr_1",
                    "name": "Checking",
                    "type": "depository",
                    "currency": "USD",
                    "institution": { "id": "chase", "name": "Chase" }
                },
                {
                    "id": "acc_2",
                    "enrollment_id": "enr_1",
                    "name": "Credit Card",
                    "type": "credit",
                    "currency": "USD",
                    "institution": { "id": "chase", "name": "Chase" }
                }
            ])))
            .mount(&server)
            .await;
        mock_account_details(&server, "acc_1", Some("021000021")).await;
        let integ = make_integration(&server.uri());
        let accounts = integ.list_accounts("tok").await.unwrap();
        assert_eq!(accounts.len(), 1);
        assert_eq!(accounts[0].id, "acc_1");
    }

    /// Depository accounts can also lack a routing number (observed in the
    /// Teller sandbox) — the details check must exclude them.
    #[tokio::test]
    async fn list_accounts_filters_depository_accounts_without_routing() {
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/accounts"))
            .and(basic_auth("tok", ""))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!([
                {
                    "id": "acc_1",
                    "enrollment_id": "enr_1",
                    "name": "Checking",
                    "type": "depository",
                    "currency": "USD",
                    "institution": { "id": "chase", "name": "Chase" }
                },
                {
                    "id": "acc_2",
                    "enrollment_id": "enr_1",
                    "name": "Savings without routing",
                    "type": "depository",
                    "currency": "USD",
                    "institution": { "id": "chase", "name": "Chase" }
                }
            ])))
            .mount(&server)
            .await;
        mock_account_details(&server, "acc_1", Some("021000021")).await;
        mock_account_details(&server, "acc_2", None).await;
        let integ = make_integration(&server.uri());
        let accounts = integ.list_accounts("tok").await.unwrap();
        assert_eq!(accounts.len(), 1);
        assert_eq!(accounts[0].id, "acc_1");
    }

    /// A failed details call must propagate — silently filtering on API
    /// failure could shrink the account list to zero with no signal.
    #[tokio::test]
    async fn list_accounts_propagates_details_error() {
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/accounts"))
            .and(basic_auth("tok", ""))
            .respond_with(ResponseTemplate::new(200).set_body_json(accounts_json()))
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .and(path("/accounts/acc_1/details"))
            .respond_with(ResponseTemplate::new(500).set_body_json(serde_json::json!({
                "error": { "code": "server_error", "message": "boom" }
            })))
            .mount(&server)
            .await;
        let integ = make_integration(&server.uri());
        assert!(matches!(
            integ.list_accounts("tok").await,
            Err(DomainError::ProviderError { .. }),
        ));
    }

    #[tokio::test]
    async fn load_batch_returns_windowed_transactions_and_finishes() {
        let server = MockServer::start().await;
        // Currency resolution (first page).
        Mock::given(method("GET"))
            .and(path("/accounts"))
            .respond_with(ResponseTemplate::new(200).set_body_json(accounts_json()))
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .and(path("/accounts/acc_1/transactions"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!([
                {"id":"txn_1","account_id":"acc_1","amount":"-10.00","date":"2026-01-15","description":"A","status":"posted"},
                {"id":"txn_2","account_id":"acc_1","amount":"20.00","date":"2026-01-10","description":"B","status":"posted"}
            ])))
            .mount(&server)
            .await;
        let integ = make_integration(&server.uri());
        let batch = integ
            .load_batch("c-1", "acc_1", "tok", loading_options(epoch(), Utc::now()))
            .await
            .unwrap();
        assert_eq!(batch.transactions.len(), 2);
        assert!(matches!(batch.state, BatchLoadingState::Finished(_)));
    }

    #[tokio::test]
    async fn load_batch_excludes_transactions_before_start_date() {
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/accounts"))
            .respond_with(ResponseTemplate::new(200).set_body_json(accounts_json()))
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .and(path("/accounts/acc_1/transactions"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!([
                {"id":"new","account_id":"acc_1","amount":"-1.00","date":"2026-02-01","description":"keep","status":"posted"},
                {"id":"old","account_id":"acc_1","amount":"-2.00","date":"2025-01-01","description":"drop","status":"posted"}
            ])))
            .mount(&server)
            .await;
        let integ = make_integration(&server.uri());
        let start = DateTime::from_timestamp(1_767_225_600, 0).unwrap(); // 2026-01-01
        let batch = integ
            .load_batch("c-1", "acc_1", "tok", loading_options(start, Utc::now()))
            .await
            .unwrap();
        // Only the 2026-02-01 transaction falls within [start, now].
        assert_eq!(batch.transactions.len(), 1);
        assert_eq!(batch.transactions[0].id, "new");
    }

    fn raw_options(
        start: DateTime<Utc>,
        end: DateTime<Utc>,
        page: Option<TellerRawPage>,
    ) -> RawLoadingOptions<TellerRawPage> {
        RawLoadingOptions {
            start_timestamp: start,
            end_timestamp: end,
            processing_version: ProcessingVersion::current(),
            bank_identifier: Some(bdp_core::integration::bank_identifier::BankIdentifier::new(
                BankIdentifierScheme::Aba,
                "021000021".to_string(),
            )),
            page,
        }
    }

    /// RFC-0021: a raw page keeps inflows and outflows with their direction,
    /// stops at the first record older than the range, and issues no cursor.
    #[tokio::test]
    async fn load_raw_returns_both_directions_and_stops_at_the_start() {
        use bdp_core::integration::Direction;

        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/accounts"))
            .respond_with(ResponseTemplate::new(200).set_body_json(accounts_json()))
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .and(path("/accounts/acc_1/transactions"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!([
                {"id":"out","account_id":"acc_1","amount":"-10.00","date":"2026-02-01","description":"A","status":"posted"},
                {"id":"in","account_id":"acc_1","amount":"20.00","date":"2026-01-20","description":"B","status":"pending"},
                {"id":"old","account_id":"acc_1","amount":"-2.00","date":"2025-01-01","description":"C","status":"posted"}
            ])))
            .mount(&server)
            .await;
        let integ = make_integration(&server.uri());
        let start = DateTime::from_timestamp(1_767_225_600, 0).unwrap(); // 2026-01-01
        let batch = integ
            .load_raw("c-1", "acc_1", "tok", raw_options(start, Utc::now(), None))
            .await
            .unwrap();

        let got: Vec<(&str, Direction)> = batch
            .records
            .iter()
            .map(|r| (r.transaction.id.as_str(), r.direction))
            .collect();
        assert_eq!(
            got,
            [("out", Direction::Outflow), ("in", Direction::Inflow)]
        );
        assert_eq!(
            batch.records[0].transaction.bank_identifier,
            "aba:021000021"
        );
        assert!(batch.next.is_none());
    }

    /// A full page that has not reached the start of the range is followed
    /// from its oldest record, with the currency carried along.
    #[tokio::test]
    async fn load_raw_follows_a_full_page_from_its_oldest_record() {
        use wiremock::matchers::query_param;

        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/accounts"))
            .respond_with(ResponseTemplate::new(200).set_body_json(accounts_json()))
            .expect(1)
            .mount(&server)
            .await;
        let full: Vec<serde_json::Value> = (0..PAGE_LIMIT)
            .map(|i| {
                serde_json::json!({
                    "id": format!("txn_{i}"), "account_id": "acc_1", "amount": "-1.00",
                    "date": "2026-02-01", "description": "A", "status": "posted"
                })
            })
            .collect();
        Mock::given(method("GET"))
            .and(path("/accounts/acc_1/transactions"))
            .and(query_param("from_id", format!("txn_{}", PAGE_LIMIT - 1)))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!([
                {"id":"last","account_id":"acc_1","amount":"-1.00","date":"2026-01-15","description":"A","status":"posted"}
            ])))
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .and(path("/accounts/acc_1/transactions"))
            .respond_with(ResponseTemplate::new(200).set_body_json(full))
            .mount(&server)
            .await;
        let integ = make_integration(&server.uri());
        let start = DateTime::from_timestamp(1_767_225_600, 0).unwrap(); // 2026-01-01

        let first = integ
            .load_raw("c-1", "acc_1", "tok", raw_options(start, Utc::now(), None))
            .await
            .unwrap();
        assert_eq!(first.records.len(), PAGE_LIMIT as usize);
        let next = first.next.expect("a full page has a successor");
        assert_eq!(next.currency, "USD");

        let second = integ
            .load_raw(
                "c-1",
                "acc_1",
                "tok",
                raw_options(start, Utc::now(), Some(next)),
            )
            .await
            .unwrap();
        assert_eq!(second.records.len(), 1);
        assert_eq!(second.records[0].transaction.id, "last");
        assert!(second.next.is_none());
    }

    #[tokio::test]
    async fn load_raw_maps_disconnected_to_reauth() {
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/accounts"))
            .respond_with(ResponseTemplate::new(200).set_body_json(accounts_json()))
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .and(path("/accounts/acc_1/transactions"))
            .respond_with(ResponseTemplate::new(404).set_body_json(disconnected_json()))
            .mount(&server)
            .await;
        let integ = make_integration(&server.uri());
        let err = integ
            .load_raw(
                "c-1",
                "acc_1",
                "tok",
                raw_options(epoch(), Utc::now(), None),
            )
            .await
            .unwrap_err();
        assert!(matches!(err, DomainError::ReauthorizationRequired { .. }));
    }

    #[tokio::test]
    async fn load_batch_maps_disconnected_to_reauth() {
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/accounts"))
            .respond_with(ResponseTemplate::new(200).set_body_json(accounts_json()))
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .and(path("/accounts/acc_1/transactions"))
            .respond_with(ResponseTemplate::new(404).set_body_json(disconnected_json()))
            .mount(&server)
            .await;
        let integ = make_integration(&server.uri());
        let err = integ
            .load_batch("c-1", "acc_1", "tok", loading_options(epoch(), Utc::now()))
            .await
            .unwrap_err();
        assert!(matches!(err, DomainError::ReauthorizationRequired { .. }));
    }

    #[tokio::test]
    async fn load_batch_rejects_cursor_from_other_scope() {
        // A cursor minted for a different account must be rejected before any
        // HTTP call, so no mock server is needed.
        let integ = make_integration("https://api.example.com");
        let foreign =
            CursorState::new_from_consent("c-1", "other-acc", None, Utc::now(), 1, 20_260_909)
                .encode(&test_cursor_keys())
                .unwrap();
        let opts = LoadingOptions {
            batch_info: TellerBatchInfo::try_from_after(After::Cursor(foreign)).unwrap(),
            end_timestamp: Utc::now(),
            worldwide_day: bdp_core::integration::worldwide_day::utc_day_ending_at(Utc::now()),
            settlement_currency: bdp_core::integration::types::Currency::UsDollar,
            processing_version: ProcessingVersion::current(),
            bank_identifier: None,
            referrer: None,
        };
        let err = integ
            .load_batch("c-1", "acc_1", "tok", opts)
            .await
            .unwrap_err();
        assert!(matches!(err, DomainError::InvalidCursor { .. }));
    }

    /// RFC-0019 B3: a cursor this enclave issued for day D refuses D and
    /// every earlier day, before any HTTP call; one tagged under another key
    /// is refused outright.
    #[tokio::test]
    async fn load_batch_refuses_a_day_at_or_before_the_cursors() {
        let integ = make_integration("https://api.example.com");
        let end = DateTime::from_timestamp(1_789_084_800, 0).unwrap(); // 2026-09-11T00:00Z
        let cursor = CursorState::new_from_consent("c-1", "acc_1", None, end, 1, 20_260_910)
            .encode(&test_cursor_keys())
            .unwrap();
        for day in [20_260_910, 20_260_909] {
            let opts = LoadingOptions {
                batch_info: TellerBatchInfo::try_from_after(After::Cursor(cursor.clone())).unwrap(),
                end_timestamp: end,
                worldwide_day: day,
                settlement_currency: bdp_core::integration::types::Currency::UsDollar,
                processing_version: ProcessingVersion::current(),
                bank_identifier: None,
                referrer: None,
            };
            let err = integ
                .load_batch("c-1", "acc_1", "tok", opts)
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
                "{day}: {err}"
            );
        }

        let forged = CursorState::new_from_consent("c-1", "acc_1", None, end, 1, 20_260_901)
            .encode(&CursorKeys::installed([0x00; 32]))
            .unwrap();
        let opts = LoadingOptions {
            batch_info: TellerBatchInfo::try_from_after(After::Cursor(forged)).unwrap(),
            end_timestamp: end,
            worldwide_day: 20_260_911,
            settlement_currency: bdp_core::integration::types::Currency::UsDollar,
            processing_version: ProcessingVersion::current(),
            bank_identifier: None,
            referrer: None,
        };
        let err = integ
            .load_batch("c-1", "acc_1", "tok", opts)
            .await
            .unwrap_err();
        assert!(matches!(err, DomainError::InvalidCursor { .. }), "{err}");
    }

    #[test]
    fn provider_data_debug_redacts_access_token() {
        let dbg = format!("{:?}", token_data("super-secret-token"));
        assert!(dbg.contains("[REDACTED]"));
        assert!(!dbg.contains("super-secret-token"));
    }
}
