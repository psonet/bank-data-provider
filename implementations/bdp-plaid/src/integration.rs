//! Plaid provider integration implementing consent, account, and
//! transaction sync traits.
//!
//! `PlaidIntegration` is a **Path B (Native Sync) provider** per
//! RFC-0002: it implements [`TransactionSyncIntegration`] directly,
//! producing `TransactionChange` items from Plaid's `/transactions/sync`
//! endpoint. This bypasses `TransactionSyncAdapter` and eliminates the
//! need for `SnapshotStore`.

use std::collections::{HashMap, HashSet};
use std::sync::{Arc, LazyLock};
use std::time::Instant;

use chrono::{DateTime, NaiveDate, Utc};
use sha2::{Digest, Sha256};
use tracing::{debug, info, warn};

use bdp_metrics::{Metrics, ProviderErrorLabel, ProviderOpLabel, ProviderReasonLabel};

use bdp_integration::account::Account;
use bdp_integration::bank_identifier::BankIdentifierScheme;
use bdp_integration::consent::{
    ConsentErrorCode, ConsentExtendResult, ConsentFeature, ConsentInitResult, ConsentRecordStatus,
    ConsentRecoverResult, ConsentRefreshResult,
};
use bdp_integration::error::DomainError;
use bdp_integration::processing_version::ProcessingVersion;
use bdp_integration::transaction::{
    After, Cursor, Transaction, TransactionChange, TransactionStatus,
};
use bdp_integration::types::Money;
use bdp_integration::{
    AccountIntegration, BatchInfo, BatchLoadingState, ChangeBatch, ConsentIntegration,
    LoadingOptions, TransactionSyncIntegration,
};

use crate::client::{CreateLinkTokenRequest, PlaidClient, PlaidError, PlaidTransaction};
use crate::config::{InstitutionMappingEntry, PlaidConfig};
use crate::cursor::{compute_scope_hash, PlaidCursorState};

/// Maximum number of transactions to fetch per sync page.
const SYNC_PAGE_COUNT: i32 = 100;

// ── Provider data ─────────────────────────────────────────────────────

/// Plaid-specific data stored alongside each consent record.
///
/// Persisted via the consent store and used across the consent lifecycle.
/// Sensitive fields (`access_token`, `link_token`) are redacted in the
/// `Debug` implementation to prevent credential leakage in logs.
#[derive(Clone, serde::Serialize, serde::Deserialize)]
pub struct PlaidProviderData {
    /// Permanent access token obtained after public_token exchange.
    pub access_token: Option<String>,
    /// Plaid Item ID associated with this consent.
    pub item_id: Option<String>,
    /// The link_token created during initialization. Stored so the
    /// callback handler can call `/link/token/get` to retrieve the
    /// public_token after the user completes Hosted Link.
    /// Cleared after successful exchange (data minimization).
    pub link_token: Option<String>,
    /// Maps to `installation_id` — used as Plaid's `client_user_id`.
    pub client_user_id: String,
    /// Plaid institution ID selected by the user (populated after callback).
    pub institution_id: Option<String>,
    /// Account IDs available on this Item (populated after callback).
    pub available_account_ids: Vec<String>,
    /// BIC resolved from the institution_mapping config. Set during
    /// initialize() and validated/updated during callback processing.
    pub bic: Option<String>,
    /// The consent_id for this record, stored so the Plaid callback URL
    /// can include it as a path segment. This enables safe concurrent
    /// consent flows — each callback targets a specific consent.
    #[serde(default)]
    pub consent_id: Option<String>,
    /// Updated reconfirmation deadline from the last extend call.
    /// For Plaid this is always `None` — Plaid does not provide
    /// reconfirmation deadlines. Kept for parity with Yapily's
    /// provider data structure.
    #[serde(default)]
    pub reconfirm_by: Option<DateTime<Utc>>,
    /// Timestamp of the last PSU reconfirmation. Set when the user
    /// completes reauthorization via the extension/recovery callback.
    /// Stored for PSD2 RTS Article 10 audit trail purposes.
    #[serde(default)]
    pub last_confirmed_at: Option<DateTime<Utc>>,
}

impl std::fmt::Debug for PlaidProviderData {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PlaidProviderData")
            .field(
                "access_token",
                &self.access_token.as_ref().map(|_| "[REDACTED]"),
            )
            .field("item_id", &self.item_id)
            .field(
                "link_token",
                &self.link_token.as_ref().map(|_| "[REDACTED]"),
            )
            .field("client_user_id", &self.client_user_id)
            .field("institution_id", &self.institution_id)
            .field("available_account_ids", &self.available_account_ids)
            .field("bic", &self.bic)
            .field("consent_id", &self.consent_id)
            .field("reconfirm_by", &self.reconfirm_by)
            .field("last_confirmed_at", &self.last_confirmed_at)
            .finish()
    }
}

// ── Batch info ────────────────────────────────────────────────────────

/// Pagination state for Plaid transaction sync.
///
/// Carries the Plaid sync cursor and a scope hash for validation across
/// pages. The scope hash binds the cursor to a specific consent/account
/// pair without storing the full identifiers.
#[derive(Debug, Clone)]
pub struct PlaidBatchInfo {
    /// The Plaid `/transactions/sync` cursor. `None` for initial sync.
    pub(crate) plaid_cursor: Option<String>,
    /// Hash of `consent_id || "|" || account_id`. Zero for initial sync.
    pub(crate) scope_hash: u64,
}

impl BatchInfo for PlaidBatchInfo {
    fn try_from_after(after: After) -> Result<Self, DomainError> {
        match after {
            After::Cursor(cursor) => {
                let state = PlaidCursorState::decode(&cursor)?;
                Ok(PlaidBatchInfo {
                    plaid_cursor: Some(state.plaid_cursor),
                    scope_hash: state.scope_hash,
                })
            }
            After::StartDate(_) => Ok(PlaidBatchInfo {
                plaid_cursor: None,
                scope_hash: 0,
            }),
        }
    }
}

// ── Institution mapping ───────────────────────────────────────────────

/// Maps BIC codes to Plaid institution IDs.
///
/// Same pattern as Yapily's `InstitutionMapping`.
pub struct InstitutionMapping {
    bic_to_entry: HashMap<String, InstitutionMappingEntry>,
    institution_id_to_bic: HashMap<String, String>,
}

impl InstitutionMapping {
    /// Create a new mapping from the configuration.
    pub fn new(entries: HashMap<String, InstitutionMappingEntry>) -> Self {
        let institution_id_to_bic: HashMap<String, String> = entries
            .iter()
            .map(|(bic, entry)| (entry.institution_id.clone(), bic.clone()))
            .collect();

        Self {
            bic_to_entry: entries,
            institution_id_to_bic,
        }
    }

    /// Look up the Plaid institution_id for a BIC.
    pub fn get_institution_id(&self, bic: &str) -> Option<&str> {
        self.bic_to_entry
            .get(bic)
            .map(|e| e.institution_id.as_str())
    }

    /// Reverse lookup: find the BIC for a Plaid institution_id.
    pub fn get_bic(&self, institution_id: &str) -> Option<&str> {
        self.institution_id_to_bic
            .get(institution_id)
            .map(String::as_str)
    }

    /// Check if a BIC is mapped.
    pub fn contains_bic(&self, bic: &str) -> bool {
        self.bic_to_entry.contains_key(bic)
    }
}

// ── PlaidIntegration ──────────────────────────────────────────────────

/// Plaid provider integration (Path B — Native Sync).
///
/// Implements:
/// - [`ConsentIntegration`] — Plaid Hosted Link consent flow
/// - [`AccountIntegration`] — Plaid `/accounts/get`
/// - [`TransactionSyncIntegration`] — Plaid `/transactions/sync` (Path B)
pub struct PlaidIntegration {
    client: Arc<PlaidClient>,
    config: PlaidConfig,
    institution_mapping: Arc<InstitutionMapping>,
    metrics: Arc<Metrics>,
}

impl PlaidIntegration {
    /// Create a new Plaid integration.
    pub fn new(
        client: Arc<PlaidClient>,
        config: PlaidConfig,
        institution_mapping: Arc<InstitutionMapping>,
        metrics: Arc<Metrics>,
    ) -> Self {
        Self {
            client,
            config,
            institution_mapping,
            metrics,
        }
    }
}

// ── ConsentIntegration ────────────────────────────────────────────────

impl ConsentIntegration for PlaidIntegration {
    type ProviderData = PlaidProviderData;

    fn initialize(
        &self,
        bank_id: &str,
        installation_id: &str,
        redirect_url: &str,
        locale: &str,
    ) -> impl std::future::Future<Output = Result<(ConsentInitResult, PlaidProviderData), DomainError>>
           + Send {
        let client = Arc::clone(&self.client);
        let config = self.config.clone();
        let institution_mapping = Arc::clone(&self.institution_mapping);
        let bank_id = bank_id.to_string();
        let installation_id = installation_id.to_string();
        // redirect_url not used: Plaid Hosted Link uses callback_url from config
        let _ = redirect_url;
        let locale = locale.to_string();

        async move {
            // Validate that the BIC is known when an institution mapping is
            // configured.  We no longer send institution_id to Plaid (it is a
            // legacy field incompatible with Hosted Link), but we still use the
            // mapping to verify the BIC and later reverse-map in the callback.
            if !institution_mapping.bic_to_entry.is_empty()
                && !institution_mapping.contains_bic(&bank_id)
            {
                return Err(DomainError::BankNotSupported {
                    bank_id: bank_id.clone(),
                });
            }

            let language = if locale.is_empty() {
                &config.language
            } else {
                &locale
            };

            // Generate consent_id upfront so it can be embedded in the
            // callback URL, ensuring Plaid redirects to a per-consent
            // endpoint that the server can route unambiguously.
            let consent_id = uuid::Uuid::new_v4().to_string();
            let callback_url = format!(
                "{}/{}",
                config.callback_url.trim_end_matches('/'),
                consent_id,
            );

            let response = client
                .create_link_token(&CreateLinkTokenRequest {
                    client_user_id: &installation_id,
                    products: &["transactions"],
                    country_codes: &[&config.country_code],
                    language,
                    webhook_url: config.webhook_url.as_deref(),
                    completion_redirect_uri: Some(&callback_url),
                    access_token: None,
                })
                .await
                .map_err(plaid_to_domain)?;

            let authorization_url =
                response
                    .hosted_link_url
                    .ok_or_else(|| DomainError::Internal {
                        message: "Plaid did not return hosted_link_url; Hosted Link is not enabled"
                            .to_string(),
                    })?;

            // Bank identifier scheme is determined by deployment region.
            // The value may or may not be available at init time:
            // - EU (Bic): value from config mapping key (bank_id is the BIC).
            // - US (Aba): value resolved later from Plaid's auth response
            //   (numbers.ach[].routing). May remain None if Plaid doesn't return it.
            let bank_identifier_scheme = Some(config.bank_identifier_scheme);
            let bic = if institution_mapping.contains_bic(&bank_id) {
                Some(bank_id.clone())
            } else {
                None
            };

            let provider_data = PlaidProviderData {
                access_token: None,
                item_id: None,
                link_token: Some(response.link_token),
                client_user_id: installation_id,
                institution_id: None,
                available_account_ids: Vec::new(),
                bic,
                consent_id: Some(consent_id.clone()),
                reconfirm_by: None,
                last_confirmed_at: None,
            };

            // Determine consent features based on region.
            // Only US region supports consent extension (via reauthorization).
            // Other regions do not support the Extension feature.
            let mut features = Vec::new();
            if config.country_code == "US" {
                features.push(ConsentFeature::Extension);
                debug!(
                    bank_id = %bank_id,
                    "US region: Extension feature enabled for this consent",
                );
            }

            info!(
                %consent_id,
                bank_id = %bank_id,
                "Plaid consent initialized via Hosted Link",
            );

            Ok((
                ConsentInitResult {
                    consent_id,
                    authorization_url,
                    authorization_url_expires_at: Some(response.expiration),
                    features,
                    provider_ref: None, // Plaid's item_id is set during callback
                    processing_version: ProcessingVersion::current(),
                    bank_identifier_scheme,
                },
                provider_data,
            ))
        }
    }

    fn refresh_consent_status(
        &self,
        provider_data: &PlaidProviderData,
    ) -> impl std::future::Future<
        Output = Result<ConsentRefreshResult<PlaidProviderData>, DomainError>,
    > + Send {
        let client = Arc::clone(&self.client);
        let provider_data = provider_data.clone();

        async move {
            let Some(access_token) = provider_data.access_token.as_deref() else {
                // No access token yet — consent is still pending
                return Ok(ConsentRefreshResult {
                    status: ConsentRecordStatus::AwaitingAuthorization,
                    provider_data,
                    error_detail: None,
                    error_code: None,
                    expires_at: None,
                });
            };

            let response = client
                .item_get(access_token)
                .await
                .map_err(plaid_to_domain)?;

            match response.item.error {
                None => Ok(ConsentRefreshResult {
                    status: ConsentRecordStatus::Authorized,
                    provider_data,
                    error_detail: None,
                    error_code: None,
                    expires_at: response.item.consent_expiration_time,
                }),
                Some(err) => {
                    let (status, detail) = match err.error_code.as_str() {
                        // ITEM_LOGIN_REQUIRED means the user's credentials at the
                        // institution have changed (password reset, MFA update, etc.)
                        // and Plaid can no longer access the account.  We map this to
                        // `ReauthorizationRequired` because it is recoverable: the
                        // user can re-authorize via a new Plaid Link session
                        // (update mode).  This is distinct from `Expired` (time-based
                        // expiry) — see RFC-0002 Section 3.2.
                        "ITEM_LOGIN_REQUIRED" => (
                            ConsentRecordStatus::ReauthorizationRequired,
                            format!("Reauthorization required: {}", err.error_message),
                        ),
                        "ITEM_LOCKED" | "ACCESS_NOT_GRANTED" => (
                            ConsentRecordStatus::Error,
                            format!("{}: {}", err.error_code, err.error_message),
                        ),
                        _ => (
                            ConsentRecordStatus::Error,
                            format!("{}: {}", err.error_code, err.error_message),
                        ),
                    };

                    // Encapsulate ITEM errors as a generic provider error so an
                    // Error consent always carries a code, matching the webhook
                    // path. ITEM_LOGIN_REQUIRED maps to ReauthorizationRequired
                    // (not Error), so it keeps no error code.
                    let error_code = match status {
                        ConsentRecordStatus::Error => Some(ConsentErrorCode::ProviderError),
                        _ => None,
                    };

                    Ok(ConsentRefreshResult {
                        status,
                        provider_data,
                        error_detail: Some(detail),
                        error_code,
                        expires_at: None,
                    })
                }
            }
        }
    }

    fn revoke(
        &self,
        provider_data: &PlaidProviderData,
    ) -> impl std::future::Future<Output = Result<(), DomainError>> + Send {
        let client = Arc::clone(&self.client);
        let provider_data = provider_data.clone();

        async move {
            let access_token = provider_data.access_token.as_deref().ok_or_else(|| {
                DomainError::InvalidRequest {
                    message: "Cannot revoke consent without access_token".into(),
                }
            })?;

            client
                .item_remove(access_token)
                .await
                .map_err(plaid_to_domain)?;

            info!(item_id = ?provider_data.item_id, "Plaid Item removed");
            Ok(())
        }
    }

    /// Plaid uses `/item/remove` for both revoke and delete. By the time the
    /// deletion-cleanup workflow runs, the item has already been removed at
    /// revocation, so `/item/remove` returns `INVALID_ACCESS_TOKEN` (or
    /// `ITEM_NOT_FOUND`) — which the default `delete = revoke` impl would
    /// surface as a `ProviderError`, failing the workflow.
    ///
    /// Override `delete` to be idempotent: still attempt `/item/remove` for
    /// non-revoked terminal states (Expired/Error, where the Item may still
    /// be alive at Plaid), but tolerate the "already gone" responses.
    fn delete(
        &self,
        provider_data: &PlaidProviderData,
    ) -> impl std::future::Future<Output = Result<(), DomainError>> + Send {
        let client = Arc::clone(&self.client);
        let provider_data = provider_data.clone();

        async move {
            let Some(access_token) = provider_data.access_token.as_deref() else {
                // Consent never reached the authorized state — nothing at Plaid.
                info!(
                    consent_id = ?provider_data.consent_id,
                    "Plaid delete: no access_token, nothing to remove",
                );
                return Ok(());
            };

            match client.item_remove(access_token).await {
                Ok(()) => {
                    info!(item_id = ?provider_data.item_id, "Plaid Item removed (delete)");
                    Ok(())
                }
                Err(PlaidError::Api { ref error_code, .. })
                    if error_code == "INVALID_ACCESS_TOKEN" || error_code == "ITEM_NOT_FOUND" =>
                {
                    info!(
                        item_id = ?provider_data.item_id,
                        %error_code,
                        "Plaid Item already gone; treating delete as success",
                    );
                    Ok(())
                }
                Err(e) => Err(plaid_to_domain(e)),
            }
        }
    }

    fn recover(
        &self,
        provider_data: &PlaidProviderData,
        locale: &str,
    ) -> impl std::future::Future<
        Output = Result<(ConsentRecoverResult, PlaidProviderData), DomainError>,
    > + Send {
        let client = Arc::clone(&self.client);
        let config = self.config.clone();
        let provider_data = provider_data.clone();
        let locale = locale.to_string();

        async move {
            let access_token = provider_data.access_token.as_deref().ok_or_else(|| {
                DomainError::InvalidRequest {
                    message: "Cannot recover consent without access_token".into(),
                }
            })?;

            let language = if locale.is_empty() {
                &config.language
            } else {
                &locale
            };

            // Build per-consent callback URL. For recovery, the consent_id
            // was stored in provider_data during initialization; fall back to
            // the base callback_url for consents created before this field existed.
            let callback_url = provider_data
                .consent_id
                .as_ref()
                .map(|id| format!("{}/{}", config.callback_url.trim_end_matches('/'), id,))
                .unwrap_or_else(|| config.callback_url.clone());

            // Create link token in update mode (passing existing access_token)
            let response = client
                .create_link_token(&CreateLinkTokenRequest {
                    client_user_id: &provider_data.client_user_id,
                    products: &[], // no products needed in update mode
                    country_codes: &[&config.country_code],
                    language,
                    webhook_url: config.webhook_url.as_deref(),
                    completion_redirect_uri: Some(&callback_url),
                    access_token: Some(access_token),
                })
                .await
                .map_err(plaid_to_domain)?;

            let authorization_url =
                response
                    .hosted_link_url
                    .ok_or_else(|| DomainError::Internal {
                        message: "Plaid did not return hosted_link_url; Hosted Link is not enabled"
                            .to_string(),
                    })?;

            // For recovery, reuse the original consent_id from provider_data.
            let consent_id = provider_data
                .consent_id
                .clone()
                .unwrap_or_else(|| uuid::Uuid::new_v4().to_string());

            info!(
                client_user_id = %provider_data.client_user_id,
                "Plaid consent recovery initiated (update mode)",
            );

            // Persist the new link_token so the callback handler can exchange
            // it for a public_token once the user finishes Plaid Link.
            let mut updated = provider_data;
            updated.link_token = Some(response.link_token);

            Ok((
                ConsentRecoverResult {
                    consent_id,
                    authorization_url,
                    authorization_url_expires_at: Some(response.expiration),
                },
                updated,
            ))
        }
    }

    /// Extend a consent by initiating reauthorization via Plaid's
    /// update-mode Link Token flow.
    ///
    /// Plaid does not have a dedicated extend API. Extension reuses the
    /// recovery (reauthorization) flow: a new Link Token is created in
    /// update mode and the user must complete the Plaid Link redirect.
    /// The actual token and timestamp updates happen in the callback
    /// handler once the user completes reauthorization.
    fn extend_consent(
        &self,
        provider_data: &PlaidProviderData,
        user_confirmed_at: DateTime<Utc>,
    ) -> impl std::future::Future<
        Output = Result<(ConsentExtendResult, PlaidProviderData), DomainError>,
    > + Send {
        let this_client = Arc::clone(&self.client);
        let config = self.config.clone();
        let provider_data = provider_data.clone();

        async move {
            // Verify access_token exists (consent must be authorized).
            let access_token = provider_data.access_token.as_deref().ok_or_else(|| {
                DomainError::InvalidRequest {
                    message: "Cannot extend consent without access_token; consent not authorized"
                        .into(),
                }
            })?;

            // Build per-consent callback URL.
            let callback_url = provider_data
                .consent_id
                .as_ref()
                .map(|id| format!("{}/{}", config.callback_url.trim_end_matches('/'), id))
                .unwrap_or_else(|| config.callback_url.clone());

            // Create link token in update mode (reauthorization).
            let response = this_client
                .create_link_token(&CreateLinkTokenRequest {
                    client_user_id: &provider_data.client_user_id,
                    products: &[],
                    country_codes: &[&config.country_code],
                    language: &config.language,
                    webhook_url: config.webhook_url.as_deref(),
                    completion_redirect_uri: Some(&callback_url),
                    access_token: Some(access_token),
                })
                .await
                .map_err(plaid_to_domain)?;

            let consent_id = provider_data
                .consent_id
                .clone()
                .unwrap_or_else(|| uuid::Uuid::new_v4().to_string());

            info!(
                %consent_id,
                "Plaid consent extension initiated (update mode)",
            );

            // Update provider data with confirmation timestamp.
            let mut updated = provider_data.clone();
            updated.last_confirmed_at = Some(user_confirmed_at);

            let authorization_url =
                response
                    .hosted_link_url
                    .ok_or_else(|| DomainError::Internal {
                        message: "Plaid did not return hosted_link_url; Hosted Link is not enabled"
                            .to_string(),
                    })?;

            // Plaid does not return reconfirmation deadlines.
            let result = ConsentExtendResult {
                consent_id: consent_id.clone(),
                reconfirm_by: None,
                authorization_url: Some(authorization_url),
                authorization_url_expires_at: Some(response.expiration),
            };

            // Store the new link_token so the callback handler can use it.
            updated.link_token = Some(response.link_token);

            Ok((result, updated))
        }
    }

    fn consent_access_token(&self, provider_data: &PlaidProviderData) -> Option<String> {
        provider_data.access_token.clone()
    }

    async fn resolve_bank_identifier(
        &self,
        provider_data: &Self::ProviderData,
        bank_id: &str,
        _account_id: &str,
    ) -> Result<Option<String>, DomainError> {
        // For EU: bic from provider data (set during init from config key).
        // Fall back to bank_id itself if bic wasn't stored.
        Ok(provider_data.bic.clone().or_else(|| {
            if bank_id.is_empty() {
                None
            } else {
                Some(bank_id.to_string())
            }
        }))
    }
}

// ── AccountIntegration ────────────────────────────────────────────────

impl AccountIntegration for PlaidIntegration {
    fn list_accounts(
        &self,
        consent_token: &str,
    ) -> impl std::future::Future<Output = Result<Vec<Account>, DomainError>> + Send {
        let client = Arc::clone(&self.client);
        let metrics = Arc::clone(&self.metrics);
        let consent_token = consent_token.to_string();

        async move {
            let op_label = ProviderOpLabel {
                provider: "plaid".into(),
                operation: "list_accounts".into(),
            };
            metrics
                .provider_api_calls_total
                .get_or_create(&op_label)
                .inc();
            let start = Instant::now();

            let result = client.accounts_get(&consent_token).await;
            let elapsed = start.elapsed().as_secs_f64();
            metrics
                .provider_api_latency_seconds
                .get_or_create(&op_label)
                .observe(elapsed);

            let response = result.map_err(|e| {
                if e.to_string().contains("401") || e.to_string().contains("403") {
                    metrics
                        .provider_auth_failures_total
                        .get_or_create(&ProviderReasonLabel {
                            provider: "plaid".into(),
                            reason: "token_rejected".into(),
                        })
                        .inc();
                }
                if let Some(class) = plaid_error_status_class(&e) {
                    metrics
                        .provider_api_errors_total
                        .get_or_create(&ProviderErrorLabel {
                            provider: "plaid".into(),
                            operation: "list_accounts".into(),
                            status_class: class.to_string(),
                        })
                        .inc();
                }
                plaid_to_domain(e)
            })?;

            let accounts = response
                .accounts
                .into_iter()
                .map(|a| Account {
                    id: a.account_id,
                    name: Some(a.name),
                    official_name: a.official_name,
                    mask: a.mask,
                    urn: None, // Plaid does not expose IBAN
                })
                .collect();

            Ok(accounts)
        }
    }
}

// ── TransactionSyncIntegration (Path B) ───────────────────────────────

impl TransactionSyncIntegration for PlaidIntegration {
    type BatchInfo = PlaidBatchInfo;
    type Change = TransactionChange;
    type Summary = Cursor;

    fn load_changes(
        &self,
        consent_id: &str,
        account_id: &str,
        consent_token: &str,
        options: LoadingOptions<PlaidBatchInfo>,
    ) -> impl std::future::Future<
        Output = Result<ChangeBatch<Self::Change, Self::BatchInfo, Self::Summary>, DomainError>,
    > + Send {
        let client = Arc::clone(&self.client);
        let metrics = Arc::clone(&self.metrics);
        let consent_id = consent_id.to_string();
        let account_id = account_id.to_string();
        let consent_token = consent_token.to_string();

        async move {
            // Bank identifier resolved from LoadingOptions (populated by the
            // orchestration layer from ConsentOperations::get_bank_identifier).
            let bank_id_str = options
                .bank_identifier
                .as_ref()
                .map(|bi| bi.to_wire_string())
                .unwrap_or_default();
            let batch_info = options.batch_info;

            // Validate cursor scope if resuming from a cursor
            if batch_info.scope_hash != 0
                && batch_info.scope_hash != compute_scope_hash(&consent_id, &account_id)
            {
                return Err(DomainError::InvalidCursor {
                    message: "Cursor scope does not match request (consent_id/account_id)".into(),
                });
            }

            let op_label = ProviderOpLabel {
                provider: "plaid".into(),
                operation: "load_changes".into(),
            };
            metrics
                .provider_api_calls_total
                .get_or_create(&op_label)
                .inc();
            let api_start = Instant::now();

            // Call Plaid /transactions/sync
            let sync_result = client
                .transactions_sync(
                    &consent_token,
                    batch_info.plaid_cursor.as_deref(),
                    Some(SYNC_PAGE_COUNT),
                )
                .await;

            let api_elapsed = api_start.elapsed().as_secs_f64();
            metrics
                .provider_api_latency_seconds
                .get_or_create(&op_label)
                .observe(api_elapsed);

            let sync_response = sync_result.map_err(|e| {
                if let Some(class) = plaid_error_status_class(&e) {
                    metrics
                        .provider_api_errors_total
                        .get_or_create(&ProviderErrorLabel {
                            provider: "plaid".into(),
                            operation: "load_changes".into(),
                            status_class: class.to_string(),
                        })
                        .inc();
                }
                if e.is_item_login_required() {
                    metrics
                        .provider_auth_failures_total
                        .get_or_create(&ProviderReasonLabel {
                            provider: "plaid".into(),
                            reason: "item_login_required".into(),
                        })
                        .inc();
                    DomainError::ReauthorizationRequired {
                        consent_id: consent_id.clone(),
                    }
                } else {
                    plaid_to_domain(e)
                }
            })?;

            debug!(
                added = sync_response.added.len(),
                modified = sync_response.modified.len(),
                removed = sync_response.removed.len(),
                has_more = sync_response.has_more,
                "Plaid sync page received",
            );

            // Convert Plaid changes to domain TransactionChange, filtering by account_id
            let mut changes = Vec::new();

            for tx in &sync_response.added {
                if tx.account_id == account_id {
                    changes.push(TransactionChange::Added(plaid_transaction_to_domain(
                        tx,
                        &bank_id_str,
                    )?));
                }
            }

            for tx in &sync_response.modified {
                if tx.account_id == account_id {
                    changes.push(TransactionChange::Modified(plaid_transaction_to_domain(
                        tx,
                        &bank_id_str,
                    )?));
                }
            }

            for removed in &sync_response.removed {
                // Removed transactions don't have account_id, so include all
                let id = removed.transaction_id.clone();
                let id_hash = Sha256::digest(id.as_bytes()).into();
                changes.push(TransactionChange::Removed { id, id_hash });
            }

            // Determine pagination state
            let state = if sync_response.has_more {
                BatchLoadingState::HasMore(PlaidBatchInfo {
                    plaid_cursor: Some(sync_response.next_cursor),
                    scope_hash: compute_scope_hash(&consent_id, &account_id),
                })
            } else {
                let cursor_state = PlaidCursorState::new_from_consent(
                    sync_response.next_cursor,
                    &consent_id,
                    &account_id,
                );
                metrics.provider_cursor_transitions_total.inc();
                BatchLoadingState::Finished(cursor_state.encode())
            };

            Ok(ChangeBatch { changes, state })
        }
    }
}

// ── Transaction mapping ───────────────────────────────────────────────

/// Convert a Plaid transaction to the domain `Transaction` model.
///
/// Maps:
/// - `date` → `settlement_date` (YYYY-MM-DD parsed to DateTime<Utc>)
/// - `authorized_date` → `initiation_date`
/// - `pending` → `TransactionStatus` and `is_mutable`
/// - `amount` → `Money` (Plaid uses positive for debits)
pub(crate) fn plaid_transaction_to_domain(
    tx: &PlaidTransaction,
    bank_identifier: &str,
) -> Result<Transaction, DomainError> {
    let status = if tx.pending {
        TransactionStatus::TransactionStatusPending
    } else {
        TransactionStatus::TransactionStatusPosted
    };

    let currency_code = tx
        .iso_currency_code
        .as_deref()
        .or(tx.unofficial_currency_code.as_deref())
        .unwrap_or("USD");

    let amount: Money = (tx.amount.abs(), currency_code.to_owned())
        .try_into()
        .map_err(|e: anyhow::Error| DomainError::Internal {
            message: format!("Failed to parse transaction amount: {e}"),
        })?;

    let settlement_date = match tx.datetime.as_deref() {
        Some(dt) => parse_datetime(dt)?,
        None => parse_date(&tx.date)?,
    };
    let initiation_date = match tx.authorized_datetime.as_deref() {
        Some(dt) => Some(parse_datetime(dt)?),
        None => tx.authorized_date.as_deref().map(parse_date).transpose()?,
    };

    // Plaid native sync: all transactions are mutable since the provider
    // manages change tracking via cursors.
    let is_mutable = true;

    // Determine if this is a spending transaction. When a personal finance
    // category is present, check the allowlist; otherwise fall back to
    // merchant_name presence as a heuristic.
    let is_spending = match &tx.personal_finance_category {
        Some(cat) => is_spending_category(&cat.primary),
        None => tx
            .merchant_name
            .as_ref()
            .is_some_and(|name| !name.is_empty()),
    };

    Ok(Transaction::new(
        tx.transaction_id.clone(),
        bank_identifier.to_string(),
        amount,
        initiation_date,
        Some(settlement_date),
        tx.name.clone(),
        status,
        is_spending,
        is_mutable,
    ))
}

/// Parse a date string (YYYY-MM-DD) into a DateTime<Utc>.
fn parse_date(date_str: &str) -> Result<chrono::DateTime<Utc>, DomainError> {
    let date =
        NaiveDate::parse_from_str(date_str, "%Y-%m-%d").map_err(|e| DomainError::Internal {
            message: format!("Failed to parse date '{date_str}': {e}"),
        })?;

    Ok(date
        .and_hms_opt(0, 0, 0)
        .expect("midnight is valid")
        .and_utc())
}

/// Parse an ISO 8601 datetime string into a DateTime<Utc>.
fn parse_datetime(dt_str: &str) -> Result<DateTime<Utc>, DomainError> {
    DateTime::parse_from_rfc3339(dt_str)
        .map(|dt| dt.to_utc())
        .map_err(|e| DomainError::Internal {
            message: format!("Failed to parse datetime '{dt_str}': {e}"),
        })
}

/// PFC v2 primary categories that represent consumer spending (allowlist).
/// Lookup is O(1) via `HashSet`.
static SPENDING_CATEGORIES: LazyLock<HashSet<&'static str>> = LazyLock::new(|| {
    HashSet::from([
        "LOAN_PAYMENTS",
        "BANK_FEES",
        "ENTERTAINMENT",
        "FOOD_AND_DRINK",
        "GENERAL_MERCHANDISE",
        "HOME_IMPROVEMENT",
        "MEDICAL",
        "PERSONAL_CARE",
        "GENERAL_SERVICES",
        "GOVERNMENT_AND_NON_PROFIT",
        "TRANSPORTATION",
        "TRAVEL",
        "RENT_AND_UTILITIES",
    ])
});

/// Returns `true` if the given PFC primary category represents spending.
fn is_spending_category(primary: &str) -> bool {
    SPENDING_CATEGORIES.contains(primary)
}

// ── Error mapping ─────────────────────────────────────────────────────

/// Map a [`PlaidError`] to a [`DomainError`] with sanitized messages.
///
/// Ensures that sensitive information (access tokens, client secrets)
/// is not leaked through error messages.
/// Classify a `PlaidError` into an HTTP status class (`"4xx"` or `"5xx"`).
///
/// Returns `None` for errors without an HTTP status (transport, deserialization).
fn plaid_error_status_class(err: &PlaidError) -> Option<&'static str> {
    match err {
        PlaidError::Api { http_status, .. } => {
            if (400..500).contains(http_status) {
                Some("4xx")
            } else if (500..600).contains(http_status) {
                Some("5xx")
            } else {
                None
            }
        }
        PlaidError::RateLimited => Some("4xx"),
        PlaidError::Transport(_) | PlaidError::Deserialization(_) => None,
    }
}

pub(crate) fn plaid_to_domain(err: PlaidError) -> DomainError {
    match err {
        PlaidError::Api {
            error_type,
            error_code,
            message,
            ..
        } => DomainError::ProviderError {
            message: format!("Plaid {error_type}/{error_code}: {message}"),
        },
        PlaidError::Transport(e) => DomainError::ProviderError {
            message: format!("Plaid API transport error: {e}"),
        },
        PlaidError::Deserialization(msg) => DomainError::Internal {
            message: format!("Plaid response deserialization error: {msg}"),
        },
        PlaidError::RateLimited => DomainError::ProviderError {
            message: "Plaid API rate limit exceeded".into(),
        },
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::client::PersonalFinanceCategory;
    use bdp_integration::bank_identifier::BankIdentifierScheme;
    use bdp_metrics::ManagementConfig;
    use chrono::Timelike;

    /// Create a test PlaidTransaction with sensible defaults.
    fn make_tx(id: &str, amount: f64, pending: bool) -> PlaidTransaction {
        PlaidTransaction {
            transaction_id: id.to_string(),
            account_id: "acct-1".to_string(),
            amount,
            iso_currency_code: Some("USD".to_string()),
            unofficial_currency_code: None,
            date: "2025-01-15".to_string(),
            datetime: None,
            authorized_date: Some("2025-01-14".to_string()),
            authorized_datetime: None,
            name: "Coffee Shop".to_string(),
            pending,
            pending_transaction_id: None,
            merchant_name: Some("Starbucks".to_string()),
            personal_finance_category: Some(PersonalFinanceCategory {
                primary: "FOOD_AND_DRINK".to_string(),
                detailed: "FOOD_AND_DRINK_COFFEE".to_string(),
            }),
        }
    }

    #[test]
    fn test_posted_transaction_mapping() {
        let tx = make_tx("tx-1", 4.50, false);
        let result = plaid_transaction_to_domain(&tx, "DEUTDEFF").unwrap();

        assert_eq!(result.id, "tx-1");
        assert_eq!(result.amount.base, 4);
        assert_eq!(result.status, TransactionStatus::TransactionStatusPosted);
        assert!(result.is_mutable, "Path B transactions are always mutable");
        assert!(result.settlement_date.is_some());
        assert!(result.initiation_date.is_some());
        assert!(result.is_spending);
    }

    #[test]
    fn test_pending_transaction_mapping() {
        let tx = make_tx("tx-pending", 12.00, true);
        let result = plaid_transaction_to_domain(&tx, "").unwrap();

        assert_eq!(result.status, TransactionStatus::TransactionStatusPending);
        assert!(result.is_mutable);
        assert!(
            result.is_spending,
            "Pending status should not affect spending classification"
        );
    }

    #[test]
    fn test_currency_fallback_to_usd() {
        let mut tx = make_tx("tx-2", 5.0, false);
        tx.iso_currency_code = None;
        tx.unofficial_currency_code = None;

        let result = plaid_transaction_to_domain(&tx, "").unwrap();
        assert_eq!(
            result.amount.currency,
            bdp_integration::types::Currency::UsDollar
        );
    }

    #[test]
    fn test_unofficial_currency_used_when_iso_missing() {
        let mut tx = make_tx("tx-3", 100.0, false);
        tx.iso_currency_code = None;
        tx.unofficial_currency_code = Some("GBP".to_string());

        let result = plaid_transaction_to_domain(&tx, "").unwrap();
        assert_eq!(
            result.amount.currency,
            bdp_integration::types::Currency::PoundSterling
        );
    }

    #[test]
    fn test_income_is_not_spending() {
        let mut tx = make_tx("tx-income", -2000.0, false);
        tx.personal_finance_category = Some(PersonalFinanceCategory {
            primary: "INCOME".to_string(),
            detailed: "INCOME_WAGES".to_string(),
        });

        let result = plaid_transaction_to_domain(&tx, "").unwrap();
        assert!(!result.is_spending);
    }

    #[test]
    fn test_no_category_with_merchant_is_spending() {
        let mut tx = make_tx("tx-nocat", 10.0, false);
        tx.personal_finance_category = None;
        // make_tx sets merchant_name = Some("Starbucks")
        let result = plaid_transaction_to_domain(&tx, "").unwrap();
        assert!(result.is_spending);
    }

    #[test]
    fn test_no_category_no_merchant_is_not_spending() {
        let mut tx = make_tx("tx-nocat-nomerch", 10.0, false);
        tx.personal_finance_category = None;
        tx.merchant_name = None;
        let result = plaid_transaction_to_domain(&tx, "").unwrap();
        assert!(!result.is_spending);
    }

    #[test]
    fn test_no_category_empty_merchant_is_not_spending() {
        let mut tx = make_tx("tx-nocat-empty", 10.0, false);
        tx.personal_finance_category = None;
        tx.merchant_name = Some("".to_string());
        let result = plaid_transaction_to_domain(&tx, "").unwrap();
        assert!(!result.is_spending);
    }

    #[test]
    fn test_non_spending_categories() {
        for category in [
            "INCOME",
            "TRANSFER_IN",
            "TRANSFER_OUT",
            "OTHER",
            "LOAN_DISBURSEMENTS",
        ] {
            let mut tx = make_tx("tx-non-spending", 50.0, false);
            tx.personal_finance_category = Some(PersonalFinanceCategory {
                primary: category.to_string(),
                detailed: format!("{category}_DETAIL"),
            });

            let result = plaid_transaction_to_domain(&tx, "").unwrap();
            assert!(
                !result.is_spending,
                "{category} should not be classified as spending"
            );
        }
    }

    #[test]
    fn test_empty_primary_is_not_spending() {
        let mut tx = make_tx("tx-empty", 10.0, false);
        tx.personal_finance_category = Some(PersonalFinanceCategory {
            primary: "".to_string(),
            detailed: "".to_string(),
        });

        let result = plaid_transaction_to_domain(&tx, "").unwrap();
        assert!(!result.is_spending);
    }

    #[test]
    fn test_loan_payments_is_spending() {
        let mut tx = make_tx("tx-loan", 100.0, false);
        tx.personal_finance_category = Some(PersonalFinanceCategory {
            primary: "LOAN_PAYMENTS".to_string(),
            detailed: "LOAN_PAYMENTS_MORTGAGE".to_string(),
        });
        let result = plaid_transaction_to_domain(&tx, "").unwrap();
        assert!(result.is_spending);
    }

    #[test]
    fn test_all_spending_categories() {
        for category in [
            "LOAN_PAYMENTS",
            "BANK_FEES",
            "ENTERTAINMENT",
            "FOOD_AND_DRINK",
            "GENERAL_MERCHANDISE",
            "HOME_IMPROVEMENT",
            "MEDICAL",
            "PERSONAL_CARE",
            "GENERAL_SERVICES",
            "GOVERNMENT_AND_NON_PROFIT",
            "TRANSPORTATION",
            "TRAVEL",
            "RENT_AND_UTILITIES",
        ] {
            let mut tx = make_tx("tx-spending", 50.0, false);
            tx.personal_finance_category = Some(PersonalFinanceCategory {
                primary: category.to_string(),
                detailed: format!("{category}_DETAIL"),
            });
            let result = plaid_transaction_to_domain(&tx, "").unwrap();
            assert!(
                result.is_spending,
                "{category} should be classified as spending"
            );
        }
    }

    #[test]
    fn test_datetime_preferred_over_date() {
        let mut tx = make_tx("tx-dt", 5.0, false);
        tx.datetime = Some("2025-01-15T14:30:00Z".to_string());
        tx.authorized_datetime = Some("2025-01-14T09:00:00Z".to_string());

        let result = plaid_transaction_to_domain(&tx, "").unwrap();
        let settlement = result.settlement_date.unwrap();
        assert_eq!(settlement.hour(), 14);
        assert_eq!(settlement.minute(), 30);

        let initiation = result.initiation_date.unwrap();
        assert_eq!(initiation.hour(), 9);
        assert_eq!(initiation.minute(), 0);
    }

    #[test]
    fn test_date_fallback_when_datetime_absent() {
        let tx = make_tx("tx-fallback", 5.0, false);
        // datetime and authorized_datetime are None by default in make_tx

        let result = plaid_transaction_to_domain(&tx, "").unwrap();
        let settlement = result.settlement_date.unwrap();
        assert_eq!(settlement.hour(), 0, "date fallback should use midnight");
    }

    #[test]
    fn test_amount_uses_absolute_value() {
        // Plaid uses negative for credits; we should use absolute value
        let tx = make_tx("tx-credit", -50.75, false);
        let result = plaid_transaction_to_domain(&tx, "").unwrap();
        assert_eq!(result.amount.base, 50);
    }

    #[test]
    fn test_invalid_date_returns_error() {
        let mut tx = make_tx("tx-bad-date", 10.0, false);
        tx.date = "not-a-date".to_string();

        let result = plaid_transaction_to_domain(&tx, "");
        assert!(result.is_err());
        match result.unwrap_err() {
            DomainError::Internal { message } => {
                assert!(message.contains("not-a-date"));
            }
            other => panic!("Expected Internal error, got: {other:?}"),
        }
    }

    #[test]
    fn test_batch_info_from_start_date() {
        let info = PlaidBatchInfo::try_from_after(After::StartDate(Utc::now())).unwrap();
        assert!(info.plaid_cursor.is_none());
        assert_eq!(info.scope_hash, 0);
    }

    #[test]
    fn test_batch_info_from_cursor_roundtrip() {
        let cursor_state =
            PlaidCursorState::new_from_consent("plaid-cursor-abc".into(), "c-1", "a-2");
        let encoded = cursor_state.encode();

        let info = PlaidBatchInfo::try_from_after(After::Cursor(encoded)).unwrap();
        assert_eq!(info.plaid_cursor.as_deref(), Some("plaid-cursor-abc"));
        assert_eq!(info.scope_hash, compute_scope_hash("c-1", "a-2"));
    }

    #[test]
    fn test_batch_info_from_tampered_cursor_fails() {
        let result = PlaidBatchInfo::try_from_after(After::Cursor("garbage-data".into()));
        assert!(result.is_err());
    }

    #[test]
    fn test_plaid_error_mapping_api() {
        let err = PlaidError::Api {
            error_type: "ITEM_ERROR".into(),
            error_code: "ITEM_LOGIN_REQUIRED".into(),
            message: "re-auth needed".into(),
            http_status: 400,
        };
        let domain = plaid_to_domain(err);
        match domain {
            DomainError::ProviderError { message } => {
                assert!(message.contains("ITEM_ERROR"));
                assert!(message.contains("ITEM_LOGIN_REQUIRED"));
            }
            other => panic!("Expected ProviderError, got: {other:?}"),
        }
    }

    #[test]
    fn test_plaid_error_mapping_rate_limited() {
        let domain = plaid_to_domain(PlaidError::RateLimited);
        match domain {
            DomainError::ProviderError { message } => {
                assert!(message.contains("rate limit"));
            }
            other => panic!("Expected ProviderError, got: {other:?}"),
        }
    }

    #[test]
    fn test_institution_mapping_bidirectional() {
        let mut entries = HashMap::new();
        entries.insert(
            "DEUTDEFF".to_string(),
            InstitutionMappingEntry {
                institution_id: "ins_3".to_string(),
                name: Some("Deutsche Bank".to_string()),
            },
        );
        let mapping = InstitutionMapping::new(entries);

        assert_eq!(mapping.get_institution_id("DEUTDEFF"), Some("ins_3"));
        assert_eq!(mapping.get_bic("ins_3"), Some("DEUTDEFF"));
        assert!(mapping.contains_bic("DEUTDEFF"));
        assert!(!mapping.contains_bic("UNKNOWN"));
        assert_eq!(mapping.get_institution_id("UNKNOWN"), None);
        assert_eq!(mapping.get_bic("unknown_id"), None);
    }

    #[test]
    fn test_provider_data_debug_redacts_secrets() {
        let data = PlaidProviderData {
            access_token: Some("access-sandbox-secret-value".into()),
            item_id: Some("item-123".into()),
            link_token: Some("link-sandbox-secret-value".into()),
            client_user_id: "user-1".into(),
            institution_id: Some("ins_3".into()),
            available_account_ids: vec!["acct-1".into()],
            bic: Some("DEUTDEFF".into()),
            consent_id: Some("consent-1".into()),
            reconfirm_by: None,
            last_confirmed_at: None,
        };

        let debug_output = format!("{data:?}");
        assert!(!debug_output.contains("access-sandbox-secret-value"));
        assert!(!debug_output.contains("link-sandbox-secret-value"));
        assert!(debug_output.contains("[REDACTED]"));
        assert!(debug_output.contains("item-123")); // non-secret fields visible
    }

    #[test]
    fn test_config_debug_redacts_secret() {
        use crate::config::PlaidConfig;

        let config = PlaidConfig {
            #[cfg(feature = "devmode")]
            api_base_url: None,
            client_id: "client-123".into(),
            secret: "super-secret-value".into(),
            country_code: "US".into(),
            language: "en".into(),
            grpc: Default::default(),
            store: Default::default(),
            commitment: Default::default(),
            tee: Default::default(),
            callback_listen_address: "[::1]:8081".into(),
            callback_url: "https://example.com/callback".into(),
            webhook_url: None,
            consent: Default::default(),
            institution_mapping: HashMap::new(),
            bank_identifier_scheme: BankIdentifierScheme::Bic,
            management: ManagementConfig::default(),
        };

        let debug_output = format!("{config:?}");
        assert!(!debug_output.contains("super-secret-value"));
        assert!(debug_output.contains("[REDACTED]"));
        assert!(debug_output.contains("client-123")); // client_id is visible
    }

    /// Verify that `initialize()` does not send `institution_id` to Plaid.
    ///
    /// Plaid's `institution_id` field in `/link/token/create` is a legacy
    /// feature incompatible with Hosted Link. The request must succeed
    /// without it, and institution pre-selection is left to the Link UI.
    #[tokio::test]
    async fn test_initialize_does_not_send_institution_id() {
        use serde_json::json;
        use wiremock::matchers::{method, path};
        use wiremock::{Mock, MockServer, ResponseTemplate};

        let server = MockServer::start().await;

        // The mock matches any POST to /link/token/create and returns success.
        // After the call, we inspect the received request body to confirm
        // institution_id was NOT included.
        Mock::given(method("POST"))
            .and(path("/link/token/create"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "link_token": "link-sandbox-test",
                "expiration": "2099-12-31T23:59:59Z",
                "hosted_link_url": "https://hosted.plaid.com/link?token=test",
                "request_id": "req-test-123"
            })))
            .expect(1)
            .mount(&server)
            .await;

        let client = Arc::new(PlaidClient::new_without_auth(&server.uri()));

        let config = PlaidConfig {
            #[cfg(feature = "devmode")]
            api_base_url: None,
            client_id: "test-client".into(),
            secret: "test-secret".into(),
            country_code: "US".into(),
            language: "en".into(),
            grpc: Default::default(),
            store: Default::default(),
            commitment: Default::default(),
            tee: Default::default(),
            callback_listen_address: "[::1]:8081".into(),
            callback_url: "http://localhost:8081/callback".into(),
            webhook_url: None,
            consent: Default::default(),
            institution_mapping: HashMap::new(),
            bank_identifier_scheme: BankIdentifierScheme::Bic,
            management: ManagementConfig::default(),
        };

        let mut mapping_entries = HashMap::new();
        mapping_entries.insert(
            "DEUTDEFF".to_string(),
            InstitutionMappingEntry {
                institution_id: "ins_109508".to_string(),
                name: Some("First Platypus Bank".to_string()),
            },
        );
        let institution_mapping = Arc::new(InstitutionMapping::new(mapping_entries));

        let integration = PlaidIntegration::new(
            client,
            config,
            institution_mapping,
            Arc::new(Metrics::new()),
        );

        // Act: initialize consent for a mapped BIC
        let result = integration
            .initialize("DEUTDEFF", "install-1", "http://redirect.example.com", "en")
            .await;

        // Assert: the call succeeds (no INVALID_INSTITUTION error)
        assert!(
            result.is_ok(),
            "expected initialize() to succeed, got: {result:?}"
        );

        let (init_result, provider_data) = result.unwrap();
        assert_eq!(
            init_result.authorization_url,
            "https://hosted.plaid.com/link?token=test"
        );
        // institution_id is NOT set on provider_data (not sent to Plaid)
        assert!(
            provider_data.institution_id.is_none(),
            "institution_id should not be set on provider_data"
        );
        // BIC is still tracked for the callback handler
        assert_eq!(provider_data.bic.as_deref(), Some("DEUTDEFF"));

        // Verify the request body did NOT contain institution_id
        let received = server.received_requests().await.unwrap();
        assert_eq!(received.len(), 1);
        let body: serde_json::Value = serde_json::from_slice(&received[0].body).unwrap();
        assert!(
            body.get("institution_id").is_none(),
            "request body must not contain institution_id, got: {body}"
        );
    }

    /// Verify that `initialize()` returns `BankNotSupported` when a BIC is
    /// not in the configured institution mapping.
    #[tokio::test]
    async fn test_initialize_unknown_bic_returns_bank_not_supported() {
        let client = Arc::new(PlaidClient::new_without_auth("http://unused"));

        let config = PlaidConfig {
            #[cfg(feature = "devmode")]
            api_base_url: None,
            client_id: "test-client".into(),
            secret: "test-secret".into(),
            country_code: "US".into(),
            language: "en".into(),
            grpc: Default::default(),
            store: Default::default(),
            commitment: Default::default(),
            tee: Default::default(),
            callback_listen_address: "[::1]:8081".into(),
            callback_url: "http://localhost:8081/callback".into(),
            webhook_url: None,
            consent: Default::default(),
            institution_mapping: HashMap::new(),
            bank_identifier_scheme: BankIdentifierScheme::Bic,
            management: ManagementConfig::default(),
        };

        let mut mapping_entries = HashMap::new();
        mapping_entries.insert(
            "DEUTDEFF".to_string(),
            InstitutionMappingEntry {
                institution_id: "ins_109508".to_string(),
                name: Some("First Platypus Bank".to_string()),
            },
        );
        let institution_mapping = Arc::new(InstitutionMapping::new(mapping_entries));

        let integration = PlaidIntegration::new(
            client,
            config,
            institution_mapping,
            Arc::new(Metrics::new()),
        );

        // Act: try to initialize with a BIC not in the mapping
        let result = integration
            .initialize("BNPAFRPP", "install-1", "http://redirect.example.com", "en")
            .await;

        // Assert: BankNotSupported error
        match result {
            Err(DomainError::BankNotSupported { bank_id }) => {
                assert_eq!(bank_id, "BNPAFRPP");
            }
            other => panic!("expected BankNotSupported, got: {other:?}"),
        }
    }

    /// US region includes the Extension feature in the consent init result.
    #[tokio::test]
    async fn test_initialize_us_region_includes_extension_feature() {
        use bdp_integration::consent::ConsentFeature;
        use serde_json::json;
        use wiremock::matchers::{method, path};
        use wiremock::{Mock, MockServer, ResponseTemplate};

        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/link/token/create"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "link_token": "link-sandbox-test",
                "expiration": "2099-12-31T23:59:59Z",
                "hosted_link_url": "https://hosted.plaid.com/link?token=test",
                "request_id": "req-test-123"
            })))
            .mount(&server)
            .await;

        let client = Arc::new(PlaidClient::new_without_auth(&server.uri()));
        let config = PlaidConfig {
            #[cfg(feature = "devmode")]
            api_base_url: None,
            client_id: "test".into(),
            secret: "test".into(),
            country_code: "US".into(),
            language: "en".into(),
            grpc: Default::default(),
            store: Default::default(),
            commitment: Default::default(),
            tee: Default::default(),
            callback_listen_address: "[::1]:8081".into(),
            callback_url: "http://localhost:8081/callback".into(),
            webhook_url: None,
            consent: Default::default(),
            institution_mapping: HashMap::new(),
            bank_identifier_scheme: BankIdentifierScheme::Bic,
            management: Default::default(),
        };
        let integration = PlaidIntegration::new(
            client,
            config,
            Arc::new(InstitutionMapping::new(HashMap::new())),
            Arc::new(Metrics::default()),
        );

        let (init_result, _) = integration
            .initialize("SOME_BIC", "install-1", "http://redirect.example.com", "en")
            .await
            .unwrap();

        assert!(
            init_result.features.contains(&ConsentFeature::Extension),
            "Extension feature should be present for US region"
        );
    }

    /// Non-US region excludes the Extension feature.
    #[tokio::test]
    async fn test_initialize_non_us_region_excludes_extension_feature() {
        use bdp_integration::consent::ConsentFeature;
        use serde_json::json;
        use wiremock::matchers::{method, path};
        use wiremock::{Mock, MockServer, ResponseTemplate};

        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/link/token/create"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "link_token": "link-sandbox-test",
                "expiration": "2099-12-31T23:59:59Z",
                "hosted_link_url": "https://hosted.plaid.com/link?token=test",
                "request_id": "req-test-123"
            })))
            .mount(&server)
            .await;

        let client = Arc::new(PlaidClient::new_without_auth(&server.uri()));
        let config = PlaidConfig {
            #[cfg(feature = "devmode")]
            api_base_url: None,
            client_id: "test".into(),
            secret: "test".into(),
            country_code: "GB".into(),
            language: "en".into(),
            grpc: Default::default(),
            store: Default::default(),
            commitment: Default::default(),
            tee: Default::default(),
            callback_listen_address: "[::1]:8081".into(),
            callback_url: "http://localhost:8081/callback".into(),
            webhook_url: None,
            consent: Default::default(),
            institution_mapping: HashMap::new(),
            bank_identifier_scheme: BankIdentifierScheme::Bic,
            management: Default::default(),
        };
        let integration = PlaidIntegration::new(
            client,
            config,
            Arc::new(InstitutionMapping::new(HashMap::new())),
            Arc::new(Metrics::default()),
        );

        let (init_result, _) = integration
            .initialize("SOME_BIC", "install-1", "http://redirect.example.com", "en")
            .await
            .unwrap();

        assert!(
            !init_result.features.contains(&ConsentFeature::Extension),
            "Extension feature should NOT be present for non-US region"
        );
    }

    /// Provider data backward compatibility: old records without extension
    /// fields deserialize with None defaults.
    #[test]
    fn test_provider_data_backward_compat_without_extension_fields() {
        let old_json = r#"{
            "access_token": "token",
            "item_id": "item_id",
            "link_token": null,
            "client_user_id": "user-1",
            "institution_id": null,
            "available_account_ids": [],
            "bic": null,
            "consent_id": null
        }"#;

        let data: PlaidProviderData = serde_json::from_str(old_json).unwrap();
        assert_eq!(data.reconfirm_by, None);
        assert_eq!(data.last_confirmed_at, None);
    }

    /// Provider data with extension fields round-trips through serde.
    #[test]
    fn test_provider_data_serialization_with_extension_fields() {
        let now = Utc::now();
        let data = PlaidProviderData {
            access_token: Some("token".into()),
            item_id: Some("item-1".into()),
            link_token: None,
            client_user_id: "user-1".into(),
            institution_id: None,
            available_account_ids: vec![],
            bic: None,
            consent_id: None,
            reconfirm_by: None,
            last_confirmed_at: Some(now),
        };

        let json = serde_json::to_string(&data).unwrap();
        let restored: PlaidProviderData = serde_json::from_str(&json).unwrap();

        assert_eq!(restored.last_confirmed_at, Some(now));
        assert_eq!(restored.reconfirm_by, None);
    }

    /// extend_consent fails when access_token is missing.
    #[tokio::test]
    async fn test_extend_consent_without_access_token_fails() {
        let client = Arc::new(PlaidClient::new_without_auth("http://unused"));
        let config = PlaidConfig {
            #[cfg(feature = "devmode")]
            api_base_url: None,
            client_id: "test".into(),
            secret: "test".into(),
            country_code: "US".into(),
            language: "en".into(),
            grpc: Default::default(),
            store: Default::default(),
            commitment: Default::default(),
            tee: Default::default(),
            callback_listen_address: "[::1]:8081".into(),
            callback_url: "http://localhost:8081/callback".into(),
            webhook_url: None,
            consent: Default::default(),
            institution_mapping: HashMap::new(),
            bank_identifier_scheme: BankIdentifierScheme::Bic,
            management: Default::default(),
        };
        let integration = PlaidIntegration::new(
            client,
            config,
            Arc::new(InstitutionMapping::new(HashMap::new())),
            Arc::new(Metrics::default()),
        );

        let provider_data = PlaidProviderData {
            access_token: None,
            item_id: None,
            link_token: None,
            client_user_id: "user-1".into(),
            institution_id: None,
            available_account_ids: vec![],
            bic: None,
            consent_id: None,
            reconfirm_by: None,
            last_confirmed_at: None,
        };

        let result = integration.extend_consent(&provider_data, Utc::now()).await;

        assert!(
            matches!(result, Err(DomainError::InvalidRequest { .. })),
            "expected InvalidRequest, got: {result:?}"
        );
    }

    /// extend_consent succeeds and returns recovery result with reconfirm_by=None.
    #[tokio::test]
    async fn test_extend_consent_success_returns_recovery_url() {
        use serde_json::json;
        use wiremock::matchers::{method, path};
        use wiremock::{Mock, MockServer, ResponseTemplate};

        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/link/token/create"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "link_token": "link-sandbox-extend",
                "expiration": "2099-12-31T23:59:59Z",
                "hosted_link_url": "https://hosted.plaid.com/link?token=extend",
                "request_id": "req-extend-123"
            })))
            .mount(&server)
            .await;

        let client = Arc::new(PlaidClient::new_without_auth(&server.uri()));
        let config = PlaidConfig {
            #[cfg(feature = "devmode")]
            api_base_url: None,
            client_id: "test".into(),
            secret: "test".into(),
            country_code: "US".into(),
            language: "en".into(),
            grpc: Default::default(),
            store: Default::default(),
            commitment: Default::default(),
            tee: Default::default(),
            callback_listen_address: "[::1]:8081".into(),
            callback_url: "http://localhost:8081/callback".into(),
            webhook_url: None,
            consent: Default::default(),
            institution_mapping: HashMap::new(),
            bank_identifier_scheme: BankIdentifierScheme::Bic,
            management: Default::default(),
        };
        let integration = PlaidIntegration::new(
            client,
            config,
            Arc::new(InstitutionMapping::new(HashMap::new())),
            Arc::new(Metrics::default()),
        );

        let now = Utc::now();
        let provider_data = PlaidProviderData {
            access_token: Some("access-sandbox-test".into()),
            item_id: Some("item-1".into()),
            link_token: None,
            client_user_id: "user-1".into(),
            institution_id: Some("ins_3".into()),
            available_account_ids: vec![],
            bic: Some("DEUTDEFF".into()),
            consent_id: Some("consent-abc".into()),
            reconfirm_by: None,
            last_confirmed_at: None,
        };

        let (result, updated_data) = integration
            .extend_consent(&provider_data, now)
            .await
            .unwrap();

        assert_eq!(result.consent_id, "consent-abc");
        assert_eq!(
            result.reconfirm_by, None,
            "Plaid does not provide reconfirm_by"
        );
        assert_eq!(
            result.authorization_url.as_deref(),
            Some("https://hosted.plaid.com/link?token=extend"),
            "authorization_url should be the hosted link URL"
        );
        assert!(
            result.authorization_url_expires_at.is_some(),
            "authorization_url_expires_at should be set from link token expiration"
        );
        assert_eq!(updated_data.last_confirmed_at, Some(now));
        assert!(
            updated_data.link_token.is_some(),
            "link_token should be set for callback handler"
        );
    }

    /// Reauthorization (`recover`) must persist the freshly minted `link_token`
    /// in the returned `PlaidProviderData`. Without it, the post-redirect
    /// callback fails with `"Consent <id> has no link_token"` because the
    /// original token is cleared after the first authorization for data
    /// minimization.
    #[tokio::test]
    async fn test_recover_persists_new_link_token() {
        use serde_json::json;
        use wiremock::matchers::{method, path};
        use wiremock::{Mock, MockServer, ResponseTemplate};

        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/link/token/create"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "link_token": "link-sandbox-recover",
                "expiration": "2099-12-31T23:59:59Z",
                "hosted_link_url": "https://hosted.plaid.com/link?token=recover",
                "request_id": "req-recover-123"
            })))
            .mount(&server)
            .await;

        let client = Arc::new(PlaidClient::new_without_auth(&server.uri()));
        let config = PlaidConfig {
            #[cfg(feature = "devmode")]
            api_base_url: None,
            client_id: "test".into(),
            secret: "test".into(),
            country_code: "US".into(),
            language: "en".into(),
            grpc: Default::default(),
            store: Default::default(),
            commitment: Default::default(),
            tee: Default::default(),
            callback_listen_address: "[::1]:8081".into(),
            callback_url: "http://localhost:8081/callback".into(),
            webhook_url: None,
            consent: Default::default(),
            institution_mapping: HashMap::new(),
            bank_identifier_scheme: BankIdentifierScheme::Bic,
            management: Default::default(),
        };
        let integration = PlaidIntegration::new(
            client,
            config,
            Arc::new(InstitutionMapping::new(HashMap::new())),
            Arc::new(Metrics::default()),
        );

        // Provider data simulating an authorized consent whose link_token was
        // cleared after the original authorization (the realistic state at
        // reauthorization time).
        let provider_data = PlaidProviderData {
            access_token: Some("access-sandbox-existing".into()),
            item_id: Some("item-1".into()),
            link_token: None,
            client_user_id: "user-1".into(),
            institution_id: Some("ins_3".into()),
            available_account_ids: vec![],
            bic: Some("DEUTDEFF".into()),
            consent_id: Some("consent-recover".into()),
            reconfirm_by: None,
            last_confirmed_at: None,
        };

        let (result, updated_data) = integration.recover(&provider_data, "en").await.unwrap();

        assert_eq!(result.consent_id, "consent-recover");
        assert_eq!(
            result.authorization_url, "https://hosted.plaid.com/link?token=recover",
            "authorization_url should be the hosted link URL from /link/token/create",
        );
        assert_eq!(
            updated_data.link_token.as_deref(),
            Some("link-sandbox-recover"),
            "recover must persist the freshly minted link_token so the callback handler can exchange it",
        );
        assert_eq!(
            updated_data.access_token.as_deref(),
            Some("access-sandbox-existing"),
            "existing access_token must be preserved across reauthorization",
        );
    }

    // ── delete() idempotency ────────────────────────────────────────────────

    fn delete_test_config() -> PlaidConfig {
        PlaidConfig {
            #[cfg(feature = "devmode")]
            api_base_url: None,
            client_id: "test".into(),
            secret: "test".into(),
            country_code: "US".into(),
            language: "en".into(),
            grpc: Default::default(),
            store: Default::default(),
            commitment: Default::default(),
            tee: Default::default(),
            callback_listen_address: "[::1]:8081".into(),
            callback_url: "http://localhost:8081/callback".into(),
            webhook_url: None,
            consent: Default::default(),
            institution_mapping: HashMap::new(),
            bank_identifier_scheme: BankIdentifierScheme::Bic,
            management: Default::default(),
        }
    }

    fn authorized_provider_data() -> PlaidProviderData {
        PlaidProviderData {
            access_token: Some("access-sandbox-existing".into()),
            item_id: Some("item-1".into()),
            link_token: None,
            client_user_id: "user-1".into(),
            institution_id: Some("ins_3".into()),
            available_account_ids: vec![],
            bic: Some("DEUTDEFF".into()),
            consent_id: Some("consent-delete".into()),
            reconfirm_by: None,
            last_confirmed_at: None,
        }
    }

    /// Happy path: Plaid Item is still alive (e.g. consent expired without
    /// being explicitly revoked). delete() removes it via /item/remove.
    #[tokio::test]
    async fn test_delete_removes_item_when_alive() {
        use serde_json::json;
        use wiremock::matchers::{method, path};
        use wiremock::{Mock, MockServer, ResponseTemplate};

        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/item/remove"))
            .respond_with(
                ResponseTemplate::new(200).set_body_json(json!({ "request_id": "req-del" })),
            )
            .expect(1)
            .mount(&server)
            .await;

        let client = Arc::new(PlaidClient::new_without_auth(&server.uri()));
        let integration = PlaidIntegration::new(
            client,
            delete_test_config(),
            Arc::new(InstitutionMapping::new(HashMap::new())),
            Arc::new(Metrics::default()),
        );

        integration
            .delete(&authorized_provider_data())
            .await
            .expect("delete should succeed when item is alive");
    }

    /// After revocation, /item/remove returns INVALID_ACCESS_TOKEN. delete()
    /// must treat that as success so the cleanup workflow can proceed.
    /// This is the bug that broke consent-deletion-cleanup-schedule for Plaid.
    #[tokio::test]
    async fn test_delete_tolerates_invalid_access_token_after_revoke() {
        use serde_json::json;
        use wiremock::matchers::{method, path};
        use wiremock::{Mock, MockServer, ResponseTemplate};

        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/item/remove"))
            .respond_with(ResponseTemplate::new(400).set_body_json(json!({
                "error_type": "INVALID_INPUT",
                "error_code": "INVALID_ACCESS_TOKEN",
                "error_message": "provided access token is in an invalid format",
                "display_message": null,
                "request_id": "req-stale"
            })))
            .mount(&server)
            .await;

        let client = Arc::new(PlaidClient::new_without_auth(&server.uri()));
        let integration = PlaidIntegration::new(
            client,
            delete_test_config(),
            Arc::new(InstitutionMapping::new(HashMap::new())),
            Arc::new(Metrics::default()),
        );

        integration
            .delete(&authorized_provider_data())
            .await
            .expect("delete must be idempotent against INVALID_ACCESS_TOKEN");
    }

    /// /item/remove returning ITEM_NOT_FOUND must also be tolerated.
    #[tokio::test]
    async fn test_delete_tolerates_item_not_found() {
        use serde_json::json;
        use wiremock::matchers::{method, path};
        use wiremock::{Mock, MockServer, ResponseTemplate};

        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/item/remove"))
            .respond_with(ResponseTemplate::new(400).set_body_json(json!({
                "error_type": "ITEM_ERROR",
                "error_code": "ITEM_NOT_FOUND",
                "error_message": "the item does not exist",
                "display_message": null,
                "request_id": "req-gone"
            })))
            .mount(&server)
            .await;

        let client = Arc::new(PlaidClient::new_without_auth(&server.uri()));
        let integration = PlaidIntegration::new(
            client,
            delete_test_config(),
            Arc::new(InstitutionMapping::new(HashMap::new())),
            Arc::new(Metrics::default()),
        );

        integration
            .delete(&authorized_provider_data())
            .await
            .expect("delete must be idempotent against ITEM_NOT_FOUND");
    }

    /// Other Plaid API errors must still surface — only the "already gone"
    /// error codes are tolerated.
    #[tokio::test]
    async fn test_delete_propagates_unexpected_api_error() {
        use serde_json::json;
        use wiremock::matchers::{method, path};
        use wiremock::{Mock, MockServer, ResponseTemplate};

        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/item/remove"))
            .respond_with(ResponseTemplate::new(500).set_body_json(json!({
                "error_type": "API_ERROR",
                "error_code": "INTERNAL_SERVER_ERROR",
                "error_message": "internal Plaid error",
                "display_message": null,
                "request_id": "req-500"
            })))
            .mount(&server)
            .await;

        let client = Arc::new(PlaidClient::new_without_auth(&server.uri()));
        let integration = PlaidIntegration::new(
            client,
            delete_test_config(),
            Arc::new(InstitutionMapping::new(HashMap::new())),
            Arc::new(Metrics::default()),
        );

        let result = integration.delete(&authorized_provider_data()).await;
        assert!(result.is_err(), "non-tolerated errors must propagate");
    }

    /// Consents that never reached Authorized have no access_token. delete()
    /// must no-op rather than error or attempt the call.
    #[tokio::test]
    async fn test_delete_noop_when_no_access_token() {
        let client = Arc::new(PlaidClient::new_without_auth("http://unused"));
        let integration = PlaidIntegration::new(
            client,
            delete_test_config(),
            Arc::new(InstitutionMapping::new(HashMap::new())),
            Arc::new(Metrics::default()),
        );

        let mut data = authorized_provider_data();
        data.access_token = None;

        integration
            .delete(&data)
            .await
            .expect("delete must be a no-op when access_token is absent");
    }
}
