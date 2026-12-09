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
use bdp_integration::bank_identifier::{BankIdentifier, BankIdentifierScheme};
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
    AccountIntegration, BatchInfo, BatchLoadingState, ChangeBatch, ConsentIntegration, Direction,
    LoadingOptions, RawBatch, RawLoadingOptions, RawRecord, RawTransactionIntegration,
    TransactionSyncIntegration,
};

use crate::client::{
    AuthGetResponse, CreateLinkTokenRequest, PlaidAccount, PlaidClient, PlaidError, PlaidItem,
    PlaidTransaction, TransactionsUpdateStatus,
};
use crate::config::PlaidConfig;
use crate::cursor::{compute_scope_hash, PlaidCursorState};
use bdp_sync_adapter::cursor::{cursor_day, CursorKeys};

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
    /// The request's cursor, not yet authenticated: the first page decodes
    /// it under the enclave-held cursor key, checks its day (RFC-0019 B3),
    /// and fills the two fields above from it.
    pub(crate) incoming_cursor: Option<String>,
}

impl BatchInfo for PlaidBatchInfo {
    fn try_from_after(after: After) -> Result<Self, DomainError> {
        match after {
            After::Cursor(cursor) => Ok(PlaidBatchInfo {
                plaid_cursor: None,
                scope_hash: 0,
                incoming_cursor: Some(cursor),
            }),
            After::StartDate(_) => Ok(PlaidBatchInfo {
                plaid_cursor: None,
                scope_hash: 0,
                incoming_cursor: None,
            }),
        }
    }
}

// ── PlaidIntegration ──────────────────────────────────────────────────

/// Plaid provider integration (Path B — Native Sync).
///
/// Implements:
/// - [`ConsentIntegration`] — Plaid Hosted Link consent flow
/// - [`AccountIntegration`] — Plaid `/accounts/get`
/// - [`TransactionSyncIntegration`] — Plaid `/transactions/sync` (Path B),
///   unfiltered: the server syncs through
///   [`PlaidDateRangeFilter`](crate::date_filter::PlaidDateRangeFilter),
///   which drains each account's own stream (RFC-0020)
pub struct PlaidIntegration {
    client: Arc<PlaidClient>,
    config: PlaidConfig,
    metrics: Arc<Metrics>,
    /// The enclave-held key the sync cursors are tagged under (RFC-0019 B3);
    /// empty unless set with [`with_cursor_keys`](Self::with_cursor_keys).
    cursor_keys: CursorKeys,
}

impl PlaidIntegration {
    /// Create a new Plaid integration.
    pub fn new(client: Arc<PlaidClient>, config: PlaidConfig, metrics: Arc<Metrics>) -> Self {
        Self {
            client,
            config,
            metrics,
            cursor_keys: CursorKeys::empty(),
        }
    }

    /// Issue and read sync cursors under `cursor_keys`, the slot the boot
    /// installs the enclave-held key into.
    #[must_use]
    pub fn with_cursor_keys(mut self, cursor_keys: CursorKeys) -> Self {
        self.cursor_keys = cursor_keys;
        self
    }
}

// ── ConsentIntegration ────────────────────────────────────────────────

impl ConsentIntegration for PlaidIntegration {
    type ProviderData = PlaidProviderData;

    fn initialize(
        &self,
        institution_id: &str,
        // Unused: Plaid Link country coverage comes from the deployment's
        // `jurisdiction` config, not from the per-consent country.
        _country_code: &str,
        installation_id: &str,
        redirect_url: &str,
        locale: &str,
    ) -> impl std::future::Future<Output = Result<(ConsentInitResult, PlaidProviderData), DomainError>>
           + Send {
        let client = Arc::clone(&self.client);
        let config = self.config.clone();
        // The caller-supplied institution_id is trusted and persisted by the
        // orchestration layer; it is not sent to Plaid (a legacy field
        // incompatible with Hosted Link) — the user picks the institution in
        // the Link UI and the callback records the actual selection.
        let institution_id = institution_id.to_string();
        let installation_id = installation_id.to_string();
        // redirect_url not used: Plaid Hosted Link uses callback_url from config
        let _ = redirect_url;
        let locale = locale.to_string();

        async move {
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

            let codes = config.country_codes();
            let response = client
                .create_link_token(&CreateLinkTokenRequest {
                    client_user_id: &installation_id,
                    // Auth wherever the institution supports it, so the bank's
                    // OAuth flow asks for account-number access and a checking
                    // or savings account yields its real bank identifier. Not
                    // in `products`: that would make Link offer only accounts
                    // Auth covers, and hide card accounts and card-only
                    // institutions, which are identified by Plaid's own
                    // institution id instead (`resolve_bank_identifier`).
                    products: &["transactions"],
                    additional_consented_products: &[],
                    required_if_supported_products: &["auth"],
                    account_filters: LINKABLE_ACCOUNTS,
                    country_codes: codes.as_slice(),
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

            // Bank-identifier scheme is derived from the deployment
            // jurisdiction (no consent-level BIC fallback). Per-account
            // resolution happens adhoc at sync time via /auth/get; see
            // [`PlaidIntegration::resolve_bank_identifier`].
            let bank_identifier_scheme = Some(config.bank_identifier_scheme());

            let provider_data = PlaidProviderData {
                access_token: None,
                item_id: None,
                link_token: Some(response.link_token),
                client_user_id: installation_id,
                institution_id: None,
                available_account_ids: Vec::new(),
                // The `bic` field is retained on the bincode struct layout
                // for backward compatibility with previously persisted
                // records (acceptance criterion: bincode layout unchanged).
                // It is no longer written or read for bank-identifier
                // resolution.
                bic: None,
                consent_id: Some(consent_id.clone()),
                reconfirm_by: None,
                last_confirmed_at: None,
            };

            // Determine consent features based on jurisdiction. Only the
            // US deployment supports consent extension (via reauthorization).
            let mut features = Vec::new();
            if config.jurisdiction == "US" {
                features.push(ConsentFeature::Extension);
                debug!(
                    institution_id = %institution_id,
                    "US jurisdiction: Extension feature enabled for this consent",
                );
            }

            info!(
                %consent_id,
                institution_id = %institution_id,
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
                // An Item can still read clean past the expiry Plaid announced;
                // the consent ends at that time all the same.
                None => Ok(ConsentRefreshResult {
                    status: match response.item.consent_expiration_time {
                        Some(expiry) if expiry <= Utc::now() => ConsentRecordStatus::Expired,
                        _ => ConsentRecordStatus::Authorized,
                    },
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

                    Ok(ConsentRefreshResult {
                        // ITEM errors are encapsulated as a generic provider error
                        // so an Error consent always carries a code (matching the
                        // webhook path); ITEM_LOGIN_REQUIRED is Reauthorization-
                        // Required, not Error, so it keeps none.
                        error_code: ConsentErrorCode::from_status(&status),
                        status,
                        provider_data,
                        error_detail: Some(detail),
                        expires_at: None,
                    })
                }
            }
        }
    }

    /// A revoke retried after its consent write lost finds the Item already
    /// removed by the first attempt, so "already gone" counts as revoked.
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

            match client.item_remove(access_token).await {
                Ok(()) => {
                    info!(item_id = ?provider_data.item_id, "Plaid Item removed");
                    Ok(())
                }
                Err(PlaidError::Api { ref error_code, .. })
                    if error_code == "INVALID_ACCESS_TOKEN" || error_code == "ITEM_NOT_FOUND" =>
                {
                    info!(
                        item_id = ?provider_data.item_id,
                        %error_code,
                        "Plaid Item already gone; treating revoke as success",
                    );
                    Ok(())
                }
                Err(e) => Err(plaid_to_domain(e)),
            }
        }
    }

    /// Plaid uses `/item/remove` for both revoke and delete. By the time the
    /// deletion-cleanup workflow runs, the item has already been removed at
    /// revocation, so `/item/remove` returns `INVALID_ACCESS_TOKEN` (or
    /// `ITEM_NOT_FOUND`).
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

            // Create link token in update mode (passing existing access_token).
            // Where the institution supports Auth, ask for it again: Plaid's
            // documented ACCESS_NOT_GRANTED remedy (Update Mode Product
            // Validation), so a user who withheld account numbers can grant
            // them. Plaid refuses the product for an Item whose institution
            // has no Auth (a card issuer), so it is not asked for there.
            let item = client
                .item_get(access_token)
                .await
                .map_err(plaid_to_domain)?
                .item;
            let products: &[&str] = if item_offers_auth(&item) {
                &["auth"]
            } else {
                &[]
            };
            let codes = config.country_codes();
            let response = client
                .create_link_token(&CreateLinkTokenRequest {
                    client_user_id: &provider_data.client_user_id,
                    products,
                    additional_consented_products: &[],
                    required_if_supported_products: &[],
                    account_filters: &[],
                    country_codes: codes.as_slice(),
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
            let codes = config.country_codes();
            let response = this_client
                .create_link_token(&CreateLinkTokenRequest {
                    client_user_id: &provider_data.client_user_id,
                    products: &[],
                    // Retro-grants Plaid-side auth consent to pre-existing Items.
                    additional_consented_products: &["auth"],
                    // Forbidden in update mode.
                    required_if_supported_products: &[],
                    account_filters: &[],
                    country_codes: codes.as_slice(),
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

    /// Plaid registers the `item_id` in the provider_ref index at the
    /// authorization callback (for O(1) webhook lookup), so that is the key to
    /// drop when the consent is deleted. `None` before authorization, when no
    /// entry exists yet.
    fn provider_ref(&self, provider_data: &PlaidProviderData) -> Option<String> {
        provider_data.item_id.clone()
    }

    /// The account's bank identifier: the real one wherever Plaid can get
    /// it, Plaid's own institution id where it cannot.
    ///
    /// - A checking, savings or cash-management account at an Item whose
    ///   institution supports Auth must yield its routing number (or the bank
    ///   code of its IBAN) under the deployment's scheme. A user who withheld
    ///   the numbers (`ACCESS_NOT_GRANTED`), or an account Auth has no entry
    ///   for, fails with [`DomainError::BankIdentifierUnavailable`]: recovering
    ///   the consent asks for them again.
    /// - A prepaid account yields its numbers where Auth has them.
    /// - Any other account (a card, PayPal), a prepaid account without
    ///   numbers, and every account at an institution without Auth is
    ///   identified as `plaid:<institution_id>`: the bank issues no identifier
    ///   Plaid can read for it.
    ///
    /// A transient failure of any call fails the resolution; it never falls
    /// back, or one account's identifier would change with the weather.
    ///
    /// The scheme of a real identifier is this deployment's
    /// ([`PlaidConfig::bank_identifier_scheme`]), the one every consent here
    /// is created with, so `_scheme` adds nothing.
    async fn resolve_bank_identifier(
        &self,
        provider_data: &Self::ProviderData,
        _scheme: BankIdentifierScheme,
        consent_id: &str,
        institution_id: &str,
        account_id: &str,
    ) -> Result<Option<BankIdentifier>, DomainError> {
        // Defensive guard: an empty `account_id` cannot match any Plaid
        // response entry; short-circuit without making an HTTP call
        // (Security R2 — minimize requests carrying sensitive tokens).
        if account_id.is_empty() {
            return Ok(None);
        }

        let Some(access_token) = provider_data.access_token.as_deref() else {
            return Ok(None);
        };

        // Metric: provider_api_calls_total / provider_api_latency_seconds
        // labeled (provider="plaid", operation="resolve_bank_identifier"),
        // over the whole resolution.
        let op_label = ProviderOpLabel {
            provider: "plaid".into(),
            operation: "resolve_bank_identifier".into(),
        };
        self.metrics
            .provider_api_calls_total
            .get_or_create(&op_label)
            .inc();
        let start = Instant::now();
        let resolved = self
            .resolve_account_bank_identifier(
                access_token,
                provider_data,
                consent_id,
                institution_id,
                account_id,
            )
            .await;
        self.metrics
            .provider_api_latency_seconds
            .get_or_create(&op_label)
            .observe(start.elapsed().as_secs_f64());
        resolved.map(Some)
    }
}

/// Returns the per-account bank-identifier value for the active scheme,
/// or `None` if the account has no entry / the IBAN is unparseable.
///
/// **Trust boundary (Security R4):** This function reads `routing` and
/// `iban` values from the Plaid response and returns them at face
/// value (no checksum validation). This is safe because:
///   1. The Plaid `access_token` passed to `/auth/get` is bound to a
///      single Item/institution by Plaid's authorization flow.
///   2. The institution itself was pre-validated against
///      `PlaidConfig.institution_mapping` at consent initialization,
///      so only operator-allow-listed institutions can populate this
///      response.
///   3. Plaid's infrastructure is the only source of these values;
///      response-substitution requires Plaid-side compromise.
///
/// Any further validation (RTN checksum, IBAN structural checks beyond
/// the `iban` crate's parse) would only catch transmission errors, not
/// adversarial input, and is out of scope per the user's spec
/// ("aba taken at face value, no checksum").
///
/// `pub(crate)` so unit tests in `mod tests` can reach it.
pub(crate) fn pick_account_bank_identifier(
    scheme: BankIdentifierScheme,
    auth: &AuthGetResponse,
    account_id: &str,
) -> Option<String> {
    match scheme {
        BankIdentifierScheme::Aba => auth
            .numbers
            .ach
            .iter()
            .find(|n| n.account_id == account_id)
            // Face-value, no checksum — see trust-boundary comment above.
            .map(|n| n.routing.clone()),
        BankIdentifierScheme::Dbc => {
            let entry = auth
                .numbers
                .international
                .iter()
                .find(|n| n.account_id == account_id)?;
            // Mirror Yapily's IBAN → "{country}:{bank_identifier}" logic.
            let iban = entry.iban.parse::<iban::Iban>().ok()?;
            let country_code = iban.country_code();
            let bban = iban.bban();
            let bank_id_part = bban.bank_identifier()?;
            Some(format!("{country_code}:{bank_id_part}"))
        }
        // Unreachable in practice — startup `validate()` accepts only
        // jurisdictions that map to `Aba` or `Dbc`. Reaching this arm is a
        // contract violation; covered by a unit test.
        other => {
            unreachable!("pick_account_bank_identifier called with unsupported scheme {other:?}")
        }
    }
}

// ── AccountIntegration ────────────────────────────────────────────────

impl PlaidIntegration {
    /// The body of [`ConsentIntegration::resolve_bank_identifier`] for an
    /// authorized consent (rules there).
    async fn resolve_account_bank_identifier(
        &self,
        access_token: &str,
        provider_data: &PlaidProviderData,
        consent_id: &str,
        institution_id: &str,
        account_id: &str,
    ) -> Result<BankIdentifier, DomainError> {
        let unavailable = |reason: &str| DomainError::BankIdentifierUnavailable {
            consent_id: consent_id.to_string(),
            institution_id: institution_id.to_string(),
            account_id: account_id.to_string(),
            reason: reason.to_string(),
        };
        let failed = |call: &'static str| {
            move |e: PlaidError| {
                warn!(account_id, error = %e, "Plaid {call} failed during bank identifier resolution");
                plaid_to_domain(e)
            }
        };

        let item = self
            .client
            .item_get(access_token)
            .await
            .map_err(failed("/item/get"))?
            .item;
        let accounts = self
            .client
            .accounts_get(access_token)
            .await
            .map_err(failed("/accounts/get"))?
            .accounts;
        let Some(account) = accounts.iter().find(|a| a.account_id == account_id) else {
            warn!(
                consent_id,
                institution_id, account_id, "Account is not on the Plaid Item"
            );
            return Err(unavailable("account not on the Plaid Item"));
        };

        let coverage = auth_coverage(account);
        if coverage != AuthCoverage::None && item_offers_auth(&item) {
            let scheme = self.config.bank_identifier_scheme();
            let numbers = match self
                .client
                .auth_get(access_token, &[account_id.to_string()])
                .await
            {
                Ok(auth) => pick_account_bank_identifier(scheme, &auth, account_id),
                // The user did not share the account's numbers. They exist,
                // so the account is not identified any other way: recovery
                // asks for them again.
                Err(PlaidError::Api { error_code, .. }) if error_code == "ACCESS_NOT_GRANTED" => {
                    warn!(
                        consent_id,
                        institution_id, account_id, "Plaid account numbers were not shared"
                    );
                    return Err(unavailable(
                        "account numbers not shared (ACCESS_NOT_GRANTED); recover the consent",
                    ));
                }
                // Auth covers none of the Item's accounts after all.
                Err(PlaidError::Api { error_code, .. })
                    if coverage == AuthCoverage::IfNumbered && error_code == "NO_AUTH_ACCOUNTS" =>
                {
                    None
                }
                Err(e) => return Err(failed("/auth/get")(e)),
            };
            match (numbers, coverage) {
                (Some(value), _) => {
                    // Only the scheme: the identifier names the user's bank
                    // and stays out of logs like the raw IBAN / account
                    // number it comes from.
                    info!(account_id, scheme = %scheme, "Resolved per-account bank identifier from Plaid /auth/get");
                    return Ok(BankIdentifier::new(scheme, value));
                }
                (None, AuthCoverage::Required) => {
                    warn!(consent_id, institution_id, account_id, scheme = %scheme, "Plaid /auth/get has no bank identifier for the account");
                    return Err(unavailable("not in Plaid auth data"));
                }
                (None, _) => {}
            }
        }

        // No bank-issued identifier Plaid can read: Plaid's own id of the
        // institution, the freshest first.
        let institution = item
            .institution_id
            .filter(|id| !id.is_empty())
            .or_else(|| {
                provider_data
                    .institution_id
                    .clone()
                    .filter(|id| !id.is_empty())
            })
            .or_else(|| Some(institution_id.to_string()).filter(|id| !id.is_empty()));
        let Some(institution) = institution else {
            warn!(
                consent_id,
                account_id, "No Plaid institution id to identify the account by"
            );
            return Err(unavailable(
                "no Plaid institution id for an account without bank numbers",
            ));
        };
        info!(
            account_id,
            account_type = %account.account_type,
            subtype = account.subtype.as_deref().unwrap_or(""),
            "Identified Plaid account by its institution id",
        );
        Ok(BankIdentifier::new(
            BankIdentifierScheme::Plaid,
            institution,
        ))
    }
}

/// The accounts a consent can include, as Plaid types each with its
/// subtypes: deposit accounts and cards a user spends from. Link offers only
/// these (`account_filters`) and `list_accounts` lists only these, since a
/// bank's own OAuth screen can share others. Health-savings and benefit
/// (EBT) accounts are left out on purpose: their records are health and
/// benefit data.
const LINKABLE_ACCOUNTS: &[(&str, &[&str])] = &[
    (
        "depository",
        &[
            "checking",
            "savings",
            "cash management",
            "prepaid",
            "paypal",
        ],
    ),
    ("credit", &["credit card", "paypal"]),
];

/// Whether a consent can include the account (see [`LINKABLE_ACCOUNTS`]).
fn is_linkable(account: &PlaidAccount) -> bool {
    LINKABLE_ACCOUNTS.iter().any(|(account_type, subtypes)| {
        *account_type == account.account_type
            && account
                .subtype
                .as_deref()
                .is_some_and(|subtype| subtypes.contains(&subtype))
    })
}

/// How far Plaid's Auth product covers an account's numbers.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum AuthCoverage {
    /// Checking, savings and cash management: Auth returns their numbers
    /// wherever the institution supports it.
    Required,
    /// Prepaid: Auth returns numbers for some.
    IfNumbered,
    /// Cards, PayPal and the rest: Auth never does.
    None,
}

fn auth_coverage(account: &PlaidAccount) -> AuthCoverage {
    if account.account_type != "depository" {
        return AuthCoverage::None;
    }
    match account.subtype.as_deref() {
        Some("checking" | "savings" | "cash management") => AuthCoverage::Required,
        Some("prepaid") => AuthCoverage::IfNumbered,
        _ => AuthCoverage::None,
    }
}

/// Whether the Item's institution supports Auth: added to the Item, or
/// available to it.
fn item_offers_auth(item: &PlaidItem) -> bool {
    item.products
        .iter()
        .chain(&item.available_products)
        .any(|product| product == "auth")
}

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

            // Every account on the Item, whatever Auth covers: a card is
            // listed although it has no numbers (`resolve_bank_identifier`).
            let result = client.accounts_get(&consent_token).await;
            let elapsed = start.elapsed().as_secs_f64();
            metrics
                .provider_api_latency_seconds
                .get_or_create(&op_label)
                .observe(elapsed);

            let response = result.map_err(|e| {
                // Plaid signals a rejected token via HTTP 400 + an error_code
                // (it does not use 401/403); detect it by code, not status.
                if matches!(
                    &e,
                    PlaidError::Api { error_code, .. }
                        if error_code == "INVALID_ACCESS_TOKEN"
                            || error_code == "INVALID_API_KEYS"
                ) {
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

            let total = response.accounts.len();
            let accounts: Vec<Account> = response
                .accounts
                .iter()
                .filter_map(|a| {
                    if is_linkable(a) {
                        Some(Account {
                            id: a.account_id.clone(),
                            name: Some(a.name.clone()),
                            official_name: a.official_name.clone(),
                            mask: a.mask.clone(),
                            urn: None, // Plaid does not expose IBAN externally
                        })
                    } else {
                        // A bank's own OAuth screen can share accounts Link
                        // does not offer (loans, investments, health savings).
                        warn!(
                            account_id = %a.account_id,
                            account_type = %a.account_type,
                            subtype = a.subtype.as_deref().unwrap_or(""),
                            "Skipping Plaid account of a type consents do not include",
                        );
                        None
                    }
                })
                .collect();

            debug!(
                total,
                included = accounts.len(),
                "Plaid accounts fetched via /accounts/get",
            );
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
        let cursor_keys = self.cursor_keys.clone();
        let consent_id = consent_id.to_string();
        let account_id = account_id.to_string();
        let consent_token = consent_token.to_string();

        async move {
            // Bank identifier resolved from LoadingOptions (populated by the
            // orchestration layer from ConsentOperations::get_bank_identifier).
            let bank_id_str = options
                .bank_identifier
                .as_ref()
                .map(BankIdentifier::to_wire_string)
                .unwrap_or_default();
            let mut batch_info = options.batch_info;
            let worldwide_day = options.worldwide_day;

            // The request's cursor: one this enclave issued, for this
            // consent and account, by the sync of an earlier day (RFC-0019
            // B3). Checked before anything is fetched.
            if let Some(incoming) = batch_info.incoming_cursor.take() {
                let state = PlaidCursorState::decode(&incoming, &cursor_keys)?;
                if !state.validate_scope(&consent_id, &account_id) {
                    return Err(DomainError::InvalidCursor {
                        message: "Cursor scope does not match request (consent_id/account_id)"
                            .into(),
                    });
                }
                state.ensure_before(&consent_id, worldwide_day)?;
                batch_info.plaid_cursor = state.resume_from();
                batch_info.scope_hash = state.scope_hash;
            }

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
                    None,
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
                // Plaid's /transactions/sync omits a usable account scope on
                // removals, so we cannot filter them by `account_id` the way
                // added/modified transactions are filtered above. We therefore
                // emit every removal, including ones for sibling accounts on
                // the same Item. This is safe: downstream stages key on the
                // transaction id and no-op on ids they don't track, so a
                // cross-account removal simply has no effect for this account.
                let id = removed.transaction_id.clone();
                let id_hash = Sha256::digest(id.as_bytes()).into();
                changes.push(TransactionChange::Removed { id, id_hash });
            }

            // Determine pagination state
            let state = if sync_response.has_more {
                BatchLoadingState::HasMore(PlaidBatchInfo {
                    plaid_cursor: Some(sync_response.next_cursor),
                    scope_hash: compute_scope_hash(&consent_id, &account_id),
                    incoming_cursor: None,
                })
            } else {
                let cursor_state = PlaidCursorState::new_from_consent(
                    sync_response.next_cursor,
                    &consent_id,
                    &account_id,
                    cursor_day(worldwide_day)?,
                );
                metrics.provider_cursor_transitions_total.inc();
                BatchLoadingState::Finished(cursor_state.encode(&cursor_keys)?)
            };

            Ok(ChangeBatch { changes, state })
        }
    }
}

// ── RawTransactionIntegration ─────────────────────────────────────────

/// Transactions asked for per `/transactions/get` page: the endpoint's
/// maximum.
const RAW_PAGE_COUNT: u64 = 500;

/// A raw read's position in Plaid's list: the offset of the next page.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PlaidRawPage {
    pub offset: u64,
}

impl PlaidIntegration {
    /// Refuse a raw read until Plaid has pulled the Item's full history.
    ///
    /// The status comes from one `/transactions/sync` call with no cursor
    /// and a single record. Its cursor is dropped: the stored stream of the
    /// sync (RFC-0020) is neither read nor written.
    async fn require_history_loaded(
        &self,
        consent_id: &str,
        account_id: &str,
        consent_token: &str,
    ) -> Result<(), DomainError> {
        let op_label = ProviderOpLabel {
            provider: "plaid".into(),
            operation: "load_raw_status".into(),
        };
        self.metrics
            .provider_api_calls_total
            .get_or_create(&op_label)
            .inc();
        let api_start = Instant::now();
        let result = self
            .client
            .transactions_sync(consent_token, None, Some(1), Some(account_id))
            .await;
        self.metrics
            .provider_api_latency_seconds
            .get_or_create(&op_label)
            .observe(api_start.elapsed().as_secs_f64());

        let status = result
            .map_err(|e| self.raw_error_to_domain(e, consent_id))?
            .transactions_update_status;
        match status {
            TransactionsUpdateStatus::NotReady
            | TransactionsUpdateStatus::InitialUpdateComplete => {
                info!(
                    consent_id,
                    account_id,
                    ?status,
                    "Plaid raw read refused: the historical pull is not complete",
                );
                Err(DomainError::TemporarilyUnavailable {
                    message: "Plaid has not finished pulling this Item's transaction history"
                        .into(),
                })
            }
            // An unknown status is not held against the read: Plaid gives
            // it when it cannot tell, and waiting on it could wait forever.
            TransactionsUpdateStatus::HistoricalUpdateComplete
            | TransactionsUpdateStatus::Unknown => Ok(()),
        }
    }

    /// Map a Plaid error of a raw read as the sync maps it, and count it.
    fn raw_error_to_domain(&self, e: PlaidError, consent_id: &str) -> DomainError {
        if let Some(class) = plaid_error_status_class(&e) {
            self.metrics
                .provider_api_errors_total
                .get_or_create(&ProviderErrorLabel {
                    provider: "plaid".into(),
                    operation: "load_raw".into(),
                    status_class: class.to_string(),
                })
                .inc();
        }
        if e.is_item_login_required() {
            self.metrics
                .provider_auth_failures_total
                .get_or_create(&ProviderReasonLabel {
                    provider: "plaid".into(),
                    reason: "item_login_required".into(),
                })
                .inc();
            DomainError::ReauthorizationRequired {
                consent_id: consent_id.to_string(),
            }
        } else if e.is_product_not_ready() {
            // Plaid has not finished its first pull of the Item: the same
            // read succeeds once it has.
            DomainError::TemporarilyUnavailable {
                message: "Plaid has not finished its first pull of this Item's transactions".into(),
            }
        } else {
            plaid_to_domain(e)
        }
    }
}

impl RawTransactionIntegration for PlaidIntegration {
    type Page = PlaidRawPage;

    /// Loads one page of the range from `/transactions/get` (RFC-0021).
    ///
    /// Not `/transactions/sync`: this endpoint takes the range, has no
    /// cursor, and so cannot touch the stream a sync reads (RFC-0020). It
    /// takes calendar dates, both inclusive: the UTC dates of the range's
    /// bounds. The caller applies the exact bounds.
    async fn load_raw(
        &self,
        consent_id: &str,
        account_id: &str,
        consent_token: &str,
        options: RawLoadingOptions<PlaidRawPage>,
    ) -> Result<RawBatch<PlaidRawPage>, DomainError> {
        let bank_id_str = options
            .bank_identifier
            .as_ref()
            .map(BankIdentifier::to_wire_string)
            .unwrap_or_default();
        let offset = options.page.map_or(0, |page| page.offset);
        let start_date = options.start_timestamp.date_naive();
        let end_date = options.end_timestamp.date_naive();

        // Plaid pulls recent history first and the rest later, and
        // `/transactions/get` returns whatever is loaded without saying
        // which. A read that starts in that gap would return a short
        // history as if it were complete, so the first page waits for the
        // historical pull.
        if options.page.is_none() {
            self.require_history_loaded(consent_id, account_id, consent_token)
                .await?;
        }

        let op_label = ProviderOpLabel {
            provider: "plaid".into(),
            operation: "load_raw".into(),
        };
        self.metrics
            .provider_api_calls_total
            .get_or_create(&op_label)
            .inc();
        let api_start = Instant::now();

        let result = self
            .client
            .transactions_get(
                consent_token,
                account_id,
                start_date,
                end_date,
                RAW_PAGE_COUNT,
                offset,
            )
            .await;

        self.metrics
            .provider_api_latency_seconds
            .get_or_create(&op_label)
            .observe(api_start.elapsed().as_secs_f64());

        let response = result.map_err(|e| self.raw_error_to_domain(e, consent_id))?;

        let returned = response.transactions.len() as u64;
        let read = offset.saturating_add(returned);
        // An empty page ends the read whatever the total says: the offset
        // would not advance.
        let next = (returned > 0 && read < response.total_transactions)
            .then_some(PlaidRawPage { offset: read });

        // The request names the account; the filter is a backstop for a
        // response that carries a sibling account's record all the same.
        //
        // A record that cannot be mapped (a currency outside ISO 4217, a
        // date that does not parse) is left out with a warning. Failing the
        // page would fail every read of a range that holds it.
        let records = response
            .transactions
            .iter()
            .filter(|tx| tx.account_id == account_id)
            .filter_map(|tx| match plaid_transaction_to_raw(tx, &bank_id_str) {
                Ok(record) => Some(record),
                Err(e) => {
                    warn!(consent_id, account_id, tx_id = %tx.transaction_id, error = %e, "Skipping unmappable Plaid transaction");
                    None
                }
            })
            .collect::<Vec<_>>();

        info!(
            consent_id,
            account_id,
            offset,
            returned,
            total = response.total_transactions,
            has_more = next.is_some(),
            "Plaid raw transaction page loaded",
        );

        Ok(RawBatch { records, next })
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
    plaid_transaction_to_raw(tx, bank_identifier).map(|record| record.transaction)
}

/// Convert a Plaid transaction to a raw record (RFC-0021): the domain
/// `Transaction` and the direction the sign of the reported amount gave,
/// before the amount lost it. Plaid reports money leaving the account as a
/// positive amount; a zero amount has no direction.
pub(crate) fn plaid_transaction_to_raw(
    tx: &PlaidTransaction,
    bank_identifier: &str,
) -> Result<RawRecord, DomainError> {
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
        .map_err(|e| DomainError::Internal {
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

    let direction = if amount.base == 0 && amount.atto == 0 {
        Direction::Unspecified
    } else if tx.amount > 0.0 {
        Direction::Outflow
    } else {
        Direction::Inflow
    };

    Ok(RawRecord {
        transaction: Transaction::new(
            tx.transaction_id.clone(),
            bank_identifier.to_string(),
            amount,
            initiation_date,
            Some(settlement_date),
            tx.name.clone(),
            status,
            is_spending,
            is_mutable,
        ),
        direction,
    })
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
        // INVALID_REQUEST means the request itself is malformed (HTTP 400),
        // so it maps to INVALID_ARGUMENT and callers must not retry it.
        PlaidError::Api {
            error_type,
            error_code,
            message,
            ..
        } if error_type == "INVALID_REQUEST" => DomainError::InvalidRequest {
            message: format!("Plaid {error_type}/{error_code}: {message}"),
        },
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
    use bdp_exchange_rate::ExchangeRateConfig;
    use bdp_fingerprint::FingerprintConfig;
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

    /// RFC-0021: Plaid reports an outflow as a positive amount; a zero
    /// amount has no direction.
    #[test]
    fn test_raw_direction_is_the_sign_of_the_reported_amount() {
        for (amount, direction) in [
            (42.5, Direction::Outflow),
            (-1500.0, Direction::Inflow),
            (0.0, Direction::Unspecified),
        ] {
            let record = plaid_transaction_to_raw(&make_tx("tx", amount, false), "").unwrap();
            assert_eq!(record.direction, direction, "{amount}");
        }
    }

    /// The sync's mapper is the raw one without the direction: the same
    /// transaction, so the same content hash.
    #[test]
    fn test_raw_mapping_keeps_the_sync_transaction() {
        let tx = make_tx("tx", -42.5, true);
        let synced = plaid_transaction_to_domain(&tx, "aba:021000021").unwrap();
        let raw = plaid_transaction_to_raw(&tx, "aba:021000021").unwrap();
        assert_eq!(raw.transaction.content_hash, synced.content_hash);
        assert_eq!(raw.transaction.id_hash, synced.id_hash);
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
    fn test_batch_info_carries_the_cursor_to_the_first_page() {
        let encoded =
            PlaidCursorState::new_from_consent("plaid-cursor-abc".into(), "c-1", "a-2", 20_260_910)
                .encode(&crate::cursor::test_keys())
                .unwrap();

        let info = PlaidBatchInfo::try_from_after(After::Cursor(encoded.clone())).unwrap();
        assert_eq!(info.incoming_cursor.as_deref(), Some(encoded.as_str()));
        assert!(info.plaid_cursor.is_none());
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
    fn test_plaid_error_mapping_invalid_request() {
        let err = PlaidError::Api {
            error_type: "INVALID_REQUEST".into(),
            error_code: "INVALID_FIELD".into(),
            message: "cursor must be a properly formatted string".into(),
            http_status: 400,
        };
        let domain = plaid_to_domain(err);
        match domain {
            DomainError::InvalidRequest { message } => {
                assert!(message.contains("INVALID_REQUEST"));
                assert!(message.contains("INVALID_FIELD"));
            }
            other => panic!("Expected InvalidRequest, got: {other:?}"),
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
            jurisdiction: "US".into(),
            upstream_ca_file: None,
            language: "en".into(),
            grpc: Default::default(),
            store: Default::default(),
            commitment: Default::default(),
            tee: Default::default(),
            fingerprint: FingerprintConfig::new("127.0.0.1:9090").expect("valid endpoint"),
            exchange_rate: ExchangeRateConfig::new("127.0.0.1:9091").expect("valid endpoint"),
            callback_listen_address: "[::1]:8081".into(),
            callback_url: "https://example.com/callback".into(),
            webhook_url: None,
            consent: Default::default(),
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
            jurisdiction: "US".into(),
            upstream_ca_file: None,
            language: "en".into(),
            grpc: Default::default(),
            store: Default::default(),
            commitment: Default::default(),
            tee: Default::default(),
            fingerprint: FingerprintConfig::new("127.0.0.1:9090").expect("valid endpoint"),
            exchange_rate: ExchangeRateConfig::new("127.0.0.1:9091").expect("valid endpoint"),
            callback_listen_address: "[::1]:8081".into(),
            callback_url: "http://localhost:8081/callback".into(),
            webhook_url: None,
            consent: Default::default(),
            management: ManagementConfig::default(),
        };

        let integration = PlaidIntegration::new(client, config, Arc::new(Metrics::new()));

        let result = integration
            .initialize(
                "ins_109508",
                "US",
                "install-1",
                "http://redirect.example.com",
                "en",
            )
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
        // The BIC-set block has been deleted (per-account adhoc resolution
        // supersedes the consent-level BIC fallback). The `bic` field is
        // retained on the struct for bincode layout stability but is no
        // longer written at initialize time.
        assert!(
            provider_data.bic.is_none(),
            "bic must not be written at initialize after consent-level fallback removal"
        );

        // Verify the request body did NOT contain institution_id
        let received = server.received_requests().await.unwrap();
        assert_eq!(received.len(), 1);
        let body: serde_json::Value = serde_json::from_slice(&received[0].body).unwrap();
        assert!(
            body.get("institution_id").is_none(),
            "request body must not contain institution_id, got: {body}"
        );
    }

    /// Verify that `initialize()` accepts any caller-supplied institution id:
    /// the value is trusted, never validated against configuration.
    #[tokio::test]
    async fn test_initialize_accepts_any_institution_id() {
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
            .expect(1)
            .mount(&server)
            .await;

        let client = Arc::new(PlaidClient::new_without_auth(&server.uri()));

        let config = PlaidConfig {
            #[cfg(feature = "devmode")]
            api_base_url: None,
            client_id: "test-client".into(),
            secret: "test-secret".into(),
            jurisdiction: "US".into(),
            upstream_ca_file: None,
            language: "en".into(),
            grpc: Default::default(),
            store: Default::default(),
            commitment: Default::default(),
            tee: Default::default(),
            fingerprint: FingerprintConfig::new("127.0.0.1:9090").expect("valid endpoint"),
            exchange_rate: ExchangeRateConfig::new("127.0.0.1:9091").expect("valid endpoint"),
            callback_listen_address: "[::1]:8081".into(),
            callback_url: "http://localhost:8081/callback".into(),
            webhook_url: None,
            consent: Default::default(),
            management: ManagementConfig::default(),
        };

        let integration = PlaidIntegration::new(client, config, Arc::new(Metrics::new()));

        let result = integration
            .initialize(
                "ins_never_seen_before",
                "US",
                "install-1",
                "http://redirect.example.com",
                "en",
            )
            .await;

        assert!(
            result.is_ok(),
            "any institution id must be accepted, got: {result:?}"
        );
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
            jurisdiction: "US".into(),
            upstream_ca_file: None,
            language: "en".into(),
            grpc: Default::default(),
            store: Default::default(),
            commitment: Default::default(),
            tee: Default::default(),
            fingerprint: FingerprintConfig::new("127.0.0.1:9090").expect("valid endpoint"),
            exchange_rate: ExchangeRateConfig::new("127.0.0.1:9091").expect("valid endpoint"),
            callback_listen_address: "[::1]:8081".into(),
            callback_url: "http://localhost:8081/callback".into(),
            webhook_url: None,
            consent: Default::default(),
            management: Default::default(),
        };
        let integration = PlaidIntegration::new(client, config, Arc::new(Metrics::default()));

        let (init_result, _) = integration
            .initialize(
                "SOME_BIC",
                "US",
                "install-1",
                "http://redirect.example.com",
                "en",
            )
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
            jurisdiction: "GB".into(),
            upstream_ca_file: None,
            language: "en".into(),
            grpc: Default::default(),
            store: Default::default(),
            commitment: Default::default(),
            tee: Default::default(),
            fingerprint: FingerprintConfig::new("127.0.0.1:9090").expect("valid endpoint"),
            exchange_rate: ExchangeRateConfig::new("127.0.0.1:9091").expect("valid endpoint"),
            callback_listen_address: "[::1]:8081".into(),
            callback_url: "http://localhost:8081/callback".into(),
            webhook_url: None,
            consent: Default::default(),
            management: Default::default(),
        };
        let integration = PlaidIntegration::new(client, config, Arc::new(Metrics::default()));

        let (init_result, _) = integration
            .initialize(
                "SOME_BIC",
                "US",
                "install-1",
                "http://redirect.example.com",
                "en",
            )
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
            jurisdiction: "US".into(),
            upstream_ca_file: None,
            language: "en".into(),
            grpc: Default::default(),
            store: Default::default(),
            commitment: Default::default(),
            tee: Default::default(),
            fingerprint: FingerprintConfig::new("127.0.0.1:9090").expect("valid endpoint"),
            exchange_rate: ExchangeRateConfig::new("127.0.0.1:9091").expect("valid endpoint"),
            callback_listen_address: "[::1]:8081".into(),
            callback_url: "http://localhost:8081/callback".into(),
            webhook_url: None,
            consent: Default::default(),
            management: Default::default(),
        };
        let integration = PlaidIntegration::new(client, config, Arc::new(Metrics::default()));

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
            jurisdiction: "US".into(),
            upstream_ca_file: None,
            language: "en".into(),
            grpc: Default::default(),
            store: Default::default(),
            commitment: Default::default(),
            tee: Default::default(),
            fingerprint: FingerprintConfig::new("127.0.0.1:9090").expect("valid endpoint"),
            exchange_rate: ExchangeRateConfig::new("127.0.0.1:9091").expect("valid endpoint"),
            callback_listen_address: "[::1]:8081".into(),
            callback_url: "http://localhost:8081/callback".into(),
            webhook_url: None,
            consent: Default::default(),
            management: Default::default(),
        };
        let integration = PlaidIntegration::new(client, config, Arc::new(Metrics::default()));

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
        mount_item(&server, &["transactions", "auth"], &[], Some("ins_3")).await;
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
            jurisdiction: "US".into(),
            upstream_ca_file: None,
            language: "en".into(),
            grpc: Default::default(),
            store: Default::default(),
            commitment: Default::default(),
            tee: Default::default(),
            fingerprint: FingerprintConfig::new("127.0.0.1:9090").expect("valid endpoint"),
            exchange_rate: ExchangeRateConfig::new("127.0.0.1:9091").expect("valid endpoint"),
            callback_listen_address: "[::1]:8081".into(),
            callback_url: "http://localhost:8081/callback".into(),
            webhook_url: None,
            consent: Default::default(),
            management: Default::default(),
        };
        let integration = PlaidIntegration::new(client, config, Arc::new(Metrics::default()));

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

    /// Extract the `products` array sent to `/link/token/create` from the
    /// mock server's recorded requests.
    async fn recorded_link_token_products(server: &wiremock::MockServer) -> serde_json::Value {
        let requests = server
            .received_requests()
            .await
            .expect("request recording is enabled");
        let request = requests
            .iter()
            .find(|r| r.url.path() == "/link/token/create")
            .expect("/link/token/create must have been called");
        let body: serde_json::Value =
            serde_json::from_slice(&request.body).expect("request body is JSON");
        body["products"].clone()
    }

    /// Re-authorization at an institution with Auth asks for it again:
    /// Plaid's documented ACCESS_NOT_GRANTED remedy (Update Mode Product
    /// Validation), so a user who withheld account numbers can share them.
    /// At an institution without Auth (a card issuer) nothing is asked for,
    /// which Plaid would refuse.
    #[tokio::test]
    async fn test_recover_asks_for_auth_where_the_institution_has_it() {
        use serde_json::json;
        use wiremock::matchers::{method, path};
        use wiremock::{Mock, MockServer, ResponseTemplate};

        for (products, available, expected) in [
            (&["transactions", "auth"][..], &[][..], json!(["auth"])),
            (&["transactions"][..], &["auth"][..], json!(["auth"])),
            (&["transactions"][..], &[][..], json!([])),
        ] {
            let server = MockServer::start().await;
            mount_item(&server, products, available, Some("ins_3")).await;
            Mock::given(method("POST"))
                .and(path("/link/token/create"))
                .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                    "link_token": "link-sandbox-recover",
                    "expiration": "2099-12-31T23:59:59Z",
                    "hosted_link_url": "https://hosted.plaid.com/link?token=recover",
                    "request_id": "req-recover-123"
                })))
                .expect(1)
                .mount(&server)
                .await;

            let integration = make_integration(&server.uri(), "US");
            integration
                .recover(&p3_provider_data(), "en")
                .await
                .expect("recover must succeed");

            assert_eq!(
                recorded_link_token_products(&server).await,
                expected,
                "products for an Item with {products:?} + available {available:?}",
            );
        }
    }

    // ── delete() idempotency ────────────────────────────────────────────────

    fn delete_test_config() -> PlaidConfig {
        PlaidConfig {
            #[cfg(feature = "devmode")]
            api_base_url: None,
            client_id: "test".into(),
            secret: "test".into(),
            jurisdiction: "US".into(),
            upstream_ca_file: None,
            language: "en".into(),
            grpc: Default::default(),
            store: Default::default(),
            commitment: Default::default(),
            tee: Default::default(),
            fingerprint: FingerprintConfig::new("127.0.0.1:9090").expect("valid endpoint"),
            exchange_rate: ExchangeRateConfig::new("127.0.0.1:9091").expect("valid endpoint"),
            callback_listen_address: "[::1]:8081".into(),
            callback_url: "http://localhost:8081/callback".into(),
            webhook_url: None,
            consent: Default::default(),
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
        let integration =
            PlaidIntegration::new(client, delete_test_config(), Arc::new(Metrics::default()));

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
        let integration =
            PlaidIntegration::new(client, delete_test_config(), Arc::new(Metrics::default()));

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
        let integration =
            PlaidIntegration::new(client, delete_test_config(), Arc::new(Metrics::default()));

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
        let integration =
            PlaidIntegration::new(client, delete_test_config(), Arc::new(Metrics::default()));

        let result = integration.delete(&authorized_provider_data()).await;
        assert!(result.is_err(), "non-tolerated errors must propagate");
    }

    /// Consents that never reached Authorized have no access_token. delete()
    /// must no-op rather than error or attempt the call.
    #[tokio::test]
    async fn test_delete_noop_when_no_access_token() {
        let client = Arc::new(PlaidClient::new_without_auth("http://unused"));
        let integration =
            PlaidIntegration::new(client, delete_test_config(), Arc::new(Metrics::default()));

        let mut data = authorized_provider_data();
        data.access_token = None;

        integration
            .delete(&data)
            .await
            .expect("delete must be a no-op when access_token is absent");
    }

    // ── revoke() idempotency ────────────────────────────────────────────────

    /// Revoke an authorized Item against a Plaid whose `/item/remove` answers
    /// `status` with `body`.
    async fn revoke_against(status: u16, body: serde_json::Value) -> Result<(), DomainError> {
        use wiremock::matchers::{method, path};
        use wiremock::{Mock, MockServer, ResponseTemplate};

        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/item/remove"))
            .respond_with(ResponseTemplate::new(status).set_body_json(body))
            .expect(1)
            .mount(&server)
            .await;

        let client = Arc::new(PlaidClient::new_without_auth(&server.uri()));
        let integration =
            PlaidIntegration::new(client, delete_test_config(), Arc::new(Metrics::default()));
        integration.revoke(&authorized_provider_data()).await
    }

    /// A revoke retried after its `/item/remove` went through finds the Item
    /// gone: the revoke succeeded.
    #[tokio::test]
    async fn test_revoke_tolerates_invalid_access_token() {
        let result = revoke_against(
            400,
            plaid_error_body(
                "INVALID_INPUT",
                "INVALID_ACCESS_TOKEN",
                "provided access token is in an invalid format",
            ),
        )
        .await;
        assert!(result.is_ok(), "{result:?}");
    }

    #[tokio::test]
    async fn test_revoke_tolerates_item_not_found() {
        let result = revoke_against(
            400,
            plaid_error_body("ITEM_ERROR", "ITEM_NOT_FOUND", "the item does not exist"),
        )
        .await;
        assert!(result.is_ok(), "{result:?}");
    }

    #[tokio::test]
    async fn test_revoke_propagates_unexpected_api_error() {
        let result = revoke_against(
            400,
            plaid_error_body(
                "INVALID_INPUT",
                "INVALID_API_KEYS",
                "invalid client_id or secret provided",
            ),
        )
        .await;
        assert!(
            matches!(result, Err(DomainError::ProviderError { .. })),
            "{result:?}"
        );
    }

    // ── Phase 3: bank-identifier resolution ─────────────────────────────────
    //
    // Helpers, `pick_account_bank_identifier` unit tests (P3-01..P3-06),
    // and the `resolve_bank_identifier` and `list_accounts` wiremock tests
    // live below. Tests that
    // assert on tracing output use `#[tracing_test::traced_test]` plus
    // `logs_contain` (the same pattern P2-16 uses in client.rs).

    use crate::client::{
        AchNumber, AuthGetResponse, AuthNumbers, InternationalNumber, PlaidAccount,
    };

    /// Realistic ABA routing number used across P3 fixtures
    /// (Chase NA US — face-value, no checksum is enforced by the trust
    /// boundary in `pick_account_bank_identifier`).
    const FIXTURE_ROUTING: &str = "021000021";

    /// Realistic GB IBAN (NatWest sandbox value) used across P3 fixtures.
    /// Cross-checked against the `iban` crate output: the parsed
    /// `country_code()` is `"GB"` and `bban().bank_identifier()` is
    /// `"NWBK"`, yielding the canonical `"GB:NWBK"` for the dbc scheme.
    const FIXTURE_IBAN: &str = "GB29NWBK60161331926819";
    const FIXTURE_IBAN_BANK_ID: &str = "GB:NWBK";

    /// Build an `AuthGetResponse` directly for the `pick_*` unit tests
    /// (no HTTP roundtrip needed).
    fn build_auth_get_response(
        accounts: Vec<(&str, &str)>,
        ach: Vec<(&str, &str)>,
        international: Vec<(&str, &str)>,
    ) -> AuthGetResponse {
        AuthGetResponse {
            accounts: accounts
                .into_iter()
                .map(|(id, name)| PlaidAccount {
                    account_id: id.to_string(),
                    name: name.to_string(),
                    official_name: None,
                    mask: Some("1234".to_string()),
                    account_type: "depository".to_string(),
                    subtype: Some("checking".to_string()),
                })
                .collect(),
            numbers: AuthNumbers {
                ach: ach
                    .into_iter()
                    .map(|(account_id, routing)| AchNumber {
                        account_id: account_id.to_string(),
                        routing: routing.to_string(),
                    })
                    .collect(),
                international: international
                    .into_iter()
                    .map(|(account_id, iban)| InternationalNumber {
                        account_id: account_id.to_string(),
                        iban: iban.to_string(),
                    })
                    .collect(),
            },
        }
    }

    /// Build a wiremock `/auth/get` JSON body. Mirrors the canonical
    /// shape used by the P2 client tests so that the response
    /// deserializes cleanly through `PlaidClient::auth_get`.
    fn auth_get_response_body(
        accounts: Vec<(&str, &str)>,
        ach: Vec<(&str, &str)>,
        international: Vec<(&str, &str)>,
    ) -> serde_json::Value {
        use serde_json::json;
        json!({
            "accounts": accounts
                .into_iter()
                .map(|(id, name)| json!({
                    "account_id": id,
                    "name": name,
                    "official_name": null,
                    "mask": "1234",
                    "type": "depository",
                    "subtype": "checking",
                    "balances": {
                        "available": 100.0,
                        "current": 110.0,
                        "limit": null,
                        "iso_currency_code": "USD",
                        "unofficial_currency_code": null
                    }
                }))
                .collect::<Vec<_>>(),
            "numbers": {
                "ach": ach.into_iter().map(|(account_id, routing)| json!({
                    "account_id": account_id,
                    "account": "0000000001",
                    "routing": routing,
                    "wire_routing": null
                })).collect::<Vec<_>>(),
                "eft": [],
                "international": international.into_iter().map(|(account_id, iban)| json!({
                    "account_id": account_id,
                    "iban": iban,
                    "bic": "NWBKGB2L"
                })).collect::<Vec<_>>(),
                "bacs": []
            },
            "item": {
                "item_id": "item-1",
                "available_products": [],
                "billed_products": ["auth"],
                "update_type": "background",
                "consent_expiration_time": null,
                "error": null,
                "webhook": null
            },
            "request_id": "req-auth-1"
        })
    }

    /// Construct a `PlaidIntegration` pointing at the supplied wiremock
    /// server URL with the requested jurisdiction.
    fn make_integration(server_uri: &str, jurisdiction: &str) -> PlaidIntegration {
        let client = Arc::new(PlaidClient::new_without_auth(server_uri));
        let config = PlaidConfig {
            #[cfg(feature = "devmode")]
            api_base_url: None,
            client_id: "test".into(),
            secret: "test".into(),
            jurisdiction: jurisdiction.into(),
            upstream_ca_file: None,
            language: "en".into(),
            grpc: Default::default(),
            store: Default::default(),
            commitment: Default::default(),
            tee: Default::default(),
            fingerprint: FingerprintConfig::new("127.0.0.1:9090").expect("valid endpoint"),
            exchange_rate: ExchangeRateConfig::new("127.0.0.1:9091").expect("valid endpoint"),
            callback_listen_address: "[::1]:8081".into(),
            callback_url: "http://localhost:8081/callback".into(),
            webhook_url: None,
            consent: Default::default(),
            management: Default::default(),
        };
        PlaidIntegration::new(client, config, Arc::new(Metrics::default()))
            .with_cursor_keys(crate::cursor::test_keys())
    }

    /// Provider data with an access_token suitable for the
    /// `resolve_bank_identifier` and `list_accounts` paths.
    fn p3_provider_data() -> PlaidProviderData {
        PlaidProviderData {
            access_token: Some("access-sandbox-p3-token".into()),
            item_id: Some("item-1".into()),
            link_token: None,
            client_user_id: "user-1".into(),
            institution_id: None,
            available_account_ids: vec![],
            bic: None,
            consent_id: Some("consent-p3".into()),
            reconfirm_by: None,
            last_confirmed_at: None,
        }
    }

    // ── Wire-format fixtures for /transactions/sync and /item/get ───────────
    //
    // `load_changes` and `refresh_consent_status` drive the progenitor-
    // generated client, so wiremock responses must satisfy the full Plaid
    // wire schema (every required-present field, nullable ones set to null).
    // Modeled on `auth_get_response_body` above.

    /// A single `/transactions/sync` transaction object with every required
    /// field populated. Nullable-but-required fields are emitted as `null`.
    fn sync_transaction_json(
        transaction_id: &str,
        account_id: &str,
        amount: f64,
    ) -> serde_json::Value {
        use serde_json::json;
        json!({
            "account_id": account_id,
            "account_owner": null,
            "amount": amount,
            "authorized_date": null,
            "authorized_datetime": null,
            "date": "2025-01-15",
            "datetime": null,
            "iso_currency_code": "USD",
            "location": {
                "address": null, "city": null, "country": null,
                "lat": null, "lon": null, "postal_code": null,
                "region": null, "store_number": null
            },
            "name": "Test Transaction",
            "payment_channel": "other",
            "payment_meta": {
                "by_order_of": null, "payee": null, "payer": null,
                "payment_method": null, "payment_processor": null,
                "ppd_id": null, "reason": null, "reference_number": null
            },
            "pending": false,
            "pending_transaction_id": null,
            "transaction_id": transaction_id,
            "unofficial_currency_code": null
        })
    }

    /// Build a `/transactions/sync` JSON body. `added`/`modified`/`removed`
    /// are `(transaction_id, account_id)` pairs.
    fn transactions_sync_response_body(
        added: Vec<(&str, &str)>,
        modified: Vec<(&str, &str)>,
        removed: Vec<(&str, &str)>,
        next_cursor: &str,
        has_more: bool,
    ) -> serde_json::Value {
        use serde_json::json;
        json!({
            "accounts": [],
            "added": added
                .into_iter()
                .map(|(id, acct)| sync_transaction_json(id, acct, 12.34))
                .collect::<Vec<_>>(),
            "modified": modified
                .into_iter()
                .map(|(id, acct)| sync_transaction_json(id, acct, 56.78))
                .collect::<Vec<_>>(),
            "removed": removed
                .into_iter()
                .map(|(id, acct)| json!({ "transaction_id": id, "account_id": acct }))
                .collect::<Vec<_>>(),
            "next_cursor": next_cursor,
            "has_more": has_more,
            "request_id": "req-sync-1",
            "transactions_update_status": "HISTORICAL_UPDATE_COMPLETE"
        })
    }

    /// Build a Plaid API error envelope (the generated `PlaidError` schema).
    /// Returned as a 4xx body to drive the `PlaidError::Api` mapping.
    fn plaid_error_body(
        error_type: &str,
        error_code: &str,
        error_message: &str,
    ) -> serde_json::Value {
        use serde_json::json;
        json!({
            "error_type": error_type,
            "error_code": error_code,
            "error_message": error_message,
            "display_message": "",
            "request_id": "req-err-1"
        })
    }

    /// Build an `/item/get` JSON body. When `error` is `Some`, it is attached
    /// as the item-level error; `consent_expiration_time` is an optional
    /// RFC3339 string.
    fn item_get_response_body(
        item_id: &str,
        consent_expiration_time: Option<&str>,
        error: Option<serde_json::Value>,
    ) -> serde_json::Value {
        use serde_json::json;
        let mut item = json!({
            "available_products": [],
            "billed_products": [],
            "consent_expiration_time": consent_expiration_time,
            "item_id": item_id,
            "update_type": "background",
            "webhook": null
        });
        if let Some(err) = error {
            item["error"] = err;
        }
        json!({ "item": item, "request_id": "req-item-1" })
    }

    /// An `/item/get` body for an Item at `institution_id` with `products`
    /// added to it and `available` not yet.
    fn item_body(
        products: &[&str],
        available: &[&str],
        institution_id: Option<&str>,
    ) -> serde_json::Value {
        let mut body = item_get_response_body("item-1", None, None);
        body["item"]["products"] = serde_json::json!(products);
        body["item"]["available_products"] = serde_json::json!(available);
        body["item"]["institution_id"] = serde_json::json!(institution_id);
        body
    }

    /// Mount `/item/get` answering [`item_body`].
    async fn mount_item(
        server: &wiremock::MockServer,
        products: &[&str],
        available: &[&str],
        institution_id: Option<&str>,
    ) {
        use wiremock::matchers::{method, path};
        use wiremock::{Mock, ResponseTemplate};
        Mock::given(method("POST"))
            .and(path("/item/get"))
            .respond_with(ResponseTemplate::new(200).set_body_json(item_body(
                products,
                available,
                institution_id,
            )))
            .mount(server)
            .await;
    }

    /// An `/accounts/get` body: `(account_id, type, subtype)` rows.
    fn accounts_get_body(accounts: &[(&str, &str, &str)]) -> serde_json::Value {
        use serde_json::json;
        json!({
            "accounts": accounts
                .iter()
                .map(|(id, account_type, subtype)| json!({
                    "account_id": id,
                    "name": format!("{subtype} account"),
                    "official_name": null,
                    "mask": "1234",
                    "type": account_type,
                    "subtype": subtype,
                    "balances": {
                        "available": 100.0,
                        "current": 110.0,
                        "limit": null,
                        "iso_currency_code": "USD",
                        "unofficial_currency_code": null
                    }
                }))
                .collect::<Vec<_>>(),
            "item": item_get_response_body("item-1", None, None)["item"],
            "request_id": "req-accounts-1"
        })
    }

    /// Mount `/accounts/get` answering [`accounts_get_body`].
    async fn mount_accounts(server: &wiremock::MockServer, accounts: &[(&str, &str, &str)]) {
        use wiremock::matchers::{method, path};
        use wiremock::{Mock, ResponseTemplate};
        Mock::given(method("POST"))
            .and(path("/accounts/get"))
            .respond_with(ResponseTemplate::new(200).set_body_json(accounts_get_body(accounts)))
            .mount(server)
            .await;
    }

    // ── load_raw (RFC-0021) ─────────────────────────────────────────────

    /// A `/transactions/get` JSON body: `(transaction_id, account_id,
    /// amount)` rows and the range's total.
    fn transactions_get_response_body(
        rows: Vec<(&str, &str, f64)>,
        total_transactions: u64,
    ) -> serde_json::Value {
        use serde_json::json;
        json!({
            "accounts": [],
            "item": item_get_response_body("item-1", None, None)["item"],
            "transactions": rows
                .into_iter()
                .map(|(id, acct, amount)| sync_transaction_json(id, acct, amount))
                .collect::<Vec<_>>(),
            "total_transactions": total_transactions,
            "request_id": "req-get-1"
        })
    }

    fn raw_options(page: Option<PlaidRawPage>) -> RawLoadingOptions<PlaidRawPage> {
        use chrono::TimeZone;
        RawLoadingOptions {
            start_timestamp: Utc.with_ymd_and_hms(2025, 1, 1, 0, 0, 0).unwrap(),
            end_timestamp: Utc.with_ymd_and_hms(2025, 4, 1, 0, 0, 0).unwrap(),
            processing_version: ProcessingVersion::current(),
            bank_identifier: Some(BankIdentifier::new(
                BankIdentifierScheme::Aba,
                "021000021".to_string(),
            )),
            page,
        }
    }

    /// What `/transactions/sync` answers to the status question of a raw read.
    fn update_status_body(status: &str) -> serde_json::Value {
        serde_json::json!({
            "accounts": [],
            "added": [],
            "modified": [],
            "removed": [],
            "next_cursor": "status-cursor",
            "has_more": false,
            "request_id": "req-status-1",
            "transactions_update_status": status
        })
    }

    /// Mount the status answer of a raw read on `server`.
    async fn mount_update_status(server: &wiremock::MockServer, status: &str, calls: u64) {
        use wiremock::matchers::{body_partial_json, method, path};
        use wiremock::{Mock, ResponseTemplate};
        Mock::given(method("POST"))
            .and(path("/transactions/sync"))
            .and(body_partial_json(serde_json::json!({
                "count": 1,
                "options": { "account_id": "acct-1" }
            })))
            .respond_with(ResponseTemplate::new(200).set_body_json(update_status_body(status)))
            .expect(calls)
            .mount(server)
            .await;
    }

    /// A raw read asks `/transactions/get` for the dates of the range and
    /// keeps both directions. It asks `/transactions/sync`
    /// for the Item's status once, before the first page only.
    #[tokio::test]
    async fn test_load_raw_reads_the_range_page_by_page() {
        use serde_json::json;
        use wiremock::matchers::{body_partial_json, method, path};
        use wiremock::{Mock, MockServer, ResponseTemplate};

        let server = MockServer::start().await;
        mount_update_status(&server, "HISTORICAL_UPDATE_COMPLETE", 1).await;
        Mock::given(method("POST"))
            .and(path("/transactions/get"))
            .and(body_partial_json(json!({
                "start_date": "2025-01-01",
                "end_date": "2025-04-01",
                "options": { "account_ids": ["acct-1"], "count": 500, "offset": 0 }
            })))
            .respond_with(
                ResponseTemplate::new(200).set_body_json(transactions_get_response_body(
                    vec![
                        ("out", "acct-1", 12.34),
                        ("in", "acct-1", -1500.0),
                        ("sibling", "acct-2", 5.0),
                    ],
                    4,
                )),
            )
            .expect(1)
            .mount(&server)
            .await;
        Mock::given(method("POST"))
            .and(path("/transactions/get"))
            .and(body_partial_json(json!({ "options": { "offset": 3 } })))
            .respond_with(
                ResponseTemplate::new(200).set_body_json(transactions_get_response_body(
                    vec![("zero", "acct-1", 0.0)],
                    4,
                )),
            )
            .expect(1)
            .mount(&server)
            .await;
        let integration = make_integration(&server.uri(), "US");

        let first = integration
            .load_raw("consent-1", "acct-1", "access-token", raw_options(None))
            .await
            .unwrap();
        let got: Vec<(&str, Direction)> = first
            .records
            .iter()
            .map(|r| (r.transaction.id.as_str(), r.direction))
            .collect();
        assert_eq!(
            got,
            [("out", Direction::Outflow), ("in", Direction::Inflow)]
        );
        assert_eq!(
            first.records[0].transaction.bank_identifier,
            "aba:021000021"
        );
        let next = first.next.expect("the first page has a successor");
        assert_eq!(next.offset, 3);

        let second = integration
            .load_raw(
                "consent-1",
                "acct-1",
                "access-token",
                raw_options(Some(next)),
            )
            .await
            .unwrap();
        assert_eq!(second.records.len(), 1);
        assert_eq!(second.records[0].direction, Direction::Unspecified);
        assert!(second.next.is_none());
    }

    /// `ITEM_LOGIN_REQUIRED` needs reauthorization, `PRODUCT_NOT_READY` is
    /// worth retrying, anything else is the provider's error.
    #[tokio::test]
    async fn test_load_raw_maps_plaid_errors() {
        use wiremock::matchers::{method, path};
        use wiremock::{Mock, MockServer, ResponseTemplate};

        for (error_type, error_code, expect) in [
            ("ITEM_ERROR", "ITEM_LOGIN_REQUIRED", "reauthorization"),
            ("ITEM_ERROR", "PRODUCT_NOT_READY", "unavailable"),
            ("API_ERROR", "INTERNAL_SERVER_ERROR", "provider"),
        ] {
            // The same mapping applies whichever of the two calls fails.
            for failing in ["/transactions/sync", "/transactions/get"] {
                let server = MockServer::start().await;
                Mock::given(method("POST"))
                    .and(path(failing))
                    .respond_with(
                        ResponseTemplate::new(400)
                            .set_body_json(plaid_error_body(error_type, error_code, "nope")),
                    )
                    .mount(&server)
                    .await;
                if failing == "/transactions/get" {
                    mount_update_status(&server, "HISTORICAL_UPDATE_COMPLETE", 1).await;
                }
                let integration = make_integration(&server.uri(), "US");

                let err = integration
                    .load_raw("consent-1", "acct-1", "access-token", raw_options(None))
                    .await
                    .unwrap_err();

                let got = match err {
                    DomainError::ReauthorizationRequired { .. } => "reauthorization",
                    DomainError::TemporarilyUnavailable { .. } => "unavailable",
                    DomainError::ProviderError { .. } => "provider",
                    _ => "other",
                };
                assert_eq!(got, expect, "{error_code} from {failing}");
            }
        }
    }

    /// Until Plaid has pulled the full history a raw read is refused as
    /// temporarily unavailable, and `/transactions/get` is not asked: it
    /// would return the part already loaded as if it were the whole range.
    /// An unknown status does not hold the read back.
    #[tokio::test]
    async fn test_load_raw_waits_for_the_historical_pull() {
        use wiremock::matchers::{method, path};
        use wiremock::{Mock, MockServer, ResponseTemplate};

        for (status, served) in [
            ("NOT_READY", false),
            ("INITIAL_UPDATE_COMPLETE", false),
            ("HISTORICAL_UPDATE_COMPLETE", true),
            ("TRANSACTIONS_UPDATE_STATUS_UNKNOWN", true),
        ] {
            let server = MockServer::start().await;
            mount_update_status(&server, status, 1).await;
            Mock::given(method("POST"))
                .and(path("/transactions/get"))
                .respond_with(ResponseTemplate::new(200).set_body_json(
                    transactions_get_response_body(vec![("out", "acct-1", 12.34)], 1),
                ))
                .expect(u64::from(served))
                .mount(&server)
                .await;
            let integration = make_integration(&server.uri(), "US");

            let result = integration
                .load_raw("consent-1", "acct-1", "access-token", raw_options(None))
                .await;

            if served {
                assert_eq!(result.expect(status).records.len(), 1, "{status}");
            } else {
                assert!(
                    matches!(result, Err(DomainError::TemporarilyUnavailable { .. })),
                    "{status}: {result:?}"
                );
            }
        }
    }

    /// Default `LoadingOptions` for an initial sync (no cursor, no scope).
    fn initial_load_options() -> LoadingOptions<PlaidBatchInfo> {
        LoadingOptions {
            batch_info: PlaidBatchInfo {
                plaid_cursor: None,
                scope_hash: 0,
                incoming_cursor: None,
            },
            end_timestamp: Utc::now(),
            worldwide_day: bdp_integration::worldwide_day::utc_day_ending_at(Utc::now()),
            settlement_currency: bdp_integration::types::Currency::UsDollar,
            processing_version: ProcessingVersion::current(),
            bank_identifier: None,
            referrer: None,
        }
    }

    // ── load_changes integration tests (wiremock) ──────────────────────────

    /// Single page (`has_more = false`) yields `Added` changes and a
    /// `Finished` state whose cursor encodes the request scope.
    #[tokio::test]
    async fn test_load_changes_single_page_finished() {
        use wiremock::matchers::{method, path};
        use wiremock::{Mock, MockServer, ResponseTemplate};

        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/transactions/sync"))
            .respond_with(ResponseTemplate::new(200).set_body_json(
                transactions_sync_response_body(
                    vec![("txn-1", "acct-1"), ("txn-2", "acct-1")],
                    vec![],
                    vec![],
                    "next-cursor-final",
                    false,
                ),
            ))
            .expect(1)
            .mount(&server)
            .await;

        let integration = make_integration(&server.uri(), "US");
        let batch = integration
            .load_changes(
                "consent-1",
                "acct-1",
                "access-token",
                initial_load_options(),
            )
            .await
            .expect("sync must succeed");

        assert_eq!(batch.changes.len(), 2);
        assert!(batch
            .changes
            .iter()
            .all(|c| matches!(c, TransactionChange::Added(_))));
        match batch.state {
            BatchLoadingState::Finished(cursor) => {
                // The finished cursor must decode and bind to the same scope.
                let state = PlaidCursorState::decode(&cursor, &crate::cursor::test_keys())
                    .expect("finished cursor decodes");
                assert_eq!(state.plaid_cursor, "next-cursor-final");
                assert_eq!(state.scope_hash, compute_scope_hash("consent-1", "acct-1"));
                assert_eq!(
                    u64::from(state.worldwide_day),
                    initial_load_options().worldwide_day,
                    "the cursor carries the request's day"
                );
            }
            other => panic!("expected Finished, got {other:?}"),
        }
    }

    /// `has_more = true` yields a `HasMore` state carrying the next Plaid
    /// cursor and the request scope hash.
    #[tokio::test]
    async fn test_load_changes_has_more_pagination() {
        use wiremock::matchers::{method, path};
        use wiremock::{Mock, MockServer, ResponseTemplate};

        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/transactions/sync"))
            .respond_with(ResponseTemplate::new(200).set_body_json(
                transactions_sync_response_body(
                    vec![("txn-1", "acct-1")],
                    vec![],
                    vec![],
                    "cursor-2",
                    true,
                ),
            ))
            .expect(1)
            .mount(&server)
            .await;

        let integration = make_integration(&server.uri(), "US");
        let batch = integration
            .load_changes(
                "consent-1",
                "acct-1",
                "access-token",
                initial_load_options(),
            )
            .await
            .expect("sync must succeed");

        match batch.state {
            BatchLoadingState::HasMore(info) => {
                assert_eq!(info.plaid_cursor.as_deref(), Some("cursor-2"));
                assert_eq!(info.scope_hash, compute_scope_hash("consent-1", "acct-1"));
            }
            other => panic!("expected HasMore, got {other:?}"),
        }
    }

    /// Added/modified transactions are filtered to the requested account,
    /// while removed transactions (which carry no usable account scope) are
    /// always emitted.
    #[tokio::test]
    async fn test_load_changes_filters_by_account_id() {
        use wiremock::matchers::{method, path};
        use wiremock::{Mock, MockServer, ResponseTemplate};

        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/transactions/sync"))
            .respond_with(ResponseTemplate::new(200).set_body_json(
                transactions_sync_response_body(
                    vec![("txn-a1", "acct-1"), ("txn-a2", "acct-2")],
                    vec![],
                    vec![("txn-removed", "acct-2")],
                    "next-cursor",
                    false,
                ),
            ))
            .expect(1)
            .mount(&server)
            .await;

        let integration = make_integration(&server.uri(), "US");
        let batch = integration
            .load_changes(
                "consent-1",
                "acct-1",
                "access-token",
                initial_load_options(),
            )
            .await
            .expect("sync must succeed");

        let added: Vec<_> = batch
            .changes
            .iter()
            .filter(|c| matches!(c, TransactionChange::Added(_)))
            .collect();
        let removed: Vec<_> = batch
            .changes
            .iter()
            .filter(|c| matches!(c, TransactionChange::Removed { .. }))
            .collect();
        // Only the `acct-1` add survives the filter; the `acct-2` add is
        // dropped, but the cross-account removal is still emitted.
        assert_eq!(added.len(), 1);
        assert_eq!(removed.len(), 1);
    }

    /// A cursor whose scope hash does not match the requested
    /// consent/account pair is rejected before any HTTP call.
    #[tokio::test]
    async fn test_load_changes_scope_mismatch_rejected() {
        use wiremock::MockServer;

        // No mock mounted: a scope mismatch must short-circuit before the
        // `/transactions/sync` call.
        let server = MockServer::start().await;
        let integration = make_integration(&server.uri(), "US");

        let options = LoadingOptions {
            batch_info: PlaidBatchInfo {
                plaid_cursor: Some("some-cursor".into()),
                scope_hash: compute_scope_hash("other-consent", "other-account"),
                incoming_cursor: None,
            },
            end_timestamp: Utc::now(),
            worldwide_day: bdp_integration::worldwide_day::utc_day_ending_at(Utc::now()),
            settlement_currency: bdp_integration::types::Currency::UsDollar,
            processing_version: ProcessingVersion::current(),
            bank_identifier: None,
            referrer: None,
        };

        let err = integration
            .load_changes("consent-1", "acct-1", "access-token", options)
            .await
            .expect_err("scope mismatch must error");
        assert!(matches!(err, DomainError::InvalidCursor { .. }));
    }

    /// A cursor issued for another account of the consent is refused as an
    /// invalid cursor even when its day would also refuse the request
    /// (RFC-0019 B3): the scope is checked before the day.
    #[tokio::test]
    async fn test_load_changes_checks_the_cursor_scope_before_its_day() {
        use wiremock::MockServer;

        let server = MockServer::start().await;
        let integration = make_integration(&server.uri(), "US");
        let cursor = PlaidCursorState::new_from_consent(
            "plaid-cursor".into(),
            "consent-1",
            "acct-2",
            20_260_910,
        )
        .encode(&crate::cursor::test_keys())
        .unwrap();

        let options = LoadingOptions {
            batch_info: PlaidBatchInfo::try_from_after(After::Cursor(cursor)).unwrap(),
            end_timestamp: Utc::now(),
            worldwide_day: 20_260_910,
            settlement_currency: bdp_integration::types::Currency::UsDollar,
            processing_version: ProcessingVersion::current(),
            bank_identifier: None,
            referrer: None,
        };

        let err = integration
            .load_changes("consent-1", "acct-1", "access-token", options)
            .await
            .expect_err("another account's cursor must error");
        assert!(matches!(err, DomainError::InvalidCursor { .. }), "{err}");
        assert!(server
            .received_requests()
            .await
            .unwrap_or_default()
            .is_empty());
    }

    /// An `ITEM_LOGIN_REQUIRED` error from `/transactions/sync` maps to
    /// `ReauthorizationRequired`, carrying the consent id.
    #[tokio::test]
    async fn test_load_changes_item_login_required_maps_to_reauth() {
        use wiremock::matchers::{method, path};
        use wiremock::{Mock, MockServer, ResponseTemplate};

        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/transactions/sync"))
            .respond_with(ResponseTemplate::new(400).set_body_json(plaid_error_body(
                "ITEM_ERROR",
                "ITEM_LOGIN_REQUIRED",
                "the login details of this item have changed",
            )))
            .mount(&server)
            .await;

        let integration = make_integration(&server.uri(), "US");
        let err = integration
            .load_changes(
                "consent-1",
                "acct-1",
                "access-token",
                initial_load_options(),
            )
            .await
            .expect_err("item login required must error");
        assert!(
            matches!(&err, DomainError::ReauthorizationRequired { consent_id } if consent_id == "consent-1"),
            "expected ReauthorizationRequired, got {err:?}"
        );
    }

    // ── refresh_consent_status tests (wiremock) ─────────────────────────────

    /// No access token yet → consent is still `AwaitingAuthorization`,
    /// without any HTTP call.
    #[tokio::test]
    async fn test_refresh_consent_status_no_access_token() {
        use wiremock::MockServer;

        let server = MockServer::start().await;
        let integration = make_integration(&server.uri(), "US");

        let mut provider_data = p3_provider_data();
        provider_data.access_token = None;

        let result = integration
            .refresh_consent_status(&provider_data)
            .await
            .expect("refresh must succeed");
        assert!(matches!(
            result.status,
            ConsentRecordStatus::AwaitingAuthorization
        ));
        assert!(result.expires_at.is_none());
    }

    /// A clean item → `Authorized`, propagating `consent_expiration_time`.
    #[tokio::test]
    async fn test_refresh_consent_status_authorized_with_expiry() {
        use wiremock::matchers::{method, path};
        use wiremock::{Mock, MockServer, ResponseTemplate};

        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/item/get"))
            .respond_with(
                ResponseTemplate::new(200).set_body_json(item_get_response_body(
                    "item-1",
                    Some("2030-06-01T00:00:00Z"),
                    None,
                )),
            )
            .expect(1)
            .mount(&server)
            .await;

        let integration = make_integration(&server.uri(), "US");
        let result = integration
            .refresh_consent_status(&p3_provider_data())
            .await
            .expect("refresh must succeed");

        assert!(matches!(result.status, ConsentRecordStatus::Authorized));
        let expected = DateTime::parse_from_rfc3339("2030-06-01T00:00:00Z")
            .expect("RFC3339 timestamp literal is valid")
            .to_utc();
        assert_eq!(result.expires_at, Some(expected));
    }

    /// A clean item past its consent expiry → `Expired`.
    #[tokio::test]
    async fn test_refresh_consent_status_past_its_expiry_is_expired() {
        use wiremock::matchers::{method, path};
        use wiremock::{Mock, MockServer, ResponseTemplate};

        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/item/get"))
            .respond_with(
                ResponseTemplate::new(200).set_body_json(item_get_response_body(
                    "item-1",
                    Some("2020-06-01T00:00:00Z"),
                    None,
                )),
            )
            .expect(1)
            .mount(&server)
            .await;

        let integration = make_integration(&server.uri(), "US");
        let result = integration
            .refresh_consent_status(&p3_provider_data())
            .await
            .expect("refresh must succeed");

        assert_eq!(result.status, ConsentRecordStatus::Expired);
    }

    /// An item-level `ITEM_LOGIN_REQUIRED` error → `ReauthorizationRequired`.
    #[tokio::test]
    async fn test_refresh_consent_status_item_login_required() {
        use wiremock::matchers::{method, path};
        use wiremock::{Mock, MockServer, ResponseTemplate};

        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/item/get"))
            .respond_with(
                ResponseTemplate::new(200).set_body_json(item_get_response_body(
                    "item-1",
                    None,
                    Some(plaid_error_body(
                        "ITEM_ERROR",
                        "ITEM_LOGIN_REQUIRED",
                        "login required",
                    )),
                )),
            )
            .expect(1)
            .mount(&server)
            .await;

        let integration = make_integration(&server.uri(), "US");
        let result = integration
            .refresh_consent_status(&p3_provider_data())
            .await
            .expect("refresh must succeed");

        assert!(matches!(
            result.status,
            ConsentRecordStatus::ReauthorizationRequired
        ));
        assert!(result.error_detail.is_some());
        assert!(result.expires_at.is_none());
    }

    /// An item-level `ITEM_LOCKED` error → terminal `Error` status.
    #[tokio::test]
    async fn test_refresh_consent_status_item_locked() {
        use wiremock::matchers::{method, path};
        use wiremock::{Mock, MockServer, ResponseTemplate};

        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/item/get"))
            .respond_with(
                ResponseTemplate::new(200).set_body_json(item_get_response_body(
                    "item-1",
                    None,
                    Some(plaid_error_body("ITEM_ERROR", "ITEM_LOCKED", "item locked")),
                )),
            )
            .expect(1)
            .mount(&server)
            .await;

        let integration = make_integration(&server.uri(), "US");
        let result = integration
            .refresh_consent_status(&p3_provider_data())
            .await
            .expect("refresh must succeed");

        assert!(matches!(result.status, ConsentRecordStatus::Error));
        assert!(result.error_detail.is_some());
    }

    /// A transport-level 4xx from `/item/get` → `DomainError::ProviderError`.
    #[tokio::test]
    async fn test_refresh_consent_status_http_error_maps_to_provider_error() {
        use wiremock::matchers::{method, path};
        use wiremock::{Mock, MockServer, ResponseTemplate};

        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/item/get"))
            .respond_with(ResponseTemplate::new(400).set_body_json(plaid_error_body(
                "INVALID_INPUT",
                "INVALID_ACCESS_TOKEN",
                "the provided access token is invalid",
            )))
            .mount(&server)
            .await;

        let integration = make_integration(&server.uri(), "US");
        let err = integration
            .refresh_consent_status(&p3_provider_data())
            .await
            .expect_err("http error must propagate");
        assert!(matches!(err, DomainError::ProviderError { .. }));
    }

    // ── list_accounts auth-failure path (regression for finding 4) ──────────

    /// A 401 from `/auth/get` is classified as an auth failure (typed
    /// `PlaidError::Api { http_status }` match) and surfaced as a domain
    /// error rather than panicking or being silently swallowed.
    ///
    /// Note: Plaid's OpenAPI spec documents only 200/400 for `/accounts/get`,
    /// so an invalid token surfaces as a documented HTTP 400 →
    /// `PlaidError::Api { http_status: 400 }` → `DomainError::ProviderError`.
    /// (A 401/403, being undocumented, would instead be classified as
    /// `UnexpectedResponse` → `Deserialization`; see the client-layer test
    /// `test_auth_get_http_401_returns_api_error`.) This test exercises the
    /// `accounts_get` error closure that carries the typed `http_status` match.
    #[tokio::test]
    async fn test_list_accounts_auth_failure_maps_to_provider_error() {
        use wiremock::matchers::{method, path};
        use wiremock::{Mock, MockServer, ResponseTemplate};

        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/accounts/get"))
            .respond_with(ResponseTemplate::new(400).set_body_json(plaid_error_body(
                "INVALID_INPUT",
                "INVALID_ACCESS_TOKEN",
                "the provided access token is invalid",
            )))
            .mount(&server)
            .await;

        let integration = make_integration(&server.uri(), "US");
        let err = integration
            .list_accounts("access-token")
            .await
            .expect_err("invalid token must propagate as an error");
        assert!(matches!(err, DomainError::ProviderError { .. }));
    }

    // ── P3-01..P3-06: pick_account_bank_identifier unit tests ───────────────

    /// P3-01: `aba` scheme with a matching ACH entry returns the routing.
    #[test]
    fn test_pick_account_bank_identifier_aba_found() {
        let resp = build_auth_get_response(
            vec![("acct-1", "Checking")],
            vec![("acct-1", FIXTURE_ROUTING)],
            vec![],
        );
        let result = pick_account_bank_identifier(BankIdentifierScheme::Aba, &resp, "acct-1");
        assert_eq!(result, Some(FIXTURE_ROUTING.to_string()));
    }

    /// P3-02: `aba` scheme with no ACH entry for the account returns None.
    #[test]
    fn test_pick_account_bank_identifier_aba_not_found() {
        let resp = build_auth_get_response(
            vec![("acct-1", "Checking")],
            vec![("acct-1", FIXTURE_ROUTING)],
            vec![],
        );
        let result = pick_account_bank_identifier(BankIdentifierScheme::Aba, &resp, "acct-99");
        assert_eq!(result, None);
    }

    /// P3-03: `dbc` scheme with a matching IBAN entry returns the
    /// `"{country}:{bank_id}"` format. Cross-checked against the iban
    /// crate's BBAN bank-identifier output for the well-known NatWest
    /// fixture (matches the value used elsewhere in the codebase).
    #[test]
    fn test_pick_account_bank_identifier_dbc_found() {
        let resp = build_auth_get_response(
            vec![("acct-1", "Checking")],
            vec![],
            vec![("acct-1", FIXTURE_IBAN)],
        );
        let result = pick_account_bank_identifier(BankIdentifierScheme::Dbc, &resp, "acct-1");
        assert_eq!(result, Some(FIXTURE_IBAN_BANK_ID.to_string()));
    }

    /// P3-04: `dbc` scheme with no international entry for the account
    /// returns None.
    #[test]
    fn test_pick_account_bank_identifier_dbc_not_found() {
        let resp = build_auth_get_response(
            vec![("acct-1", "Checking")],
            vec![],
            vec![("acct-1", FIXTURE_IBAN)],
        );
        let result = pick_account_bank_identifier(BankIdentifierScheme::Dbc, &resp, "acct-99");
        assert_eq!(result, None);
    }

    /// P3-05: `dbc` scheme with an unparseable IBAN returns None
    /// (parse failure is silent — see RFC §Phase 3 QA #4).
    #[test]
    fn test_pick_account_bank_identifier_dbc_unparseable_iban() {
        let resp = build_auth_get_response(
            vec![("acct-1", "Checking")],
            vec![],
            vec![("acct-1", "NOT-AN-IBAN")],
        );
        let result = pick_account_bank_identifier(BankIdentifierScheme::Dbc, &resp, "acct-1");
        assert_eq!(result, None);
    }

    /// P3-06: any scheme other than `Aba`/`Dbc` panics. Startup
    /// validation rules out this case in production; reaching this arm
    /// at runtime is a contract violation.
    #[test]
    #[should_panic(expected = "unsupported scheme")]
    fn test_pick_account_bank_identifier_unsupported_scheme_panics() {
        let resp = build_auth_get_response(vec![], vec![], vec![]);
        let _ = pick_account_bank_identifier(BankIdentifierScheme::Bic, &resp, "acct-1");
    }

    // ── resolve_bank_identifier wiremock tests ──────────────────────────────

    /// Resolve `account_id` under the default provider data.
    async fn resolve(
        integration: &PlaidIntegration,
        account_id: &str,
    ) -> Result<Option<BankIdentifier>, DomainError> {
        integration
            .resolve_bank_identifier(
                &p3_provider_data(),
                BankIdentifierScheme::Aba,
                "consent-1",
                "ins_requested",
                account_id,
            )
            .await
    }

    /// Mount `/auth/get` answering `status` with `body`, expected `calls` times.
    async fn mount_auth(
        server: &wiremock::MockServer,
        status: u16,
        body: serde_json::Value,
        calls: impl Into<wiremock::Times>,
    ) {
        use wiremock::matchers::{method, path};
        use wiremock::{Mock, ResponseTemplate};
        Mock::given(method("POST"))
            .and(path("/auth/get"))
            .respond_with(ResponseTemplate::new(status).set_body_json(body))
            .expect(calls)
            .mount(server)
            .await;
    }

    fn plaid_id(institution: &str) -> Option<BankIdentifier> {
        Some(BankIdentifier::new(
            BankIdentifierScheme::Plaid,
            institution.to_string(),
        ))
    }

    /// A checking account at an Item with Auth yields its routing number.
    #[tokio::test]
    async fn test_resolve_checking_yields_its_routing_number() {
        let server = wiremock::MockServer::start().await;
        mount_item(&server, &["transactions", "auth"], &[], Some("ins_3")).await;
        mount_accounts(&server, &[("acct-1", "depository", "checking")]).await;
        let body = auth_get_response_body(
            vec![("acct-1", "Checking")],
            vec![("acct-1", FIXTURE_ROUTING)],
            vec![],
        );
        mount_auth(&server, 200, body, 1).await;

        let integration = make_integration(&server.uri(), "US");
        assert_eq!(
            resolve(&integration, "acct-1").await.expect("resolves"),
            Some(BankIdentifier::new(
                BankIdentifierScheme::Aba,
                FIXTURE_ROUTING.to_string()
            )),
        );
    }

    /// Under `dbc`, the bank code of the account's IBAN.
    #[tokio::test]
    async fn test_resolve_savings_yields_its_iban_bank_code() {
        let server = wiremock::MockServer::start().await;
        mount_item(&server, &["transactions", "auth"], &[], Some("ins_3")).await;
        mount_accounts(&server, &[("acct-1", "depository", "savings")]).await;
        let body = auth_get_response_body(
            vec![("acct-1", "Savings")],
            vec![],
            vec![("acct-1", FIXTURE_IBAN)],
        );
        mount_auth(&server, 200, body, 1).await;

        let integration = make_integration(&server.uri(), "GB");
        assert_eq!(
            resolve(&integration, "acct-1").await.expect("resolves"),
            Some(BankIdentifier::new(
                BankIdentifierScheme::Dbc,
                FIXTURE_IBAN_BANK_ID.to_string()
            )),
        );
    }

    /// A card has no numbers Auth could return: it is identified by the
    /// Item's institution, and Auth is not asked.
    #[tokio::test]
    async fn test_resolve_card_yields_the_institution_id() {
        for (account_type, subtype) in [("credit", "credit card"), ("credit", "paypal")] {
            let server = wiremock::MockServer::start().await;
            mount_item(&server, &["transactions", "auth"], &[], Some("ins_3")).await;
            mount_accounts(&server, &[("card-1", account_type, subtype)]).await;
            mount_auth(&server, 200, serde_json::json!({}), 0).await;

            let integration = make_integration(&server.uri(), "US");
            assert_eq!(
                resolve(&integration, "card-1").await.expect("resolves"),
                plaid_id("ins_3"),
                "{subtype}",
            );
        }
    }

    /// At an institution without Auth even a checking account has no numbers
    /// Plaid can read.
    #[tokio::test]
    async fn test_resolve_checking_without_auth_at_the_institution_yields_the_institution_id() {
        let server = wiremock::MockServer::start().await;
        mount_item(&server, &["transactions"], &[], Some("ins_3")).await;
        mount_accounts(&server, &[("acct-1", "depository", "checking")]).await;
        mount_auth(&server, 200, serde_json::json!({}), 0).await;

        let integration = make_integration(&server.uri(), "US");
        assert_eq!(
            resolve(&integration, "acct-1").await.expect("resolves"),
            plaid_id("ins_3"),
        );
    }

    /// A user who withheld a checking account's numbers fails the
    /// resolution: they exist, and recovery asks for them again.
    #[tokio::test]
    async fn test_resolve_withheld_numbers_fail() {
        let server = wiremock::MockServer::start().await;
        mount_item(&server, &["transactions", "auth"], &[], Some("ins_3")).await;
        mount_accounts(&server, &[("acct-1", "depository", "checking")]).await;
        let refused = plaid_error_body(
            "ITEM_ERROR",
            "ACCESS_NOT_GRANTED",
            "the user did not grant access to account numbers",
        );
        mount_auth(&server, 400, refused, 1).await;

        let integration = make_integration(&server.uri(), "US");
        let err = resolve(&integration, "acct-1").await.expect_err("refused");
        assert!(
            matches!(&err, DomainError::BankIdentifierUnavailable { reason, .. } if reason.contains("ACCESS_NOT_GRANTED")),
            "{err:?}"
        );
    }

    /// A checking account Auth has no entry for is a broken state: fail.
    #[tokio::test]
    async fn test_resolve_checking_missing_from_auth_fails() {
        let server = wiremock::MockServer::start().await;
        mount_item(&server, &["transactions", "auth"], &[], Some("ins_3")).await;
        mount_accounts(&server, &[("acct-1", "depository", "checking")]).await;
        let body = auth_get_response_body(vec![("acct-1", "Checking")], vec![], vec![]);
        mount_auth(&server, 200, body, 1).await;

        let integration = make_integration(&server.uri(), "US");
        assert!(matches!(
            resolve(&integration, "acct-1").await,
            Err(DomainError::BankIdentifierUnavailable { .. })
        ));
    }

    /// An IBAN that does not parse is unusable auth data: fail.
    #[tokio::test]
    async fn test_resolve_unparseable_iban_fails() {
        let server = wiremock::MockServer::start().await;
        mount_item(&server, &["transactions", "auth"], &[], Some("ins_3")).await;
        mount_accounts(&server, &[("acct-1", "depository", "checking")]).await;
        let body = auth_get_response_body(
            vec![("acct-1", "Checking")],
            vec![],
            vec![("acct-1", "NOT-AN-IBAN")],
        );
        mount_auth(&server, 200, body, 1).await;

        let integration = make_integration(&server.uri(), "GB");
        assert!(matches!(
            resolve(&integration, "acct-1").await,
            Err(DomainError::BankIdentifierUnavailable { .. })
        ));
    }

    /// A prepaid account yields its numbers where Auth has them, and the
    /// institution where it does not.
    #[tokio::test]
    async fn test_resolve_prepaid_uses_numbers_only_where_auth_has_them() {
        let numbered = auth_get_response_body(
            vec![("pp-1", "Prepaid")],
            vec![("pp-1", FIXTURE_ROUTING)],
            vec![],
        );
        let unnumbered = auth_get_response_body(vec![("pp-1", "Prepaid")], vec![], vec![]);
        let no_auth_accounts = plaid_error_body(
            "ITEM_ERROR",
            "NO_AUTH_ACCOUNTS",
            "no auth-eligible accounts",
        );
        for (status, body, expected) in [
            (
                200,
                numbered,
                Some(BankIdentifier::new(
                    BankIdentifierScheme::Aba,
                    FIXTURE_ROUTING.to_string(),
                )),
            ),
            (200, unnumbered, plaid_id("ins_3")),
            (400, no_auth_accounts, plaid_id("ins_3")),
        ] {
            let server = wiremock::MockServer::start().await;
            mount_item(&server, &["transactions", "auth"], &[], Some("ins_3")).await;
            mount_accounts(&server, &[("pp-1", "depository", "prepaid")]).await;
            mount_auth(&server, status, body, 1).await;

            let integration = make_integration(&server.uri(), "US");
            assert_eq!(
                resolve(&integration, "pp-1").await.expect("resolves"),
                expected
            );
        }
    }

    /// A transient Auth failure fails the resolution; it never falls back.
    #[tokio::test]
    async fn test_resolve_transient_auth_failure_never_falls_back() {
        let server = wiremock::MockServer::start().await;
        mount_item(&server, &["transactions", "auth"], &[], Some("ins_3")).await;
        mount_accounts(&server, &[("pp-1", "depository", "prepaid")]).await;
        let body = serde_json::json!({
            "error_type": "API_ERROR",
            "error_code": "INTERNAL_SERVER_ERROR",
            "error_message": "internal Plaid error",
            "display_message": null,
            "request_id": "req-5xx"
        });
        mount_auth(&server, 500, body, 1..).await;

        let integration = make_integration(&server.uri(), "US");
        let err = resolve(&integration, "pp-1").await.expect_err("transient");
        assert!(
            matches!(
                err,
                DomainError::ProviderError { .. } | DomainError::Internal { .. }
            ),
            "{err:?}"
        );
    }

    /// The fallback takes the Item's institution first, then the consent's.
    #[tokio::test]
    async fn test_resolve_fallback_institution_sources() {
        let server = wiremock::MockServer::start().await;
        mount_item(&server, &["transactions"], &[], None).await;
        mount_accounts(&server, &[("card-1", "credit", "credit card")]).await;
        let integration = make_integration(&server.uri(), "US");

        let mut data = p3_provider_data();
        data.institution_id = Some("ins_from_callback".into());
        let resolved = integration
            .resolve_bank_identifier(
                &data,
                BankIdentifierScheme::Aba,
                "consent-1",
                "ins_requested",
                "card-1",
            )
            .await
            .expect("resolves");
        assert_eq!(resolved, plaid_id("ins_from_callback"));

        assert_eq!(
            resolve(&integration, "card-1").await.expect("resolves"),
            plaid_id("ins_requested"),
            "the consent's institution when the Item and callback name none",
        );

        let none = integration
            .resolve_bank_identifier(
                &p3_provider_data(),
                BankIdentifierScheme::Aba,
                "c",
                "",
                "card-1",
            )
            .await;
        assert!(matches!(
            none,
            Err(DomainError::BankIdentifierUnavailable { .. })
        ));
    }

    /// An account that is not on the Item cannot be resolved.
    #[tokio::test]
    async fn test_resolve_account_not_on_the_item_fails() {
        let server = wiremock::MockServer::start().await;
        mount_item(&server, &["transactions", "auth"], &[], Some("ins_3")).await;
        mount_accounts(&server, &[("acct-1", "depository", "checking")]).await;

        let integration = make_integration(&server.uri(), "US");
        assert!(matches!(
            resolve(&integration, "acct-missing").await,
            Err(DomainError::BankIdentifierUnavailable { .. })
        ));
    }

    /// No access token, or an empty account id: `Ok(None)`, and no request
    /// carrying the token is made (Security R2).
    #[tokio::test]
    async fn test_resolve_short_circuits_without_a_call() {
        let server = wiremock::MockServer::start().await;
        let integration = make_integration(&server.uri(), "US");

        let mut no_token = p3_provider_data();
        no_token.access_token = None;
        let resolved = integration
            .resolve_bank_identifier(&no_token, BankIdentifierScheme::Aba, "c", "i", "acct-1")
            .await
            .expect("no token");
        assert_eq!(resolved, None);
        assert_eq!(resolve(&integration, "").await.expect("empty id"), None);

        let received = server.received_requests().await.unwrap();
        assert!(received.is_empty(), "{received:?}");
    }

    /// A rejected token on the first call surfaces as a domain error.
    #[tokio::test]
    async fn test_resolve_item_get_failure_surfaces() {
        use wiremock::matchers::{method, path};
        use wiremock::{Mock, ResponseTemplate};

        let server = wiremock::MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/item/get"))
            .respond_with(ResponseTemplate::new(400).set_body_json(plaid_error_body(
                "INVALID_INPUT",
                "INVALID_ACCESS_TOKEN",
                "the provided access token is invalid",
            )))
            .mount(&server)
            .await;

        let integration = make_integration(&server.uri(), "US");
        assert!(resolve(&integration, "acct-1").await.is_err());
    }

    // ── list_accounts wiremock tests ────────────────────────────────────────

    /// Deposit accounts and cards are listed whether or not Auth covers them;
    /// loans, investments, health-savings and benefit accounts a bank's OAuth
    /// screen may share are not.
    #[tokio::test]
    #[tracing_test::traced_test]
    async fn test_list_accounts_lists_deposit_accounts_and_cards() {
        let server = wiremock::MockServer::start().await;
        mount_accounts(
            &server,
            &[
                ("chk", "depository", "checking"),
                ("sv", "depository", "savings"),
                ("cm", "depository", "cash management"),
                ("pp", "depository", "prepaid"),
                ("ppd", "depository", "paypal"),
                ("cc", "credit", "credit card"),
                ("ppc", "credit", "paypal"),
                ("hsa", "depository", "hsa"),
                ("ebt", "depository", "ebt"),
                ("cd", "depository", "cd"),
                ("loan", "loan", "student"),
                ("loc", "loan", "line of credit"),
                ("inv", "investment", "brokerage"),
            ],
        )
        .await;

        let integration = make_integration(&server.uri(), "US");
        let listed: Vec<String> = integration
            .list_accounts("access-sandbox-p3-token")
            .await
            .expect("lists")
            .into_iter()
            .map(|a| a.id)
            .collect();
        assert_eq!(listed, ["chk", "sv", "cm", "pp", "ppd", "cc", "ppc"]);
        assert!(logs_contain(
            "Skipping Plaid account of a type consents do not include"
        ));
        let received = server.received_requests().await.unwrap();
        assert!(
            received.iter().all(|r| r.url.path() == "/accounts/get"),
            "listing does not ask Auth"
        );
    }

    /// An empty Item lists nothing.
    #[tokio::test]
    async fn test_list_accounts_empty_item() {
        let server = wiremock::MockServer::start().await;
        mount_accounts(&server, &[]).await;
        let integration = make_integration(&server.uri(), "US");
        assert!(integration
            .list_accounts("access-sandbox-p3-token")
            .await
            .expect("lists")
            .is_empty());
    }

    /// HTTP 5xx from `/accounts/get` → `Err(DomainError)`.
    #[tokio::test]
    async fn test_list_accounts_http_5xx_returns_error() {
        use serde_json::json;
        use wiremock::matchers::{method, path};
        use wiremock::{Mock, MockServer, ResponseTemplate};

        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/accounts/get"))
            .respond_with(ResponseTemplate::new(500).set_body_json(json!({
                "error_type": "API_ERROR",
                "error_code": "INTERNAL_SERVER_ERROR",
                "error_message": "internal Plaid error",
                "display_message": null,
                "request_id": "req-list-5xx"
            })))
            .mount(&server)
            .await;

        let integration = make_integration(&server.uri(), "US");
        let err = integration
            .list_accounts("access-sandbox-p3-token")
            .await
            .expect_err("5xx must surface as a DomainError");
        assert!(
            matches!(
                err,
                DomainError::ProviderError { .. } | DomainError::Internal { .. }
            ),
            "expected ProviderError or Internal for HTTP 500, got: {err:?}",
        );
    }

    /// Link asks for Auth only where supported and offers deposit accounts
    /// and cards: `transactions` is the one product every institution must
    /// support, `auth` is required where the institution supports it, and
    /// the account filters list exactly the linkable subtypes.
    #[tokio::test]
    async fn test_initialize_link_token_offers_cards() {
        use serde_json::json;
        use wiremock::matchers::{method, path};
        use wiremock::{Mock, MockServer, ResponseTemplate};

        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/link/token/create"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "link_token": "link-sandbox-cards",
                "expiration": "2099-12-31T23:59:59Z",
                "hosted_link_url": "https://hosted.plaid.com/link?token=cards",
                "request_id": "req-cards"
            })))
            .expect(1)
            .mount(&server)
            .await;

        let integration = make_integration(&server.uri(), "US");
        integration
            .initialize(
                "ins_3",
                "US",
                "install-1",
                "http://redirect.example.com",
                "en",
            )
            .await
            .expect("initialize");

        let received = server.received_requests().await.unwrap();
        let body: serde_json::Value = serde_json::from_slice(&received[0].body).unwrap();
        assert_eq!(body["products"], json!(["transactions"]));
        assert_eq!(body["required_if_supported_products"], json!(["auth"]));
        assert_eq!(
            body["account_filters"],
            json!({
                "depository": {
                    "account_subtypes": ["checking", "savings", "cash management", "prepaid", "paypal"]
                },
                "credit": { "account_subtypes": ["credit card", "paypal"] }
            })
        );
    }

    // ── P3-19..P3-22: integration / layout tests ────────────────────────────

    /// P3-19: `country_codes` derived from `jurisdiction = "EU"` flow
    /// into the `/link/token/create` request body verbatim. Lighter
    /// alternative permitted by QA TC-6 — the unit test
    /// `config::tests::test_country_codes_eu_expands_to_15_codes` (P1-03)
    /// covers the expansion logic itself; this wiremock test exercises
    /// the integration path that consumes it.
    #[tokio::test]
    async fn test_country_codes_flow_into_link_token_create() {
        use serde_json::json;
        use wiremock::matchers::{method, path};
        use wiremock::{Mock, MockServer, ResponseTemplate};

        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/link/token/create"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "link_token": "link-sandbox-eu",
                "expiration": "2099-12-31T23:59:59Z",
                "hosted_link_url": "https://hosted.plaid.com/link?token=eu",
                "request_id": "req-eu"
            })))
            .expect(1)
            .mount(&server)
            .await;

        let client = Arc::new(PlaidClient::new_without_auth(&server.uri()));
        let config = PlaidConfig {
            #[cfg(feature = "devmode")]
            api_base_url: None,
            client_id: "test".into(),
            secret: "test".into(),
            jurisdiction: "EU".into(),
            upstream_ca_file: None,
            language: "en".into(),
            grpc: Default::default(),
            store: Default::default(),
            commitment: Default::default(),
            tee: Default::default(),
            fingerprint: FingerprintConfig::new("127.0.0.1:9090").expect("valid endpoint"),
            exchange_rate: ExchangeRateConfig::new("127.0.0.1:9091").expect("valid endpoint"),
            callback_listen_address: "[::1]:8081".into(),
            callback_url: "http://localhost:8081/callback".into(),
            webhook_url: None,
            consent: Default::default(),
            management: Default::default(),
        };
        let integration = PlaidIntegration::new(client, config, Arc::new(Metrics::default()));

        integration
            .initialize(
                "ins_109508",
                "US",
                "install-1",
                "http://redirect.example.com",
                "en",
            )
            .await
            .expect("initialize must succeed for EU jurisdiction");

        let received = server.received_requests().await.unwrap();
        assert_eq!(received.len(), 1);
        let body: serde_json::Value = serde_json::from_slice(&received[0].body).unwrap();
        let codes = body
            .get("country_codes")
            .and_then(|v| v.as_array())
            .expect("country_codes must be an array in the request body");
        let actual: Vec<&str> = codes.iter().filter_map(|v| v.as_str()).collect();
        assert_eq!(
            actual,
            vec![
                "IE", "FR", "ES", "NL", "DE", "IT", "PL", "DK", "NO", "SE", "EE", "LT", "LV", "PT",
                "BE",
            ],
            "EU jurisdiction must expand to the full 15-code Plaid EU list",
        );
    }

    /// P3-20: `ConsentInitResult.bank_identifier_scheme` after
    /// `initialize` equals `config.bank_identifier_scheme()`.
    #[tokio::test]
    async fn test_consent_init_result_scheme_matches_config() {
        use serde_json::json;
        use wiremock::matchers::{method, path};
        use wiremock::{Mock, MockServer, ResponseTemplate};

        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/link/token/create"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "link_token": "link-sandbox-gb",
                "expiration": "2099-12-31T23:59:59Z",
                "hosted_link_url": "https://hosted.plaid.com/link?token=gb",
                "request_id": "req-gb"
            })))
            .mount(&server)
            .await;

        let integration = make_integration(&server.uri(), "GB");
        // The integration's config helper is the source of truth.
        let expected = integration.config.bank_identifier_scheme();

        let (init_result, _data) = integration
            .initialize(
                "ANY_BIC",
                "US",
                "install-1",
                "http://redirect.example.com",
                "en",
            )
            .await
            .expect("initialize must succeed");

        assert_eq!(
            init_result.bank_identifier_scheme,
            Some(expected),
            "ConsentInitResult.bank_identifier_scheme must match config.bank_identifier_scheme()",
        );
        assert_eq!(
            init_result.bank_identifier_scheme,
            Some(BankIdentifierScheme::Dbc)
        );
    }

    /// P3-21: `PlaidProviderData` round-trips through serde with `bic =
    /// None`. Asserts the persisted layout still carries every existing
    /// field and gains no new ones (acceptance criterion: no new
    /// persisted fields). The codebase persists provider data as JSON
    /// (see `test_provider_data_serialization_with_extension_fields`),
    /// so a serde_json round-trip is the appropriate vehicle.
    #[test]
    fn test_provider_data_serde_round_trip_layout_unchanged() {
        let original = PlaidProviderData {
            access_token: Some("tok".into()),
            item_id: Some("item".into()),
            link_token: Some("link".into()),
            client_user_id: "user-1".into(),
            institution_id: Some("ins_1".into()),
            available_account_ids: vec!["acct-1".into(), "acct-2".into()],
            bic: None,
            consent_id: Some("consent-1".into()),
            reconfirm_by: None,
            last_confirmed_at: None,
        };

        let encoded = serde_json::to_string(&original).expect("must serialize");
        let decoded: PlaidProviderData = serde_json::from_str(&encoded).expect("must deserialize");

        assert_eq!(decoded.access_token, original.access_token);
        assert_eq!(decoded.item_id, original.item_id);
        assert_eq!(decoded.link_token, original.link_token);
        assert_eq!(decoded.client_user_id, original.client_user_id);
        assert_eq!(decoded.institution_id, original.institution_id);
        assert_eq!(
            decoded.available_account_ids,
            original.available_account_ids
        );
        assert_eq!(decoded.bic, None);
        assert_eq!(decoded.consent_id, original.consent_id);
        assert_eq!(decoded.reconfirm_by, original.reconfirm_by);
        assert_eq!(decoded.last_confirmed_at, original.last_confirmed_at);

        // Re-encode and compare object shape: the serialized object
        // must contain exactly the documented field set (no new keys
        // accidentally introduced by future struct edits).
        let value: serde_json::Value = serde_json::from_str(&encoded).unwrap();
        let obj = value.as_object().expect("root must be a JSON object");
        let mut keys: Vec<&str> = obj.keys().map(String::as_str).collect();
        keys.sort();
        assert_eq!(
            keys,
            vec![
                "access_token",
                "available_account_ids",
                "bic",
                "client_user_id",
                "consent_id",
                "institution_id",
                "item_id",
                "last_confirmed_at",
                "link_token",
                "reconfirm_by",
            ],
            "PlaidProviderData persisted layout must remain unchanged \
             (no new fields without a coordinated state-version bump)",
        );
    }
}
