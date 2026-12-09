//! Yapily integration.
//!
//! Implements `ConsentIntegration` (consent lifecycle),
//! `TransactionIntegration` (transaction loading), and
//! `AccountIntegration` (account listing). Authentication
//! is resolved at the service level — the `consent_token` is passed
//! into `load_batch` / `list_accounts` by the orchestration services.

use std::collections::{HashMap, HashSet};
use std::sync::Arc;
use std::time::Instant;

use tracing::{debug, info, warn};

use chrono::{DateTime, Utc};

use bdp_metrics::{
    Metrics, ProviderAccountTypeLabel, ProviderErrorLabel, ProviderOpLabel, ProviderReasonLabel,
};

use crate::client::{self, YapilyClient};
use crate::config::{MutabilityConfig, MutabilityStrategy};
use crate::consent_callback_handler::DEFAULT_CONSENT_EXPIRATION_DAYS;
use crate::{api_to_domain, api_to_raw, YapilyBatchInfo, PAGE_LIMIT};
use bdp_core::account::Account;
use bdp_core::consent::{
    ConsentErrorCode, ConsentInitResult, ConsentRecordStatus, ConsentRecoverResult,
    ConsentRefreshResult,
};
use bdp_core::integration::bank_identifier::{BankIdentifier, BankIdentifierScheme};
use bdp_core::integration::processing_version::ProcessingVersion;
use bdp_core::integration::{
    error::DomainError, transaction::After, AccountIntegration, BatchLoadingState,
    ConsentIntegration, DataBatch, LoadingOptions, RawBatch, RawLoadingOptions, RawRecord,
    RawTransactionIntegration, TransactionIntegration,
};
use bdp_sync_adapter::cursor::{cursor_day, CursorKeys, YapilyCursor as CursorState};

// ── Yapily Provider Data ─────────────────────────────────────────────────────

/// Yapily-specific extension data stored alongside the generic consent record.
///
/// Contains Yapily API-specific identifiers and tokens that are not
/// exposed through the gRPC API but are needed for API interactions.
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct YapilyProviderData {
    /// Yapily-assigned user UUID.
    pub yapily_user_uuid: String,
    /// Yapily hosted consent request ID from `POST /hosted/consent-requests`.
    /// Populated during initialization. Used to poll
    /// `GET /hosted/consent-requests/{id}` before authorization completes.
    pub yapily_consent_request_id: Option<String>,
    /// Yapily consent UUID — the real consent ID populated after the user
    /// completes authorization. Used for `GET /consents/{id}` status checks
    /// and is the authoritative consent identifier at Yapily.
    pub yapily_consent_id: Option<String>,
    /// Application user ID (= installation_id), used for callback matching.
    pub application_user_id: String,
    /// Yapily institution ID.
    pub institution_id: String,
    /// Authorization URL for user redirect.
    pub authorization_url: Option<String>,
    /// Consent access token received from callback.
    pub consent_token: Option<String>,
    /// OAuth state parameter for correlation.
    pub oauth_state: Option<String>,
    /// Updated reconfirmation deadline from the last extend call.
    /// None if the consent has never been extended.
    #[serde(default)]
    pub reconfirm_by: Option<DateTime<Utc>>,
    /// Timestamp of the last PSU reconfirmation recorded by Yapily.
    /// Set from `user_confirmed_at` during extend. Stored for audit purposes;
    /// NOT returned in any API response.
    #[serde(default)]
    pub last_confirmed_at: Option<DateTime<Utc>>,
}

// ── Callback Parameters ─────────────────────────────────────────────────────

/// Parameters received from the Yapily redirect callback after user
/// completes bank authorization.
///
/// These correspond to the query parameters on the callback URL.
pub struct ConsentCallbackParams {
    /// The application user ID (`application-user-id` query param).
    pub application_user_id: String,
    /// The Yapily user UUID (`user-uuid` query param, optional).
    pub user_uuid: Option<String>,
    /// The institution identifier (`institution` query param, optional).
    pub institution: Option<String>,
    /// Present if authorization failed (`error-source` query param).
    /// Yapily documents this as `user` or `institution`.
    pub error_source: Option<String>,
    /// Specific failure code (`error` query param). Yapily documents
    /// `access_denied`, `invalid_grant`, `institution_server_error`,
    /// `configuration_error`, `uncategorized_error`.
    pub error: Option<String>,
    /// Human-readable failure description (`error-description`,
    /// base64-encoded per Yapily docs). Captured here for
    /// `error_detail` diagnostics; not propagated to the client.
    pub error_description: Option<String>,
    /// The Yapily consent request ID (`consentRequestId` query param, optional).
    pub consent_request_id: Option<String>,
}

// ── YapilyIntegration ───────────────────────────────────────────────────────

/// Yapily API client implementing both `ConsentIntegration` and
/// `TransactionIntegration`.
///
/// This struct is pure integration logic — it talks to the Yapily API
/// and knows nothing about storage. Authentication (consent tokens)
/// is resolved at the service level and passed into `load_batch`.
pub struct YapilyIntegration {
    client: Arc<YapilyClient>,
    /// The URL of our own callback server endpoint that Yapily will
    /// redirect to after the user completes bank authorization.
    /// e.g. `"https://my-host.example.com/callback"`
    callback_url: String,
    /// Configured strategy for determining transaction mutability.
    mutability_config: MutabilityConfig,
    /// Yapily `accountType` codes to filter out of `list_accounts` because
    /// they carry no transactions (configured denylist, SCREAMING_SNAKE).
    unsupported_account_types: HashSet<String>,
    /// Shared metrics collector for provider-level instrumentation.
    metrics: Arc<Metrics>,
    /// Bank identifier scheme for this deployment.
    bank_identifier_scheme: BankIdentifierScheme,
    /// Repair MOD-97 check digits before derivation (sandbox-only gate).
    fix_sandbox_iban_checksums: bool,
    /// The enclave-held key the sync cursors are tagged under (RFC-0019 B3),
    /// installed at boot.
    cursor_keys: CursorKeys,
}

impl YapilyIntegration {
    /// Create a new Yapily integration with the given API client, callback
    /// URL, mutability config, unsupported-account-type denylist, metrics
    /// collector, bank identifier scheme, the sandbox-only IBAN checksum
    /// fixup gate, and the slot of the cursor MAC key the boot installs.
    pub fn new(
        client: Arc<YapilyClient>,
        callback_url: String,
        mutability_config: MutabilityConfig,
        unsupported_account_types: HashSet<String>,
        metrics: Arc<Metrics>,
        bank_identifier_scheme: BankIdentifierScheme,
        fix_sandbox_iban_checksums: bool,
        cursor_keys: CursorKeys,
    ) -> Self {
        Self {
            client,
            callback_url,
            mutability_config,
            unsupported_account_types,
            metrics,
            bank_identifier_scheme,
            fix_sandbox_iban_checksums,
            cursor_keys,
        }
    }
}

// ── Mutability strategy ─────────────────────────────────────────────────────

impl YapilyIntegration {
    /// Apply the configured mutability strategy to a batch of client transactions.
    ///
    /// Mutates `is_mutable` on each transaction according to the strategy.
    /// `reference_date` is the sync's "before" timestamp, used to compute
    /// transaction age for the `yapily_field` strategy's age-based cutoff.
    fn apply_mutability_strategy(
        &self,
        transactions: &mut [client::Transaction],
        reference_date: DateTime<Utc>,
    ) {
        let config = &self.mutability_config;

        for tx in transactions.iter_mut() {
            match config.strategy {
                MutabilityStrategy::PendingOnly => {
                    // Only PENDING is mutable; all BOOKED are immutable.
                    tx.is_mutable = tx.status == client::TransactionStatus::Pending;
                }
                MutabilityStrategy::YapilyField => {
                    // Start from the client's raw determination (Yapily field).
                    // Then apply age-based cutoff: if BOOKED and still marked
                    // mutable, but older than immutable_after_days → force immutable.
                    if tx.status == client::TransactionStatus::Booked && tx.is_mutable {
                        if let Some(booking_dt) = tx.booking_date_time {
                            let age = reference_date.signed_duration_since(booking_dt);
                            let cutoff =
                                chrono::Duration::days(i64::from(config.immutable_after_days));
                            if age > cutoff {
                                debug!(
                                    tx_id = %tx.id,
                                    booking_date = %booking_dt,
                                    age_days = age.num_days(),
                                    cutoff_days = config.immutable_after_days,
                                    "Forcing booked transaction immutable (age exceeds cutoff)",
                                );
                                tx.is_mutable = false;
                            }
                        }
                    }
                }
            }
        }
    }
}

// ── Consent refresh helpers ─────────────────────────────────────────────────

impl YapilyIntegration {
    /// Poll the hosted consent request endpoint (pre-authorization flow).
    ///
    /// Used when we only have a `consent_request_id` (before the user has
    /// completed authorization). Calls `GET /hosted/consent-requests/{id}`.
    async fn refresh_via_hosted_endpoint(
        &self,
        provider_data: &YapilyProviderData,
        consent_request_id: &str,
    ) -> Result<ConsentRefreshResult<YapilyProviderData>, DomainError> {
        let hosted_status = self
            .client
            .get_hosted_consent_request(consent_request_id)
            .await
            .map_err(|e| {
                warn!(error = %e, "Yapily get hosted consent request failed");
                match e {
                    crate::client::YapilyError::NotFound { .. } => DomainError::ConsentNotFound {
                        consent_id: consent_request_id.to_string(),
                    },
                    crate::client::YapilyError::Api { message, .. }
                    | crate::client::YapilyError::ConsentTypeInvalid { message }
                    | crate::client::YapilyError::UnsupportedAccount { message } => {
                        DomainError::ProviderError { message }
                    }
                }
            })?;

        info!(
            consent_request_id,
            status = ?hosted_status.status,
            latest_phase = ?hosted_status.latest_phase,
            has_token = hosted_status.consent_token.is_some(),
            consent_id = ?hosted_status.consent_id,
            "Yapily hosted consent request status",
        );

        let (status, error_detail) = map_hosted_status(
            hosted_status.status.as_deref(),
            hosted_status.latest_phase.as_deref(),
        );

        let mut updated_data = provider_data.clone();
        // Store the consent_token when Yapily reports it (AUTHORIZED state).
        if let Some(token) = hosted_status.consent_token {
            updated_data.consent_token = Some(token);
        }
        // Populate the real Yapily consent ID (different from consent_request_id)
        // which becomes available once the user has authorized.
        if let Some(consent_id) = hosted_status.consent_id {
            updated_data.yapily_consent_id = Some(consent_id.to_string());
        }

        // When authorized and the real consent ID is available, fetch full
        // consent details from the direct endpoint to obtain expires_at.
        if status == ConsentRecordStatus::Authorized {
            if let Some(ref consent_id) = updated_data.yapily_consent_id {
                return self
                    .refresh_via_consent_endpoint(&updated_data, consent_id)
                    .await;
            }
        }

        Ok(ConsentRefreshResult {
            // A refresh that lands in Error is encapsulated as a generic provider
            // error so the consent always carries a code (matching the webhook path).
            error_code: ConsentErrorCode::from_status(&status),
            status,
            provider_data: updated_data,
            error_detail,
            expires_at: None,
        })
    }

    /// Check consent status via the direct consent endpoint (post-authorization).
    ///
    /// Used when the real Yapily `consent_id` is known. Calls
    /// `GET /consents/{id}` and maps the `AuthorisationStatus` enum.
    async fn refresh_via_consent_endpoint(
        &self,
        provider_data: &YapilyProviderData,
        consent_id: &str,
    ) -> Result<ConsentRefreshResult<YapilyProviderData>, DomainError> {
        let consent_uuid = consent_id
            .parse::<uuid::Uuid>()
            .map_err(|e| DomainError::Internal {
                message: format!("Invalid Yapily consent UUID '{}': {}", consent_id, e),
            })?;

        let consent_details = self
            .client
            .get_consent_by_id(&consent_uuid)
            .await
            .map_err(|e| {
                warn!(error = %e, "Yapily get consent by ID failed");
                match e {
                    crate::client::YapilyError::NotFound { .. } => DomainError::ConsentNotFound {
                        consent_id: consent_id.to_string(),
                    },
                    crate::client::YapilyError::Api { message, .. }
                    | crate::client::YapilyError::ConsentTypeInvalid { message }
                    | crate::client::YapilyError::UnsupportedAccount { message } => {
                        DomainError::ProviderError { message }
                    }
                }
            })?;

        info!(
            %consent_id,
            status = ?consent_details.status,
            has_token = consent_details.consent_token.is_some(),
            "Yapily consent status (direct endpoint)",
        );

        let (status, error_detail) = map_yapily_status(consent_details.status);

        let mut updated_data = provider_data.clone();
        // Update consent_token if Yapily returns one (it may refresh).
        if let Some(token) = consent_details.consent_token {
            updated_data.consent_token = Some(token);
        }

        Ok(ConsentRefreshResult {
            // A refresh that lands in Error is encapsulated as a generic provider
            // error so the consent always carries a code (matching the webhook path).
            error_code: ConsentErrorCode::from_status(&status),
            status,
            provider_data: updated_data,
            error_detail,
            expires_at: consent_details.expires_at,
        })
    }

    /// Resolves the real Yapily consent ID from a hosted consent request ID.
    ///
    /// Calls `GET /hosted/consent-requests/{id}` and extracts the `consentId`
    /// field (which Yapily only populates after the user has authorized).
    async fn resolve_consent_id(&self, consent_request_id: &str) -> Option<String> {
        match self
            .client
            .get_hosted_consent_request(consent_request_id)
            .await
        {
            Ok(hosted) => {
                if let Some(consent_id) = hosted.consent_id {
                    let id = consent_id.to_string();
                    info!(
                        %consent_request_id,
                        %id,
                        "Resolved Yapily consent ID from hosted endpoint"
                    );
                    Some(id)
                } else {
                    info!(
                        %consent_request_id,
                        "Hosted endpoint returned no consent ID (not yet authorized)"
                    );
                    None
                }
            }
            Err(e) => {
                warn!(
                    %consent_request_id,
                    error = %e,
                    "Failed to resolve consent ID from hosted endpoint"
                );
                None
            }
        }
    }
}

// ── ConsentIntegration implementation ───────────────────────────────────────

impl ConsentIntegration for YapilyIntegration {
    type ProviderData = YapilyProviderData;

    /// Create consent at Yapily using the hosted pages flow.
    ///
    /// Flow:
    /// 1. Create hosted consent request for the caller-supplied institution
    ///    (Yapily handles user creation internally)
    /// 2. Return (ConsentInitResult, YapilyProviderData)
    ///
    /// The hosted flow redirects the user to a Yapily-hosted UI page where
    /// they complete bank selection and authorization. After completion,
    /// Yapily redirects the user to our `callback_url` with the consent
    /// token as a query parameter — same callback flow as the direct method.
    ///
    /// Note: duplicate-consent checking is handled by the orchestration layer
    /// (`ConsentService`), not here.
    async fn initialize(
        &self,
        institution_id: &str,
        country_code: &str,
        installation_id: &str,
        _redirect_url: &str,
        _locale: &str,
    ) -> Result<(ConsentInitResult, YapilyProviderData), DomainError> {
        // The caller-supplied Yapily institution id and country code are
        // trusted and forwarded verbatim; Yapily rejects unknown institutions.
        debug!(
            institution_id,
            country_code, installation_id, "Creating hosted consent"
        );

        // 1. Create hosted consent request
        //    We pass our own callback_url (not the caller's redirect_url) —
        //    Yapily redirects the user to our callback server after consent
        //    completion, which then redirects the user onward to redirect_url.
        let hosted_result = self
            .client
            .create_hosted_consent_request(
                installation_id,
                institution_id,
                country_code,
                &self.callback_url,
            )
            .await
            .map_err(|e| {
                warn!(error = %e, "Yapily create hosted consent request failed");
                match e {
                    crate::client::YapilyError::NotFound { message } => {
                        DomainError::ProviderError { message }
                    }
                    crate::client::YapilyError::Api { message, .. }
                    | crate::client::YapilyError::ConsentTypeInvalid { message }
                    | crate::client::YapilyError::UnsupportedAccount { message } => {
                        DomainError::ProviderError { message }
                    }
                }
            })?;

        // 2. Build result + provider data
        let consent_id = uuid::Uuid::new_v4().to_string();
        info!(
            %consent_id,
            institution_id,
            installation_id,
            yapily_consent_request_id = %hosted_result.consent_request_id,
            "Yapily hosted consent initialized",
        );

        // Already a DateTime<Utc>; converting it to itself is a no-op.
        let authorization_url_expires_at = hosted_result.authorisation_expires_at;

        // Determine consent features based on country_code.
        // Only UK OBIE consents (country_code == "GB") support lightweight extension.
        // EU PSD2 consents require full SCA re-authentication and cannot be extended.
        let mut features = Vec::new();
        if country_code == "GB" {
            features.push(bdp_core::consent::ConsentFeature::Extension);
            debug!(
                institution_id,
                "GB institution: Extension feature enabled for this consent"
            );
        }

        let init_result = ConsentInitResult {
            consent_id,
            authorization_url: hosted_result.hosted_url.clone(),
            authorization_url_expires_at,
            features,
            provider_ref: Some(hosted_result.consent_request_id.to_string()),
            processing_version: ProcessingVersion::current(),
            bank_identifier_scheme: Some(self.bank_identifier_scheme),
        };

        let provider_data = YapilyProviderData {
            yapily_user_uuid: hosted_result.user_id.to_string(),
            yapily_consent_request_id: Some(hosted_result.consent_request_id.to_string()),
            yapily_consent_id: None, // Not yet known; populated after authorization
            application_user_id: installation_id.to_string(),
            institution_id: institution_id.to_string(),
            authorization_url: Some(hosted_result.hosted_url),
            consent_token: None,
            oauth_state: None,
            reconfirm_by: None,
            last_confirmed_at: None,
        };

        Ok((init_result, provider_data))
    }

    /// Query Yapily for the current consent status.
    ///
    /// Routes to the appropriate Yapily endpoint based on available IDs:
    /// - If `yapily_consent_id` is populated (post-authorization), calls
    ///   `GET /consents/{id}` for direct consent status.
    /// - If only `yapily_consent_request_id` is available (pre-authorization),
    ///   calls `GET /hosted/consent-requests/{id}` for hosted flow polling.
    ///
    /// When the hosted endpoint reports AUTHORIZED, the real `consent_id`
    /// is populated in provider_data, so subsequent refreshes will use the
    /// direct consent endpoint.
    async fn refresh_consent_status(
        &self,
        provider_data: &YapilyProviderData,
    ) -> Result<ConsentRefreshResult<YapilyProviderData>, DomainError> {
        if let Some(ref consent_id) = provider_data.yapily_consent_id {
            self.refresh_via_consent_endpoint(provider_data, consent_id)
                .await
        } else if let Some(ref consent_request_id) = provider_data.yapily_consent_request_id {
            self.refresh_via_hosted_endpoint(provider_data, consent_request_id)
                .await
        } else {
            Err(DomainError::Internal {
                message: "No Yapily consent ID or consent request ID in provider data".into(),
            })
        }
    }

    /// Only a first authorization: a reauthorization keeps its token and the first
    /// hosted request, which still reports AUTHORIZED for the earlier grant.
    async fn refresh_pending_authorization(
        &self,
        provider_data: &YapilyProviderData,
    ) -> Result<Option<ConsentRefreshResult<YapilyProviderData>>, DomainError> {
        let (None, None, Some(consent_request_id)) = (
            &provider_data.consent_token,
            &provider_data.yapily_consent_id,
            &provider_data.yapily_consent_request_id,
        ) else {
            return Ok(None);
        };
        let mut refresh = self
            .refresh_via_hosted_endpoint(provider_data, consent_request_id)
            .await?;
        if refresh.status != ConsentRecordStatus::Authorized {
            return Ok(None);
        }
        if refresh.provider_data.consent_token.is_none()
            || refresh.provider_data.yapily_consent_id.is_none()
        {
            warn!(
                consent_request_id,
                "Yapily reports the consent request authorized without credentials"
            );
            return Ok(None);
        }
        let now = Utc::now();
        refresh.provider_data.last_confirmed_at = Some(now);
        refresh
            .expires_at
            .get_or_insert_with(|| now + chrono::Duration::days(DEFAULT_CONSENT_EXPIRATION_DAYS));
        Ok(Some(refresh))
    }

    /// Revoke consent at Yapily.
    ///
    /// Calls `DELETE /consents/{consentId}` using the Yapily consent ID
    /// stored in `provider_data`. If `yapily_consent_id` is not yet known
    /// but `yapily_consent_request_id` is available, resolves the consent
    /// ID from the hosted endpoint first. If neither ID is available,
    /// nothing to delete at Yapily.
    async fn revoke(&self, provider_data: &YapilyProviderData) -> Result<(), DomainError> {
        let consent_id = match provider_data.yapily_consent_id {
            Some(ref id) => id.clone(),
            None => {
                // Try to resolve consent ID from the hosted endpoint
                if let Some(ref request_id) = provider_data.yapily_consent_request_id {
                    if let Some(id) = self.resolve_consent_id(request_id).await {
                        id
                    } else {
                        info!(
                            consent_request_id = %request_id,
                            "No Yapily consent ID resolved from hosted endpoint; \
                             skipping provider-side revoke"
                        );
                        return Ok(());
                    }
                } else {
                    info!(
                        "No Yapily consent ID or request ID in provider data; \
                           skipping provider-side revoke"
                    );
                    return Ok(());
                }
            }
        };

        let consent_uuid = consent_id
            .parse::<uuid::Uuid>()
            .map_err(|e| DomainError::Internal {
                message: format!("Invalid Yapily consent UUID '{consent_id}': {e}"),
            })?;

        match self.client.delete_consent(&consent_uuid).await {
            Ok(()) => {
                info!(%consent_id, "Yapily consent revoked");
                Ok(())
            }
            Err(crate::client::YapilyError::NotFound { .. }) => {
                // Already gone at Yapily — treat as success.
                info!(%consent_id, "Yapily consent already deleted (404)");
                Ok(())
            }
            Err(
                crate::client::YapilyError::Api { message, .. }
                | crate::client::YapilyError::ConsentTypeInvalid { message }
                | crate::client::YapilyError::UnsupportedAccount { message },
            ) => Err(DomainError::ProviderError { message }),
        }
    }

    /// Request reauthorization at Yapily.
    ///
    /// Calls `PATCH /account-auth-requests` with the consent token.
    /// The user will be redirected to complete re-authentication at their bank.
    async fn recover(
        &self,
        provider_data: &YapilyProviderData,
        _locale: &str,
    ) -> Result<(ConsentRecoverResult, YapilyProviderData), DomainError> {
        // Core layer validates token presence; this is a defensive guard.
        let consent_token =
            provider_data
                .consent_token
                .as_deref()
                .ok_or_else(|| DomainError::Internal {
                    message: format!(
                        "consent_token missing in provider_data for {}",
                        provider_data.application_user_id
                    ),
                })?;

        let result = self
            .client
            .reauthorize_consent(consent_token, &self.callback_url)
            .await
            .map_err(|e| {
                warn!(error = %e, "Yapily consent reauthorization failed");
                match e {
                    client::YapilyError::NotFound { message } => DomainError::ConsentNotFound {
                        consent_id: message,
                    },
                    client::YapilyError::Api { message, .. }
                    | client::YapilyError::ConsentTypeInvalid { message }
                    | client::YapilyError::UnsupportedAccount { message } => {
                        DomainError::ProviderError { message }
                    }
                }
            })?;

        info!(
            application_user_id = %provider_data.application_user_id,
            "Yapily consent recovery initiated",
        );

        // Yapily reuses the existing consent_token; nothing in provider_data
        // needs to change for the post-redirect callback to work.
        Ok((
            ConsentRecoverResult {
                consent_id: provider_data.application_user_id.clone(),
                authorization_url: result.authorization_url,
                authorization_url_expires_at: result.expires_at,
            },
            provider_data.clone(),
        ))
    }

    /// Extract the consent token from Yapily provider data.
    fn consent_access_token(&self, provider_data: &YapilyProviderData) -> Option<String> {
        provider_data.consent_token.clone()
    }

    /// Yapily registers the hosted `consent_request_id` in the provider_ref
    /// index at initialization (see [`initialize`](Self::initialize)), so that
    /// is the key to drop when the consent is deleted.
    fn provider_ref(&self, provider_data: &YapilyProviderData) -> Option<String> {
        provider_data.yapily_consent_request_id.clone()
    }

    /// Extend a consent's reconfirmation deadline at Yapily.
    ///
    /// Calls `POST /consents/{consentId}/extend` (beta, `x-beta: true`).
    /// Only valid for UK OBIE consents that have the `Extension` feature flag.
    ///
    /// The orchestrator validates the feature flag before calling this method,
    /// so this method only runs for consents that are known to be extendable.
    async fn extend_consent(
        &self,
        provider_data: &YapilyProviderData,
        user_confirmed_at: DateTime<Utc>,
    ) -> Result<(bdp_core::consent::ConsentExtendResult, YapilyProviderData), DomainError> {
        // 1. Get yapily_consent_id (must be Some — the consent must be authorized)
        let yapily_consent_id =
            provider_data
                .yapily_consent_id
                .as_deref()
                .ok_or_else(|| DomainError::Internal {
                    message: "yapily_consent_id is not set; consent may not be authorized"
                        .to_string(),
                })?;

        // 2. Call Yapily extend API
        let extend_result = self
            .client
            .extend_consent(yapily_consent_id, user_confirmed_at)
            .await
            .map_err(|e| {
                warn!(error = %e, "Yapily extend consent failed");
                match e {
                    crate::client::YapilyError::NotFound { message } => {
                        DomainError::ConsentNotFound {
                            consent_id: message,
                        }
                    }
                    crate::client::YapilyError::ConsentTypeInvalid { message } => {
                        DomainError::NotSupported { message }
                    }
                    crate::client::YapilyError::Api { message, .. }
                    | crate::client::YapilyError::UnsupportedAccount { message } => {
                        DomainError::ProviderError { message }
                    }
                }
            })?;

        // 3. Update provider data with new reconfirm_by and last_confirmed_at
        let mut updated = provider_data.clone();
        updated.reconfirm_by = extend_result.reconfirm_by;
        updated.last_confirmed_at = Some(user_confirmed_at);

        let domain_result = bdp_core::consent::ConsentExtendResult {
            consent_id: provider_data.application_user_id.clone(),
            reconfirm_by: extend_result.reconfirm_by,
            authorization_url: None,
            authorization_url_expires_at: None,
        };

        Ok((domain_result, updated))
    }

    async fn resolve_bank_identifier(
        &self,
        provider_data: &Self::ProviderData,
        scheme: BankIdentifierScheme,
        consent_id: &str,
        institution_id: &str,
        account_id: &str,
    ) -> Result<Option<BankIdentifier>, DomainError> {
        // Unreachable during sync (the orchestrator resolves the token first),
        // but Ok(None) here would surface as a confusing missing-identifier
        // error downstream.
        let Some(consent_token) = &provider_data.consent_token else {
            return Err(DomainError::ProviderError {
                message: format!(
                    "Cannot resolve bank identifier for account {account_id} without a consent token",
                ),
            });
        };

        let account = self
            .client
            .get_account(account_id, consent_token)
            .await
            .map_err(|e| {
                warn!(account_id, error = %e, "Failed to load account for bank identifier resolution");
                DomainError::ProviderError {
                    message: format!("Failed to load account {account_id}: {e}"),
                }
            })?;

        // Accounts without a derivable identifier are excluded by
        // list_accounts, so this failing means the account state is broken —
        // error rather than degrade to None (identifiers feed downstream
        // dedup).
        let bank_identifier =
            pick_account_bank_identifier(&account, self.fix_sandbox_iban_checksums).map_err(
                |reason| {
                    warn!(
                        consent_id,
                        institution_id,
                        account_id,
                        reason,
                        "No bank identifier derivable from the account's IBAN"
                    );
                    DomainError::BankIdentifierUnavailable {
                        consent_id: consent_id.to_string(),
                        institution_id: institution_id.to_string(),
                        account_id: account_id.to_string(),
                        reason,
                    }
                },
            )?;

        info!(
            account_id,
            scheme = %scheme,
            "Resolved domestic bank code from IBAN",
        );

        Ok(Some(BankIdentifier::new(scheme, bank_identifier)))
    }
}

// ── TransactionIntegration trait implementation ──────────────────────────────

impl TransactionIntegration for YapilyIntegration {
    type BatchInfo = YapilyBatchInfo;
    type Summary = bdp_core::integration::transaction::Cursor;

    /// Asynchronously loads a batch of transactions from the Yapily API.
    ///
    /// The `consent_token` is resolved by the orchestration layer
    /// (`TransactionSyncOrchestrator`) via `ConsentOperations::get_auth_token`.
    async fn load_batch(
        &self,
        consent_id: &str,
        account_id: &str,
        consent_token: &str,
        options: LoadingOptions<Self::BatchInfo>,
    ) -> Result<DataBatch<YapilyBatchInfo, Self::Summary>, DomainError> {
        let bank_identifier = options
            .bank_identifier
            .as_ref()
            .map(bdp_core::integration::bank_identifier::BankIdentifier::to_wire_string)
            .unwrap_or_default();

        let (batch_info, end_timestamp) = (options.batch_info, options.end_timestamp);

        let offset = batch_info.offset;
        let after = batch_info.current_cursor;

        // Validate the provided cursor: one this enclave issued, for this
        // consent and account, by the sync of an earlier day (RFC-0019 B3).
        // The batch state was read from it unauthenticated; nothing is
        // fetched before this check.
        if let After::Cursor(ref cursor) = after {
            let cursor_state = CursorState::decode(cursor, &self.cursor_keys)?;

            if !cursor_state.validate_scope(consent_id, account_id) {
                return Err(DomainError::InvalidCursor {
                    message: "Cursor does not match provided consent_id and account_id".to_string(),
                });
            }
            cursor_state.ensure_before(consent_id, options.worldwide_day)?;
        }

        let start_date = batch_info.start_date.ok_or(DomainError::InvalidRequest {
            message: "Invalid batch_info: start period cannot be found".to_string(),
        })?;

        info!(
            consent_id,
            account_id,
            from = %start_date,
            before = %end_timestamp,
            offset,
            limit = PAGE_LIMIT,
            "Yapily list_transactions request",
        );

        let api_start = Instant::now();
        self.metrics
            .provider_api_calls_total
            .get_or_create(&ProviderOpLabel {
                provider: "yapily".to_string(),
                operation: "load_batch".to_string(),
            })
            .inc();

        let list_result = self
            .client
            .list_transactions(
                consent_token,
                account_id,
                &crate::client::TransactionOptions {
                    from: Some(start_date),
                    before: Some(end_timestamp),
                    limit: Some(PAGE_LIMIT),
                    offset: Some(i32::try_from(offset).unwrap_or(i32::MAX)),
                },
            )
            .await;

        // Record the API call latency once, regardless of outcome.
        self.metrics
            .provider_api_latency_seconds
            .get_or_create(&ProviderOpLabel {
                provider: "yapily".to_string(),
                operation: "load_batch".to_string(),
            })
            .observe(api_start.elapsed().as_secs_f64());

        // An unsupported account reached here: report it; the error still
        // propagates below.
        if let Err(crate::client::YapilyError::UnsupportedAccount { .. }) = &list_result {
            self.report_unsupported_account(consent_id, account_id, consent_token)
                .await;
        }

        let result = list_result
            .map_err(|e| self.list_error_to_domain(e, consent_id, account_id, "load_batch"))?;

        let returned_count = u32::try_from(result.transactions.len()).unwrap_or(u32::MAX);
        let next_offset = offset + returned_count;
        let has_more = result.has_more;

        info!(
            consent_id,
            account_id,
            returned_count,
            offset,
            next_offset,
            has_more,
            "Yapily transaction batch loaded",
        );

        // Log raw transactionMutability values for diagnostic visibility.
        for tx in &result.transactions {
            debug!(
                tx_id = %tx.id,
                status = ?tx.status,
                raw_mutability = ?tx.raw_transaction_mutability,
                booking_date = ?tx.booking_date_time,
                client_is_mutable = tx.is_mutable,
                "Yapily raw transaction mutability",
            );
        }

        // Apply configured mutability strategy (may override client's is_mutable)
        let mut transactions = result.transactions;
        self.apply_mutability_strategy(&mut transactions, end_timestamp);

        // Map client transactions to domain transactions, logging skipped entries
        let mut skipped_count = 0u32;
        let domain_transactions: Vec<bdp_core::integration::transaction::Transaction> =
            transactions
                .iter()
                .filter_map(|tx| match api_to_domain(tx, &bank_identifier) {
                    Ok(domain_tx) => Some(domain_tx),
                    Err(e) => {
                        skipped_count += 1;
                        warn!(
                            consent_id,
                            account_id,
                            tx_id = %tx.id,
                            currency = %tx.currency,
                            amount = tx.amount,
                            error = %e,
                            "Skipping transaction: failed to map to domain model",
                        );
                        None
                    }
                })
                .collect();

        if skipped_count > 0 {
            warn!(
                consent_id,
                account_id,
                returned_count,
                skipped_count,
                accepted_count = domain_transactions.len(),
                "Some transactions were skipped during mapping",
            );
        }

        // From the loaded transactions identify the oldest mutable transaction datetime.
        // Mutability has already been resolved by the configured strategy.
        let oldest_mutable_in_batch = transactions
            .iter()
            .filter(|tx| tx.is_mutable)
            .filter_map(|tx| tx.date)
            .min();

        // Merge with previously tracked oldest mutable transaction across batches
        let oldest_mutable_transaction = match (
            batch_info.oldest_mutable_transaction_date,
            oldest_mutable_in_batch,
        ) {
            (Some(ts1), Some(ts2)) => Some(ts1.min(ts2)),
            (a, b) => a.or(b),
        };

        // Prepare the batch state
        let state = if has_more {
            let next_batch_info = YapilyBatchInfo {
                current_cursor: after,
                start_date: batch_info.start_date,
                oldest_mutable_transaction_date: oldest_mutable_transaction,
                offset: next_offset,
                previous_sequence: batch_info.previous_sequence,
            };

            BatchLoadingState::HasMore(next_batch_info)
        } else {
            let cursor_state = CursorState::new_from_consent(
                consent_id,
                account_id,
                oldest_mutable_transaction,
                end_timestamp,
                batch_info.previous_sequence + 1,
                cursor_day(options.worldwide_day)?,
            );

            let cursor = cursor_state.encode(&self.cursor_keys)?;

            self.metrics.provider_cursor_transitions_total.inc();

            BatchLoadingState::Finished(cursor)
        };

        Ok(DataBatch {
            transactions: domain_transactions,
            state,
        })
    }
}

impl YapilyIntegration {
    /// Count and map a failed transaction listing, for the sync
    /// (`load_batch`) and the raw read (`load_raw`) alike.
    fn list_error_to_domain(
        &self,
        e: crate::client::YapilyError,
        consent_id: &str,
        account_id: &str,
        operation: &str,
    ) -> DomainError {
        warn!(consent_id, account_id, error = %e, "Yapily list transactions API call failed");
        match &e {
            crate::client::YapilyError::NotFound { .. } => {
                self.metrics
                    .provider_auth_failures_total
                    .get_or_create(&ProviderReasonLabel {
                        provider: "yapily".to_string(),
                        reason: "not_found".to_string(),
                    })
                    .inc();
            }
            crate::client::YapilyError::Api { message, .. } => {
                if message.contains("401") || message.contains("403") {
                    self.metrics
                        .provider_auth_failures_total
                        .get_or_create(&ProviderReasonLabel {
                            provider: "yapily".to_string(),
                            reason: "token_rejected".to_string(),
                        })
                        .inc();
                }
            }
            crate::client::YapilyError::ConsentTypeInvalid { .. } => {}
            // Handled above via early return; arm kept for exhaustiveness.
            crate::client::YapilyError::UnsupportedAccount { .. } => {}
        }
        if let Some(class) = yapily_error_status_class(&e) {
            self.metrics
                .provider_api_errors_total
                .get_or_create(&ProviderErrorLabel {
                    provider: "yapily".to_string(),
                    operation: operation.to_string(),
                    status_class: class.to_string(),
                })
                .inc();
        }
        match e {
            crate::client::YapilyError::NotFound { .. } => DomainError::ConsentNotFound {
                consent_id: consent_id.to_string(),
            },
            crate::client::YapilyError::Api { message, .. }
            | crate::client::YapilyError::ConsentTypeInvalid { message }
            | crate::client::YapilyError::UnsupportedAccount { message } => {
                DomainError::ProviderError { message }
            }
        }
    }

    /// An unsupported account reached transaction loading, so its type was
    /// not in the denylist (else `list_accounts` would have filtered it).
    /// Log and count it with its accountType so an operator can add it.
    async fn report_unsupported_account(
        &self,
        consent_id: &str,
        account_id: &str,
        consent_token: &str,
    ) {
        let account_type = self
            .client
            .get_account(account_id, consent_token)
            .await
            .ok()
            .and_then(|a| {
                a.account_type
                    .as_ref()
                    .and_then(crate::client::account_type_code)
            })
            .unwrap_or_else(|| "UNKNOWN".to_string());

        warn!(
            consent_id,
            account_id,
            account_type = %account_type,
            "Unsupported account reached transaction loading; add its accountType to the denylist",
        );
        self.metrics
            .provider_unsupported_account_total
            .get_or_create(&ProviderAccountTypeLabel {
                provider: "yapily".to_string(),
                account_type,
            })
            .inc();
    }
}

// ── RawTransactionIntegration trait implementation ───────────────────────────

/// A raw read's position in Yapily's list: the offset of the next page.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct YapilyRawPage {
    pub offset: u32,
}

impl RawTransactionIntegration for YapilyIntegration {
    type Page = YapilyRawPage;

    /// Loads one page of the range from the Yapily API (RFC-0021): the same
    /// `from` / `before` listing a sync reads, with no cursor and no
    /// mutability tracking.
    async fn load_raw(
        &self,
        consent_id: &str,
        account_id: &str,
        consent_token: &str,
        options: RawLoadingOptions<YapilyRawPage>,
    ) -> Result<RawBatch<YapilyRawPage>, DomainError> {
        let bank_identifier = options
            .bank_identifier
            .as_ref()
            .map(bdp_core::integration::bank_identifier::BankIdentifier::to_wire_string)
            .unwrap_or_default();
        let offset = options.page.map_or(0, |page| page.offset);

        info!(
            consent_id,
            account_id,
            from = %options.start_timestamp,
            before = %options.end_timestamp,
            offset,
            limit = PAGE_LIMIT,
            "Yapily raw list_transactions request",
        );

        let label = ProviderOpLabel {
            provider: "yapily".to_string(),
            operation: "load_raw".to_string(),
        };
        let api_start = Instant::now();
        self.metrics
            .provider_api_calls_total
            .get_or_create(&label)
            .inc();

        let list_result = self
            .client
            .list_transactions(
                consent_token,
                account_id,
                &crate::client::TransactionOptions {
                    from: Some(options.start_timestamp),
                    before: Some(options.end_timestamp),
                    limit: Some(PAGE_LIMIT),
                    offset: Some(i32::try_from(offset).unwrap_or(i32::MAX)),
                },
            )
            .await;

        self.metrics
            .provider_api_latency_seconds
            .get_or_create(&label)
            .observe(api_start.elapsed().as_secs_f64());

        if let Err(crate::client::YapilyError::UnsupportedAccount { .. }) = &list_result {
            self.report_unsupported_account(consent_id, account_id, consent_token)
                .await;
        }

        let result = list_result
            .map_err(|e| self.list_error_to_domain(e, consent_id, account_id, "load_raw"))?;

        let returned_count = u32::try_from(result.transactions.len()).unwrap_or(u32::MAX);
        // An empty page ends the read whatever the provider says about more:
        // the offset would not advance.
        let next = (result.has_more && returned_count > 0).then_some(YapilyRawPage {
            offset: offset.saturating_add(returned_count),
        });

        let mut skipped_count = 0u32;
        let records: Vec<RawRecord> = result
            .transactions
            .iter()
            .filter_map(|tx| match api_to_raw(tx, &bank_identifier) {
                Ok(record) => Some(record),
                Err(e) => {
                    skipped_count += 1;
                    warn!(
                        consent_id,
                        account_id,
                        tx_id = %tx.id,
                        currency = %tx.currency,
                        error = %e,
                        "Skipping transaction: failed to map to domain model",
                    );
                    None
                }
            })
            .collect();

        info!(
            consent_id,
            account_id,
            returned_count,
            skipped_count,
            offset,
            has_more = next.is_some(),
            "Yapily raw transaction page loaded",
        );

        Ok(RawBatch { records, next })
    }
}

// ── AccountIntegration trait implementation ──────────────────────────────────

impl AccountIntegration for YapilyIntegration {
    /// List bank accounts from the Yapily API.
    ///
    /// The `consent_token` is resolved by the service layer
    /// (`AccountService`) via `ConsentOperations::get_auth_token`.
    async fn list_accounts(&self, consent_token: &str) -> Result<Vec<Account>, DomainError> {
        debug!("Fetching accounts from Yapily API");

        let api_start = Instant::now();
        self.metrics
            .provider_api_calls_total
            .get_or_create(&ProviderOpLabel {
                provider: "yapily".to_string(),
                operation: "list_accounts".to_string(),
            })
            .inc();

        let yapily_accounts = self
            .client
            .list_accounts(consent_token)
            .await
            .map_err(|e| {
                self.metrics
                    .provider_api_latency_seconds
                    .get_or_create(&ProviderOpLabel {
                        provider: "yapily".to_string(),
                        operation: "list_accounts".to_string(),
                    })
                    .observe(api_start.elapsed().as_secs_f64());

                warn!(error = %e, "Yapily list accounts API call failed");
                if let crate::client::YapilyError::Api { ref message, .. } = e {
                    if message.contains("401") || message.contains("403") {
                        self.metrics
                            .provider_auth_failures_total
                            .get_or_create(&ProviderReasonLabel {
                                provider: "yapily".to_string(),
                                reason: "token_rejected".to_string(),
                            })
                            .inc();
                    }
                }
                if let Some(class) = yapily_error_status_class(&e) {
                    self.metrics
                        .provider_api_errors_total
                        .get_or_create(&ProviderErrorLabel {
                            provider: "yapily".to_string(),
                            operation: "list_accounts".to_string(),
                            status_class: class.to_string(),
                        })
                        .inc();
                }
                match e {
                    crate::client::YapilyError::NotFound { message } => {
                        DomainError::ProviderError { message }
                    }
                    crate::client::YapilyError::Api { message, .. }
                    | crate::client::YapilyError::ConsentTypeInvalid { message }
                    | crate::client::YapilyError::UnsupportedAccount { message } => {
                        DomainError::ProviderError { message }
                    }
                }
            })?;

        self.metrics
            .provider_api_latency_seconds
            .get_or_create(&ProviderOpLabel {
                provider: "yapily".to_string(),
                operation: "list_accounts".to_string(),
            })
            .observe(api_start.elapsed().as_secs_f64());

        let total = yapily_accounts.len();

        // Include an account iff `resolve_bank_identifier` would succeed for
        // it: identifiers feed downstream dedup, so accounts without a
        // derivable one must never enter a consent. UK accounts served by
        // Yapily always carry an IBAN; the only known exception is sandbox
        // IBANs with broken check digits, covered by the config-gated fixup.
        let fix_sandbox_iban_checksums = self.fix_sandbox_iban_checksums;
        let accounts: Vec<Account> = yapily_accounts
            .iter()
            .filter(|a| {
                // Drop account types configured as unsupported (no transactions),
                // so they never reach transaction loading.
                match a
                    .account_type
                    .as_ref()
                    .and_then(crate::client::account_type_code)
                {
                    Some(code) if self.unsupported_account_types.contains(&code) => {
                        warn!(account_id = %a.id, account_type = %code, "Filtering unsupported account type");
                        self.metrics
                            .provider_accounts_filtered_total
                            .get_or_create(&ProviderAccountTypeLabel {
                                provider: "yapily".to_string(),
                                account_type: code,
                            })
                            .inc();
                        false
                    }
                    _ => true,
                }
            })
            .filter(|a| match pick_account_bank_identifier(a, fix_sandbox_iban_checksums) {
                Ok(_) => true,
                Err(reason) => {
                    warn!(
                        account_id = %a.id,
                        reason,
                        "Excluding Yapily account without a derivable bank identifier",
                    );
                    false
                }
            })
            .map(yapily_account_to_domain)
            .collect();

        debug!(total, included = accounts.len(), "Yapily accounts fetched");

        Ok(accounts)
    }
}

/// Classify a `YapilyError` into an HTTP status class (`"4xx"` or `"5xx"`).
///
/// Returns `None` for errors without an HTTP status (missing fields, parse errors).
fn yapily_error_status_class(err: &crate::client::YapilyError) -> Option<&'static str> {
    match err {
        crate::client::YapilyError::NotFound { .. } => Some("4xx"),
        crate::client::YapilyError::ConsentTypeInvalid { .. } => Some("4xx"),
        crate::client::YapilyError::UnsupportedAccount { .. } => Some("4xx"),
        crate::client::YapilyError::Api {
            http_status: Some(s),
            ..
        } => {
            if (400..500).contains(s) {
                Some("4xx")
            } else if (500..600).contains(s) {
                Some("5xx")
            } else {
                None
            }
        }
        crate::client::YapilyError::Api {
            http_status: None, ..
        } => None,
    }
}

/// Map a hosted consent request status string to a domain `ConsentRecordStatus`.
///
/// Hosted consent responses use plain strings like "AUTHORIZED",
/// "AWAITING_AUTHORIZATION", "REJECTED", etc. — not the
/// `AuthorisationStatus` enum used by `GET /consents`.
fn map_hosted_status(
    status: Option<&str>,
    phase: Option<&str>,
) -> (ConsentRecordStatus, Option<String>) {
    match status {
        Some("AUTHORIZED") => (ConsentRecordStatus::Authorized, None),
        Some("AWAITING_AUTHORIZATION") | Some("AWAITING_DECOUPLED_AUTHORIZATION") => {
            (ConsentRecordStatus::AwaitingAuthorization, None)
        }
        Some("REJECTED") => (
            ConsentRecordStatus::Error,
            Some("Authorization rejected by user or institution".into()),
        ),
        Some("FAILED") => (
            ConsentRecordStatus::Error,
            Some("Authorization failed at institution".into()),
        ),
        Some("REVOKED") => (ConsentRecordStatus::Revoked, None),
        Some("EXPIRED") | Some("AWAITING_RE_AUTHORIZATION") => (ConsentRecordStatus::Expired, None),
        Some(other) => (
            ConsentRecordStatus::Error,
            Some(format!("Unknown hosted consent status: {other}")),
        ),
        None => match phase {
            Some(p) => map_phase_to_status(p),
            None => (
                ConsentRecordStatus::Error,
                Some("No status returned from provider".into()),
            ),
        },
    }
}

fn map_phase_to_status(phase: &str) -> (ConsentRecordStatus, Option<String>) {
    match phase {
        "INITIATED"
        | "INSTITUTION_SUBMITTED"
        | "AUTHORISATION_CREATED"
        | "AUTHORISATION_INITIATED"
        | "EMBEDDED_CREDENTIAL_REQUESTED"
        | "EMBEDDED_CODE_REQUESTED"
        | "EMBEDDED_TYPE_REQUESTED"
        | "EMBEDDED_CODE_COLLECTED"
        | "EMBEDDED_TYPE_SELECTED"
        | "CONSENT_POLLING_STARTED"
        | "CONSENT_POLLING_ENDED"
        | "DECOUPLED_AUTHORISATION" => (ConsentRecordStatus::AwaitingAuthorization, None),
        "AUTHORISATION_FAILED" => (
            ConsentRecordStatus::Error,
            Some("Authorization failed at institution".into()),
        ),
        "AUTHORISATION_REJECTED" => (
            ConsentRecordStatus::Error,
            Some("Authorization rejected by user or institution".into()),
        ),
        "AUTHORISED" => (ConsentRecordStatus::Authorized, None),
        // FINISHED phase could appear in both successful and unsuccessful authorization cases;
        // treat unknown phases as errors.
        other => (
            ConsentRecordStatus::Error,
            Some(format!("Unknown consent phase: {other}")),
        ),
    }
}

/// Map a Yapily `AuthorisationStatus` to a domain `ConsentRecordStatus`
/// and optional error detail string.
///
/// See RFC-0001 for the complete mapping table.
fn map_yapily_status(
    status: Option<crate::client::api_client::types::AuthorisationStatus>,
) -> (ConsentRecordStatus, Option<String>) {
    use crate::client::api_client::types::AuthorisationStatus;

    match status {
        Some(AuthorisationStatus::Authorized) => (ConsentRecordStatus::Authorized, None),
        Some(AuthorisationStatus::AwaitingAuthorization)
        | Some(AuthorisationStatus::AwaitingFurtherAuthorization)
        | Some(AuthorisationStatus::AwaitingDecoupledAuthorization)
        | Some(AuthorisationStatus::AwaitingDecoupledPreAuthorization)
        | Some(AuthorisationStatus::AwaitingPreAuthorization)
        | Some(AuthorisationStatus::AwaitingScaMethod)
        | Some(AuthorisationStatus::AwaitingScaCode)
        | Some(AuthorisationStatus::PreAuthorized) => {
            (ConsentRecordStatus::AwaitingAuthorization, None)
        }
        Some(AuthorisationStatus::AwaitingReAuthorization) => {
            (ConsentRecordStatus::ReauthorizationRequired, None)
        }
        Some(AuthorisationStatus::Revoked) => (ConsentRecordStatus::Revoked, None),
        Some(AuthorisationStatus::Rejected) => (
            ConsentRecordStatus::Error,
            Some("Authorization rejected by user or institution".into()),
        ),
        Some(AuthorisationStatus::Failed) => (
            ConsentRecordStatus::Error,
            Some("Authorization failed at institution".into()),
        ),
        Some(AuthorisationStatus::Expired) | Some(AuthorisationStatus::Consumed) => {
            (ConsentRecordStatus::Expired, None)
        }
        Some(AuthorisationStatus::Invalid) | Some(AuthorisationStatus::Unknown) | None => (
            ConsentRecordStatus::Error,
            Some("Unknown or invalid status from provider".into()),
        ),
    }
}

/// Derive the per-account bank identifier (`"{country_code}:{bank_code}"`,
/// scheme `dbc`) from a Yapily account's IBAN, or why no usable IBAN exists.
/// Accounts yielding an error are excluded from `list_accounts` so that
/// downstream `resolve_bank_identifier` always succeeds — both call this,
/// guaranteeing they agree on inclusion.
///
/// `fix_sandbox_iban_checksums` repairs MOD-97 check digits of otherwise
/// well-formed IBANs (Yapily's UK Modelo sandbox emits broken ones); the gate
/// is config-driven, off by default, and must stay off in production.
pub(crate) fn pick_account_bank_identifier(
    a: &crate::client::YapilyAccount,
    fix_sandbox_iban_checksums: bool,
) -> Result<String, String> {
    let iban_str = &a
        .identifications
        .iter()
        .find(|id| id.identification_type == "Iban")
        .ok_or("no IBAN")?
        .identification;

    let iban = match iban_str.parse::<iban::Iban>() {
        Ok(iban) => iban,
        Err(e) if fix_sandbox_iban_checksums => {
            let iban = fix_iban_check_digits(iban_str)
                .and_then(|fixed| fixed.parse::<iban::Iban>().ok())
                .ok_or_else(|| format!("invalid IBAN: {e}"))?;
            warn!(
                account_id = %a.id,
                "Applied sandbox IBAN checksum fixup (must never happen in production)",
            );
            iban
        }
        Err(e) => return Err(format!("invalid IBAN: {e}")),
    };

    let bban = iban.bban();
    let bank_code = bban
        .bank_identifier()
        .ok_or_else(|| format!("{} IBAN has no bank code", iban.country_code()))?;
    Ok(format!("{}:{}", iban.country_code(), bank_code))
}

/// Recompute the MOD-97 check digits (ISO 13616) for an IBAN-shaped string,
/// leaving country code and BBAN untouched. Returns `None` for strings that
/// are not even IBAN-shaped; structural problems still fail the subsequent
/// parse, so only the checksum is ever repaired.
fn fix_iban_check_digits(iban_str: &str) -> Option<String> {
    let s: String = iban_str.split_whitespace().collect();
    if s.len() < 5 || !s.is_ascii() {
        return None;
    }
    let (country, rest) = s.split_at(2);
    let bban = &rest[2..];
    if !country.chars().all(|c| c.is_ascii_uppercase())
        || !bban.chars().all(|c| c.is_ascii_alphanumeric())
    {
        return None;
    }

    // MOD-97 over "{bban}{country}00", letters mapped A=10..Z=35.
    let mut remainder: u32 = 0;
    for c in bban.chars().chain(country.chars()).chain("00".chars()) {
        let value = c.to_digit(36)?;
        let shift = if value < 10 { 10 } else { 100 };
        remainder = (remainder * shift + value) % 97;
    }
    let check_digits = 98 - remainder;

    Some(format!("{country}{check_digits:02}{bban}"))
}

/// Map a Yapily account to the domain `Account` type.
fn yapily_account_to_domain(a: &crate::client::YapilyAccount) -> Account {
    // Extract IBAN for URN (globally unique identifier)
    let iban = a
        .identifications
        .iter()
        .find(|id| id.identification_type == "Iban");

    // Extract mask: last 4 chars of IBAN or first identification value
    let mask = iban.or_else(|| a.identifications.first()).map(|id| {
        let chars: Vec<char> = id.identification.chars().collect();
        let start = chars.len().saturating_sub(4);
        chars[start..].iter().collect::<String>()
    });

    Account {
        id: a.id.clone(),
        name: a.nickname.clone(),
        official_name: a.description.clone(),
        mask,
        urn: iban.map(|id| id.identification.clone()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use bdp_core::consent::{
        AuthorizedConsentState, AwaitingAuthorizationConsentState, ConsentOperations,
        ConsentRecord, ConsentRecordState, ConsentRecordStatus, ConsentServiceOrchestrator,
        ExpiredConsentState,
    };
    use bdp_core::integration::AccountIntegration;
    use bdp_core::ConsentStore;
    use bdp_kv_store::NamespaceConfig;
    use bdp_kv_store_inmemory::{InMemoryBackend, InMemoryNamespace};
    use bdp_store::ConsentStoreKv;
    use chrono::Utc;
    use serde_json::json;
    use wiremock::matchers::{header, method, path};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    /// Creates a test YapilyIntegration + ConsentService backed by a mock Yapily API server.
    async fn setup(
        server: &MockServer,
    ) -> (
        Arc<YapilyIntegration>,
        Arc<ConsentServiceOrchestrator<YapilyIntegration, ConsentStoreKv<InMemoryNamespace>>>,
        Arc<ConsentStoreKv<InMemoryNamespace>>,
    ) {
        setup_with_unsupported_types(server, HashSet::new()).await
    }

    /// Like [`setup`], but with a configured unsupported-account-type denylist.
    async fn setup_with_unsupported_types(
        server: &MockServer,
        unsupported_account_types: HashSet<String>,
    ) -> (
        Arc<YapilyIntegration>,
        Arc<ConsentServiceOrchestrator<YapilyIntegration, ConsentStoreKv<InMemoryNamespace>>>,
        Arc<ConsentStoreKv<InMemoryNamespace>>,
    ) {
        let client = Arc::new(YapilyClient::new_without_auth(&server.uri()));
        let backend = InMemoryBackend::open(&[
            NamespaceConfig::new("consent_records"),
            NamespaceConfig::new("pending_index"),
            NamespaceConfig::new("provider_ref_index"),
        ]);
        let store = Arc::new(ConsentStoreKv::new(
            backend.namespace("consent_records"),
            backend.namespace("pending_index"),
            backend.namespace("provider_ref_index"),
        ));
        let callback_url = format!("{}/callback", server.uri());
        let metrics = Arc::new(bdp_metrics::Metrics::new());
        let integration = Arc::new(YapilyIntegration::new(
            client,
            callback_url,
            MutabilityConfig::default(),
            unsupported_account_types,
            metrics.clone(),
            BankIdentifierScheme::Dbc,
            false,
            bdp_sync_adapter::cursor::CursorKeys::installed([0x5C; 32]),
        ));
        let consent_service = Arc::new(ConsentServiceOrchestrator::new(
            integration.clone(),
            store.clone(),
            300, // max_confirmation_age_secs
            metrics,
        ));
        (integration, consent_service, store)
    }

    /// Mounts a POST /hosted/consent-requests endpoint that returns a hosted consent response.
    async fn mock_hosted_consent_request(
        server: &MockServer,
        consent_request_id: &str,
        user_id: &str,
        hosted_url: &str,
    ) {
        Mock::given(method("POST"))
            .and(path("/hosted/consent-requests"))
            .respond_with(ResponseTemplate::new(201).set_body_json(json!({
                "meta": { "tracingId": "test-trace" },
                "data": {
                    "consentRequestId": consent_request_id,
                    "userId": user_id,
                    "hostedUrl": hosted_url,
                    "authorisationExpiresAt": "2025-12-31T23:59:59Z"
                }
            })))
            .expect(1)
            .mount(server)
            .await;
    }

    // ── InitializeConsent Tests ──────────────────────────────────────────

    #[tokio::test]
    async fn test_initialize_consent_happy_path() {
        let server = MockServer::start().await;
        let (_integration, consent_service, store) = setup(&server).await;

        let consent_request_id = "11111111-2222-3333-4444-555555555555";
        let user_id = "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee";
        let hosted_url = "https://hosted.yapily.com/consent?authToken=abc";

        mock_hosted_consent_request(&server, consent_request_id, user_id, hosted_url).await;

        let result = consent_service
            .initialize_consent(
                "bank-1",
                "GB",
                "installation-1",
                "https://example.com/callback",
                "",
            )
            .await
            .unwrap();

        // Consent ID should be a UUID (not the Yapily consent request ID)
        assert!(!result.consent_id.is_empty());
        assert_ne!(result.consent_id, consent_request_id);
        assert_eq!(result.authorization_url, hosted_url);

        // Verify the consent was persisted
        let stored: ConsentRecord<YapilyProviderData> =
            store.get_by_id(&result.consent_id).await.unwrap().unwrap();
        assert_eq!(stored.institution_id, "bank-1");
        assert_eq!(stored.installation_id, "installation-1");
        assert_eq!(stored.status(), ConsentRecordStatus::AwaitingAuthorization);
        assert_eq!(stored.provider_data.yapily_user_uuid, user_id);
        assert_eq!(
            stored.provider_data.yapily_consent_request_id,
            Some(consent_request_id.to_string())
        );
        assert_eq!(stored.provider_data.yapily_consent_id, None);
        // The caller-supplied institution id is stored verbatim.
        assert_eq!(stored.provider_data.institution_id, "bank-1");
    }

    /// Deleting a consent must also drop its `provider_ref → consent_id` index
    /// entry, so stale mappings do not outlive the consent.
    #[tokio::test]
    async fn test_delete_consent_removes_provider_ref_entry() {
        let server = MockServer::start().await;
        let (_integration, consent_service, store) = setup(&server).await;

        let consent_request_id = "11111111-2222-3333-4444-555555555555";
        let user_id = "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee";
        let hosted_url = "https://hosted.yapily.com/consent?authToken=abc";
        mock_hosted_consent_request(&server, consent_request_id, user_id, hosted_url).await;

        let result = consent_service
            .initialize_consent(
                "bank-1",
                "GB",
                "installation-1",
                "https://example.com/callback",
                "",
            )
            .await
            .unwrap();

        // After init the index resolves consent_request_id → our consent.
        let via_ref: Option<ConsentRecord<YapilyProviderData>> =
            store.get_by_provider_ref(consent_request_id).await.unwrap();
        assert_eq!(
            via_ref.map(|r| r.consent_id),
            Some(result.consent_id.clone()),
            "provider_ref index should resolve to the consent after init",
        );

        // Deleting the consent (AwaitingAuthorization, no Yapily consent id yet →
        // provider-side revoke is skipped) must also drop the index entry.
        consent_service
            .delete_consent(&result.consent_id)
            .await
            .unwrap();

        let via_ref_after: Option<ConsentRecord<YapilyProviderData>> =
            store.get_by_provider_ref(consent_request_id).await.unwrap();
        assert!(
            via_ref_after.is_none(),
            "provider_ref index entry should be gone after delete_consent",
        );
    }

    /// The caller-supplied institution id and country code are forwarded to
    /// Yapily verbatim — no mapping, no validation.
    #[tokio::test]
    async fn test_initialize_consent_passes_institution_and_country_upstream() {
        let server = MockServer::start().await;
        let (_integration, consent_service, _store) = setup(&server).await;

        mock_hosted_consent_request(
            &server,
            "11111111-2222-3333-4444-555555555555",
            "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee",
            "https://hosted.yapily.com/consent?authToken=abc",
        )
        .await;

        consent_service
            .initialize_consent(
                "modelo-sandbox",
                "GB",
                "installation-1",
                "https://example.com/callback",
                "",
            )
            .await
            .unwrap();

        let received = server.received_requests().await.unwrap();
        let request = received
            .iter()
            .find(|r| r.url.path() == "/hosted/consent-requests")
            .expect("hosted consent request must be sent");
        let body: serde_json::Value = serde_json::from_slice(&request.body).unwrap();
        assert_eq!(
            body["institutionIdentifiers"]["institutionId"],
            "modelo-sandbox"
        );
        assert_eq!(
            body["institutionIdentifiers"]["institutionCountryCode"],
            "GB"
        );
    }

    #[tokio::test]
    async fn test_initialize_consent_pending_exists() {
        let server = MockServer::start().await;
        let (_integration, consent_service, store) = setup(&server).await;

        // Pre-populate a pending consent
        let existing = ConsentRecord {
            consent_id: "existing-consent".to_string(),
            institution_id: "bank-1".to_string(),
            installation_id: "installation-1".to_string(),
            redirect_url: "https://example.com".parse().unwrap(),
            provider_data: YapilyProviderData {
                yapily_user_uuid: "uuid".to_string(),
                yapily_consent_request_id: None,
                yapily_consent_id: None,
                application_user_id: "installation-1".to_string(),
                institution_id: "yapily-mock".to_string(),
                authorization_url: None,
                consent_token: None,
                oauth_state: None,
                reconfirm_by: None,
                last_confirmed_at: None,
            },
            processing_version: Default::default(),
            bank_identifiers: Default::default(),
            bank_identifier_scheme: BankIdentifierScheme::Bic,
            created_at: Utc::now(),
            updated_at: Utc::now(),
            features: vec![],
            state: ConsentRecordState::AwaitingAuthorization(AwaitingAuthorizationConsentState {
                provider_ref: String::new(),
                authorization_url_expires_at: Utc::now() + chrono::Duration::seconds(300),
            }),
        };
        store.save(existing).await.unwrap();

        let err = consent_service
            .initialize_consent(
                "bank-1",
                "GB",
                "installation-1",
                "https://example.com/callback",
                "",
            )
            .await
            .unwrap_err();

        assert!(matches!(err, DomainError::PendingConsentExists { .. }));
    }

    #[tokio::test]
    async fn test_initialize_consent_allowed_when_pending_url_expired() {
        let server = MockServer::start().await;
        let (_integration, consent_service, store) = setup(&server).await;

        // Pre-populate a pending consent with an expired authorization URL
        let existing = ConsentRecord {
            consent_id: "expired-pending".to_string(),
            institution_id: "bank-1".to_string(),
            installation_id: "installation-1".to_string(),
            redirect_url: "https://example.com".parse().unwrap(),
            provider_data: YapilyProviderData {
                yapily_user_uuid: "uuid".to_string(),
                yapily_consent_request_id: Some("old-request-id".to_string()),
                yapily_consent_id: None,
                application_user_id: "installation-1".to_string(),
                institution_id: "yapily-mock".to_string(),
                authorization_url: None,
                consent_token: None,
                oauth_state: None,
                reconfirm_by: None,
                last_confirmed_at: None,
            },
            processing_version: Default::default(),
            bank_identifiers: Default::default(),
            bank_identifier_scheme: BankIdentifierScheme::Bic,
            created_at: Utc::now() - chrono::Duration::seconds(600),
            updated_at: Utc::now() - chrono::Duration::seconds(600),
            features: vec![],
            state: ConsentRecordState::AwaitingAuthorization(AwaitingAuthorizationConsentState {
                provider_ref: "old-request-id".to_string(),
                authorization_url_expires_at: Utc::now() - chrono::Duration::seconds(60),
            }),
        };
        store.save(existing).await.unwrap();

        let consent_request_id = "22222222-3333-4444-5555-666666666666";
        let user_id = "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee";
        mock_hosted_consent_request(
            &server,
            consent_request_id,
            user_id,
            "https://hosted.yapily.com/consent?authToken=new",
        )
        .await;

        let result = consent_service
            .initialize_consent(
                "bank-1",
                "GB",
                "installation-1",
                "https://example.com/callback",
                "",
            )
            .await;
        assert!(
            result.is_ok(),
            "should allow new consent when pending URL expired, got: {:?}",
            result.unwrap_err(),
        );

        // Old consent should be transitioned to Expired
        let old: ConsentRecord<YapilyProviderData> =
            store.get_by_id("expired-pending").await.unwrap().unwrap();
        assert_eq!(old.status(), ConsentRecordStatus::Expired);
    }

    #[tokio::test]
    async fn test_initialize_consent_allowed_when_existing_not_pending() {
        let server = MockServer::start().await;
        let (_integration, consent_service, store) = setup(&server).await;

        // Pre-populate an expired consent for the same (installation_id, institution_id)
        let existing = ConsentRecord {
            consent_id: "old-expired".to_string(),
            institution_id: "bank-1".to_string(),
            installation_id: "installation-1".to_string(),
            redirect_url: "https://example.com".parse().unwrap(),
            provider_data: YapilyProviderData {
                yapily_user_uuid: "uuid".to_string(),
                yapily_consent_request_id: None,
                yapily_consent_id: None,
                application_user_id: "installation-1".to_string(),
                institution_id: "yapily-mock".to_string(),
                authorization_url: None,
                consent_token: None,
                oauth_state: None,
                reconfirm_by: None,
                last_confirmed_at: None,
            },
            processing_version: Default::default(),
            bank_identifiers: Default::default(),
            bank_identifier_scheme: BankIdentifierScheme::Bic,
            created_at: Utc::now(),
            updated_at: Utc::now(),
            features: vec![],
            state: ConsentRecordState::Expired(ExpiredConsentState {
                expired_at: Utc::now(),
                was_active_for: chrono::Duration::zero(),
            }),
        };
        store.save(existing).await.unwrap();

        let consent_request_id = "33333333-4444-5555-6666-777777777777";
        let user_id = "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee";
        mock_hosted_consent_request(
            &server,
            consent_request_id,
            user_id,
            "https://hosted.yapily.com/consent?authToken=new2",
        )
        .await;

        let result = consent_service
            .initialize_consent(
                "bank-1",
                "GB",
                "installation-1",
                "https://example.com/callback",
                "",
            )
            .await;
        assert!(
            result.is_ok(),
            "should allow new consent when existing consent is Expired"
        );
    }

    // ── GetConsent Tests ─────────────────────────────────────────────────

    #[tokio::test]
    async fn test_get_consent_happy_path() {
        let server = MockServer::start().await;
        let (_integration, consent_service, store) = setup(&server).await;

        let record = ConsentRecord {
            consent_id: "test-consent-1".to_string(),
            institution_id: "bank-1".to_string(),
            installation_id: "installation-1".to_string(),
            redirect_url: "https://example.com".parse().unwrap(),
            provider_data: YapilyProviderData {
                yapily_user_uuid: "uuid".to_string(),
                yapily_consent_request_id: None,
                yapily_consent_id: None,
                application_user_id: "installation-1".to_string(),
                institution_id: "yapily-mock".to_string(),
                authorization_url: None,
                consent_token: Some("token-abc".to_string()),
                oauth_state: None,
                reconfirm_by: None,
                last_confirmed_at: None,
            },
            processing_version: Default::default(),
            bank_identifiers: Default::default(),
            bank_identifier_scheme: BankIdentifierScheme::Bic,
            created_at: Utc::now(),
            updated_at: Utc::now(),
            features: vec![],
            state: ConsentRecordState::Authorized(AuthorizedConsentState {
                authorized_at: Utc::now(),
                expires_at: Utc::now() + chrono::Duration::days(90),
            }),
        };
        store.save(record).await.unwrap();

        let info = consent_service
            .get_consent("test-consent-1", false)
            .await
            .unwrap();

        assert_eq!(info.consent_id, "test-consent-1");
        assert_eq!(info.institution_id, "bank-1");
        assert_eq!(info.status, bdp_core::consent::ConsentStatus::Active);
    }

    #[tokio::test]
    async fn test_get_consent_not_found() {
        let server = MockServer::start().await;
        let (_integration, consent_service, _store) = setup(&server).await;

        let err = consent_service
            .get_consent("nonexistent", false)
            .await
            .unwrap_err();

        assert!(matches!(err, DomainError::ConsentNotFound { .. }));
    }

    // ── End-to-end: Initialize → Establish → GetConsent ──────────────────

    #[tokio::test]
    async fn test_full_consent_flow() {
        let server = MockServer::start().await;
        let (_integration, consent_service, store) = setup(&server).await;

        let consent_request_id = "11111111-2222-3333-4444-555555555555";
        let user_id = "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee";
        let hosted_url = "https://hosted.yapily.com/consent?authToken=xyz";

        mock_hosted_consent_request(&server, consent_request_id, user_id, hosted_url).await;

        // Step 1: Initialize consent
        let init_result = consent_service
            .initialize_consent(
                "bank-1",
                "GB",
                "installation-1",
                "https://example.com/callback",
                "",
            )
            .await
            .unwrap();

        let consent_id = init_result.consent_id;
        assert_eq!(init_result.authorization_url, hosted_url);

        // Verify consent is PENDING via GetConsent
        let info = consent_service
            .get_consent(&consent_id, false)
            .await
            .unwrap();
        assert_eq!(info.status, bdp_core::consent::ConsentStatus::Pending);

        // Step 2: Simulate callback + refresh by directly updating the record
        // (In the real flow, callback sets token, then refresh_consent_status
        // populates the real consent_id from the hosted endpoint)
        let mut record: ConsentRecord<YapilyProviderData> =
            store.get_by_id(&consent_id).await.unwrap().unwrap();
        record.provider_data.consent_token = Some("yapily-consent-token-abc".to_string());
        record.provider_data.yapily_consent_id = Some("real-yapily-consent-uuid".to_string());
        record.set_authorized(Utc::now(), Utc::now() + chrono::Duration::days(90));
        store.update(record).await.unwrap();

        // Step 3: Verify consent is ACTIVE via GetConsent
        let info = consent_service
            .get_consent(&consent_id, false)
            .await
            .unwrap();
        assert_eq!(info.status, bdp_core::consent::ConsentStatus::Active);
        assert_eq!(info.institution_id, "bank-1");
        assert_eq!(info.installation_id, "installation-1");

        // Step 4: Verify the consent token is stored in provider data
        // (each provider resolves its own auth — no generic access_token on ConsentInfo)
        let record: ConsentRecord<YapilyProviderData> =
            store.get_by_id(&consent_id).await.unwrap().unwrap();
        assert_eq!(
            record.provider_data.consent_token,
            Some("yapily-consent-token-abc".to_string()),
            "consent_token must be stored in provider_data after callback"
        );
    }

    #[tokio::test]
    async fn test_consent_token_stored_in_provider_data() {
        let server = MockServer::start().await;
        let (_integration, _consent_service, store) = setup(&server).await;

        // Save an authorized consent with a consent token
        let record = ConsentRecord {
            consent_id: "token-consent".to_string(),
            institution_id: "bank-1".to_string(),
            installation_id: "installation-1".to_string(),
            redirect_url: "https://example.com".parse().unwrap(),
            provider_data: YapilyProviderData {
                yapily_user_uuid: "uuid".to_string(),
                yapily_consent_request_id: None,
                yapily_consent_id: None,
                application_user_id: "installation-1".to_string(),
                institution_id: "yapily-mock".to_string(),
                authorization_url: None,
                consent_token: Some("my-access-token".to_string()),
                oauth_state: None,
                reconfirm_by: None,
                last_confirmed_at: None,
            },
            processing_version: Default::default(),
            bank_identifiers: Default::default(),
            bank_identifier_scheme: BankIdentifierScheme::Bic,
            created_at: Utc::now(),
            updated_at: Utc::now(),
            features: vec![],
            state: ConsentRecordState::Authorized(AuthorizedConsentState {
                authorized_at: Utc::now(),
                expires_at: Utc::now() + chrono::Duration::days(90),
            }),
        };
        store.save(record).await.unwrap();

        // Provider resolves auth from store — verify token is accessible
        let retrieved: ConsentRecord<YapilyProviderData> =
            store.get_by_id("token-consent").await.unwrap().unwrap();
        assert_eq!(
            retrieved.provider_data.consent_token,
            Some("my-access-token".to_string()),
            "consent token must be stored in provider data for auth resolution"
        );
    }

    #[tokio::test]
    async fn test_pending_consent_has_no_token() {
        let server = MockServer::start().await;
        let (_integration, consent_service, store) = setup(&server).await;

        // Save a pending consent without token
        let record = ConsentRecord {
            consent_id: "pending-consent".to_string(),
            institution_id: "bank-1".to_string(),
            installation_id: "installation-1".to_string(),
            redirect_url: "https://example.com".parse().unwrap(),
            provider_data: YapilyProviderData {
                yapily_user_uuid: "uuid".to_string(),
                yapily_consent_request_id: None,
                yapily_consent_id: None,
                application_user_id: "installation-1".to_string(),
                institution_id: "yapily-mock".to_string(),
                authorization_url: None,
                consent_token: None,
                oauth_state: None,
                reconfirm_by: None,
                last_confirmed_at: None,
            },
            processing_version: Default::default(),
            bank_identifiers: Default::default(),
            bank_identifier_scheme: BankIdentifierScheme::Bic,
            created_at: Utc::now(),
            updated_at: Utc::now(),
            features: vec![],
            state: ConsentRecordState::AwaitingAuthorization(AwaitingAuthorizationConsentState {
                provider_ref: String::new(),
                authorization_url_expires_at: Utc::now() + chrono::Duration::seconds(300),
            }),
        };
        store.save(record).await.unwrap();

        let info = consent_service
            .get_consent("pending-consent", false)
            .await
            .unwrap();

        assert_eq!(info.status, bdp_core::consent::ConsentStatus::Pending);

        // Pending consent has no token in provider data
        let retrieved: ConsentRecord<YapilyProviderData> =
            store.get_by_id("pending-consent").await.unwrap().unwrap();
        assert_eq!(
            retrieved.provider_data.consent_token, None,
            "pending consents should not have a consent token"
        );
    }

    // ── Consent Refresh Routing Tests ────────────────────────────────────

    /// Mounts a GET /hosted/consent-requests/{id} mock.
    async fn mock_get_hosted_consent_status(
        server: &MockServer,
        consent_request_id: &str,
        status: &str,
        consent_id: Option<&str>,
        consent_token: Option<&str>,
    ) {
        let mut data = json!({
            "consentRequestId": consent_request_id,
            "status": status,
        });
        if let Some(cid) = consent_id {
            data["consentId"] = json!(cid);
        }
        if let Some(token) = consent_token {
            data["consentToken"] = json!(token);
        }
        Mock::given(method("GET"))
            .and(path(format!(
                "/hosted/consent-requests/{}",
                consent_request_id
            )))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "meta": { "tracingId": "test-trace" },
                "data": data
            })))
            .expect(1)
            .mount(server)
            .await;
    }

    /// Mounts a GET /consents/{id} mock.
    async fn mock_get_consent_by_id(
        server: &MockServer,
        consent_id: &str,
        status: &str,
        consent_token: Option<&str>,
    ) {
        let mut data = json!({
            "id": consent_id,
            "status": status,
        });
        if let Some(token) = consent_token {
            data["consentToken"] = json!(token);
        }
        Mock::given(method("GET"))
            .and(path(format!("/consents/{}", consent_id)))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "meta": { "tracingId": "test-trace" },
                "data": data
            })))
            .expect(1)
            .mount(server)
            .await;
    }

    #[tokio::test]
    async fn test_refresh_pre_auth_uses_hosted_endpoint() {
        let server = MockServer::start().await;
        let (integration, _consent_service, _store) = setup(&server).await;

        let consent_request_id = "11111111-1111-1111-1111-111111111111";

        let provider_data = YapilyProviderData {
            yapily_user_uuid: "uuid".to_string(),
            yapily_consent_request_id: Some(consent_request_id.to_string()),
            yapily_consent_id: None,
            application_user_id: "installation-1".to_string(),
            institution_id: "yapily-mock".to_string(),
            authorization_url: None,
            consent_token: None,
            oauth_state: None,
            reconfirm_by: None,
            last_confirmed_at: None,
        };

        mock_get_hosted_consent_status(
            &server,
            consent_request_id,
            "AWAITING_AUTHORIZATION",
            None,
            None,
        )
        .await;

        let result = integration
            .refresh_consent_status(&provider_data)
            .await
            .unwrap();

        assert_eq!(result.status, ConsentRecordStatus::AwaitingAuthorization);
        assert_eq!(result.provider_data.yapily_consent_id, None);
        assert_eq!(
            result.provider_data.yapily_consent_request_id,
            Some(consent_request_id.to_string())
        );
        assert_eq!(result.provider_data.consent_token, None);
    }

    #[tokio::test]
    async fn test_refresh_pre_auth_transitions_to_authorized() {
        let server = MockServer::start().await;
        let (integration, _consent_service, _store) = setup(&server).await;

        let consent_request_id = "22222222-2222-2222-2222-222222222222";

        let provider_data = YapilyProviderData {
            yapily_user_uuid: "uuid".to_string(),
            yapily_consent_request_id: Some(consent_request_id.to_string()),
            yapily_consent_id: None,
            application_user_id: "installation-1".to_string(),
            institution_id: "yapily-mock".to_string(),
            authorization_url: None,
            consent_token: None,
            oauth_state: None,
            reconfirm_by: None,
            last_confirmed_at: None,
        };

        let real_consent_id = "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee";

        mock_get_hosted_consent_status(
            &server,
            consent_request_id,
            "AUTHORIZED",
            Some(real_consent_id),
            Some("fresh-token-abc"),
        )
        .await;

        mock_get_consent_by_id(
            &server,
            real_consent_id,
            "AUTHORIZED",
            Some("fresh-token-abc"),
        )
        .await;

        let result = integration
            .refresh_consent_status(&provider_data)
            .await
            .unwrap();

        assert_eq!(result.status, ConsentRecordStatus::Authorized);
        // Real consent ID should now be populated
        assert_eq!(
            result.provider_data.yapily_consent_id,
            Some(real_consent_id.to_string())
        );
        // Consent request ID should be preserved
        assert_eq!(
            result.provider_data.yapily_consent_request_id,
            Some(consent_request_id.to_string())
        );
        // Token should be stored
        assert_eq!(
            result.provider_data.consent_token,
            Some("fresh-token-abc".to_string())
        );
    }

    #[tokio::test]
    async fn test_refresh_post_auth_uses_consent_endpoint() {
        let server = MockServer::start().await;
        let (integration, _consent_service, _store) = setup(&server).await;

        let consent_request_id = "33333333-3333-3333-3333-333333333333";
        let real_consent_id = "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee";

        let provider_data = YapilyProviderData {
            yapily_user_uuid: "uuid".to_string(),
            yapily_consent_request_id: Some(consent_request_id.to_string()),
            yapily_consent_id: Some(real_consent_id.to_string()),
            application_user_id: "installation-1".to_string(),
            institution_id: "yapily-mock".to_string(),
            authorization_url: None,
            consent_token: Some("old-token".to_string()),
            oauth_state: None,
            reconfirm_by: None,
            last_confirmed_at: None,
        };

        // Mock the direct consent endpoint — this should be the one called
        mock_get_consent_by_id(
            &server,
            real_consent_id,
            "AUTHORIZED",
            Some("refreshed-token"),
        )
        .await;
        // NOTE: no hosted endpoint mock — if hosted endpoint were called, the test
        // would fail due to unmatched request expectation

        let result = integration
            .refresh_consent_status(&provider_data)
            .await
            .unwrap();

        assert_eq!(result.status, ConsentRecordStatus::Authorized);
        assert_eq!(
            result.provider_data.consent_token,
            Some("refreshed-token".to_string())
        );
        // IDs should be unchanged
        assert_eq!(
            result.provider_data.yapily_consent_id,
            Some(real_consent_id.to_string())
        );
        assert_eq!(
            result.provider_data.yapily_consent_request_id,
            Some(consent_request_id.to_string())
        );
    }

    #[tokio::test]
    async fn test_refresh_post_auth_detects_expiry() {
        let server = MockServer::start().await;
        let (integration, _consent_service, _store) = setup(&server).await;

        let consent_request_id = "44444444-4444-4444-4444-444444444444";
        let real_consent_id = "bbbbbbbb-cccc-dddd-eeee-ffffffffffff";

        let provider_data = YapilyProviderData {
            yapily_user_uuid: "uuid".to_string(),
            yapily_consent_request_id: Some(consent_request_id.to_string()),
            yapily_consent_id: Some(real_consent_id.to_string()),
            application_user_id: "installation-1".to_string(),
            institution_id: "yapily-mock".to_string(),
            authorization_url: None,
            consent_token: Some("old-token".to_string()),
            oauth_state: None,
            reconfirm_by: None,
            last_confirmed_at: None,
        };

        mock_get_consent_by_id(&server, real_consent_id, "EXPIRED", None).await;

        let result = integration
            .refresh_consent_status(&provider_data)
            .await
            .unwrap();

        assert_eq!(result.status, ConsentRecordStatus::Expired);
        assert!(result.error_detail.is_none());
    }

    #[tokio::test]
    async fn test_refresh_no_ids_returns_error() {
        let server = MockServer::start().await;
        let (integration, _consent_service, _store) = setup(&server).await;

        let provider_data = YapilyProviderData {
            yapily_user_uuid: "uuid".to_string(),
            yapily_consent_request_id: None,
            yapily_consent_id: None,
            application_user_id: "installation-1".to_string(),
            institution_id: "yapily-mock".to_string(),
            authorization_url: None,
            consent_token: None,
            oauth_state: None,
            reconfirm_by: None,
            last_confirmed_at: None,
        };

        let err = integration
            .refresh_consent_status(&provider_data)
            .await
            .unwrap_err();

        assert!(
            matches!(err, DomainError::Internal { .. }),
            "Expected Internal error, got: {:?}",
            err
        );
    }

    // ── Pending Authorization Refresh Tests ──────────────────────────────

    /// Provider data of a consent awaiting its first authorization.
    fn first_authorization_data(consent_request_id: &str) -> YapilyProviderData {
        YapilyProviderData {
            yapily_user_uuid: "uuid".to_string(),
            yapily_consent_request_id: Some(consent_request_id.to_string()),
            yapily_consent_id: None,
            application_user_id: "installation-1".to_string(),
            institution_id: "yapily-mock".to_string(),
            authorization_url: None,
            consent_token: None,
            oauth_state: None,
            reconfirm_by: None,
            last_confirmed_at: None,
        }
    }

    #[tokio::test]
    async fn test_pending_refresh_settles_an_authorized_first_authorization() {
        let server = MockServer::start().await;
        let (integration, _consent_service, _store) = setup(&server).await;
        let consent_request_id = "55555555-5555-5555-5555-555555555555";
        let real_consent_id = "cccccccc-dddd-eeee-ffff-000000000000";
        mock_get_hosted_consent_status(
            &server,
            consent_request_id,
            "AUTHORIZED",
            Some(real_consent_id),
            Some("hosted-token"),
        )
        .await;
        Mock::given(method("GET"))
            .and(path(format!("/consents/{real_consent_id}")))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "meta": { "tracingId": "test-trace" },
                "data": {
                    "id": real_consent_id,
                    "status": "AUTHORIZED",
                    "expiresAt": "2030-01-02T03:04:05Z",
                },
            })))
            .expect(1)
            .mount(&server)
            .await;

        let refresh = integration
            .refresh_pending_authorization(&first_authorization_data(consent_request_id))
            .await
            .expect("lookup succeeds")
            .expect("first authorization is settled");

        assert_eq!(refresh.status, ConsentRecordStatus::Authorized);
        assert_eq!(
            refresh.provider_data.consent_token.as_deref(),
            Some("hosted-token")
        );
        assert_eq!(
            refresh.provider_data.yapily_consent_id.as_deref(),
            Some(real_consent_id)
        );
        assert_eq!(
            refresh.expires_at,
            Some(
                "2030-01-02T03:04:05Z"
                    .parse::<DateTime<Utc>>()
                    .expect("valid timestamp")
            )
        );
        assert!(refresh.provider_data.last_confirmed_at.is_some());
    }

    /// A reauthorization keeps the token and the consent id; its first hosted
    /// request still reports the earlier grant, so it is never read.
    #[tokio::test]
    async fn test_pending_refresh_does_not_settle_a_reauthorization() {
        let server = MockServer::start().await;
        let (integration, _consent_service, _store) = setup(&server).await;
        Mock::given(wiremock::matchers::any())
            .respond_with(ResponseTemplate::new(500))
            .expect(0)
            .mount(&server)
            .await;
        let consent_request_id = "66666666-6666-6666-6666-666666666666";
        let with_token = YapilyProviderData {
            consent_token: Some("old-token".to_string()),
            ..first_authorization_data(consent_request_id)
        };
        let with_consent_id = YapilyProviderData {
            yapily_consent_id: Some("dddddddd-eeee-ffff-0000-111111111111".to_string()),
            ..first_authorization_data(consent_request_id)
        };

        for provider_data in [with_token, with_consent_id] {
            let refresh = integration
                .refresh_pending_authorization(&provider_data)
                .await
                .expect("no lookup to fail");
            assert!(refresh.is_none(), "{provider_data:?}");
        }
    }

    #[tokio::test]
    async fn test_pending_refresh_leaves_an_awaiting_consent_pending() {
        let server = MockServer::start().await;
        let (_integration, consent_service, store) = setup(&server).await;
        let consent_request_id = "77777777-7777-7777-7777-777777777777";
        mock_get_hosted_consent_status(
            &server,
            consent_request_id,
            "AWAITING_AUTHORIZATION",
            None,
            None,
        )
        .await;
        let updated_at = "2026-01-01T00:00:00Z"
            .parse::<DateTime<Utc>>()
            .expect("valid timestamp");
        let record = ConsentRecord {
            consent_id: "pending-first".to_string(),
            institution_id: "bank-1".to_string(),
            installation_id: "installation-1".to_string(),
            redirect_url: "https://example.com".parse().expect("valid url"),
            provider_data: first_authorization_data(consent_request_id),
            processing_version: Default::default(),
            bank_identifiers: Default::default(),
            bank_identifier_scheme: BankIdentifierScheme::Bic,
            created_at: updated_at,
            updated_at,
            features: vec![],
            state: ConsentRecordState::AwaitingAuthorization(AwaitingAuthorizationConsentState {
                provider_ref: consent_request_id.to_string(),
                authorization_url_expires_at: updated_at,
            }),
        };
        store.save(record).await.expect("save");

        let info = consent_service
            .get_consent("pending-first", true)
            .await
            .expect("get_consent succeeds");

        assert_eq!(info.status, bdp_core::consent::ConsentStatus::Pending);
        let stored: ConsentRecord<YapilyProviderData> = store
            .get_by_id("pending-first")
            .await
            .expect("store read")
            .expect("consent exists");
        assert_eq!(stored.updated_at, updated_at);
    }

    #[tokio::test]
    async fn test_pending_refresh_does_not_settle_an_authorization_without_a_token() {
        let server = MockServer::start().await;
        let (integration, _consent_service, _store) = setup(&server).await;
        let consent_request_id = "88888888-8888-8888-8888-888888888888";
        let real_consent_id = "eeeeeeee-ffff-0000-1111-222222222222";
        mock_get_hosted_consent_status(
            &server,
            consent_request_id,
            "AUTHORIZED",
            Some(real_consent_id),
            None,
        )
        .await;
        mock_get_consent_by_id(&server, real_consent_id, "AUTHORIZED", None).await;

        let refresh = integration
            .refresh_pending_authorization(&first_authorization_data(consent_request_id))
            .await
            .expect("lookup succeeds");

        assert!(refresh.is_none(), "{refresh:?}");
    }

    #[tokio::test]
    async fn test_pending_refresh_settles_nothing_but_an_authorization() {
        for status in [
            "AWAITING_AUTHORIZATION",
            "REJECTED",
            "EXPIRED",
            "REVOKED",
            "SOMETHING_NEW",
        ] {
            let server = MockServer::start().await;
            let (integration, _consent_service, _store) = setup(&server).await;
            let consent_request_id = "99999999-9999-9999-9999-999999999999";
            mock_get_hosted_consent_status(&server, consent_request_id, status, None, None).await;

            let refresh = integration
                .refresh_pending_authorization(&first_authorization_data(consent_request_id))
                .await
                .expect("lookup succeeds");

            assert!(refresh.is_none(), "{status}: {refresh:?}");
        }
    }

    #[tokio::test]
    async fn test_pending_refresh_fails_when_the_authorized_consent_cannot_be_read() {
        let server = MockServer::start().await;
        let (integration, _consent_service, _store) = setup(&server).await;
        let consent_request_id = "aaaaaaaa-1111-2222-3333-444444444444";
        let real_consent_id = "ffffffff-0000-1111-2222-333333333333";
        mock_get_hosted_consent_status(
            &server,
            consent_request_id,
            "AUTHORIZED",
            Some(real_consent_id),
            Some("hosted-token"),
        )
        .await;
        Mock::given(method("GET"))
            .and(path(format!("/consents/{real_consent_id}")))
            .respond_with(ResponseTemplate::new(503))
            .expect(1)
            .mount(&server)
            .await;

        let result = integration
            .refresh_pending_authorization(&first_authorization_data(consent_request_id))
            .await;

        assert!(
            matches!(result, Err(DomainError::ProviderError { .. })),
            "{result:?}"
        );
    }

    // ── AccountIntegration Tests ─────────────────────────────────────────

    /// Mounts a GET /accounts mock that returns accounts.
    async fn mock_list_accounts(
        server: &MockServer,
        consent_token: &str,
        response_body: serde_json::Value,
    ) {
        Mock::given(method("GET"))
            .and(path("/accounts"))
            .and(header("consent", consent_token))
            .respond_with(ResponseTemplate::new(200).set_body_json(response_body))
            .expect(1)
            .mount(server)
            .await;
    }

    #[tokio::test]
    async fn test_list_accounts_happy_path() {
        let server = MockServer::start().await;
        let (integration, _consent_service, _store) = setup(&server).await;

        let consent_token = "yapily-consent-token-abc";

        mock_list_accounts(
            &server,
            consent_token,
            json!({
                "meta": { "count": 2 },
                "data": [
                    {
                        "id": "acc-001",
                        "nickname": "My Current Account",
                        "description": "HSBC Personal Current Account",
                        "accountIdentifications": [
                            {
                                "type": "IBAN",
                                "identification": "GB29NWBK60161331926819"
                            },
                            {
                                "type": "SORT_CODE",
                                "identification": "601613"
                            }
                        ]
                    },
                    {
                        "id": "acc-002",
                        "nickname": "Savings",
                        "description": "ISA Savings Account"
                    }
                ],
                "links": {},
                "forwardedData": [],
                "raw": []
            }),
        )
        .await;

        let accounts = integration.list_accounts(consent_token).await.unwrap();

        // Only the account with a derivable bank identifier is returned;
        // acc-002 has no identifications and is excluded.
        assert_eq!(accounts.len(), 1);

        assert_eq!(accounts[0].id, "acc-001");
        assert_eq!(accounts[0].name, Some("My Current Account".to_string()));
        assert_eq!(
            accounts[0].official_name,
            Some("HSBC Personal Current Account".to_string())
        );
        assert_eq!(accounts[0].urn, Some("GB29NWBK60161331926819".to_string()));
        assert_eq!(accounts[0].mask, Some("6819".to_string()));
    }

    /// Modelo-sandbox regression: its IBANs fail MOD-97, so accounts are
    /// excluded in production configuration but included when the sandbox
    /// checksum fixup is gated on.
    #[test]
    fn test_pick_account_bank_identifier_sandbox_checksum_fixup() {
        let account = crate::client::YapilyAccount {
            id: "acc-modelo".to_string(),
            nickname: None,
            description: None,
            account_type: None,
            identifications: vec![crate::client::AccountIdentification {
                identification_type: "Iban".to_string(),
                identification: "GB29OZON10000109010102".to_string(),
            }],
        };

        // Production behavior: broken check digits → no identifier.
        assert_eq!(
            pick_account_bank_identifier(&account, false),
            Err("invalid IBAN: checksum validation failed".to_string()),
        );

        // Sandbox gate on: check digits repaired, bank code derived normally.
        assert_eq!(
            pick_account_bank_identifier(&account, true),
            Ok("GB:OZON".to_string()),
        );
    }

    #[test]
    fn test_pick_account_bank_identifier_valid_iban_ignores_gate() {
        let account = crate::client::YapilyAccount {
            id: "acc-valid".to_string(),
            nickname: None,
            description: None,
            account_type: None,
            identifications: vec![crate::client::AccountIdentification {
                identification_type: "Iban".to_string(),
                identification: "GB29NWBK60161331926819".to_string(),
            }],
        };

        assert_eq!(
            pick_account_bank_identifier(&account, false),
            Ok("GB:NWBK".to_string()),
        );
        assert_eq!(
            pick_account_bank_identifier(&account, true),
            Ok("GB:NWBK".to_string()),
        );
    }

    /// The fixup only repairs check digits — structurally broken strings stay
    /// unusable even with the gate on.
    #[test]
    fn test_pick_account_bank_identifier_garbage_iban_not_repaired() {
        let account = crate::client::YapilyAccount {
            id: "acc-garbage".to_string(),
            nickname: None,
            description: None,
            account_type: None,
            identifications: vec![crate::client::AccountIdentification {
                identification_type: "Iban".to_string(),
                identification: "NOT-AN-IBAN".to_string(),
            }],
        };

        let invalid = Err("invalid IBAN: invalid check digit".to_string());
        assert_eq!(pick_account_bank_identifier(&account, false), invalid);
        assert_eq!(pick_account_bank_identifier(&account, true), invalid);
    }

    #[test]
    fn test_fix_iban_check_digits_recomputes_mod97() {
        // Valid IBAN round-trips to itself.
        assert_eq!(
            fix_iban_check_digits("GB29NWBK60161331926819").as_deref(),
            Some("GB29NWBK60161331926819"),
        );
        // Broken Modelo check digits get repaired to a MOD-97-valid IBAN.
        let fixed = fix_iban_check_digits("GB29OZON10000109010102").expect("iban-shaped");
        fixed.parse::<iban::Iban>().expect("repaired IBAN parses");
        assert!(fixed.starts_with("GB") && fixed.ends_with("OZON10000109010102"));
    }

    #[tokio::test]
    async fn test_list_accounts_filters_unsupported_type() {
        let server = MockServer::start().await;
        let denylist: HashSet<String> = ["LOAN".to_string()].into_iter().collect();
        let (integration, _consent_service, _store) =
            setup_with_unsupported_types(&server, denylist).await;

        let consent_token = "token-filter";

        mock_list_accounts(
            &server,
            consent_token,
            json!({
                "meta": { "count": 2 },
                "data": [
                    {
                        "id": "acc-current",
                        "nickname": "Current",
                        "accountType": "CURRENT",
                        "accountIdentifications": [
                            { "type": "IBAN", "identification": "GB29NWBK60161331926819" }
                        ]
                    },
                    {
                        "id": "acc-loan",
                        "nickname": "Loan",
                        "accountType": "LOAN",
                        "accountIdentifications": [
                            { "type": "IBAN", "identification": "GB29NWBK60161331926819" }
                        ]
                    }
                ],
                "links": {},
                "forwardedData": [],
                "raw": []
            }),
        )
        .await;

        let accounts = integration.list_accounts(consent_token).await.unwrap();

        // LOAN is denylisted and filtered out; CURRENT (and types not in the
        // denylist) remain.
        assert_eq!(accounts.len(), 1);
        assert_eq!(accounts[0].id, "acc-current");
    }

    #[tokio::test]
    async fn test_list_accounts_empty() {
        let server = MockServer::start().await;
        let (integration, _consent_service, _store) = setup(&server).await;

        let consent_token = "token-123";

        mock_list_accounts(
            &server,
            consent_token,
            json!({
                "meta": { "count": 0 },
                "data": [],
                "links": {},
                "forwardedData": [],
                "raw": []
            }),
        )
        .await;

        let accounts = integration.list_accounts(consent_token).await.unwrap();
        assert!(accounts.is_empty());
    }

    #[tokio::test]
    async fn test_list_accounts_api_error() {
        let server = MockServer::start().await;
        let (integration, _consent_service, _store) = setup(&server).await;

        Mock::given(method("GET"))
            .and(path("/accounts"))
            .respond_with(ResponseTemplate::new(401).set_body_json(json!({
                "error": {
                    "code": 401,
                    "message": "Unauthorized"
                }
            })))
            .expect(1)
            .mount(&server)
            .await;

        let err = integration
            .list_accounts("invalid-token")
            .await
            .unwrap_err();
        assert!(
            matches!(err, DomainError::ProviderError { .. }),
            "Expected ProviderError, got: {:?}",
            err
        );
    }

    // ── RevokeConsent Tests ──────────────────────────────────────────────

    /// Mounts a DELETE /consents/{id} mock that returns a success response.
    async fn mock_delete_consent(server: &MockServer, consent_id: &str, status: u16) {
        let response = if status == 200 {
            ResponseTemplate::new(200).set_body_json(json!({
                "meta": { "tracingId": "test-trace" },
                "data": {
                    "id": consent_id,
                    "deleteStatus": "SUCCESS",
                    "creationDate": "2025-01-01T00:00:00Z",
                    "institutionConsentId": "inst-consent-123"
                }
            }))
        } else {
            ResponseTemplate::new(status).set_body_json(json!({
                "error": {
                    "code": status,
                    "message": "Not Found"
                }
            }))
        };

        Mock::given(method("DELETE"))
            .and(path(format!("/consents/{consent_id}")))
            .respond_with(response)
            .expect(1)
            .mount(server)
            .await;
    }

    #[tokio::test]
    async fn test_revoke_consent_happy_path() {
        let server = MockServer::start().await;
        let (_integration, consent_service, store) = setup(&server).await;

        let yapily_consent_id = "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee";

        // Pre-populate an authorized consent
        let record = ConsentRecord {
            consent_id: "test-revoke-1".to_string(),
            institution_id: "bank-1".to_string(),
            installation_id: "installation-1".to_string(),
            redirect_url: "https://example.com".parse().unwrap(),
            provider_data: YapilyProviderData {
                yapily_user_uuid: "user-uuid".to_string(),
                yapily_consent_request_id: Some("req-uuid".to_string()),
                yapily_consent_id: Some(yapily_consent_id.to_string()),
                application_user_id: "installation-1".to_string(),
                institution_id: "yapily-mock".to_string(),
                authorization_url: None,
                consent_token: Some("token-abc".to_string()),
                oauth_state: None,
                reconfirm_by: None,
                last_confirmed_at: None,
            },
            processing_version: Default::default(),
            bank_identifiers: Default::default(),
            bank_identifier_scheme: BankIdentifierScheme::Bic,
            created_at: Utc::now(),
            updated_at: Utc::now(),
            features: vec![],
            state: ConsentRecordState::Authorized(AuthorizedConsentState {
                authorized_at: Utc::now(),
                expires_at: Utc::now() + chrono::Duration::days(90),
            }),
        };
        store.save(record).await.unwrap();

        mock_delete_consent(&server, yapily_consent_id, 200).await;

        let result = consent_service.revoke_consent("test-revoke-1").await;
        assert!(result.is_ok(), "Expected Ok, got: {:?}", result);
        assert_eq!(result.unwrap(), "test-revoke-1");

        // Verify local status updated to Revoked
        let stored: ConsentRecord<YapilyProviderData> =
            store.get_by_id("test-revoke-1").await.unwrap().unwrap();
        assert_eq!(stored.status(), ConsentRecordStatus::Revoked);
    }

    #[tokio::test]
    async fn test_revoke_consent_already_deleted_at_yapily() {
        let server = MockServer::start().await;
        let (_integration, consent_service, store) = setup(&server).await;

        let yapily_consent_id = "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee";

        let record = ConsentRecord {
            consent_id: "test-revoke-2".to_string(),
            institution_id: "bank-1".to_string(),
            installation_id: "installation-1".to_string(),
            redirect_url: "https://example.com".parse().unwrap(),
            provider_data: YapilyProviderData {
                yapily_user_uuid: "user-uuid".to_string(),
                yapily_consent_request_id: None,
                yapily_consent_id: Some(yapily_consent_id.to_string()),
                application_user_id: "installation-1".to_string(),
                institution_id: "yapily-mock".to_string(),
                authorization_url: None,
                consent_token: Some("token-abc".to_string()),
                oauth_state: None,
                reconfirm_by: None,
                last_confirmed_at: None,
            },
            processing_version: Default::default(),
            bank_identifiers: Default::default(),
            bank_identifier_scheme: BankIdentifierScheme::Bic,
            created_at: Utc::now(),
            updated_at: Utc::now(),
            features: vec![],
            state: ConsentRecordState::Authorized(AuthorizedConsentState {
                authorized_at: Utc::now(),
                expires_at: Utc::now() + chrono::Duration::days(90),
            }),
        };
        store.save(record).await.unwrap();

        // Yapily returns 404 — consent already gone
        mock_delete_consent(&server, yapily_consent_id, 404).await;

        let result = consent_service.revoke_consent("test-revoke-2").await;
        assert!(
            result.is_ok(),
            "404 should be treated as success, got: {:?}",
            result
        );

        let stored: ConsentRecord<YapilyProviderData> =
            store.get_by_id("test-revoke-2").await.unwrap().unwrap();
        assert_eq!(stored.status(), ConsentRecordStatus::Revoked);
    }

    #[tokio::test]
    async fn test_revoke_consent_no_yapily_consent_id_not_yet_authorized() {
        let server = MockServer::start().await;
        let (_integration, consent_service, store) = setup(&server).await;

        let consent_request_id = "11111111-2222-3333-4444-555555555555";

        // Consent where yapily_consent_id is not set (e.g. callback set the
        // token but never populated the consent_id)
        let record = ConsentRecord {
            consent_id: "test-revoke-3".to_string(),
            institution_id: "bank-1".to_string(),
            installation_id: "installation-1".to_string(),
            redirect_url: "https://example.com".parse().unwrap(),
            provider_data: YapilyProviderData {
                yapily_user_uuid: "user-uuid".to_string(),
                yapily_consent_request_id: Some(consent_request_id.to_string()),
                yapily_consent_id: None,
                application_user_id: "installation-1".to_string(),
                institution_id: "yapily-mock".to_string(),
                authorization_url: None,
                consent_token: None,
                oauth_state: None,
                reconfirm_by: None,
                last_confirmed_at: None,
            },
            processing_version: Default::default(),
            bank_identifiers: Default::default(),
            bank_identifier_scheme: BankIdentifierScheme::Bic,
            created_at: Utc::now(),
            updated_at: Utc::now(),
            features: vec![],
            state: ConsentRecordState::Authorized(AuthorizedConsentState {
                authorized_at: Utc::now(),
                expires_at: Utc::now() + chrono::Duration::days(90),
            }),
        };
        store.save(record).await.unwrap();

        // Hosted endpoint returns no consent_id (user never authorized at Yapily)
        mock_get_hosted_consent_status(
            &server,
            consent_request_id,
            "AWAITING_AUTHORIZATION",
            None,
            None,
        )
        .await;

        let result = consent_service.revoke_consent("test-revoke-3").await;
        assert!(
            result.is_ok(),
            "Should succeed (skip provider revoke), got: {:?}",
            result
        );

        let stored: ConsentRecord<YapilyProviderData> =
            store.get_by_id("test-revoke-3").await.unwrap().unwrap();
        assert_eq!(stored.status(), ConsentRecordStatus::Revoked);
    }

    #[tokio::test]
    async fn test_revoke_consent_resolves_consent_id_from_hosted() {
        let server = MockServer::start().await;
        let (_integration, consent_service, store) = setup(&server).await;

        let consent_request_id = "11111111-2222-3333-4444-555555555555";
        let yapily_consent_id = "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee";

        // Consent where yapily_consent_id is not set but user DID authorize
        // (callback stored the token but not the consent_id)
        let record = ConsentRecord {
            consent_id: "test-revoke-resolve".to_string(),
            institution_id: "bank-1".to_string(),
            installation_id: "installation-1".to_string(),
            redirect_url: "https://example.com".parse().unwrap(),
            provider_data: YapilyProviderData {
                yapily_user_uuid: "user-uuid".to_string(),
                yapily_consent_request_id: Some(consent_request_id.to_string()),
                yapily_consent_id: None,
                application_user_id: "installation-1".to_string(),
                institution_id: "yapily-mock".to_string(),
                authorization_url: None,
                consent_token: Some("token-abc".to_string()),
                oauth_state: None,
                reconfirm_by: None,
                last_confirmed_at: None,
            },
            processing_version: Default::default(),
            bank_identifiers: Default::default(),
            bank_identifier_scheme: BankIdentifierScheme::Bic,
            created_at: Utc::now(),
            updated_at: Utc::now(),
            features: vec![],
            state: ConsentRecordState::Authorized(AuthorizedConsentState {
                authorized_at: Utc::now(),
                expires_at: Utc::now() + chrono::Duration::days(90),
            }),
        };
        store.save(record).await.unwrap();

        // Hosted endpoint returns the consent_id
        mock_get_hosted_consent_status(
            &server,
            consent_request_id,
            "AUTHORIZED",
            Some(yapily_consent_id),
            Some("token-abc"),
        )
        .await;

        // DELETE /consents/{id} mock
        mock_delete_consent(&server, yapily_consent_id, 200).await;

        let result = consent_service.revoke_consent("test-revoke-resolve").await;
        assert!(result.is_ok(), "Expected Ok, got: {:?}", result);

        let stored: ConsentRecord<YapilyProviderData> = store
            .get_by_id("test-revoke-resolve")
            .await
            .unwrap()
            .unwrap();
        assert_eq!(stored.status(), ConsentRecordStatus::Revoked);
    }

    #[tokio::test]
    async fn test_revoke_consent_no_ids_at_all() {
        let server = MockServer::start().await;
        let (_integration, consent_service, store) = setup(&server).await;

        // Consent with neither consent_request_id nor consent_id
        let record = ConsentRecord {
            consent_id: "test-revoke-no-ids".to_string(),
            institution_id: "bank-1".to_string(),
            installation_id: "installation-1".to_string(),
            redirect_url: "https://example.com".parse().unwrap(),
            provider_data: YapilyProviderData {
                yapily_user_uuid: "user-uuid".to_string(),
                yapily_consent_request_id: None,
                yapily_consent_id: None,
                application_user_id: "installation-1".to_string(),
                institution_id: "yapily-mock".to_string(),
                authorization_url: None,
                consent_token: None,
                oauth_state: None,
                reconfirm_by: None,
                last_confirmed_at: None,
            },
            processing_version: Default::default(),
            bank_identifiers: Default::default(),
            bank_identifier_scheme: BankIdentifierScheme::Bic,
            created_at: Utc::now(),
            updated_at: Utc::now(),
            features: vec![],
            state: ConsentRecordState::Authorized(AuthorizedConsentState {
                authorized_at: Utc::now(),
                expires_at: Utc::now() + chrono::Duration::days(90),
            }),
        };
        store.save(record).await.unwrap();

        // No mocks needed — should skip provider-side revoke entirely
        let result = consent_service.revoke_consent("test-revoke-no-ids").await;
        assert!(
            result.is_ok(),
            "Should succeed without calling Yapily, got: {:?}",
            result
        );

        let stored: ConsentRecord<YapilyProviderData> = store
            .get_by_id("test-revoke-no-ids")
            .await
            .unwrap()
            .unwrap();
        assert_eq!(stored.status(), ConsentRecordStatus::Revoked);
    }

    #[tokio::test]
    async fn test_revoke_consent_api_error() {
        let server = MockServer::start().await;
        let (_integration, consent_service, store) = setup(&server).await;

        let yapily_consent_id = "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee";

        let record = ConsentRecord {
            consent_id: "test-revoke-4".to_string(),
            institution_id: "bank-1".to_string(),
            installation_id: "installation-1".to_string(),
            redirect_url: "https://example.com".parse().unwrap(),
            provider_data: YapilyProviderData {
                yapily_user_uuid: "user-uuid".to_string(),
                yapily_consent_request_id: None,
                yapily_consent_id: Some(yapily_consent_id.to_string()),
                application_user_id: "installation-1".to_string(),
                institution_id: "yapily-mock".to_string(),
                authorization_url: None,
                consent_token: Some("token-abc".to_string()),
                oauth_state: None,
                reconfirm_by: None,
                last_confirmed_at: None,
            },
            processing_version: Default::default(),
            bank_identifiers: Default::default(),
            bank_identifier_scheme: BankIdentifierScheme::Bic,
            created_at: Utc::now(),
            updated_at: Utc::now(),
            features: vec![],
            state: ConsentRecordState::Authorized(AuthorizedConsentState {
                authorized_at: Utc::now(),
                expires_at: Utc::now() + chrono::Duration::days(90),
            }),
        };
        store.save(record).await.unwrap();

        // Yapily returns 500
        Mock::given(method("DELETE"))
            .and(path(format!("/consents/{yapily_consent_id}")))
            .respond_with(ResponseTemplate::new(500).set_body_json(json!({
                "error": {
                    "code": 500,
                    "message": "Internal Server Error"
                }
            })))
            .expect(1)
            .mount(&server)
            .await;

        let err = consent_service
            .revoke_consent("test-revoke-4")
            .await
            .unwrap_err();
        assert!(
            matches!(err, DomainError::ProviderError { .. }),
            "Expected ProviderError, got: {:?}",
            err
        );

        // Status should NOT have changed
        let stored: ConsentRecord<YapilyProviderData> =
            store.get_by_id("test-revoke-4").await.unwrap().unwrap();
        assert_eq!(stored.status(), ConsentRecordStatus::Authorized);
    }

    #[tokio::test]
    async fn test_revoke_consent_not_found() {
        let server = MockServer::start().await;
        let (_integration, consent_service, _store) = setup(&server).await;

        let err = consent_service
            .revoke_consent("nonexistent")
            .await
            .unwrap_err();
        assert!(matches!(err, DomainError::ConsentNotFound { .. }));
    }

    // ── RecoverConsent Tests ─────────────────────────────────────────────

    async fn mock_reauthorize_consent(server: &MockServer, status: u16) {
        let response = if status == 201 {
            ResponseTemplate::new(201).set_body_json(json!({
                "meta": { "tracingId": "test-trace" },
                "data": {
                    "id": "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee",
                    "status": "AWAITING_RE_AUTHORIZATION",
                    "authorisationUrl": "https://bank.example.com/reauth?consent=abc",
                    "consentToken": "token-abc"
                }
            }))
        } else {
            ResponseTemplate::new(status).set_body_json(json!({
                "error": { "code": status, "message": "Error" }
            }))
        };

        Mock::given(method("PATCH"))
            .and(path("/account-auth-requests"))
            .respond_with(response)
            .expect(1)
            .mount(server)
            .await;
    }

    fn expired_consent_record(
        consent_id: &str,
        consent_token: Option<&str>,
    ) -> ConsentRecord<YapilyProviderData> {
        ConsentRecord {
            consent_id: consent_id.to_string(),
            institution_id: "bank-1".to_string(),
            installation_id: "installation-1".to_string(),
            redirect_url: "https://example.com".parse().unwrap(),
            provider_data: YapilyProviderData {
                yapily_user_uuid: "user-uuid".to_string(),
                yapily_consent_request_id: Some("req-uuid".to_string()),
                yapily_consent_id: Some("aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee".to_string()),
                application_user_id: "installation-1".to_string(),
                institution_id: "yapily-mock".to_string(),
                authorization_url: None,
                consent_token: consent_token.map(String::from),
                oauth_state: None,
                reconfirm_by: None,
                last_confirmed_at: None,
            },
            processing_version: Default::default(),
            bank_identifiers: Default::default(),
            bank_identifier_scheme: BankIdentifierScheme::Bic,
            created_at: Utc::now(),
            updated_at: Utc::now(),
            features: vec![],
            state: ConsentRecordState::Expired(ExpiredConsentState {
                expired_at: Utc::now(),
                was_active_for: chrono::Duration::zero(),
            }),
        }
    }

    #[tokio::test]
    async fn test_recover_consent_happy_path() {
        let server = MockServer::start().await;
        let (_integration, consent_service, store) = setup(&server).await;

        store
            .save(expired_consent_record("test-recover-1", Some("token-abc")))
            .await
            .unwrap();

        mock_reauthorize_consent(&server, 201).await;

        let result = consent_service
            .recover_consent("test-recover-1", "en")
            .await;
        assert!(result.is_ok(), "Expected Ok, got: {:?}", result);

        let recover_result = result.unwrap();
        assert_eq!(
            recover_result.authorization_url,
            "https://bank.example.com/reauth?consent=abc"
        );

        let stored: ConsentRecord<YapilyProviderData> =
            store.get_by_id("test-recover-1").await.unwrap().unwrap();
        assert_eq!(stored.status(), ConsentRecordStatus::AwaitingAuthorization);
    }

    #[tokio::test]
    async fn test_recover_consent_no_token() {
        let server = MockServer::start().await;
        let (_integration, consent_service, store) = setup(&server).await;

        store
            .save(expired_consent_record("test-recover-no-token", None))
            .await
            .unwrap();

        let err = consent_service
            .recover_consent("test-recover-no-token", "en")
            .await
            .unwrap_err();
        assert!(
            matches!(err, DomainError::InvalidConsentStatus { .. }),
            "Expected InvalidConsentStatus, got: {:?}",
            err
        );
    }

    #[test]
    fn test_map_hosted_status_awaiting_re_authorization() {
        let (status, detail) = map_hosted_status(Some("AWAITING_RE_AUTHORIZATION"), None);
        assert_eq!(status, ConsentRecordStatus::Expired);
        assert!(detail.is_none());
    }

    #[test]
    fn test_map_yapily_status_awaiting_re_authorization() {
        use crate::client::api_client::types::AuthorisationStatus;

        let (status, detail) =
            map_yapily_status(Some(AuthorisationStatus::AwaitingReAuthorization));
        assert_eq!(status, ConsentRecordStatus::ReauthorizationRequired);
        assert!(detail.is_none());
    }
}
