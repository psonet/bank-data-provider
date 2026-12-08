//! HTTP callback handler for the Yapily consent redirect.
//!
//! After a user completes bank authorization, Yapily redirects them to the
//! callback URL with the consent request id and the outcome in the query
//! string.
//!
//! The redirect passes through the user's browser, so it only triggers the
//! transition: the consent token and Yapily consent id are read from Yapily's
//! hosted consent request, never from the query string.

use std::sync::Arc;
use std::time::Duration;

use chrono::{DateTime, Utc};
use serde::Deserialize;
use tracing::{info, warn};
use volo_http::http::header::{CONTENT_TYPE, X_CONTENT_TYPE_OPTIONS};
use volo_http::http::StatusCode;
use volo_http::response::Response;
use volo_http::server::extract::Query;
use volo_http::server::route::{get, Router};
use volo_http::server::{IntoResponse, Redirect};
use volo_http::utils::Extension;

use bdp_core::consent::{
    changed_consent_error, record_status_to_domain, ConsentErrorCode, ConsentRecord,
    ConsentRecordState,
};
use bdp_core::integration::error::DomainError;
use bdp_core::integration::redirect::build_client_redirect;
use bdp_core::ConsentStore;
use bdp_metrics::http_limits::{with_request_limits, CALLBACK_BODY_LIMIT};

use crate::client::{HostedConsentRequestStatus, YapilyClient, YapilyError};
use crate::integration::{ConsentCallbackParams, YapilyProviderData};

/// Fallback consent lifetime used when Yapily reports no expiry at the
/// authorization transition; the force-refresh path reconciles the real value.
pub(crate) const DEFAULT_CONSENT_EXPIRATION_DAYS: i64 = 90;

/// Hosted consent request reads while Yapily still reports it awaiting
/// authorization or cannot be read, [`HOSTED_LOOKUP_RETRY_DELAY`] apart (about 1.5 s in all).
const HOSTED_LOOKUP_ATTEMPTS: u32 = 4;
const HOSTED_LOOKUP_RETRY_DELAY: Duration = Duration::from_millis(500);

/// How long after the first read a failed one is still asked again: a read that
/// ran into the client's request timeout must not be repeated within one callback.
const HOSTED_LOOKUP_FAILURE_WINDOW: Duration = Duration::from_secs(2);

// ── Callback result types ──────────────────────────────────────────────────

/// Result of processing a provider callback.
///
/// Carries everything the HTTP layer needs to build the final redirect to
/// the client app — including the installation id, which is part of the
/// post-authorization contract clients depend on.
#[derive(Debug, Clone)]
pub struct CallbackResult {
    /// The internal consent ID that was established.
    pub consent_id: String,
    /// Installation id of the client app that initiated the consent.
    pub installation_id: String,
    /// Redirect URL to send the user back to (if available).
    pub redirect_url: Option<String>,
    /// Normalized BDP error code, set when authorization failed.
    /// Propagated to the client as `errorMessage` via
    /// [`ConsentErrorCode::as_redirect_str`].
    pub bank_error: Option<ConsentErrorCode>,
}

/// Outcome from callback processing, for the HTTP layer.
///
/// Happy path and bank-side errors both funnel into `Redirect` so the
/// client lands back on its `redirect_url` with the four contract params
/// (`consentId`, `installationId`, `success`, `errorMessage`). The `Error`
/// variant is reserved for cases where we can't load the consent record at
/// all and have no redirect target to bounce to.
#[derive(Debug)]
pub enum CallbackOutcome {
    /// Send the user back to the client app — happy path or bank-side error.
    Redirect { url: String },
    /// Consent established but the record has no redirect URL configured.
    Success { consent_id: String },
    /// Callback processing failed before we could load the consent record.
    /// `message` is for the log; the browser sees only `bank_error`'s code.
    Error {
        message: String,
        bank_error: Option<ConsentErrorCode>,
    },
}

/// Convert a callback handler result into an HTTP-layer outcome.
/// Map Yapily's callback failure signals onto a normalized BDP error
/// code that the client can localize against.
///
/// Yapily uses two query params: `error-source` (high-level origin —
/// `user` vs `institution`) and `error` (specific code like
/// `access_denied`, `institution_server_error`). We collapse both onto
/// our [`ConsentErrorCode`] so mobile sees a stable closed set rather
/// than freeform provider strings.
///
/// References: <https://docs.yapily.com/open-banking-flow/handling-redirects/callback-url.md>
fn classify_yapily_error(error_source: Option<&str>, error: Option<&str>) -> ConsentErrorCode {
    match (error_source, error) {
        (Some("user"), _) => ConsentErrorCode::UserCancelled,
        (Some("institution"), Some("invalid_grant")) => ConsentErrorCode::BankRejected,
        (Some("institution"), Some("configuration_error")) => ConsentErrorCode::BankRejected,
        (Some("institution"), Some("institution_server_error")) => {
            ConsentErrorCode::BankUnavailable
        }
        (Some("institution"), Some("uncategorized_error")) => ConsentErrorCode::BankUnavailable,
        (Some("institution"), _) => ConsentErrorCode::ProviderError,
        _ => ConsentErrorCode::Unknown,
    }
}

fn resolve_callback_outcome(result: Result<CallbackResult, DomainError>) -> CallbackOutcome {
    match result {
        Ok(callback_result) => {
            let CallbackResult {
                consent_id,
                installation_id,
                redirect_url,
                bank_error,
            } = callback_result;

            match redirect_url {
                Some(redirect_url) => {
                    let success = bank_error.is_none();
                    match build_client_redirect(
                        &redirect_url,
                        &consent_id,
                        &installation_id,
                        success,
                        bank_error.map(ConsentErrorCode::as_redirect_str),
                    ) {
                        Ok(url) => CallbackOutcome::Redirect { url },
                        Err(e) => CallbackOutcome::Error {
                            message: format!("Consent establishment failed: {}", e),
                            bank_error: None,
                        },
                    }
                }
                None => {
                    // No redirect target — surface as an HTTP error so the
                    // caller sees something rather than a silent 200.
                    if let Some(bank_error) = bank_error {
                        CallbackOutcome::Error {
                            message: format!(
                                "Authorization failed: {}",
                                bank_error.as_redirect_str(),
                            ),
                            bank_error: Some(bank_error),
                        }
                    } else {
                        CallbackOutcome::Success { consent_id }
                    }
                }
            }
        }
        Err(e) => CallbackOutcome::Error {
            message: format!("Consent establishment failed: {}", e),
            bank_error: None,
        },
    }
}

// ── Query parameters ────────────────────────────────────────────────────────

/// Query parameters received from the Yapily redirect callback.
///
/// These match the parameters that Yapily appends to the callback URL
/// after the user completes (or fails) bank authorization.
#[derive(Debug, Deserialize)]
pub struct CallbackQuery {
    /// The application user ID.
    #[serde(rename = "application-user-id")]
    pub application_user_id: Option<String>,
    /// The Yapily user UUID (optional).
    #[serde(rename = "user-uuid")]
    pub user_uuid: Option<String>,
    /// The institution identifier (optional).
    pub institution: Option<String>,
    /// Present if authorization failed at the bank.
    /// Yapily documents: `user` or `institution`.
    #[serde(rename = "error-source")]
    pub error_source: Option<String>,
    /// Specific failure code from Yapily (e.g. `access_denied`,
    /// `invalid_grant`, `institution_server_error`,
    /// `configuration_error`, `uncategorized_error`).
    pub error: Option<String>,
    /// Bank's freeform failure description (base64-encoded per
    /// Yapily docs). Captured for diagnostics, not forwarded to the
    /// client.
    #[serde(rename = "error-description")]
    pub error_description: Option<String>,
    /// The Yapily consent request ID.
    #[serde(rename = "consentRequestId")]
    pub consent_request_id: Option<String>,
}

// ── YapilyCallbackHandler ───────────────────────────────────────────────────

/// Yapily-specific callback handler that processes redirect parameters
/// and establishes consents.
///
/// Generic over the consent store type `S`, allowing both in-memory and
/// RocksDB backends. Holds a [`YapilyClient`] so it can fetch the consent's
/// real expiry at the authorization transition (mirroring Plaid).
pub struct YapilyCallbackHandler<S> {
    store: Arc<S>,
    client: Arc<YapilyClient>,
    hosted_retry_delay: Duration,
}

impl<S> YapilyCallbackHandler<S>
where
    S: ConsentStore<YapilyProviderData>,
{
    pub fn new(store: Arc<S>, client: Arc<YapilyClient>) -> Self {
        Self {
            store,
            client,
            hosted_retry_delay: HOSTED_LOOKUP_RETRY_DELAY,
        }
    }

    #[cfg(test)]
    fn without_retry_delay(self) -> Self {
        Self {
            hosted_retry_delay: Duration::ZERO,
            ..self
        }
    }

    /// Best-effort fetch of the consent's expiry from Yapily at authorization
    /// (mirrors Plaid reading `consent_expiration_time`). Returns `None` — and
    /// the caller falls back to a default window — when the lookup fails, so a
    /// transient hiccup never blocks authorization; the force-refresh path
    /// reconciles the value regardless.
    async fn fetch_consent_expiry(&self, yapily_consent_id: &uuid::Uuid) -> Option<DateTime<Utc>> {
        match self.client.get_consent_by_id(yapily_consent_id).await {
            Ok(details) => details.expires_at,
            Err(e) => {
                warn!(error = %e, "Yapily expiry lookup failed; using default expiry");
                None
            }
        }
    }

    /// Yapily's view of the hosted consent request the record was found by,
    /// rejecting one that belongs to another installation.
    async fn fetch_hosted_request(
        &self,
        consent_request_id: &str,
        record: &ConsentRecord<YapilyProviderData>,
    ) -> Result<HostedConsentRequestStatus, DomainError> {
        let consent_id = &record.consent_id;
        let hosted = self
            .client
            .get_hosted_consent_request(consent_request_id)
            .await
            .map_err(|e| {
                warn!(%consent_id, error = %e, "Yapily get hosted consent request failed");
                match e {
                    YapilyError::NotFound { .. } => DomainError::ConsentNotFound {
                        consent_id: consent_request_id.to_string(),
                    },
                    _ => DomainError::ProviderError {
                        message: "Yapily consent request lookup failed".into(),
                    },
                }
            })?;
        if hosted.application_user_id.as_deref() != Some(record.installation_id.as_str()) {
            warn!(%consent_id, "Yapily consent request belongs to another user; callback rejected");
            return Err(callback_rejected());
        }
        Ok(hosted)
    }

    /// [`Self::fetch_hosted_request`], asked again while Yapily still reports
    /// the request awaiting authorization or cannot be read: the bank redirect can
    /// arrive just before Yapily records the outcome.
    async fn fetch_settled_hosted_request(
        &self,
        consent_request_id: &str,
        record: &ConsentRecord<YapilyProviderData>,
    ) -> Result<HostedConsentRequestStatus, DomainError> {
        let started = tokio::time::Instant::now();
        let mut hosted = self.fetch_hosted_request(consent_request_id, record).await;
        for _ in 1..HOSTED_LOOKUP_ATTEMPTS {
            match &hosted {
                Ok(status) if HostedOutcome::of(status) == HostedOutcome::Awaiting => {}
                Err(DomainError::ProviderError { .. })
                    if started.elapsed() < HOSTED_LOOKUP_FAILURE_WINDOW => {}
                _ => break,
            }
            tokio::time::sleep(self.hosted_retry_delay).await;
            hosted = self.fetch_hosted_request(consent_request_id, record).await;
        }
        hosted
    }

    /// Process a Yapily consent callback.
    ///
    /// The redirect only triggers the transition; Yapily's hosted consent
    /// request decides it:
    /// 1. Find the consent by `consentRequestId`
    /// 2. Dispatch on the consent's current state
    /// 3. For a pending consent, read the hosted consent request and authorize,
    ///    fail or expire the consent as Yapily reports; leave it pending
    ///    otherwise
    /// 4. Return `CallbackResult` with `consent_id` and `redirect_url`
    pub async fn process_callback(
        &self,
        params: ConsentCallbackParams,
    ) -> Result<CallbackResult, DomainError> {
        info!(
            application_user_id = ?params.application_user_id,
            consent_request_id = ?params.consent_request_id,
            has_error = params.error_source.is_some(),
            "Processing consent callback",
        );

        // `consentRequestId` is our provider_ref index key, and Yapily always
        // includes it on the redirect. Without it there is no way to resolve the
        // consent, so reject the callback rather than guess.
        let provider_ref = params.consent_request_id.as_deref().unwrap_or_default();
        if provider_ref.is_empty() {
            return Err(DomainError::InvalidRequest {
                message: "Missing required callback parameter: consentRequestId".into(),
            });
        }

        // Resolve the consent via the provider_ref index (O(1) lookup). An
        // unknown reference cannot be tied to a consent, so it is rejected.
        let Some(mut record) = self.store.get_by_provider_ref(provider_ref).await? else {
            warn!(
                consent_request_id = provider_ref,
                "No consent for the consent request; callback rejected"
            );
            return Err(callback_rejected());
        };

        // Identity and the redirect target are immutable across the lifecycle;
        // capture them once and reuse on every return path below.
        let consent_id = record.consent_id.clone();
        let installation_id = record.installation_id.clone();
        let redirect_url = record.redirect_url.to_string();
        let read_at = record.updated_at;
        // A stored redirect URL the builder refuses fails here, before the
        // consent changes, so it never ends authorized with no way back.
        build_client_redirect(&redirect_url, &consent_id, &installation_id, true, None)?;
        let redirect = |bank_error| CallbackResult {
            consent_id: consent_id.clone(),
            installation_id: installation_id.clone(),
            redirect_url: Some(redirect_url.clone()),
            bank_error,
        };
        let classified_error = params
            .error_source
            .as_deref()
            .map(|source| classify_yapily_error(Some(source), params.error.as_deref()));

        // 1. Dispatch on the consent's current state:
        //    - Authorized: duplicate callback / page refresh — re-emit the success
        //      redirect, whatever the query claims.
        //    - AwaitingAuthorization: the expected case — settle it below.
        //    - anything else: echo a bank error, reject a success.
        match &record.state {
            ConsentRecordState::Authorized(_) => {
                info!(%consent_id, "Consent already authorized — returning existing redirect");
                return Ok(redirect(None));
            }
            ConsentRecordState::AwaitingAuthorization(_) => {}
            other => {
                if classified_error.is_some() {
                    return Ok(redirect(classified_error));
                }
                return Err(DomainError::InvalidConsentStatus {
                    consent_id: consent_id.clone(),
                    status: record_status_to_domain(&other.status()),
                });
            }
        }
        if let Some(error_source) = params.error_source.as_deref() {
            warn!(
                %consent_id,
                error_source,
                error = params.error.as_deref().unwrap_or(""),
                "Bank authorization failed",
            );
        }

        // 2. Settle the pending consent as Yapily reports it.
        let hosted = match self
            .fetch_settled_hosted_request(provider_ref, &record)
            .await
        {
            Ok(hosted) => hosted,
            Err(DomainError::ProviderError { .. }) => {
                return Ok(redirect(Some(ConsentErrorCode::ProviderError)));
            }
            Err(e) => return Err(e),
        };
        let now = Utc::now();
        match HostedOutcome::of(&hosted) {
            HostedOutcome::Authorized => {}
            HostedOutcome::Failed => {
                let code = classified_error.unwrap_or(ConsentErrorCode::Unknown);
                // Keep the raw provider strings in error_detail for support /
                // debugging — only the normalized code reaches the client.
                let error_detail = format!(
                    "Yapily callback error: status={}, source={}, error={}",
                    hosted.status.as_deref().unwrap_or("<unset>"),
                    params.error_source.as_deref().unwrap_or("<unset>"),
                    params.error.as_deref().unwrap_or("<unset>"),
                );
                record.set_error(now, code, error_detail);
                if !self.store.update_if_unchanged(record, read_at).await? {
                    return Err(changed_consent_error(self.store.as_ref(), &consent_id).await);
                }
                return Ok(redirect(Some(code)));
            }
            HostedOutcome::Expired => {
                record.set_expired(now);
                if !self.store.update_if_unchanged(record, read_at).await? {
                    return Err(changed_consent_error(self.store.as_ref(), &consent_id).await);
                }
                return Ok(redirect(Some(ConsentErrorCode::UrlExpired)));
            }
            HostedOutcome::Revoked => {
                record.set_revoked(now);
                if !self.store.update_if_unchanged(record, read_at).await? {
                    return Err(changed_consent_error(self.store.as_ref(), &consent_id).await);
                }
                return Ok(redirect(Some(
                    classified_error.unwrap_or(ConsentErrorCode::Unknown),
                )));
            }
            HostedOutcome::Awaiting => {
                warn!(
                    %consent_id,
                    status = ?hosted.status,
                    "Yapily still awaits authorization of the consent request; consent left pending",
                );
                return Ok(redirect(Some(
                    classified_error.unwrap_or(ConsentErrorCode::Unknown),
                )));
            }
            HostedOutcome::Unknown => {
                warn!(
                    %consent_id,
                    status = ?hosted.status,
                    "Yapily reports no outcome for the consent request; consent left pending",
                );
                return Ok(redirect(Some(ConsentErrorCode::Unknown)));
            }
        }

        let (Some(consent_token), Some(yapily_consent_id)) =
            (hosted.consent_token, hosted.consent_id)
        else {
            warn!(%consent_id, "Yapily reports the consent request authorized without credentials");
            return Ok(redirect(Some(ConsentErrorCode::ProviderError)));
        };
        record.provider_data.consent_token = Some(consent_token);
        record.provider_data.yapily_consent_id = Some(yapily_consent_id.to_string());
        // Fetch the real expiry from Yapily (mirrors Plaid). Falls back to a
        // default window if the lookup is unavailable; force-refresh reconciles.
        let expires_at = self
            .fetch_consent_expiry(&yapily_consent_id)
            .await
            .unwrap_or_else(|| now + chrono::Duration::days(DEFAULT_CONSENT_EXPIRATION_DAYS));

        record.provider_data.last_confirmed_at = Some(now);
        record.set_authorized(now, expires_at);
        if !self.store.update_if_unchanged(record, read_at).await? {
            let current = self.store.get_by_id(&consent_id).await?;
            if current
                .as_ref()
                .is_some_and(|r| matches!(r.state, ConsentRecordState::Authorized(_)))
            {
                info!(%consent_id, "Consent authorized meanwhile — returning existing redirect");
                return Ok(redirect(None));
            }
            // A Yapily consent the record as stored now does not hold (lost to
            // a revoke or a delete on a first authorization) is removed there.
            let held = current.is_some_and(|r| {
                r.provider_data.yapily_consent_id == Some(yapily_consent_id.to_string())
            });
            if !held {
                if let Err(e) = self.client.delete_consent(&yapily_consent_id).await {
                    warn!(%consent_id, error = %e, "Could not delete the Yapily consent of a consent that changed");
                }
            }
            return Err(changed_consent_error(self.store.as_ref(), &consent_id).await);
        }

        info!(
            %consent_id,
            application_user_id = ?params.application_user_id,
            %yapily_consent_id,
            "Consent authorized via callback",
        );

        Ok(redirect(None))
    }
}

/// What Yapily's hosted consent request says about a pending consent.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum HostedOutcome {
    Authorized,
    Failed,
    Expired,
    Revoked,
    Awaiting,
    /// No status, or one this handler does not know: left pending, so an unreadable
    /// answer cannot fail a consent. A later callback or force refresh asks again.
    Unknown,
}

impl HostedOutcome {
    /// The statuses `integration::map_hosted_status` maps, read the same way.
    fn of(hosted: &HostedConsentRequestStatus) -> Self {
        match (hosted.status.as_deref(), hosted.latest_phase.as_deref()) {
            (Some("AUTHORIZED"), _) | (None, Some("AUTHORISED")) => Self::Authorized,
            (Some("REJECTED" | "FAILED"), _)
            | (None, Some("AUTHORISATION_REJECTED" | "AUTHORISATION_FAILED")) => Self::Failed,
            (Some("EXPIRED" | "AWAITING_RE_AUTHORIZATION"), _) => Self::Expired,
            (Some("REVOKED"), _) => Self::Revoked,
            (Some("AWAITING_AUTHORIZATION" | "AWAITING_DECOUPLED_AUTHORIZATION"), _) => {
                Self::Awaiting
            }
            _ => Self::Unknown,
        }
    }
}

/// Rejection for a callback Yapily does not back; carries no detail so the
/// public endpoint reveals nothing about the consent.
fn callback_rejected() -> DomainError {
    DomainError::InvalidRequest {
        message: "Consent callback rejected".into(),
    }
}

// ── HTTP Router ─────────────────────────────────────────────────────────────

/// Shared state for the callback HTTP handler.
pub struct CallbackState<S> {
    pub handler: Arc<YapilyCallbackHandler<S>>,
}

/// Creates a volo-http `Router` for the consent callback endpoint.
///
/// The router handles `GET /callback` and extracts Yapily redirect
/// query parameters.
pub fn callback_router<S>(handler: Arc<YapilyCallbackHandler<S>>) -> Router
where
    S: ConsentStore<YapilyProviderData> + 'static,
{
    let state = Arc::new(CallbackState { handler });

    let router = Router::new()
        .route("/callback", get(handle_callback::<S>))
        .layer(Extension(state));
    with_request_limits(router, CALLBACK_BODY_LIMIT)
}

/// Handler for the `GET /callback` endpoint.
///
/// Processes the Yapily redirect, establishes the consent, and returns:
/// - **302 Found** to the client's `redirect_url` for both happy path and
///   bank-side errors, carrying `consentId`, `installationId`, `success`,
///   and (on failure) `errorMessage` as query params
/// - **400 Bad Request** if the callback can't be resolved at all (e.g.
///   unknown consent / missing required params)
/// - **200 OK** with a text body if the record has no redirect URL
async fn handle_callback<S>(
    Extension(state): Extension<Arc<CallbackState<S>>>,
    Query(query): Query<CallbackQuery>,
) -> impl IntoResponse
where
    S: ConsentStore<YapilyProviderData> + 'static,
{
    let params = ConsentCallbackParams {
        application_user_id: query.application_user_id.unwrap_or_default(),
        user_uuid: query.user_uuid,
        institution: query.institution,
        error_source: query.error_source,
        error: query.error,
        error_description: query.error_description,
        consent_request_id: query.consent_request_id,
    };

    let result = state.handler.process_callback(params).await;
    outcome_response(&resolve_callback_outcome(result))
}

/// The HTTP answer to a resolved callback.
fn outcome_response(outcome: &CallbackOutcome) -> Response {
    match outcome {
        CallbackOutcome::Redirect { url } => {
            info!("Callback completed, redirecting user");
            Redirect::found(url).into_response()
        }
        CallbackOutcome::Success { consent_id } => {
            info!(%consent_id, "Callback completed, no redirect URL");
            plain_text(
                StatusCode::OK,
                format!("Consent {} established successfully.", consent_id),
            )
        }
        CallbackOutcome::Error {
            message,
            bank_error,
        } => {
            warn!(?message, ?bank_error, "Callback resulted in error");
            plain_text(
                StatusCode::BAD_REQUEST,
                match bank_error {
                    Some(code) => format!("Authorization failed: {}", code.as_redirect_str()),
                    None => CALLBACK_FAILED.to_string(),
                },
            )
        }
    }
}

/// Shown to the browser for every failed callback; the cause goes to the log.
const CALLBACK_FAILED: &str = "The bank connection could not be completed.";

/// A plain-text response the browser must not sniff into another type.
fn plain_text(status: StatusCode, body: impl Into<String>) -> Response {
    Response::builder()
        .status(status)
        .header(CONTENT_TYPE, "text/plain; charset=utf-8")
        .header(X_CONTENT_TYPE_OPTIONS, "nosniff")
        .body(body.into().into())
        .expect("static headers are valid")
}

#[cfg(test)]
mod tests {
    use super::*;

    use chrono::{DateTime, Utc};

    use bdp_core::consent::{
        AwaitingAuthorizationConsentState, ConsentRecord, ConsentRecordState, ConsentRecordStatus,
        ConsentStore,
    };
    use bdp_core::integration::bank_identifier::BankIdentifierScheme;
    use bdp_kv_store::NamespaceConfig;
    use bdp_kv_store_inmemory::{InMemoryBackend, InMemoryNamespace};
    use bdp_store::ConsentStoreKv;

    use crate::client::YapilyClient;
    use crate::integration::{ConsentCallbackParams, YapilyProviderData};

    type TestStore = ConsentStoreKv<InMemoryNamespace>;

    /// Create an in-memory consent store for tests.
    fn make_store() -> TestStore {
        let backend = InMemoryBackend::open(&[
            NamespaceConfig::new("consent_records"),
            NamespaceConfig::new("pending_index"),
            NamespaceConfig::new("provider_ref_index"),
        ]);
        ConsentStoreKv::new(
            backend.namespace("consent_records"),
            backend.namespace("pending_index"),
            backend.namespace("provider_ref_index"),
        )
    }

    /// A Yapily client most callback tests never actually contact — they error,
    /// miss, or short-circuit on an already-Authorized consent.
    fn make_client() -> Arc<YapilyClient> {
        Arc::new(YapilyClient::new_with_base_url(
            "http://127.0.0.1:1",
            "test-key",
            "test-secret",
        ))
    }

    /// Create a consent record in AwaitingAuthorization status.
    fn make_pending_record(
        consent_id: &str,
        application_user_id: &str,
    ) -> ConsentRecord<YapilyProviderData> {
        ConsentRecord {
            consent_id: consent_id.to_string(),
            institution_id: "test-bank".to_string(),
            installation_id: "inst-1".to_string(),
            provider_data: YapilyProviderData {
                yapily_user_uuid: "yapily-uuid-1".to_string(),
                yapily_consent_request_id: Some("req-1".to_string()),
                yapily_consent_id: None,
                application_user_id: application_user_id.to_string(),
                institution_id: "modelo-sandbox".to_string(),
                authorization_url: Some("https://bank.example.com/auth".to_string()),
                consent_token: None,
                oauth_state: None,
                reconfirm_by: None,
                last_confirmed_at: None,
            },
            features: vec![],
            processing_version: Default::default(),
            bank_identifiers: Default::default(),
            bank_identifier_scheme: BankIdentifierScheme::Bic,
            redirect_url: "https://app.example.com/done".parse().unwrap(),
            created_at: Utc::now(),
            updated_at: Utc::now(),
            state: ConsentRecordState::AwaitingAuthorization(AwaitingAuthorizationConsentState {
                provider_ref: "req-1".to_string(),
                authorization_url_expires_at: Utc::now() + chrono::Duration::seconds(300),
            }),
        }
    }

    const YAPILY_CONSENT_ID: &str = "11111111-1111-4111-8111-111111111111";

    /// Build a successful callback params.
    fn make_success_params(application_user_id: &str) -> ConsentCallbackParams {
        ConsentCallbackParams {
            application_user_id: application_user_id.to_string(),
            user_uuid: Some("user-uuid-1".to_string()),
            institution: Some("modelo-sandbox".to_string()),
            error_source: None,
            error: None,
            error_description: None,
            consent_request_id: Some("req-1".to_string()),
        }
    }

    /// Serve `GET /hosted/consent-requests/req-1` with the given status and,
    /// when authorized, the token and consent id Yapily issued.
    async fn mock_hosted_request(
        server: &wiremock::MockServer,
        status: &str,
        application_user_id: &str,
        authorized: Option<(&str, &str)>,
    ) {
        let mut data = serde_json::json!({
            "status": status,
            "applicationUserId": application_user_id,
        });
        if let Some((consent_id, consent_token)) = authorized {
            data["consentId"] = serde_json::json!(consent_id);
            data["consentToken"] = serde_json::json!(consent_token);
        }
        mount_hosted(server, data, 1).await;
    }

    /// Serve `data` as the hosted consent request `req-1`, expecting `calls`
    /// lookups.
    async fn mount_hosted(server: &wiremock::MockServer, data: serde_json::Value, calls: u64) {
        use wiremock::matchers::{method, path};
        use wiremock::{Mock, ResponseTemplate};

        Mock::given(method("GET"))
            .and(path("/hosted/consent-requests/req-1"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "meta": { "tracingId": "test-trace" },
                "data": data,
            })))
            .expect(calls)
            .mount(server)
            .await;
    }

    fn make_error_params(error_source: &str, error: &str) -> ConsentCallbackParams {
        ConsentCallbackParams {
            application_user_id: "app-user-1".to_string(),
            user_uuid: None,
            institution: None,
            error_source: Some(error_source.to_string()),
            error: Some(error.to_string()),
            error_description: None,
            consent_request_id: Some("req-1".to_string()),
        }
    }

    fn client_for(server: &wiremock::MockServer) -> Arc<YapilyClient> {
        Arc::new(YapilyClient::new_with_base_url(&server.uri(), "k", "s"))
    }

    /// Helper: save a pending consent and register its provider_ref index.
    async fn save_with_ref(
        store: &impl ConsentStore<YapilyProviderData>,
        record: ConsentRecord<YapilyProviderData>,
    ) {
        let consent_id = record.consent_id.clone();
        let provider_ref = record.provider_data.yapily_consent_request_id.clone();
        ConsentStore::<YapilyProviderData>::save(store, record)
            .await
            .unwrap();
        if let Some(ref pr) = provider_ref {
            store.set_provider_ref(pr, &consent_id).await.unwrap();
        }
    }

    #[tokio::test]
    async fn test_successful_authorization_callback() {
        let server = wiremock::MockServer::start().await;
        mock_hosted_request(
            &server,
            "AUTHORIZED",
            "inst-1",
            Some((YAPILY_CONSENT_ID, "hosted-token")),
        )
        .await;
        let store = Arc::new(make_store());
        let record = make_pending_record("consent-1", "app-user-1");
        save_with_ref(&*store, record).await;

        let handler = YapilyCallbackHandler::new(store.clone(), client_for(&server));
        let params = make_success_params("app-user-1");
        let result = handler.process_callback(params).await.unwrap();

        assert_eq!(result.consent_id, "consent-1");
        assert_eq!(result.installation_id, "inst-1");
        assert!(result.bank_error.is_none());
        assert_eq!(
            result.redirect_url.as_deref(),
            Some("https://app.example.com/done")
        );

        // Verify the consent is now Authorized with the correct data.
        let updated: ConsentRecord<YapilyProviderData> =
            store.get_by_id("consent-1").await.unwrap().unwrap();
        assert_eq!(updated.status(), ConsentRecordStatus::Authorized);
        assert_eq!(
            updated.provider_data.consent_token.as_deref(),
            Some("hosted-token"),
        );
        assert_eq!(
            updated.provider_data.yapily_consent_id.as_deref(),
            Some(YAPILY_CONSENT_ID),
        );
        // The PSU just authorized, so the reconfirmation clock is anchored
        // (mirrors Plaid's callback).
        assert!(
            updated.provider_data.last_confirmed_at.is_some(),
            "last_confirmed_at should be set at authorization",
        );
    }

    #[tokio::test]
    async fn test_error_callback_sets_error_status() {
        let server = wiremock::MockServer::start().await;
        mock_hosted_request(&server, "REJECTED", "inst-1", None).await;
        let store = Arc::new(make_store());
        let record = make_pending_record("consent-err", "app-user-err");
        save_with_ref(&*store, record).await;

        let handler = YapilyCallbackHandler::new(store.clone(), client_for(&server));
        let result = handler
            .process_callback(make_error_params("user", "access_denied"))
            .await
            .unwrap();

        assert_eq!(result.bank_error, Some(ConsentErrorCode::UserCancelled));
        // We now preserve the redirect context so the client gets bounced
        // back with success=false instead of seeing a server error page.
        assert_eq!(result.consent_id, "consent-err");
        assert_eq!(result.installation_id, "inst-1");
        assert_eq!(
            result.redirect_url.as_deref(),
            Some("https://app.example.com/done"),
        );

        let updated: ConsentRecord<YapilyProviderData> =
            store.get_by_id("consent-err").await.unwrap().unwrap();
        assert_eq!(updated.status(), ConsentRecordStatus::Error);
        assert_eq!(updated.error_code(), Some(ConsentErrorCode::UserCancelled));
        let detail = updated.error_detail().expect("error_detail set");
        assert!(detail.contains("user"), "got: {detail}");
        assert!(detail.contains("access_denied"), "got: {detail}");
    }

    /// When no consent matches the provider_ref, the callback cannot be tied to
    /// a consent and gets the opaque 400.
    #[tokio::test]
    async fn test_unknown_consent_request_is_rejected() {
        let store = Arc::new(make_store());

        let handler = YapilyCallbackHandler::new(store, make_client());
        let params = make_success_params("nonexistent-user");
        let result = handler.process_callback(params).await;

        assert!(
            matches!(&result, Err(DomainError::InvalidRequest { message }) if message == "Consent callback rejected"),
            "got: {result:?}"
        );
        match resolve_callback_outcome(result) {
            CallbackOutcome::Error {
                message,
                bank_error,
            } => {
                assert_eq!(
                    message,
                    "Consent establishment failed: Consent callback rejected"
                );
                assert_eq!(bank_error, None);
            }
            other => panic!("expected Error, got: {other:?}"),
        }
    }

    /// When the callback arrives for an already-authorized consent
    /// (e.g. duplicate callback or page refresh), return the redirect
    /// URL instead of an error.
    #[tokio::test]
    async fn test_already_authorized_returns_redirect() {
        let store = Arc::new(make_store());

        // Save as pending, register provider_ref, then authorize.
        let record = make_pending_record("consent-auth", "app-user-auth");
        save_with_ref(&*store, record).await;
        let mut to_update: ConsentRecord<YapilyProviderData> =
            store.get_by_id("consent-auth").await.unwrap().unwrap();
        let now = Utc::now();
        to_update.set_authorized(now, now + chrono::Duration::days(90));
        to_update.provider_data.consent_token = Some("old-token".to_string());
        store.update(to_update).await.unwrap();

        let handler = YapilyCallbackHandler::new(store, make_client());
        let params = make_success_params("app-user-auth");
        let result = handler.process_callback(params).await.unwrap();

        // Should succeed with the existing consent_id. redirect_url is now a
        // top-level field on ConsentRecord (always present), so a duplicate
        // post-auth callback re-emits the redirect rather than returning None.
        assert_eq!(result.consent_id, "consent-auth");
        assert_eq!(result.installation_id, "inst-1");
        assert!(result.bank_error.is_none());
        assert_eq!(
            result.redirect_url.as_deref(),
            Some("https://app.example.com/done")
        );
    }

    /// On authorization the handler fetches the real expiry from Yapily
    /// (`GET /consents/{id}`) and stores it on the Authorized state, mirroring
    /// Plaid's behavior.
    #[tokio::test]
    async fn test_authorization_fetches_real_expiry() {
        use wiremock::matchers::{method, path};
        use wiremock::{Mock, MockServer, ResponseTemplate};

        let server = MockServer::start().await;
        let expiry = "2030-01-02T03:04:05Z";
        mock_hosted_request(
            &server,
            "AUTHORIZED",
            "inst-1",
            Some((YAPILY_CONSENT_ID, "hosted-token")),
        )
        .await;
        Mock::given(method("GET"))
            .and(path(format!("/consents/{YAPILY_CONSENT_ID}")))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "meta": { "tracingId": "test-trace" },
                "data": { "id": YAPILY_CONSENT_ID, "status": "AUTHORIZED", "expiresAt": expiry },
            })))
            .mount(&server)
            .await;

        let store = Arc::new(make_store());
        save_with_ref(&*store, make_pending_record("consent-exp", "app-user-exp")).await;

        let handler = YapilyCallbackHandler::new(store.clone(), client_for(&server));
        handler
            .process_callback(make_success_params("app-user-exp"))
            .await
            .unwrap();

        let updated: ConsentRecord<YapilyProviderData> =
            store.get_by_id("consent-exp").await.unwrap().unwrap();
        assert_eq!(updated.status(), ConsentRecordStatus::Authorized);
        let expected = expiry.parse::<DateTime<Utc>>().unwrap();
        assert_eq!(updated.expires_at(), Some(expected));
    }

    /// Asserts `consent-1` is still pending with no Yapily credentials.
    async fn assert_untouched(store: &TestStore) {
        let record: ConsentRecord<YapilyProviderData> =
            store.get_by_id("consent-1").await.unwrap().unwrap();
        assert_eq!(record.status(), ConsentRecordStatus::AwaitingAuthorization);
        assert_eq!(record.provider_data.consent_token, None);
        assert_eq!(record.provider_data.yapily_consent_id, None);
    }

    /// Asserts the callback was sent back to the app with `code` and changed
    /// nothing.
    async fn assert_redirected_untouched(
        store: &TestStore,
        result: Result<CallbackResult, DomainError>,
        code: ConsentErrorCode,
    ) {
        let result = result.unwrap();
        assert_eq!(result.bank_error, Some(code));
        assert_eq!(
            result.redirect_url.as_deref(),
            Some("https://app.example.com/done")
        );
        assert_untouched(store).await;
    }

    /// Asserts the callback was rejected without detail and changed nothing.
    async fn assert_rejected_untouched(
        store: &TestStore,
        result: Result<CallbackResult, DomainError>,
    ) {
        match result {
            Err(DomainError::InvalidRequest { message }) => {
                assert_eq!(message, "Consent callback rejected");
            }
            other => panic!("expected rejection, got: {other:?}"),
        }
        assert_untouched(store).await;
    }

    /// [`pending_consent_with`] without the pause between lookups, so the
    /// retries cost no wall-clock time.
    async fn pending_consent_without_retry_delay(
        server: &wiremock::MockServer,
    ) -> (Arc<TestStore>, YapilyCallbackHandler<TestStore>) {
        let (store, handler) = pending_consent_with(server).await;
        (store, handler.without_retry_delay())
    }

    async fn pending_consent_with(
        server: &wiremock::MockServer,
    ) -> (Arc<TestStore>, YapilyCallbackHandler<TestStore>) {
        let store = Arc::new(make_store());
        save_with_ref(&*store, make_pending_record("consent-1", "app-user-1")).await;
        let handler = YapilyCallbackHandler::new(store.clone(), client_for(server));
        (store, handler)
    }

    /// A redirect for a consent request Yapily has not authorized (e.g. one
    /// carrying another user's `consentId` and a made-up `consent`) is asked
    /// about again, then sent back to the app without changing anything.
    #[tokio::test]
    async fn test_callback_not_authorized_at_yapily_leaves_consent_pending() {
        let server = wiremock::MockServer::start().await;
        let data = serde_json::json!({
            "status": "AWAITING_AUTHORIZATION",
            "applicationUserId": "inst-1",
        });
        mount_hosted(&server, data, u64::from(HOSTED_LOOKUP_ATTEMPTS)).await;
        let (store, handler) = pending_consent_without_retry_delay(&server).await;

        let result = handler
            .process_callback(make_success_params("app-user-1"))
            .await;

        assert_redirected_untouched(&store, result, ConsentErrorCode::Unknown).await;
    }

    #[tokio::test]
    async fn test_callback_rejected_when_consent_request_belongs_to_another_user() {
        let server = wiremock::MockServer::start().await;
        mock_hosted_request(
            &server,
            "AUTHORIZED",
            "inst-other",
            Some((YAPILY_CONSENT_ID, "hosted-token")),
        )
        .await;
        let (store, handler) = pending_consent_with(&server).await;

        let result = handler
            .process_callback(make_success_params("app-user-1"))
            .await;

        assert_rejected_untouched(&store, result).await;
    }

    #[tokio::test]
    async fn test_error_callback_rejected_when_consent_request_belongs_to_another_user() {
        let server = wiremock::MockServer::start().await;
        mock_hosted_request(&server, "REJECTED", "inst-other", None).await;
        let (store, handler) = pending_consent_with(&server).await;

        let result = handler
            .process_callback(make_error_params("user", "access_denied"))
            .await;

        assert_rejected_untouched(&store, result).await;
    }

    /// An error redirect cannot fail a consent Yapily still reports pending;
    /// the app hears the reason the bank gave.
    #[tokio::test]
    async fn test_error_callback_on_pending_request_leaves_consent_pending() {
        let server = wiremock::MockServer::start().await;
        let data = serde_json::json!({
            "status": "AWAITING_AUTHORIZATION",
            "applicationUserId": "inst-1",
        });
        mount_hosted(&server, data, u64::from(HOSTED_LOOKUP_ATTEMPTS)).await;
        let (store, handler) = pending_consent_without_retry_delay(&server).await;

        let result = handler
            .process_callback(make_error_params("user", "access_denied"))
            .await;

        assert_redirected_untouched(&store, result, ConsentErrorCode::UserCancelled).await;
    }

    #[tokio::test]
    async fn test_hosted_lookup_failure_redirects_and_leaves_consent_pending() {
        use wiremock::matchers::{method, path};
        use wiremock::{Mock, ResponseTemplate};

        let server = wiremock::MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/hosted/consent-requests/req-1"))
            .respond_with(ResponseTemplate::new(503))
            .expect(u64::from(HOSTED_LOOKUP_ATTEMPTS))
            .mount(&server)
            .await;
        let (store, handler) = pending_consent_without_retry_delay(&server).await;

        let result = handler
            .process_callback(make_success_params("app-user-1"))
            .await;

        assert_redirected_untouched(&store, result, ConsentErrorCode::ProviderError).await;
    }

    #[tokio::test]
    async fn test_slow_hosted_lookup_failure_is_not_asked_again() {
        use wiremock::matchers::{method, path};
        use wiremock::{Mock, ResponseTemplate};

        let server = wiremock::MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/hosted/consent-requests/req-1"))
            .respond_with(
                ResponseTemplate::new(503)
                    .set_delay(HOSTED_LOOKUP_FAILURE_WINDOW + Duration::from_millis(100)),
            )
            .expect(1)
            .mount(&server)
            .await;
        let (store, handler) = pending_consent_without_retry_delay(&server).await;

        let result = handler
            .process_callback(make_success_params("app-user-1"))
            .await;

        assert_redirected_untouched(&store, result, ConsentErrorCode::ProviderError).await;
    }

    /// One failed read must not be the last word on a pending consent.
    #[tokio::test]
    async fn test_hosted_lookup_failure_is_asked_again() {
        use wiremock::matchers::{method, path};
        use wiremock::{Mock, ResponseTemplate};

        let server = wiremock::MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/hosted/consent-requests/req-1"))
            .respond_with(ResponseTemplate::new(503))
            .up_to_n_times(1)
            .expect(1)
            .mount(&server)
            .await;
        mock_hosted_request(
            &server,
            "AUTHORIZED",
            "inst-1",
            Some((YAPILY_CONSENT_ID, "hosted-token")),
        )
        .await;
        let (store, handler) = pending_consent_without_retry_delay(&server).await;

        let result = handler
            .process_callback(make_success_params("app-user-1"))
            .await
            .expect("callback settles");

        assert_eq!(result.bank_error, None);
        let updated: ConsentRecord<YapilyProviderData> = store
            .get_by_id("consent-1")
            .await
            .expect("store read")
            .expect("consent exists");
        assert_eq!(updated.status(), ConsentRecordStatus::Authorized);
        assert_eq!(
            updated.provider_data.consent_token.as_deref(),
            Some("hosted-token")
        );
    }

    #[tokio::test]
    async fn test_authorized_without_credentials_leaves_consent_pending() {
        let server = wiremock::MockServer::start().await;
        mock_hosted_request(&server, "AUTHORIZED", "inst-1", None).await;
        let (store, handler) = pending_consent_with(&server).await;

        let result = handler
            .process_callback(make_success_params("app-user-1"))
            .await;

        assert_redirected_untouched(&store, result, ConsentErrorCode::ProviderError).await;
    }

    /// The query's error code is used once Yapily confirms the failure.
    #[tokio::test]
    async fn test_failed_request_sets_error_with_the_query_code() {
        let server = wiremock::MockServer::start().await;
        mock_hosted_request(&server, "FAILED", "inst-1", None).await;
        let (store, handler) = pending_consent_with(&server).await;

        let result = handler
            .process_callback(make_error_params("institution", "institution_server_error"))
            .await
            .unwrap();

        assert_eq!(result.bank_error, Some(ConsentErrorCode::BankUnavailable));
        let updated: ConsentRecord<YapilyProviderData> =
            store.get_by_id("consent-1").await.unwrap().unwrap();
        assert_eq!(updated.status(), ConsentRecordStatus::Error);
        assert_eq!(
            updated.error_code(),
            Some(ConsentErrorCode::BankUnavailable)
        );
    }

    #[tokio::test]
    async fn test_expired_request_expires_the_consent() {
        let server = wiremock::MockServer::start().await;
        mock_hosted_request(&server, "EXPIRED", "inst-1", None).await;
        let (store, handler) = pending_consent_with(&server).await;

        let result = handler
            .process_callback(make_success_params("app-user-1"))
            .await
            .unwrap();

        assert_eq!(result.bank_error, Some(ConsentErrorCode::UrlExpired));
        let updated: ConsentRecord<YapilyProviderData> =
            store.get_by_id("consent-1").await.unwrap().unwrap();
        assert_eq!(updated.status(), ConsentRecordStatus::Expired);
    }

    /// The statuses refresh reads as final settle the consent the same way.
    #[tokio::test]
    async fn test_revoked_and_re_authorization_requests_settle_like_refresh() {
        for (status, settled) in [
            ("REVOKED", ConsentRecordStatus::Revoked),
            ("AWAITING_RE_AUTHORIZATION", ConsentRecordStatus::Expired),
        ] {
            let server = wiremock::MockServer::start().await;
            mock_hosted_request(&server, status, "inst-1", None).await;
            let (store, handler) = pending_consent_with(&server).await;

            handler
                .process_callback(make_success_params("app-user-1"))
                .await
                .unwrap();

            let updated: ConsentRecord<YapilyProviderData> =
                store.get_by_id("consent-1").await.unwrap().unwrap();
            assert_eq!(updated.status(), settled, "{status}");
        }
    }

    /// A missing status with the AUTHORISED phase authorizes, with the token
    /// Yapily gave.
    #[tokio::test]
    async fn test_authorised_phase_without_status_authorizes() {
        let server = wiremock::MockServer::start().await;
        let data = serde_json::json!({
            "applicationUserId": "inst-1",
            "phases": [{ "phaseName": "AUTHORISED", "phaseCreatedAt": "2026-01-01T00:00:00Z" }],
            "consentId": YAPILY_CONSENT_ID,
            "consentToken": "hosted-token",
        });
        mount_hosted(&server, data, 1).await;
        let (store, handler) = pending_consent_with(&server).await;

        let result = handler
            .process_callback(make_success_params("app-user-1"))
            .await
            .unwrap();

        assert_eq!(result.bank_error, None);
        let updated: ConsentRecord<YapilyProviderData> =
            store.get_by_id("consent-1").await.unwrap().unwrap();
        assert_eq!(updated.status(), ConsentRecordStatus::Authorized);
        assert_eq!(
            updated.provider_data.consent_token.as_deref(),
            Some("hosted-token")
        );
    }

    /// An unknown or missing status is no outcome: asked once, nothing changes.
    #[tokio::test]
    async fn test_unknown_or_missing_status_leaves_consent_pending() {
        for data in [
            serde_json::json!({ "status": "SOMETHING_NEW", "applicationUserId": "inst-1" }),
            serde_json::json!({ "applicationUserId": "inst-1" }),
        ] {
            let server = wiremock::MockServer::start().await;
            mount_hosted(&server, data, 1).await;
            let (store, handler) = pending_consent_with(&server).await;

            let result = handler
                .process_callback(make_error_params("user", "access_denied"))
                .await;

            assert_redirected_untouched(&store, result, ConsentErrorCode::Unknown).await;
        }
    }

    /// An error redirect for a consent Yapily already authorized re-emits the
    /// success redirect and never consults the query's error.
    #[tokio::test]
    async fn test_error_callback_on_authorized_consent_reemits_success() {
        let store = Arc::new(make_store());
        save_with_ref(&*store, make_pending_record("consent-1", "app-user-1")).await;
        let mut record: ConsentRecord<YapilyProviderData> =
            store.get_by_id("consent-1").await.unwrap().unwrap();
        let now = Utc::now();
        record.set_authorized(now, now + chrono::Duration::days(90));
        store.update(record).await.unwrap();

        let handler = YapilyCallbackHandler::new(store.clone(), make_client());
        let result = handler
            .process_callback(make_error_params("user", "access_denied"))
            .await
            .unwrap();

        assert_eq!(result.bank_error, None);
        let updated: ConsentRecord<YapilyProviderData> =
            store.get_by_id("consent-1").await.unwrap().unwrap();
        assert_eq!(updated.status(), ConsentRecordStatus::Authorized);
    }

    /// A store whose conditional writes always lose: `winner` is stored first,
    /// as by the concurrent request that got there before the callback.
    struct LosingStore(Arc<TestStore>, ConsentRecord<YapilyProviderData>);

    impl ConsentStore<YapilyProviderData> for LosingStore {
        async fn save(&self, record: ConsentRecord<YapilyProviderData>) -> Result<(), DomainError> {
            self.0.save(record).await
        }
        async fn get_by_id(
            &self,
            consent_id: &str,
        ) -> Result<Option<ConsentRecord<YapilyProviderData>>, DomainError> {
            self.0.get_by_id(consent_id).await
        }
        async fn find_pending_by_installation_and_institution(
            &self,
            installation_id: &str,
            institution_id: &str,
        ) -> Result<Option<ConsentRecord<YapilyProviderData>>, DomainError> {
            self.0
                .find_pending_by_installation_and_institution(installation_id, institution_id)
                .await
        }
        async fn update(
            &self,
            record: ConsentRecord<YapilyProviderData>,
        ) -> Result<(), DomainError> {
            self.0.update(record).await
        }
        async fn update_if_unchanged(
            &self,
            _record: ConsentRecord<YapilyProviderData>,
            _expected_updated_at: DateTime<Utc>,
        ) -> Result<bool, DomainError> {
            self.0.update(self.1.clone()).await?;
            Ok(false)
        }
        async fn delete(&self, consent_id: &str) -> Result<(), DomainError> {
            ConsentStore::<YapilyProviderData>::delete(&*self.0, consent_id).await
        }
        async fn list_all(&self) -> Result<Vec<ConsentRecord<YapilyProviderData>>, DomainError> {
            self.0.list_all().await
        }
        async fn find_by<F>(
            &self,
            predicate: F,
        ) -> Result<Option<ConsentRecord<YapilyProviderData>>, DomainError>
        where
            F: Fn(&ConsentRecord<YapilyProviderData>) -> bool + Send + Sync,
        {
            self.0.find_by(predicate).await
        }
        async fn set_provider_ref(
            &self,
            provider_ref: &str,
            consent_id: &str,
        ) -> Result<(), DomainError> {
            ConsentStore::<YapilyProviderData>::set_provider_ref(&*self.0, provider_ref, consent_id)
                .await
        }
        async fn get_by_provider_ref(
            &self,
            provider_ref: &str,
        ) -> Result<Option<ConsentRecord<YapilyProviderData>>, DomainError> {
            self.0.get_by_provider_ref(provider_ref).await
        }
        async fn delete_provider_ref(&self, provider_ref: &str) -> Result<(), DomainError> {
            ConsentStore::<YapilyProviderData>::delete_provider_ref(&*self.0, provider_ref).await
        }
    }

    /// Run a success callback for the pending `consent-1` against a Yapily that
    /// reports it authorized, losing the authorize write to `winner`. Yapily
    /// expects `deletes` deletions of the consent it authorized.
    async fn callback_losing_the_authorization(
        reauthorizing: bool,
        winner: impl FnOnce(&mut ConsentRecord<YapilyProviderData>),
        deletes: u64,
    ) -> (Arc<TestStore>, Result<CallbackResult, DomainError>) {
        let server = wiremock::MockServer::start().await;
        mock_hosted_request(
            &server,
            "AUTHORIZED",
            "inst-1",
            Some((YAPILY_CONSENT_ID, "hosted-token")),
        )
        .await;
        wiremock::Mock::given(wiremock::matchers::method("DELETE"))
            .and(wiremock::matchers::path(format!(
                "/consents/{YAPILY_CONSENT_ID}"
            )))
            .respond_with(
                wiremock::ResponseTemplate::new(200).set_body_json(serde_json::json!({
                    "meta": { "tracingId": "test-trace" },
                    "data": {
                        "id": YAPILY_CONSENT_ID,
                        "deleteStatus": "SUCCESS",
                        "creationDate": "2025-01-01T00:00:00Z",
                        "institutionConsentId": "inst-consent-123"
                    }
                })),
            )
            .expect(deletes)
            .mount(&server)
            .await;
        let store = Arc::new(make_store());
        let mut record = make_pending_record("consent-1", "app-user-1");
        if reauthorizing {
            record.provider_data.consent_token = Some("hosted-token".to_string());
            record.provider_data.yapily_consent_id = Some(YAPILY_CONSENT_ID.to_string());
        }
        let mut won = record.clone();
        won.updated_at = record.updated_at + chrono::Duration::seconds(1);
        winner(&mut won);
        save_with_ref(&*store, record).await;
        let handler = YapilyCallbackHandler::new(
            Arc::new(LosingStore(Arc::clone(&store), won)),
            client_for(&server),
        );

        let result = handler
            .process_callback(make_success_params("app-user-1"))
            .await;
        (store, result)
    }

    /// A force refresh authorized the consent while the callback ran.
    #[tokio::test]
    async fn test_callback_losing_to_an_authorization_redirects_with_success() {
        let (store, result) = callback_losing_the_authorization(
            false,
            |won| {
                won.provider_data.consent_token = Some("refreshed-token".to_string());
                won.set_authorized(won.updated_at, won.updated_at + chrono::Duration::days(90));
            },
            0,
        )
        .await;

        let result = result.expect("callback succeeds");
        assert_eq!(result.bank_error, None);
        assert_eq!(
            result.redirect_url.as_deref(),
            Some("https://app.example.com/done")
        );
        let stored: ConsentRecord<YapilyProviderData> = store
            .get_by_id("consent-1")
            .await
            .expect("store read")
            .expect("consent exists");
        assert_eq!(
            stored.provider_data.consent_token.as_deref(),
            Some("refreshed-token")
        );
    }

    /// Nothing holds the consent Yapily authorized, so it is removed there.
    #[tokio::test]
    async fn test_callback_losing_to_a_revocation_fails_and_deletes_the_yapily_consent() {
        let (store, result) =
            callback_losing_the_authorization(false, |won| won.set_revoked(won.updated_at), 1)
                .await;

        assert!(
            matches!(
                result,
                Err(DomainError::InvalidConsentStatus {
                    status: bdp_core::consent::ConsentStatus::Revoked,
                    ..
                })
            ),
            "got: {result:?}"
        );
        let stored: ConsentRecord<YapilyProviderData> = store
            .get_by_id("consent-1")
            .await
            .expect("store read")
            .expect("consent exists");
        assert_eq!(stored.status(), ConsentRecordStatus::Revoked);
    }

    /// A duplicate callback recorded the Yapily consent before the consent
    /// was revoked: the record holds it, so this callback leaves it alone.
    #[tokio::test]
    async fn test_callback_losing_to_a_record_holding_the_yapily_consent_keeps_it() {
        let (_, result) = callback_losing_the_authorization(
            false,
            |won| {
                won.provider_data.yapily_consent_id = Some(YAPILY_CONSENT_ID.to_string());
                won.set_revoked(won.updated_at);
            },
            0,
        )
        .await;

        assert!(
            matches!(result, Err(DomainError::InvalidConsentStatus { .. })),
            "got: {result:?}"
        );
    }

    /// A consent being reauthorized keeps the Yapily consent it already
    /// holds, so the expired record can still be recovered with it.
    #[tokio::test]
    async fn test_reauthorization_callback_losing_to_an_expiry_keeps_the_yapily_consent() {
        let (store, result) =
            callback_losing_the_authorization(true, |won| won.set_expired(won.updated_at), 0).await;

        assert!(
            matches!(
                result,
                Err(DomainError::InvalidConsentStatus {
                    status: bdp_core::consent::ConsentStatus::Expired,
                    ..
                })
            ),
            "got: {result:?}"
        );
        let stored: ConsentRecord<YapilyProviderData> = store
            .get_by_id("consent-1")
            .await
            .expect("store read")
            .expect("consent exists");
        assert_eq!(
            stored.provider_data.yapily_consent_id.as_deref(),
            Some(YAPILY_CONSENT_ID)
        );
    }

    // ── resolve_callback_outcome: redirect contract ──────────────────

    #[test]
    fn resolve_outcome_redirects_with_success_params() {
        let outcome = resolve_callback_outcome(Ok(CallbackResult {
            consent_id: "consent-1".into(),
            installation_id: "inst-1".into(),
            redirect_url: Some("https://app.example.com/done".into()),
            bank_error: None,
        }));

        match outcome {
            CallbackOutcome::Redirect { url } => {
                assert_eq!(
                    url,
                    "https://app.example.com/done?consentId=consent-1&installationId=inst-1&success=true"
                );
            }
            other => panic!("expected Redirect, got: {other:?}"),
        }
    }

    #[test]
    fn resolve_outcome_redirects_with_failure_params_on_bank_error() {
        let outcome = resolve_callback_outcome(Ok(CallbackResult {
            consent_id: "consent-1".into(),
            installation_id: "inst-1".into(),
            redirect_url: Some("https://app.example.com/done".into()),
            bank_error: Some(ConsentErrorCode::UserCancelled),
        }));

        match outcome {
            CallbackOutcome::Redirect { url } => {
                assert!(url.contains("success=false"), "got: {url}");
                assert!(url.contains("errorMessage=USER_CANCELLED"), "got: {url}");
                assert!(url.contains("consentId=consent-1"), "got: {url}");
                assert!(url.contains("installationId=inst-1"), "got: {url}");
            }
            other => panic!("expected Redirect, got: {other:?}"),
        }
    }

    async fn plain_text_body(response: Response) -> String {
        assert_eq!(
            response.headers()[CONTENT_TYPE],
            "text/plain; charset=utf-8"
        );
        assert_eq!(response.headers()[X_CONTENT_TYPE_OPTIONS], "nosniff");
        volo_http::body::BodyConversion::into_string(response.into_body())
            .await
            .unwrap()
    }

    /// The error names a query value an attacker controls; none of it reaches
    /// the browser.
    #[tokio::test]
    async fn test_failed_callback_answers_a_fixed_plain_text_body() {
        let handler = Arc::new(YapilyCallbackHandler::new(
            Arc::new(make_store()),
            make_client(),
        ));
        let query = CallbackQuery {
            application_user_id: Some("<script>alert(1)</script>".into()),
            user_uuid: None,
            institution: None,
            error_source: None,
            error: None,
            error_description: None,
            consent_request_id: None,
        };

        let response =
            handle_callback(Extension(Arc::new(CallbackState { handler })), Query(query))
                .await
                .into_response();

        assert_eq!(response.status(), StatusCode::BAD_REQUEST);
        assert_eq!(
            plain_text_body(response).await,
            "The bank connection could not be completed."
        );
    }

    #[tokio::test]
    async fn test_a_bank_error_without_a_redirect_answers_its_code_only() {
        let response = outcome_response(&CallbackOutcome::Error {
            message: "Authorization failed: <script>".into(),
            bank_error: Some(ConsentErrorCode::UserCancelled),
        });

        assert_eq!(response.status(), StatusCode::BAD_REQUEST);
        assert_eq!(
            plain_text_body(response).await,
            "Authorization failed: USER_CANCELLED"
        );
    }

    #[test]
    fn resolve_outcome_error_when_no_redirect_url_and_bank_error() {
        let outcome = resolve_callback_outcome(Ok(CallbackResult {
            consent_id: String::new(),
            installation_id: String::new(),
            redirect_url: None,
            bank_error: Some(ConsentErrorCode::UserCancelled),
        }));

        match outcome {
            CallbackOutcome::Error {
                message,
                bank_error,
            } => {
                assert_eq!(bank_error, Some(ConsentErrorCode::UserCancelled));
                assert!(message.contains("USER_CANCELLED"), "got: {message}");
            }
            other => panic!("expected Error, got: {other:?}"),
        }
    }

    // ── classify_yapily_error: error-source/error → ConsentErrorCode ─────

    #[test]
    fn classify_yapily_error_maps_known_combos() {
        // Yapily docs: error-source ∈ {user, institution}, error ∈
        // {access_denied, invalid_grant, institution_server_error,
        //  configuration_error, uncategorized_error}.
        let cases = [
            (
                Some("user"),
                Some("access_denied"),
                ConsentErrorCode::UserCancelled,
            ),
            (
                Some("institution"),
                Some("invalid_grant"),
                ConsentErrorCode::BankRejected,
            ),
            (
                Some("institution"),
                Some("configuration_error"),
                ConsentErrorCode::BankRejected,
            ),
            (
                Some("institution"),
                Some("institution_server_error"),
                ConsentErrorCode::BankUnavailable,
            ),
            (
                Some("institution"),
                Some("uncategorized_error"),
                ConsentErrorCode::BankUnavailable,
            ),
            // Unrecognized error from a known source → fall back to
            // generic provider error rather than swallowing it as Unknown.
            (
                Some("institution"),
                Some("something_new"),
                ConsentErrorCode::ProviderError,
            ),
            // Missing or unknown source: nothing safe to assume.
            (None, None, ConsentErrorCode::Unknown),
            (Some("unexpected"), None, ConsentErrorCode::Unknown),
        ];
        for (source, error, expected) in cases {
            assert_eq!(
                classify_yapily_error(source, error),
                expected,
                "source={source:?} error={error:?}",
            );
        }
    }
}
