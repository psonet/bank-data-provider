//! HTTP callback handler for the Yapily consent redirect.
//!
//! After a user completes bank authorization, Yapily redirects them to the
//! callback URL with query parameters containing the consent token and user
//! information.
//!
//! Unlike standard OAuth2, Yapily provides the consent token directly in the
//! callback — no authorization code exchange is needed.

use std::sync::Arc;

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

use bdp_core::consent::{ConsentErrorCode, ConsentRecordState};
use bdp_core::integration::error::DomainError;
use bdp_core::integration::redirect::build_client_redirect;
use bdp_core::ConsentStore;

use crate::client::YapilyClient;
use crate::integration::{ConsentCallbackParams, YapilyProviderData};

/// Fallback consent lifetime used when Yapily reports no expiry at the
/// authorization transition; the force-refresh path reconciles the real value.
const DEFAULT_CONSENT_EXPIRATION_DAYS: i64 = 90;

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
    /// The consent access token.
    pub consent: Option<String>,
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
    /// The Yapily consent ID (available after authorization).
    #[serde(rename = "consentId")]
    pub consent_id: Option<String>,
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
}

impl<S> YapilyCallbackHandler<S>
where
    S: ConsentStore<YapilyProviderData>,
{
    pub fn new(store: Arc<S>, client: Arc<YapilyClient>) -> Self {
        Self { store, client }
    }

    /// Best-effort fetch of the consent's expiry from Yapily at authorization
    /// (mirrors Plaid reading `consent_expiration_time`). Returns `None` — and
    /// the caller falls back to a default window — when the Yapily consent id is
    /// absent/unparseable or the lookup fails, so a transient hiccup never blocks
    /// authorization; the force-refresh path reconciles the value regardless.
    async fn fetch_consent_expiry(&self, yapily_consent_id: Option<&str>) -> Option<DateTime<Utc>> {
        let consent_uuid = match yapily_consent_id?.parse::<uuid::Uuid>() {
            Ok(id) => id,
            Err(e) => {
                warn!(error = %e, "Cannot parse Yapily consent id; using default expiry");
                return None;
            }
        };
        match self.client.get_consent_by_id(&consent_uuid).await {
            Ok(details) => details.expires_at,
            Err(e) => {
                warn!(error = %e, "Yapily expiry lookup failed; using default expiry");
                None
            }
        }
    }

    /// Process a Yapily consent callback.
    ///
    /// Flow:
    /// 1. Check for authorization failure (`error_source`)
    /// 2. Validate required parameters
    /// 3. Find the pending consent by `application_user_id`
    /// 4. Update the consent with the token and mark as authorized
    /// 5. Return `CallbackResult` with `consent_id` and `redirect_url`
    pub async fn process_callback(
        &self,
        params: ConsentCallbackParams,
    ) -> Result<CallbackResult, DomainError> {
        info!(
            application_user_id = %params.application_user_id,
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
        // unknown reference has no consent to establish, so return an empty
        // result early (the HTTP layer renders it without a redirect).
        let Some(mut record) = self.store.get_by_provider_ref(provider_ref).await? else {
            return Ok(CallbackResult {
                consent_id: String::new(),
                installation_id: String::new(),
                redirect_url: None,
                bank_error: None,
            });
        };

        // Identity and the redirect target are immutable across the lifecycle;
        // capture them once and reuse on every return path below.
        let consent_id = record.consent_id.clone();
        let installation_id = record.installation_id.clone();
        let redirect_url = record.redirect_url.to_string();

        // 1. Bank-side authorization failure.
        if let Some(error_source) = params.error_source.as_deref() {
            warn!(
                %consent_id,
                error_source,
                error = params.error.as_deref().unwrap_or(""),
                "Bank authorization failed",
            );
            let code = classify_yapily_error(Some(error_source), params.error.as_deref());
            // Only a still-pending consent is flipped to Error.
            if matches!(record.state, ConsentRecordState::AwaitingAuthorization(_)) {
                // Keep the raw provider strings in error_detail for support /
                // debugging — only the normalized code reaches the client.
                let error_detail = format!(
                    "Yapily callback error: source={}, error={}",
                    error_source,
                    params.error.as_deref().unwrap_or("<unset>"),
                );
                record.set_error(Utc::now(), code, error_detail);
                self.store.update(record).await?;
            }
            return Ok(CallbackResult {
                consent_id,
                installation_id,
                redirect_url: Some(redirect_url),
                bank_error: Some(code),
            });
        }

        // 2. Validate the success-path parameters.
        if params.consent_token.is_empty() {
            return Err(DomainError::InvalidRequest {
                message: "Missing required callback parameter: consent".into(),
            });
        }

        // 3. Dispatch on the consent's current state:
        //    - Authorized: duplicate callback / page refresh — re-emit the redirect.
        //    - AwaitingAuthorization: the expected case — finalize below.
        //    - anything else: reject.
        match &record.state {
            ConsentRecordState::Authorized(_) => {
                info!(%consent_id, "Consent already authorized — returning existing redirect");
                return Ok(CallbackResult {
                    consent_id,
                    installation_id,
                    redirect_url: Some(redirect_url),
                    bank_error: None,
                });
            }
            ConsentRecordState::AwaitingAuthorization(_) => {}
            _ => {
                return Err(DomainError::InvalidConsentStatus {
                    consent_id,
                    status: bdp_core::consent::ConsentStatus::Pending,
                });
            }
        }

        // 4. Store the consent token / Yapily consent id and mark authorized.
        record.provider_data.consent_token = Some(params.consent_token);
        if let Some(ref yapily_consent_id) = params.consent_id {
            record.provider_data.yapily_consent_id = Some(yapily_consent_id.clone());
        }
        // Fetch the real expiry from Yapily (mirrors Plaid). Falls back to a
        // default window if the lookup is unavailable; force-refresh reconciles.
        let now = Utc::now();
        let expires_at = self
            .fetch_consent_expiry(params.consent_id.as_deref())
            .await
            .unwrap_or_else(|| now + chrono::Duration::days(DEFAULT_CONSENT_EXPIRATION_DAYS));

        record.provider_data.last_confirmed_at = Some(now);
        record.set_authorized(now, expires_at);
        self.store.update(record).await?;

        info!(
            %consent_id,
            application_user_id = %params.application_user_id,
            yapily_consent_id = ?params.consent_id,
            "Consent authorized via callback",
        );

        Ok(CallbackResult {
            consent_id,
            installation_id,
            redirect_url: Some(redirect_url),
            bank_error: None,
        })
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

    Router::new()
        .route("/callback", get(handle_callback::<S>))
        .layer(Extension(state))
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
        consent_token: query.consent.unwrap_or_default(),
        application_user_id: query.application_user_id.unwrap_or_default(),
        user_uuid: query.user_uuid,
        institution: query.institution,
        error_source: query.error_source,
        error: query.error,
        error_description: query.error_description,
        consent_id: query.consent_id,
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
            warn!(%message, ?bank_error, "Callback resulted in error");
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
    /// miss, short-circuit on an already-Authorized consent, or carry a non-UUID
    /// consent id that fails to parse before any request is made.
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

    /// Build a successful callback params with a consent token.
    fn make_success_params(application_user_id: &str) -> ConsentCallbackParams {
        ConsentCallbackParams {
            consent_token: "consent-token-abc".to_string(),
            application_user_id: application_user_id.to_string(),
            user_uuid: Some("user-uuid-1".to_string()),
            institution: Some("modelo-sandbox".to_string()),
            error_source: None,
            error: None,
            error_description: None,
            consent_id: Some("yapily-consent-id-1".to_string()),
            consent_request_id: Some("req-1".to_string()),
        }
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
        let store = Arc::new(make_store());
        let record = make_pending_record("consent-1", "app-user-1");
        save_with_ref(&*store, record).await;

        let handler = YapilyCallbackHandler::new(store.clone(), make_client());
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
            Some("consent-token-abc"),
        );
        assert_eq!(
            updated.provider_data.yapily_consent_id.as_deref(),
            Some("yapily-consent-id-1"),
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
        let store = Arc::new(make_store());
        let record = make_pending_record("consent-err", "app-user-err");
        save_with_ref(&*store, record).await;

        let handler = YapilyCallbackHandler::new(store.clone(), make_client());
        let params = ConsentCallbackParams {
            consent_token: String::new(),
            application_user_id: "app-user-err".to_string(),
            user_uuid: None,
            institution: None,
            error_source: Some("user".to_string()),
            error: Some("access_denied".to_string()),
            error_description: None,
            consent_id: None,
            consent_request_id: Some("req-1".to_string()),
        };

        let result = handler.process_callback(params).await.unwrap();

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
    /// a consent; we return an empty result (not an error) so the HTTP layer
    /// renders it without a redirect.
    #[tokio::test]
    async fn test_missing_consent_returns_empty_result() {
        let store = Arc::new(make_store());

        let handler = YapilyCallbackHandler::new(store, make_client());
        let params = make_success_params("nonexistent-user");
        let result = handler.process_callback(params).await.unwrap();

        assert_eq!(result.consent_id, "");
        assert_eq!(result.installation_id, "");
        assert_eq!(result.redirect_url, None);
        assert!(result.bank_error.is_none());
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
        let yapily_consent_id = "11111111-1111-4111-8111-111111111111";
        let expiry = "2030-01-02T03:04:05Z";
        Mock::given(method("GET"))
            .and(path(format!("/consents/{yapily_consent_id}")))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "meta": { "tracingId": "test-trace" },
                "data": { "id": yapily_consent_id, "status": "AUTHORIZED", "expiresAt": expiry },
            })))
            .mount(&server)
            .await;

        let store = Arc::new(make_store());
        save_with_ref(&*store, make_pending_record("consent-exp", "app-user-exp")).await;

        let client = Arc::new(YapilyClient::new_with_base_url(&server.uri(), "k", "s"));
        let handler = YapilyCallbackHandler::new(store.clone(), client);

        let mut params = make_success_params("app-user-exp");
        params.consent_id = Some(yapily_consent_id.to_string());
        handler.process_callback(params).await.unwrap();

        let updated: ConsentRecord<YapilyProviderData> =
            store.get_by_id("consent-exp").await.unwrap().unwrap();
        assert_eq!(updated.status(), ConsentRecordStatus::Authorized);
        let expected = expiry.parse::<DateTime<Utc>>().unwrap();
        assert_eq!(updated.expires_at(), Some(expected));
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
            consent: Some("<script>alert(1)</script>".into()),
            application_user_id: None,
            user_uuid: None,
            institution: None,
            error_source: None,
            error: None,
            error_description: None,
            consent_id: None,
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
