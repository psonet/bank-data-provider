//! HTTP callback handler for the Yapily consent redirect.
//!
//! After a user completes bank authorization, Yapily redirects them to the
//! callback URL with query parameters containing the consent token and user
//! information.
//!
//! Unlike standard OAuth2, Yapily provides the consent token directly in the
//! callback — no authorization code exchange is needed.

use std::sync::Arc;

use chrono::Utc;
use serde::Deserialize;
use tracing::{info, warn};
use volo_http::http::StatusCode;
use volo_http::server::extract::Query;
use volo_http::server::route::{get, Router};
use volo_http::server::{IntoResponse, Redirect};
use volo_http::utils::Extension;

use bdp_core::consent::ConsentRecordStatus;
use bdp_core::integration::error::DomainError;
use bdp_core::ConsentStore;

use crate::integration::{ConsentCallbackParams, YapilyProviderData};

// ── Callback result types ──────────────────────────────────────────────────

/// Result of successfully processing a provider callback.
#[derive(Debug, Clone)]
pub struct CallbackResult {
    /// The internal consent ID that was established.
    pub consent_id: String,
    /// Redirect URL to send the user back to (if available).
    pub redirect_url: Option<String>,
    /// If the bank signalled an error during authorization.
    pub bank_error: Option<String>,
}

/// Outcome from callback processing, for the HTTP layer.
///
/// The HTTP handler maps this to the appropriate HTTP response
/// (302 redirect, 200 OK, or 400 error).
#[derive(Debug)]
pub enum CallbackOutcome {
    /// Consent established — redirect the user to this URL.
    Redirect { url: String },
    /// Consent established but no redirect URL available.
    Success { consent_id: String },
    /// Callback processing failed.
    Error {
        message: String,
        is_bank_error: bool,
    },
}

/// Convert a callback handler result into an HTTP-layer outcome.
fn resolve_callback_outcome(result: Result<CallbackResult, DomainError>) -> CallbackOutcome {
    match result {
        Ok(callback_result) => {
            if let Some(bank_error) = callback_result.bank_error {
                CallbackOutcome::Error {
                    message: format!("Authorization failed: {}", bank_error),
                    is_bank_error: true,
                }
            } else if let Some(redirect_url) = callback_result.redirect_url {
                let separator = if redirect_url.contains('?') { "&" } else { "?" };
                let url = format!(
                    "{}{}consent_id={}&status=authorized",
                    redirect_url, separator, callback_result.consent_id
                );
                CallbackOutcome::Redirect { url }
            } else {
                CallbackOutcome::Success {
                    consent_id: callback_result.consent_id,
                }
            }
        }
        Err(e) => CallbackOutcome::Error {
            message: format!("Consent establishment failed: {}", e),
            is_bank_error: false,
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
    #[serde(rename = "error-source")]
    pub error_source: Option<String>,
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
/// RocksDB backends.
///
/// Has access to the consent store directly (not through the orchestration
/// layer) because callback processing needs Yapily-specific queries
/// (`find_by` with `application_user_id`).
pub struct YapilyCallbackHandler<S> {
    store: Arc<S>,
}

impl<S> YapilyCallbackHandler<S>
where
    S: ConsentStore<YapilyProviderData>,
{
    pub fn new(store: Arc<S>) -> Self {
        Self { store }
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
            has_error = params.error_source.is_some(),
            "Processing consent callback",
        );

        // 1. Check for authorization failure
        if let Some(ref error_source) = params.error_source {
            warn!(
                application_user_id = %params.application_user_id,
                error_source,
                "Bank authorization failed",
            );
            // Try to find the consent and mark it as error
            let app_user_id = params.application_user_id.clone();
            if let Some(mut record) = self
                .store
                .find_by(|r| {
                    r.provider_data.application_user_id == app_user_id
                        && r.status == ConsentRecordStatus::AwaitingAuthorization
                })
                .await?
            {
                record.status = ConsentRecordStatus::Error;
                record.error_detail = Some(format!("Authorization failed: {}", error_source));
                record.updated_at = Utc::now();
                self.store.update(record).await?;
            }

            return Ok(CallbackResult {
                consent_id: String::new(),
                redirect_url: None,
                bank_error: Some(error_source.clone()),
            });
        }

        // 2. Validate required parameters
        if params.consent_token.is_empty() {
            return Err(DomainError::InvalidRequest {
                message: "Missing required callback parameter: consent".into(),
            });
        }
        if params.application_user_id.is_empty() {
            return Err(DomainError::InvalidRequest {
                message: "Missing required callback parameter: application-user-id".into(),
            });
        }

        // 3. Find the consent awaiting authorization
        let app_user_id = params.application_user_id.clone();
        let mut record = self
            .store
            .find_by(|r| {
                r.provider_data.application_user_id == app_user_id
                    && r.status == ConsentRecordStatus::AwaitingAuthorization
            })
            .await?
            .ok_or_else(|| DomainError::ConsentNotFound {
                consent_id: format!("application-user-id:{}", params.application_user_id),
            })?;

        // 4. Verify consent is in the correct state
        if record.status != ConsentRecordStatus::AwaitingAuthorization {
            return Err(DomainError::InvalidConsentStatus {
                consent_id: record.consent_id.clone(),
                status: bdp_core::consent::ConsentStatus::Pending,
            });
        }

        // 5. Update with consent token, consent IDs, and mark as authorized
        let consent_id = record.consent_id.clone();
        let redirect_url = Some(record.redirect_url.clone());
        record.provider_data.consent_token = Some(params.consent_token);
        if let Some(ref yapily_consent_id) = params.consent_id {
            record.provider_data.yapily_consent_id = Some(yapily_consent_id.clone());
        }
        record.status = ConsentRecordStatus::Authorized;
        record.updated_at = Utc::now();
        self.store.update(record).await?;

        info!(
            %consent_id,
            application_user_id = %params.application_user_id,
            yapily_consent_id = ?params.consent_id,
            "Consent authorized via callback",
        );

        Ok(CallbackResult {
            consent_id,
            redirect_url,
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
/// - **302 Found** redirect to the `redirect_url` on success
/// - **400 Bad Request** if establishment fails
/// - **200 OK** with a text body if consent is established but no redirect URL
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
        consent_id: query.consent_id,
        consent_request_id: query.consent_request_id,
    };

    let result = state.handler.process_callback(params).await;
    let outcome = resolve_callback_outcome(result);

    match outcome {
        CallbackOutcome::Redirect { ref url } => {
            info!("Callback completed, redirecting user");
            Redirect::found(url).into_response()
        }
        CallbackOutcome::Success { ref consent_id } => {
            info!(%consent_id, "Callback completed, no redirect URL");
            (
                StatusCode::OK,
                format!("Consent {} established successfully.", consent_id),
            )
                .into_response()
        }
        CallbackOutcome::Error {
            ref message,
            is_bank_error,
        } => {
            warn!(%message, is_bank_error, "Callback resulted in error");
            (StatusCode::BAD_REQUEST, message.clone()).into_response()
        }
    }
}
