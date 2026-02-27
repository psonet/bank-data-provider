//! HTML consent page and authorization handler for the fake bank provider.
//!
//! Serves a simple HTML page where the user clicks "Authorize" to complete
//! the consent flow. Displays the PSO Network logo and bank name.
//!
//! Two HTTP routes:
//! - `GET /consent?consent_id={id}&bank={bank_id}` — displays the consent page
//! - `GET /consent/authorize?consent_id={id}` — generates a consent token,
//!   updates the consent record, and redirects to the redirect_url

use std::sync::Arc;

use chrono::Utc;
use serde::Deserialize;
use tracing::{info, warn};
use volo_http::http::StatusCode;
use volo_http::response::Response;
use volo_http::server::extract::Query;
use volo_http::server::route::{get, Router};
use volo_http::server::{IntoResponse, Redirect};
use volo_http::utils::Extension;

use bdp_core::consent::ConsentRecordStatus;
use bdp_core::ConsentStore;

use crate::FakeProviderData;

// ── Shared state ───────────────────────────────────────────────────────

/// Shared state for the consent page HTTP handler.
pub struct ConsentPageState<S> {
    pub store: Arc<S>,
    pub bank_name: String,
    pub consent_listen_address: String,
}

// ── Query parameters ───────────────────────────────────────────────────

/// Query parameters for the consent page.
#[derive(Debug, Deserialize)]
pub struct ConsentPageQuery {
    pub consent_id: String,
    #[serde(default)]
    pub bank: String,
}

/// Query parameters for the authorize endpoint.
#[derive(Debug, Deserialize)]
pub struct AuthorizeQuery {
    pub consent_id: String,
}

// ── Router ─────────────────────────────────────────────────────────────

/// Creates a volo-http `Router` for the consent page endpoints.
pub fn consent_page_router<S>(state: Arc<ConsentPageState<S>>) -> Router
where
    S: ConsentStore<FakeProviderData> + 'static,
{
    Router::new()
        .route("/consent", get(handle_consent_page::<S>))
        .route("/consent/authorize", get(handle_authorize::<S>))
        .layer(Extension(state))
}

// ── Consent page handler ───────────────────────────────────────────────

/// HTML template loaded from `resources/consent/consent_authorization.html`.
///
/// Uses `{bank_name}`, `{authorize_url}`, and `{consent_id}` placeholders
/// that are replaced at runtime.
const CONSENT_PAGE_TEMPLATE: &str = include_str!("../resources/consent/consent_authorization.html");

/// Renders the HTML consent page with PSO Network branding.
async fn handle_consent_page<S>(
    Extension(state): Extension<Arc<ConsentPageState<S>>>,
    Query(query): Query<ConsentPageQuery>,
) -> impl IntoResponse
where
    S: ConsentStore<FakeProviderData> + 'static,
{
    let consent_id = &query.consent_id;
    let bank_name = if query.bank.is_empty() {
        &state.bank_name
    } else {
        &query.bank
    };

    let authorize_url = format!(
        "http://{}/consent/authorize?consent_id={}",
        state.consent_listen_address, consent_id
    );

    let html = CONSENT_PAGE_TEMPLATE
        .replace("{bank_name}", bank_name)
        .replace("{authorize_url}", &authorize_url)
        .replace("{consent_id}", consent_id);

    Response::builder()
        .status(StatusCode::OK)
        .header("content-type", "text/html; charset=utf-8")
        .body(html)
        .unwrap_or_else(|_| {
            Response::builder()
                .status(StatusCode::INTERNAL_SERVER_ERROR)
                .body("Internal error".to_string())
                .unwrap()
        })
}

// ── Authorization handler ──────────────────────────────────────────────

/// Processes the authorization: generates a consent token, updates the
/// consent record, and redirects to the caller's redirect_url.
async fn handle_authorize<S>(
    Extension(state): Extension<Arc<ConsentPageState<S>>>,
    Query(query): Query<AuthorizeQuery>,
) -> impl IntoResponse
where
    S: ConsentStore<FakeProviderData> + 'static,
{
    let consent_id = &query.consent_id;

    // Look up the consent record
    let record = match state.store.get_by_id(consent_id).await {
        Ok(Some(record)) => record,
        Ok(None) => {
            warn!(consent_id, "Consent not found for authorization");
            return (
                StatusCode::NOT_FOUND,
                format!("Consent {} not found", consent_id),
            )
                .into_response();
        }
        Err(e) => {
            warn!(consent_id, error = %e, "Failed to look up consent");
            return (StatusCode::INTERNAL_SERVER_ERROR, format!("Error: {}", e)).into_response();
        }
    };

    if record.status != ConsentRecordStatus::AwaitingAuthorization {
        warn!(consent_id, status = ?record.status, "Consent not in awaiting state");
        return (
            StatusCode::BAD_REQUEST,
            format!("Consent {} is not awaiting authorization", consent_id),
        )
            .into_response();
    }

    // Generate a deterministic consent token
    let consent_token = uuid::Uuid::new_v4().to_string();

    // Update the consent record
    let mut updated = record.clone();
    updated.provider_data.consent_token = Some(consent_token.clone());
    updated.status = ConsentRecordStatus::Authorized;
    updated.updated_at = Utc::now();

    if let Err(e) = state.store.update(updated).await {
        warn!(consent_id, error = %e, "Failed to update consent record");
        return (
            StatusCode::INTERNAL_SERVER_ERROR,
            format!("Error updating consent: {}", e),
        )
            .into_response();
    }

    info!(
        consent_id,
        consent_token = %consent_token,
        "Fake bank consent authorized",
    );

    // Redirect to the redirect_url with status
    let redirect_url = &record.redirect_url;
    let separator = if redirect_url.contains('?') { "&" } else { "?" };
    let url = format!(
        "{}{}consent_id={}&status=authorized",
        redirect_url, separator, consent_id
    );

    Redirect::found(&url).into_response()
}
