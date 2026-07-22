//! HTML consent page and authorization handler for the mock bank provider.
//!
//! Serves a simple HTML page where the user clicks "Authorize" to complete
//! the consent flow. Displays the PSO Network logo and bank name.
//!
//! Three HTTP routes:
//! - `GET /consent?consent_id={id}&bank={institution_id}` — displays the consent page
//! - `GET /consent/authorize?consent_id={id}` — generates a consent token,
//!   updates the consent record, and redirects to the redirect_url with
//!   `success=true`
//! - `GET /consent/cancel?consent_id={id}` — mirrors `/authorize` for the
//!   failure path; marks the consent as Error and redirects with
//!   `success=false&errorMessage=user_cancelled` so the closing-page UX
//!   can be exercised in local dev

use std::sync::Arc;

use chrono::{Duration, Utc};
use serde::Deserialize;
use tracing::{info, warn};
use volo_http::http::StatusCode;
use volo_http::response::Response;
use volo_http::server::extract::Query;
use volo_http::server::route::{get, Router};
use volo_http::server::{IntoResponse, Redirect};
use volo_http::utils::Extension;

use bdp_core::consent::{ConsentErrorCode, ConsentRecordState};
use bdp_core::integration::redirect::build_client_redirect;
use bdp_core::ConsentStore;

use crate::config::{ConsentConfig, DataGenerationConfig};
use crate::consent_url;
use crate::data_lifecycle;
use crate::data_store::MockBankDataStore;
use crate::MockProviderData;

// ── Shared state ───────────────────────────────────────────────────────

/// Shared state for the consent page HTTP handler.
pub struct ConsentPageState<S> {
    pub store: Arc<S>,
    pub data_store: Arc<MockBankDataStore>,
    pub generation_config: DataGenerationConfig,
    pub consent_config: ConsentConfig,
    pub bank_name: String,
    pub consent_public_url: String,
    pub url_signing_key: [u8; 32],
}

// ── Query parameters ───────────────────────────────────────────────────

/// Query parameters for the consent page.
#[derive(Debug, Deserialize)]
pub struct ConsentPageQuery {
    pub consent_id: String,
    #[serde(default)]
    pub bank: String,
    #[serde(default)]
    pub sig: String,
}

/// Query parameters for the authorize endpoint.
#[derive(Debug, Deserialize)]
pub struct AuthorizeQuery {
    pub consent_id: String,
    #[serde(default)]
    pub sig: String,
}

// ── Router ─────────────────────────────────────────────────────────────

/// Creates a volo-http `Router` for the consent page endpoints.
pub fn consent_page_router<S>(state: Arc<ConsentPageState<S>>) -> Router
where
    S: ConsentStore<MockProviderData> + 'static,
{
    Router::new()
        .route("/consent", get(handle_consent_page::<S>))
        .route("/consent/authorize", get(handle_authorize::<S>))
        .route("/consent/cancel", get(handle_cancel::<S>))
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
    S: ConsentStore<MockProviderData> + 'static,
{
    let consent_id = &query.consent_id;
    let bank = &query.bank;

    // Verify URL signature to prevent tampering
    if !consent_url::verify(
        &state.url_signing_key,
        "consent",
        &[consent_id, bank],
        &query.sig,
    ) {
        warn!(consent_id, "Invalid consent page URL signature");
        return Response::builder()
            .status(StatusCode::FORBIDDEN)
            .header("content-type", "text/plain")
            .body("Invalid or missing URL signature".to_string())
            .unwrap();
    }

    let bank_name = if bank.is_empty() {
        &state.bank_name
    } else {
        bank
    };

    // Sign the authorize URL with its own scope. The cancel route reuses
    // the same signature scope since both buttons live on the same page.
    let authorize_sig = consent_url::sign(&state.url_signing_key, "authorize", &[consent_id]);
    let authorize_url = format!(
        "{}/consent/authorize?consent_id={}&sig={}",
        state.consent_public_url, consent_id, authorize_sig
    );
    let cancel_url = format!(
        "{}/consent/cancel?consent_id={}&sig={}",
        state.consent_public_url, consent_id, authorize_sig
    );

    // HTML-escape all user-controlled values before template substitution
    let html = CONSENT_PAGE_TEMPLATE
        .replace("{bank_name}", &consent_url::html_escape(bank_name))
        .replace("{authorize_url}", &consent_url::html_escape(&authorize_url))
        .replace("{cancel_url}", &consent_url::html_escape(&cancel_url))
        .replace("{consent_id}", &consent_url::html_escape(consent_id));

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
///
/// Handles both initial authorization and re-authorization (recovery).
/// On re-authorization, the consent token is reused and the expiration
/// is extended by `consent_duration_days`.
async fn handle_authorize<S>(
    Extension(state): Extension<Arc<ConsentPageState<S>>>,
    Query(query): Query<AuthorizeQuery>,
) -> impl IntoResponse
where
    S: ConsentStore<MockProviderData> + 'static,
{
    let consent_id = &query.consent_id;

    // Verify URL signature to prevent tampering
    if !consent_url::verify(
        &state.url_signing_key,
        "authorize",
        &[consent_id],
        &query.sig,
    ) {
        warn!(consent_id, "Invalid authorize URL signature");
        return (
            StatusCode::FORBIDDEN,
            "Invalid or missing URL signature".to_string(),
        )
            .into_response();
    }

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

    // Mirror Yapily's callback handler semantics
    // (`bdp-yapily/src/consent_callback_handler.rs`):
    //   - matching second click (re-Authorize after Authorize): re-emit the
    //     existing success redirect — see Yapily's `if record.status ==
    //     Authorized { return Ok(...) }` guard for duplicate callbacks.
    //   - contradicting second click (Authorize after Cancel/Error/etc.):
    //     reject with 4xx — Yapily returns `InvalidConsentStatus` which the
    //     HTTP layer maps to an error response rather than a redirect.
    let redirect_url = match &record.state {
        ConsentRecordState::AwaitingAuthorization(_) => record.redirect_url.to_string(),
        ConsentRecordState::Authorized(_) => {
            // Duplicate authorize (second click / page refresh): re-emit the
            // existing success redirect instead of re-running authorization.
            info!(
                consent_id,
                "Mock consent already authorized — re-emitting redirect"
            );
            let url = match build_client_redirect(
                record.redirect_url.as_str(),
                consent_id,
                &record.installation_id,
                true,
                None,
            ) {
                Ok(url) => url,
                Err(e) => {
                    warn!(consent_id, error = %e, "Failed to build client redirect");
                    return (StatusCode::INTERNAL_SERVER_ERROR, format!("Error: {}", e))
                        .into_response();
                }
            };
            return Redirect::found(&url).into_response();
        }
        other => {
            warn!(consent_id, status = ?other.status(), "Mock authorize hit with unexpected status");
            return (
                StatusCode::BAD_REQUEST,
                format!("Consent {} is not awaiting authorization", consent_id),
            )
                .into_response();
        }
    };

    let now = Utc::now();
    let expires_at = now + Duration::days(state.consent_config.consent_duration_days as i64);

    // Determine if this is initial auth or re-auth (recovery)
    let is_reauth = record.provider_data.consent_token.is_some();
    let consent_token = if is_reauth {
        // Re-authorization: keep existing token
        record.provider_data.consent_token.clone().unwrap()
    } else {
        // Initial authorization: generate new token
        uuid::Uuid::new_v4().to_string()
    };

    // Update the consent record
    let mut updated = record.clone();
    updated.provider_data.consent_token = Some(consent_token.clone());
    updated.provider_data.consent_id = Some(consent_id.to_string());
    updated.set_authorized(now, expires_at);

    if let Err(e) = state.store.update(updated).await {
        warn!(consent_id, error = %e, "Failed to update consent record");
        return (
            StatusCode::INTERNAL_SERVER_ERROR,
            format!("Error updating consent: {}", e),
        )
            .into_response();
    }

    // Parse consent_id as UUID for data store operations
    let consent_uuid = match uuid::Uuid::parse_str(consent_id) {
        Ok(u) => u,
        Err(e) => {
            warn!(consent_id, error = %e, "Invalid consent_id UUID");
            return (
                StatusCode::BAD_REQUEST,
                format!("Invalid consent_id: {}", e),
            )
                .into_response();
        }
    };

    // Save consent state (expiration) in bank data store
    let ds = Arc::clone(&state.data_store);
    let ds2 = Arc::clone(&state.data_store);
    let cfg = state.generation_config.clone();

    if let Err(e) = ds
        .save_consent_state(consent_uuid, &consent_token, Some(expires_at))
        .await
    {
        warn!(consent_id, error = %e, "Failed to save consent state");
    }

    if is_reauth {
        info!(
            consent_id,
            consent_token = %consent_token,
            %expires_at,
            "Mock bank consent re-authorized (recovery), expiration extended",
        );
    } else {
        info!(
            consent_id,
            consent_token = %consent_token,
            %expires_at,
            "Mock bank consent authorized",
        );

        // Spawn initial data generation only on first authorization
        tokio::spawn(async move {
            if let Err(e) = data_lifecycle::generate_initial_data(&ds2, consent_uuid, &cfg).await {
                warn!(consent_id = %consent_uuid, error = %e, "Failed to generate initial bank data");
            }
        });
    }

    // Redirect to the redirect_url with the post-authorization contract
    // (consentId, installationId, success, errorMessage).
    let url = match build_client_redirect(
        &redirect_url,
        consent_id,
        &record.installation_id,
        true,
        None,
    ) {
        Ok(url) => url,
        Err(e) => {
            warn!(consent_id, error = %e, "Failed to build client redirect");
            return (StatusCode::INTERNAL_SERVER_ERROR, format!("Error: {}", e)).into_response();
        }
    };

    Redirect::found(&url).into_response()
}

// ── Cancel handler ─────────────────────────────────────────────────────

/// Mirror of `handle_authorize` for the failure path. Marks the consent as
/// Error and redirects with `success=false`. Used in local development to
/// exercise the client's error UX without needing a real bank.
async fn handle_cancel<S>(
    Extension(state): Extension<Arc<ConsentPageState<S>>>,
    Query(query): Query<AuthorizeQuery>,
) -> impl IntoResponse
where
    S: ConsentStore<MockProviderData> + 'static,
{
    let consent_id = &query.consent_id;

    // Cancel reuses the "authorize" signature scope: the user clicked a
    // sibling button on the same consent page, so the URLs are signed
    // together. This keeps the page template simple.
    if !consent_url::verify(
        &state.url_signing_key,
        "authorize",
        &[consent_id],
        &query.sig,
    ) {
        warn!(consent_id, "Invalid cancel URL signature");
        return (
            StatusCode::FORBIDDEN,
            "Invalid or missing URL signature".to_string(),
        )
            .into_response();
    }

    let record = match state.store.get_by_id(consent_id).await {
        Ok(Some(record)) => record,
        Ok(None) => {
            warn!(consent_id, "Consent not found for cancellation");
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

    // Mirror Yapily's callback handler semantics on the error/cancel leg
    // (`bdp-yapily/src/consent_callback_handler.rs`, the
    // `if let Some(ref error_source) = params.error_source { ... }` branch):
    //   - on `AwaitingAuthorization`: flip the record to Error so the
    //     backend state matches what we tell the client.
    //   - on any other state (`Authorized`, `Error`, `Revoked`, …): honor
    //     the user's current click in the client redirect (`success=false,
    //     errorMessage=user_cancelled`) but leave the record untouched —
    //     same as Yapily's `if rec.status == AwaitingAuthorization` guard
    //     on the error path. This means a Cancel after Authorize tells the
    //     client `success=false` while the record stays `Authorized`; that
    //     leak is a pre-existing class of bug in the Yapily handler too,
    //     tracked as a follow-up rather than fixed here.
    // The redirect target is a top-level field, available regardless of state.
    let redirect_url = record.redirect_url.to_string();
    // Only a still-pending consent is flipped to Error; for any other state we
    // honor the click in the redirect but leave the record untouched.
    if matches!(record.state, ConsentRecordState::AwaitingAuthorization(_)) {
        let mut updated = record.clone();
        updated.set_error(
            Utc::now(),
            ConsentErrorCode::UserCancelled,
            "user_cancelled".to_string(),
        );
        // Propagate store failures as HTTP 500 — matches Plaid
        // (`consent_callback_handler.rs` happy path) and Yapily (both happy and
        // error paths) which `?`-propagate update errors. Leaving the record in
        // `AwaitingAuthorization` while telling the client `user_cancelled`
        // would be a silent inconsistency.
        if let Err(e) = state.store.update(updated).await {
            warn!(consent_id, error = %e, "Failed to mark consent as cancelled");
            return (
                StatusCode::INTERNAL_SERVER_ERROR,
                format!("Error updating consent: {}", e),
            )
                .into_response();
        }
    } else {
        info!(consent_id, status = ?record.status(), "Mock cancel hit with non-pending status — honoring click in redirect, leaving record untouched");
    }

    info!(consent_id, "Mock bank consent cancelled");
    let url = match build_client_redirect(
        &redirect_url,
        consent_id,
        &record.installation_id,
        false,
        Some(ConsentErrorCode::UserCancelled.as_redirect_str()),
    ) {
        Ok(url) => url,
        Err(e) => {
            warn!(consent_id, error = %e, "Failed to build client redirect");
            return (StatusCode::INTERNAL_SERVER_ERROR, format!("Error: {}", e)).into_response();
        }
    };
    Redirect::found(&url).into_response()
}
