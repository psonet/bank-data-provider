//! HTML consent page and authorization handler for the mock bank provider.
//!
//! Serves a simple HTML page where the user clicks "Authorize" to complete
//! the consent flow. Displays the PSO Network logo and bank name.
//!
//! Three HTTP routes, each carrying a signed `expires` time and `sig`:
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
use volo_http::http::header::{CONTENT_TYPE, X_CONTENT_TYPE_OPTIONS};
use volo_http::http::StatusCode;
use volo_http::response::Response;
use volo_http::server::extract::Query;
use volo_http::server::route::{get, Router};
use volo_http::server::{IntoResponse, Redirect};
use volo_http::utils::Extension;

use bdp_core::consent::{ConsentErrorCode, ConsentRecord, ConsentRecordState};
use bdp_core::integration::redirect::build_client_redirect;
use bdp_core::ConsentStore;
use bdp_metrics::http_limits::{with_request_limits, CALLBACK_BODY_LIMIT};

use crate::config::{ConsentConfig, DataGenerationConfig};
use crate::consent_url::{self, UrlStatus};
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
    /// Derived from the enclave key under
    /// [`consent_url::URL_SIGNING_KEY_LABEL`].
    pub url_signing_key: [u8; 32],
}

impl<S> ConsentPageState<S> {
    fn verify_url(&self, scope: &str, params: &[&str], expires: i64, sig: &str) -> UrlStatus {
        consent_url::verify_url(
            &self.url_signing_key,
            scope,
            params,
            expires,
            sig,
            Utc::now(),
        )
    }
}

impl<S> ConsentPageState<S>
where
    S: ConsentStore<MockProviderData>,
{
    /// Answer an expired authorize/cancel link: back to the client with
    /// `URL_EXPIRED` when the consent is known, refused otherwise.
    async fn expired_link(&self, consent_id: &str) -> Response {
        let record = match self.store.get_by_id(consent_id).await {
            Ok(Some(record)) => record,
            Ok(None) => return forbidden(),
            Err(e) => {
                warn!(consent_id, error = %e, "Failed to look up consent");
                return plain_text(StatusCode::INTERNAL_SERVER_ERROR, INTERNAL_ERROR);
            }
        };
        match build_client_redirect(
            record.redirect_url.as_str(),
            consent_id,
            &record.installation_id,
            false,
            Some(ConsentErrorCode::UrlExpired.as_redirect_str()),
        ) {
            Ok(url) => Redirect::found(&url).into_response(),
            Err(e) => {
                warn!(consent_id, error = %e, "Failed to build client redirect");
                plain_text(StatusCode::INTERNAL_SERVER_ERROR, INTERNAL_ERROR)
            }
        }
    }
}

fn forbidden() -> Response {
    plain_text(
        StatusCode::FORBIDDEN,
        "Invalid, expired or missing URL signature",
    )
}

// ── Query parameters ───────────────────────────────────────────────────

/// Query parameters for the consent page.
#[derive(Debug, Deserialize)]
pub struct ConsentPageQuery {
    pub consent_id: String,
    #[serde(default)]
    pub bank: String,
    #[serde(default)]
    pub expires: i64,
    #[serde(default)]
    pub sig: String,
}

/// Query parameters for the authorize endpoint.
#[derive(Debug, Deserialize)]
pub struct AuthorizeQuery {
    pub consent_id: String,
    #[serde(default)]
    pub expires: i64,
    #[serde(default)]
    pub sig: String,
}

// ── Router ─────────────────────────────────────────────────────────────

/// Creates a volo-http `Router` for the consent page endpoints.
pub fn consent_page_router<S>(state: Arc<ConsentPageState<S>>) -> Router
where
    S: ConsentStore<MockProviderData> + 'static,
{
    let router = Router::new()
        .route("/consent", get(handle_consent_page::<S>))
        .route("/consent/authorize", get(handle_authorize::<S>))
        .route("/consent/cancel", get(handle_cancel::<S>))
        .layer(Extension(state));
    with_request_limits(router, CALLBACK_BODY_LIMIT)
}

// ── Responses ──────────────────────────────────────────────────────────

/// Shown to the browser for every internal failure; the cause goes to the log.
const INTERNAL_ERROR: &str = "Internal error";

/// A fixed plain-text response the browser must not sniff into another type.
fn plain_text(status: StatusCode, body: &'static str) -> Response {
    Response::builder()
        .status(status)
        .header(CONTENT_TYPE, "text/plain; charset=utf-8")
        .header(X_CONTENT_TYPE_OPTIONS, "nosniff")
        .body(body.into())
        .expect("static headers are valid")
}

/// The success redirect back to the client of an authorized consent.
fn authorized_redirect(consent_id: &str, record: &ConsentRecord<MockProviderData>) -> Response {
    match build_client_redirect(
        record.redirect_url.as_str(),
        consent_id,
        &record.installation_id,
        true,
        None,
    ) {
        Ok(url) => Redirect::found(&url).into_response(),
        Err(e) => {
            warn!(consent_id, error = %e, "Failed to build client redirect");
            plain_text(StatusCode::INTERNAL_SERVER_ERROR, INTERNAL_ERROR)
        }
    }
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

    // Verify URL signature and lifetime to prevent tampering and replay
    if state.verify_url("consent", &[consent_id, bank], query.expires, &query.sig)
        != UrlStatus::Valid
    {
        warn!(consent_id, "Invalid or expired consent page URL");
        return plain_text(
            StatusCode::FORBIDDEN,
            "Invalid, expired or missing URL signature",
        );
    }

    let bank_name = if bank.is_empty() {
        &state.bank_name
    } else {
        bank
    };

    // Both buttons share one signature and get a full window from now; the
    // page URL's remaining life could be seconds.
    let expires = (Utc::now()
        + Duration::minutes(state.consent_config.authorization_url_expiration_mins as i64))
    .timestamp();
    let authorize_sig =
        consent_url::sign_expiring(&state.url_signing_key, "authorize", &[consent_id], expires);
    let authorize_url = format!(
        "{}/consent/authorize?consent_id={}&expires={}&sig={}",
        state.consent_public_url, consent_id, expires, authorize_sig
    );
    let cancel_url = format!(
        "{}/consent/cancel?consent_id={}&expires={}&sig={}",
        state.consent_public_url, consent_id, expires, authorize_sig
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
        .body(html.into())
        .unwrap_or_else(|_| plain_text(StatusCode::INTERNAL_SERVER_ERROR, INTERNAL_ERROR))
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

    // Verify URL signature and lifetime to prevent tampering and replay
    match state.verify_url("authorize", &[consent_id], query.expires, &query.sig) {
        UrlStatus::Valid => {}
        UrlStatus::Expired => {
            warn!(consent_id, "Expired authorize URL");
            return state.expired_link(consent_id).await;
        }
        UrlStatus::Invalid => {
            warn!(consent_id, "Invalid authorize URL signature");
            return forbidden();
        }
    }

    // Look up the consent record
    let record = match state.store.get_by_id(consent_id).await {
        Ok(Some(record)) => record,
        Ok(None) => {
            warn!(consent_id, "Consent not found for authorization");
            return plain_text(StatusCode::NOT_FOUND, "Consent not found");
        }
        Err(e) => {
            warn!(consent_id, error = %e, "Failed to look up consent");
            return plain_text(StatusCode::INTERNAL_SERVER_ERROR, INTERNAL_ERROR);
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
                    return plain_text(StatusCode::INTERNAL_SERVER_ERROR, INTERNAL_ERROR);
                }
            };
            return Redirect::found(&url).into_response();
        }
        other => {
            warn!(consent_id, status = ?other.status(), "Mock authorize hit with unexpected status");
            return plain_text(
                StatusCode::BAD_REQUEST,
                "Consent is not awaiting authorization",
            );
        }
    };

    let now = Utc::now();
    let expires_at = now + Duration::days(i64::from(state.consent_config.consent_duration_days));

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
    updated.provider_data.consent_id = Some(consent_id.clone());
    updated.set_authorized(now, expires_at);

    match state
        .store
        .update_if_unchanged(updated, record.updated_at)
        .await
    {
        Ok(true) => {}
        // A duplicate authorize may have won the write.
        Ok(false) => {
            return match state.store.get_by_id(consent_id).await {
                Ok(Some(current)) if matches!(current.state, ConsentRecordState::Authorized(_)) => {
                    info!(
                        consent_id,
                        "Mock consent authorized by a duplicate request — re-emitting redirect"
                    );
                    authorized_redirect(consent_id, &current)
                }
                _ => {
                    warn!(consent_id, "Consent changed while it was being authorized");
                    plain_text(StatusCode::CONFLICT, "Consent changed, try again")
                }
            };
        }
        Err(e) => {
            warn!(consent_id, error = %e, "Failed to update consent record");
            return plain_text(StatusCode::INTERNAL_SERVER_ERROR, INTERNAL_ERROR);
        }
    }

    // Parse consent_id as UUID for data store operations
    let consent_uuid = match uuid::Uuid::parse_str(consent_id) {
        Ok(u) => u,
        Err(e) => {
            warn!(consent_id, error = %e, "Invalid consent_id UUID");
            return plain_text(StatusCode::BAD_REQUEST, "Invalid consent_id");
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
            %expires_at,
            "Mock bank consent re-authorized (recovery), expiration extended",
        );
    } else {
        info!(
            consent_id,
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
            return plain_text(StatusCode::INTERNAL_SERVER_ERROR, INTERNAL_ERROR);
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
    match state.verify_url("authorize", &[consent_id], query.expires, &query.sig) {
        UrlStatus::Valid => {}
        UrlStatus::Expired => {
            warn!(consent_id, "Expired cancel URL");
            return state.expired_link(consent_id).await;
        }
        UrlStatus::Invalid => {
            warn!(consent_id, "Invalid cancel URL signature");
            return forbidden();
        }
    }

    let record = match state.store.get_by_id(consent_id).await {
        Ok(Some(record)) => record,
        Ok(None) => {
            warn!(consent_id, "Consent not found for cancellation");
            return plain_text(StatusCode::NOT_FOUND, "Consent not found");
        }
        Err(e) => {
            warn!(consent_id, error = %e, "Failed to look up consent");
            return plain_text(StatusCode::INTERNAL_SERVER_ERROR, INTERNAL_ERROR);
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
        match state
            .store
            .update_if_unchanged(updated, record.updated_at)
            .await
        {
            Ok(true) => {}
            // No longer pending: handled like the non-pending branch below.
            Ok(false) => info!(
                consent_id,
                "Consent changed while it was being cancelled, leaving it as it is"
            ),
            Err(e) => {
                warn!(consent_id, error = %e, "Failed to mark consent as cancelled");
                return plain_text(StatusCode::INTERNAL_SERVER_ERROR, INTERNAL_ERROR);
            }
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
            return plain_text(StatusCode::INTERNAL_SERVER_ERROR, INTERNAL_ERROR);
        }
    };
    Redirect::found(&url).into_response()
}

#[cfg(test)]
mod tests {
    use super::*;

    use bdp_core::consent::{AwaitingAuthorizationConsentState, ConsentRecordStatus};
    use bdp_core::integration::bank_identifier::BankIdentifierScheme;
    use bdp_core::integration::error::DomainError;
    use bdp_kv_store::NamespaceConfig;
    use bdp_kv_store_inmemory::{InMemoryBackend, InMemoryNamespace};
    use bdp_store::ConsentStoreKv;

    const SEED: [u8; 32] = [0u8; 32];
    const CONSENT_ID: &str = "0190f5a0-0000-7000-8000-000000000001";

    type TestStore = ConsentStoreKv<InMemoryNamespace>;

    fn url_key() -> [u8; 32] {
        bdp_sync_prover::enclave::derive_key_from_seed(&SEED, consent_url::URL_SIGNING_KEY_LABEL)
            .unwrap()
    }

    fn make_state() -> Arc<ConsentPageState<TestStore>> {
        let backend = InMemoryBackend::open(&[
            NamespaceConfig::new("consent_records"),
            NamespaceConfig::new("pending_index"),
            NamespaceConfig::new("provider_ref_index"),
        ]);
        let pool = sqlx::postgres::PgPoolOptions::new()
            .connect_lazy("postgresql://unused:unused@localhost:9/unused")
            .expect("lazy pool must build without connecting");
        Arc::new(ConsentPageState {
            store: Arc::new(ConsentStoreKv::new(
                backend.namespace("consent_records"),
                backend.namespace("pending_index"),
                backend.namespace("provider_ref_index"),
            )),
            data_store: Arc::new(MockBankDataStore::new_unconnected(Arc::new(pool))),
            generation_config: DataGenerationConfig::default(),
            consent_config: ConsentConfig::default(),
            bank_name: "Mock Bank".to_string(),
            consent_public_url: "http://localhost:8081".to_string(),
            url_signing_key: url_key(),
        })
    }

    async fn state_with_pending_consent() -> Arc<ConsentPageState<TestStore>> {
        let state = make_state();
        let now = Utc::now();
        let record = ConsentRecord {
            consent_id: CONSENT_ID.to_string(),
            institution_id: "bank-a".to_string(),
            installation_id: "inst-1".to_string(),
            redirect_url: "https://app.example.com/done".parse().unwrap(),
            provider_data: MockProviderData {
                consent_token: None,
                institution_id: "bank-a".to_string(),
                consent_id: Some(CONSENT_ID.to_string()),
            },
            features: vec![],
            processing_version: Default::default(),
            bank_identifiers: Default::default(),
            bank_identifier_scheme: BankIdentifierScheme::Dbc,
            created_at: now,
            updated_at: now,
            state: ConsentRecordState::AwaitingAuthorization(AwaitingAuthorizationConsentState {
                provider_ref: String::new(),
                authorization_url_expires_at: now + Duration::minutes(30),
            }),
        };
        state.store.save(record).await.unwrap();
        state
    }

    async fn consent_page(key: &[u8; 32], expires: i64) -> Response {
        let sig = consent_url::sign_expiring(key, "consent", &[CONSENT_ID, "bank-a"], expires);
        let query = ConsentPageQuery {
            consent_id: CONSENT_ID.to_string(),
            bank: "bank-a".to_string(),
            expires,
            sig,
        };
        handle_consent_page(Extension(make_state()), Query(query))
            .await
            .into_response()
    }

    fn link_query(expires: i64) -> AuthorizeQuery {
        AuthorizeQuery {
            consent_id: CONSENT_ID.to_string(),
            expires,
            sig: consent_url::sign_expiring(&url_key(), "authorize", &[CONSENT_ID], expires),
        }
    }

    fn location(response: &Response) -> &str {
        response.headers()["location"].to_str().unwrap()
    }

    async fn status_of(state: &ConsentPageState<TestStore>) -> ConsentRecordStatus {
        let record: ConsentRecord<MockProviderData> =
            state.store.get_by_id(CONSENT_ID).await.unwrap().unwrap();
        record.status()
    }

    #[tokio::test]
    async fn fresh_url_renders_the_consent_page() {
        let expires = Utc::now().timestamp() + 60;
        assert_eq!(
            consent_page(&url_key(), expires).await.status(),
            StatusCode::OK
        );
    }

    /// `expires` is signed, so a far-future one could only come from us.
    #[tokio::test]
    async fn future_dated_url_with_a_valid_signature_is_accepted() {
        let expires = Utc::now().timestamp() + 10 * 86_400;
        assert_eq!(
            consent_page(&url_key(), expires).await.status(),
            StatusCode::OK
        );
    }

    #[tokio::test]
    async fn expired_url_is_refused() {
        let expires = Utc::now().timestamp() - 1;
        assert_eq!(
            consent_page(&url_key(), expires).await.status(),
            StatusCode::FORBIDDEN
        );
    }

    #[tokio::test]
    async fn url_signed_with_the_raw_sealing_key_is_refused() {
        let expires = Utc::now().timestamp() + 60;
        assert_eq!(
            consent_page(&SEED, expires).await.status(),
            StatusCode::FORBIDDEN
        );
    }

    /// The buttons on a page whose own URL is about to expire still get a full
    /// window.
    #[tokio::test]
    async fn rendered_links_get_their_own_window() {
        let page_expires = Utc::now().timestamp() + 1;
        let response = consent_page(&url_key(), page_expires).await;
        let html = volo_http::body::BodyConversion::into_string(response.into_body())
            .await
            .unwrap();
        let link = html
            .split("/consent/authorize?")
            .nth(1)
            .and_then(|rest| rest.split('"').next())
            .unwrap()
            .replace("&amp;", "&");
        let param = |name: &str| {
            link.split('&')
                .find_map(|kv| kv.strip_prefix(name)?.strip_prefix('='))
                .unwrap()
                .to_string()
        };
        let expires: i64 = param("expires").parse().unwrap();

        assert!(
            expires >= page_expires + 29 * 60,
            "link expires at {expires}"
        );
        let later = chrono::DateTime::from_timestamp(page_expires + 60, 0).unwrap();
        assert_eq!(
            consent_url::verify_url(
                &url_key(),
                "authorize",
                &[CONSENT_ID],
                expires,
                &param("sig"),
                later
            ),
            UrlStatus::Valid
        );
    }

    #[tokio::test]
    async fn fresh_cancel_link_cancels_the_consent() {
        let state = state_with_pending_consent().await;
        let query = link_query(Utc::now().timestamp() + 60);

        let response = handle_cancel(Extension(Arc::clone(&state)), Query(query))
            .await
            .into_response();

        assert_eq!(response.status(), StatusCode::FOUND);
        assert!(location(&response).contains("errorMessage=USER_CANCELLED"));
        assert_eq!(status_of(&state).await, ConsentRecordStatus::Error);
    }

    /// A store whose conditional writes always lose, to the record it holds
    /// if any, as when another request changes the consent meanwhile.
    struct LosingStore(Arc<TestStore>, Option<ConsentRecord<MockProviderData>>);

    impl ConsentStore<MockProviderData> for LosingStore {
        async fn save(&self, record: ConsentRecord<MockProviderData>) -> Result<(), DomainError> {
            self.0.save(record).await
        }
        async fn get_by_id(
            &self,
            consent_id: &str,
        ) -> Result<Option<ConsentRecord<MockProviderData>>, DomainError> {
            self.0.get_by_id(consent_id).await
        }
        async fn find_pending_by_installation_and_institution(
            &self,
            installation_id: &str,
            institution_id: &str,
        ) -> Result<Option<ConsentRecord<MockProviderData>>, DomainError> {
            self.0
                .find_pending_by_installation_and_institution(installation_id, institution_id)
                .await
        }
        async fn update(&self, record: ConsentRecord<MockProviderData>) -> Result<(), DomainError> {
            self.0.update(record).await
        }
        async fn update_if_unchanged(
            &self,
            _record: ConsentRecord<MockProviderData>,
            _expected_updated_at: chrono::DateTime<Utc>,
        ) -> Result<bool, DomainError> {
            if let Some(winner) = &self.1 {
                self.0.update(winner.clone()).await?;
            }
            Ok(false)
        }
        async fn delete(&self, consent_id: &str) -> Result<(), DomainError> {
            ConsentStore::<MockProviderData>::delete(&*self.0, consent_id).await
        }
        async fn list_all(&self) -> Result<Vec<ConsentRecord<MockProviderData>>, DomainError> {
            self.0.list_all().await
        }
        async fn find_by<F>(
            &self,
            predicate: F,
        ) -> Result<Option<ConsentRecord<MockProviderData>>, DomainError>
        where
            F: Fn(&ConsentRecord<MockProviderData>) -> bool + Send + Sync,
        {
            self.0.find_by(predicate).await
        }
        async fn set_provider_ref(
            &self,
            provider_ref: &str,
            consent_id: &str,
        ) -> Result<(), DomainError> {
            ConsentStore::<MockProviderData>::set_provider_ref(&*self.0, provider_ref, consent_id)
                .await
        }
        async fn get_by_provider_ref(
            &self,
            provider_ref: &str,
        ) -> Result<Option<ConsentRecord<MockProviderData>>, DomainError> {
            self.0.get_by_provider_ref(provider_ref).await
        }
        async fn delete_provider_ref(&self, provider_ref: &str) -> Result<(), DomainError> {
            ConsentStore::<MockProviderData>::delete_provider_ref(&*self.0, provider_ref).await
        }
    }

    fn losing(
        state: &ConsentPageState<TestStore>,
        winner: Option<ConsentRecord<MockProviderData>>,
    ) -> Arc<ConsentPageState<LosingStore>> {
        Arc::new(ConsentPageState {
            store: Arc::new(LosingStore(Arc::clone(&state.store), winner)),
            data_store: Arc::clone(&state.data_store),
            generation_config: state.generation_config.clone(),
            consent_config: state.consent_config.clone(),
            bank_name: state.bank_name.clone(),
            consent_public_url: state.consent_public_url.clone(),
            url_signing_key: state.url_signing_key,
        })
    }

    #[tokio::test]
    async fn authorize_that_loses_the_write_leaves_the_consent_as_it_is() {
        let state = state_with_pending_consent().await;
        let query = link_query(Utc::now().timestamp() + 60);

        let response = handle_authorize(Extension(losing(&state, None)), Query(query))
            .await
            .into_response();

        assert_eq!(response.status(), StatusCode::CONFLICT);
        assert_eq!(
            status_of(&state).await,
            ConsentRecordStatus::AwaitingAuthorization
        );
    }

    #[tokio::test]
    async fn authorize_that_loses_to_a_duplicate_authorize_redirects_with_success() {
        let state = state_with_pending_consent().await;
        let mut winner: ConsentRecord<MockProviderData> =
            state.store.get_by_id(CONSENT_ID).await.unwrap().unwrap();
        winner.set_authorized(Utc::now(), Utc::now() + Duration::days(90));
        let query = link_query(Utc::now().timestamp() + 60);

        let response = handle_authorize(Extension(losing(&state, Some(winner))), Query(query))
            .await
            .into_response();

        assert_eq!(response.status(), StatusCode::FOUND);
        assert!(location(&response).contains("success=true"));
        assert_eq!(status_of(&state).await, ConsentRecordStatus::Authorized);
    }

    #[tokio::test]
    async fn cancel_that_loses_the_write_leaves_the_consent_as_it_is() {
        let state = state_with_pending_consent().await;
        let query = link_query(Utc::now().timestamp() + 60);

        let response = handle_cancel(Extension(losing(&state, None)), Query(query))
            .await
            .into_response();

        assert_eq!(response.status(), StatusCode::FOUND);
        assert!(location(&response).contains("errorMessage=USER_CANCELLED"));
        assert_eq!(
            status_of(&state).await,
            ConsentRecordStatus::AwaitingAuthorization
        );
    }

    #[tokio::test]
    async fn expired_cancel_link_redirects_with_url_expired() {
        let state = state_with_pending_consent().await;
        let query = link_query(Utc::now().timestamp() - 1);

        let response = handle_cancel(Extension(Arc::clone(&state)), Query(query))
            .await
            .into_response();

        assert_eq!(response.status(), StatusCode::FOUND);
        assert_eq!(
            location(&response),
            "https://app.example.com/done?consentId=0190f5a0-0000-7000-8000-000000000001\
             &installationId=inst-1&success=false&errorMessage=URL_EXPIRED"
        );
        assert_eq!(
            status_of(&state).await,
            ConsentRecordStatus::AwaitingAuthorization
        );
    }

    #[tokio::test]
    async fn expired_authorize_link_redirects_with_url_expired() {
        let state = state_with_pending_consent().await;
        let query = link_query(Utc::now().timestamp() - 1);

        let response = handle_authorize(Extension(Arc::clone(&state)), Query(query))
            .await
            .into_response();

        assert_eq!(response.status(), StatusCode::FOUND);
        assert!(location(&response).contains("errorMessage=URL_EXPIRED"));
        assert_eq!(
            status_of(&state).await,
            ConsentRecordStatus::AwaitingAuthorization
        );
    }

    #[tokio::test]
    async fn expired_authorize_link_for_an_unknown_consent_is_refused() {
        let query = link_query(Utc::now().timestamp() - 1);
        let status = handle_authorize(Extension(make_state()), Query(query))
            .await
            .into_response()
            .status();
        assert_eq!(status, StatusCode::FORBIDDEN);
    }

    /// A signed URL for a consent the store does not hold: the answer names
    /// neither the id nor the store's error.
    #[tokio::test]
    async fn an_unknown_consent_answers_a_fixed_plain_text_body() {
        let consent_id = "<script>alert(1)</script>".to_string();
        let expires = Utc::now().timestamp() + 60;
        let sig = consent_url::sign_expiring(&url_key(), "authorize", &[&consent_id], expires);

        let response = handle_authorize(
            Extension(make_state()),
            Query(AuthorizeQuery {
                consent_id,
                expires,
                sig,
            }),
        )
        .await
        .into_response();

        assert_eq!(response.status(), StatusCode::NOT_FOUND);
        assert_eq!(
            response.headers()[CONTENT_TYPE],
            "text/plain; charset=utf-8"
        );
        assert_eq!(response.headers()[X_CONTENT_TYPE_OPTIONS], "nosniff");
        let body = volo_http::body::BodyConversion::into_string(response.into_body())
            .await
            .expect("utf-8");
        assert_eq!(body, "Consent not found");
    }
}
