//! HTTP callback handler for the Plaid Hosted Link consent redirect.
//!
//! After a user completes bank authorization via Plaid Hosted Link, Plaid
//! redirects the user's browser to the per-consent callback URL
//! (`completion_redirect_uri`). The callback URL includes the `consent_id`
//! as a path segment (e.g., `/callback/{consent_id}`), allowing the server
//! to identify exactly which consent is being completed — even when
//! multiple consents are in-flight simultaneously.
//!
//! Unlike Yapily which includes the consent token in the redirect query
//! params, Plaid's redirect does NOT include the `public_token`. The
//! server must:
//!
//! 1. Extract the `consent_id` from the callback path.
//! 2. Call POST `/link/token/get` with the stored `link_token` to retrieve
//!    the `public_token` and session metadata.
//! 3. Call POST `/item/public_token/exchange` to obtain the permanent
//!    `access_token`.
//! 4. Update the consent record with the `access_token`, `item_id`, and
//!    account information.
//! 5. Record the institution actually selected by the user in Link.

use std::sync::Arc;

use chrono::Utc;
use tracing::{error, info, warn};
use volo_http::http::header::{CONTENT_TYPE, X_CONTENT_TYPE_OPTIONS};
use volo_http::http::StatusCode;
use volo_http::response::Response;
use volo_http::server::param::PathParams;
use volo_http::server::route::{get, Router};
use volo_http::server::{IntoResponse, Redirect};
use volo_http::utils::Extension;

use bdp_core::consent::{changed_consent_error, ConsentErrorCode, ConsentRecordState};
use bdp_core::integration::error::DomainError;
use bdp_core::integration::redirect::build_client_redirect;
use bdp_core::ConsentStore;
use bdp_metrics::http_limits::{with_request_limits, CALLBACK_BODY_LIMIT};

use crate::client::PlaidClient;
use crate::integration::PlaidProviderData;

// ── Callback result types ──────────────────────────────────────────────

/// Result of processing a Plaid callback.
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
    /// Normalized BDP error code, set when the Link session failed.
    /// Propagated to the client as `errorMessage` via
    /// [`ConsentErrorCode::as_redirect_str`].
    pub link_error: Option<ConsentErrorCode>,
}

/// Outcome from callback processing, for the HTTP layer.
#[derive(Debug)]
pub enum CallbackOutcome {
    /// Send the user back to the client app — happy path or bank-side error.
    Redirect { url: String },
    /// Consent established but the record has no redirect URL configured.
    Success { consent_id: String },
    /// Callback processing failed before we could load the consent record.
    Error { message: String },
}

/// Convert a callback handler result into an HTTP-layer outcome.
///
/// Both happy path and bank/link errors funnel into a `Redirect` so the
/// client app always lands back on its `redirect_url` with the four contract
/// params (`consentId`, `installationId`, `success`, `errorMessage`). The
/// `Error` variant is reserved for cases where the record can't be loaded
/// at all (e.g. unknown consent id in the path) and there's no redirect
/// target to bounce to.
/// Map Plaid Link session status onto a normalized BDP error code.
///
/// Plaid Link's `status` field is freeform; we collapse the values
/// we've observed (and any future ones) onto the closed enum the mobile
/// client localizes against.
fn classify_plaid_link_status(status: &str) -> ConsentErrorCode {
    match status {
        // User dismissed Link before completing authorization.
        "abandoned" => ConsentErrorCode::UserCancelled,
        // Anything else — `unknown`, future Plaid statuses, etc. —
        // is opaque to us. Generic provider error is the safest fallback.
        _ => ConsentErrorCode::ProviderError,
    }
}

fn resolve_callback_outcome(result: Result<CallbackResult, DomainError>) -> CallbackOutcome {
    match result {
        Ok(callback_result) => {
            let CallbackResult {
                consent_id,
                installation_id,
                redirect_url,
                link_error,
            } = callback_result;

            match redirect_url {
                Some(redirect_url) => {
                    let success = link_error.is_none();
                    match build_client_redirect(
                        &redirect_url,
                        &consent_id,
                        &installation_id,
                        success,
                        link_error.map(ConsentErrorCode::as_redirect_str),
                    ) {
                        Ok(url) => CallbackOutcome::Redirect { url },
                        Err(e) => CallbackOutcome::Error {
                            message: format!("Consent establishment failed: {}", e),
                        },
                    }
                }
                None => CallbackOutcome::Success { consent_id },
            }
        }
        Err(e) => CallbackOutcome::Error {
            message: format!("Consent establishment failed: {}", e),
        },
    }
}

// ── PlaidCallbackHandler ──────────────────────────────────────────────

/// Plaid-specific callback handler that processes Hosted Link redirects
/// and exchanges tokens to establish consents.
///
/// Generic over the consent store type `S`, allowing both in-memory and
/// RocksDB backends.
///
/// Unlike Yapily where the callback includes the consent token in query
/// params, Plaid requires two additional API calls after the redirect:
/// 1. `/link/token/get` — retrieve the `public_token` from the completed session
/// 2. `/item/public_token/exchange` — exchange for permanent `access_token`
pub struct PlaidCallbackHandler<S> {
    client: Arc<PlaidClient>,
    store: Arc<S>,
    default_consent_expiration_days: u64,
}

impl<S> PlaidCallbackHandler<S>
where
    S: ConsentStore<PlaidProviderData>,
{
    /// Create a new Plaid callback handler.
    pub fn new(
        client: Arc<PlaidClient>,
        store: Arc<S>,
        default_consent_expiration_days: u64,
    ) -> Self {
        Self {
            client,
            store,
            default_consent_expiration_days,
        }
    }

    /// Process a Plaid Hosted Link callback for a specific consent.
    ///
    /// The `consent_id` is extracted from the callback URL path segment,
    /// ensuring that concurrent callbacks for different consents are routed
    /// to the correct record.
    ///
    /// Flow:
    /// 1. Look up the consent by `consent_id` and validate its state
    /// 2. Call `/link/token/get` to check session status
    /// 3. If completed, exchange the public_token for an access_token
    /// 4. Update the consent record with access_token and mark as Authorized
    /// 5. Record the institution actually selected by the user in Link
    pub async fn process_callback(&self, consent_id: &str) -> Result<CallbackResult, DomainError> {
        info!(%consent_id, "Processing Plaid Hosted Link callback");

        // Look up the specific consent by ID.
        let mut record = self.store.get_by_id(consent_id).await?.ok_or_else(|| {
            DomainError::ConsentNotFound {
                consent_id: consent_id.to_string(),
            }
        })?;

        // Identity and the redirect target are immutable across the lifecycle;
        // capture them once and reuse on every return path below.
        let consent_id = record.consent_id.clone();
        let installation_id = record.installation_id.clone();
        let redirect_url = record.redirect_url.to_string();
        let read_at = record.updated_at;
        // A stored redirect URL the builder refuses fails here, before the
        // consent changes, so it never ends authorized with no way back.
        build_client_redirect(&redirect_url, &consent_id, &installation_id, true, None)?;

        // Dispatch on the consent's current state:
        //   - AwaitingAuthorization: the expected case — exchange tokens below.
        //   - Authorized: a duplicate / replayed callback (e.g. the user
        //     refreshed or navigated back to `completion_redirect_uri`). The
        //     Plaid `public_token` is single-use, so we must NOT re-run the
        //     exchange — re-emit the existing redirect instead.
        //   - anything else: reject.
        match &record.state {
            ConsentRecordState::AwaitingAuthorization(_) => {}
            ConsentRecordState::Authorized(_) => {
                info!(%consent_id, "Consent already authorized — returning existing redirect");
                return Ok(CallbackResult {
                    consent_id,
                    installation_id,
                    redirect_url: Some(redirect_url),
                    link_error: None,
                });
            }
            other => {
                return Err(DomainError::ProviderError {
                    message: format!(
                        "Consent {} is not awaiting authorization (status: {:?})",
                        consent_id,
                        other.status()
                    ),
                });
            }
        }

        let link_token = record
            .provider_data
            .link_token
            .as_ref()
            .ok_or_else(|| DomainError::ProviderError {
                message: format!("Consent {consent_id} has no link_token"),
            })?
            .clone();

        // 1. Call /link/token/get to retrieve session metadata
        let link_response = self.client.link_token_get(&link_token).await.map_err(|e| {
            DomainError::ProviderError {
                message: format!("Failed to get link token status: {e}"),
            }
        })?;

        let metadata = &link_response.metadata;

        // Check if the Link session completed
        let status = metadata.status.as_deref().unwrap_or("unknown");
        if status != "connected" && status != "requires_credentials" {
            warn!(status, "Plaid Link session not completed");
            return Ok(CallbackResult {
                consent_id: consent_id.clone(),
                installation_id: installation_id.clone(),
                redirect_url: Some(redirect_url.clone()),
                link_error: Some(classify_plaid_link_status(status)),
            });
        }

        let public_token =
            metadata
                .public_token
                .as_deref()
                .ok_or_else(|| DomainError::ProviderError {
                    message: "Link session completed but no public_token available".into(),
                })?;

        // 2. Exchange public_token for access_token
        let exchange = self
            .client
            .exchange_public_token(public_token)
            .await
            .map_err(|e| DomainError::ProviderError {
                message: format!("Failed to exchange public token: {e}"),
            })?;

        // Nothing uses the new Item unless the record below is written, so
        // every failure from here on removes it rather than leave it live.
        let access_token = exchange.access_token.clone();
        let item_id = exchange.item_id.clone();
        let authorized: Result<(), DomainError> = async {
            // 3. Update provider data
            record.provider_data.access_token = Some(exchange.access_token);
            record.provider_data.item_id = Some(exchange.item_id);
            record.provider_data.link_token = None; // Clear for data minimization

            // Populate institution_id and accounts from metadata. The user picks
            // the institution inside Hosted Link, so the actual selection may
            // differ from the caller-requested one — the record follows reality.
            if let Some(ref inst) = metadata.institution {
                record.provider_data.institution_id = Some(inst.institution_id.clone());

                if record.institution_id != inst.institution_id {
                    warn!(
                        requested_institution_id = %record.institution_id,
                        actual_institution_id = %inst.institution_id,
                        "Institution changed after Plaid Link (user selected different bank)",
                    );
                    record.institution_id = inst.institution_id.clone();
                }
            }

            record.provider_data.available_account_ids =
                metadata.accounts.iter().map(|a| a.id.clone()).collect();

            // 3b. Fetch consent expiration from Plaid.
            //     Some institutions (mostly European) return a concrete expiration;
            //     when absent we fall back to the configured default.
            let item_response = self.client.item_get(&access_token).await.map_err(|e| {
                DomainError::ProviderError {
                    message: format!("Failed to get item details: {e}"),
                }
            })?;

            let expires_at = item_response
                .item
                .consent_expiration_time
                .unwrap_or_else(|| {
                    // Config-derived; saturate rather than wrap so an absurd value
                    // means "far future" instead of "already expired".
                    let days =
                        i64::try_from(self.default_consent_expiration_days).unwrap_or(i64::MAX);
                    Utc::now() + chrono::Duration::days(days)
                });

            // 4. Mark as Authorized and record reconfirmation timestamp.
            let now = Utc::now();
            record.provider_data.last_confirmed_at = Some(now);
            record.set_authorized(now, expires_at);
            if !self.store.update_if_unchanged(record, read_at).await? {
                return Err(changed_consent_error(self.store.as_ref(), &consent_id).await);
            }
            Ok(())
        }
        .await;
        if let Err(e) = authorized {
            self.remove_item(&consent_id, &item_id, &access_token).await;
            return Err(e);
        }

        // Register item_id → consent_id for O(1) webhook lookup.
        self.store.set_provider_ref(&item_id, &consent_id).await?;

        info!(%consent_id, "Plaid consent authorized via callback");

        Ok(CallbackResult {
            consent_id,
            installation_id,
            redirect_url: Some(redirect_url),
            link_error: None,
        })
    }

    /// Remove an Item the callback exchanged but could not record.
    async fn remove_item(&self, consent_id: &str, item_id: &str, access_token: &str) {
        warn!(%consent_id, "Consent not authorized after the token exchange, removing the new Plaid Item");
        if let Err(e) = self.client.item_remove(access_token).await {
            error!(%consent_id, %item_id, error = %e, "Failed to remove the Plaid Item; it is orphaned");
        }
    }
}

// ── HTTP Router ─────────────────────────────────────────────────────────

/// Shared state for the callback HTTP handler.
pub struct CallbackState<S> {
    pub handler: Arc<PlaidCallbackHandler<S>>,
}

/// Creates a volo-http `Router` for the consent callback endpoint.
///
/// The router handles `GET /callback/{consent_id}` — the Plaid Hosted Link
/// `completion_redirect_uri`. The `consent_id` path segment identifies which
/// consent is being completed, enabling safe concurrent consent flows.
pub fn callback_router<S>(handler: Arc<PlaidCallbackHandler<S>>) -> Router
where
    S: ConsentStore<PlaidProviderData> + 'static,
{
    let state = Arc::new(CallbackState { handler });

    let router = Router::new()
        .route("/callback/{consent_id}", get(handle_callback::<S>))
        .layer(Extension(state));
    with_request_limits(router, CALLBACK_BODY_LIMIT)
}

/// Handler for the `GET /callback/{consent_id}` endpoint.
///
/// Processes the Plaid Hosted Link redirect, exchanges tokens, and returns:
/// - **302 Found** to the client's `redirect_url` for both happy path and
///   bank-side errors, carrying `consentId`, `installationId`, `success`,
///   and (on failure) `errorMessage` as query params
/// - **400 Bad Request** if the callback can't be resolved at all (e.g.
///   unknown `consent_id` in the path)
/// - **200 OK** with a text body if the record has no redirect URL
async fn handle_callback<S>(
    Extension(state): Extension<Arc<CallbackState<S>>>,
    PathParams((consent_id,)): PathParams<(String,)>,
) -> impl IntoResponse
where
    S: ConsentStore<PlaidProviderData> + 'static,
{
    let result = state.handler.process_callback(&consent_id).await;
    let outcome = resolve_callback_outcome(result);

    match outcome {
        CallbackOutcome::Redirect { ref url } => {
            info!("Callback completed, redirecting user");
            Redirect::found(url).into_response()
        }
        CallbackOutcome::Success { ref consent_id } => {
            info!(%consent_id, "Callback completed, no redirect URL");
            plain_text(
                StatusCode::OK,
                format!("Consent {} established successfully.", consent_id),
            )
        }
        CallbackOutcome::Error { ref message } => {
            warn!(%message, "Callback resulted in error");
            plain_text(StatusCode::BAD_REQUEST, CALLBACK_FAILED)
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

    use std::collections::HashMap;

    use chrono::Utc;
    use wiremock::matchers::{body_partial_json, method, path};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    use bdp_core::consent::{
        AwaitingAuthorizationConsentState, ConsentRecord, ConsentRecordState, ConsentRecordStatus,
        ConsentStore,
    };
    use bdp_integration::bank_identifier::BankIdentifierScheme;
    use bdp_integration::error::DomainError;
    use bdp_kv_store::NamespaceConfig;
    use bdp_kv_store_inmemory::{InMemoryBackend, InMemoryNamespace};
    use bdp_store::ConsentStoreKv;

    use crate::client::PlaidClient;
    use crate::integration::PlaidProviderData;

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

    /// Create a pending consent record requested for the given institution.
    fn make_pending_record(
        consent_id: &str,
        institution: Option<&str>,
    ) -> ConsentRecord<PlaidProviderData> {
        ConsentRecord {
            consent_id: consent_id.to_string(),
            institution_id: institution.unwrap_or("UNKNOWN").to_string(),
            installation_id: "inst-1".to_string(),
            provider_data: PlaidProviderData {
                access_token: None,
                item_id: None,
                link_token: Some("link-sandbox-abc".to_string()),
                client_user_id: "inst-1".to_string(),
                institution_id: None,
                available_account_ids: Vec::new(),
                bic: None,
                consent_id: Some(consent_id.to_string()),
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
                provider_ref: String::new(),
                authorization_url_expires_at: Utc::now() + chrono::Duration::days(1),
            }),
        }
    }

    /// Mount the standard /link/token/get mock returning the given institution_id.
    ///
    /// The response matches the real Plaid `/link/token/get` structure where
    /// session data lives inside `link_sessions[0].results.item_add_results[0]`.
    async fn mount_link_token_get(server: &MockServer, institution_id: &str) {
        Mock::given(method("POST"))
            .and(path("/link/token/get"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "link_token": "link-sandbox-abc",
                "created_at": "2026-01-01T00:00:00Z",
                "expiration": "2026-12-31T23:59:59Z",
                "metadata": {
                    "client_name": "BankDataProvider",
                    "country_codes": ["US"],
                    "initial_products": ["transactions"],
                    "language": "en"
                },
                "link_sessions": [{
                    "link_session_id": "session-1",
                    "results": {
                        "item_add_results": [{
                            "public_token": "public-sandbox-xyz",
                            "accounts": [{
                                "id": "acct-1",
                                "name": "Checking",
                                "mask": "1234"
                            }],
                            "institution": {
                                "institution_id": institution_id,
                                "name": "Test Bank"
                            }
                        }],
                        "bank_income_results": [],
                        "cra_item_add_results": [],
                        "cra_update_results": [],
                        "payroll_income_results": []
                    }
                }],
                "request_id": "req-123"
            })))
            .mount(server)
            .await;
    }

    /// Mount the standard /item/public_token/exchange mock.
    async fn mount_exchange(server: &MockServer) {
        Mock::given(method("POST"))
            .and(path("/item/public_token/exchange"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "access_token": "access-sandbox-new-token",
                "item_id": "item-sandbox-123",
                "request_id": "req-456"
            })))
            .mount(server)
            .await;
    }

    const TEST_EXPIRATION_DAYS: u64 = 180;

    /// Mount a /item/get mock returning the given consent_expiration_time.
    async fn mount_item_get(server: &MockServer, consent_expiration_time: serde_json::Value) {
        Mock::given(method("POST"))
            .and(path("/item/get"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "item": {
                    "item_id": "item-sandbox-123",
                    "institution_id": "ins_3",
                    "error": null,
                    "available_products": [],
                    "billed_products": ["transactions"],
                    "update_type": "background",
                    "consent_expiration_time": consent_expiration_time,
                    "webhook": null
                },
                "request_id": "req-789"
            })))
            .mount(server)
            .await;
    }

    // ── Happy path ─────────────────────────────────────────────────

    /// A record stored with a refused redirect scheme stays pending: no Plaid
    /// call is made, so no Item is created that the consent cannot report.
    #[tokio::test]
    async fn test_callback_for_a_stored_script_redirect_leaves_the_consent_pending() {
        let store = Arc::new(make_store());
        let mut record = make_pending_record("consent-js", Some("ins_3"));
        record.redirect_url = "javascript:alert(document.domain)".parse().unwrap();
        ConsentStore::<PlaidProviderData>::save(&*store, record)
            .await
            .unwrap();
        let client = Arc::new(PlaidClient::new_without_auth("http://127.0.0.1:1"));
        let handler = PlaidCallbackHandler::new(client, store.clone(), TEST_EXPIRATION_DAYS);

        let err = handler.process_callback("consent-js").await.unwrap_err();

        assert!(matches!(err, DomainError::Internal { .. }), "{err:?}");
        let stored: ConsentRecord<PlaidProviderData> =
            store.get_by_id("consent-js").await.unwrap().unwrap();
        assert_eq!(stored.status(), ConsentRecordStatus::AwaitingAuthorization);
    }

    #[tokio::test]
    async fn test_callback_happy_path_institution_matches() {
        let server = MockServer::start().await;
        mount_link_token_get(&server, "ins_3").await;
        mount_exchange(&server).await;
        mount_item_get(&server, serde_json::Value::Null).await;

        let store = Arc::new(make_store());
        let record = make_pending_record("consent-1", Some("ins_3"));
        ConsentStore::<PlaidProviderData>::save(&*store, record)
            .await
            .unwrap();

        let client = Arc::new(PlaidClient::new_without_auth(&server.uri()));

        let handler = PlaidCallbackHandler::new(client, store.clone(), TEST_EXPIRATION_DAYS);
        let result = handler.process_callback("consent-1").await.unwrap();

        assert_eq!(result.consent_id, "consent-1");
        assert_eq!(result.installation_id, "inst-1");
        assert!(result.link_error.is_none());

        // Verify the consent is now Authorized with the correct data
        let updated: ConsentRecord<PlaidProviderData> =
            store.get_by_id("consent-1").await.unwrap().unwrap();
        assert_eq!(updated.status(), ConsentRecordStatus::Authorized);
        assert_eq!(
            updated.provider_data.access_token.as_deref(),
            Some("access-sandbox-new-token")
        );
        assert_eq!(
            updated.provider_data.item_id.as_deref(),
            Some("item-sandbox-123")
        );
        assert!(
            updated.provider_data.link_token.is_none(),
            "link_token should be cleared after exchange"
        );
        assert_eq!(
            updated.institution_id, "ins_3",
            "requested institution should remain unchanged when matching"
        );
        assert_eq!(
            updated.provider_data.institution_id.as_deref(),
            Some("ins_3"),
        );
    }

    // ── Institution mismatch: user selected different bank ────────────────

    #[tokio::test]
    async fn test_callback_institution_mismatch_updates_record() {
        let server = MockServer::start().await;
        // The consent was requested for "ins_3", but the user selected the
        // institution "ins_5" inside Hosted Link.
        mount_link_token_get(&server, "ins_5").await;
        mount_exchange(&server).await;
        mount_item_get(&server, serde_json::Value::Null).await;

        let store = Arc::new(make_store());
        let record = make_pending_record("consent-mismatch", Some("ins_3"));
        ConsentStore::<PlaidProviderData>::save(&*store, record)
            .await
            .unwrap();

        let client = Arc::new(PlaidClient::new_without_auth(&server.uri()));

        let handler = PlaidCallbackHandler::new(client, store.clone(), TEST_EXPIRATION_DAYS);
        let result = handler.process_callback("consent-mismatch").await.unwrap();

        assert_eq!(result.consent_id, "consent-mismatch");
        assert!(result.link_error.is_none());

        // The record follows the institution the user actually selected.
        let updated: ConsentRecord<PlaidProviderData> =
            store.get_by_id("consent-mismatch").await.unwrap().unwrap();
        assert_eq!(updated.status(), ConsentRecordStatus::Authorized);
        assert_eq!(
            updated.institution_id, "ins_5",
            "record institution should be updated to the Plaid-reported one"
        );
        assert_eq!(
            updated.provider_data.institution_id.as_deref(),
            Some("ins_5"),
            "institution_id should reflect what Plaid reported"
        );
    }

    // ── No pending consent ────────────────────────────────────────

    #[tokio::test]
    async fn test_callback_no_pending_consent_returns_error() {
        let server = MockServer::start().await;
        let store = Arc::new(make_store());
        let client = Arc::new(PlaidClient::new_without_auth(&server.uri()));
        let handler = PlaidCallbackHandler::new(client, store, TEST_EXPIRATION_DAYS);
        let result = handler.process_callback("nonexistent-consent").await;

        assert!(result.is_err());
        match result.unwrap_err() {
            DomainError::ConsentNotFound { .. } => {}
            other => panic!("Expected ConsentNotFound, got: {other:?}"),
        }
    }

    /// The error names the path segment, which an attacker controls.
    #[tokio::test]
    async fn test_failed_callback_answers_a_fixed_plain_text_body() {
        use volo_http::body::BodyConversion;

        let server = MockServer::start().await;
        let client = Arc::new(PlaidClient::new_without_auth(&server.uri()));
        let handler = Arc::new(PlaidCallbackHandler::new(
            client,
            Arc::new(make_store()),
            TEST_EXPIRATION_DAYS,
        ));
        let state = Arc::new(CallbackState { handler });

        let response = handle_callback(
            Extension(state),
            PathParams(("<script>alert(1)</script>".to_string(),)),
        )
        .await
        .into_response();

        assert_eq!(response.status(), StatusCode::BAD_REQUEST);
        assert_eq!(
            response.headers()[CONTENT_TYPE],
            "text/plain; charset=utf-8"
        );
        assert_eq!(response.headers()[X_CONTENT_TYPE_OPTIONS], "nosniff");
        let body = response.into_body().into_string().await.unwrap();
        assert_eq!(body, "The bank connection could not be completed.");
    }

    /// A duplicate / replayed callback for an already-authorized consent
    /// re-emits the existing redirect without re-running the single-use token
    /// exchange. The mock server has no routes mounted, so any provider call
    /// would fail the test — proving we short-circuit before touching Plaid.
    #[tokio::test]
    async fn test_callback_already_authorized_re_emits_redirect() {
        let server = MockServer::start().await;
        let store = Arc::new(make_store());

        let mut record = make_pending_record("consent-dup", Some("DEUTDEFF"));
        record.set_authorized(Utc::now(), Utc::now() + chrono::Duration::days(90));
        ConsentStore::<PlaidProviderData>::save(&*store, record)
            .await
            .unwrap();

        let client = Arc::new(PlaidClient::new_without_auth(&server.uri()));
        let handler = PlaidCallbackHandler::new(client, store, TEST_EXPIRATION_DAYS);
        let result = handler.process_callback("consent-dup").await.unwrap();

        assert_eq!(result.consent_id, "consent-dup");
        assert_eq!(result.installation_id, "inst-1");
        assert_eq!(
            result.redirect_url.as_deref(),
            Some("https://app.example.com/done"),
        );
        assert!(result.link_error.is_none());
    }

    // ── Link session not completed ────────────────────────────────

    #[tokio::test]
    async fn test_callback_link_session_not_completed() {
        let server = MockServer::start().await;

        // Return a Link session with status "abandoned" (no item_add_results).
        Mock::given(method("POST"))
            .and(path("/link/token/get"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "link_token": "link-sandbox-abc",
                "created_at": "2026-01-01T00:00:00Z",
                "expiration": "2026-12-31T23:59:59Z",
                "metadata": {
                    "client_name": "BankDataProvider",
                    "country_codes": ["US"],
                    "initial_products": ["transactions"],
                    "language": "en"
                },
                "link_sessions": [{
                    "link_session_id": "session-1",
                    "exit": {
                        "metadata": {
                            "status": "abandoned"
                        }
                    }
                }],
                "request_id": "req-123"
            })))
            .mount(&server)
            .await;

        let store = Arc::new(make_store());
        let record = make_pending_record("consent-abandoned", None);
        ConsentStore::<PlaidProviderData>::save(&*store, record)
            .await
            .unwrap();

        let client = Arc::new(PlaidClient::new_without_auth(&server.uri()));
        let handler = PlaidCallbackHandler::new(client, store, TEST_EXPIRATION_DAYS);
        let result = handler.process_callback("consent-abandoned").await.unwrap();

        // `abandoned` is the Plaid Link status when the user dismissed
        // the modal without completing — classified as USER_CANCELLED.
        assert_eq!(result.link_error, Some(ConsentErrorCode::UserCancelled));
    }

    // ── link_token cleared after exchange (data minimization) ─────

    #[tokio::test]
    async fn test_callback_clears_link_token_after_exchange() {
        let server = MockServer::start().await;
        mount_link_token_get(&server, "ins_3").await;
        mount_exchange(&server).await;
        mount_item_get(&server, serde_json::Value::Null).await;

        let store = Arc::new(make_store());
        let record = make_pending_record("consent-clear-token", Some("DEUTDEFF"));
        ConsentStore::<PlaidProviderData>::save(&*store, record)
            .await
            .unwrap();

        let client = Arc::new(PlaidClient::new_without_auth(&server.uri()));
        let handler = PlaidCallbackHandler::new(client, store.clone(), TEST_EXPIRATION_DAYS);
        handler
            .process_callback("consent-clear-token")
            .await
            .unwrap();

        let updated: ConsentRecord<PlaidProviderData> = store
            .get_by_id("consent-clear-token")
            .await
            .unwrap()
            .unwrap();
        assert!(
            updated.provider_data.link_token.is_none(),
            "link_token must be cleared after successful exchange for data minimization"
        );
    }

    // ── Accounts populated after callback ─────────────────────────

    #[tokio::test]
    async fn test_callback_populates_available_accounts() {
        let server = MockServer::start().await;
        mount_link_token_get(&server, "ins_3").await;
        mount_exchange(&server).await;
        mount_item_get(&server, serde_json::Value::Null).await;

        let store = Arc::new(make_store());
        let record = make_pending_record("consent-accounts", Some("DEUTDEFF"));
        ConsentStore::<PlaidProviderData>::save(&*store, record)
            .await
            .unwrap();

        let client = Arc::new(PlaidClient::new_without_auth(&server.uri()));
        let handler = PlaidCallbackHandler::new(client, store.clone(), TEST_EXPIRATION_DAYS);
        handler.process_callback("consent-accounts").await.unwrap();

        let updated: ConsentRecord<PlaidProviderData> =
            store.get_by_id("consent-accounts").await.unwrap().unwrap();
        assert_eq!(updated.provider_data.available_account_ids, vec!["acct-1"]);
    }

    // ── Consent expiration ───────────────────────────────────────────

    #[tokio::test]
    async fn test_callback_sets_default_expires_at() {
        let server = MockServer::start().await;
        mount_link_token_get(&server, "ins_3").await;
        mount_exchange(&server).await;
        mount_item_get(&server, serde_json::Value::Null).await;

        let store = Arc::new(make_store());
        let record = make_pending_record("consent-expiry", Some("DEUTDEFF"));
        ConsentStore::<PlaidProviderData>::save(&*store, record)
            .await
            .unwrap();

        let client = Arc::new(PlaidClient::new_without_auth(&server.uri()));
        let handler = PlaidCallbackHandler::new(client, store.clone(), TEST_EXPIRATION_DAYS);
        handler.process_callback("consent-expiry").await.unwrap();

        let updated: ConsentRecord<PlaidProviderData> =
            store.get_by_id("consent-expiry").await.unwrap().unwrap();
        assert!(updated.expires_at().is_some(), "expires_at should be set");

        let expires = updated.expires_at().unwrap();
        let expected = Utc::now() + chrono::Duration::days(TEST_EXPIRATION_DAYS as i64);
        let diff = (expires - expected).num_seconds().abs();
        assert!(
            diff < 5,
            "expires_at should be ~{TEST_EXPIRATION_DAYS} days from now, diff was {diff}s"
        );
    }

    #[tokio::test]
    async fn test_callback_uses_plaid_expiration_when_present() {
        let server = MockServer::start().await;
        mount_link_token_get(&server, "ins_3").await;
        mount_exchange(&server).await;
        mount_item_get(&server, serde_json::json!("2026-09-15T12:00:00Z")).await;

        let store = Arc::new(make_store());
        let record = make_pending_record("consent-plaid-exp", Some("DEUTDEFF"));
        ConsentStore::<PlaidProviderData>::save(&*store, record)
            .await
            .unwrap();

        let client = Arc::new(PlaidClient::new_without_auth(&server.uri()));
        let handler = PlaidCallbackHandler::new(client, store.clone(), TEST_EXPIRATION_DAYS);
        handler.process_callback("consent-plaid-exp").await.unwrap();

        let updated: ConsentRecord<PlaidProviderData> =
            store.get_by_id("consent-plaid-exp").await.unwrap().unwrap();
        let expires = updated.expires_at().unwrap();
        let expected = chrono::DateTime::parse_from_rfc3339("2026-09-15T12:00:00Z")
            .unwrap()
            .with_timezone(&Utc);
        assert_eq!(
            expires, expected,
            "expires_at should match the Plaid-provided consent_expiration_time"
        );
    }

    // ── resolve_callback_outcome: redirect contract ──────────────────

    #[test]
    fn resolve_outcome_redirects_with_success_params() {
        let outcome = resolve_callback_outcome(Ok(CallbackResult {
            consent_id: "consent-1".into(),
            installation_id: "inst-1".into(),
            redirect_url: Some("https://app.example.com/done".into()),
            link_error: None,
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
    fn resolve_outcome_redirects_with_failure_params_on_link_error() {
        let outcome = resolve_callback_outcome(Ok(CallbackResult {
            consent_id: "consent-1".into(),
            installation_id: "inst-1".into(),
            redirect_url: Some("https://app.example.com/done".into()),
            link_error: Some(ConsentErrorCode::UserCancelled),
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

    #[test]
    fn classify_plaid_link_status_maps_abandoned_to_user_cancelled() {
        assert_eq!(
            classify_plaid_link_status("abandoned"),
            ConsentErrorCode::UserCancelled,
        );
    }

    #[test]
    fn classify_plaid_link_status_unknown_falls_back_to_provider_error() {
        // Anything we don't recognize (including future Plaid statuses)
        // falls back to PROVIDER_ERROR rather than UNKNOWN, so the mobile
        // UX can still show a "bank had an issue" message.
        assert_eq!(
            classify_plaid_link_status("unknown"),
            ConsentErrorCode::ProviderError,
        );
        assert_eq!(
            classify_plaid_link_status("something_brand_new"),
            ConsentErrorCode::ProviderError,
        );
    }

    #[test]
    fn resolve_outcome_success_when_no_redirect_url() {
        let outcome = resolve_callback_outcome(Ok(CallbackResult {
            consent_id: "consent-1".into(),
            installation_id: "inst-1".into(),
            redirect_url: None,
            link_error: None,
        }));

        match outcome {
            CallbackOutcome::Success { consent_id } => assert_eq!(consent_id, "consent-1"),
            other => panic!("expected Success, got: {other:?}"),
        }
    }

    #[tokio::test]
    async fn test_callback_respects_custom_expiration_days() {
        let server = MockServer::start().await;
        mount_link_token_get(&server, "ins_3").await;
        mount_exchange(&server).await;
        mount_item_get(&server, serde_json::Value::Null).await;

        let store = Arc::new(make_store());
        let record = make_pending_record("consent-custom-exp", Some("DEUTDEFF"));
        ConsentStore::<PlaidProviderData>::save(&*store, record)
            .await
            .unwrap();

        let client = Arc::new(PlaidClient::new_without_auth(&server.uri()));

        let custom_days: u64 = 30;
        let handler = PlaidCallbackHandler::new(client, store.clone(), custom_days);
        handler
            .process_callback("consent-custom-exp")
            .await
            .unwrap();

        let updated: ConsentRecord<PlaidProviderData> = store
            .get_by_id("consent-custom-exp")
            .await
            .unwrap()
            .unwrap();
        let expires = updated.expires_at().unwrap();
        let expected = Utc::now() + chrono::Duration::days(custom_days as i64);
        let diff = (expires - expected).num_seconds().abs();
        assert!(
            diff < 5,
            "expires_at should be ~{custom_days} days from now, diff was {diff}s"
        );
    }

    // ── Consent changed while Plaid was called ────────────────────

    /// What another request does to the consent while the callback waits on
    /// Plaid's `/item/get`.
    #[derive(Clone, Copy)]
    enum RacingWrite {
        Revoke,
        Delete,
    }

    /// Answers `/item/get` only after applying the racing write, so the write
    /// lands after the callback read the record and exchanged the token.
    struct RaceThenAnswer {
        store: Arc<TestStore>,
        race: RacingWrite,
    }

    impl wiremock::Respond for RaceThenAnswer {
        fn respond(&self, _request: &wiremock::Request) -> ResponseTemplate {
            futures::executor::block_on(async {
                match self.race {
                    RacingWrite::Revoke => {
                        let mut record: ConsentRecord<PlaidProviderData> =
                            self.store.get_by_id("consent-race").await.unwrap().unwrap();
                        record.set_revoked(Utc::now());
                        self.store.update(record).await.unwrap();
                    }
                    RacingWrite::Delete => {
                        ConsentStore::<PlaidProviderData>::delete(&*self.store, "consent-race")
                            .await
                            .unwrap();
                    }
                }
            });
            ResponseTemplate::new(200).set_body_json(item_get_body())
        }
    }

    fn item_get_body() -> serde_json::Value {
        serde_json::json!({
            "item": {
                "item_id": "item-sandbox-123",
                "institution_id": "ins_3",
                "error": null,
                "available_products": [],
                "billed_products": ["transactions"],
                "update_type": "background",
                "consent_expiration_time": null,
                "webhook": null
            },
            "request_id": "req-789"
        })
    }

    /// Expect the exchanged Item to be removed exactly once.
    async fn expect_item_removed(server: &MockServer) {
        Mock::given(method("POST"))
            .and(path("/item/remove"))
            .and(body_partial_json(
                serde_json::json!({ "access_token": "access-sandbox-new-token" }),
            ))
            .respond_with(
                ResponseTemplate::new(200).set_body_json(serde_json::json!({ "request_id": "r" })),
            )
            .expect(1)
            .mount(server)
            .await;
    }

    async fn callback_racing(
        race: RacingWrite,
    ) -> (Result<CallbackResult, DomainError>, Arc<TestStore>) {
        let store = Arc::new(make_store());
        ConsentStore::<PlaidProviderData>::save(&*store, make_pending_record("consent-race", None))
            .await
            .unwrap();

        let server = MockServer::start().await;
        mount_link_token_get(&server, "ins_3").await;
        mount_exchange(&server).await;
        Mock::given(method("POST"))
            .and(path("/item/get"))
            .respond_with(RaceThenAnswer {
                store: Arc::clone(&store),
                race,
            })
            .mount(&server)
            .await;
        expect_item_removed(&server).await;

        let client = Arc::new(PlaidClient::new_without_auth(&server.uri()));
        let handler = PlaidCallbackHandler::new(client, Arc::clone(&store), TEST_EXPIRATION_DAYS);
        (handler.process_callback("consent-race").await, store)
    }

    #[tokio::test]
    async fn test_callback_does_not_overwrite_a_concurrent_revoke() {
        let (result, store) = callback_racing(RacingWrite::Revoke).await;

        assert!(
            matches!(
                result,
                Err(DomainError::InvalidConsentStatus {
                    status: bdp_core::consent::ConsentStatus::Revoked,
                    ..
                })
            ),
            "{result:?}"
        );
        let record: ConsentRecord<PlaidProviderData> =
            store.get_by_id("consent-race").await.unwrap().unwrap();
        assert_eq!(record.status(), ConsentRecordStatus::Revoked);
        assert_eq!(record.provider_data.access_token, None);
        let by_item: Option<ConsentRecord<PlaidProviderData>> =
            store.get_by_provider_ref("item-sandbox-123").await.unwrap();
        assert!(by_item.is_none());
    }

    #[tokio::test]
    async fn test_callback_removes_the_item_of_a_concurrently_deleted_consent() {
        let (result, store) = callback_racing(RacingWrite::Delete).await;

        assert!(
            matches!(result, Err(DomainError::ConsentNotFound { .. })),
            "{result:?}"
        );
        let record: Option<ConsentRecord<PlaidProviderData>> =
            store.get_by_id("consent-race").await.unwrap();
        assert!(record.is_none());
    }

    #[tokio::test]
    async fn test_callback_removes_the_item_when_a_step_after_the_exchange_fails() {
        let server = MockServer::start().await;
        mount_link_token_get(&server, "ins_3").await;
        mount_exchange(&server).await;
        Mock::given(method("POST"))
            .and(path("/item/get"))
            .respond_with(ResponseTemplate::new(500))
            .mount(&server)
            .await;
        expect_item_removed(&server).await;

        let store = Arc::new(make_store());
        ConsentStore::<PlaidProviderData>::save(&*store, make_pending_record("consent-1", None))
            .await
            .unwrap();
        let client = Arc::new(PlaidClient::new_without_auth(&server.uri()));
        let handler = PlaidCallbackHandler::new(client, Arc::clone(&store), TEST_EXPIRATION_DAYS);

        let result = handler.process_callback("consent-1").await;
        assert!(
            matches!(result, Err(DomainError::ProviderError { .. })),
            "{result:?}"
        );
        let record: ConsentRecord<PlaidProviderData> =
            store.get_by_id("consent-1").await.unwrap().unwrap();
        assert_eq!(record.status(), ConsentRecordStatus::AwaitingAuthorization);
    }
}
