//! Hosted Teller Connect page and per-consent callback.
//!
//! Teller Connect is a client-side widget with no hosted redirect, so this
//! crate serves its own page that embeds the widget. On success the page POSTs
//! the enrollment access token to the per-consent callback, which validates the
//! institution, records the token, and marks the consent authorized.
//!
//! Both routes carry the `consent_id` as a query parameter. The id is a v4
//! UUID minted at `initialize` time and acts as the capability token for the
//! flow; the callback additionally requires the consent to still be in
//! `AwaitingAuthorization` and a working Teller access token.

use std::sync::Arc;

use base64::Engine;
use chrono::{Duration, Utc};
use ed25519_dalek::{Signature, Verifier, VerifyingKey};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use tracing::{info, warn};
use volo_http::http::StatusCode;
use volo_http::response::Response;
use volo_http::server::extract::Query;
use volo_http::server::route::{get, post, Router};
use volo_http::server::IntoResponse;
use volo_http::utils::Extension;

use bdp_core::consent::{
    changed_consent_error, record_status_to_domain, ConsentErrorCode, ConsentRecordStatus,
};
use bdp_core::integration::error::DomainError;
use bdp_core::integration::redirect::build_client_redirect;
use bdp_core::ConsentStore;
use bdp_metrics::http_limits::{with_request_limits, CALLBACK_BODY_LIMIT};

use crate::client::{TellerClient, TellerError};
use crate::integration::{accounts_with_ach_routing, TellerProviderData};

/// HTML page template embedded at compile time.
const CONNECT_PAGE_TEMPLATE: &str = include_str!("../resources/connect.html");

// ── Handler ──────────────────────────────────────────────────────────────────

/// Processes the hosted Connect page and its callback.
///
/// Generic over the consent store `S`. Holds the Teller client so the
/// callback can validate the enrollment and discover accounts.
pub struct TellerConnectHandler<S> {
    store: Arc<S>,
    client: Arc<TellerClient>,
    application_id: String,
    environment: String,
    /// Teller products requested at enrollment, prejoined as CSV for the
    /// Connect page template (names are validated CSV-safe by config).
    products_csv: String,
    /// Teller "Token Signing Key". When set, the callback verifies the
    /// enrollment signature; when `None`, signature verification is skipped.
    token_signing_key: Option<VerifyingKey>,
    /// Validity assigned to a consent at authorization, since Teller provides none.
    consent_expiry_secs: u64,
}

impl<S> TellerConnectHandler<S>
where
    S: ConsentStore<TellerProviderData>,
{
    /// Fails outside `sandbox` without a `token_signing_key`: the callback would
    /// then accept any working Teller token for any pending consent id.
    pub fn new(
        store: Arc<S>,
        client: Arc<TellerClient>,
        application_id: String,
        environment: String,
        products: &[String],
        token_signing_key: Option<VerifyingKey>,
        consent_expiry_secs: u64,
    ) -> anyhow::Result<Self> {
        if token_signing_key.is_none() && environment != "sandbox" {
            anyhow::bail!(
                "a Teller token signing key is required when environment is '{environment}'"
            );
        }
        Ok(Self {
            store,
            client,
            application_id,
            environment,
            products_csv: products.join(","),
            token_signing_key,
            consent_expiry_secs,
        })
    }

    /// Look up the consent's nonce and institution and render the Connect page
    /// for it. Serves the page with empty values if the consent is missing
    /// (the widget then shows its picker and the callback will reject it).
    async fn connect_page(&self, consent_id: &str, csp_nonce: &str) -> String {
        let (nonce, institution) = match self.store.get_by_id(consent_id).await {
            Ok(Some(record)) => (
                record.provider_data.nonce.unwrap_or_default(),
                record.provider_data.institution_id,
            ),
            _ => (String::new(), String::new()),
        };
        self.render_page(consent_id, &nonce, &institution, csp_nonce)
    }

    /// Render the Connect page with the widget configured for this consent.
    /// `nonce` is bound into the enrollment signature and echoed back by the
    /// page so the callback can verify it. `institution` preselects the bank
    /// in Teller Connect, skipping its institution picker. `csp_nonce` admits
    /// the page's inline script and style under [`connect_page_csp`].
    fn render_page(
        &self,
        consent_id: &str,
        nonce: &str,
        institution: &str,
        csp_nonce: &str,
    ) -> String {
        CONNECT_PAGE_TEMPLATE
            .replace("{application_id}", &html_escape(&self.application_id))
            .replace("{environment}", &html_escape(&self.environment))
            .replace("{products_csv}", &html_escape(&self.products_csv))
            .replace("{consent_id}", &html_escape(consent_id))
            .replace("{nonce}", &html_escape(nonce))
            .replace("{institution}", &html_escape(institution))
            .replace("{csp_nonce}", &html_escape(csp_nonce))
    }

    /// Ingest the enrollment access token and finalize the consent.
    ///
    /// Returns the URL to redirect the user's browser to (the client app's
    /// redirect with the standard `consentId`/`installationId`/`success`
    /// params), or a [`DomainError`] when the consent cannot be resolved or the
    /// callback does not carry a verified, working Teller access token.
    async fn process_callback(
        &self,
        consent_id: &str,
        access_token: String,
        user_id: Option<String>,
        enrollment_id: Option<String>,
        signatures: Vec<String>,
    ) -> Result<String, DomainError> {
        let mut record = self.store.get_by_id(consent_id).await?.ok_or_else(|| {
            DomainError::ConsentNotFound {
                consent_id: consent_id.to_string(),
            }
        })?;

        // Idempotent: a duplicate callback / page refresh re-emits the redirect.
        if record.status() == ConsentRecordStatus::Authorized {
            info!(%consent_id, "Teller consent already authorized — re-emitting redirect");
            return build_client_redirect(
                record.redirect_url.as_str(),
                consent_id,
                &record.installation_id,
                true,
                None,
            );
        }

        if record.status() != ConsentRecordStatus::AwaitingAuthorization {
            return Err(DomainError::InvalidConsentStatus {
                consent_id: consent_id.to_string(),
                status: record_status_to_domain(&record.status()),
            });
        }

        // Built before any Teller call, so a refused stored redirect URL leaves
        // the consent pending and no enrollment behind.
        let success_redirect = build_client_redirect(
            record.redirect_url.as_str(),
            consent_id,
            &record.installation_id,
            true,
            None,
        )?;

        // When a Token Signing Key is configured, cryptographically verify the
        // enrollment signature before trusting the access token. This binds the
        // token to our per-consent nonce and defends against forged/replayed
        // callback POSTs. Done before any API call so a forgery costs nothing.
        if let Some(ref key) = self.token_signing_key {
            let (Some(uid), Some(eid)) = (user_id.as_deref(), enrollment_id.as_deref()) else {
                warn!(%consent_id, "Teller callback: missing user_id/enrollment_id for signature verification");
                return Err(callback_rejected());
            };
            let nonce = record.provider_data.nonce.clone().unwrap_or_default();
            if !verify_enrollment_signature(
                key,
                &nonce,
                &access_token,
                uid,
                eid,
                &self.environment,
                &signatures,
            ) {
                warn!(%consent_id, "Teller callback: enrollment signature verification failed");
                return Err(callback_rejected());
            }
            info!(%consent_id, "Teller enrollment signature verified");
        }

        // List accounts to validate the token and learn the enrollment id and
        // the institution the user actually selected in Teller Connect.
        let accounts = match self.client.list_accounts(&access_token).await {
            Ok(accounts) => accounts,
            Err(
                e @ TellerError::Api {
                    http_status: 401 | 403,
                    ..
                },
            ) => {
                warn!(%consent_id, error = %e, "Teller callback: access token refused by Teller");
                return Err(callback_rejected());
            }
            Err(e) => {
                warn!(%consent_id, error = %e, "Teller callback: list_accounts failed");
                return Err(DomainError::ProviderError {
                    message: "Teller account lookup failed".into(),
                });
            }
        };

        let Some(first) = accounts.first() else {
            warn!(%consent_id, "Teller callback: enrollment returned no accounts");
            return self
                .mark_error(
                    record,
                    ConsentErrorCode::ProviderError,
                    "Teller enrollment returned no accounts".to_string(),
                )
                .await;
        };

        // The consent was created for a specific Teller institution (preselected
        // in Connect); reject the enrollment if the user ended up on another one.
        if first.institution.id != record.institution_id {
            warn!(
                %consent_id,
                expected = %record.institution_id,
                actual = %first.institution.id,
                "Teller callback: user selected an unexpected institution; revoking",
            );
            // Best-effort revoke so we do not retain access to the wrong bank.
            let _ = self.client.delete_enrollment(&access_token).await;
            let actual = first.institution.id.clone();
            let expected = record.institution_id.clone();
            return self
                .mark_error(
                    record,
                    ConsentErrorCode::UnsupportedInstitution,
                    format!("selected institution '{actual}' does not match expected '{expected}'"),
                )
                .await;
        }

        let enrollment_id = first.enrollment_id.clone();

        // Store only accounts that can resolve a bank identifier — the same
        // rule `list_accounts` serves — so the consent never advertises
        // accounts it cannot process. Empty after filtering means the
        // enrollment cannot supply routing numbers at all (verify product
        // missing), which is unrecoverable without re-linking.
        let usable_accounts = match accounts_with_ach_routing(
            &self.client,
            &access_token,
            &accounts,
        )
        .await
        {
            Ok(usable) => usable,
            Err(e) => {
                warn!(%consent_id, error = %e, "Teller callback: account details lookup failed");
                return self
                    .mark_error(
                        record,
                        ConsentErrorCode::ProviderError,
                        format!("Teller account details lookup failed: {e}"),
                    )
                    .await;
            }
        };
        if usable_accounts.is_empty() {
            warn!(%consent_id, "Teller callback: no accounts with ACH routing numbers");
            return self
                .mark_error(
                    record,
                    ConsentErrorCode::ProviderError,
                    "Teller enrollment has no accounts with ACH routing numbers \
                     (verify product missing?)"
                        .to_string(),
                )
                .await;
        }
        let account_ids: Vec<String> = usable_accounts.iter().map(|a| a.id.clone()).collect();

        let read_at = record.updated_at;
        record.provider_data.access_token = Some(access_token.clone());
        record.provider_data.enrollment_id = Some(enrollment_id.clone());
        record.provider_data.user_id = user_id;
        record.provider_data.institution_id = first.institution.id.clone();
        record.provider_data.available_account_ids = account_ids;
        // Teller enrollments don't expire; assign our own expiry at authorization.
        let now = Utc::now();
        // Config-derived; saturate rather than wrap so an absurd value means
        // "far future" instead of "already expired".
        let expiry = i64::try_from(self.consent_expiry_secs).unwrap_or(i64::MAX);
        let expires_at = now + Duration::seconds(expiry);
        record.set_authorized(now, expires_at);
        if !self.store.update_if_unchanged(record, read_at).await? {
            // A duplicate submit of this enrollment may have won the write; the
            // consent then holds this enrollment, so it must not be deleted.
            let current = self.store.get_by_id(consent_id).await.inspect_err(|e| {
                warn!(%consent_id, %enrollment_id, error = %e, "Teller callback: consent unreadable after a lost write, the enrollment is left in place");
            })?;
            if let Some(current) = current {
                if current.status() == ConsentRecordStatus::Authorized
                    && current.provider_data.enrollment_id.as_ref() == Some(&enrollment_id)
                {
                    info!(%consent_id, "Teller consent authorized by a duplicate callback — re-emitting redirect");
                    return build_client_redirect(
                        current.redirect_url.as_str(),
                        consent_id,
                        &current.installation_id,
                        true,
                        None,
                    );
                }
            }
            // The consent changed (revoked, deleted) while this enrollment was
            // validated: nothing will hold it, so remove it at Teller.
            if let Err(e) = self.client.delete_enrollment(&access_token).await {
                warn!(%consent_id, error = %e, "Teller callback: could not delete the enrollment of a consent that changed");
            }
            return Err(changed_consent_error(self.store.as_ref(), consent_id).await);
        }

        // Index the enrollment id so webhook events can find this consent.
        self.store
            .set_provider_ref(&enrollment_id, consent_id)
            .await?;

        info!(%consent_id, %enrollment_id, "Teller consent authorized via callback");
        Ok(success_redirect)
    }

    /// Mark the consent as errored and return the failure redirect.
    async fn mark_error(
        &self,
        mut record: bdp_core::consent::ConsentRecord<TellerProviderData>,
        code: ConsentErrorCode,
        detail: String,
    ) -> Result<String, DomainError> {
        let consent_id = record.consent_id.clone();
        let installation_id = record.installation_id.clone();
        let redirect_url = record.redirect_url.clone();
        let read_at = record.updated_at;
        record.set_error(Utc::now(), code, detail);
        if !self.store.update_if_unchanged(record, read_at).await? {
            return Err(changed_consent_error(self.store.as_ref(), &consent_id).await);
        }
        build_client_redirect(
            redirect_url.as_str(),
            &consent_id,
            &installation_id,
            false,
            Some(code.as_redirect_str()),
        )
    }
}

/// The one answer to a callback without a verified, accepted Teller token;
/// the reason is logged, not returned.
fn callback_rejected() -> DomainError {
    DomainError::InvalidRequest {
        message: "Teller callback rejected".into(),
    }
}

// ── HTTP wiring ──────────────────────────────────────────────────────────────

/// Query parameters for both the page and the callback.
#[derive(Debug, Deserialize)]
pub struct ConsentQuery {
    pub consent_id: String,
}

/// JSON body POSTed by the Connect page on success.
#[derive(Debug, Deserialize)]
struct CallbackBody {
    access_token: String,
    #[serde(default)]
    user_id: Option<String>,
    #[serde(default)]
    enrollment_id: Option<String>,
    /// Ed25519 enrollment signatures from Teller Connect (present when a nonce
    /// was supplied). Verified against the Token Signing Key.
    #[serde(default)]
    signatures: Vec<String>,
}

/// JSON response returned to the Connect page.
#[derive(Debug, Serialize)]
struct CallbackResponse {
    success: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    redirect: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    error: Option<String>,
}

/// Shared handler state injected via `Extension`.
pub struct ConnectState<S> {
    pub handler: Arc<TellerConnectHandler<S>>,
}

/// Build the volo-http `Router` for the Connect page and callback.
pub fn connect_router<S>(handler: Arc<TellerConnectHandler<S>>) -> Router
where
    S: ConsentStore<TellerProviderData> + 'static,
{
    let state = Arc::new(ConnectState { handler });
    let router = Router::new()
        .route("/connect", get(handle_connect_page::<S>))
        .route("/callback", post(handle_callback::<S>))
        .layer(Extension(state));
    with_request_limits(router, CALLBACK_BODY_LIMIT)
}

/// `GET /connect?consent_id=...` — serve the Teller Connect page.
async fn handle_connect_page<S>(
    Extension(state): Extension<Arc<ConnectState<S>>>,
    Query(query): Query<ConsentQuery>,
) -> impl IntoResponse
where
    S: ConsentStore<TellerProviderData> + 'static,
{
    let csp_nonce = uuid::Uuid::new_v4().simple().to_string();
    let html = state
        .handler
        .connect_page(&query.consent_id, &csp_nonce)
        .await;
    Response::builder()
        .status(StatusCode::OK)
        .header("content-type", "text/html; charset=utf-8")
        .header("content-security-policy", connect_page_csp(&csp_nonce))
        .header("x-frame-options", "DENY")
        .body(html)
        .unwrap_or_else(|_| {
            Response::builder()
                .status(StatusCode::INTERNAL_SERVER_ERROR)
                .header("content-type", "text/plain; charset=utf-8")
                .header("x-content-type-options", "nosniff")
                .body("Internal error".to_string())
                .expect("static error response is valid")
        })
}

/// The Connect page's policy: Teller's loader from its CDN and the page's own
/// nonced inline script and style, Teller's widget frame, the callback POST.
fn connect_page_csp(nonce: &str) -> String {
    format!(
        "default-src 'none'; script-src https://cdn.teller.io 'nonce-{nonce}'; \
         style-src 'nonce-{nonce}'; connect-src 'self'; \
         frame-src https://teller.io https://*.teller.io; \
         base-uri 'none'; form-action 'none'; frame-ancestors 'none'"
    )
}

/// `POST /callback?consent_id=...` — ingest the enrollment access token.
async fn handle_callback<S>(
    Extension(state): Extension<Arc<ConnectState<S>>>,
    Query(query): Query<ConsentQuery>,
    body: String,
) -> impl IntoResponse
where
    S: ConsentStore<TellerProviderData> + 'static,
{
    let parsed: CallbackBody = match serde_json::from_str(&body) {
        Ok(b) => b,
        Err(e) => {
            warn!(consent_id = ?query.consent_id, error = ?e.to_string(), "Teller callback body is invalid");
            return json_response(
                StatusCode::BAD_REQUEST,
                &CallbackResponse {
                    success: false,
                    redirect: None,
                    error: Some("invalid callback body".to_string()),
                },
            );
        }
    };

    match state
        .handler
        .process_callback(
            &query.consent_id,
            parsed.access_token,
            parsed.user_id,
            parsed.enrollment_id,
            parsed.signatures,
        )
        .await
    {
        Ok(redirect) => json_response(
            StatusCode::OK,
            &CallbackResponse {
                success: true,
                redirect: Some(redirect),
                error: None,
            },
        ),
        Err(e) => {
            // Debug-escaped: both can carry the caller's query value.
            warn!(consent_id = ?query.consent_id, error = ?e.to_string(), "Teller callback failed");
            let status = match e {
                DomainError::ProviderError { .. } => StatusCode::BAD_GATEWAY,
                _ => StatusCode::BAD_REQUEST,
            };
            json_response(
                status,
                &CallbackResponse {
                    success: false,
                    redirect: None,
                    error: Some(CALLBACK_FAILED.to_string()),
                },
            )
        }
    }
}

/// Shown to the browser for every failed callback; the cause goes to the log.
const CALLBACK_FAILED: &str = "The bank connection could not be completed.";

/// Serialize a [`CallbackResponse`] into an HTTP JSON response.
fn json_response(status: StatusCode, body: &CallbackResponse) -> Response<String> {
    let json = serde_json::to_string(body)
        .unwrap_or_else(|_| r#"{"success":false,"error":"serialization failed"}"#.to_string());
    Response::builder()
        .status(status)
        .header("content-type", "application/json")
        .header("x-content-type-options", "nosniff")
        .body(json)
        .unwrap_or_else(|_| {
            Response::builder()
                .status(StatusCode::INTERNAL_SERVER_ERROR)
                .header("content-type", "application/json")
                .header("x-content-type-options", "nosniff")
                .body(r#"{"success":false}"#.to_string())
                .expect("static error response is valid")
        })
}

/// Verify a Teller Connect enrollment signature.
///
/// Teller signs `nonce.accessToken.userId.enrollmentId.environment` with
/// Ed25519 ("with a SHA-256 digest" per Teller's docs). Teller ships no
/// reference verifier and the exact construction is under-specified, so we
/// accept a signature that verifies either over the SHA-256 digest of the
/// message or over the raw message bytes — both require Teller's private key,
/// so trying both does not weaken the check. Multiple signatures may be present
/// during key rotation; any one verifying is sufficient.
fn verify_enrollment_signature(
    key: &VerifyingKey,
    nonce: &str,
    access_token: &str,
    user_id: &str,
    enrollment_id: &str,
    environment: &str,
    signatures: &[String],
) -> bool {
    let message = format!("{nonce}.{access_token}.{user_id}.{enrollment_id}.{environment}");
    let digest = Sha256::digest(message.as_bytes());
    let candidates: [&[u8]; 2] = [&digest[..], message.as_bytes()];

    signatures.iter().any(|s| {
        let Ok(raw) = base64::engine::general_purpose::STANDARD.decode(s.trim()) else {
            return false;
        };
        let Ok(sig) = Signature::from_slice(&raw) else {
            return false;
        };
        candidates.iter().any(|m| key.verify(m, &sig).is_ok())
    })
}

/// Minimal HTML escaping for values interpolated into the Connect page.
fn html_escape(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
        .replace('\'', "&#x27;")
}

#[cfg(test)]
mod tests {
    use super::*;

    use std::sync::atomic::{AtomicBool, Ordering};

    use bdp_core::consent::{
        AwaitingAuthorizationConsentState, ConsentRecord, ConsentRecordState, ConsentStore,
    };
    use bdp_core::integration::bank_identifier::BankIdentifierScheme;
    use bdp_kv_store::NamespaceConfig;
    use bdp_kv_store_inmemory::{InMemoryBackend, InMemoryNamespace};
    use bdp_store::ConsentStoreKv;
    use ed25519_dalek::{Signer, SigningKey};

    use crate::client::TellerClient;

    type TestStore = ConsentStoreKv<InMemoryNamespace>;

    /// Sign the SHA-256 digest of the Teller enrollment message with `key` and
    /// return the base64 signature, mirroring what Teller Connect produces.
    fn sign_enrollment(
        key: &SigningKey,
        nonce: &str,
        access_token: &str,
        user_id: &str,
        enrollment_id: &str,
        environment: &str,
    ) -> String {
        let msg = format!("{nonce}.{access_token}.{user_id}.{enrollment_id}.{environment}");
        let digest = Sha256::digest(msg.as_bytes());
        let sig = key.sign(&digest);
        base64::engine::general_purpose::STANDARD.encode(sig.to_bytes())
    }

    /// Mount a `GET /accounts/{id}/details` stub with the given ACH routing.
    async fn mock_details(server: &wiremock::MockServer, account_id: &str, ach: Option<&str>) {
        use wiremock::matchers::{method, path};
        use wiremock::{Mock, ResponseTemplate};
        Mock::given(method("GET"))
            .and(path(format!("/accounts/{account_id}/details")))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "account_id": account_id,
                "routing_numbers": { "ach": ach, "wire": null }
            })))
            .mount(server)
            .await;
    }

    fn make_store() -> Arc<TestStore> {
        let backend = InMemoryBackend::open(&[
            NamespaceConfig::new("consent_records"),
            NamespaceConfig::new("pending_index"),
            NamespaceConfig::new("provider_ref_index"),
        ]);
        Arc::new(ConsentStoreKv::new(
            backend.namespace("consent_records"),
            backend.namespace("pending_index"),
            backend.namespace("provider_ref_index"),
        ))
    }

    fn make_handler(store: Arc<TestStore>, base_url: &str) -> TellerConnectHandler<TestStore> {
        make_handler_with_key(store, base_url, None)
    }

    fn make_handler_with_key(
        store: Arc<TestStore>,
        base_url: &str,
        token_signing_key: Option<VerifyingKey>,
    ) -> TellerConnectHandler<TestStore> {
        TellerConnectHandler::new(
            store,
            Arc::new(TellerClient::new_without_cert(base_url)),
            "app_test".to_string(),
            "sandbox".to_string(),
            &["transactions".to_string(), "verify".to_string()],
            token_signing_key,
            7_776_000,
        )
        .unwrap()
    }

    #[test]
    fn handler_requires_a_signing_key_outside_sandbox() {
        let result = TellerConnectHandler::new(
            make_store(),
            Arc::new(TellerClient::new_without_cert("http://127.0.0.1:1")),
            "app_test".to_string(),
            "production".to_string(),
            &["transactions".to_string(), "verify".to_string()],
            None,
            7_776_000,
        );
        assert_eq!(
            result.err().map(|e| e.to_string()).as_deref(),
            Some("a Teller token signing key is required when environment is 'production'")
        );
    }

    fn pending_record(consent_id: &str) -> ConsentRecord<TellerProviderData> {
        ConsentRecord {
            consent_id: consent_id.to_string(),
            institution_id: "chase".to_string(),
            installation_id: "inst-1".to_string(),
            redirect_url: "https://app.example.com/done".parse().unwrap(),
            provider_data: TellerProviderData {
                access_token: None,
                enrollment_id: None,
                user_id: None,
                institution_id: "chase".to_string(),
                available_account_ids: vec![],
                consent_id: Some(consent_id.to_string()),
                nonce: Some("test-nonce".to_string()),
            },
            features: vec![],
            processing_version: Default::default(),
            bank_identifiers: Default::default(),
            bank_identifier_scheme: BankIdentifierScheme::Aba,
            created_at: Utc::now(),
            updated_at: Utc::now(),
            state: ConsentRecordState::AwaitingAuthorization(AwaitingAuthorizationConsentState {
                provider_ref: String::new(),
                authorization_url_expires_at: Utc::now() + Duration::days(1),
            }),
        }
    }

    #[test]
    fn render_page_injects_config_and_consent_id() {
        let store = make_store();
        let handler = make_handler(store, "https://api.example.com");
        let html = handler.render_page("consent-123", "nonce-xyz", "chase", "csp-nonce");
        assert!(html.contains("app_test"));
        assert!(html.contains("sandbox"));
        assert!(html.contains(r#"products: "transactions,verify".split(",")"#));
        assert!(html.contains("consent-123"));
        assert!(html.contains("nonce-xyz"));
        assert!(!html.contains("{consent_id}"));
        assert!(!html.contains("{nonce}"));
        assert!(!html.contains("{products_csv}"));
        assert!(!html.contains("{institution}"));
    }

    /// A provided institution is injected so the widget skips its picker and
    /// opens directly on that bank.
    #[test]
    fn render_page_with_institution_preselects_bank() {
        let store = make_store();
        let handler = make_handler(store, "https://api.example.com");
        let html = handler.render_page("consent-123", "nonce-xyz", "chase", "csp-nonce");
        assert!(html.contains(r#"var institution = "chase";"#));
        assert!(!html.contains("{institution}"));
    }

    /// An unknown institution renders an empty value so the widget falls back
    /// to its own picker instead of receiving a bogus preselection.
    #[test]
    fn render_page_with_empty_institution_keeps_picker() {
        let store = make_store();
        let handler = make_handler(store, "https://api.example.com");
        let html = handler.render_page("consent-123", "nonce-xyz", "", "csp-nonce");
        assert!(html.contains(r#"var institution = "";"#));
        assert!(!html.contains("{institution}"));
    }

    async fn json_400(response: Response) -> String {
        assert_eq!(response.status(), StatusCode::BAD_REQUEST);
        assert_eq!(response.headers()["content-type"], "application/json");
        assert_eq!(response.headers()["x-content-type-options"], "nosniff");
        volo_http::body::BodyConversion::into_string(response.into_body())
            .await
            .expect("utf-8")
    }

    /// Neither the parser's nor the domain's wording reaches the browser.
    #[tokio::test]
    async fn failed_callbacks_answer_fixed_json_errors() {
        let handler = Arc::new(make_handler(make_store(), "https://api.example.com"));
        let state = Arc::new(ConnectState { handler });
        let query = || {
            Query(ConsentQuery {
                consent_id: "<script>alert(1)</script>".to_string(),
            })
        };

        let malformed = handle_callback(Extension(Arc::clone(&state)), query(), "{".to_string())
            .await
            .into_response();
        assert_eq!(
            json_400(malformed).await,
            r#"{"success":false,"error":"invalid callback body"}"#
        );

        let unknown = handle_callback(
            Extension(state),
            query(),
            r#"{"access_token":"tok"}"#.to_string(),
        )
        .await
        .into_response();
        assert_eq!(
            json_400(unknown).await,
            r#"{"success":false,"error":"The bank connection could not be completed."}"#
        );
    }

    /// The page's inline script runs only under the nonce its policy names.
    #[tokio::test]
    async fn connect_page_is_served_under_a_nonced_csp_and_never_framed() {
        let handler = Arc::new(make_handler(make_store(), "https://api.example.com"));
        let response = handle_connect_page(
            Extension(Arc::new(ConnectState { handler })),
            Query(ConsentQuery {
                consent_id: "consent-123".to_string(),
            }),
        )
        .await
        .into_response();

        let headers = response.headers();
        assert_eq!(headers["x-frame-options"], "DENY");
        let csp = headers["content-security-policy"]
            .to_str()
            .expect("ascii")
            .to_string();
        let nonce = csp
            .split("'nonce-")
            .nth(1)
            .and_then(|rest| rest.split('\'').next())
            .expect("a nonce")
            .to_string();
        assert_eq!(nonce.len(), 32);
        assert_eq!(
            csp,
            format!(
                "default-src 'none'; script-src https://cdn.teller.io 'nonce-{nonce}'; \
                 style-src 'nonce-{nonce}'; connect-src 'self'; \
         frame-src https://teller.io https://*.teller.io; \
                 base-uri 'none'; form-action 'none'; frame-ancestors 'none'"
            )
        );
        let html = volo_http::body::BodyConversion::into_string(response.into_body())
            .await
            .expect("utf-8");
        assert_eq!(html.matches(&format!(r#"nonce="{nonce}""#)).count(), 2);
        assert!(!html.contains("{csp_nonce}"));
    }

    /// A record stored with a script redirect URL (before that was refused at
    /// creation) gets no redirect back and stays pending, with no Teller call.
    #[tokio::test]
    async fn callback_for_a_stored_script_redirect_returns_no_redirect() {
        let store = make_store();
        let mut record = pending_record("c-js");
        record.redirect_url = "javascript:alert(document.domain)".parse().unwrap();
        ConsentStore::<TellerProviderData>::save(&*store, record)
            .await
            .unwrap();
        let handler = Arc::new(make_handler(store.clone(), "http://127.0.0.1:1"));

        let response = handle_callback(
            Extension(Arc::new(ConnectState { handler })),
            Query(ConsentQuery {
                consent_id: "c-js".to_string(),
            }),
            r#"{"access_token": "test-token"}"#.to_string(),
        )
        .await
        .into_response();

        assert_eq!(response.status(), StatusCode::BAD_REQUEST);
        let body = volo_http::body::BodyConversion::into_string(response.into_body())
            .await
            .unwrap();
        let body: serde_json::Value = serde_json::from_str(&body).unwrap();
        assert_eq!(body["success"], false);
        assert!(body.get("redirect").is_none(), "{body}");
        let stored: ConsentRecord<TellerProviderData> =
            store.get_by_id("c-js").await.unwrap().unwrap();
        assert_eq!(stored.status(), ConsentRecordStatus::AwaitingAuthorization);
        assert_eq!(stored.provider_data.access_token, None);
    }

    #[tokio::test]
    async fn callback_missing_consent_is_not_found() {
        let store = make_store();
        let handler = make_handler(store, "https://api.example.com");
        let result = handler
            .process_callback("nope", "tok".to_string(), None, None, vec![])
            .await;
        assert!(matches!(result, Err(DomainError::ConsentNotFound { .. })));
    }

    #[tokio::test]
    async fn callback_for_a_failed_consent_reports_its_status() {
        let store = make_store();
        let mut record = pending_record("c-err");
        record.set_error(
            Utc::now(),
            ConsentErrorCode::ProviderError,
            "boom".to_string(),
        );
        ConsentStore::<TellerProviderData>::save(&*store, record)
            .await
            .unwrap();
        let handler = make_handler(store, "http://127.0.0.1:1");

        let result = handler
            .process_callback("c-err", "tok".to_string(), None, None, vec![])
            .await;

        assert!(
            matches!(
                result,
                Err(DomainError::InvalidConsentStatus {
                    status: bdp_core::consent::ConsentStatus::Error,
                    ..
                })
            ),
            "got: {result:?}"
        );
    }

    /// A store whose conditional writes always lose, as when the consent is
    /// revoked while the callback runs. The record it holds, if any, is
    /// stored first, as by the concurrent request that won.
    struct LosingStore(
        Arc<TestStore>,
        Option<ConsentRecord<TellerProviderData>>,
        /// Set by the lost write: reads fail from then on.
        Option<AtomicBool>,
    );

    impl ConsentStore<TellerProviderData> for LosingStore {
        async fn save(&self, record: ConsentRecord<TellerProviderData>) -> Result<(), DomainError> {
            self.0.save(record).await
        }
        async fn get_by_id(
            &self,
            consent_id: &str,
        ) -> Result<Option<ConsentRecord<TellerProviderData>>, DomainError> {
            if self
                .2
                .as_ref()
                .is_some_and(|lost| lost.load(Ordering::SeqCst))
            {
                return Err(DomainError::Internal {
                    message: "store unavailable".into(),
                });
            }
            self.0.get_by_id(consent_id).await
        }
        async fn find_pending_by_installation_and_institution(
            &self,
            installation_id: &str,
            institution_id: &str,
        ) -> Result<Option<ConsentRecord<TellerProviderData>>, DomainError> {
            self.0
                .find_pending_by_installation_and_institution(installation_id, institution_id)
                .await
        }
        async fn update(
            &self,
            record: ConsentRecord<TellerProviderData>,
        ) -> Result<(), DomainError> {
            self.0.update(record).await
        }
        async fn update_if_unchanged(
            &self,
            _record: ConsentRecord<TellerProviderData>,
            _expected_updated_at: chrono::DateTime<Utc>,
        ) -> Result<bool, DomainError> {
            if let Some(winner) = &self.1 {
                self.0.update(winner.clone()).await?;
            }
            if let Some(lost) = &self.2 {
                lost.store(true, Ordering::SeqCst);
            }
            Ok(false)
        }
        async fn delete(&self, consent_id: &str) -> Result<(), DomainError> {
            ConsentStore::<TellerProviderData>::delete(&*self.0, consent_id).await
        }
        async fn list_all(&self) -> Result<Vec<ConsentRecord<TellerProviderData>>, DomainError> {
            self.0.list_all().await
        }
        async fn find_by<F>(
            &self,
            predicate: F,
        ) -> Result<Option<ConsentRecord<TellerProviderData>>, DomainError>
        where
            F: Fn(&ConsentRecord<TellerProviderData>) -> bool + Send + Sync,
        {
            self.0.find_by(predicate).await
        }
        async fn set_provider_ref(
            &self,
            provider_ref: &str,
            consent_id: &str,
        ) -> Result<(), DomainError> {
            ConsentStore::<TellerProviderData>::set_provider_ref(&*self.0, provider_ref, consent_id)
                .await
        }
        async fn get_by_provider_ref(
            &self,
            provider_ref: &str,
        ) -> Result<Option<ConsentRecord<TellerProviderData>>, DomainError> {
            self.0.get_by_provider_ref(provider_ref).await
        }
        async fn delete_provider_ref(&self, provider_ref: &str) -> Result<(), DomainError> {
            ConsentStore::<TellerProviderData>::delete_provider_ref(&*self.0, provider_ref).await
        }
    }

    /// Run the callback of `test-token` (enrollment `enr_1`) for the pending
    /// `consent_id`, losing its write to `winner` if given, against a Teller
    /// that expects `deletes` enrollment deletions.
    async fn callback_losing_the_write(
        consent_id: &str,
        winner: Option<ConsentRecord<TellerProviderData>>,
        unreadable: bool,
        deletes: u64,
    ) -> (Arc<TestStore>, Result<String, DomainError>) {
        use wiremock::matchers::{method, path};
        use wiremock::{Mock, MockServer, ResponseTemplate};

        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/accounts"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!([
                {
                    "id": "acc_1",
                    "enrollment_id": "enr_1",
                    "name": "Checking",
                    "type": "depository",
                    "currency": "USD",
                    "last_four": "1234",
                    "institution": { "id": "chase", "name": "Chase" }
                }
            ])))
            .mount(&server)
            .await;
        mock_details(&server, "acc_1", Some("021000021")).await;
        Mock::given(method("DELETE"))
            .and(path("/accounts"))
            .respond_with(ResponseTemplate::new(204))
            .expect(deletes)
            .mount(&server)
            .await;

        let inner = make_store();
        ConsentStore::<TellerProviderData>::save(&*inner, pending_record(consent_id))
            .await
            .expect("seed the pending consent");
        let handler = TellerConnectHandler::new(
            Arc::new(LosingStore(
                Arc::clone(&inner),
                winner,
                unreadable.then(AtomicBool::default),
            )),
            Arc::new(TellerClient::new_without_cert(&server.uri())),
            "app_test".to_string(),
            "sandbox".to_string(),
            &["transactions".to_string(), "verify".to_string()],
            None,
            7_776_000,
        )
        .expect("sandbox handler");

        let result = handler
            .process_callback(consent_id, "test-token".to_string(), None, None, vec![])
            .await;
        (inner, result)
    }

    fn authorized_record(
        consent_id: &str,
        access_token: &str,
        enrollment_id: &str,
    ) -> ConsentRecord<TellerProviderData> {
        let mut record = pending_record(consent_id);
        record.provider_data.access_token = Some(access_token.to_string());
        record.provider_data.enrollment_id = Some(enrollment_id.to_string());
        record.set_authorized(Utc::now(), Utc::now() + Duration::days(90));
        record
    }

    /// An authorize write that loses to a concurrent change removes the
    /// enrollment it validated, so no live Teller access is left behind.
    #[tokio::test]
    async fn callback_that_loses_the_write_deletes_the_enrollment() {
        let (inner, result) = callback_losing_the_write("c-lost", None, false, 1).await;

        assert!(result.is_err(), "{result:?}");
        let stored: ConsentRecord<TellerProviderData> =
            inner.get_by_id("c-lost").await.unwrap().unwrap();
        assert_eq!(stored.status(), ConsentRecordStatus::AwaitingAuthorization);
    }

    /// A double submit whose second request loses the write to the first
    /// answers as for an authorized consent and keeps the enrollment.
    #[tokio::test]
    async fn duplicate_callback_that_loses_the_write_keeps_the_enrollment() {
        let winner = authorized_record("c-dup", "test-token", "enr_1");
        let (store, result) = callback_losing_the_write("c-dup", Some(winner), false, 0).await;

        assert_eq!(
            result.expect("the success redirect"),
            "https://app.example.com/done?consentId=c-dup&installationId=inst-1&success=true"
        );
        let stored: ConsentRecord<TellerProviderData> = store
            .get_by_id("c-dup")
            .await
            .expect("store read")
            .expect("consent kept");
        assert_eq!(stored.status(), ConsentRecordStatus::Authorized);
        assert_eq!(
            stored.provider_data.access_token.as_deref(),
            Some("test-token")
        );
        assert_eq!(stored.provider_data.enrollment_id.as_deref(), Some("enr_1"));
    }

    /// A write lost to a consent authorized with another enrollment leaves
    /// this one held by nothing, so it is removed.
    #[tokio::test]
    async fn callback_that_loses_the_write_to_another_enrollment_deletes_its_own() {
        let winner = authorized_record("c-other", "other-token", "enr_2");
        let (store, result) = callback_losing_the_write("c-other", Some(winner), false, 1).await;

        assert!(
            matches!(
                result,
                Err(DomainError::InvalidConsentStatus {
                    status: bdp_core::consent::ConsentStatus::Active,
                    ..
                })
            ),
            "{result:?}"
        );
        let stored: ConsentRecord<TellerProviderData> = store
            .get_by_id("c-other")
            .await
            .expect("store read")
            .expect("consent kept");
        assert_eq!(stored.provider_data.enrollment_id.as_deref(), Some("enr_2"));
    }

    /// A store that cannot be read after the lost write cannot rule out a
    /// duplicate submit holding the enrollment, so the enrollment is kept.
    #[tokio::test]
    async fn callback_that_loses_the_write_and_cannot_read_keeps_the_enrollment() {
        let winner = authorized_record("c-unread", "test-token", "enr_1");
        let (_, result) = callback_losing_the_write("c-unread", Some(winner), true, 0).await;

        assert!(
            matches!(result, Err(DomainError::Internal { .. })),
            "{result:?}"
        );
    }

    #[tokio::test]
    async fn callback_success_authorizes_and_indexes_enrollment() {
        use wiremock::matchers::{method, path};
        use wiremock::{Mock, MockServer, ResponseTemplate};

        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/accounts"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!([
                {
                    "id": "acc_1",
                    "enrollment_id": "enr_1",
                    "name": "Checking",
                    "type": "depository",
                    "currency": "USD",
                    "last_four": "1234",
                    "institution": { "id": "chase", "name": "Chase" }
                }
            ])))
            .mount(&server)
            .await;
        mock_details(&server, "acc_1", Some("021000021")).await;

        let store = make_store();
        ConsentStore::<TellerProviderData>::save(&*store, pending_record("c-1"))
            .await
            .unwrap();

        let handler = make_handler(store.clone(), &server.uri());
        let redirect = handler
            .process_callback(
                "c-1",
                "test-token".to_string(),
                Some("usr_1".to_string()),
                None,
                vec![],
            )
            .await
            .unwrap();

        assert!(redirect.contains("consentId=c-1"));
        assert!(redirect.contains("success=true"));

        let updated: ConsentRecord<TellerProviderData> =
            store.get_by_id("c-1").await.unwrap().unwrap();
        assert_eq!(updated.status(), ConsentRecordStatus::Authorized);
        assert_eq!(
            updated.provider_data.access_token.as_deref(),
            Some("test-token")
        );
        assert_eq!(
            updated.provider_data.enrollment_id.as_deref(),
            Some("enr_1")
        );
        assert_eq!(updated.provider_data.available_account_ids, vec!["acc_1"]);

        // Enrollment id is indexed for webhook lookups.
        let by_ref: Option<ConsentRecord<TellerProviderData>> =
            store.get_by_provider_ref("enr_1").await.unwrap();
        assert_eq!(by_ref.map(|r| r.consent_id), Some("c-1".to_string()));
    }

    /// Only accounts that can resolve a bank identifier are stored, so the
    /// consent never advertises accounts it cannot process.
    #[tokio::test]
    async fn callback_stores_only_accounts_with_routing() {
        use wiremock::matchers::{method, path};
        use wiremock::{Mock, MockServer, ResponseTemplate};

        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/accounts"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!([
                {
                    "id": "acc_1",
                    "enrollment_id": "enr_1",
                    "name": "Checking",
                    "type": "depository",
                    "currency": "USD",
                    "institution": { "id": "chase", "name": "Chase" }
                },
                {
                    "id": "acc_2",
                    "enrollment_id": "enr_1",
                    "name": "Savings without routing",
                    "type": "depository",
                    "currency": "USD",
                    "institution": { "id": "chase", "name": "Chase" }
                },
                {
                    "id": "acc_3",
                    "enrollment_id": "enr_1",
                    "name": "Credit Card",
                    "type": "credit",
                    "currency": "USD",
                    "institution": { "id": "chase", "name": "Chase" }
                }
            ])))
            .mount(&server)
            .await;
        mock_details(&server, "acc_1", Some("021000021")).await;
        mock_details(&server, "acc_2", None).await;

        let store = make_store();
        ConsentStore::<TellerProviderData>::save(&*store, pending_record("c-filter"))
            .await
            .unwrap();

        let handler = make_handler(store.clone(), &server.uri());
        let redirect = handler
            .process_callback(
                "c-filter",
                "test-token".to_string(),
                Some("usr_1".to_string()),
                None,
                vec![],
            )
            .await
            .unwrap();
        assert!(redirect.contains("success=true"));

        let updated: ConsentRecord<TellerProviderData> =
            store.get_by_id("c-filter").await.unwrap().unwrap();
        assert_eq!(updated.provider_data.available_account_ids, vec!["acc_1"]);
    }

    /// An enrollment with no routing-capable accounts cannot supply bank
    /// identifiers at all (verify product missing) — the consent errors.
    #[tokio::test]
    async fn callback_errors_when_no_account_has_routing() {
        use wiremock::matchers::{method, path};
        use wiremock::{Mock, MockServer, ResponseTemplate};

        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/accounts"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!([
                {
                    "id": "acc_1",
                    "enrollment_id": "enr_1",
                    "name": "Checking",
                    "type": "depository",
                    "currency": "USD",
                    "institution": { "id": "chase", "name": "Chase" }
                }
            ])))
            .mount(&server)
            .await;
        mock_details(&server, "acc_1", None).await;

        let store = make_store();
        ConsentStore::<TellerProviderData>::save(&*store, pending_record("c-norouting"))
            .await
            .unwrap();

        let handler = make_handler(store.clone(), &server.uri());
        let redirect = handler
            .process_callback(
                "c-norouting",
                "test-token".to_string(),
                Some("usr_1".to_string()),
                None,
                vec![],
            )
            .await
            .unwrap();
        assert!(redirect.contains("success=false"));

        let updated: ConsentRecord<TellerProviderData> =
            store.get_by_id("c-norouting").await.unwrap().unwrap();
        assert_eq!(updated.status(), ConsentRecordStatus::Error);
    }

    #[tokio::test]
    async fn callback_rejects_unexpected_institution() {
        use wiremock::matchers::{method, path};
        use wiremock::{Mock, MockServer, ResponseTemplate};

        let server = MockServer::start().await;
        // Enrollment resolves to a different institution than configured.
        Mock::given(method("GET"))
            .and(path("/accounts"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!([
                {
                    "id": "acc_1",
                    "enrollment_id": "enr_1",
                    "name": "Checking",
                    "type": "depository",
                    "currency": "USD",
                    "institution": { "id": "wells_fargo", "name": "Wells Fargo" }
                }
            ])))
            .mount(&server)
            .await;
        // Best-effort revoke on mismatch.
        Mock::given(method("DELETE"))
            .and(path("/accounts"))
            .respond_with(ResponseTemplate::new(204))
            .mount(&server)
            .await;

        let store = make_store();
        ConsentStore::<TellerProviderData>::save(&*store, pending_record("c-2"))
            .await
            .unwrap();

        let handler = make_handler(store.clone(), &server.uri());
        let redirect = handler
            .process_callback("c-2", "test-token".to_string(), None, None, vec![])
            .await
            .unwrap();

        assert!(redirect.contains("success=false"));
        assert!(redirect.contains("UNSUPPORTED_INSTITUTION"));

        let updated: ConsentRecord<TellerProviderData> =
            store.get_by_id("c-2").await.unwrap().unwrap();
        assert_eq!(updated.status(), ConsentRecordStatus::Error);
        assert_eq!(
            updated.error_code(),
            Some(ConsentErrorCode::UnsupportedInstitution)
        );
    }

    #[tokio::test]
    async fn callback_with_valid_signature_authorizes() {
        use wiremock::matchers::{method, path};
        use wiremock::{Mock, MockServer, ResponseTemplate};

        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/accounts"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!([
                {
                    "id": "acc_1",
                    "enrollment_id": "enr_1",
                    "name": "Checking",
                    "type": "depository",
                    "currency": "USD",
                    "institution": { "id": "chase", "name": "Chase" }
                }
            ])))
            .mount(&server)
            .await;
        mock_details(&server, "acc_1", Some("021000021")).await;

        let store = make_store();
        ConsentStore::<TellerProviderData>::save(&*store, pending_record("c-sig"))
            .await
            .unwrap();

        // Deterministic keypair stands in for Teller's Token Signing Key.
        let signing_key = SigningKey::from_bytes(&[7u8; 32]);
        let handler = make_handler_with_key(
            store.clone(),
            &server.uri(),
            Some(signing_key.verifying_key()),
        );

        // nonce "test-nonce" comes from pending_record; environment is "sandbox".
        let sig = sign_enrollment(
            &signing_key,
            "test-nonce",
            "test-token",
            "usr_1",
            "enr_1",
            "sandbox",
        );
        let redirect = handler
            .process_callback(
                "c-sig",
                "test-token".to_string(),
                Some("usr_1".to_string()),
                Some("enr_1".to_string()),
                vec![sig],
            )
            .await
            .unwrap();
        assert!(redirect.contains("success=true"));

        let updated: ConsentRecord<TellerProviderData> =
            store.get_by_id("c-sig").await.unwrap().unwrap();
        assert_eq!(updated.status(), ConsentRecordStatus::Authorized);
    }

    #[tokio::test]
    async fn callback_with_invalid_signature_is_rejected() {
        let store = make_store();
        ConsentStore::<TellerProviderData>::save(&*store, pending_record("c-bad"))
            .await
            .unwrap();

        let signing_key = SigningKey::from_bytes(&[7u8; 32]);
        // No wiremock server needed: verification fails before any API call.
        let handler = make_handler_with_key(
            store.clone(),
            "http://127.0.0.1:1",
            Some(signing_key.verifying_key()),
        );

        // A wrong-key signature must not verify.
        let wrong_key = SigningKey::from_bytes(&[9u8; 32]);
        let sig = sign_enrollment(
            &wrong_key,
            "test-nonce",
            "test-token",
            "usr_1",
            "enr_1",
            "sandbox",
        );
        let result = handler
            .process_callback(
                "c-bad",
                "test-token".to_string(),
                Some("usr_1".to_string()),
                Some("enr_1".to_string()),
                vec![sig],
            )
            .await;

        assert_rejected_and_pending(&store, "c-bad", result).await;
    }

    #[tokio::test]
    async fn callback_without_enrollment_ids_is_rejected_when_signing_key_set() {
        let store = make_store();
        ConsentStore::<TellerProviderData>::save(&*store, pending_record("c-ids"))
            .await
            .unwrap();
        let signing_key = SigningKey::from_bytes(&[7u8; 32]);
        let handler = make_handler_with_key(
            store.clone(),
            "http://127.0.0.1:1",
            Some(signing_key.verifying_key()),
        );

        let result = handler
            .process_callback("c-ids", "test-token".to_string(), None, None, vec![])
            .await;

        assert_rejected_and_pending(&store, "c-ids", result).await;
    }

    #[tokio::test]
    async fn callback_with_unusable_token_is_rejected() {
        use wiremock::matchers::{method, path};
        use wiremock::{Mock, MockServer, ResponseTemplate};

        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/accounts"))
            .respond_with(ResponseTemplate::new(401))
            .expect(1)
            .mount(&server)
            .await;
        let store = make_store();
        ConsentStore::<TellerProviderData>::save(&*store, pending_record("c-tok"))
            .await
            .unwrap();
        let handler = make_handler(store.clone(), &server.uri());

        let result = handler
            .process_callback("c-tok", "forged-token".to_string(), None, None, vec![])
            .await;

        assert_rejected_and_pending(&store, "c-tok", result).await;
    }

    async fn assert_rejected_and_pending(
        store: &TestStore,
        consent_id: &str,
        result: Result<String, DomainError>,
    ) {
        match result {
            Err(DomainError::InvalidRequest { message }) => {
                assert_eq!(message, "Teller callback rejected");
            }
            other => panic!("expected InvalidRequest, got: {other:?}"),
        }
        assert_pending(store, consent_id).await;
    }

    async fn assert_pending(store: &TestStore, consent_id: &str) {
        let record: ConsentRecord<TellerProviderData> =
            store.get_by_id(consent_id).await.unwrap().unwrap();
        assert_eq!(record.status(), ConsentRecordStatus::AwaitingAuthorization);
        assert_eq!(record.provider_data.access_token, None);
    }

    /// POST the callback for `consent_id` through the HTTP handler and return
    /// its status and JSON body.
    async fn post_callback(
        handler: TellerConnectHandler<TestStore>,
        consent_id: &str,
    ) -> (StatusCode, serde_json::Value) {
        let response = handle_callback(
            Extension(Arc::new(ConnectState {
                handler: Arc::new(handler),
            })),
            Query(ConsentQuery {
                consent_id: consent_id.to_string(),
            }),
            r#"{"access_token": "some-token"}"#.to_string(),
        )
        .await
        .into_response();
        let status = response.status();
        let body = volo_http::body::BodyConversion::into_string(response.into_body())
            .await
            .unwrap();
        (status, serde_json::from_str(&body).unwrap())
    }

    async fn pending_handler(
        consent_id: &str,
        base_url: &str,
    ) -> (Arc<TestStore>, TellerConnectHandler<TestStore>) {
        let store = make_store();
        ConsentStore::<TellerProviderData>::save(&*store, pending_record(consent_id))
            .await
            .unwrap();
        let handler = make_handler(store.clone(), base_url);
        (store, handler)
    }

    #[tokio::test]
    async fn callback_with_refused_token_returns_400_with_the_opaque_message() {
        use wiremock::matchers::{method, path};
        use wiremock::{Mock, MockServer, ResponseTemplate};

        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/accounts"))
            .respond_with(ResponseTemplate::new(401))
            .mount(&server)
            .await;
        let (store, handler) = pending_handler("c-401", &server.uri()).await;

        let (status, body) = post_callback(handler, "c-401").await;

        assert_eq!(status, StatusCode::BAD_REQUEST);
        assert_eq!(body["error"], CALLBACK_FAILED);
        assert_pending(&store, "c-401").await;
    }

    #[tokio::test]
    async fn callback_with_teller_5xx_returns_502_and_stays_pending() {
        use wiremock::matchers::{method, path};
        use wiremock::{Mock, MockServer, ResponseTemplate};

        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/accounts"))
            .respond_with(ResponseTemplate::new(500))
            .mount(&server)
            .await;
        let (store, handler) = pending_handler("c-500", &server.uri()).await;

        let (status, _) = post_callback(handler, "c-500").await;

        assert_eq!(status, StatusCode::BAD_GATEWAY);
        assert_pending(&store, "c-500").await;
    }

    #[tokio::test]
    async fn callback_with_teller_unreachable_returns_502_and_stays_pending() {
        let (store, handler) = pending_handler("c-down", "http://127.0.0.1:1").await;

        let (status, _) = post_callback(handler, "c-down").await;

        assert_eq!(status, StatusCode::BAD_GATEWAY);
        assert_pending(&store, "c-down").await;
    }
}
