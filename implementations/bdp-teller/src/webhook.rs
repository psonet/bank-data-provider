//! Teller webhook endpoint with `Teller-Signature` verification.
//!
//! Teller signs each webhook with an HMAC-SHA256 over `"{timestamp}.{body}"`
//! using the application's webhook signing secret. The signature is delivered
//! in the `Teller-Signature` header as `t=<unix>,v1=<hex>` (multiple `v1=`
//! values may appear during secret rotation). We recompute the HMAC over the
//! raw body, reject signatures whose timestamp is older than three minutes
//! (replay protection), and dispatch the event.
//!
//! See <https://teller.io/docs/api/webhooks>.

use std::sync::Arc;

use chrono::Utc;
use hmac::{Hmac, Mac};
use serde::Deserialize;
use sha2::Sha256;
use tracing::{info, warn};
use volo_http::http::StatusCode;
use volo_http::server::route::{post, Router};
use volo_http::server::IntoResponse;
use volo_http::utils::Extension;

use bdp_core::consent::{ConsentErrorCode, ConsentRecordStatus};
use bdp_core::integration::error::DomainError;
use bdp_core::ConsentStore;
use bdp_metrics::http_limits::{with_request_limits, WEBHOOK_BODY_LIMIT};

use crate::integration::TellerProviderData;

type HmacSha256 = Hmac<Sha256>;

/// Reject webhooks whose timestamp is older than this (replay protection).
const MAX_SIGNATURE_AGE_SECS: i64 = 180;

// ── Errors & actions ─────────────────────────────────────────────────────────

#[derive(Debug, thiserror::Error)]
pub enum WebhookError {
    #[error("malformed Teller-Signature header")]
    InvalidSignatureHeader,
    #[error("webhook signature verification failed")]
    SignatureMismatch,
    #[error("webhook timestamp outside accepted window")]
    TimestampOutOfRange,
    #[error("invalid webhook payload: {0}")]
    InvalidPayload(String),
    #[error("webhook processing error: {0}")]
    Processing(#[from] DomainError),
}

/// Outcome of dispatching a verified webhook (used for logging/tests).
#[derive(Debug, PartialEq, Eq)]
pub enum WebhookAction {
    /// A consent's status was updated in response to the event.
    StatusUpdated {
        consent_id: String,
        status: ConsentRecordStatus,
    },
    /// The event was understood but required no state change.
    Acknowledged { event_type: String },
    /// No consent matched the event's enrollment id.
    UnknownEnrollment { enrollment_id: String },
}

// ── Payload ──────────────────────────────────────────────────────────────────

#[derive(Debug, Deserialize)]
struct WebhookPayload {
    #[serde(rename = "type")]
    event_type: String,
    #[serde(default)]
    payload: EventBody,
}

#[derive(Debug, Default, Deserialize)]
struct EventBody {
    #[serde(default)]
    enrollment_id: Option<String>,
    #[serde(default)]
    reason: Option<String>,
}

// ── Handler ──────────────────────────────────────────────────────────────────

/// Verifies and processes Teller webhooks.
pub struct TellerWebhookHandler<S> {
    store: Arc<S>,
    signing_secret: String,
}

impl<S> TellerWebhookHandler<S>
where
    S: ConsentStore<TellerProviderData>,
{
    pub fn new(store: Arc<S>, signing_secret: String) -> Self {
        Self {
            store,
            signing_secret,
        }
    }

    /// Verify the signature header against the raw body, then dispatch.
    pub(crate) async fn handle_webhook(
        &self,
        signature_header: &str,
        raw_body: &[u8],
    ) -> Result<WebhookAction, WebhookError> {
        self.verify_signature(signature_header, raw_body)?;

        let payload: WebhookPayload = serde_json::from_slice(raw_body)
            .map_err(|e| WebhookError::InvalidPayload(e.to_string()))?;

        info!(event_type = %payload.event_type, "Processing Teller webhook");
        self.dispatch(&payload).await
    }

    /// Verify the `Teller-Signature` header (`t=...,v1=...`) over
    /// `"{t}.{raw_body}"`, enforcing the replay window.
    fn verify_signature(
        &self,
        signature_header: &str,
        raw_body: &[u8],
    ) -> Result<(), WebhookError> {
        let (timestamp, signatures) = parse_signature_header(signature_header)?;

        let now = Utc::now().timestamp();
        if (now - timestamp).abs() > MAX_SIGNATURE_AGE_SECS {
            return Err(WebhookError::TimestampOutOfRange);
        }

        // Any one of the provided v1 signatures matching is sufficient (Teller
        // signs with both the old and new secret during rotation).
        for sig_hex in signatures {
            let Ok(sig_bytes) = hex::decode(&sig_hex) else {
                continue;
            };
            let mut mac = HmacSha256::new_from_slice(self.signing_secret.as_bytes())
                .map_err(|_| WebhookError::SignatureMismatch)?;
            mac.update(timestamp.to_string().as_bytes());
            mac.update(b".");
            mac.update(raw_body);
            if mac.verify_slice(&sig_bytes).is_ok() {
                return Ok(());
            }
        }
        Err(WebhookError::SignatureMismatch)
    }

    async fn dispatch(&self, payload: &WebhookPayload) -> Result<WebhookAction, WebhookError> {
        match payload.event_type.as_str() {
            // The enrollment broke irrecoverably — the user must re-authorize.
            "enrollment.disconnected" => {
                let Some(enrollment_id) = payload.payload.enrollment_id.as_deref() else {
                    return Err(WebhookError::InvalidPayload(
                        "enrollment.disconnected missing enrollment_id".to_string(),
                    ));
                };
                self.update_status(
                    enrollment_id,
                    ConsentRecordStatus::ReauthorizationRequired,
                    payload.payload.reason.clone(),
                )
                .await
            }
            // Pull-based sync remains authoritative; just acknowledge the hint.
            "transactions.processed" | "account.number_verification.processed" | "webhook.test" => {
                Ok(WebhookAction::Acknowledged {
                    event_type: payload.event_type.clone(),
                })
            }
            other => Ok(WebhookAction::Acknowledged {
                event_type: other.to_string(),
            }),
        }
    }

    /// Look up the consent by its enrollment id (provider_ref) and set status.
    async fn update_status(
        &self,
        enrollment_id: &str,
        status: ConsentRecordStatus,
        detail: Option<String>,
    ) -> Result<WebhookAction, WebhookError> {
        let Some(mut record) = self.store.get_by_provider_ref(enrollment_id).await? else {
            warn!(
                enrollment_id,
                "Teller webhook: no consent for enrollment id"
            );
            return Ok(WebhookAction::UnknownEnrollment {
                enrollment_id: enrollment_id.to_string(),
            });
        };

        if record.status() != status {
            let consent_id = record.consent_id.clone();
            let read_at = record.updated_at;
            let now = Utc::now();
            // Each status owns its data in a distinct state variant, so route to
            // the matching transition rather than assigning fields directly.
            match &status {
                ConsentRecordStatus::ReauthorizationRequired => {
                    record.set_reauthorization_required(now)
                }
                ConsentRecordStatus::Expired => record.set_expired(now),
                ConsentRecordStatus::Revoked => record.set_revoked(now),
                ConsentRecordStatus::Error => record.set_error(
                    now,
                    ConsentErrorCode::ProviderError,
                    detail.unwrap_or_default(),
                ),
                ConsentRecordStatus::Authorized | ConsentRecordStatus::AwaitingAuthorization => {
                    record.updated_at = now
                }
            }
            if !self.store.update_if_unchanged(record, read_at).await? {
                // A 5xx makes Teller redeliver; the retry sees the current record.
                return Err(DomainError::TemporarilyUnavailable {
                    message: format!("consent {consent_id} changed while the webhook was handled"),
                }
                .into());
            }
            info!(%consent_id, ?status, "Teller webhook updated consent status");
            return Ok(WebhookAction::StatusUpdated { consent_id, status });
        }

        Ok(WebhookAction::StatusUpdated {
            consent_id: record.consent_id,
            status,
        })
    }
}

/// Parse `Teller-Signature: t=<unix>,v1=<hex>[,v1=<hex>...]`.
fn parse_signature_header(header: &str) -> Result<(i64, Vec<String>), WebhookError> {
    let mut timestamp: Option<i64> = None;
    let mut signatures = Vec::new();
    for part in header.split(',') {
        let (key, value) = part
            .split_once('=')
            .ok_or(WebhookError::InvalidSignatureHeader)?;
        match key.trim() {
            "t" => {
                timestamp = Some(
                    value
                        .trim()
                        .parse()
                        .map_err(|_| WebhookError::InvalidSignatureHeader)?,
                )
            }
            "v1" => signatures.push(value.trim().to_string()),
            _ => {}
        }
    }
    match timestamp {
        Some(t) if !signatures.is_empty() => Ok((t, signatures)),
        _ => Err(WebhookError::InvalidSignatureHeader),
    }
}

// ── HTTP wiring ──────────────────────────────────────────────────────────────

/// Custom extractor for the `Teller-Signature` header, read before the body is
/// consumed so it can be combined with a body extractor.
struct TellerSignature(String);

impl volo_http::server::extract::FromContext for TellerSignature {
    type Rejection = (StatusCode, &'static str);

    async fn from_context(
        _cx: &mut volo_http::context::ServerContext,
        parts: &mut volo_http::http::request::Parts,
    ) -> Result<Self, Self::Rejection> {
        let value = parts
            .headers
            .get("Teller-Signature")
            .ok_or((StatusCode::BAD_REQUEST, "Missing Teller-Signature header"))?;
        let s = value.to_str().map_err(|_| {
            (
                StatusCode::BAD_REQUEST,
                "Invalid Teller-Signature header encoding",
            )
        })?;
        Ok(TellerSignature(s.to_string()))
    }
}

/// Shared state injected via `Extension`.
pub struct WebhookState<S> {
    pub handler: Arc<TellerWebhookHandler<S>>,
}

/// Build the volo-http `Router` for the webhook endpoint.
pub fn webhook_router<S>(handler: Arc<TellerWebhookHandler<S>>) -> Router
where
    S: ConsentStore<TellerProviderData> + 'static,
{
    let state = Arc::new(WebhookState { handler });
    let router = Router::new()
        .route("/webhook", post(handle_webhook::<S>))
        .layer(Extension(state));
    with_request_limits(router, WEBHOOK_BODY_LIMIT)
}

/// `POST /webhook` — verify and process a Teller webhook.
async fn handle_webhook<S>(
    Extension(state): Extension<Arc<WebhookState<S>>>,
    TellerSignature(signature): TellerSignature,
    body: String,
) -> impl IntoResponse
where
    S: ConsentStore<TellerProviderData> + 'static,
{
    match state
        .handler
        .handle_webhook(&signature, body.as_bytes())
        .await
    {
        Ok(action) => {
            info!(?action, "Teller webhook processed");
            (StatusCode::OK, "ok")
        }
        Err(
            WebhookError::InvalidSignatureHeader
            | WebhookError::SignatureMismatch
            | WebhookError::TimestampOutOfRange,
        ) => {
            warn!("Teller webhook signature verification failed");
            (StatusCode::UNAUTHORIZED, "verification failed")
        }
        Err(WebhookError::InvalidPayload(msg)) => {
            warn!(%msg, "Teller webhook invalid payload");
            (StatusCode::BAD_REQUEST, "invalid payload")
        }
        Err(WebhookError::Processing(e)) => {
            warn!(error = %e, "Teller webhook processing error");
            (StatusCode::INTERNAL_SERVER_ERROR, "processing error")
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    use bdp_core::consent::{
        AuthorizedConsentState, ConsentRecord, ConsentRecordState, ConsentStore,
    };
    use bdp_core::integration::bank_identifier::BankIdentifierScheme;
    use bdp_kv_store::NamespaceConfig;
    use bdp_kv_store_inmemory::{InMemoryBackend, InMemoryNamespace};
    use bdp_store::ConsentStoreKv;

    const SECRET: &str = "whsec_test";

    type TestStore = ConsentStoreKv<InMemoryNamespace>;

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

    fn authorized_record(
        consent_id: &str,
        enrollment_id: &str,
    ) -> ConsentRecord<TellerProviderData> {
        ConsentRecord {
            consent_id: consent_id.to_string(),
            institution_id: "my-bank".to_string(),
            installation_id: "inst-1".to_string(),
            redirect_url: "https://app.example.com/done".parse().unwrap(),
            provider_data: TellerProviderData {
                access_token: Some("tok".to_string()),
                enrollment_id: Some(enrollment_id.to_string()),
                user_id: None,
                institution_id: "chase".to_string(),
                available_account_ids: vec!["acc_1".to_string()],
                consent_id: Some(consent_id.to_string()),
                nonce: None,
            },
            features: vec![],
            processing_version: Default::default(),
            bank_identifiers: Default::default(),
            bank_identifier_scheme: BankIdentifierScheme::Aba,
            created_at: Utc::now(),
            updated_at: Utc::now(),
            state: ConsentRecordState::Authorized(AuthorizedConsentState {
                authorized_at: Utc::now(),
                expires_at: Utc::now() + chrono::Duration::days(90),
            }),
        }
    }

    /// POST `body` to the webhook router, with or without a `Content-Length`.
    async fn webhook_status(
        body: volo_http::body::Body,
        content_length: Option<usize>,
        signature: &str,
    ) -> StatusCode {
        use volo::Service;
        use volo_http::context::ServerContext;

        let mut builder = volo_http::request::Request::builder()
            .method("POST")
            .uri("/webhook")
            .header("teller-signature", signature);
        if let Some(len) = content_length {
            builder = builder.header("content-length", len);
        }
        let router = webhook_router(Arc::new(TellerWebhookHandler::new(
            make_store(),
            SECRET.to_string(),
        )));
        let mut cx = ServerContext::new(volo::net::Address::from(
            "127.0.0.1:1".parse::<std::net::SocketAddr>().unwrap(),
        ));
        router
            .call(&mut cx, builder.body(body).unwrap())
            .await
            .unwrap()
            .status()
    }

    #[tokio::test]
    async fn oversized_webhook_body_is_refused_with_413() {
        let body = vec![b'a'; WEBHOOK_BODY_LIMIT + 1];
        let signature = sign(&body, Utc::now().timestamp());
        let len = body.len();
        assert_eq!(
            webhook_status(body.into(), Some(len), &signature).await,
            StatusCode::PAYLOAD_TOO_LARGE
        );
    }

    /// A chunked upload declares no length; the cap applies while it is read.
    #[tokio::test]
    async fn oversized_chunked_webhook_body_is_refused_with_413() {
        let body = vec![b'a'; WEBHOOK_BODY_LIMIT + 1];
        let signature = sign(&body, Utc::now().timestamp());
        let (mut tx, channel) = http_body_util::channel::Channel::<bytes::Bytes>::new(1);
        let send = tokio::spawn(async move {
            for chunk in body.chunks(16 * 1024) {
                if tx
                    .send_data(bytes::Bytes::copy_from_slice(chunk))
                    .await
                    .is_err()
                {
                    break;
                }
            }
        });
        assert_eq!(
            webhook_status(volo_http::body::Body::from_body(channel), None, &signature).await,
            StatusCode::PAYLOAD_TOO_LARGE
        );
        send.await.unwrap();
    }

    /// Build a valid `Teller-Signature` header for `body` at the given time.
    fn sign(body: &[u8], timestamp: i64) -> String {
        let mut mac = HmacSha256::new_from_slice(SECRET.as_bytes()).unwrap();
        mac.update(timestamp.to_string().as_bytes());
        mac.update(b".");
        mac.update(body);
        let hex_sig = hex::encode(mac.finalize().into_bytes());
        format!("t={timestamp},v1={hex_sig}")
    }

    #[tokio::test]
    async fn disconnected_event_sets_reauthorization_required() {
        let store = make_store();
        ConsentStore::<TellerProviderData>::save(&*store, authorized_record("c-1", "enr_1"))
            .await
            .unwrap();
        ConsentStore::<TellerProviderData>::set_provider_ref(&*store, "enr_1", "c-1")
            .await
            .unwrap();

        let handler = TellerWebhookHandler::new(store.clone(), SECRET.to_string());
        let body = serde_json::to_vec(&serde_json::json!({
            "id": "wh_1",
            "type": "enrollment.disconnected",
            "payload": { "enrollment_id": "enr_1", "reason": "credentials.invalid" }
        }))
        .unwrap();
        let header = sign(&body, Utc::now().timestamp());

        let action = handler.handle_webhook(&header, &body).await.unwrap();
        assert_eq!(
            action,
            WebhookAction::StatusUpdated {
                consent_id: "c-1".to_string(),
                status: ConsentRecordStatus::ReauthorizationRequired,
            }
        );
        let updated: ConsentRecord<TellerProviderData> =
            store.get_by_id("c-1").await.unwrap().unwrap();
        assert_eq!(
            updated.status(),
            ConsentRecordStatus::ReauthorizationRequired
        );
    }

    #[tokio::test]
    async fn invalid_signature_is_rejected() {
        let store = make_store();
        let handler = TellerWebhookHandler::new(store, SECRET.to_string());
        let body = br#"{"id":"wh_1","type":"webhook.test","payload":{}}"#;
        let header = format!("t={},v1=deadbeef", Utc::now().timestamp());
        let err = handler.handle_webhook(&header, body).await.unwrap_err();
        assert!(matches!(err, WebhookError::SignatureMismatch));
    }

    #[tokio::test]
    async fn stale_timestamp_is_rejected() {
        let store = make_store();
        let handler = TellerWebhookHandler::new(store, SECRET.to_string());
        let body = br#"{"id":"wh_1","type":"webhook.test","payload":{}}"#;
        let stale = Utc::now().timestamp() - (MAX_SIGNATURE_AGE_SECS + 60);
        let header = sign(body, stale);
        let err = handler.handle_webhook(&header, body).await.unwrap_err();
        assert!(matches!(err, WebhookError::TimestampOutOfRange));
    }

    #[tokio::test]
    async fn test_event_is_acknowledged() {
        let store = make_store();
        let handler = TellerWebhookHandler::new(store, SECRET.to_string());
        let body = br#"{"id":"wh_1","type":"webhook.test","payload":{}}"#;
        let header = sign(body, Utc::now().timestamp());
        let action = handler.handle_webhook(&header, body).await.unwrap();
        assert_eq!(
            action,
            WebhookAction::Acknowledged {
                event_type: "webhook.test".to_string()
            }
        );
    }

    #[test]
    fn parses_signature_header_with_rotated_secrets() {
        let (t, sigs) = parse_signature_header("t=123,v1=aaaa,v1=bbbb").unwrap();
        assert_eq!(t, 123);
        assert_eq!(sigs, vec!["aaaa".to_string(), "bbbb".to_string()]);
    }

    #[test]
    fn rejects_header_without_signature() {
        assert!(parse_signature_header("t=123").is_err());
    }
}
