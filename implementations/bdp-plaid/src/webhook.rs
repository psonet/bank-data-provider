//! Plaid webhook handler with ES256 JWT verification.
//!
//! Implements webhook ingestion for Plaid event notifications (transaction
//! updates, consent lifecycle changes). Webhook payloads are verified using
//! ES256 (ECDSA over P-256) JWT signatures per Plaid's verification protocol.
//!
//! See solution RFC Section 3.7 for the webhook specification and
//! Security Assessment Threat 5 for verification requirements.
//!
//! Key security properties:
//! - Only ES256 algorithm is accepted (no algorithm confusion attacks)
//! - JWK keys fetched exclusively from Plaid API (no external key injection)
//! - JWT timestamps validated with bounded clock skew
//! - Request body SHA-256 integrity check

use std::collections::HashMap;
use std::sync::Arc;
use std::time::{Duration, Instant};

use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use chrono::Utc;
use p256::ecdsa::signature::Verifier;
use p256::ecdsa::Signature as P256Signature;
use p256::ecdsa::VerifyingKey as P256VerifyingKey;
use serde::Deserialize;
use sha2::{Digest, Sha256};
use tokio::sync::RwLock;
use tracing::{debug, info, warn};
use volo_http::http::StatusCode;
use volo_http::server::route::{post, Router};
use volo_http::server::IntoResponse;
use volo_http::utils::Extension;

use bdp_core::consent::{ConsentErrorCode, ConsentRecordStatus};
use bdp_core::ConsentStore;
use bdp_integration::error::DomainError;

use crate::client::PlaidClient;
use crate::integration::PlaidProviderData;

// ── Constants ──────────────────────────────────────────────────────────

/// Maximum allowed clock skew between server time and JWT `iat` claim.
const MAX_CLOCK_SKEW_SECONDS: i64 = 300;

/// Time-to-live for cached JWK verification keys.
const JWK_CACHE_TTL: Duration = Duration::from_secs(24 * 60 * 60);

// ── Error type ─────────────────────────────────────────────────────────

/// Errors that can occur during webhook verification and processing.
#[derive(Debug, thiserror::Error)]
pub(crate) enum WebhookError {
    /// The JWT token is structurally invalid (wrong number of segments,
    /// bad base64, unparseable JSON).
    #[error("Invalid JWT: {0}")]
    InvalidJwt(String),

    /// The JWT header specifies an algorithm other than ES256.
    #[error("Unsupported JWT algorithm: {0} (only ES256 is accepted)")]
    UnsupportedAlgorithm(String),

    /// The ES256 signature did not verify against the public key.
    #[error("JWT signature verification failed")]
    SignatureVerificationFailed,

    /// The SHA-256 hash of the request body does not match the
    /// `request_body_sha256` claim in the JWT.
    #[error("Request body SHA-256 mismatch")]
    BodyHashMismatch,

    /// The JWT `iat` timestamp is too far from the current server time.
    #[error("JWT timestamp out of range: {0}")]
    TimestampOutOfRange(String),

    /// Failed to fetch the JWK verification key from Plaid.
    #[error("JWK fetch failed: {0}")]
    JwkFetchFailed(String),

    /// The webhook JSON payload is malformed or missing required fields.
    #[error("Invalid webhook payload: {0}")]
    InvalidPayload(String),

    /// An error occurred while processing the webhook action (e.g.,
    /// consent store update failure).
    #[error("Webhook processing error: {0}")]
    Processing(#[from] DomainError),
}

// ── JWT types ──────────────────────────────────────────────────────────

/// Decoded JWT header from the first base64url segment.
#[derive(Debug, Deserialize)]
struct JwtHeader {
    alg: String,
    kid: String,
    #[serde(default)]
    #[allow(dead_code)]
    typ: Option<String>,
}

/// Decoded JWT claims from the second base64url segment.
#[derive(Debug, Deserialize)]
struct JwtClaims {
    iat: i64,
    request_body_sha256: String,
}

// ── JWT verification ───────────────────────────────────────────────────

/// Decode and parse the JWT header from the first base64url segment.
fn decode_jwt_header(token: &str) -> Result<JwtHeader, WebhookError> {
    let header_b64 = token
        .split('.')
        .next()
        .ok_or_else(|| WebhookError::InvalidJwt("missing header segment".into()))?;

    let header_bytes = URL_SAFE_NO_PAD
        .decode(header_b64)
        .map_err(|e| WebhookError::InvalidJwt(format!("header base64 decode failed: {e}")))?;

    serde_json::from_slice(&header_bytes)
        .map_err(|e| WebhookError::InvalidJwt(format!("header JSON parse failed: {e}")))
}

/// Verify an ES256 JWT token against a P-256 verifying key and validate
/// claims against the raw request body.
///
/// Verification steps:
/// 1. Split token into three base64url segments
/// 2. Parse and validate the header (`alg` must be `ES256`)
/// 3. Verify the ECDSA signature over `"{header}.{payload}"`
/// 4. Parse claims and validate `iat` timestamp within clock skew bounds
/// 5. Compute SHA-256 of the raw body and compare to `request_body_sha256`
fn verify_jwt(
    token: &str,
    verifying_key: &P256VerifyingKey,
    raw_body: &[u8],
) -> Result<JwtClaims, WebhookError> {
    // 1. Split into 3 segments
    let segments: Vec<&str> = token.split('.').collect();
    if segments.len() != 3 {
        return Err(WebhookError::InvalidJwt(format!(
            "expected 3 segments, found {}",
            segments.len()
        )));
    }
    let header_b64 = segments[0];
    let payload_b64 = segments[1];
    let signature_b64 = segments[2];

    // 2. Parse header, enforce ES256
    let header_bytes = URL_SAFE_NO_PAD
        .decode(header_b64)
        .map_err(|e| WebhookError::InvalidJwt(format!("header base64 decode failed: {e}")))?;
    let header: JwtHeader = serde_json::from_slice(&header_bytes)
        .map_err(|e| WebhookError::InvalidJwt(format!("header JSON parse failed: {e}")))?;

    if header.alg != "ES256" {
        return Err(WebhookError::UnsupportedAlgorithm(header.alg));
    }

    // 3. Verify signature over "{header_b64}.{payload_b64}"
    let signing_input = format!("{}.{}", header_b64, payload_b64);
    let signature_bytes = URL_SAFE_NO_PAD
        .decode(signature_b64)
        .map_err(|e| WebhookError::InvalidJwt(format!("signature base64 decode failed: {e}")))?;

    // Try raw R||S format first (standard JWS/JWT format), then DER
    let signature = P256Signature::from_slice(&signature_bytes)
        .or_else(|_| P256Signature::from_der(&signature_bytes))
        .map_err(|_| WebhookError::SignatureVerificationFailed)?;

    verifying_key
        .verify(signing_input.as_bytes(), &signature)
        .map_err(|_| WebhookError::SignatureVerificationFailed)?;

    // 4. Parse claims and validate timestamp
    let payload_bytes = URL_SAFE_NO_PAD
        .decode(payload_b64)
        .map_err(|e| WebhookError::InvalidJwt(format!("payload base64 decode failed: {e}")))?;
    let claims: JwtClaims = serde_json::from_slice(&payload_bytes)
        .map_err(|e| WebhookError::InvalidJwt(format!("claims JSON parse failed: {e}")))?;

    let now = Utc::now().timestamp();
    let skew = (now - claims.iat).abs();
    if skew > MAX_CLOCK_SKEW_SECONDS {
        return Err(WebhookError::TimestampOutOfRange(format!(
            "iat={}, now={}, skew={}s exceeds max {}s",
            claims.iat, now, skew, MAX_CLOCK_SKEW_SECONDS
        )));
    }

    // 5. Verify body hash
    let body_hash = hex::encode(Sha256::digest(raw_body));
    if body_hash != claims.request_body_sha256 {
        return Err(WebhookError::BodyHashMismatch);
    }

    Ok(claims)
}

// ── JWK key cache ──────────────────────────────────────────────────────

/// A cached P-256 verifying key with its fetch timestamp.
struct CachedKey {
    verifying_key: P256VerifyingKey,
    fetched_at: Instant,
}

/// Cache for Plaid JWK verification keys.
///
/// Fetches keys from Plaid's `/webhook_verification_key/get` endpoint
/// on cache miss and caches them for [`JWK_CACHE_TTL`]. Validates that
/// fetched keys use ES256 on the P-256 curve and are not expired.
pub struct JwkKeyCache {
    client: Arc<PlaidClient>,
    cache: RwLock<HashMap<String, CachedKey>>,
}

impl JwkKeyCache {
    /// Create a new JWK key cache backed by the given Plaid client.
    pub fn new(client: Arc<PlaidClient>) -> Self {
        Self {
            client,
            cache: RwLock::new(HashMap::new()),
        }
    }

    /// Get the P-256 verifying key for the given key ID.
    ///
    /// Returns a cached key if available and not expired, otherwise
    /// fetches from Plaid's API, validates, and caches it.
    pub(crate) async fn get_key(&self, kid: &str) -> Result<P256VerifyingKey, WebhookError> {
        // Check cache (read lock)
        {
            let cache = self.cache.read().await;
            if let Some(cached) = cache.get(kid) {
                if cached.fetched_at.elapsed() < JWK_CACHE_TTL {
                    return Ok(cached.verifying_key);
                }
            }
        }

        // Cache miss or expired: fetch from Plaid
        debug!(kid = %kid, "Fetching JWK verification key from Plaid");
        let response = self
            .client
            .webhook_verification_key_get(kid)
            .await
            .map_err(|e| WebhookError::JwkFetchFailed(e.to_string()))?;

        let jwk = &response.key;

        // Validate algorithm and curve
        if jwk.alg != "ES256" {
            return Err(WebhookError::UnsupportedAlgorithm(format!(
                "JWK alg is '{}', expected 'ES256'",
                jwk.alg
            )));
        }
        if jwk.crv != "P-256" {
            return Err(WebhookError::JwkFetchFailed(format!(
                "JWK curve is '{}', expected 'P-256'",
                jwk.crv
            )));
        }

        // Check if key is expired
        if let Some(expired_at) = jwk.expired_at {
            let now_unix = Utc::now().timestamp();
            if expired_at <= now_unix {
                return Err(WebhookError::JwkFetchFailed(format!(
                    "JWK key '{}' expired at {}",
                    kid, expired_at
                )));
            }
        }

        // Parse JWK to P-256 public key
        let jwk_json = serde_json::json!({
            "kty": "EC",
            "crv": "P-256",
            "x": jwk.x,
            "y": jwk.y,
        });
        let public_key = p256::PublicKey::from_jwk_str(&jwk_json.to_string()).map_err(|e| {
            WebhookError::JwkFetchFailed(format!("Failed to parse JWK to P-256 key: {e}"))
        })?;
        let verifying_key = P256VerifyingKey::from(public_key);

        // Store in cache (write lock)
        {
            let mut cache = self.cache.write().await;
            cache.insert(
                kid.to_string(),
                CachedKey {
                    verifying_key,
                    fetched_at: Instant::now(),
                },
            );
        }

        Ok(verifying_key)
    }
}

// ── Webhook payload types ──────────────────────────────────────────────

/// Plaid webhook notification payload.
#[derive(Debug, Deserialize)]
pub(crate) struct WebhookPayload {
    /// The webhook category (e.g., "TRANSACTIONS", "ITEM").
    pub webhook_type: String,
    /// The specific event code within the category.
    pub webhook_code: String,
    /// The Plaid Item ID this webhook relates to.
    pub item_id: String,
    /// Error details, present for error-type webhooks.
    pub error: Option<WebhookPayloadError>,
}

/// Error details included in error-type webhook payloads.
#[derive(Debug, Deserialize)]
pub(crate) struct WebhookPayloadError {
    /// Plaid error type classification.
    pub error_type: String,
    /// Plaid error code.
    pub error_code: String,
    /// Human-readable error message.
    pub error_message: String,
}

/// Action to take after processing a webhook.
#[derive(Debug)]
pub(crate) enum WebhookAction {
    /// A sync should be triggered for the given item.
    TriggerSync { item_id: String },
    /// The consent status should be updated.
    ConsentStatusUpdate {
        item_id: String,
        new_status: ConsentRecordStatus,
        error_detail: Option<String>,
    },
    /// The webhook was recognized but no action is needed.
    Ignored {
        webhook_type: String,
        webhook_code: String,
    },
}

// ── PlaidWebhookHandler ────────────────────────────────────────────────

/// Processes verified Plaid webhook notifications.
///
/// Handles JWT verification via [`JwkKeyCache`], dispatches webhook
/// events to appropriate actions (sync triggers, consent status updates),
/// and persists consent state changes via the consent store.
///
/// # Type Parameters
///
/// - `S`: The consent store implementation.
pub struct PlaidWebhookHandler<S> {
    key_cache: Arc<JwkKeyCache>,
    store: Arc<S>,
}

impl<S> PlaidWebhookHandler<S>
where
    S: ConsentStore<PlaidProviderData>,
{
    /// Create a new webhook handler.
    pub fn new(key_cache: Arc<JwkKeyCache>, store: Arc<S>) -> Self {
        Self { key_cache, store }
    }

    /// Verify and process a webhook request.
    ///
    /// 1. Decodes the JWT header to extract the key ID
    /// 2. Fetches the verification key from the cache (or Plaid API)
    /// 3. Verifies the JWT signature, timestamp, and body hash
    /// 4. Parses the payload and dispatches the appropriate action
    pub(crate) async fn handle_webhook(
        &self,
        verification_header: &str,
        raw_body: &[u8],
    ) -> Result<WebhookAction, WebhookError> {
        // Decode JWT header to get kid
        let header = decode_jwt_header(verification_header)?;
        debug!(kid = %header.kid, alg = %header.alg, "Webhook JWT header decoded");

        // Fetch verification key
        let verifying_key = self.key_cache.get_key(&header.kid).await?;

        // Verify JWT
        let _claims = verify_jwt(verification_header, &verifying_key, raw_body)?;
        debug!("Webhook JWT verified successfully");

        // Parse payload
        let payload: WebhookPayload = serde_json::from_slice(raw_body)
            .map_err(|e| WebhookError::InvalidPayload(e.to_string()))?;

        info!(
            webhook_type = %payload.webhook_type,
            webhook_code = %payload.webhook_code,
            item_id = %payload.item_id,
            "Processing Plaid webhook",
        );

        self.dispatch_webhook(&payload).await
    }

    /// Dispatch a verified webhook payload to the appropriate action.
    async fn dispatch_webhook(
        &self,
        payload: &WebhookPayload,
    ) -> Result<WebhookAction, WebhookError> {
        match (payload.webhook_type.as_str(), payload.webhook_code.as_str()) {
            ("TRANSACTIONS", "SYNC_UPDATES_AVAILABLE") | ("TRANSACTIONS", "DEFAULT_UPDATE") => {
                Ok(WebhookAction::TriggerSync {
                    item_id: payload.item_id.clone(),
                })
            }
            ("ITEM", "PENDING_EXPIRATION") => {
                self.update_consent_status(&payload.item_id, ConsentRecordStatus::Expired, None)
                    .await
            }
            ("ITEM", "USER_PERMISSION_REVOKED") => {
                self.update_consent_status(&payload.item_id, ConsentRecordStatus::Revoked, None)
                    .await
            }
            ("ITEM", "ERROR") => {
                // ITEM_LOGIN_REQUIRED means the user's credentials at the
                // institution have changed (password reset, MFA update, etc.)
                // and Plaid can no longer access the account. Map it to
                // `ReauthorizationRequired` so consent-service fires the
                // `reauthorization-required` webhook to the client app —
                // mirrors the mapping in `integration::refresh_consent`. All
                // other ITEM/ERROR payloads stay as `Error`.
                let new_status = match payload.error.as_ref().map(|e| e.error_code.as_str()) {
                    Some("ITEM_LOGIN_REQUIRED") => ConsentRecordStatus::ReauthorizationRequired,
                    _ => ConsentRecordStatus::Error,
                };
                let error_detail = payload
                    .error
                    .as_ref()
                    .map(|e| format!("{}/{}: {}", e.error_type, e.error_code, e.error_message));
                self.update_consent_status(&payload.item_id, new_status, error_detail)
                    .await
            }
            _ => Ok(WebhookAction::Ignored {
                webhook_type: payload.webhook_type.clone(),
                webhook_code: payload.webhook_code.clone(),
            }),
        }
    }

    /// Find the consent record for an item and update its status.
    ///
    /// If no consent is found for the given item_id, returns `Ignored`
    /// rather than an error -- the item may have been removed or the
    /// consent may belong to a different server instance.
    async fn update_consent_status(
        &self,
        item_id: &str,
        new_status: ConsentRecordStatus,
        error_detail: Option<String>,
    ) -> Result<WebhookAction, WebhookError> {
        let maybe_record = self.store.get_by_provider_ref(item_id).await?;

        let Some(mut record) = maybe_record else {
            warn!(
                item_id = %item_id,
                "Webhook received for unknown item_id, ignoring",
            );
            return Ok(WebhookAction::Ignored {
                webhook_type: "ITEM".into(),
                webhook_code: "unknown_item".into(),
            });
        };

        info!(
            consent_id = %record.consent_id,
            item_id = %item_id,
            old_status = ?record.status(),
            new_status = ?new_status,
            "Updating consent status from webhook",
        );

        let read_at = record.updated_at;
        let now = Utc::now();
        match &new_status {
            ConsentRecordStatus::ReauthorizationRequired => {
                record.set_reauthorization_required(now)
            }
            ConsentRecordStatus::Expired => record.set_expired(now),
            ConsentRecordStatus::Revoked => record.set_revoked(now),
            // Plaid ITEM errors that land in `Error` are provider/bank-side
            // faults, mapped to the generic ProviderError.
            ConsentRecordStatus::Error => record.set_error(
                now,
                ConsentErrorCode::from_status(&ConsentRecordStatus::Error).unwrap_or_default(),
                error_detail.clone().unwrap_or_default(),
            ),
            // A webhook never drives a consent into these states; just restamp.
            ConsentRecordStatus::Authorized | ConsentRecordStatus::AwaitingAuthorization => {
                record.updated_at = now
            }
        }
        if !self.store.update_if_unchanged(record, read_at).await? {
            // A 5xx makes Plaid redeliver; the retry sees the current record.
            return Err(DomainError::TemporarilyUnavailable {
                message: format!(
                    "consent for item {item_id} changed while the webhook was handled"
                ),
            }
            .into());
        }

        Ok(WebhookAction::ConsentStatusUpdate {
            item_id: item_id.to_string(),
            new_status,
            error_detail,
        })
    }
}

// ── Header extractor ───────────────────────────────────────────────────

/// Custom `FromContext` extractor for the `Plaid-Verification` header.
///
/// Extracts the JWT token from the request's `Plaid-Verification` header
/// before the body is consumed, so it can be used alongside a body
/// extractor in a volo-http handler.
struct PlaidVerificationHeader(String);

impl volo_http::server::extract::FromContext for PlaidVerificationHeader {
    type Rejection = (StatusCode, &'static str);

    async fn from_context(
        _cx: &mut volo_http::context::ServerContext,
        parts: &mut volo_http::http::request::Parts,
    ) -> Result<Self, Self::Rejection> {
        let value = parts
            .headers
            .get("Plaid-Verification")
            .ok_or((StatusCode::BAD_REQUEST, "Missing Plaid-Verification header"))?;

        let s = value.to_str().map_err(|_| {
            (
                StatusCode::BAD_REQUEST,
                "Invalid Plaid-Verification header encoding",
            )
        })?;

        Ok(PlaidVerificationHeader(s.to_string()))
    }
}

// ── HTTP routing ───────────────────────────────────────────────────────

/// Shared state for the webhook HTTP handler, injected via `Extension`.
pub(crate) struct WebhookState<S> {
    /// The webhook handler instance.
    pub handler: Arc<PlaidWebhookHandler<S>>,
}

/// Creates a volo-http `Router` for the webhook endpoint.
///
/// The router handles `POST /webhook` with Plaid JWT verification.
/// Both the `Plaid-Verification` header and raw body are extracted
/// for signature verification.
pub fn webhook_router_raw<S>(handler: Arc<PlaidWebhookHandler<S>>) -> Router
where
    S: ConsentStore<PlaidProviderData> + 'static,
{
    let state = Arc::new(WebhookState { handler });

    Router::new()
        .route("/webhook", post(handle_webhook::<S>))
        .layer(Extension(state))
}

/// Handler for the `POST /webhook` endpoint.
///
/// Extracts the `Plaid-Verification` header (via [`PlaidVerificationHeader`]
/// custom `FromContext` extractor) and the raw request body as a `String`,
/// then delegates to the webhook handler for verification and processing.
///
/// The body is read as a `String` and its bytes are used for SHA-256
/// verification. This preserves the exact byte representation sent by
/// Plaid for hash integrity.
///
/// Returns:
/// - **200 OK** on successful processing
/// - **400 Bad Request** if the header is missing or payload is invalid
/// - **401 Unauthorized** on JWT verification failure
/// - **500 Internal Server Error** on processing failure
async fn handle_webhook<S>(
    Extension(state): Extension<Arc<WebhookState<S>>>,
    PlaidVerificationHeader(verification_token): PlaidVerificationHeader,
    body: String,
) -> impl IntoResponse
where
    S: ConsentStore<PlaidProviderData> + 'static,
{
    match state
        .handler
        .handle_webhook(&verification_token, body.as_bytes())
        .await
    {
        Ok(action) => {
            debug!(?action, "Webhook processed successfully");
            (StatusCode::OK, "ok").into_response()
        }
        Err(
            WebhookError::InvalidJwt(_)
            | WebhookError::UnsupportedAlgorithm(_)
            | WebhookError::SignatureVerificationFailed
            | WebhookError::BodyHashMismatch
            | WebhookError::TimestampOutOfRange(_)
            | WebhookError::JwkFetchFailed(_),
        ) => {
            warn!("Webhook verification failed");
            (StatusCode::UNAUTHORIZED, "verification failed").into_response()
        }
        Err(WebhookError::InvalidPayload(msg)) => {
            warn!(%msg, "Invalid webhook payload");
            (StatusCode::BAD_REQUEST, "invalid payload").into_response()
        }
        Err(WebhookError::Processing(e)) => {
            warn!(%e, "Webhook processing error");
            (StatusCode::INTERNAL_SERVER_ERROR, "processing error").into_response()
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    use chrono::Utc;
    use p256::ecdsa::SigningKey as P256SigningKey;
    use p256::elliptic_curve::sec1::ToEncodedPoint;
    use wiremock::matchers::{method, path};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    use bdp_core::consent::{
        AuthorizedConsentState, ConsentRecord, ConsentRecordState, ConsentRecordStatus,
        ConsentStore,
    };
    use bdp_integration::bank_identifier::BankIdentifierScheme;
    use bdp_kv_store::NamespaceConfig;
    use bdp_kv_store_inmemory::{InMemoryBackend, InMemoryNamespace};
    use bdp_store::ConsentStoreKv;

    use crate::client::PlaidClient;
    use crate::integration::PlaidProviderData;

    type TestStore = ConsentStoreKv<InMemoryNamespace>;

    // ── Test helpers ───────────────────────────────────────────────────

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

    /// Create an Authorized consent record with the given item_id.
    /// Save a consent record and register its item_id as a provider_ref.
    async fn save_with_ref(
        store: &impl ConsentStore<PlaidProviderData>,
        record: ConsentRecord<PlaidProviderData>,
    ) {
        let consent_id = record.consent_id.clone();
        let item_id = record.provider_data.item_id.clone();
        ConsentStore::<PlaidProviderData>::save(store, record)
            .await
            .unwrap();
        if let Some(ref item_id) = item_id {
            store.set_provider_ref(item_id, &consent_id).await.unwrap();
        }
    }

    fn make_consent_record(consent_id: &str, item_id: &str) -> ConsentRecord<PlaidProviderData> {
        ConsentRecord {
            consent_id: consent_id.to_string(),
            institution_id: "DEUTDEFF".to_string(),
            installation_id: "inst-1".to_string(),
            provider_data: PlaidProviderData {
                access_token: Some("access-sandbox-test".to_string()),
                item_id: Some(item_id.to_string()),
                link_token: None,
                client_user_id: "inst-1".to_string(),
                institution_id: Some("ins_3".to_string()),
                available_account_ids: vec!["acct-1".to_string()],
                bic: Some("DEUTDEFF".to_string()),
                consent_id: Some(consent_id.to_string()),
                reconfirm_by: None,
                last_confirmed_at: None,
            },
            features: vec![],
            processing_version: Default::default(),
            bank_identifier_scheme: BankIdentifierScheme::Bic,
            redirect_url: "https://example.com/callback".parse().unwrap(),
            created_at: Utc::now(),
            updated_at: Utc::now(),
            state: ConsentRecordState::Authorized(AuthorizedConsentState {
                authorized_at: Utc::now(),
                expires_at: Utc::now() + chrono::Duration::days(90),
            }),
        }
    }

    /// Generate a random P-256 signing key.
    fn make_signing_key() -> P256SigningKey {
        P256SigningKey::random(&mut rand_core::OsRng)
    }

    /// Derive a P-256 verifying key from a signing key.
    fn make_verifying_key(sk: &P256SigningKey) -> P256VerifyingKey {
        *sk.verifying_key()
    }

    /// Create a valid ES256 JWT for testing.
    ///
    /// Builds a JWT with the specified signing key, body (for SHA-256),
    /// and an `iat` offset from the current time (in seconds).
    fn make_test_jwt(signing_key: &P256SigningKey, body: &[u8], iat_offset_secs: i64) -> String {
        make_test_jwt_with_alg(signing_key, body, iat_offset_secs, "ES256")
    }

    /// Create a JWT with a custom algorithm header for testing.
    fn make_test_jwt_with_alg(
        signing_key: &P256SigningKey,
        body: &[u8],
        iat_offset_secs: i64,
        alg: &str,
    ) -> String {
        use p256::ecdsa::signature::Signer;

        let header = serde_json::json!({
            "alg": alg,
            "typ": "JWT",
            "kid": "test-key-id"
        });
        let header_b64 = URL_SAFE_NO_PAD.encode(header.to_string().as_bytes());

        let body_hash = hex::encode(Sha256::digest(body));
        let iat = Utc::now().timestamp() + iat_offset_secs;
        let claims = serde_json::json!({
            "iat": iat,
            "request_body_sha256": body_hash
        });
        let payload_b64 = URL_SAFE_NO_PAD.encode(claims.to_string().as_bytes());

        let signing_input = format!("{}.{}", header_b64, payload_b64);
        let signature: P256Signature = signing_key.sign(signing_input.as_bytes());

        // Use raw R||S format (standard JWS)
        let signature_b64 = URL_SAFE_NO_PAD.encode(signature.to_bytes());

        format!("{}.{}.{}", header_b64, payload_b64, signature_b64)
    }

    // ── JWT verification tests ─────────────────────────────────────────

    #[test]
    fn test_verify_jwt_valid_signature() {
        let sk = make_signing_key();
        let vk = make_verifying_key(&sk);
        let body = b"test body";
        let jwt = make_test_jwt(&sk, body, 0);

        let claims = verify_jwt(&jwt, &vk, body).unwrap();
        assert_eq!(
            claims.request_body_sha256,
            hex::encode(Sha256::digest(body))
        );
    }

    #[test]
    fn test_verify_jwt_rejects_non_es256() {
        let sk = make_signing_key();
        let vk = make_verifying_key(&sk);
        let body = b"test body";

        // Create JWT with RS256 in the header (but still sign with ES256 key)
        let jwt = make_test_jwt_with_alg(&sk, body, 0, "RS256");

        let err = verify_jwt(&jwt, &vk, body).unwrap_err();
        match err {
            WebhookError::UnsupportedAlgorithm(alg) => {
                assert_eq!(alg, "RS256");
            }
            other => panic!("Expected UnsupportedAlgorithm, got: {other:?}"),
        }
    }

    #[test]
    fn test_verify_jwt_rejects_alg_none() {
        let sk = make_signing_key();
        let vk = make_verifying_key(&sk);
        let body = b"test body";

        let jwt = make_test_jwt_with_alg(&sk, body, 0, "none");

        let err = verify_jwt(&jwt, &vk, body).unwrap_err();
        match err {
            WebhookError::UnsupportedAlgorithm(alg) => {
                assert_eq!(alg, "none");
            }
            other => panic!("Expected UnsupportedAlgorithm, got: {other:?}"),
        }
    }

    #[test]
    fn test_verify_jwt_rejects_wrong_key() {
        let sk_a = make_signing_key();
        let sk_b = make_signing_key();
        let vk_b = make_verifying_key(&sk_b);
        let body = b"test body";

        let jwt = make_test_jwt(&sk_a, body, 0);

        let err = verify_jwt(&jwt, &vk_b, body).unwrap_err();
        assert!(
            matches!(err, WebhookError::SignatureVerificationFailed),
            "Expected SignatureVerificationFailed, got: {err:?}"
        );
    }

    #[test]
    fn test_verify_jwt_rejects_body_hash_mismatch() {
        let sk = make_signing_key();
        let vk = make_verifying_key(&sk);
        let body_a = b"original body";
        let body_b = b"tampered body";

        // Sign JWT for body_a
        let jwt = make_test_jwt(&sk, body_a, 0);

        // Verify with body_b
        let err = verify_jwt(&jwt, &vk, body_b).unwrap_err();
        assert!(
            matches!(err, WebhookError::BodyHashMismatch),
            "Expected BodyHashMismatch, got: {err:?}"
        );
    }

    #[test]
    fn test_verify_jwt_rejects_expired_timestamp() {
        let sk = make_signing_key();
        let vk = make_verifying_key(&sk);
        let body = b"test body";

        // iat = 600 seconds in the past (exceeds MAX_CLOCK_SKEW_SECONDS=300)
        let jwt = make_test_jwt(&sk, body, -600);

        let err = verify_jwt(&jwt, &vk, body).unwrap_err();
        match err {
            WebhookError::TimestampOutOfRange(msg) => {
                assert!(msg.contains("skew"), "Expected skew info: {msg}");
            }
            other => panic!("Expected TimestampOutOfRange, got: {other:?}"),
        }
    }

    #[test]
    fn test_verify_jwt_rejects_future_timestamp() {
        let sk = make_signing_key();
        let vk = make_verifying_key(&sk);
        let body = b"test body";

        // iat = 600 seconds in the future (exceeds MAX_CLOCK_SKEW_SECONDS=300)
        let jwt = make_test_jwt(&sk, body, 600);

        let err = verify_jwt(&jwt, &vk, body).unwrap_err();
        match err {
            WebhookError::TimestampOutOfRange(msg) => {
                assert!(msg.contains("skew"), "Expected skew info: {msg}");
            }
            other => panic!("Expected TimestampOutOfRange, got: {other:?}"),
        }
    }

    // ── JWK cache tests ────────────────────────────────────────────────

    /// Build a wiremock JWK response from a signing key.
    fn jwk_response_from_key(
        sk: &P256SigningKey,
        alg: &str,
        expired_at: Option<i64>,
    ) -> serde_json::Value {
        let pk = sk.verifying_key();
        let ec_point = p256::PublicKey::from(pk).to_encoded_point(false);
        let x_b64 = URL_SAFE_NO_PAD.encode(ec_point.x().unwrap());
        let y_b64 = URL_SAFE_NO_PAD.encode(ec_point.y().unwrap());

        let mut key = serde_json::json!({
            "alg": alg,
            "kty": "EC",
            "crv": "P-256",
            "use": "sig",
            "x": x_b64,
            "y": y_b64,
            "kid": "test-key-id",
            "created_at": 1609459200i64,
        });

        if let Some(exp) = expired_at {
            key["expired_at"] = serde_json::json!(exp);
        }

        serde_json::json!({ "key": key, "request_id": "req-jwk" })
    }

    #[tokio::test]
    async fn test_jwk_cache_fetches_on_miss() {
        let sk = make_signing_key();
        let server = MockServer::start().await;

        Mock::given(method("POST"))
            .and(path("/webhook_verification_key/get"))
            .respond_with(
                ResponseTemplate::new(200).set_body_json(jwk_response_from_key(&sk, "ES256", None)),
            )
            .expect(1)
            .mount(&server)
            .await;

        let client = Arc::new(PlaidClient::new_without_auth(&server.uri()));
        let cache = JwkKeyCache::new(client);

        let key = cache.get_key("test-key-id").await.unwrap();
        assert_eq!(key, make_verifying_key(&sk));
    }

    #[tokio::test]
    async fn test_jwk_cache_returns_cached_on_hit() {
        let sk = make_signing_key();
        let server = MockServer::start().await;

        Mock::given(method("POST"))
            .and(path("/webhook_verification_key/get"))
            .respond_with(
                ResponseTemplate::new(200).set_body_json(jwk_response_from_key(&sk, "ES256", None)),
            )
            .expect(1) // Only 1 request expected, not 2
            .mount(&server)
            .await;

        let client = Arc::new(PlaidClient::new_without_auth(&server.uri()));
        let cache = JwkKeyCache::new(client);

        // First call: fetches from server
        let key1 = cache.get_key("test-key-id").await.unwrap();
        // Second call: should use cache
        let key2 = cache.get_key("test-key-id").await.unwrap();

        assert_eq!(key1, key2);
    }

    #[tokio::test]
    async fn test_jwk_cache_rejects_non_es256_key() {
        let sk = make_signing_key();
        let server = MockServer::start().await;

        Mock::given(method("POST"))
            .and(path("/webhook_verification_key/get"))
            .respond_with(
                ResponseTemplate::new(200).set_body_json(jwk_response_from_key(&sk, "RS256", None)),
            )
            .expect(1)
            .mount(&server)
            .await;

        let client = Arc::new(PlaidClient::new_without_auth(&server.uri()));
        let cache = JwkKeyCache::new(client);

        let err = cache.get_key("test-key-id").await.unwrap_err();
        match err {
            WebhookError::UnsupportedAlgorithm(msg) => {
                assert!(msg.contains("RS256"), "Expected RS256 in message: {msg}");
            }
            other => panic!("Expected UnsupportedAlgorithm, got: {other:?}"),
        }
    }

    #[tokio::test]
    async fn test_jwk_cache_rejects_expired_key() {
        let sk = make_signing_key();
        let server = MockServer::start().await;

        // expired_at in the past
        let expired_at = Utc::now().timestamp() - 3600;

        Mock::given(method("POST"))
            .and(path("/webhook_verification_key/get"))
            .respond_with(
                ResponseTemplate::new(200).set_body_json(jwk_response_from_key(
                    &sk,
                    "ES256",
                    Some(expired_at),
                )),
            )
            .expect(1)
            .mount(&server)
            .await;

        let client = Arc::new(PlaidClient::new_without_auth(&server.uri()));
        let cache = JwkKeyCache::new(client);

        let err = cache.get_key("test-key-id").await.unwrap_err();
        match err {
            WebhookError::JwkFetchFailed(msg) => {
                assert!(
                    msg.contains("expired"),
                    "Expected 'expired' in message: {msg}"
                );
            }
            other => panic!("Expected JwkFetchFailed, got: {other:?}"),
        }
    }

    // ── Webhook dispatch tests ─────────────────────────────────────────

    /// Helper: create a PlaidWebhookHandler with the given store and
    /// a mock JWK cache (no real Plaid API needed for dispatch tests).
    async fn make_handler_for_dispatch(store: Arc<TestStore>) -> PlaidWebhookHandler<TestStore> {
        let server = MockServer::start().await;
        let client = Arc::new(PlaidClient::new_without_auth(&server.uri()));
        let key_cache = Arc::new(JwkKeyCache::new(client));
        PlaidWebhookHandler::new(key_cache, store)
    }

    #[tokio::test]
    async fn test_dispatch_sync_updates_available() {
        let store = Arc::new(make_store());
        let handler = make_handler_for_dispatch(store).await;

        let payload = WebhookPayload {
            webhook_type: "TRANSACTIONS".into(),
            webhook_code: "SYNC_UPDATES_AVAILABLE".into(),
            item_id: "item-123".into(),
            error: None,
        };

        let action = handler.dispatch_webhook(&payload).await.unwrap();
        match action {
            WebhookAction::TriggerSync { item_id } => {
                assert_eq!(item_id, "item-123");
            }
            other => panic!("Expected TriggerSync, got: {other:?}"),
        }
    }

    #[tokio::test]
    async fn test_dispatch_default_update() {
        let store = Arc::new(make_store());
        let handler = make_handler_for_dispatch(store).await;

        let payload = WebhookPayload {
            webhook_type: "TRANSACTIONS".into(),
            webhook_code: "DEFAULT_UPDATE".into(),
            item_id: "item-456".into(),
            error: None,
        };

        let action = handler.dispatch_webhook(&payload).await.unwrap();
        match action {
            WebhookAction::TriggerSync { item_id } => {
                assert_eq!(item_id, "item-456");
            }
            other => panic!("Expected TriggerSync, got: {other:?}"),
        }
    }

    #[tokio::test]
    async fn test_dispatch_pending_expiration_updates_consent() {
        let store = Arc::new(make_store());
        let record = make_consent_record("consent-exp", "item-exp");
        save_with_ref(&*store, record).await;

        let handler = make_handler_for_dispatch(store.clone()).await;

        let payload = WebhookPayload {
            webhook_type: "ITEM".into(),
            webhook_code: "PENDING_EXPIRATION".into(),
            item_id: "item-exp".into(),
            error: None,
        };

        let action = handler.dispatch_webhook(&payload).await.unwrap();
        match action {
            WebhookAction::ConsentStatusUpdate {
                item_id,
                new_status,
                ..
            } => {
                assert_eq!(item_id, "item-exp");
                assert_eq!(new_status, ConsentRecordStatus::Expired);
            }
            other => panic!("Expected ConsentStatusUpdate, got: {other:?}"),
        }

        // Verify the store was updated
        let updated: ConsentRecord<PlaidProviderData> =
            store.get_by_id("consent-exp").await.unwrap().unwrap();
        assert_eq!(updated.status(), ConsentRecordStatus::Expired);
    }

    #[tokio::test]
    async fn test_dispatch_user_permission_revoked() {
        let store = Arc::new(make_store());
        let record = make_consent_record("consent-rev", "item-rev");
        save_with_ref(&*store, record).await;

        let handler = make_handler_for_dispatch(store.clone()).await;

        let payload = WebhookPayload {
            webhook_type: "ITEM".into(),
            webhook_code: "USER_PERMISSION_REVOKED".into(),
            item_id: "item-rev".into(),
            error: None,
        };

        let action = handler.dispatch_webhook(&payload).await.unwrap();
        match action {
            WebhookAction::ConsentStatusUpdate {
                item_id,
                new_status,
                ..
            } => {
                assert_eq!(item_id, "item-rev");
                assert_eq!(new_status, ConsentRecordStatus::Revoked);
            }
            other => panic!("Expected ConsentStatusUpdate, got: {other:?}"),
        }

        let updated: ConsentRecord<PlaidProviderData> =
            store.get_by_id("consent-rev").await.unwrap().unwrap();
        assert_eq!(updated.status(), ConsentRecordStatus::Revoked);
    }

    #[tokio::test]
    async fn test_dispatch_item_error_with_detail() {
        let store = Arc::new(make_store());
        let record = make_consent_record("consent-err", "item-err");
        save_with_ref(&*store, record).await;

        let handler = make_handler_for_dispatch(store.clone()).await;

        let payload = WebhookPayload {
            webhook_type: "ITEM".into(),
            webhook_code: "ERROR".into(),
            item_id: "item-err".into(),
            error: Some(WebhookPayloadError {
                error_type: "ITEM_ERROR".into(),
                error_code: "ITEM_LOCKED".into(),
                error_message: "The account is locked".into(),
            }),
        };

        let action = handler.dispatch_webhook(&payload).await.unwrap();
        match action {
            WebhookAction::ConsentStatusUpdate {
                item_id,
                new_status,
                error_detail,
            } => {
                assert_eq!(item_id, "item-err");
                assert_eq!(new_status, ConsentRecordStatus::Error);
                let detail = error_detail.unwrap();
                assert!(detail.contains("ITEM_LOCKED"));
                assert!(detail.contains("The account is locked"));
            }
            other => panic!("Expected ConsentStatusUpdate, got: {other:?}"),
        }

        let updated: ConsentRecord<PlaidProviderData> =
            store.get_by_id("consent-err").await.unwrap().unwrap();
        assert_eq!(updated.status(), ConsentRecordStatus::Error);
        assert!(updated.error_detail().is_some());
        assert_eq!(updated.error_code(), Some(ConsentErrorCode::ProviderError));
    }

    #[tokio::test]
    async fn test_dispatch_item_error_login_required_maps_to_reauth() {
        let store = Arc::new(make_store());
        let record = make_consent_record("consent-reauth", "item-reauth");
        save_with_ref(&*store, record).await;

        let handler = make_handler_for_dispatch(store.clone()).await;

        let payload = WebhookPayload {
            webhook_type: "ITEM".into(),
            webhook_code: "ERROR".into(),
            item_id: "item-reauth".into(),
            error: Some(WebhookPayloadError {
                error_type: "ITEM_ERROR".into(),
                error_code: "ITEM_LOGIN_REQUIRED".into(),
                error_message: "the login details of this item have changed".into(),
            }),
        };

        let action = handler.dispatch_webhook(&payload).await.unwrap();
        match action {
            WebhookAction::ConsentStatusUpdate {
                item_id,
                new_status,
                error_detail,
            } => {
                assert_eq!(item_id, "item-reauth");
                assert_eq!(new_status, ConsentRecordStatus::ReauthorizationRequired);
                assert!(error_detail.unwrap().contains("ITEM_LOGIN_REQUIRED"));
            }
            other => panic!("Expected ConsentStatusUpdate, got: {other:?}"),
        }

        let updated: ConsentRecord<PlaidProviderData> =
            store.get_by_id("consent-reauth").await.unwrap().unwrap();
        assert_eq!(
            updated.status(),
            ConsentRecordStatus::ReauthorizationRequired
        );
    }

    /// A store whose conditional updates always find the record changed:
    /// another writer got there between the read and the write.
    struct ConflictingStore(TestStore);

    impl ConsentStore<PlaidProviderData> for ConflictingStore {
        async fn save(&self, record: ConsentRecord<PlaidProviderData>) -> Result<(), DomainError> {
            self.0.save(record).await
        }

        async fn get_by_id(
            &self,
            consent_id: &str,
        ) -> Result<Option<ConsentRecord<PlaidProviderData>>, DomainError> {
            self.0.get_by_id(consent_id).await
        }

        async fn find_pending_by_installation_and_institution(
            &self,
            installation_id: &str,
            institution_id: &str,
        ) -> Result<Option<ConsentRecord<PlaidProviderData>>, DomainError> {
            self.0
                .find_pending_by_installation_and_institution(installation_id, institution_id)
                .await
        }

        async fn update(
            &self,
            record: ConsentRecord<PlaidProviderData>,
        ) -> Result<(), DomainError> {
            self.0.update(record).await
        }

        async fn update_if_unchanged(
            &self,
            _record: ConsentRecord<PlaidProviderData>,
            _expected_updated_at: chrono::DateTime<Utc>,
        ) -> Result<bool, DomainError> {
            Ok(false)
        }

        async fn delete(&self, consent_id: &str) -> Result<(), DomainError> {
            ConsentStore::<PlaidProviderData>::delete(&self.0, consent_id).await
        }

        async fn list_all(&self) -> Result<Vec<ConsentRecord<PlaidProviderData>>, DomainError> {
            self.0.list_all().await
        }

        async fn find_by<F>(
            &self,
            predicate: F,
        ) -> Result<Option<ConsentRecord<PlaidProviderData>>, DomainError>
        where
            F: Fn(&ConsentRecord<PlaidProviderData>) -> bool + Send + Sync,
        {
            self.0.find_by(predicate).await
        }

        async fn set_provider_ref(
            &self,
            provider_ref: &str,
            consent_id: &str,
        ) -> Result<(), DomainError> {
            ConsentStore::<PlaidProviderData>::set_provider_ref(&self.0, provider_ref, consent_id)
                .await
        }

        async fn get_by_provider_ref(
            &self,
            provider_ref: &str,
        ) -> Result<Option<ConsentRecord<PlaidProviderData>>, DomainError> {
            self.0.get_by_provider_ref(provider_ref).await
        }

        async fn delete_provider_ref(&self, provider_ref: &str) -> Result<(), DomainError> {
            ConsentStore::<PlaidProviderData>::delete_provider_ref(&self.0, provider_ref).await
        }
    }

    /// A status update that loses the race to another writer answers 5xx,
    /// so Plaid redelivers the webhook against the record as it is now.
    #[tokio::test]
    async fn test_webhook_losing_a_concurrent_write_answers_5xx() {
        let sk = make_signing_key();
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/webhook_verification_key/get"))
            .respond_with(
                ResponseTemplate::new(200).set_body_json(jwk_response_from_key(&sk, "ES256", None)),
            )
            .mount(&server)
            .await;
        let store = ConflictingStore(make_store());
        save_with_ref(&store, make_consent_record("consent-race", "item-race")).await;
        let key_cache = Arc::new(JwkKeyCache::new(Arc::new(PlaidClient::new_without_auth(
            &server.uri(),
        ))));
        let state = Arc::new(WebhookState {
            handler: Arc::new(PlaidWebhookHandler::new(key_cache, Arc::new(store))),
        });

        let body = r#"{"webhook_type":"ITEM","webhook_code":"USER_PERMISSION_REVOKED","item_id":"item-race"}"#;
        let jwt = make_test_jwt(&sk, body.as_bytes(), 0);
        let err = state
            .handler
            .handle_webhook(&jwt, body.as_bytes())
            .await
            .unwrap_err();
        assert!(
            matches!(
                err,
                WebhookError::Processing(DomainError::TemporarilyUnavailable { .. })
            ),
            "{err:?}"
        );

        let response = handle_webhook::<ConflictingStore>(
            Extension(Arc::clone(&state)),
            PlaidVerificationHeader(make_test_jwt(&sk, body.as_bytes(), 0)),
            body.to_string(),
        )
        .await
        .into_response();
        assert_eq!(response.status(), StatusCode::INTERNAL_SERVER_ERROR);
    }

    #[tokio::test]
    async fn test_dispatch_unknown_type_ignored() {
        let store = Arc::new(make_store());
        let handler = make_handler_for_dispatch(store).await;

        let payload = WebhookPayload {
            webhook_type: "ASSETS".into(),
            webhook_code: "PRODUCT_READY".into(),
            item_id: "item-xyz".into(),
            error: None,
        };

        let action = handler.dispatch_webhook(&payload).await.unwrap();
        match action {
            WebhookAction::Ignored {
                webhook_type,
                webhook_code,
            } => {
                assert_eq!(webhook_type, "ASSETS");
                assert_eq!(webhook_code, "PRODUCT_READY");
            }
            other => panic!("Expected Ignored, got: {other:?}"),
        }
    }

    #[tokio::test]
    async fn test_dispatch_item_not_found_returns_ignored() {
        let store = Arc::new(make_store());
        // Do NOT insert any consent record
        let handler = make_handler_for_dispatch(store).await;

        let payload = WebhookPayload {
            webhook_type: "ITEM".into(),
            webhook_code: "PENDING_EXPIRATION".into(),
            item_id: "item-unknown".into(),
            error: None,
        };

        let action = handler.dispatch_webhook(&payload).await.unwrap();
        match action {
            WebhookAction::Ignored { .. } => {}
            other => panic!("Expected Ignored for unknown item, got: {other:?}"),
        }
    }
}
