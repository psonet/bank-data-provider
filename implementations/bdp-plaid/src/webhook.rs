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
//! - A verified token is acted on once within that window (replay dedupe,
//!   per replica: each process remembers only the webhooks it handled)
//! - Request body SHA-256 integrity check

use std::collections::HashMap;
use std::sync::{Arc, MutexGuard, PoisonError};
use std::time::Duration;

use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use chrono::{DateTime, Utc};
use p256::ecdsa::signature::Verifier;
use p256::ecdsa::Signature as P256Signature;
use p256::ecdsa::VerifyingKey as P256VerifyingKey;
use serde::Deserialize;
use sha2::{Digest, Sha256};
use tokio::sync::{Mutex, RwLock};
use tokio::time::Instant;
use tracing::{debug, info, warn};
use volo_http::http::StatusCode;
use volo_http::server::route::{post, Router};
use volo_http::server::IntoResponse;
use volo_http::utils::Extension;

use bdp_core::consent::{ConsentErrorCode, ConsentRecord, ConsentRecordStatus};
use bdp_core::ConsentStore;
use bdp_integration::error::DomainError;
use bdp_metrics::http_limits::{with_request_limits, WEBHOOK_BODY_LIMIT};

use crate::client::{PlaidClient, PlaidError, WebhookJwk};
use crate::integration::PlaidProviderData;

// ── Constants ──────────────────────────────────────────────────────────

/// Maximum allowed clock skew between server time and JWT `iat` claim.
const MAX_CLOCK_SKEW_SECONDS: i64 = 300;

/// Time-to-live for cached JWK verification keys.
const JWK_CACHE_TTL: Duration = Duration::from_secs(24 * 60 * 60);

/// How long past [`JWK_CACHE_TTL`] a key is still served when its refresh
/// fails without Plaid refusing the key id.
const JWK_STALE_GRACE: Duration = Duration::from_secs(60 * 60);

/// How long a `kid` Plaid refused (a 4xx answer) is refused without asking.
const JWK_MISS_TTL: Duration = Duration::from_secs(60);

/// Fetches of never-seen `kid`s allowed back to back before
/// [`JWK_FETCH_REFILL`] applies.
const JWK_FETCH_BURST: u32 = 4;

/// Interval at which one more fetch of a never-seen `kid` becomes available.
const JWK_FETCH_REFILL: Duration = Duration::from_secs(15);

/// Upper bound on one key fetch. Above the client's rate-limit backoff
/// (1 + 2 + 4 s), so a rate-limited fetch ends with Plaid's answer.
const JWK_FETCH_TIMEOUT: Duration = Duration::from_secs(15);

/// Longest `kid` accepted. Plaid issues UUIDs (36 characters).
const MAX_KID_LEN: usize = 64;

/// Upper bound on remembered tokens. Only Plaid-signed tokens get in.
const MAX_SEEN_TOKENS: usize = 10_000;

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
    expired_at: Option<i64>,
}

/// What the cache holds for a `kid`.
enum Lookup {
    /// Younger than [`JWK_CACHE_TTL`].
    Fresh(P256VerifyingKey),
    /// Aged out, but within [`JWK_STALE_GRACE`]: refreshed outside the
    /// budget, and served if the refresh fails transiently.
    Stale(P256VerifyingKey),
    Absent,
}

/// Token bucket for fetches of never-seen `kid`s: [`JWK_FETCH_BURST`]
/// tokens, one more every [`JWK_FETCH_REFILL`].
struct FetchBudget {
    tokens: u32,
    refilled_at: Instant,
}

impl Default for FetchBudget {
    fn default() -> Self {
        Self {
            tokens: JWK_FETCH_BURST,
            refilled_at: Instant::now(),
        }
    }
}

impl FetchBudget {
    fn try_take(&mut self) -> bool {
        let refills =
            u32::try_from(self.refilled_at.elapsed().as_nanos() / JWK_FETCH_REFILL.as_nanos())
                .unwrap_or(u32::MAX);
        if refills >= JWK_FETCH_BURST - self.tokens {
            self.tokens = JWK_FETCH_BURST;
            self.refilled_at = Instant::now();
        } else {
            self.tokens += refills;
            self.refilled_at += JWK_FETCH_REFILL * refills;
        }
        if self.tokens == 0 {
            return false;
        }
        self.tokens -= 1;
        true
    }
}

/// Bookkeeping for fetches, behind a lock never held across an await.
#[derive(Default)]
struct FetchState {
    /// `kid`s Plaid said it does not know, with when it said so.
    misses: HashMap<String, Instant>,
    /// One lock per `kid` being fetched, so concurrent requests for it share
    /// one call; removed when its last holder is done.
    in_flight: HashMap<String, Arc<Mutex<()>>>,
    budget: FetchBudget,
}

/// Cache for Plaid JWK verification keys.
///
/// Fetches keys from Plaid's `/webhook_verification_key/get` endpoint
/// on cache miss and caches them for [`JWK_CACHE_TTL`]. Validates that
/// fetched keys use ES256 on the P-256 curve and are not expired.
///
/// The `kid` comes from an unauthenticated request, so fetches are
/// bounded: malformed ids never reach Plaid, an id Plaid refused is not
/// asked for again for [`JWK_MISS_TTL`], concurrent requests for one id
/// share a single call, and a token bucket caps how often never-seen ids
/// reach Plaid. A key already validated is refreshed outside the bucket.
///
/// Locks are taken in one order: a `kid`'s in-flight lock, then the cache
/// or the fetch state, never both of the latter at once.
pub struct JwkKeyCache {
    client: Arc<PlaidClient>,
    cache: RwLock<HashMap<String, CachedKey>>,
    state: std::sync::Mutex<FetchState>,
}

impl JwkKeyCache {
    /// Create a new JWK key cache backed by the given Plaid client.
    pub fn new(client: Arc<PlaidClient>) -> Self {
        Self {
            client,
            cache: RwLock::new(HashMap::new()),
            state: std::sync::Mutex::default(),
        }
    }

    /// Get the P-256 verifying key for the given key ID.
    ///
    /// Returns a cached key if available and not expired, otherwise
    /// fetches from Plaid's API, validates, and caches it.
    pub(crate) async fn get_key(&self, kid: &str) -> Result<P256VerifyingKey, WebhookError> {
        if !is_well_formed_kid(kid) {
            return Err(WebhookError::InvalidJwt("malformed kid".into()));
        }
        if let Lookup::Fresh(key) = self.lookup(kid).await? {
            return Ok(key);
        }

        let in_flight = InFlight::join(self, kid);
        let _turn = in_flight.slot.lock().await;
        self.refresh(kid).await
    }

    /// Fetch `kid` unless a request ahead of this one already settled it.
    async fn refresh(&self, kid: &str) -> Result<P256VerifyingKey, WebhookError> {
        let stale = match self.lookup(kid).await? {
            Lookup::Fresh(key) => return Ok(key),
            Lookup::Stale(key) => Some(key),
            Lookup::Absent => None,
        };
        if stale.is_none() {
            self.admit_unknown(kid)?;
        }

        match tokio::time::timeout(
            JWK_FETCH_TIMEOUT,
            self.client.webhook_verification_key_get(kid),
        )
        .await
        {
            Ok(Ok(response)) => {
                // An expired key stays refused for the miss TTL instead of
                // being fetched again on every webhook that names it.
                if response
                    .key
                    .expired_at
                    .is_some_and(|expired_at| expired_at <= Utc::now().timestamp())
                {
                    self.state().misses.insert(kid.to_string(), Instant::now());
                    self.cache.write().await.remove(kid);
                }
                let verifying_key = verifying_key_of(kid, &response.key)?;
                self.cache.write().await.insert(
                    kid.to_string(),
                    CachedKey {
                        verifying_key,
                        fetched_at: Instant::now(),
                        expired_at: response.key.expired_at,
                    },
                );
                Ok(verifying_key)
            }
            Ok(Err(e)) if is_unknown_key(&e) => {
                self.state().misses.insert(kid.to_string(), Instant::now());
                self.cache.write().await.remove(kid);
                Err(WebhookError::JwkFetchFailed(e.to_string()))
            }
            Ok(Err(e)) => stale.ok_or(WebhookError::JwkFetchFailed(e.to_string())),
            Err(_) => {
                warn!(
                    reason = "jwk_fetch_timeout",
                    serving_stale_key = stale.is_some(),
                    "Plaid did not answer a JWK fetch in time",
                );
                stale.ok_or_else(|| {
                    WebhookError::JwkFetchFailed(format!(
                        "JWK fetch timed out after {}s",
                        JWK_FETCH_TIMEOUT.as_secs()
                    ))
                })
            }
        }
    }

    /// Let a never-seen `kid` reach Plaid: not refused recently, and within
    /// the budget.
    fn admit_unknown(&self, kid: &str) -> Result<(), WebhookError> {
        let mut state = self.state();
        state
            .misses
            .retain(|_, refused_at| refused_at.elapsed() < JWK_MISS_TTL);
        if state.misses.contains_key(kid) {
            return Err(WebhookError::JwkFetchFailed(
                "JWK key id refused by Plaid recently".into(),
            ));
        }
        if !state.budget.try_take() {
            warn!(
                reason = "jwk_fetch_budget_exhausted",
                "Rejecting a webhook signed with an unknown key id: JWK fetch budget exhausted",
            );
            return Err(WebhookError::JwkFetchFailed(
                "JWK fetch budget exhausted".into(),
            ));
        }
        Ok(())
    }

    /// What the cache holds for `kid`, refusing a cached key whose
    /// `expired_at` has passed.
    async fn lookup(&self, kid: &str) -> Result<Lookup, WebhookError> {
        Ok(match self.cache.read().await.get(kid) {
            Some(cached) if cached.fetched_at.elapsed() < JWK_CACHE_TTL => {
                check_not_expired(kid, cached.expired_at)?;
                Lookup::Fresh(cached.verifying_key)
            }
            Some(cached) if cached.fetched_at.elapsed() < JWK_CACHE_TTL + JWK_STALE_GRACE => {
                check_not_expired(kid, cached.expired_at)?;
                Lookup::Stale(cached.verifying_key)
            }
            _ => Lookup::Absent,
        })
    }

    fn state(&self) -> std::sync::MutexGuard<'_, FetchState> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

/// A request's share of a `kid`'s in-flight lock. Dropping it, also when
/// the request is cancelled, removes the lock once nobody else holds it.
struct InFlight<'a> {
    cache: &'a JwkKeyCache,
    kid: &'a str,
    slot: Arc<Mutex<()>>,
}

impl<'a> InFlight<'a> {
    fn join(cache: &'a JwkKeyCache, kid: &'a str) -> Self {
        let slot = Arc::clone(cache.state().in_flight.entry(kid.to_string()).or_default());
        Self { cache, kid, slot }
    }
}

impl Drop for InFlight<'_> {
    fn drop(&mut self) {
        let mut state = self.cache.state();
        // The map and this share are the only owners once nobody else waits.
        if Arc::strong_count(&self.slot) == 2 {
            state.in_flight.remove(self.kid);
        }
    }
}

/// Whether Plaid refused the key id itself, rather than failing to answer.
fn is_unknown_key(error: &PlaidError) -> bool {
    matches!(
        error,
        PlaidError::Api { http_status, .. } if (400..500).contains(http_status) && *http_status != 429
    )
}

/// Validate a JWK Plaid returned for `kid` and turn it into a P-256 key.
fn verifying_key_of(kid: &str, jwk: &WebhookJwk) -> Result<P256VerifyingKey, WebhookError> {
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

    check_not_expired(kid, jwk.expired_at)?;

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
    Ok(P256VerifyingKey::from(public_key))
}

/// Reject a key whose Plaid-reported `expired_at` (Unix seconds) has passed.
fn check_not_expired(kid: &str, expired_at: Option<i64>) -> Result<(), WebhookError> {
    match expired_at {
        Some(expired_at) if expired_at <= Utc::now().timestamp() => Err(
            WebhookError::JwkFetchFailed(format!("JWK key '{kid}' expired at {expired_at}")),
        ),
        _ => Ok(()),
    }
}

/// Whether `kid` is a plausible Plaid key id: short and URL-safe.
fn is_well_formed_kid(kid: &str) -> bool {
    (1..=MAX_KID_LEN).contains(&kid.len())
        && kid
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}

// ── Replay protection ──────────────────────────────────────────────────

/// SHA-256 digests of the signing inputs (`header.payload`) of recently
/// handled webhooks, each with the last Unix second its token verifies.
///
/// Keyed on the signing input rather than the token: the signature segment
/// has several valid encodings of one signature (raw or DER, and high-S).
#[derive(Default)]
struct SeenTokens(HashMap<[u8; 32], i64>);

impl SeenTokens {
    /// Reserve `key` until `valid_until`; `false` if it is still reserved
    /// at `now`. At the cap, expired entries go first, then the oldest.
    fn reserve(&mut self, key: [u8; 32], valid_until: i64, now: i64) -> bool {
        if self.0.get(&key).is_some_and(|&until| now <= until) {
            return false;
        }
        if self.0.len() >= MAX_SEEN_TOKENS {
            self.0.retain(|_, until| now <= *until);
        }
        if self.0.len() >= MAX_SEEN_TOKENS {
            if let Some(oldest) = self
                .0
                .iter()
                .min_by_key(|(_, until)| **until)
                .map(|(k, _)| *k)
            {
                self.0.remove(&oldest);
            }
        }
        self.0.insert(key, valid_until);
        true
    }

    /// Give up a reservation, so a redelivery of the same webhook is handled.
    fn release(&mut self, key: &[u8; 32]) {
        self.0.remove(key);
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
    /// When the Item's consent expires, sent with `ITEM/PENDING_EXPIRATION`.
    #[serde(default)]
    pub consent_expiration_time: Option<DateTime<Utc>>,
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
    /// The consent stays authorized; its expiry moved to `expires_at`.
    ConsentExpiryUpdate {
        item_id: String,
        expires_at: DateTime<Utc>,
    },
    /// The webhook was recognized but no action is needed.
    Ignored {
        webhook_type: String,
        webhook_code: String,
    },
    /// The same verified token was already handled; nothing is done again.
    Replayed,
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
    seen_tokens: std::sync::Mutex<SeenTokens>,
}

impl<S> PlaidWebhookHandler<S>
where
    S: ConsentStore<PlaidProviderData>,
{
    /// Create a new webhook handler.
    pub fn new(key_cache: Arc<JwkKeyCache>, store: Arc<S>) -> Self {
        Self {
            key_cache,
            store,
            seen_tokens: std::sync::Mutex::default(),
        }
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
        let claims = verify_jwt(verification_header, &verifying_key, raw_body)?;
        debug!("Webhook JWT verified successfully");

        let signing_input = verification_header
            .rsplit_once('.')
            .map_or(verification_header, |(input, _signature)| input);
        let key: [u8; 32] = Sha256::digest(signing_input.as_bytes()).into();
        let valid_until = claims.iat.saturating_add(MAX_CLOCK_SKEW_SECONDS);
        if !self
            .seen_tokens()
            .reserve(key, valid_until, Utc::now().timestamp())
        {
            info!("Ignoring replayed Plaid webhook");
            return Ok(WebhookAction::Replayed);
        }

        let handled = self.process(raw_body).await;
        if handled.is_err() {
            self.seen_tokens().release(&key);
        }
        handled
    }

    fn seen_tokens(&self) -> MutexGuard<'_, SeenTokens> {
        self.seen_tokens
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
    }

    /// Parse a verified payload and act on it.
    async fn process(&self, raw_body: &[u8]) -> Result<WebhookAction, WebhookError> {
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
                let expires_at = payload.consent_expiration_time.ok_or_else(|| {
                    WebhookError::InvalidPayload(
                        "PENDING_EXPIRATION without consent_expiration_time".into(),
                    )
                })?;
                self.record_pending_expiration(&payload.item_id, expires_at)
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

    /// The consent an item belongs to, warning when there is none.
    async fn consent_for_item(
        &self,
        item_id: &str,
    ) -> Result<Option<ConsentRecord<PlaidProviderData>>, WebhookError> {
        let record = self.store.get_by_provider_ref(item_id).await?;
        if record.is_none() {
            warn!(
                item_id = %item_id,
                "Webhook received for unknown item_id, ignoring",
            );
        }
        Ok(record)
    }

    /// Record the expiry Plaid announced ahead of time on an authorized
    /// consent. The consent keeps syncing until then.
    async fn record_pending_expiration(
        &self,
        item_id: &str,
        expires_at: DateTime<Utc>,
    ) -> Result<WebhookAction, WebhookError> {
        let Some(mut record) = self.consent_for_item(item_id).await? else {
            return Ok(unknown_item());
        };
        if record.status() != ConsentRecordStatus::Authorized {
            info!(
                consent_id = %record.consent_id,
                status = ?record.status(),
                "Pending expiration for a consent that is not authorized, ignoring",
            );
            return Ok(WebhookAction::Ignored {
                webhook_type: "ITEM".into(),
                webhook_code: "PENDING_EXPIRATION".into(),
            });
        }

        info!(
            consent_id = %record.consent_id,
            item_id = %item_id,
            %expires_at,
            "Recording consent expiry from webhook",
        );
        let read_at = record.updated_at;
        record.reconcile_authorized(Utc::now(), expires_at);
        if !self.store.update_if_unchanged(record, read_at).await? {
            // A 5xx makes Plaid redeliver; the retry sees the current record.
            return Err(DomainError::TemporarilyUnavailable {
                message: format!(
                    "consent for item {item_id} changed while the webhook was handled"
                ),
            }
            .into());
        }

        Ok(WebhookAction::ConsentExpiryUpdate {
            item_id: item_id.to_string(),
            expires_at,
        })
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
        let Some(mut record) = self.consent_for_item(item_id).await? else {
            return Ok(unknown_item());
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

/// What a webhook for an item with no consent here comes to.
fn unknown_item() -> WebhookAction {
    WebhookAction::Ignored {
        webhook_type: "ITEM".into(),
        webhook_code: "unknown_item".into(),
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

    let router = Router::new()
        .route("/webhook", post(handle_webhook::<S>))
        .layer(Extension(state));
    with_request_limits(router, WEBHOOK_BODY_LIMIT)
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
/// - **413 Payload Too Large** if the body exceeds [`WEBHOOK_BODY_LIMIT`]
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
    use wiremock::matchers::{body_partial_json, method, path};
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
            bank_identifiers: Default::default(),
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

    #[tokio::test]
    async fn test_jwk_cache_rejects_cached_key_once_expired() {
        let sk = make_signing_key();
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/webhook_verification_key/get"))
            .respond_with(
                ResponseTemplate::new(200).set_body_json(jwk_response_from_key(&sk, "ES256", None)),
            )
            .expect(0)
            .mount(&server)
            .await;
        let cache = JwkKeyCache::new(Arc::new(PlaidClient::new_without_auth(&server.uri())));
        cache.cache.write().await.insert(
            "test-key-id".into(),
            CachedKey {
                verifying_key: make_verifying_key(&sk),
                fetched_at: Instant::now(),
                expired_at: Some(Utc::now().timestamp() - 1),
            },
        );

        let err = cache.get_key("test-key-id").await.unwrap_err();
        match err {
            WebhookError::JwkFetchFailed(msg) => {
                assert!(msg.contains("expired"), "Expected 'expired' in: {msg}");
            }
            other => panic!("Expected JwkFetchFailed, got: {other:?}"),
        }
    }

    // ── Replay tests ───────────────────────────────────────────────────

    #[tokio::test]
    async fn test_handle_webhook_ignores_replayed_token() {
        let sk = make_signing_key();
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/webhook_verification_key/get"))
            .respond_with(
                ResponseTemplate::new(200).set_body_json(jwk_response_from_key(&sk, "ES256", None)),
            )
            .mount(&server)
            .await;
        let key_cache = Arc::new(JwkKeyCache::new(Arc::new(PlaidClient::new_without_auth(
            &server.uri(),
        ))));
        let handler = PlaidWebhookHandler::new(key_cache, Arc::new(make_store()));

        let body = br#"{"webhook_type":"TRANSACTIONS","webhook_code":"SYNC_UPDATES_AVAILABLE","item_id":"item-1"}"#;
        let jwt = make_test_jwt(&sk, body, 0);

        let first = handler.handle_webhook(&jwt, body).await.unwrap();
        assert!(
            matches!(&first, WebhookAction::TriggerSync { item_id } if item_id == "item-1"),
            "Expected TriggerSync, got: {first:?}"
        );
        let second = handler.handle_webhook(&jwt, body).await.unwrap();
        assert!(
            matches!(second, WebhookAction::Replayed),
            "Expected Replayed, got: {second:?}"
        );

        let fresh = make_test_jwt(&sk, body, -10);
        let third = handler.handle_webhook(&fresh, body).await.unwrap();
        assert!(matches!(third, WebhookAction::TriggerSync { .. }));
    }

    #[test]
    fn test_seen_tokens_refuse_a_live_key_and_accept_it_once_expired() {
        let mut seen = SeenTokens::default();
        assert!(seen.reserve([1; 32], 1_000, 700));
        assert!(
            !seen.reserve([1; 32], 1_000, 1_000),
            "live through its last second"
        );
        assert!(
            seen.reserve([1; 32], 1_300, 1_001),
            "expired: the token no longer verifies"
        );
        seen.release(&[1; 32]);
        assert!(
            seen.reserve([1; 32], 1_300, 1_002),
            "released: a redelivery is handled"
        );
    }

    #[test]
    fn test_seen_tokens_at_the_cap_evict_the_oldest() {
        let mut seen = SeenTokens::default();
        let key = |i: usize| {
            let mut k = [0u8; 32];
            k[..8].copy_from_slice(&u64::try_from(i).unwrap().to_be_bytes());
            k
        };
        for i in 0..MAX_SEEN_TOKENS {
            assert!(seen.reserve(key(i), 1_000 + i64::try_from(i).unwrap(), 0));
        }
        assert!(seen.reserve(key(MAX_SEEN_TOKENS), 50_000, 0));
        assert_eq!(seen.0.len(), MAX_SEEN_TOKENS);
        assert!(!seen.0.contains_key(&key(0)), "the oldest went");
        assert!(seen.0.contains_key(&key(1)));
    }

    /// Webhook handler over a JWK served for `sk`, with an empty store.
    async fn handler_trusting(sk: &P256SigningKey) -> (MockServer, PlaidWebhookHandler<TestStore>) {
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/webhook_verification_key/get"))
            .respond_with(
                ResponseTemplate::new(200).set_body_json(jwk_response_from_key(sk, "ES256", None)),
            )
            .mount(&server)
            .await;
        let key_cache = Arc::new(JwkKeyCache::new(Arc::new(PlaidClient::new_without_auth(
            &server.uri(),
        ))));
        (
            server,
            PlaidWebhookHandler::new(key_cache, Arc::new(make_store())),
        )
    }

    #[tokio::test]
    async fn test_handle_webhook_treats_a_re_encoded_signature_as_a_replay() {
        let sk = make_signing_key();
        let (_server, handler) = handler_trusting(&sk).await;
        let body = br#"{"webhook_type":"TRANSACTIONS","webhook_code":"SYNC_UPDATES_AVAILABLE","item_id":"item-1"}"#;
        let raw = make_test_jwt(&sk, body, 0);
        let (signing_input, signature) = raw.rsplit_once('.').unwrap();
        let der = P256Signature::from_slice(&URL_SAFE_NO_PAD.decode(signature).unwrap())
            .unwrap()
            .to_der();
        let re_encoded = format!("{signing_input}.{}", URL_SAFE_NO_PAD.encode(der.as_bytes()));
        assert_ne!(re_encoded, raw);

        assert!(matches!(
            handler.handle_webhook(&raw, body).await.unwrap(),
            WebhookAction::TriggerSync { .. }
        ));
        let again = handler.handle_webhook(&re_encoded, body).await.unwrap();
        assert!(matches!(again, WebhookAction::Replayed), "{again:?}");
    }

    #[tokio::test]
    async fn test_handle_webhook_a_failed_webhook_is_handled_again_when_redelivered() {
        let sk = make_signing_key();
        let (_server, handler) = handler_trusting(&sk).await;
        let body = br#"{"webhook_type":"ITEM"}"#;
        let jwt = make_test_jwt(&sk, body, 0);

        for _ in 0..2 {
            let err = handler.handle_webhook(&jwt, body).await.unwrap_err();
            assert!(matches!(err, WebhookError::InvalidPayload(_)), "{err:?}");
        }
    }

    /// Mount Plaid's answer for an unknown `kid`, expecting `calls` requests.
    async fn mount_unknown_kid(server: &MockServer, calls: u64) {
        Mock::given(method("POST"))
            .and(path("/webhook_verification_key/get"))
            .respond_with(ResponseTemplate::new(400).set_body_json(serde_json::json!({
                "error_type": "INVALID_INPUT",
                "error_code": "INVALID_FIELD",
                "error_message": "key_id not found",
                "display_message": "",
                "request_id": "req-err"
            })))
            .expect(calls)
            .mount(server)
            .await;
    }

    fn plaid_unavailable() -> ResponseTemplate {
        ResponseTemplate::new(503).set_body_json(serde_json::json!({
            "error_type": "API_ERROR",
            "error_code": "INTERNAL_SERVER_ERROR",
            "error_message": "unexpected error",
            "display_message": "",
            "request_id": "req-err"
        }))
    }

    #[tokio::test(start_paused = true)]
    async fn test_fetch_budget_refills_one_token_per_interval_and_keeps_the_remainder() {
        let mut budget = FetchBudget::default();
        assert_eq!((0..10).filter(|_| budget.try_take()).count(), 4);

        tokio::time::advance(Duration::from_secs(20)).await;
        assert_eq!((0..10).filter(|_| budget.try_take()).count(), 1);
        // 5 s of the last 20 count toward the next token.
        tokio::time::advance(Duration::from_secs(10)).await;
        assert_eq!((0..10).filter(|_| budget.try_take()).count(), 1);
        tokio::time::advance(Duration::from_secs(14)).await;
        assert_eq!((0..10).filter(|_| budget.try_take()).count(), 0);

        tokio::time::advance(Duration::from_secs(600)).await;
        assert_eq!((0..10).filter(|_| budget.try_take()).count(), 4);
    }

    #[tokio::test]
    async fn test_jwk_cache_does_not_remember_a_kid_plaid_failed_to_serve() {
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/webhook_verification_key/get"))
            .respond_with(plaid_unavailable())
            .expect(2)
            .mount(&server)
            .await;
        let cache = JwkKeyCache::new(Arc::new(PlaidClient::new_without_auth(&server.uri())));

        for _ in 0..2 {
            let err = cache.get_key("rotated-kid").await.unwrap_err();
            assert!(matches!(err, WebhookError::JwkFetchFailed(_)), "{err:?}");
        }
        assert!(cache.state().misses.is_empty());
    }

    #[tokio::test]
    async fn test_jwk_cache_refuses_an_expired_key_without_refetching() {
        let sk = make_signing_key();
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/webhook_verification_key/get"))
            .respond_with(
                ResponseTemplate::new(200).set_body_json(jwk_response_from_key(
                    &sk,
                    "ES256",
                    Some(Utc::now().timestamp() - 3600),
                )),
            )
            .expect(1)
            .mount(&server)
            .await;
        let cache = JwkKeyCache::new(Arc::new(PlaidClient::new_without_auth(&server.uri())));

        for expected in ["expired", "refused by Plaid recently"] {
            match cache.get_key("old-kid").await.unwrap_err() {
                WebhookError::JwkFetchFailed(msg) => {
                    assert!(msg.contains(expected), "expected {expected:?} in: {msg}");
                }
                other => panic!("Expected JwkFetchFailed, got: {other:?}"),
            }
        }
        assert!(cache.cache.read().await.get("old-kid").is_none());
    }

    #[tokio::test]
    async fn test_jwk_cache_does_not_remember_a_timed_out_kid() {
        let sk = make_signing_key();
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/webhook_verification_key/get"))
            .respond_with(
                ResponseTemplate::new(200)
                    .set_body_json(jwk_response_from_key(&sk, "ES256", None))
                    .set_delay(Duration::from_secs(60)),
            )
            .mount(&server)
            .await;
        let cache = JwkKeyCache::new(Arc::new(PlaidClient::new_without_auth(&server.uri())));
        tokio::time::pause();

        for _ in 0..2 {
            match cache.get_key("slow-kid").await.unwrap_err() {
                WebhookError::JwkFetchFailed(msg) => {
                    assert!(
                        msg.contains("timed out"),
                        "fetched again, not refused: {msg}"
                    );
                }
                other => panic!("Expected JwkFetchFailed, got: {other:?}"),
            }
        }
        assert!(cache.state().misses.is_empty());
    }

    /// A key validated before is refreshed outside the budget, and served
    /// for the grace period when the refresh fails.
    #[tokio::test]
    async fn test_jwk_cache_serves_a_known_kid_while_the_budget_is_empty() {
        let sk = make_signing_key();
        let server = MockServer::start().await;
        let known = || {
            Mock::given(method("POST"))
                .and(path("/webhook_verification_key/get"))
                .and(body_partial_json(
                    serde_json::json!({ "key_id": "test-key-id" }),
                ))
        };
        known()
            .respond_with(
                ResponseTemplate::new(200).set_body_json(jwk_response_from_key(&sk, "ES256", None)),
            )
            .up_to_n_times(1)
            .mount(&server)
            .await;
        known()
            .respond_with(plaid_unavailable())
            .mount(&server)
            .await;
        Mock::given(method("POST"))
            .and(path("/webhook_verification_key/get"))
            .respond_with(plaid_unavailable())
            .mount(&server)
            .await;
        let cache = JwkKeyCache::new(Arc::new(PlaidClient::new_without_auth(&server.uri())));
        assert_eq!(
            cache.get_key("test-key-id").await.unwrap(),
            make_verifying_key(&sk)
        );

        tokio::time::pause();
        tokio::time::advance(JWK_CACHE_TTL + Duration::from_secs(1)).await;
        cache.state().budget = FetchBudget {
            tokens: 0,
            refilled_at: Instant::now(),
        };
        match cache.get_key("unknown-kid").await.unwrap_err() {
            WebhookError::JwkFetchFailed(msg) => assert!(msg.contains("budget"), "{msg}"),
            other => panic!("Expected JwkFetchFailed, got: {other:?}"),
        }

        assert_eq!(
            cache.get_key("test-key-id").await.unwrap(),
            make_verifying_key(&sk),
            "the aged-out key is served though its refresh failed and the budget is empty"
        );
    }

    #[tokio::test]
    async fn test_jwk_cache_a_slow_fetch_does_not_hold_up_another_kid() {
        let slow_sk = make_signing_key();
        let fast_sk = make_signing_key();
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/webhook_verification_key/get"))
            .and(body_partial_json(
                serde_json::json!({ "key_id": "slow-kid" }),
            ))
            .respond_with(
                ResponseTemplate::new(200)
                    .set_body_json(jwk_response_from_key(&slow_sk, "ES256", None))
                    .set_delay(Duration::from_secs(2)),
            )
            .mount(&server)
            .await;
        Mock::given(method("POST"))
            .and(path("/webhook_verification_key/get"))
            .and(body_partial_json(
                serde_json::json!({ "key_id": "fast-kid" }),
            ))
            .respond_with(
                ResponseTemplate::new(200)
                    .set_body_json(jwk_response_from_key(&fast_sk, "ES256", None)),
            )
            .mount(&server)
            .await;
        let cache = Arc::new(JwkKeyCache::new(Arc::new(PlaidClient::new_without_auth(
            &server.uri(),
        ))));

        let slow = tokio::spawn({
            let cache = Arc::clone(&cache);
            async move { cache.get_key("slow-kid").await }
        });
        tokio::time::sleep(Duration::from_millis(100)).await;
        let fast = tokio::time::timeout(Duration::from_secs(1), cache.get_key("fast-kid"))
            .await
            .expect("not held up by the slow fetch")
            .unwrap();
        assert_eq!(fast, make_verifying_key(&fast_sk));
        assert!(!slow.is_finished());
        assert_eq!(slow.await.unwrap().unwrap(), make_verifying_key(&slow_sk));
        assert!(cache.state().in_flight.is_empty());
    }

    #[tokio::test]
    async fn test_jwk_cache_rejects_malformed_kid_without_fetching() {
        let server = MockServer::start().await;
        mount_unknown_kid(&server, 0).await;
        let cache = JwkKeyCache::new(Arc::new(PlaidClient::new_without_auth(&server.uri())));

        let too_long = "a".repeat(65);
        for kid in ["", "../key", "key id", "kid\n", too_long.as_str()] {
            let err = cache.get_key(kid).await.unwrap_err();
            assert!(
                matches!(err, WebhookError::InvalidJwt(_)),
                "Expected InvalidJwt for {kid:?}, got: {err:?}"
            );
        }
    }

    #[tokio::test]
    async fn test_jwk_cache_bounds_fetches_for_burst_of_unknown_kids() {
        let server = MockServer::start().await;
        mount_unknown_kid(&server, 4).await;
        let cache = JwkKeyCache::new(Arc::new(PlaidClient::new_without_auth(&server.uri())));

        let mut budget_exhausted = 0;
        for i in 0..20 {
            match cache.get_key(&format!("random-kid-{i}")).await.unwrap_err() {
                WebhookError::JwkFetchFailed(msg) if msg.contains("budget") => {
                    budget_exhausted += 1;
                }
                WebhookError::JwkFetchFailed(_) => {}
                other => panic!("Expected JwkFetchFailed, got: {other:?}"),
            }
        }
        assert_eq!(budget_exhausted, 16);
    }

    #[tokio::test]
    async fn test_jwk_cache_does_not_refetch_recently_failed_kid() {
        let server = MockServer::start().await;
        mount_unknown_kid(&server, 1).await;
        let cache = JwkKeyCache::new(Arc::new(PlaidClient::new_without_auth(&server.uri())));

        for _ in 0..3 {
            let err = cache.get_key("unknown-kid").await.unwrap_err();
            assert!(matches!(err, WebhookError::JwkFetchFailed(_)));
        }
    }

    #[tokio::test]
    async fn test_jwk_cache_concurrent_requests_share_one_fetch() {
        let sk = make_signing_key();
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/webhook_verification_key/get"))
            .respond_with(
                ResponseTemplate::new(200)
                    .set_body_json(jwk_response_from_key(&sk, "ES256", None))
                    .set_delay(Duration::from_millis(100)),
            )
            .expect(1)
            .mount(&server)
            .await;
        let cache = Arc::new(JwkKeyCache::new(Arc::new(PlaidClient::new_without_auth(
            &server.uri(),
        ))));

        let lookups: Vec<_> = (0..8)
            .map(|_| {
                let cache = Arc::clone(&cache);
                tokio::spawn(async move { cache.get_key("test-key-id").await })
            })
            .collect();
        for lookup in lookups {
            assert_eq!(lookup.await.unwrap().unwrap(), make_verifying_key(&sk));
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
            consent_expiration_time: None,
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
            consent_expiration_time: None,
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
    async fn test_dispatch_pending_expiration_keeps_consent_authorized() {
        let store = Arc::new(make_store());
        let record = make_consent_record("consent-exp", "item-exp");
        let authorized_at = record.authorized_at();
        save_with_ref(&*store, record).await;

        let handler = make_handler_for_dispatch(store.clone()).await;

        let expires_at: DateTime<Utc> = "2026-11-01T12:00:00Z".parse().unwrap();
        let payload = WebhookPayload {
            webhook_type: "ITEM".into(),
            webhook_code: "PENDING_EXPIRATION".into(),
            item_id: "item-exp".into(),
            error: None,
            consent_expiration_time: Some(expires_at),
        };

        let action = handler.dispatch_webhook(&payload).await.unwrap();
        match action {
            WebhookAction::ConsentExpiryUpdate {
                item_id,
                expires_at: recorded,
            } => {
                assert_eq!(item_id, "item-exp");
                assert_eq!(recorded, expires_at);
            }
            other => panic!("Expected ConsentExpiryUpdate, got: {other:?}"),
        }

        let updated: ConsentRecord<PlaidProviderData> =
            store.get_by_id("consent-exp").await.unwrap().unwrap();
        assert_eq!(updated.status(), ConsentRecordStatus::Authorized);
        match updated.state {
            ConsentRecordState::Authorized(state) => {
                assert_eq!(state.expires_at, expires_at);
                assert_eq!(Some(state.authorized_at), authorized_at);
            }
            other => panic!("Expected Authorized, got: {other:?}"),
        }
    }

    #[test]
    fn test_pending_expiration_payload_parses_consent_expiration_time() {
        let payload: WebhookPayload = serde_json::from_str(
            r#"{
                "webhook_type": "ITEM",
                "webhook_code": "PENDING_EXPIRATION",
                "item_id": "item-exp",
                "consent_expiration_time": "2026-11-01T12:00:00Z",
                "environment": "sandbox"
            }"#,
        )
        .unwrap();
        assert_eq!(
            payload.consent_expiration_time,
            Some("2026-11-01T12:00:00Z".parse().unwrap())
        );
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
            consent_expiration_time: None,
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
            consent_expiration_time: None,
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
            consent_expiration_time: None,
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
            consent_expiration_time: None,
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
            consent_expiration_time: Some(Utc::now() + chrono::Duration::days(7)),
        };

        let action = handler.dispatch_webhook(&payload).await.unwrap();
        match action {
            WebhookAction::Ignored { .. } => {}
            other => panic!("Expected Ignored for unknown item, got: {other:?}"),
        }
    }
}
