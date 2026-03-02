//! High-level Plaid API client wrapping the generated OpenAPI client.
//!
//! Provides a clean, purpose-built interface exposing only what
//! `BankDataProvider` needs — mirroring the pattern in the Yapily provider.
//!
//! High-level methods use direct reqwest HTTP calls for simplicity and
//! control over serialization. The generated progenitor client is
//! retained for potential future use with complex endpoints.

use std::time::Duration;

use chrono::{DateTime, Utc};
use reqwest::StatusCode;
use serde::{Deserialize, Serialize};
use tracing::{debug, warn};

const PLAID_VERSION: &str = "2020-09-14";

/// Maximum number of retry attempts for HTTP 429 rate limiting.
const MAX_RETRIES: u32 = 3;
/// Initial backoff delay for rate limit retries.
const INITIAL_BACKOFF: Duration = Duration::from_secs(1);
/// Maximum backoff delay for rate limit retries.
const MAX_BACKOFF: Duration = Duration::from_secs(16);

// ── Error type ────────────────────────────────────────────────────────

/// Errors from Plaid API interactions.
#[derive(Debug, thiserror::Error)]
pub enum PlaidError {
    /// The Plaid API returned a structured error response.
    #[error("Plaid API error: {error_type}/{error_code} - {message}")]
    Api {
        error_type: String,
        error_code: String,
        message: String,
        http_status: u16,
    },

    /// HTTP transport error (network, TLS, timeout).
    #[error("HTTP transport error: {0}")]
    Transport(#[from] reqwest::Error),

    /// Failed to deserialize the Plaid response.
    #[error("Response deserialization error: {0}")]
    Deserialization(String),

    /// Rate limited by Plaid (HTTP 429).
    #[error("Rate limited by Plaid API")]
    RateLimited,
}

impl PlaidError {
    /// Returns `true` if this is an `ITEM_LOGIN_REQUIRED` error,
    /// indicating the user must re-authenticate.
    pub fn is_item_login_required(&self) -> bool {
        matches!(self, PlaidError::Api { error_code, .. } if error_code == "ITEM_LOGIN_REQUIRED")
    }
}

// ── Response types ────────────────────────────────────────────────────

/// Response from POST /link/token/create.
#[derive(Debug, Clone, Deserialize)]
pub struct LinkTokenResponse {
    /// The link_token for initializing Plaid Link.
    pub link_token: String,
    /// When the link_token expires.
    pub expiration: DateTime<Utc>,
    /// Present when Hosted Link is configured. This is the URL to
    /// redirect the user to (equivalent to Yapily's hosted consent URL).
    pub hosted_link_url: Option<String>,
}

/// Response from POST /link/token/get.
#[derive(Debug, Clone, Deserialize)]
pub struct LinkTokenGetResponse {
    /// The public_token obtained after the user completes Link.
    /// Only present when the Link session completed successfully.
    #[serde(default)]
    pub metadata: LinkTokenGetMetadata,
}

/// Metadata from a link token get response.
#[derive(Debug, Clone, Default, Deserialize)]
pub struct LinkTokenGetMetadata {
    /// Status of the Link session.
    #[serde(default)]
    pub status: Option<String>,
    /// The public_token (available after successful completion).
    pub public_token: Option<String>,
    /// Institution selected by the user.
    pub institution: Option<LinkInstitution>,
    /// Accounts selected by the user.
    #[serde(default)]
    pub accounts: Vec<LinkAccount>,
}

/// Institution info from a Link session.
#[derive(Debug, Clone, Deserialize)]
pub struct LinkInstitution {
    /// Plaid institution_id.
    pub institution_id: String,
    /// Human-readable institution name.
    pub name: String,
}

/// Account selected during a Link session.
#[derive(Debug, Clone, Deserialize)]
pub struct LinkAccount {
    /// Plaid account_id.
    pub id: String,
    /// Account name.
    pub name: Option<String>,
    /// Official account name from the institution.
    pub official_name: Option<String>,
    /// Account mask (last 4 digits).
    pub mask: Option<String>,
}

/// Response from POST /item/public_token/exchange.
#[derive(Debug, Clone, Deserialize)]
pub struct ExchangeResponse {
    /// Permanent access token for this Item.
    pub access_token: String,
    /// The Plaid Item ID.
    pub item_id: String,
}

/// Response from POST /transactions/sync.
#[derive(Debug, Clone, Deserialize)]
pub struct TransactionsSyncResponse {
    /// Transactions added since the last sync.
    pub added: Vec<PlaidTransaction>,
    /// Transactions modified since the last sync.
    pub modified: Vec<PlaidTransaction>,
    /// Transactions removed since the last sync.
    pub removed: Vec<RemovedTransaction>,
    /// Cursor for the next sync page.
    pub next_cursor: String,
    /// Whether there are more pages to fetch.
    pub has_more: bool,
}

/// A transaction from Plaid's sync response.
#[derive(Debug, Clone, Deserialize)]
pub struct PlaidTransaction {
    /// Unique transaction identifier.
    pub transaction_id: String,
    /// Plaid account_id this transaction belongs to.
    pub account_id: String,
    /// Transaction amount (positive for debits, negative for credits).
    pub amount: f64,
    /// ISO 4217 currency code.
    pub iso_currency_code: Option<String>,
    /// Unofficial currency code (if ISO is not available).
    pub unofficial_currency_code: Option<String>,
    /// Date the transaction was posted (YYYY-MM-DD).
    pub date: String,
    /// Date the transaction was authorized (YYYY-MM-DD), if available.
    pub authorized_date: Option<String>,
    /// Transaction name/description.
    pub name: String,
    /// Whether this transaction is pending.
    pub pending: bool,
    /// If pending, the ID of the corresponding posted transaction.
    pub pending_transaction_id: Option<String>,
    /// Merchant name, if available.
    pub merchant_name: Option<String>,
    /// Personal finance category.
    pub personal_finance_category: Option<PersonalFinanceCategory>,
}

/// Personal finance category from Plaid.
#[derive(Debug, Clone, Deserialize)]
pub struct PersonalFinanceCategory {
    /// Primary category.
    pub primary: String,
    /// Detailed category.
    pub detailed: String,
}

/// A removed transaction from Plaid's sync response.
#[derive(Debug, Clone, Deserialize)]
pub struct RemovedTransaction {
    /// The transaction_id that was removed.
    pub transaction_id: String,
}

/// Response from POST /accounts/get.
#[derive(Debug, Clone, Deserialize)]
pub struct AccountsResponse {
    pub accounts: Vec<PlaidAccount>,
}

/// An account from Plaid.
#[derive(Debug, Clone, Deserialize)]
pub struct PlaidAccount {
    /// Plaid account_id.
    pub account_id: String,
    /// Account name.
    pub name: String,
    /// Official account name from the institution.
    pub official_name: Option<String>,
    /// Account mask (last 4 digits).
    pub mask: Option<String>,
}

/// Response from POST /item/get.
#[derive(Debug, Clone, Deserialize)]
pub struct ItemGetResponse {
    pub item: PlaidItem,
}

/// Plaid Item (represents a user's connection to a financial institution).
#[derive(Debug, Clone, Deserialize)]
pub struct PlaidItem {
    /// Plaid Item ID.
    pub item_id: String,
    /// Plaid institution_id.
    pub institution_id: Option<String>,
    /// Error state of the Item, if any.
    pub error: Option<PlaidItemError>,
}

/// Error state of a Plaid Item.
#[derive(Debug, Clone, Deserialize)]
pub struct PlaidItemError {
    pub error_type: String,
    pub error_code: String,
    pub error_message: String,
}

/// Plaid API error response body.
#[derive(Debug, Deserialize)]
struct PlaidApiError {
    error_type: String,
    error_code: String,
    error_message: String,
}

/// A webhook verification key response from Plaid's API.
///
/// Contains the JWK public key used to verify ES256 JWT signatures
/// on webhook payloads.
#[derive(Debug, Clone, Deserialize)]
pub struct WebhookVerificationKey {
    /// The JWK key object.
    pub key: WebhookJwk,
}

/// A JWK (JSON Web Key) for webhook signature verification.
///
/// Represents an ES256 (P-256) public key. Used to verify Plaid
/// webhook JWT signatures per RFC Section 3.7.
#[derive(Debug, Clone, Deserialize)]
pub struct WebhookJwk {
    /// Algorithm -- must be "ES256".
    pub alg: String,
    /// Key type -- must be "EC".
    pub kty: String,
    /// Curve -- must be "P-256".
    pub crv: String,
    /// Base64url-encoded x coordinate of the EC point.
    pub x: String,
    /// Base64url-encoded y coordinate of the EC point.
    pub y: String,
    /// Key ID -- matches the `kid` in the JWT header.
    pub kid: String,
    /// Creation timestamp (Unix seconds).
    pub created_at: i64,
    /// Expiration timestamp (Unix seconds). None if the key does not expire.
    pub expired_at: Option<i64>,
}

// ── Request types ─────────────────────────────────────────────────────

/// Parameters for creating a Plaid Link token.
///
/// Groups the many parameters of `create_link_token` into a single struct
/// to keep the public API ergonomic.
#[derive(Debug, Default)]
pub struct CreateLinkTokenRequest<'a> {
    /// Unique identifier for the end user.
    pub client_user_id: &'a str,
    /// Plaid products to enable (e.g., `["transactions"]`).
    pub products: &'a [&'a str],
    /// ISO 3166-1 alpha-2 country codes.
    pub country_codes: &'a [&'a str],
    /// ISO 639-1 language code for the Link UI.
    pub language: &'a str,
    // NOTE: Plaid's `institution_id` field in `/link/token/create` is
    // documented as "Used for certain legacy use cases" and does not work
    // with Hosted Link. Institution pre-selection is not sent; the user
    // selects their bank through the Plaid Link UI instead.
    /// Webhook URL for Plaid notifications.
    pub webhook_url: Option<&'a str>,
    /// Redirect URI for Hosted Link completion.
    pub completion_redirect_uri: Option<&'a str>,
    /// Existing access_token for update/re-authentication mode.
    pub access_token: Option<&'a str>,
}

// ── PlaidClient ───────────────────────────────────────────────────────

/// A high-level client for the Plaid banking API.
///
/// Wraps a reqwest HTTP client with pre-configured authentication
/// headers (`PLAID-CLIENT-ID`, `PLAID-SECRET`, `Plaid-Version`).
///
/// High-level methods make direct HTTP calls for simplicity. The
/// generated progenitor client is available via `inner` for potential
/// future use.
pub struct PlaidClient {
    http: reqwest::Client,
    base_url: String,
    #[allow(dead_code)]
    inner: crate::api_client::Client,
}

impl PlaidClient {
    /// Create a new client for the given base URL with API credentials.
    pub fn new(base_url: &str, client_id: &str, secret: &str) -> Self {
        let mut default_headers = reqwest::header::HeaderMap::new();
        default_headers.insert(
            "PLAID-CLIENT-ID",
            reqwest::header::HeaderValue::from_str(client_id)
                .expect("invalid client_id for HTTP header"),
        );
        default_headers.insert(
            "PLAID-SECRET",
            reqwest::header::HeaderValue::from_str(secret).expect("invalid secret for HTTP header"),
        );
        default_headers.insert(
            "Plaid-Version",
            reqwest::header::HeaderValue::from_static(PLAID_VERSION),
        );

        let http = reqwest::Client::builder()
            .default_headers(default_headers)
            .build()
            .expect("failed to build HTTP client");

        let inner = crate::api_client::Client::new_with_client(base_url, http.clone());

        Self {
            http,
            base_url: base_url.to_string(),
            inner,
        }
    }

    /// Build a full URL from a path.
    fn url(&self, path: &str) -> String {
        format!("{}{}", self.base_url, path)
    }

    /// Send a POST request with automatic retry on HTTP 429 (rate limit).
    ///
    /// Uses exponential backoff: 1s, 2s, 4s (up to `MAX_RETRIES`).
    /// If all retries are exhausted, returns `PlaidError::RateLimited`.
    async fn post_with_retry(
        &self,
        path: &str,
        body: &serde_json::Value,
    ) -> Result<reqwest::Response, PlaidError> {
        let url = self.url(path);

        for attempt in 0..=MAX_RETRIES {
            let response = self.http.post(&url).json(body).send().await?;

            if response.status() != StatusCode::TOO_MANY_REQUESTS {
                return Ok(response);
            }

            if attempt < MAX_RETRIES {
                let backoff = INITIAL_BACKOFF * 2u32.pow(attempt);
                let backoff = backoff.min(MAX_BACKOFF);
                warn!(
                    attempt = attempt + 1,
                    max_retries = MAX_RETRIES,
                    backoff_ms = u64::try_from(backoff.as_millis()).unwrap_or(u64::MAX),
                    path = %path,
                    "Plaid API rate limited (HTTP 429), retrying after backoff",
                );
                tokio::time::sleep(backoff).await;
            }
        }

        Err(PlaidError::RateLimited)
    }

    /// Parse a Plaid API error from the response, or return a generic
    /// error if the body cannot be parsed.
    async fn parse_error(&self, response: reqwest::Response) -> PlaidError {
        let status = response.status().as_u16();

        if status == 429 {
            return PlaidError::RateLimited;
        }

        match response.json::<PlaidApiError>().await {
            Ok(err) => PlaidError::Api {
                error_type: err.error_type,
                error_code: err.error_code,
                message: err.error_message,
                http_status: status,
            },
            Err(e) => PlaidError::Deserialization(format!(
                "Failed to parse error response (HTTP {status}): {e}"
            )),
        }
    }

    // ── Link token ────────────────────────────────────────────────────

    /// Create a link token for Plaid Link / Hosted Link initialization.
    ///
    /// When `completion_redirect_uri` is provided, the response includes
    /// a `hosted_link_url` that can be used as the `authorization_url`
    /// in the consent flow — no client-side SDK required.
    ///
    /// When `access_token` is provided (update mode for reauthentication),
    /// the link token allows the user to re-authenticate an existing Item
    /// without creating a new one.
    pub async fn create_link_token(
        &self,
        request: &CreateLinkTokenRequest<'_>,
    ) -> Result<LinkTokenResponse, PlaidError> {
        let client_user_id = request.client_user_id;
        let products = request.products;
        let country_codes = request.country_codes;
        let language = request.language;
        let webhook_url = request.webhook_url;
        let completion_redirect_uri = request.completion_redirect_uri;
        let access_token = request.access_token;
        let mut body = serde_json::json!({
            "user": { "client_user_id": client_user_id },
            "client_name": "BankDataProvider",
            "language": language,
            "country_codes": country_codes,
        });

        if !products.is_empty() {
            body["products"] = serde_json::json!(products);
        }

        // NOTE: `institution_id` is intentionally NOT sent. It is a legacy
        // field that is incompatible with Hosted Link and causes
        // INVALID_INSTITUTION errors in the sandbox. The user selects
        // their institution through the Plaid Link UI.

        if let Some(url) = webhook_url {
            body["webhook"] = serde_json::json!(url);
        }

        if let Some(uri) = completion_redirect_uri {
            body["hosted_link"] = serde_json::json!({
                "completion_redirect_uri": uri,
            });
        }

        if let Some(token) = access_token {
            body["access_token"] = serde_json::json!(token);
        }

        debug!("POST /link/token/create");
        let response = self.post_with_retry("/link/token/create", &body).await?;

        if !response.status().is_success() {
            return Err(self.parse_error(response).await);
        }

        response
            .json()
            .await
            .map_err(|e| PlaidError::Deserialization(e.to_string()))
    }

    /// Get information about a completed Link session.
    ///
    /// Used to retrieve the `public_token` after a Hosted Link session
    /// completes and redirects the user to our callback URL.
    pub async fn link_token_get(
        &self,
        link_token: &str,
    ) -> Result<LinkTokenGetResponse, PlaidError> {
        debug!("POST /link/token/get");
        let body = serde_json::json!({ "link_token": link_token });
        let response = self.post_with_retry("/link/token/get", &body).await?;

        if !response.status().is_success() {
            return Err(self.parse_error(response).await);
        }

        response
            .json()
            .await
            .map_err(|e| PlaidError::Deserialization(e.to_string()))
    }

    // ── Token exchange ────────────────────────────────────────────────

    /// Exchange a public token for a permanent access token.
    pub async fn exchange_public_token(
        &self,
        public_token: &str,
    ) -> Result<ExchangeResponse, PlaidError> {
        debug!("POST /item/public_token/exchange");
        let body = serde_json::json!({ "public_token": public_token });
        let response = self
            .post_with_retry("/item/public_token/exchange", &body)
            .await?;

        if !response.status().is_success() {
            return Err(self.parse_error(response).await);
        }

        response
            .json()
            .await
            .map_err(|e| PlaidError::Deserialization(e.to_string()))
    }

    // ── Transactions ──────────────────────────────────────────────────

    /// Fetch incremental transaction updates via the sync endpoint.
    ///
    /// Pass `cursor = None` for the initial sync. The response includes
    /// a `next_cursor` to pass in subsequent calls.
    pub async fn transactions_sync(
        &self,
        access_token: &str,
        cursor: Option<&str>,
        count: Option<i32>,
    ) -> Result<TransactionsSyncResponse, PlaidError> {
        debug!(cursor = ?cursor, "POST /transactions/sync");
        let mut body = serde_json::json!({ "access_token": access_token });

        if let Some(c) = cursor {
            body["cursor"] = serde_json::json!(c);
        }
        if let Some(n) = count {
            body["count"] = serde_json::json!(n);
        }

        let response = self.post_with_retry("/transactions/sync", &body).await?;

        if !response.status().is_success() {
            return Err(self.parse_error(response).await);
        }

        response
            .json()
            .await
            .map_err(|e| PlaidError::Deserialization(e.to_string()))
    }

    // ── Accounts ──────────────────────────────────────────────────────

    /// List accounts for an Item.
    pub async fn accounts_get(&self, access_token: &str) -> Result<AccountsResponse, PlaidError> {
        debug!("POST /accounts/get");
        let body = serde_json::json!({ "access_token": access_token });
        let response = self.post_with_retry("/accounts/get", &body).await?;

        if !response.status().is_success() {
            return Err(self.parse_error(response).await);
        }

        response
            .json()
            .await
            .map_err(|e| PlaidError::Deserialization(e.to_string()))
    }

    // ── Item management ───────────────────────────────────────────────

    /// Get Item status including error state.
    pub async fn item_get(&self, access_token: &str) -> Result<ItemGetResponse, PlaidError> {
        debug!("POST /item/get");
        let body = serde_json::json!({ "access_token": access_token });
        let response = self.post_with_retry("/item/get", &body).await?;

        if !response.status().is_success() {
            return Err(self.parse_error(response).await);
        }

        response
            .json()
            .await
            .map_err(|e| PlaidError::Deserialization(e.to_string()))
    }

    /// Remove an Item (revoke access).
    pub async fn item_remove(&self, access_token: &str) -> Result<(), PlaidError> {
        debug!("POST /item/remove");
        let body = serde_json::json!({ "access_token": access_token });
        let response = self.post_with_retry("/item/remove", &body).await?;

        if !response.status().is_success() {
            return Err(self.parse_error(response).await);
        }

        Ok(())
    }

    // ── Webhook verification ─────────────────────────────────────────

    /// Get a webhook verification key by key ID from Plaid.
    ///
    /// Used to fetch the JWK public key for verifying ES256 JWT
    /// signatures on webhook payloads. The `key_id` comes from the
    /// JWT header's `kid` field.
    pub async fn webhook_verification_key_get(
        &self,
        key_id: &str,
    ) -> Result<WebhookVerificationKey, PlaidError> {
        debug!(key_id = %key_id, "POST /webhook_verification_key/get");
        let body = serde_json::json!({ "key_id": key_id });
        let response = self
            .post_with_retry("/webhook_verification_key/get", &body)
            .await?;

        if !response.status().is_success() {
            return Err(self.parse_error(response).await);
        }

        response
            .json()
            .await
            .map_err(|e| PlaidError::Deserialization(e.to_string()))
    }
}

#[cfg(test)]
impl PlaidClient {
    /// Test-only constructor that skips authentication.
    /// Used with wiremock where API key verification is not needed.
    pub(crate) fn new_without_auth(base_url: &str) -> Self {
        let http = reqwest::Client::new();
        let inner = crate::api_client::Client::new(base_url);
        Self {
            http,
            base_url: base_url.to_string(),
            inner,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    use wiremock::matchers::{method, path};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    // ── Helpers ──────────────────────────────────────────────────────

    async fn make_client() -> (MockServer, PlaidClient) {
        let server = MockServer::start().await;
        let client = PlaidClient::new_without_auth(&server.uri());
        (server, client)
    }

    fn make_link_token_request() -> CreateLinkTokenRequest<'static> {
        CreateLinkTokenRequest {
            client_user_id: "user-123",
            products: &["transactions"],
            country_codes: &["US"],
            language: "en",
            webhook_url: None,
            completion_redirect_uri: Some("https://example.com/callback"),
            access_token: None,
        }
    }

    // ── create_link_token ────────────────────────────────────────────

    #[tokio::test]
    async fn test_create_link_token_happy_path() {
        let (server, client) = make_client().await;

        Mock::given(method("POST"))
            .and(path("/link/token/create"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "link_token": "link-sandbox-abc123",
                "expiration": "2025-12-31T23:59:59Z",
                "hosted_link_url": "https://hosted.plaid.com/link?token=abc"
            })))
            .expect(1)
            .mount(&server)
            .await;

        let req = make_link_token_request();
        let result = client.create_link_token(&req).await.unwrap();

        assert_eq!(result.link_token, "link-sandbox-abc123");
        assert_eq!(
            result.hosted_link_url.as_deref(),
            Some("https://hosted.plaid.com/link?token=abc")
        );
    }

    #[tokio::test]
    async fn test_create_link_token_api_error() {
        let (server, client) = make_client().await;

        Mock::given(method("POST"))
            .and(path("/link/token/create"))
            .respond_with(ResponseTemplate::new(400).set_body_json(json!({
                "error_type": "INVALID_REQUEST",
                "error_code": "MISSING_FIELDS",
                "error_message": "country_codes is required"
            })))
            .expect(1)
            .mount(&server)
            .await;

        let req = make_link_token_request();
        let err = client.create_link_token(&req).await.unwrap_err();

        match err {
            PlaidError::Api {
                error_type,
                error_code,
                message,
                http_status,
            } => {
                assert_eq!(error_type, "INVALID_REQUEST");
                assert_eq!(error_code, "MISSING_FIELDS");
                assert_eq!(message, "country_codes is required");
                assert_eq!(http_status, 400);
            }
            other => panic!("expected PlaidError::Api, got: {other:?}"),
        }
    }

    #[tokio::test]
    async fn test_create_link_token_with_update_mode() {
        let (server, client) = make_client().await;

        Mock::given(method("POST"))
            .and(path("/link/token/create"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "link_token": "link-sandbox-update",
                "expiration": "2025-12-31T23:59:59Z"
            })))
            .expect(1)
            .mount(&server)
            .await;

        let req = CreateLinkTokenRequest {
            client_user_id: "user-123",
            products: &[],
            country_codes: &["US"],
            language: "en",
            access_token: Some("access-sandbox-old-token"),
            ..Default::default()
        };
        let result = client.create_link_token(&req).await.unwrap();

        assert_eq!(result.link_token, "link-sandbox-update");
        assert!(result.hosted_link_url.is_none());
    }

    // ── link_token_get ───────────────────────────────────────────────

    #[tokio::test]
    async fn test_link_token_get_completed() {
        let (server, client) = make_client().await;

        Mock::given(method("POST"))
            .and(path("/link/token/get"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "metadata": {
                    "status": "completed",
                    "public_token": "public-sandbox-xyz",
                    "institution": {
                        "institution_id": "ins_3",
                        "name": "Chase"
                    },
                    "accounts": [{
                        "id": "acct-1",
                        "name": "Checking",
                        "mask": "1234"
                    }]
                }
            })))
            .expect(1)
            .mount(&server)
            .await;

        let result = client.link_token_get("link-sandbox-abc").await.unwrap();

        assert_eq!(result.metadata.status.as_deref(), Some("completed"));
        assert_eq!(
            result.metadata.public_token.as_deref(),
            Some("public-sandbox-xyz")
        );
        let inst = result.metadata.institution.as_ref().unwrap();
        assert_eq!(inst.institution_id, "ins_3");
        assert_eq!(inst.name, "Chase");
        assert_eq!(result.metadata.accounts.len(), 1);
        assert_eq!(result.metadata.accounts[0].id, "acct-1");
    }

    #[tokio::test]
    async fn test_link_token_get_not_completed() {
        let (server, client) = make_client().await;

        Mock::given(method("POST"))
            .and(path("/link/token/get"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "metadata": {
                    "status": null,
                    "accounts": []
                }
            })))
            .expect(1)
            .mount(&server)
            .await;

        let result = client.link_token_get("link-sandbox-abc").await.unwrap();

        assert!(result.metadata.status.is_none());
        assert!(result.metadata.public_token.is_none());
        assert!(result.metadata.accounts.is_empty());
    }

    // ── exchange_public_token ────────────────────────────────────────

    #[tokio::test]
    async fn test_exchange_public_token_happy_path() {
        let (server, client) = make_client().await;

        Mock::given(method("POST"))
            .and(path("/item/public_token/exchange"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "access_token": "access-sandbox-permanent",
                "item_id": "item-abc-123"
            })))
            .expect(1)
            .mount(&server)
            .await;

        let result = client
            .exchange_public_token("public-sandbox-xyz")
            .await
            .unwrap();

        assert_eq!(result.access_token, "access-sandbox-permanent");
        assert_eq!(result.item_id, "item-abc-123");
    }

    // ── transactions_sync ────────────────────────────────────────────

    #[tokio::test]
    async fn test_transactions_sync_initial() {
        let (server, client) = make_client().await;

        Mock::given(method("POST"))
            .and(path("/transactions/sync"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "added": [{
                    "transaction_id": "tx-1",
                    "account_id": "acct-1",
                    "amount": 42.50,
                    "iso_currency_code": "USD",
                    "date": "2025-06-15",
                    "name": "Coffee Shop",
                    "pending": false,
                    "merchant_name": "Starbucks",
                    "personal_finance_category": {
                        "primary": "FOOD_AND_DRINK",
                        "detailed": "FOOD_AND_DRINK_COFFEE"
                    }
                }],
                "modified": [],
                "removed": [],
                "next_cursor": "cursor-page-2",
                "has_more": false
            })))
            .expect(1)
            .mount(&server)
            .await;

        let result = client
            .transactions_sync("access-sandbox-token", None, None)
            .await
            .unwrap();

        assert_eq!(result.added.len(), 1);
        assert_eq!(result.added[0].transaction_id, "tx-1");
        assert_eq!(result.added[0].amount, 42.50);
        assert_eq!(result.added[0].iso_currency_code.as_deref(), Some("USD"));
        assert_eq!(result.added[0].merchant_name.as_deref(), Some("Starbucks"));
        assert!(!result.added[0].pending);
        assert!(result.modified.is_empty());
        assert!(result.removed.is_empty());
        assert_eq!(result.next_cursor, "cursor-page-2");
        assert!(!result.has_more);
    }

    #[tokio::test]
    async fn test_transactions_sync_with_cursor_and_has_more() {
        let (server, client) = make_client().await;

        Mock::given(method("POST"))
            .and(path("/transactions/sync"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "added": [],
                "modified": [{
                    "transaction_id": "tx-2",
                    "account_id": "acct-1",
                    "amount": 15.00,
                    "date": "2025-06-10",
                    "name": "Updated Merchant",
                    "pending": false
                }],
                "removed": [{ "transaction_id": "tx-old" }],
                "next_cursor": "cursor-page-3",
                "has_more": true
            })))
            .expect(1)
            .mount(&server)
            .await;

        let result = client
            .transactions_sync("access-token", Some("cursor-page-2"), Some(100))
            .await
            .unwrap();

        assert!(result.added.is_empty());
        assert_eq!(result.modified.len(), 1);
        assert_eq!(result.modified[0].transaction_id, "tx-2");
        assert_eq!(result.removed.len(), 1);
        assert_eq!(result.removed[0].transaction_id, "tx-old");
        assert!(result.has_more);
    }

    // ── accounts_get ─────────────────────────────────────────────────

    #[tokio::test]
    async fn test_accounts_get_happy_path() {
        let (server, client) = make_client().await;

        Mock::given(method("POST"))
            .and(path("/accounts/get"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "accounts": [
                    {
                        "account_id": "acct-1",
                        "name": "Checking",
                        "official_name": "Personal Checking",
                        "mask": "1234"
                    },
                    {
                        "account_id": "acct-2",
                        "name": "Savings",
                        "mask": "5678"
                    }
                ]
            })))
            .expect(1)
            .mount(&server)
            .await;

        let result = client.accounts_get("access-token").await.unwrap();

        assert_eq!(result.accounts.len(), 2);
        assert_eq!(result.accounts[0].account_id, "acct-1");
        assert_eq!(result.accounts[0].name, "Checking");
        assert_eq!(
            result.accounts[0].official_name.as_deref(),
            Some("Personal Checking")
        );
        assert_eq!(result.accounts[1].account_id, "acct-2");
        assert!(result.accounts[1].official_name.is_none());
    }

    // ── item_get ─────────────────────────────────────────────────────

    #[tokio::test]
    async fn test_item_get_healthy() {
        let (server, client) = make_client().await;

        Mock::given(method("POST"))
            .and(path("/item/get"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "item": {
                    "item_id": "item-1",
                    "institution_id": "ins_3",
                    "error": null
                }
            })))
            .expect(1)
            .mount(&server)
            .await;

        let result = client.item_get("access-token").await.unwrap();

        assert_eq!(result.item.item_id, "item-1");
        assert_eq!(result.item.institution_id.as_deref(), Some("ins_3"));
        assert!(result.item.error.is_none());
    }

    #[tokio::test]
    async fn test_item_get_with_login_required_error() {
        let (server, client) = make_client().await;

        Mock::given(method("POST"))
            .and(path("/item/get"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "item": {
                    "item_id": "item-1",
                    "institution_id": "ins_3",
                    "error": {
                        "error_type": "ITEM_ERROR",
                        "error_code": "ITEM_LOGIN_REQUIRED",
                        "error_message": "the login details of this item have changed"
                    }
                }
            })))
            .expect(1)
            .mount(&server)
            .await;

        let result = client.item_get("access-token").await.unwrap();

        let item_error = result.item.error.unwrap();
        assert_eq!(item_error.error_code, "ITEM_LOGIN_REQUIRED");
    }

    // ── item_remove ──────────────────────────────────────────────────

    #[tokio::test]
    async fn test_item_remove_happy_path() {
        let (server, client) = make_client().await;

        Mock::given(method("POST"))
            .and(path("/item/remove"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "request_id": "req-123"
            })))
            .expect(1)
            .mount(&server)
            .await;

        client.item_remove("access-token").await.unwrap();
    }

    #[tokio::test]
    async fn test_item_remove_api_error() {
        let (server, client) = make_client().await;

        Mock::given(method("POST"))
            .and(path("/item/remove"))
            .respond_with(ResponseTemplate::new(400).set_body_json(json!({
                "error_type": "INVALID_REQUEST",
                "error_code": "INVALID_ACCESS_TOKEN",
                "error_message": "the access token is invalid"
            })))
            .expect(1)
            .mount(&server)
            .await;

        let err = client.item_remove("bad-token").await.unwrap_err();

        match err {
            PlaidError::Api { error_code, .. } => {
                assert_eq!(error_code, "INVALID_ACCESS_TOKEN");
            }
            other => panic!("expected PlaidError::Api, got: {other:?}"),
        }
    }

    // ── Error helpers ────────────────────────────────────────────────

    #[tokio::test]
    async fn test_is_item_login_required() {
        let err = PlaidError::Api {
            error_type: "ITEM_ERROR".to_string(),
            error_code: "ITEM_LOGIN_REQUIRED".to_string(),
            message: "login required".to_string(),
            http_status: 400,
        };
        assert!(err.is_item_login_required());

        let other = PlaidError::Api {
            error_type: "ITEM_ERROR".to_string(),
            error_code: "NO_ACCOUNTS".to_string(),
            message: "no accounts".to_string(),
            http_status: 400,
        };
        assert!(!other.is_item_login_required());
    }

    // ── Rate limiting / retry ────────────────────────────────────────

    #[tokio::test]
    async fn test_rate_limited_returns_error_after_retries() {
        let (server, client) = make_client().await;

        // Return 429 for all attempts (MAX_RETRIES + 1 = 4 total)
        Mock::given(method("POST"))
            .and(path("/accounts/get"))
            .respond_with(ResponseTemplate::new(429))
            .expect(4)
            .mount(&server)
            .await;

        let err = client.accounts_get("access-token").await.unwrap_err();

        assert!(matches!(err, PlaidError::RateLimited));
    }

    #[tokio::test]
    async fn test_rate_limited_succeeds_after_retry() {
        let (server, client) = make_client().await;

        // First call returns 429, second succeeds
        Mock::given(method("POST"))
            .and(path("/accounts/get"))
            .respond_with(ResponseTemplate::new(429))
            .up_to_n_times(1)
            .mount(&server)
            .await;

        Mock::given(method("POST"))
            .and(path("/accounts/get"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "accounts": []
            })))
            .expect(1)
            .mount(&server)
            .await;

        let result = client.accounts_get("access-token").await.unwrap();
        assert!(result.accounts.is_empty());
    }

    // ── Deserialization error ─────────────────────────────────────────

    #[tokio::test]
    async fn test_deserialization_error_on_malformed_response() {
        let (server, client) = make_client().await;

        Mock::given(method("POST"))
            .and(path("/accounts/get"))
            .respond_with(ResponseTemplate::new(200).set_body_string("not valid json"))
            .expect(1)
            .mount(&server)
            .await;

        let err = client.accounts_get("access-token").await.unwrap_err();
        assert!(matches!(err, PlaidError::Deserialization(_)));
    }

    #[tokio::test]
    async fn test_unparseable_error_response() {
        let (server, client) = make_client().await;

        Mock::given(method("POST"))
            .and(path("/accounts/get"))
            .respond_with(ResponseTemplate::new(500).set_body_string("Internal Server Error"))
            .expect(1)
            .mount(&server)
            .await;

        let err = client.accounts_get("access-token").await.unwrap_err();
        assert!(matches!(err, PlaidError::Deserialization(_)));
    }

    // ── PlaidClient constructor ──────────────────────────────────────

    #[test]
    fn test_new_sets_base_url() {
        let client = PlaidClient::new_without_auth("https://sandbox.plaid.com");
        assert_eq!(client.base_url, "https://sandbox.plaid.com");
    }

    #[test]
    fn test_url_builder() {
        let client = PlaidClient::new_without_auth("https://sandbox.plaid.com");
        assert_eq!(
            client.url("/link/token/create"),
            "https://sandbox.plaid.com/link/token/create"
        );
    }

    // ── webhook_verification_key_get ─────────────────────────────────

    #[tokio::test]
    async fn test_webhook_verification_key_get_happy_path() {
        let (server, client) = make_client().await;

        Mock::given(method("POST"))
            .and(path("/webhook_verification_key/get"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "key": {
                    "alg": "ES256",
                    "kty": "EC",
                    "crv": "P-256",
                    "x": "n4bCmEBMstnciVG-2u4UKxCJ_dARPC6p1Ii_0GEhxno",
                    "y": "K6vugM_RQQykWFgzpPg0ZuNFZjv8ZgZPVgIlPFcLhCY",
                    "kid": "6c5516e1-92dc-479e-a8ff-5a51992e0001",
                    "created_at": 1609459200
                }
            })))
            .expect(1)
            .mount(&server)
            .await;

        let result = client
            .webhook_verification_key_get("6c5516e1-92dc-479e-a8ff-5a51992e0001")
            .await
            .unwrap();

        assert_eq!(result.key.alg, "ES256");
        assert_eq!(result.key.kty, "EC");
        assert_eq!(result.key.crv, "P-256");
        assert_eq!(result.key.kid, "6c5516e1-92dc-479e-a8ff-5a51992e0001");
        assert_eq!(result.key.created_at, 1609459200);
        assert!(result.key.expired_at.is_none());
    }

    #[tokio::test]
    async fn test_webhook_verification_key_get_invalid_key_id() {
        let (server, client) = make_client().await;

        Mock::given(method("POST"))
            .and(path("/webhook_verification_key/get"))
            .respond_with(ResponseTemplate::new(400).set_body_json(json!({
                "error_type": "INVALID_INPUT",
                "error_code": "INVALID_FIELD",
                "error_message": "key_id must be a non-empty string"
            })))
            .expect(1)
            .mount(&server)
            .await;

        let err = client
            .webhook_verification_key_get("nonexistent")
            .await
            .unwrap_err();

        assert!(matches!(err, PlaidError::Api { error_code, .. } if error_code == "INVALID_FIELD"));
    }
}
