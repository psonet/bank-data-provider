//! High-level Plaid API client wrapping the generated OpenAPI client.
//!
//! Provides a clean, purpose-built interface exposing only what
//! `BankDataProvider` needs — mirroring the pattern in the Yapily provider.
//!
//! High-level methods use direct reqwest HTTP calls for simplicity and
//! control over serialization. The generated progenitor client is
//! retained for potential future use with complex endpoints.

use chrono::{DateTime, Utc};
use reqwest::StatusCode;
use serde::{Deserialize, Serialize};
use tracing::debug;

const PLAID_VERSION: &str = "2020-09-14";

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
        client_user_id: &str,
        products: &[&str],
        country_codes: &[&str],
        language: &str,
        institution_id: Option<&str>,
        webhook_url: Option<&str>,
        completion_redirect_uri: Option<&str>,
        access_token: Option<&str>,
    ) -> Result<LinkTokenResponse, PlaidError> {
        let mut body = serde_json::json!({
            "user": { "client_user_id": client_user_id },
            "client_name": "BankDataProvider",
            "language": language,
            "country_codes": country_codes,
        });

        if !products.is_empty() {
            body["products"] = serde_json::json!(products);
        }

        if let Some(inst_id) = institution_id {
            body["institution_id"] = serde_json::json!(inst_id);
        }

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
        let response = self
            .http
            .post(self.url("/link/token/create"))
            .json(&body)
            .send()
            .await?;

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

        let response = self
            .http
            .post(self.url("/link/token/get"))
            .json(&body)
            .send()
            .await?;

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
            .http
            .post(self.url("/item/public_token/exchange"))
            .json(&body)
            .send()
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

        let response = self
            .http
            .post(self.url("/transactions/sync"))
            .json(&body)
            .send()
            .await?;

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

        let response = self
            .http
            .post(self.url("/accounts/get"))
            .json(&body)
            .send()
            .await?;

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

        let response = self
            .http
            .post(self.url("/item/get"))
            .json(&body)
            .send()
            .await?;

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

        let response = self
            .http
            .post(self.url("/item/remove"))
            .json(&body)
            .send()
            .await?;

        if !response.status().is_success() {
            return Err(self.parse_error(response).await);
        }

        Ok(())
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
