//! High-level Plaid API client wrapping the generated OpenAPI client.
//!
//! Provides a clean, purpose-built interface exposing only what
//! `BankDataProvider` needs — mirroring the pattern in the Yapily provider.

const DEFAULT_BASE_URL: &str = "https://production.plaid.com";
const PLAID_VERSION: &str = "2020-09-14";

/// A high-level client for the Plaid banking API.
///
/// Wraps the auto-generated `crate::api_client::Client` and handles:
/// - API key header injection (`PLAID-CLIENT-ID`, `PLAID-SECRET`, `Plaid-Version`)
/// - Mapping generated types to simplified local types (future)
pub struct PlaidClient {
    inner: crate::api_client::Client,
}

impl PlaidClient {
    /// Create a new client for the production Plaid API.
    ///
    /// Authentication is handled internally via default headers.
    pub fn new(client_id: &str, secret: &str) -> Self {
        Self::new_with_base_url(DEFAULT_BASE_URL, client_id, secret)
    }

    /// Create a new client with a custom base URL.
    ///
    /// Useful for testing against sandbox (`https://sandbox.plaid.com`)
    /// or a local mock server.
    pub fn new_with_base_url(base_url: &str, client_id: &str, secret: &str) -> Self {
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

        let http_client = reqwest::Client::builder()
            .default_headers(default_headers)
            .build()
            .expect("failed to build HTTP client");

        let inner = crate::api_client::Client::new_with_client(base_url, http_client);
        Self { inner }
    }
}

#[cfg(test)]
impl PlaidClient {
    /// Test-only constructor that skips authentication.
    /// Used with wiremock where API key verification is not needed.
    pub(crate) fn new_without_auth(base_url: &str) -> Self {
        let inner = crate::api_client::Client::new(base_url);
        Self { inner }
    }
}
