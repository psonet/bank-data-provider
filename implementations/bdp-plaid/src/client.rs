//! High-level Plaid API client delegating to the auto-generated progenitor
//! client.
//!
//! Provides a clean, purpose-built interface exposing only what
//! `BankDataProvider` needs — mirroring the pattern in the Yapily provider.
//!
//! All methods delegate to `self.inner` (the progenitor-generated client built
//! from `spec/openapi.json`) and map the generated types to simpler public
//! response types. Retries with exponential backoff are applied on HTTP 429.

use std::num::NonZeroU64;
use std::time::Duration;

use bdp_sync_adapter::http::{
    pin_upstream, upstream_client_builder, with_retry, Attempt, RetryPolicy,
};
use chrono::{DateTime, NaiveDate, Utc};
use reqwest::StatusCode;
use serde::Deserialize;
use tracing::debug;

const PLAID_VERSION: &str = "2020-09-14";

/// Request timeout for Plaid calls; a first `/transactions/sync` page waits on the bank.
const REQUEST_TIMEOUT: Duration = Duration::from_secs(90);

/// Exponential backoff for HTTP 429 rate limiting.
const RETRY_POLICY: RetryPolicy = RetryPolicy {
    max_retries: 3,
    initial_backoff: Duration::from_secs(1),
    max_backoff: Duration::from_secs(16),
};

mod api_client {
    // progenitor-generated OpenAPI client. Not ours to edit — the generator
    // emits it into OUT_DIR on every build — so the lint policy is waived at
    // the include site rather than fought in a file that is rewritten each
    // time.
    #![allow(clippy::unwrap_used, clippy::pedantic, clippy::all, unused_comparisons)]
    include!(concat!(env!("OUT_DIR"), "/codegen.rs"));
}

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

    /// Returns `true` if this is a `PRODUCT_NOT_READY` error: Plaid has not
    /// finished its first pull of the Item's transactions.
    pub fn is_product_not_ready(&self) -> bool {
        matches!(self, PlaidError::Api { error_code, .. } if error_code == "PRODUCT_NOT_READY")
    }

    /// Returns `true` if the Item changed while a `/transactions/sync`
    /// pagination was in progress, which must restart from its first cursor.
    pub fn is_mutation_during_pagination(&self) -> bool {
        matches!(self, PlaidError::Api { error_code, .. }
            if error_code == "TRANSACTIONS_SYNC_MUTATION_DURING_PAGINATION")
    }
}

// ── Response types ────────────────────────────────────────────────────

/// Response from POST /link/token/create.
#[derive(Debug, Clone)]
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
#[derive(Debug, Clone)]
pub struct LinkTokenGetResponse {
    /// The public_token obtained after the user completes Link.
    /// Only present when the Link session completed successfully.
    pub metadata: LinkTokenGetMetadata,
}

/// Metadata from a link token get response.
///
/// Extracted from the first `link_sessions` entry's `results` or `exit`
/// data in the real API response. The flat structure presented here is a
/// convenience for callers.
#[derive(Debug, Clone, Default)]
pub struct LinkTokenGetMetadata {
    /// Status of the Link session.
    pub status: Option<String>,
    /// The public_token (available after successful completion).
    pub public_token: Option<String>,
    /// Institution selected by the user.
    pub institution: Option<LinkInstitution>,
    /// Accounts selected by the user.
    pub accounts: Vec<LinkAccount>,
}

/// Institution info from a Link session.
#[derive(Debug, Clone)]
pub struct LinkInstitution {
    /// Plaid institution_id.
    pub institution_id: String,
    /// Human-readable institution name.
    pub name: String,
}

/// Account selected during a Link session.
#[derive(Debug, Clone)]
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
#[derive(Debug, Clone)]
pub struct ExchangeResponse {
    /// Permanent access token for this Item.
    pub access_token: String,
    /// The Plaid Item ID.
    pub item_id: String,
}

/// Response from POST /transactions/sync.
#[derive(Debug, Clone)]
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
    /// How far Plaid has pulled the Item's transactions.
    pub transactions_update_status: TransactionsUpdateStatus,
}

/// Response from POST /transactions/get.
#[derive(Debug, Clone)]
pub struct TransactionsGetResponse {
    /// One page of the range's transactions, pending and posted.
    pub transactions: Vec<PlaidTransaction>,
    /// How many transactions the range holds across all pages.
    pub total_transactions: u64,
}

/// Plaid's `transactions_update_status` of an Item.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TransactionsUpdateStatus {
    /// `TRANSACTIONS_UPDATE_STATUS_UNKNOWN`
    Unknown,
    /// `NOT_READY`: no transactions have been pulled yet.
    NotReady,
    /// `INITIAL_UPDATE_COMPLETE`: recent transactions are available.
    InitialUpdateComplete,
    /// `HISTORICAL_UPDATE_COMPLETE`: the full history is available.
    HistoricalUpdateComplete,
}

/// A transaction from Plaid's sync response.
#[derive(Debug, Clone)]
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
    /// Date and time when the transaction was posted (ISO 8601), if available.
    pub datetime: Option<String>,
    /// Date the transaction was authorized (YYYY-MM-DD), if available.
    pub authorized_date: Option<String>,
    /// Date and time when the transaction was authorized (ISO 8601), if available.
    pub authorized_datetime: Option<String>,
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
#[derive(Debug, Clone)]
pub struct RemovedTransaction {
    /// The transaction_id that was removed.
    pub transaction_id: String,
}

/// Response from POST /accounts/get.
#[derive(Debug, Clone)]
pub struct AccountsResponse {
    pub accounts: Vec<PlaidAccount>,
}

/// An account from Plaid.
#[derive(Debug, Clone)]
pub struct PlaidAccount {
    /// Plaid account_id.
    pub account_id: String,
    /// Account name.
    pub name: String,
    /// Official account name from the institution.
    pub official_name: Option<String>,
    /// Account mask (last 4 digits).
    pub mask: Option<String>,
    /// Plaid account type: `depository`, `credit`, `loan`, `investment`
    /// or `other`.
    pub account_type: String,
    /// Plaid account subtype within the type, e.g. `checking` or
    /// `credit card`. Absent when Plaid does not know it.
    pub subtype: Option<String>,
}

/// Response from POST /auth/get.
///
/// Carries the high-level account list plus the bank identification
/// numbers grouped by network. Only the two sub-arrays the integration
/// consumes (`ach`, `international`) are surfaced; `bacs` and `eft` are
/// intentionally omitted (out of scope per the issue's bank-identifier
/// derivation goals).
#[derive(Debug, Clone)]
pub struct AuthGetResponse {
    /// High-level account metadata (same shape as `/accounts/get`).
    pub accounts: Vec<PlaidAccount>,
    /// Bank identification numbers grouped by network.
    pub numbers: AuthNumbers,
}

/// Bank identification numbers grouped by network.
///
/// Only the two sub-arrays the integration consumes are surfaced;
/// `bacs` and `eft` are intentionally omitted.
#[derive(Debug, Clone, Default)]
pub struct AuthNumbers {
    /// US ACH routing entries.
    pub ach: Vec<AchNumber>,
    /// International (IBAN) entries.
    pub international: Vec<InternationalNumber>,
}

/// One US ACH numbers entry (`numbers.ach[i]`).
///
/// Note: this struct uses a custom `fmt::Debug` impl that redacts the
/// `routing` value (DH-1 defense-in-depth — the value is sensitive
/// PII-adjacent data and must not appear in any log line via the
/// `Debug` representation). Do **not** add `#[derive(Debug)]` to this
/// type — it would silently undo the redaction.
#[derive(Clone)]
pub struct AchNumber {
    /// Account this entry belongs to (matches `accounts[].account_id`).
    pub account_id: String,
    /// ABA routing number (9 digits, taken at face value — no checksum).
    pub routing: String,
}

impl std::fmt::Debug for AchNumber {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AchNumber")
            .field("account_id", &self.account_id)
            .field("routing", &"[REDACTED]")
            .finish()
    }
}

/// One international numbers entry (`numbers.international[i]`).
///
/// Note: this struct uses a custom `fmt::Debug` impl that redacts the
/// `iban` value (DH-1 defense-in-depth). Do **not** add
/// `#[derive(Debug)]` to this type.
#[derive(Clone)]
pub struct InternationalNumber {
    /// Account this entry belongs to (matches `accounts[].account_id`).
    pub account_id: String,
    /// Full IBAN (max 34 chars).
    pub iban: String,
}

impl std::fmt::Debug for InternationalNumber {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("InternationalNumber")
            .field("account_id", &self.account_id)
            .field("iban", &"[REDACTED]")
            .finish()
    }
}

/// Response from POST /item/get.
#[derive(Debug, Clone)]
pub struct ItemGetResponse {
    pub item: PlaidItem,
}

/// Plaid Item (represents a user's connection to a financial institution).
#[derive(Debug, Clone)]
pub struct PlaidItem {
    /// Plaid Item ID.
    pub item_id: String,
    /// Plaid institution_id.
    pub institution_id: Option<String>,
    /// Error state of the Item, if any.
    pub error: Option<PlaidItemError>,
    /// The date and time at which the Item's access consent will expire.
    ///
    /// `None` when the institution does not provide consent expiration.
    /// Currently only some European and a few US institutions return this.
    pub consent_expiration_time: Option<DateTime<Utc>>,
    /// Products added to the Item (`products`), e.g. `transactions`, `auth`.
    pub products: Vec<String>,
    /// Products the institution supports for the Item that have not been
    /// added to it yet (`available_products`).
    pub available_products: Vec<String>,
}

/// Error state of a Plaid Item.
#[derive(Debug, Clone)]
pub struct PlaidItemError {
    pub error_type: String,
    pub error_code: String,
    pub error_message: String,
}

/// A webhook verification key response from Plaid's API.
///
/// Contains the JWK public key used to verify ES256 JWT signatures
/// on webhook payloads.
#[derive(Debug, Clone)]
pub struct WebhookVerificationKey {
    /// The JWK key object.
    pub key: WebhookJwk,
}

/// A JWK (JSON Web Key) for webhook signature verification.
///
/// Represents an ES256 (P-256) public key. Used to verify Plaid
/// webhook JWT signatures per RFC Section 3.7.
#[derive(Debug, Clone)]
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

/// One institution from `POST /institutions/get`.
///
/// Compact projection of the Plaid `Institution` object carrying only the
/// fields the supported-FI catalog needs: the Plaid `institution_id`, the
/// display name, the supported country codes, and the known ABA routing
/// numbers. All other institution metadata (logo, colours, product list,
/// status) is intentionally dropped — the catalog exists solely to advertise
/// which FIs the provider supports.
#[derive(Debug, Clone)]
pub struct PlaidInstitution {
    /// Plaid institution_id (e.g. "ins_127254").
    pub institution_id: String,
    /// Official institution name.
    pub name: String,
    /// ISO 3166-1 alpha-2 country codes supported by the institution.
    pub country_codes: Vec<String>,
    /// ABA routing numbers known to be associated with the institution.
    ///
    /// May be empty — Plaid does not guarantee routing-number coverage for
    /// every institution, and non-US institutions carry none.
    pub routing_numbers: Vec<String>,
}

/// One page of results from `POST /institutions/get`.
///
/// The Plaid catalog is paginated via `count`/`offset`; [`Self::total`] lets
/// callers detect when every institution has been fetched.
#[derive(Debug, Clone)]
pub struct InstitutionsGetPage {
    /// Institutions returned in this page.
    pub institutions: Vec<PlaidInstitution>,
    /// Total number of institutions available for the query, across all pages.
    pub total: u64,
}

// ── Request types ─────────────────────────────────────────────────────

/// Parameters for creating a Plaid Link token.
///
/// Groups the many parameters of `create_link_token` into a single struct
/// to keep the public API ergonomic.
#[derive(Debug)]
pub struct CreateLinkTokenRequest<'a> {
    /// Unique identifier for the end user.
    pub client_user_id: &'a str,
    /// Plaid products to enable (e.g., `["transactions"]`).
    pub products: &'a [&'a str],
    /// Products the user consents to but that do not initialize Link — required
    /// so their endpoints (e.g. `/auth/get`) can be called after Link without a
    /// per-Item `ADDITIONAL_CONSENT_REQUIRED` error.
    pub additional_consented_products: &'a [&'a str],
    /// Products requested in the bank's OAuth flow when supported (unlike
    /// `additional_consented_products`). No overlap with other product
    /// arrays; must be empty in update mode.
    pub required_if_supported_products: &'a [&'a str],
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
    /// The account types Link offers, each with its subtypes
    /// (`account_filters`), e.g. `("credit", &["credit card"])`. A type not
    /// listed is not offered at all. Empty: Plaid's default filtering.
    pub account_filters: &'a [(&'a str, &'a [&'a str])],
}

// ── PlaidClient ───────────────────────────────────────────────────────

/// A high-level client for the Plaid banking API.
///
/// Delegates all HTTP calls to the auto-generated progenitor client
/// (built from `spec/openapi.json`) and maps generated types to simpler
/// public response types.
pub struct PlaidClient {
    inner: api_client::Client,
}

impl PlaidClient {
    /// Create a new client for the given base URL with API credentials.
    pub fn new(base_url: &str, client_id: &str, secret: &str) -> Self {
        Self::new_pinned(base_url, client_id, secret, None).expect("failed to build HTTP client")
    }

    /// [`Self::new`] with the upstream CA pinned: when `upstream_ca_pem`
    /// is given the client trusts only the certificates in it (RFC-0016).
    pub fn new_pinned(
        base_url: &str,
        client_id: &str,
        secret: &str,
        upstream_ca_pem: Option<&[u8]>,
    ) -> Result<Self, reqwest::Error> {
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

        let mut builder = upstream_client_builder(REQUEST_TIMEOUT).default_headers(default_headers);
        if let Some(pem) = upstream_ca_pem {
            builder = pin_upstream(builder, pem)?;
        }
        let http = builder.build()?;

        let inner = api_client::Client::new_with_client(base_url, http);

        Ok(Self { inner })
    }

    // ── Error conversion ──────────────────────────────────────────────

    /// Convert a progenitor client error into our `PlaidError`.
    fn from_progenitor_error(err: api_client::Error<api_client::types::PlaidError>) -> PlaidError {
        match err {
            api_client::Error::ErrorResponse(rv) => {
                let status = rv.status().as_u16();
                let inner = rv.into_inner();
                PlaidError::Api {
                    error_type: inner.error_type.to_string(),
                    error_code: inner.error_code,
                    message: inner.error_message,
                    http_status: status,
                }
            }
            api_client::Error::CommunicationError(e)
            | api_client::Error::InvalidUpgrade(e)
            | api_client::Error::ResponseBodyError(e) => PlaidError::Transport(e),
            api_client::Error::InvalidResponsePayload(_, e) => {
                PlaidError::Deserialization(e.to_string())
            }
            api_client::Error::UnexpectedResponse(r) => {
                if r.status() == StatusCode::TOO_MANY_REQUESTS {
                    PlaidError::RateLimited
                } else {
                    PlaidError::Deserialization(format!(
                        "Unexpected response (HTTP {})",
                        r.status().as_u16()
                    ))
                }
            }
            api_client::Error::InvalidRequest(msg) | api_client::Error::Custom(msg) => {
                PlaidError::Deserialization(msg)
            }
        }
    }

    // ── Retry wrapper ─────────────────────────────────────────────────

    /// Call a generated client method with exponential backoff retry on
    /// HTTP 429 (rate limited).
    ///
    /// On success, extracts the inner response from `ResponseValue`.
    /// On non-retryable failure, converts the progenitor error to
    /// `PlaidError`.
    async fn call_with_retry<T, F, Fut>(&self, op: &str, f: F) -> Result<T, PlaidError>
    where
        T: Send,
        F: Fn() -> Fut,
        Fut: std::future::Future<
            Output = Result<
                api_client::ResponseValue<T>,
                api_client::Error<api_client::types::PlaidError>,
            >,
        >,
    {
        let f = &f;
        with_retry(
            RETRY_POLICY,
            op,
            "Plaid API rate limited (HTTP 429), retrying after backoff",
            move || async move {
                match f().await {
                    Ok(rv) => Attempt::Done(Ok(rv.into_inner())),
                    Err(e) if e.status() == Some(StatusCode::TOO_MANY_REQUESTS) => Attempt::Retry {
                        after: None,
                        exhausted: Err(Self::from_progenitor_error(e)),
                    },
                    Err(e) => Attempt::Done(Err(Self::from_progenitor_error(e))),
                }
            },
        )
        .await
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
        debug!("POST /link/token/create");

        let products: Vec<api_client::types::Products> = request
            .products
            .iter()
            .map(|p| serde_json::from_value(serde_json::json!(p)))
            .collect::<Result<_, _>>()
            .map_err(|e| PlaidError::Deserialization(format!("invalid product: {e}")))?;

        let additional_consented_products: Vec<api_client::types::Products> = request
            .additional_consented_products
            .iter()
            .map(|p| serde_json::from_value(serde_json::json!(p)))
            .collect::<Result<_, _>>()
            .map_err(|e| {
                PlaidError::Deserialization(format!("invalid additional consented product: {e}"))
            })?;

        let required_if_supported_products: Vec<api_client::types::Products> = request
            .required_if_supported_products
            .iter()
            .map(|p| serde_json::from_value(serde_json::json!(p)))
            .collect::<Result<_, _>>()
            .map_err(|e| {
                PlaidError::Deserialization(format!("invalid required-if-supported product: {e}"))
            })?;

        let country_codes: Vec<api_client::types::CountryCode> = request
            .country_codes
            .iter()
            .map(|c| serde_json::from_value(serde_json::json!(c)))
            .collect::<Result<_, _>>()
            .map_err(|e| PlaidError::Deserialization(format!("invalid country code: {e}")))?;

        let account_filters = if request.account_filters.is_empty() {
            None
        } else {
            let filters: serde_json::Map<String, serde_json::Value> = request
                .account_filters
                .iter()
                .map(|(account_type, subtypes)| {
                    (
                        (*account_type).to_string(),
                        serde_json::json!({ "account_subtypes": subtypes }),
                    )
                })
                .collect();
            Some(
                serde_json::from_value::<api_client::types::LinkTokenAccountFilters>(
                    serde_json::Value::Object(filters),
                )
                .map_err(|e| PlaidError::Deserialization(format!("invalid account filter: {e}")))?,
            )
        };

        let hosted_link = request.completion_redirect_uri.map(|uri| {
            api_client::types::LinkTokenCreateHostedLink {
                completion_redirect_uri: Some(uri.to_string().into()),
                delivery_method: None,
                url_lifetime_seconds: None,
                is_mobile_app: None,
            }
        });

        let body = api_client::types::LinkTokenCreateRequest {
            client_name: "BankDataProvider"
                .parse()
                .expect("static client_name is valid"),
            language: request.language.parse().expect("language code is valid"),
            country_codes,
            user: Some(api_client::types::LinkTokenCreateRequestUser {
                client_user_id: request
                    .client_user_id
                    .parse()
                    .expect("client_user_id is non-empty"),
                address: None,
                date_of_birth: None,
                email_address: None,
                email_address_verified_time: None,
                id_number: None,
                legal_name: None,
                name: None,
                phone_number: None,
                phone_number_verified_time: None,
                ssn: None,
            }),
            products: Some(products),
            webhook: request.webhook_url.map(ToString::to_string),
            hosted_link,
            access_token: request
                .access_token
                .map(|t| t.to_string().parse().expect("access_token is non-empty")),
            // NOTE: `institution_id` is intentionally not sent. It is a
            // legacy field incompatible with Hosted Link.
            institution_id: None,
            additional_consented_products: if additional_consented_products.is_empty() {
                None
            } else {
                Some(additional_consented_products)
            },
            required_if_supported_products: if required_if_supported_products.is_empty() {
                None
            } else {
                Some(required_if_supported_products)
            },
            // All remaining fields are optional; set to None/empty.
            access_tokens: Vec::new(),
            account_filters,
            android_package_name: None,
            appearance_mode: None,
            auth: None,
            base_report: None,
            card_switch: None,
            cashflow_report: None,
            client_id: None,
            consumer_report_permissible_purpose: None,
            cra_enabled: None,
            cra_options: None,
            credit_partner_insights: None,
            employment: None,
            enable_multi_item_link: None,
            eu_config: None,
            financekit_supported: None,
            identity: None,
            identity_verification: None,
            income_verification: None,
            institution_data: None,
            investments: None,
            investments_auth: None,
            link_customization_name: None,
            optional_products: None,
            payment_configuration: None,
            payment_initiation: None,
            redirect_uri: None,
            secret: None,
            statements: None,
            third_party_user_token: None,
            transactions: None,
            transfer: None,
            update: None,
            user_id: None,
            user_token: None,
        };

        let response = self
            .call_with_retry("/link/token/create", || self.inner.link_token_create(&body))
            .await?;

        Ok(LinkTokenResponse {
            link_token: response.link_token,
            expiration: response.expiration,
            hosted_link_url: response.hosted_link_url,
        })
    }

    /// Get information about a completed Link session.
    ///
    /// Used to retrieve the `public_token` after a Hosted Link session
    /// completes and redirects the user to our callback URL.
    ///
    /// The real Plaid API returns session data inside
    /// `link_sessions[0].results.item_add_results[0]`. This method
    /// extracts it into the flat `LinkTokenGetMetadata` for convenience.
    pub async fn link_token_get(
        &self,
        link_token: &str,
    ) -> Result<LinkTokenGetResponse, PlaidError> {
        debug!("POST /link/token/get");
        let body = api_client::types::LinkTokenGetRequest {
            link_token: link_token.to_string(),
            client_id: None,
            secret: None,
        };

        let response = self
            .call_with_retry("/link/token/get", || self.inner.link_token_get(&body))
            .await?;

        // Extract metadata from the first link session's results.
        let metadata = response
            .link_sessions
            .first()
            .map(|session| {
                // Check for successful item_add_results first.
                let item_result = session
                    .results
                    .as_ref()
                    .and_then(|r| r.item_add_results.first());

                if let Some(result) = item_result {
                    // Session completed successfully.
                    let institution = result.institution.as_ref().map(|inst| LinkInstitution {
                        institution_id: inst.institution_id.clone().unwrap_or_default(),
                        name: inst.name.clone().unwrap_or_default(),
                    });

                    LinkTokenGetMetadata {
                        status: Some("connected".to_string()),
                        public_token: Some(result.public_token.clone()),
                        institution,
                        accounts: result
                            .accounts
                            .iter()
                            .map(|a| LinkAccount {
                                id: a.id.clone().unwrap_or_default(),
                                name: a.name.as_deref().map(String::from),
                                official_name: None,
                                mask: a.mask.as_deref().map(String::from),
                            })
                            .collect(),
                    }
                } else {
                    // No item_add_results — check exit metadata for status.
                    let status = session
                        .exit
                        .as_ref()
                        .and_then(|exit| exit.metadata.as_ref())
                        .and_then(|meta| meta.status.as_deref())
                        .map(String::from);

                    LinkTokenGetMetadata {
                        status,
                        public_token: None,
                        institution: None,
                        accounts: Vec::new(),
                    }
                }
            })
            .unwrap_or_default();

        Ok(LinkTokenGetResponse { metadata })
    }

    // ── Token exchange ────────────────────────────────────────────────

    /// Exchange a public token for a permanent access token.
    pub async fn exchange_public_token(
        &self,
        public_token: &str,
    ) -> Result<ExchangeResponse, PlaidError> {
        debug!("POST /item/public_token/exchange");
        let body = api_client::types::ItemPublicTokenExchangeRequest {
            public_token: public_token.to_string(),
            client_id: None,
            secret: None,
        };

        let response = self
            .call_with_retry("/item/public_token/exchange", || {
                self.inner.item_public_token_exchange(&body)
            })
            .await?;

        Ok(ExchangeResponse {
            access_token: response.access_token.to_string(),
            item_id: response.item_id,
        })
    }

    // ── Transactions ──────────────────────────────────────────────────

    /// Fetch incremental transaction updates via the sync endpoint.
    ///
    /// Pass `cursor = None` for the initial sync. The response includes
    /// a `next_cursor` to pass in subsequent calls. With `account_id`, the
    /// updates and the cursor are that account's own stream.
    pub async fn transactions_sync(
        &self,
        access_token: &str,
        cursor: Option<&str>,
        count: Option<i32>,
        account_id: Option<&str>,
    ) -> Result<TransactionsSyncResponse, PlaidError> {
        debug!(cursor = ?cursor, "POST /transactions/sync");
        let page_count = count
            .and_then(|n| NonZeroU64::new(u64::try_from(n.max(1)).unwrap_or(1)))
            .unwrap_or(NonZeroU64::new(100).expect("100 > 0"));

        let options = api_client::types::TransactionsSyncRequestOptions {
            account_id: account_id.map(String::from),
            personal_finance_category_version: Some(
                api_client::types::PersonalFinanceCategoryVersion::V2,
            ),
            ..Default::default()
        };

        let body = api_client::types::TransactionsSyncRequest {
            access_token: access_token.to_string().into(),
            cursor: cursor.map(String::from),
            count: page_count,
            client_id: None,
            secret: None,
            options: Some(options),
        };

        let response = self
            .call_with_retry("/transactions/sync", || self.inner.transactions_sync(&body))
            .await?;

        Ok(TransactionsSyncResponse {
            added: response
                .added
                .into_iter()
                .map(Self::map_transaction)
                .collect(),
            modified: response
                .modified
                .into_iter()
                .map(Self::map_transaction)
                .collect(),
            removed: response
                .removed
                .into_iter()
                .map(|r| RemovedTransaction {
                    transaction_id: r.transaction_id,
                })
                .collect(),
            next_cursor: response.next_cursor,
            has_more: response.has_more,
            transactions_update_status: match response.transactions_update_status {
                api_client::types::TransactionsUpdateStatus::TransactionsUpdateStatusUnknown => {
                    TransactionsUpdateStatus::Unknown
                }
                api_client::types::TransactionsUpdateStatus::NotReady => {
                    TransactionsUpdateStatus::NotReady
                }
                api_client::types::TransactionsUpdateStatus::InitialUpdateComplete => {
                    TransactionsUpdateStatus::InitialUpdateComplete
                }
                api_client::types::TransactionsUpdateStatus::HistoricalUpdateComplete => {
                    TransactionsUpdateStatus::HistoricalUpdateComplete
                }
            },
        })
    }

    /// Fetch one page of an account's transactions in a date range.
    ///
    /// `start_date` and `end_date` are both inclusive. The endpoint has no
    /// cursor: pages are addressed by `offset`, and the response says how
    /// many transactions the range holds in all. Pending and posted
    /// transactions come in one list.
    pub async fn transactions_get(
        &self,
        access_token: &str,
        account_id: &str,
        start_date: NaiveDate,
        end_date: NaiveDate,
        count: u64,
        offset: u64,
    ) -> Result<TransactionsGetResponse, PlaidError> {
        debug!(%start_date, %end_date, offset, "POST /transactions/get");

        let options = api_client::types::TransactionsGetRequestOptions {
            account_ids: vec![account_id.to_string()],
            count: NonZeroU64::new(count.max(1)).expect("max(1) > 0"),
            offset,
            personal_finance_category_version: Some(
                api_client::types::PersonalFinanceCategoryVersion::V2,
            ),
            ..Default::default()
        };

        let body = api_client::types::TransactionsGetRequest {
            access_token: access_token.to_string().into(),
            client_id: None,
            secret: None,
            start_date,
            end_date,
            options: Some(options),
        };

        let response = self
            .call_with_retry("/transactions/get", || self.inner.transactions_get(&body))
            .await?;

        Ok(TransactionsGetResponse {
            transactions: response
                .transactions
                .into_iter()
                .map(Self::map_transaction)
                .collect(),
            total_transactions: u64::try_from(response.total_transactions).unwrap_or(0),
        })
    }

    /// Map a generated `Transaction` to our simpler `PlaidTransaction`.
    fn map_transaction(tx: api_client::types::Transaction) -> PlaidTransaction {
        PlaidTransaction {
            transaction_id: tx.transaction_id,
            account_id: tx.account_id,
            amount: tx.amount,
            iso_currency_code: tx.iso_currency_code,
            unofficial_currency_code: tx.unofficial_currency_code,
            date: tx.date.to_string(),
            datetime: tx.datetime.map(|dt| dt.to_rfc3339()),
            authorized_date: tx.authorized_date.map(|d| d.to_string()),
            authorized_datetime: tx.authorized_datetime.map(|dt| dt.to_rfc3339()),
            name: tx.name,
            pending: tx.pending,
            pending_transaction_id: tx.pending_transaction_id,
            merchant_name: tx.merchant_name,
            personal_finance_category: tx.personal_finance_category.map(|pfc| {
                PersonalFinanceCategory {
                    primary: pfc.primary,
                    detailed: pfc.detailed,
                }
            }),
        }
    }

    // ── Accounts ──────────────────────────────────────────────────────

    /// List accounts for an Item.
    pub async fn accounts_get(&self, access_token: &str) -> Result<AccountsResponse, PlaidError> {
        debug!("POST /accounts/get");
        let body = api_client::types::AccountsGetRequest {
            access_token: access_token.to_string().into(),
            client_id: None,
            secret: None,
            options: None,
        };

        let response = self
            .call_with_retry("/accounts/get", || self.inner.accounts_get(&body))
            .await?;

        Ok(AccountsResponse {
            accounts: response
                .accounts
                .into_iter()
                .map(|a| PlaidAccount {
                    account_id: a.account_id,
                    name: a.name,
                    official_name: a.official_name,
                    mask: a.mask,
                    account_type: a.type_.to_string(),
                    subtype: a.subtype.map(|s| s.to_string()),
                })
                .collect(),
        })
    }

    /// `POST /auth/get` — fetch routing numbers and IBANs for an Item.
    ///
    /// `account_ids` is a Plaid filter hint passed via `options.account_ids`.
    /// Pass `&[]` to request all accounts (Plaid receives `options: null`
    /// and returns every account on the Item). When non-empty, only the
    /// listed accounts are returned by Plaid.
    ///
    /// The response carries the high-level account list plus the bank
    /// identification numbers grouped by network. Only `numbers.ach` and
    /// `numbers.international` are surfaced — `bacs` and `eft` are
    /// intentionally dropped (out of scope for this provider's
    /// `bank_identifier` derivation).
    ///
    /// `int.bic` is also dropped: the `dbc` scheme derives the bank
    /// identifier from the IBAN's BBAN segment, not from BIC, so the
    /// field would be unused. Discarding it minimizes data in flight
    /// (DH-1).
    ///
    /// Errors map through [`PlaidError`] / [`Self::call_with_retry`]
    /// exactly like [`Self::accounts_get`]. No new error variants.
    pub async fn auth_get(
        &self,
        access_token: &str,
        account_ids: &[String],
    ) -> Result<AuthGetResponse, PlaidError> {
        // Log only the endpoint label. NEVER log `access_token`,
        // `routing`, `iban`, or `account` values (DH-1, DH-2).
        debug!("POST /auth/get");

        let options = if account_ids.is_empty() {
            None
        } else {
            Some(api_client::types::AuthGetRequestOptions {
                account_ids: account_ids.to_vec(),
            })
        };

        let body = api_client::types::AuthGetRequest {
            access_token: access_token.to_string().into(),
            client_id: None,
            secret: None,
            options,
        };

        let response = self
            .call_with_retry("/auth/get", || self.inner.auth_get(&body))
            .await?;

        let accounts = response
            .accounts
            .into_iter()
            .map(|a| PlaidAccount {
                account_id: a.account_id,
                name: a.name,
                official_name: a.official_name,
                mask: a.mask,
                account_type: a.type_.to_string(),
                subtype: a.subtype.map(|s| s.to_string()),
            })
            .collect();

        let ach = response
            .numbers
            .ach
            .into_iter()
            .map(|n| AchNumber {
                account_id: n.account_id,
                routing: n.routing,
            })
            .collect();

        let international = response
            .numbers
            .international
            .into_iter()
            .map(|n| InternationalNumber {
                account_id: n.account_id,
                iban: n.iban,
            })
            .collect();

        Ok(AuthGetResponse {
            accounts,
            numbers: AuthNumbers { ach, international },
        })
    }

    // ── Item management ───────────────────────────────────────────────

    /// Get Item status including error state.
    pub async fn item_get(&self, access_token: &str) -> Result<ItemGetResponse, PlaidError> {
        debug!("POST /item/get");
        let body = api_client::types::ItemGetRequest {
            access_token: access_token.to_string().into(),
            client_id: None,
            secret: None,
        };

        let response = self
            .call_with_retry("/item/get", || self.inner.item_get(&body))
            .await?;

        let item_error = response.item.error.map(|e| PlaidItemError {
            error_type: e.error_type.to_string(),
            error_code: e.error_code,
            error_message: e.error_message,
        });

        Ok(ItemGetResponse {
            item: PlaidItem {
                item_id: response.item.item_id,
                institution_id: response.item.institution_id,
                error: item_error,
                consent_expiration_time: response.item.consent_expiration_time,
                products: response
                    .item
                    .products
                    .iter()
                    .map(ToString::to_string)
                    .collect(),
                available_products: response
                    .item
                    .available_products
                    .iter()
                    .map(ToString::to_string)
                    .collect(),
            },
        })
    }

    /// Remove an Item (revoke access).
    pub async fn item_remove(&self, access_token: &str) -> Result<(), PlaidError> {
        debug!("POST /item/remove");
        let body = api_client::types::ItemRemoveRequest {
            access_token: access_token.to_string().into(),
            client_id: None,
            secret: None,
            reason_code: None,
            reason_note: None,
        };

        self.call_with_retry("/item/remove", || self.inner.item_remove(&body))
            .await?;
        Ok(())
    }

    // ── Institutions ──────────────────────────────────────────────────

    /// `POST /institutions/get` — fetch one page of the supported-institution
    /// catalog.
    ///
    /// `country_codes` filters the catalog to the given ISO 3166-1 alpha-2
    /// codes (Plaid requires at least one). `products` applies Plaid's
    /// server-side product filter: when non-empty, only institutions that
    /// support **all** listed products are returned (e.g. `["auth",
    /// "transactions", "transactions_refresh"]`). Pass `&[]` to disable the
    /// product filter. `count` is clamped to the Plaid range `1..=500`;
    /// `offset` skips that many institutions for pagination.
    ///
    /// Returns the institutions in the page plus the `total` count so callers
    /// can drive pagination until every institution has been fetched.
    pub async fn institutions_get(
        &self,
        count: u32,
        offset: u64,
        country_codes: &[&str],
        products: &[&str],
    ) -> Result<InstitutionsGetPage, PlaidError> {
        debug!(count, offset, "POST /institutions/get");

        let country_codes: Vec<api_client::types::CountryCode> = country_codes
            .iter()
            .map(|c| c.parse())
            .collect::<Result<_, _>>()
            .map_err(|e| PlaidError::Deserialization(format!("invalid country code: {e}")))?;

        let products: Vec<api_client::types::Products> = products
            .iter()
            .map(|p| serde_json::from_value(serde_json::json!(p)))
            .collect::<Result<_, _>>()
            .map_err(|e| PlaidError::Deserialization(format!("invalid product: {e}")))?;

        let count = NonZeroU64::new(u64::from(count.clamp(1, 500))).expect("count clamped to >= 1");

        // Only attach `options` when a product filter is requested; an empty
        // `products` list must not send an (invalid) empty filter array.
        let options = if products.is_empty() {
            None
        } else {
            Some(api_client::types::InstitutionsGetRequestOptions {
                products: Some(products),
                ..Default::default()
            })
        };

        let body = api_client::types::InstitutionsGetRequest {
            count,
            offset,
            country_codes,
            client_id: None,
            secret: None,
            options,
        };

        let response = self
            .call_with_retry("/institutions/get", || self.inner.institutions_get(&body))
            .await?;

        let institutions = response
            .institutions
            .into_iter()
            .map(|i| PlaidInstitution {
                institution_id: i.institution_id,
                name: i.name,
                country_codes: i.country_codes.iter().map(ToString::to_string).collect(),
                routing_numbers: i.routing_numbers,
            })
            .collect();

        Ok(InstitutionsGetPage {
            institutions,
            total: u64::try_from(response.total).unwrap_or(0),
        })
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
        let body = api_client::types::WebhookVerificationKeyGetRequest {
            key_id: key_id.to_string(),
            client_id: None,
            secret: None,
        };

        let response = self
            .call_with_retry("/webhook_verification_key/get", || {
                self.inner.webhook_verification_key_get(&body)
            })
            .await?;

        Ok(WebhookVerificationKey {
            key: WebhookJwk {
                alg: response.key.alg,
                kty: response.key.kty,
                crv: response.key.crv,
                x: response.key.x,
                y: response.key.y,
                kid: response.key.kid,
                created_at: response.key.created_at,
                expired_at: response.key.expired_at,
            },
        })
    }
}

#[cfg(test)]
impl PlaidClient {
    /// Test-only constructor that skips authentication.
    /// Used with wiremock where API key verification is not needed.
    ///
    /// Without the generated client's timeouts, so a test on a paused clock
    /// times out only where the code under test says so.
    pub(crate) fn new_without_auth(base_url: &str) -> Self {
        let inner = api_client::Client::new_with_client(base_url, reqwest::Client::new());
        Self { inner }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    use wiremock::matchers::{body_partial_json, method, path};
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
            additional_consented_products: &[],
            required_if_supported_products: &["auth"],
            country_codes: &["US"],
            language: "en",
            webhook_url: None,
            completion_redirect_uri: Some("https://example.com/callback"),
            access_token: None,
            account_filters: &[],
        }
    }

    /// Build a Plaid API error response body matching the generated
    /// `PlaidError` struct (which has required fields beyond the three
    /// basic ones).
    fn plaid_error_body(
        error_type: &str,
        error_code: &str,
        error_message: &str,
    ) -> serde_json::Value {
        json!({
            "error_type": error_type,
            "error_code": error_code,
            "error_message": error_message,
            "display_message": "",
            "request_id": "req-err"
        })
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
                "hosted_link_url": "https://hosted.plaid.com/link?token=abc",
                "request_id": "req-123"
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

    /// The link-token request must carry `auth` in `required_if_supported_products`
    /// so the bank's OAuth flow requests account-number access and `/auth/get`
    /// does not fail with `ACCESS_NOT_GRANTED`.
    #[tokio::test]
    async fn test_create_link_token_requires_auth_if_supported() {
        let (server, client) = make_client().await;

        Mock::given(method("POST"))
            .and(path("/link/token/create"))
            .and(body_partial_json(
                json!({ "required_if_supported_products": ["auth"] }),
            ))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "link_token": "link-sandbox-abc123",
                "expiration": "2025-12-31T23:59:59Z",
                "request_id": "req-123"
            })))
            .expect(1)
            .mount(&server)
            .await;

        let req = make_link_token_request();
        client
            .create_link_token(&req)
            .await
            .expect("request must include required_if_supported_products = [auth]");
    }

    #[tokio::test]
    async fn test_create_link_token_api_error() {
        let (server, client) = make_client().await;

        Mock::given(method("POST"))
            .and(path("/link/token/create"))
            .respond_with(ResponseTemplate::new(400).set_body_json(plaid_error_body(
                "INVALID_REQUEST",
                "MISSING_FIELDS",
                "country_codes is required",
            )))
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
                "expiration": "2025-12-31T23:59:59Z",
                "request_id": "req-123"
            })))
            .expect(1)
            .mount(&server)
            .await;

        let req = CreateLinkTokenRequest {
            client_user_id: "user-123",
            products: &[],
            additional_consented_products: &["auth"],
            required_if_supported_products: &[],
            country_codes: &["US"],
            language: "en",
            webhook_url: None,
            completion_redirect_uri: None,
            access_token: Some("access-sandbox-old-token"),
            account_filters: &[],
        };
        let result = client.create_link_token(&req).await.unwrap();

        assert_eq!(result.link_token, "link-sandbox-update");
        assert!(result.hosted_link_url.is_none());
    }

    /// Update-mode link tokens must not send `required_if_supported_products`
    /// (Plaid forbids it when `access_token` is set); auth consent rides
    /// `additional_consented_products` instead.
    #[tokio::test]
    async fn test_create_link_token_update_mode_omits_required_if_supported() {
        let (server, client) = make_client().await;

        Mock::given(method("POST"))
            .and(path("/link/token/create"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "link_token": "link-sandbox-update",
                "expiration": "2025-12-31T23:59:59Z",
                "request_id": "req-123"
            })))
            .expect(1)
            .mount(&server)
            .await;

        let req = CreateLinkTokenRequest {
            client_user_id: "user-123",
            products: &[],
            additional_consented_products: &["auth"],
            required_if_supported_products: &[],
            country_codes: &["US"],
            language: "en",
            webhook_url: None,
            completion_redirect_uri: None,
            access_token: Some("access-sandbox-old-token"),
            account_filters: &[],
        };
        client.create_link_token(&req).await.unwrap();

        let requests = server.received_requests().await.unwrap();
        let body: serde_json::Value = serde_json::from_slice(&requests[0].body).unwrap();
        assert!(
            body.get("required_if_supported_products").is_none(),
            "update-mode link tokens must not send required_if_supported_products"
        );
        assert_eq!(body["additional_consented_products"], json!(["auth"]));
    }

    // ── link_token_get ───────────────────────────────────────────────

    #[tokio::test]
    async fn test_link_token_get_completed() {
        let (server, client) = make_client().await;

        Mock::given(method("POST"))
            .and(path("/link/token/get"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "link_token": "link-sandbox-abc",
                "created_at": "2026-01-01T00:00:00Z",
                "expiration": "2026-12-31T23:59:59Z",
                "metadata": {
                    "client_name": "BankDataProvider",
                    "country_codes": ["US"],
                    "language": "en",
                    "initial_products": ["transactions"]
                },
                "link_sessions": [{
                    "link_session_id": "session-1",
                    "started_at": "2026-03-02T12:00:00Z",
                    "finished_at": "2026-03-02T12:01:00Z",
                    "results": {
                        "item_add_results": [{
                            "public_token": "public-sandbox-xyz",
                            "accounts": [{
                                "id": "acct-1",
                                "name": "Checking",
                                "mask": "1234",
                                "type": "depository",
                                "subtype": "checking",
                                "verification_status": null,
                                "class_type": null
                            }],
                            "institution": {
                                "institution_id": "ins_3",
                                "name": "Chase"
                            }
                        }],
                        "bank_income_results": [],
                        "payroll_income_results": [],
                        "cra_item_add_results": [],
                        "cra_update_results": []
                    }
                }],
                "request_id": "req-123"
            })))
            .expect(1)
            .mount(&server)
            .await;

        let result = client.link_token_get("link-sandbox-abc").await.unwrap();

        assert_eq!(result.metadata.status.as_deref(), Some("connected"));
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
                "link_token": "link-sandbox-abc",
                "created_at": "2026-01-01T00:00:00Z",
                "expiration": "2026-12-31T23:59:59Z",
                "metadata": {
                    "client_name": "BankDataProvider",
                    "country_codes": ["US"],
                    "language": "en",
                    "initial_products": ["transactions"]
                },
                "link_sessions": [],
                "request_id": "req-123"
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
                "item_id": "item-abc-123",
                "request_id": "req-123"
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
                        "detailed": "FOOD_AND_DRINK_COFFEE",
                        "confidence_level": "HIGH"
                    },
                    "payment_channel": "in store",
                    "payment_meta": {
                        "reference_number": null,
                        "ppd_id": null,
                        "payee": null,
                        "by_order_of": null,
                        "payer": null,
                        "payment_method": null,
                        "payment_processor": null,
                        "reason": null
                    },
                    "location": {
                        "address": null,
                        "city": null,
                        "region": null,
                        "postal_code": null,
                        "country": null,
                        "lat": null,
                        "lon": null,
                        "store_number": null
                    }
                }],
                "modified": [],
                "removed": [],
                "next_cursor": "cursor-page-2",
                "has_more": false,
                "accounts": [],
                "transactions_update_status": "HISTORICAL_UPDATE_COMPLETE",
                "request_id": "req-123"
            })))
            .expect(1)
            .mount(&server)
            .await;

        let result = client
            .transactions_sync("access-sandbox-token", None, None, None)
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
        assert_eq!(
            result.transactions_update_status,
            TransactionsUpdateStatus::HistoricalUpdateComplete
        );
    }

    /// RFC-0021: `/transactions/get` is asked for one account's range, a
    /// page at a time by offset.
    #[tokio::test]
    async fn test_transactions_get_sends_the_range_and_the_page() {
        let (server, client) = make_client().await;
        Mock::given(method("POST"))
            .and(path("/transactions/get"))
            .and(body_partial_json(json!({
                "start_date": "2025-04-01",
                "end_date": "2025-06-30",
                "options": { "account_ids": ["acct-1"], "count": 500, "offset": 500 }
            })))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "accounts": [],
                "item": {
                    "available_products": [],
                    "billed_products": [],
                    "consent_expiration_time": null,
                    "error": null,
                    "institution_id": null,
                    "item_id": "item-1",
                    "update_type": "background",
                    "webhook": null
                },
                "transactions": [{
                    "transaction_id": "tx-1",
                    "account_id": "acct-1",
                    "amount": -1500.0,
                    "iso_currency_code": "USD",
                    "unofficial_currency_code": null,
                    "date": "2025-06-15",
                    "datetime": null,
                    "authorized_date": null,
                    "authorized_datetime": null,
                    "name": "Payroll",
                    "pending": true,
                    "pending_transaction_id": null,
                    "account_owner": null,
                    "payment_channel": "other",
                    "payment_meta": {
                        "reference_number": null, "ppd_id": null, "payee": null,
                        "by_order_of": null, "payer": null, "payment_method": null,
                        "payment_processor": null, "reason": null
                    },
                    "location": {
                        "address": null, "city": null, "region": null,
                        "postal_code": null, "country": null, "lat": null,
                        "lon": null, "store_number": null
                    }
                }],
                "total_transactions": 501,
                "request_id": "req-get-1"
            })))
            .expect(1)
            .mount(&server)
            .await;

        let result = client
            .transactions_get(
                "access-token",
                "acct-1",
                NaiveDate::from_ymd_opt(2025, 4, 1).unwrap(),
                NaiveDate::from_ymd_opt(2025, 6, 30).unwrap(),
                500,
                500,
            )
            .await
            .unwrap();

        assert_eq!(result.total_transactions, 501);
        assert_eq!(result.transactions.len(), 1);
        assert_eq!(result.transactions[0].transaction_id, "tx-1");
        assert_eq!(result.transactions[0].amount, -1500.0);
        assert!(result.transactions[0].pending);
    }

    #[test]
    fn test_product_not_ready_is_recognised() {
        let err = PlaidError::Api {
            error_type: "ITEM_ERROR".into(),
            error_code: "PRODUCT_NOT_READY".into(),
            message: "not ready".into(),
            http_status: 400,
        };
        assert!(err.is_product_not_ready());
        assert!(!err.is_item_login_required());
    }

    #[tokio::test]
    async fn test_transactions_sync_sends_the_account_id() {
        let (server, client) = make_client().await;
        Mock::given(method("POST"))
            .and(path("/transactions/sync"))
            .and(body_partial_json(json!({
                "count": 500,
                "options": { "account_id": "acc-1" }
            })))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "added": [],
                "modified": [],
                "removed": [],
                "next_cursor": "cursor-1",
                "has_more": false,
                "accounts": [],
                "transactions_update_status": "HISTORICAL_UPDATE_COMPLETE",
                "request_id": "req-1"
            })))
            .expect(1)
            .mount(&server)
            .await;

        client
            .transactions_sync("access-token", None, Some(500), Some("acc-1"))
            .await
            .unwrap();
    }

    #[test]
    fn test_mutation_during_pagination_is_recognised() {
        let api = |error_code: &str| PlaidError::Api {
            error_type: "TRANSACTIONS_ERROR".into(),
            error_code: error_code.into(),
            message: String::new(),
            http_status: 400,
        };

        assert!(api("TRANSACTIONS_SYNC_MUTATION_DURING_PAGINATION").is_mutation_during_pagination());
        assert!(!api("ITEM_LOGIN_REQUIRED").is_mutation_during_pagination());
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
                    "pending": false,
                    "payment_channel": "online",
                    "payment_meta": {
                        "reference_number": null,
                        "ppd_id": null,
                        "payee": null,
                        "by_order_of": null,
                        "payer": null,
                        "payment_method": null,
                        "payment_processor": null,
                        "reason": null
                    },
                    "location": {
                        "address": null,
                        "city": null,
                        "region": null,
                        "postal_code": null,
                        "country": null,
                        "lat": null,
                        "lon": null,
                        "store_number": null
                    }
                }],
                "removed": [{ "transaction_id": "tx-old", "account_id": "acct-1" }],
                "next_cursor": "cursor-page-3",
                "has_more": true,
                "accounts": [],
                "transactions_update_status": "HISTORICAL_UPDATE_COMPLETE",
                "request_id": "req-123"
            })))
            .expect(1)
            .mount(&server)
            .await;

        let result = client
            .transactions_sync("access-token", Some("cursor-page-2"), Some(100), None)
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
                        "mask": "1234",
                        "type": "depository",
                        "subtype": "checking",
                        "balances": {
                            "available": 100.0,
                            "current": 110.0,
                            "limit": null,
                            "iso_currency_code": "USD",
                            "unofficial_currency_code": null
                        }
                    },
                    {
                        "account_id": "acct-2",
                        "name": "Savings",
                        "official_name": null,
                        "mask": "5678",
                        "type": "depository",
                        "subtype": "savings",
                        "balances": {
                            "available": 200.0,
                            "current": 200.0,
                            "limit": null,
                            "iso_currency_code": "USD",
                            "unofficial_currency_code": null
                        }
                    }
                ],
                "item": {
                    "item_id": "item-1",
                    "available_products": [],
                    "billed_products": ["transactions"],
                    "update_type": "background",
                    "consent_expiration_time": null,
                    "error": null,
                    "webhook": null
                },
                "request_id": "req-123"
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

    // ── institutions_get ─────────────────────────────────────────────

    #[tokio::test]
    async fn test_institutions_get_happy_path() {
        let (server, client) = make_client().await;

        Mock::given(method("POST"))
            .and(path("/institutions/get"))
            .and(body_partial_json(json!({
                "count": 500,
                "offset": 0,
                "country_codes": ["US"],
                "options": { "products": ["auth", "transactions", "transactions_refresh"] }
            })))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "institutions": [
                    {
                        "institution_id": "ins_127254",
                        "name": "Newton Federal Bank",
                        "products": ["auth", "transactions", "transactions_refresh"],
                        "country_codes": ["US"],
                        "routing_numbers": ["261170371"],
                        "oauth": false
                    },
                    {
                        "institution_id": "ins_3",
                        "name": "Chase",
                        "products": ["auth", "transactions", "transactions_refresh"],
                        "country_codes": ["US"],
                        "routing_numbers": [],
                        "oauth": true
                    }
                ],
                "total": 2,
                "request_id": "req-123"
            })))
            .expect(1)
            .mount(&server)
            .await;

        let page = client
            .institutions_get(
                500,
                0,
                &["US"],
                &["auth", "transactions", "transactions_refresh"],
            )
            .await
            .unwrap();

        assert_eq!(page.total, 2);
        assert_eq!(page.institutions.len(), 2);
        assert_eq!(page.institutions[0].institution_id, "ins_127254");
        assert_eq!(page.institutions[0].name, "Newton Federal Bank");
        assert_eq!(page.institutions[0].country_codes, vec!["US"]);
        assert_eq!(page.institutions[0].routing_numbers, vec!["261170371"]);
        assert!(page.institutions[1].routing_numbers.is_empty());
    }

    /// `count` above the Plaid maximum of 500 is clamped before the request
    /// is sent, so the API never rejects an out-of-range page size.
    #[tokio::test]
    async fn test_institutions_get_clamps_count_to_500() {
        let (server, client) = make_client().await;

        Mock::given(method("POST"))
            .and(path("/institutions/get"))
            .and(body_partial_json(json!({ "count": 500 })))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "institutions": [],
                "total": 0,
                "request_id": "req-123"
            })))
            .expect(1)
            .mount(&server)
            .await;

        client
            .institutions_get(10_000, 0, &["US"], &[])
            .await
            .unwrap();
    }

    /// Plaid's live API returns product values (e.g. `deposit_switch`) that are
    /// absent from the published `Products` enum. The generated type must be
    /// permissive enough to deserialize them rather than failing with an
    /// `unknown variant` error — see `relax_permissive_enums` in `build.rs`.
    #[tokio::test]
    async fn test_institutions_get_accepts_unknown_product() {
        let (server, client) = make_client().await;

        Mock::given(method("POST"))
            .and(path("/institutions/get"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "institutions": [
                    {
                        "institution_id": "ins_127254",
                        "name": "Newton Federal Bank",
                        // `deposit_switch` is not in Plaid's published Products enum.
                        "products": ["auth", "transactions", "deposit_switch"],
                        "country_codes": ["US"],
                        "routing_numbers": ["261170371"],
                        "oauth": false
                    }
                ],
                "total": 1,
                "request_id": "req-123"
            })))
            .expect(1)
            .mount(&server)
            .await;

        let page = client
            .institutions_get(500, 0, &["US"], &["auth", "transactions"])
            .await
            .expect("unknown product variants must not break deserialization");

        assert_eq!(page.institutions.len(), 1);
        assert_eq!(page.institutions[0].institution_id, "ins_127254");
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
                    "error": null,
                    "available_products": [],
                    "billed_products": ["transactions"],
                    "update_type": "background",
                    "consent_expiration_time": null,
                    "webhook": null
                },
                "request_id": "req-123"
            })))
            .expect(1)
            .mount(&server)
            .await;

        let result = client.item_get("access-token").await.unwrap();

        assert_eq!(result.item.item_id, "item-1");
        assert_eq!(result.item.institution_id.as_deref(), Some("ins_3"));
        assert!(result.item.error.is_none());
        assert!(
            result.item.consent_expiration_time.is_none(),
            "consent_expiration_time should be None when null"
        );
    }

    /// The Item's products and the institution's not-yet-added ones are
    /// surfaced: they say whether the institution supports Auth.
    #[tokio::test]
    async fn test_item_get_surfaces_products() {
        let (server, client) = make_client().await;

        Mock::given(method("POST"))
            .and(path("/item/get"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "item": {
                    "item_id": "item-1",
                    "institution_id": "ins_3",
                    "error": null,
                    "products": ["transactions"],
                    "available_products": ["auth", "balance"],
                    "billed_products": ["transactions"],
                    "update_type": "background",
                    "consent_expiration_time": null,
                    "webhook": null
                },
                "request_id": "req-123"
            })))
            .expect(1)
            .mount(&server)
            .await;

        let item = client.item_get("access-token").await.unwrap().item;
        assert_eq!(item.products, ["transactions"]);
        assert_eq!(item.available_products, ["auth", "balance"]);
    }

    /// An account's type and subtype are surfaced, subtypes with spaces
    /// verbatim.
    #[tokio::test]
    async fn test_accounts_get_surfaces_type_and_subtype() {
        let (server, client) = make_client().await;

        Mock::given(method("POST"))
            .and(path("/accounts/get"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "accounts": [{
                    "account_id": "card-1",
                    "name": "Card",
                    "official_name": null,
                    "mask": "0005",
                    "type": "credit",
                    "subtype": "credit card",
                    "balances": {
                        "available": null,
                        "current": 410.0,
                        "limit": 2000.0,
                        "iso_currency_code": "USD",
                        "unofficial_currency_code": null
                    }
                }],
                "item": {
                    "item_id": "item-1",
                    "institution_id": "ins_3",
                    "error": null,
                    "available_products": [],
                    "billed_products": ["transactions"],
                    "update_type": "background",
                    "consent_expiration_time": null,
                    "webhook": null
                },
                "request_id": "req-accounts"
            })))
            .expect(1)
            .mount(&server)
            .await;

        let account = client
            .accounts_get("access-token")
            .await
            .unwrap()
            .accounts
            .remove(0);
        assert_eq!(account.account_type, "credit");
        assert_eq!(account.subtype.as_deref(), Some("credit card"));
    }

    #[tokio::test]
    async fn test_item_get_with_consent_expiration() {
        let (server, client) = make_client().await;

        Mock::given(method("POST"))
            .and(path("/item/get"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "item": {
                    "item_id": "item-1",
                    "institution_id": "ins_3",
                    "error": null,
                    "available_products": [],
                    "billed_products": ["transactions"],
                    "update_type": "background",
                    "consent_expiration_time": "2026-09-15T12:00:00Z",
                    "webhook": null
                },
                "request_id": "req-123"
            })))
            .expect(1)
            .mount(&server)
            .await;

        let result = client.item_get("access-token").await.unwrap();

        let expected = chrono::DateTime::parse_from_rfc3339("2026-09-15T12:00:00Z")
            .unwrap()
            .with_timezone(&chrono::Utc);
        assert_eq!(
            result.item.consent_expiration_time,
            Some(expected),
            "consent_expiration_time should be parsed from ISO 8601"
        );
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
                        "error_message": "the login details of this item have changed",
                        "display_message": "Please re-authenticate",
                        "request_id": "req-err"
                    },
                    "available_products": [],
                    "billed_products": ["transactions"],
                    "update_type": "background",
                    "consent_expiration_time": null,
                    "webhook": null
                },
                "request_id": "req-123"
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
    async fn test_redirect_is_not_followed_with_credentials() {
        let server = MockServer::start().await;
        let elsewhere = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/item/remove"))
            .respond_with(
                ResponseTemplate::new(307)
                    .insert_header("Location", format!("{}/item/remove", elsewhere.uri())),
            )
            .expect(1)
            .mount(&server)
            .await;
        Mock::given(method("POST"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({ "request_id": "r" })))
            .expect(0)
            .mount(&elsewhere)
            .await;

        let client = PlaidClient::new(&server.uri(), "client-id", "plaid-secret");
        let err = client.item_remove("access-token").await.unwrap_err();
        assert!(
            matches!(&err, PlaidError::Deserialization(msg) if msg.contains("307")),
            "Expected the redirect itself as the response, got: {err:?}"
        );
    }

    #[tokio::test]
    async fn test_item_remove_api_error() {
        let (server, client) = make_client().await;

        Mock::given(method("POST"))
            .and(path("/item/remove"))
            .respond_with(ResponseTemplate::new(400).set_body_json(plaid_error_body(
                "INVALID_REQUEST",
                "INVALID_ACCESS_TOKEN",
                "the access token is invalid",
            )))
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
                "accounts": [],
                "item": {
                    "item_id": "item-1",
                    "available_products": [],
                    "billed_products": ["transactions"],
                    "update_type": "background",
                    "consent_expiration_time": null,
                    "error": null,
                    "webhook": null
                },
                "request_id": "req-123"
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
                    "use": "sig",
                    "x": "n4bCmEBMstnciVG-2u4UKxCJ_dARPC6p1Ii_0GEhxno",
                    "y": "K6vugM_RQQykWFgzpPg0ZuNFZjv8ZgZPVgIlPFcLhCY",
                    "kid": "6c5516e1-92dc-479e-a8ff-5a51992e0001",
                    "created_at": 1609459200
                },
                "request_id": "req-123"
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
            .respond_with(ResponseTemplate::new(400).set_body_json(plaid_error_body(
                "INVALID_INPUT",
                "INVALID_FIELD",
                "key_id must be a non-empty string",
            )))
            .expect(1)
            .mount(&server)
            .await;

        let err = client
            .webhook_verification_key_get("nonexistent")
            .await
            .unwrap_err();

        assert!(matches!(err, PlaidError::Api { error_code, .. } if error_code == "INVALID_FIELD"));
    }

    // ── auth_get (Phase 2) ───────────────────────────────────────────

    /// Build a canonical `/auth/get` response body with the supplied
    /// accounts and number arrays. The shape mirrors Plaid's real
    /// payload — required fields are always populated.
    fn auth_get_body(
        accounts: Vec<serde_json::Value>,
        ach: Vec<serde_json::Value>,
        international: Vec<serde_json::Value>,
    ) -> serde_json::Value {
        json!({
            "accounts": accounts,
            "numbers": {
                "ach": ach,
                "eft": [],
                "international": international,
                "bacs": []
            },
            "item": {
                "item_id": "item-1",
                "available_products": [],
                "billed_products": ["auth"],
                "update_type": "background",
                "consent_expiration_time": null,
                "error": null,
                "webhook": null
            },
            "request_id": "req-auth-1"
        })
    }

    fn auth_get_account(account_id: &str, name: &str) -> serde_json::Value {
        json!({
            "account_id": account_id,
            "name": name,
            "official_name": null,
            "mask": "1234",
            "type": "depository",
            "subtype": "checking",
            "balances": {
                "available": 100.0,
                "current": 110.0,
                "limit": null,
                "iso_currency_code": "USD",
                "unofficial_currency_code": null
            }
        })
    }

    fn auth_get_ach(account_id: &str, routing: &str) -> serde_json::Value {
        json!({
            "account_id": account_id,
            "account": "0000000001",
            "routing": routing,
            "wire_routing": null
        })
    }

    fn auth_get_international(account_id: &str, iban: &str) -> serde_json::Value {
        json!({
            "account_id": account_id,
            "iban": iban,
            "bic": "NWBKGB2L"
        })
    }

    /// P2-01: success — US (ACH) response.
    #[tokio::test]
    async fn test_auth_get_success_us_ach_response() {
        let (server, client) = make_client().await;

        Mock::given(method("POST"))
            .and(path("/auth/get"))
            .respond_with(ResponseTemplate::new(200).set_body_json(auth_get_body(
                vec![auth_get_account("acct-1", "Checking")],
                vec![auth_get_ach("acct-1", "021000021")],
                vec![],
            )))
            .expect(1)
            .mount(&server)
            .await;

        let result = client.auth_get("access-sandbox-token", &[]).await.unwrap();

        assert_eq!(result.accounts.len(), 1);
        assert_eq!(result.accounts[0].account_id, "acct-1");
        assert_eq!(result.numbers.ach.len(), 1);
        assert_eq!(result.numbers.ach[0].account_id, "acct-1");
        assert_eq!(result.numbers.ach[0].routing, "021000021");
        assert!(result.numbers.international.is_empty());
    }

    /// P2-02: success — international (IBAN) response.
    #[tokio::test]
    async fn test_auth_get_success_eu_international_response() {
        let (server, client) = make_client().await;

        Mock::given(method("POST"))
            .and(path("/auth/get"))
            .respond_with(ResponseTemplate::new(200).set_body_json(auth_get_body(
                vec![auth_get_account("acct-1", "Checking")],
                vec![],
                vec![auth_get_international("acct-1", "GB29NWBK60161331926819")],
            )))
            .expect(1)
            .mount(&server)
            .await;

        let result = client.auth_get("access-sandbox-token", &[]).await.unwrap();

        assert!(result.numbers.ach.is_empty());
        assert_eq!(result.numbers.international.len(), 1);
        assert_eq!(result.numbers.international[0].account_id, "acct-1");
        assert_eq!(
            result.numbers.international[0].iban,
            "GB29NWBK60161331926819"
        );
    }

    /// P2-03: success — both populated.
    #[tokio::test]
    async fn test_auth_get_success_both_populated() {
        let (server, client) = make_client().await;

        Mock::given(method("POST"))
            .and(path("/auth/get"))
            .respond_with(ResponseTemplate::new(200).set_body_json(auth_get_body(
                vec![
                    auth_get_account("acct-1", "Checking"),
                    auth_get_account("acct-2", "Savings"),
                ],
                vec![auth_get_ach("acct-1", "021000021")],
                vec![auth_get_international("acct-2", "GB29NWBK60161331926819")],
            )))
            .expect(1)
            .mount(&server)
            .await;

        let result = client.auth_get("access-sandbox-token", &[]).await.unwrap();
        assert_eq!(result.accounts.len(), 2);
        assert_eq!(result.numbers.ach.len(), 1);
        assert_eq!(result.numbers.international.len(), 1);
    }

    /// P2-04: success — empty `numbers`.
    #[tokio::test]
    async fn test_auth_get_success_empty_numbers() {
        let (server, client) = make_client().await;

        Mock::given(method("POST"))
            .and(path("/auth/get"))
            .respond_with(ResponseTemplate::new(200).set_body_json(auth_get_body(
                vec![auth_get_account("acct-1", "Checking")],
                vec![],
                vec![],
            )))
            .expect(1)
            .mount(&server)
            .await;

        let result = client.auth_get("access-sandbox-token", &[]).await.unwrap();
        assert!(result.numbers.ach.is_empty());
        assert!(result.numbers.international.is_empty());
    }

    /// P2-05: empty `account_ids` produces a request body with
    /// `options: null` (no filter).
    #[tokio::test]
    async fn test_auth_get_no_account_filter_passes_null_options() {
        let (server, client) = make_client().await;

        Mock::given(method("POST"))
            .and(path("/auth/get"))
            .respond_with(ResponseTemplate::new(200).set_body_json(auth_get_body(
                vec![],
                vec![],
                vec![],
            )))
            .expect(1)
            .mount(&server)
            .await;

        client.auth_get("access-sandbox-token", &[]).await.unwrap();

        let received = server.received_requests().await.unwrap();
        assert_eq!(received.len(), 1);
        let body: serde_json::Value = serde_json::from_slice(&received[0].body).unwrap();
        // serde skips Option::None when the field is `skip_serializing_if`,
        // so the request body must NOT contain `options` at all.
        assert!(
            body.get("options").is_none(),
            "expected no `options` field in request body, got: {body}",
        );
    }

    /// P2-06: explicit account_ids flow into `options.account_ids`.
    #[tokio::test]
    async fn test_auth_get_with_account_filter_passes_ids() {
        let (server, client) = make_client().await;

        Mock::given(method("POST"))
            .and(path("/auth/get"))
            .respond_with(ResponseTemplate::new(200).set_body_json(auth_get_body(
                vec![],
                vec![],
                vec![],
            )))
            .expect(1)
            .mount(&server)
            .await;

        client
            .auth_get("access-sandbox-token", &["acct-1".to_string()])
            .await
            .unwrap();

        let received = server.received_requests().await.unwrap();
        let body: serde_json::Value = serde_json::from_slice(&received[0].body).unwrap();
        assert_eq!(
            body.pointer("/options/account_ids/0")
                .and_then(|v| v.as_str()),
            Some("acct-1"),
            "expected options.account_ids = [\"acct-1\"] in request body, got: {body}",
        );
    }

    /// P2-07: HTTP 400 → `PlaidError::Api`.
    #[tokio::test]
    async fn test_auth_get_http_400_returns_api_error() {
        let (server, client) = make_client().await;

        Mock::given(method("POST"))
            .and(path("/auth/get"))
            .respond_with(ResponseTemplate::new(400).set_body_json(plaid_error_body(
                "INVALID_REQUEST",
                "INVALID_FIELD",
                "missing field",
            )))
            .expect(1)
            .mount(&server)
            .await;

        let err = client
            .auth_get("access-sandbox-token", &[])
            .await
            .unwrap_err();
        assert!(matches!(
            err,
            PlaidError::Api {
                http_status: 400,
                ..
            }
        ));
    }

    /// P2-08: HTTP 401 — Plaid's OpenAPI spec only documents 200 and 400
    /// for `/auth/get`, so the progenitor client classifies a 401 as
    /// `UnexpectedResponse`, which maps to `PlaidError::Deserialization`.
    /// Either variant is acceptable evidence that the error reached the
    /// caller (auth failure surfaces upstream as a `DomainError`).
    #[tokio::test]
    async fn test_auth_get_http_401_returns_api_error() {
        let (server, client) = make_client().await;

        Mock::given(method("POST"))
            .and(path("/auth/get"))
            .respond_with(ResponseTemplate::new(401).set_body_json(plaid_error_body(
                "INVALID_INPUT",
                "INVALID_ACCESS_TOKEN",
                "invalid access token",
            )))
            .expect(1)
            .mount(&server)
            .await;

        let err = client.auth_get("bad-token", &[]).await.unwrap_err();
        assert!(
            matches!(
                err,
                PlaidError::Api {
                    http_status: 401,
                    ..
                } | PlaidError::Deserialization(_)
            ),
            "expected Api(401) or Deserialization for HTTP 401, got: {err:?}",
        );
    }

    /// P2-09: HTTP 429 retries then succeeds.
    #[tokio::test]
    async fn test_auth_get_http_429_retries_then_succeeds() {
        let (server, client) = make_client().await;

        Mock::given(method("POST"))
            .and(path("/auth/get"))
            .respond_with(ResponseTemplate::new(429))
            .up_to_n_times(1)
            .mount(&server)
            .await;

        Mock::given(method("POST"))
            .and(path("/auth/get"))
            .respond_with(ResponseTemplate::new(200).set_body_json(auth_get_body(
                vec![],
                vec![],
                vec![],
            )))
            .expect(1)
            .mount(&server)
            .await;

        let result = client.auth_get("access-sandbox-token", &[]).await.unwrap();
        assert!(result.accounts.is_empty());
    }

    /// P2-10: 4 consecutive 429s exhaust retries → `RateLimited`.
    #[tokio::test]
    async fn test_auth_get_http_429_exhausted_returns_rate_limited() {
        let (server, client) = make_client().await;

        Mock::given(method("POST"))
            .and(path("/auth/get"))
            .respond_with(ResponseTemplate::new(429))
            .expect(4)
            .mount(&server)
            .await;

        let err = client
            .auth_get("access-sandbox-token", &[])
            .await
            .unwrap_err();
        assert!(matches!(err, PlaidError::RateLimited));
    }

    /// P2-11: HTTP 500 — like 401 above, the spec only documents 200/400
    /// so the progenitor client classifies a 500 as `UnexpectedResponse`
    /// → `PlaidError::Deserialization`. Either Api or Deserialization
    /// satisfies the test (the integration layer maps both into
    /// `DomainError::ProviderError` / `DomainError::Internal`).
    #[tokio::test]
    async fn test_auth_get_http_500_returns_api_error() {
        let (server, client) = make_client().await;

        Mock::given(method("POST"))
            .and(path("/auth/get"))
            .respond_with(ResponseTemplate::new(500).set_body_json(plaid_error_body(
                "API_ERROR",
                "INTERNAL_SERVER_ERROR",
                "internal server error",
            )))
            .expect(1)
            .mount(&server)
            .await;

        let err = client
            .auth_get("access-sandbox-token", &[])
            .await
            .unwrap_err();
        assert!(
            matches!(
                err,
                PlaidError::Api {
                    http_status: 500,
                    ..
                } | PlaidError::Deserialization(_)
            ),
            "expected Api(500) or Deserialization for HTTP 500, got: {err:?}",
        );
    }

    /// P2-12: malformed JSON → deserialization error.
    #[tokio::test]
    async fn test_auth_get_malformed_json_returns_deserialization_error() {
        let (server, client) = make_client().await;

        Mock::given(method("POST"))
            .and(path("/auth/get"))
            .respond_with(ResponseTemplate::new(200).set_body_string("not valid json"))
            .expect(1)
            .mount(&server)
            .await;

        let err = client
            .auth_get("access-sandbox-token", &[])
            .await
            .unwrap_err();
        assert!(matches!(err, PlaidError::Deserialization(_)));
    }

    /// P2-13: `PRODUCTS_NOT_SUPPORTED` propagates through the error
    /// `Display` output so operators can see the diagnostic in logs
    /// (DevOps requirement — Plaid Auth must be activated).
    #[tokio::test]
    async fn test_auth_get_products_not_supported_error_propagates() {
        let (server, client) = make_client().await;

        Mock::given(method("POST"))
            .and(path("/auth/get"))
            .respond_with(ResponseTemplate::new(400).set_body_json(plaid_error_body(
                "INVALID_REQUEST",
                "PRODUCTS_NOT_SUPPORTED",
                "Auth is not enabled for this Item",
            )))
            .expect(1)
            .mount(&server)
            .await;

        let err = client
            .auth_get("access-sandbox-token", &[])
            .await
            .unwrap_err();
        let display = err.to_string();
        assert!(
            display.contains("PRODUCTS_NOT_SUPPORTED"),
            "expected error code in Display, got: {display}",
        );
    }

    /// P2-14: `AchNumber` Debug must redact the routing number.
    #[test]
    fn test_ach_number_debug_redacts_routing() {
        let ach = AchNumber {
            account_id: "a-1".into(),
            routing: "021000021".into(),
        };
        let debug = format!("{ach:?}");
        assert!(debug.contains("[REDACTED]"));
        assert!(debug.contains("a-1"));
        assert!(
            !debug.contains("021000021"),
            "routing must NOT appear in debug output, got: {debug}",
        );
    }

    /// P2-15: `InternationalNumber` Debug must redact the IBAN.
    #[test]
    fn test_international_number_debug_redacts_iban() {
        let intl = InternationalNumber {
            account_id: "a-1".into(),
            iban: "GB29NWBK60161331926819".into(),
        };
        let debug = format!("{intl:?}");
        assert!(debug.contains("[REDACTED]"));
        assert!(debug.contains("a-1"));
        assert!(
            !debug.contains("GB29NWBK60161331926819"),
            "iban must NOT appear in debug output, got: {debug}",
        );
    }

    /// P2-16: capture tracing output during a successful `auth_get`
    /// call and assert the access_token literal does NOT appear in any
    /// log line (DH-3 / DH-4 mechanical enforcement).
    #[tracing_test::traced_test]
    #[tokio::test]
    async fn test_auth_get_no_access_token_in_logs() {
        let (server, client) = make_client().await;

        Mock::given(method("POST"))
            .and(path("/auth/get"))
            .respond_with(ResponseTemplate::new(200).set_body_json(auth_get_body(
                vec![],
                vec![],
                vec![],
            )))
            .mount(&server)
            .await;

        const SECRET_TOKEN: &str = "access-sandbox-test-token";
        client.auth_get(SECRET_TOKEN, &[]).await.unwrap();

        // tracing-test's `logs_contain` returns true when the buffer
        // contains the substring. We assert it does NOT.
        assert!(
            !logs_contain(SECRET_TOKEN),
            "access_token literal must never appear in any tracing log line (DH-3)",
        );
    }
}
