//! High-level Yapily API client wrapping the generated OpenAPI client.
//!
//! Provides a clean, purpose-built interface exposing only what
//! `BankDataProvider` needs — mirroring the ergonomics of the old
//! swissknife-banking-sdk (`YapilyClient::new`, `TransactionOptions`,
//! `TransactionList`).

use std::time::Duration;

use base64::Engine;
use bdp_misc::category;
use bdp_sync_adapter::http::{pin_upstream, upstream_client_builder};
use chrono::{DateTime, Utc};
use sha2::Digest;

pub(crate) mod api_client {
    // progenitor-generated OpenAPI client. Not ours to edit — the generator
    // emits it into OUT_DIR on every build — so the lint policy is waived at
    // the include site rather than fought in a file that is rewritten each
    // time.
    #![allow(clippy::unwrap_used, clippy::pedantic, clippy::all, unused_comparisons)]
    include!(concat!(env!("OUT_DIR"), "/codegen.rs"));
}

use api_client::types;

const DEFAULT_BASE_URL: &str = "https://api.yapily.com";
const DEFAULT_PAGE_LIMIT: i32 = 100;

/// Request timeout for Yapily calls, which wait on the bank for account and transaction pages.
const REQUEST_TIMEOUT: Duration = Duration::from_secs(90);

// ── Yapily client error type ─────────────────────────────────────────────────

/// Typed error for Yapily client operations that need to distinguish
/// between "not found" and other failures (e.g. for consent refresh).
#[derive(Debug, Clone, thiserror::Error)]
pub enum YapilyError {
    /// The requested resource was not found at Yapily (HTTP 404).
    #[error("{message}")]
    NotFound { message: String },
    /// The consent type does not support this operation (HTTP 400 heuristic).
    ///
    /// Returned when Yapily responds with 400 and the error body indicates
    /// the consent type does not support extension (e.g. EU PSD2 consents).
    /// The message uses a fixed template; raw error text is only logged.
    #[error("{message}")]
    ConsentTypeInvalid { message: String },
    /// Any other API or communication error.
    #[error("{message}")]
    Api {
        message: String,
        /// HTTP status code from the provider response, if available.
        http_status: Option<u16>,
    },
    /// The institution cannot serve transactions for the selected account
    /// (Yapily HTTP 400 with `error.source == "USER"`). Generic across
    /// providers: the user picked an account the bank won't serve, not a
    /// transient fault. The integration layer treats it as an empty,
    /// finished batch rather than failing the whole load.
    #[error("{message}")]
    UnsupportedAccount { message: String },
}

/// Extract the structured `error.source` discriminator from a generated
/// Yapily client error, if the error carries a deserialized response body.
///
/// Yapily error bodies expose a `source` field (`"USER"`, `"INSTITUTION"`,
/// `"YAPILY"`). A 400 with `source == "USER"` means the user selected an
/// account the bank cannot serve — see [`YapilyError::UnsupportedAccount`].
/// Returns `None` for errors without a parsed body (e.g. transport errors).
fn yapily_error_source(e: &api_client::Error<types::ApiResponseError>) -> Option<String> {
    match e {
        api_client::Error::ErrorResponse(rv) => {
            rv.error.as_ref().and_then(|err| err.source.clone())
        }
        _ => None,
    }
}

/// The identifiers of a Yapily error body that are safe to repeat: its `code`
/// and the `tracingId` Yapily support asks for.
trait ErrorIds {
    fn ids(&self) -> (Option<i32>, Option<&str>);
}

impl ErrorIds for types::ApiResponseError {
    fn ids(&self) -> (Option<i32>, Option<&str>) {
        self.error
            .as_ref()
            .map_or((None, None), |e| (e.code, e.tracing_id.as_deref()))
    }
}

impl ErrorIds for types::ApiErrorResponse {
    fn ids(&self) -> (Option<i32>, Option<&str>) {
        self.error.as_ref().map_or((None, None), |e| {
            (Some(e.code), Some(e.tracing_id.as_str()))
        })
    }
}

impl ErrorIds for types::ApiErrorResponseV2 {
    fn ids(&self) -> (Option<i32>, Option<&str>) {
        self.error.as_ref().map_or((None, None), |e| {
            (Some(e.code), Some(e.tracing_id.as_str()))
        })
    }
}

/// A generated-client error as its class, HTTP status and Yapily's `code` and
/// `tracingId`; the body, headers and message text never reach logs or callers.
fn describe_api_error<E: ErrorIds>(operation: &str, e: &api_client::Error<E>) -> String {
    use api_client::Error;
    let class = match e {
        Error::InvalidRequest(_) => "invalid request",
        Error::CommunicationError(_) => "communication error",
        Error::InvalidUpgrade(_) => "invalid upgrade response",
        Error::ErrorResponse(_) => "error response",
        Error::ResponseBodyError(_) => "unreadable response body",
        Error::InvalidResponsePayload(..) => "response payload does not match the API schema",
        Error::UnexpectedResponse(_) => "unexpected response",
        Error::Custom(_) => "client error",
    };
    let status = e.status().map(|s| s.as_u16());
    let (code, tracing_id) = match e {
        Error::ErrorResponse(rv) => rv.ids(),
        _ => (None, None),
    };
    match e {
        // serde's Display quotes the offending value; its position does not.
        Error::InvalidResponsePayload(_, serde_error) => tracing::debug!(
            operation,
            class,
            line = serde_error.line(),
            column = serde_error.column(),
            category = ?serde_error.classify(),
            "Yapily client error"
        ),
        Error::CommunicationError(err)
        | Error::InvalidUpgrade(err)
        | Error::ResponseBodyError(err) => {
            tracing::debug!(
                operation,
                class,
                status,
                timeout = err.is_timeout(),
                connect = err.is_connect(),
                "Yapily client error"
            );
        }
        _ => tracing::debug!(
            operation,
            class,
            status,
            code,
            tracing_id,
            "Yapily client error"
        ),
    }

    let mut description = class.to_string();
    let details: Vec<String> = [
        status.map(|s| format!("HTTP {s}")),
        code.map(|c| format!("code {c}")),
        tracing_id.map(|t| format!("tracingId {t}")),
    ]
    .into_iter()
    .flatten()
    .collect();
    if !details.is_empty() {
        description.push_str(&format!(" ({})", details.join(", ")));
    }
    description
}

/// Whether a 400 from the extension endpoint says the consent's type cannot be
/// extended (EU PSD2 consents), read from the issues of Yapily's error body.
fn consent_type_invalid(e: &api_client::Error<types::ApiErrorResponse>) -> bool {
    let api_client::Error::ErrorResponse(rv) = e else {
        return false;
    };
    rv.error
        .iter()
        .flat_map(|details| &details.issues)
        .any(|issue| {
            [issue.message.as_deref(), Some(issue.type_.as_str())]
                .into_iter()
                .flatten()
                .any(|text| text.to_lowercase().contains("consent type"))
        })
}

// ── Consent-related types ────────────────────────────────────────────────────

/// Result of creating or retrieving a Yapily user via POST /users.
#[derive(Debug, Clone)]
pub struct YapilyUser {
    /// Yapily-assigned UUID for the user.
    pub uuid: uuid::Uuid,
    /// The application user ID (= installation_id).
    pub application_user_id: String,
}

/// Result of creating an account authorization request (direct flow).
#[derive(Debug, Clone)]
pub struct AuthorizationResult {
    /// Yapily consent UUID.
    pub consent_id: uuid::Uuid,
    /// URL the user should be redirected to for bank authentication.
    pub authorization_url: String,
    /// OAuth state parameter for correlation.
    pub state: Option<String>,
}

/// Result of creating a hosted consent request.
#[derive(Debug, Clone)]
pub struct HostedConsentResult {
    /// Yapily-assigned consent request ID.
    pub consent_request_id: uuid::Uuid,
    /// Yapily user UUID (created or resolved by the hosted flow).
    pub user_id: uuid::Uuid,
    /// URL of the Yapily-hosted consent UI page.
    pub hosted_url: String,
    /// When the authorization expires.
    pub authorisation_expires_at: Option<DateTime<Utc>>,
}

/// Result of polling a hosted consent request via
/// `GET /hosted/consent-requests/{consentRequestId}`.
///
/// This is the correct way to check status for hosted-pages consents
/// (as opposed to `GET /consents/{consentId}` which is for direct-flow
/// consents).
#[derive(Debug, Clone)]
pub struct HostedConsentRequestStatus {
    /// Consent request ID (same as what was returned from
    /// `create_hosted_consent_request`).
    pub consent_request_id: uuid::Uuid,
    /// Our reference to the Yapily user (the installation id).
    pub application_user_id: Option<String>,
    /// The real Yapily consent ID — available once user has authorized.
    pub consent_id: Option<uuid::Uuid>,
    /// Consent access token — available once user has authorized.
    pub consent_token: Option<String>,
    /// Status string: AWAITING_AUTHORIZATION, AUTHORIZED, REJECTED, etc.
    pub status: Option<String>,
    /// The latest consent phase name (by `phaseCreatedAt`), if any phases are present.
    pub latest_phase: Option<String>,
}

/// Options for listing transactions from the Yapily API.
#[derive(Debug, Clone, Default)]
pub struct TransactionOptions {
    /// Start of the date range (inclusive).
    pub from: Option<DateTime<Utc>>,
    /// End of the date range (inclusive).
    pub before: Option<DateTime<Utc>>,
    /// Maximum number of records to return per page (1..=1000).
    pub limit: Option<i32>,
    /// Number of records to skip (offset-based pagination).
    pub offset: Option<i32>,
}

/// Transaction status as reported by the Yapily API.
#[derive(Debug, Clone, PartialEq, Eq)]
#[repr(u8)]
pub enum TransactionStatus {
    Booked,
    Pending,
}

#[derive(Debug, Clone, PartialEq, Eq)]
#[repr(u8)]
pub enum TransactionDirection {
    Debit,  // Deduction from the account balance.
    Credit, // Credit to the account balance
}

#[derive(Debug, Clone)]
pub struct SpendingReference {
    pub merchant_reference: String, // used for tracking spending/refund reference
}

/// A simplified transaction containing only the fields needed
/// by the bank data provider domain model.
#[derive(Debug, Clone)]
pub struct Transaction {
    pub id: String,
    pub amount: f64,
    pub currency: String,
    pub status: TransactionStatus,
    pub direction: TransactionDirection,
    pub spending_reference: Option<SpendingReference>,
    /// Initiation date — the API `date` field, falling back to `value_date_time`.
    pub date: Option<DateTime<Utc>>,
    /// Settlement date — the API `booking_date_time` field.
    pub booking_date_time: Option<DateTime<Utc>>,
    /// Transaction description / payee name.
    pub description: String,
    /// Whether this transaction may still change (status, amount, etc.).
    ///
    /// Derived from the Yapily `transactionMutability` field:
    /// - PENDING → always mutable
    /// - BOOKED + `Immutable` → immutable
    /// - BOOKED + `Mutable` or unspecified → mutable (conservative)
    ///
    /// Note: the integration layer may override this value based on
    /// the configured [`MutabilityStrategy`](crate::config::MutabilityStrategy).
    pub is_mutable: bool,

    /// The raw `transactionMutability` string from the Yapily API response.
    ///
    /// Preserved for diagnostic logging. Typical values: `"Mutable"`,
    /// `"Immutable"`, or `None` (field absent from the API response).
    pub raw_transaction_mutability: Option<String>,

    pub inner: types::Transaction,
}

/// Result of a `list_transactions` call, with pagination state
/// already resolved into a simple `has_more` flag.
#[derive(Debug, Clone)]
pub struct TransactionList {
    pub transactions: Vec<Transaction>,
    pub has_more: bool,
}

/// A simplified bank account returned by the Yapily API.
///
/// Contains only the fields needed by the domain model, decoupled
/// from the generated `types::Account`.
#[derive(Debug, Clone)]
pub struct YapilyAccount {
    /// Yapily-assigned account ID.
    pub id: String,
    /// User-assigned nickname for the account.
    pub nickname: Option<String>,
    /// Product name / description from the institution.
    pub description: Option<String>,
    /// Account identifications (IBAN, SORT_CODE, etc.).
    pub identifications: Vec<AccountIdentification>,
    /// Yapily `accountType` (e.g. CURRENT, SAVINGS, LOAN), when reported.
    /// Used to filter out account types that carry no transactions.
    pub account_type: Option<types::AccountType>,
}

/// An account identification (e.g. IBAN, SORT_CODE + account number).
#[derive(Debug, Clone)]
pub struct AccountIdentification {
    /// The identification type (e.g. "IBAN", "SORT_CODE").
    pub identification_type: String,
    /// The identification value.
    pub identification: String,
}

/// Result of getting consent details from Yapily via `GET /consents/{consentId}`.
#[derive(Debug, Clone)]
pub struct YapilyConsentDetails {
    /// Yapily-assigned consent UUID.
    pub consent_id: uuid::Uuid,
    /// Authorization status reported by Yapily.
    pub status: Option<types::AuthorisationStatus>,
    /// Consent access token (available when consent is authorized).
    pub consent_token: Option<String>,
    /// When the consent was authorized.
    pub authorized_at: Option<DateTime<Utc>>,
    /// When the consent expires.
    pub expires_at: Option<DateTime<Utc>>,
    /// Yapily institution ID.
    pub institution_id: Option<String>,
}

/// A Yapily institution (bank) available for open banking connectivity.
#[derive(Debug, Clone)]
pub struct YapilyInstitution {
    /// Yapily institution ID (e.g. `"hsbc-sandbox"`, `"modelo-sandbox"`).
    pub id: String,
    /// Short / friendly name (e.g. `"HSBC"`).
    pub name: Option<String>,
    /// Full legal name (e.g. `"HSBC Holdings plc"`).
    pub full_name: Option<String>,
    /// Country entries with ISO country codes and optional BIC codes.
    pub countries: Vec<InstitutionCountry>,
}

/// A country entry on a Yapily institution.
#[derive(Debug, Clone)]
pub struct InstitutionCountry {
    /// ISO 3166-1 alpha-2 country code (e.g. `"GB"`, `"IE"`).
    pub country_code: String,
    /// Display name (e.g. `"United Kingdom"`).
    pub display_name: Option<String>,
    /// BIC / SWIFT code for this institution in this country.
    pub bic: Option<String>,
}

/// A high-level client for the Yapily banking API.
///
/// Wraps the auto-generated `api_client::Client` and handles:
/// - HTTP Basic Auth credential encoding
/// - Mapping generated types to simplified local types
/// - Pagination metadata resolution
pub struct YapilyClient {
    inner: api_client::Client,
}

impl YapilyClient {
    /// Create a new client for the production Yapily API.
    ///
    /// HTTP Basic Auth is handled internally using the provided credentials.
    pub fn new(api_key: &str, api_secret: &str) -> Self {
        Self::new_with_base_url(DEFAULT_BASE_URL, api_key, api_secret)
    }

    /// Create a new client with a custom base URL.
    ///
    /// Useful for testing against a local mock server.
    pub fn new_with_base_url(base_url: &str, api_key: &str, api_secret: &str) -> Self {
        Self::new_pinned(base_url, api_key, api_secret, None).expect("failed to build HTTP client")
    }

    /// [`Self::new_with_base_url`] with the upstream CA pinned: when
    /// `upstream_ca_pem` is given the client trusts only the certificates
    /// in it (RFC-0016).
    pub fn new_pinned(
        base_url: &str,
        api_key: &str,
        api_secret: &str,
        upstream_ca_pem: Option<&[u8]>,
    ) -> Result<Self, reqwest::Error> {
        let credentials =
            base64::engine::general_purpose::STANDARD.encode(format!("{}:{}", api_key, api_secret));

        let mut default_headers = reqwest::header::HeaderMap::new();
        default_headers.insert(
            reqwest::header::AUTHORIZATION,
            reqwest::header::HeaderValue::from_str(&format!("Basic {}", credentials))
                .expect("invalid credentials for HTTP header"),
        );

        let mut builder = upstream_client_builder(REQUEST_TIMEOUT).default_headers(default_headers);
        if let Some(pem) = upstream_ca_pem {
            builder = pin_upstream(builder, pem)?;
        }
        let http_client = builder.build()?;

        let inner = api_client::Client::new_with_client(base_url, http_client);
        Ok(Self { inner })
    }

    /// List transactions for a given account under a consent token.
    ///
    /// Wraps the generated `get_transactions` endpoint, mapping the
    /// response into flat local types and resolving pagination internally.
    pub async fn list_transactions<T, Id>(
        &self,
        consent_access_token: T,
        account_id: Id,
        options: &TransactionOptions,
    ) -> Result<TransactionList, YapilyError>
    where
        T: AsRef<str>,
        Id: AsRef<str> + std::fmt::Debug,
    {
        let from_str = options
            .from
            .map(|d| d.format("%Y-%m-%dT%H:%M:%S%.3fZ").to_string());
        let before_str = options
            .before
            .map(|d| d.format("%Y-%m-%dT%H:%M:%S%.3fZ").to_string());
        let limit = options.limit.or(Some(DEFAULT_PAGE_LIMIT));

        let response = self
            .inner
            .get_transactions(
                account_id.as_ref(),
                before_str.as_deref(),
                None, // cursor (Yapily-level, not used)
                from_str.as_deref(),
                limit,
                options.offset,
                Some(types::GetTransactionsSort::Date), // sort
                consent_access_token.as_ref(),
                None, // psu_corporate_id
                None, // psu_id
                None, // psu_ip_address
                None, // sub_application
            )
            .await
            .map_err(|e| {
                if e.status() == Some(reqwest::StatusCode::NOT_FOUND) {
                    return YapilyError::NotFound {
                        message: format!(
                            "Transactions not found for account {}",
                            account_id.as_ref()
                        ),
                    };
                }
                // A 400 sourced to the user means the institution cannot serve
                // transactions for the selected account.
                if e.status() == Some(reqwest::StatusCode::BAD_REQUEST)
                    && yapily_error_source(&e).as_deref() == Some("USER")
                {
                    return YapilyError::UnsupportedAccount {
                        message: format!(
                            "Yapily cannot serve transactions for account {}: {}",
                            account_id.as_ref(),
                            describe_api_error("list transactions", &e)
                        ),
                    };
                }
                YapilyError::Api {
                    message: format!(
                        "Yapily list transactions error: {}",
                        describe_api_error("list transactions", &e)
                    ),
                    http_status: e.status().map(|s| s.as_u16()),
                }
            })?;

        let api_response = response.as_ref();
        // Page sizes are small by construction; saturate rather than wrap so a
        // nonsense value cannot read as a tiny page.
        let returned_count = u32::try_from(api_response.data.len()).unwrap_or(u32::MAX);
        let effective_limit =
            u32::try_from(limit.unwrap_or(DEFAULT_PAGE_LIMIT)).unwrap_or(u32::MAX);

        let has_more = has_more_pages(api_response, returned_count, effective_limit);

        let transactions = api_response.data.iter().map(map_transaction).collect();

        Ok(TransactionList {
            transactions,
            has_more,
        })
    }

    /// Creates or retrieves a Yapily user.
    ///
    /// Calls `POST /users` with `applicationUserId = installation_id`.
    /// Yapily will create a new user or return 409 if one already exists
    /// with the same `applicationUserId`.
    pub async fn create_or_get_user(
        &self,
        installation_id: &str,
    ) -> Result<YapilyUser, YapilyError> {
        let body = types::NewApplicationUser {
            application_user_id: Some(installation_id.to_string()),
            ..Default::default()
        };

        let response = self.inner.add_user(&body).await.map_err(|e| {
            if e.status() == Some(reqwest::StatusCode::NOT_FOUND) {
                return YapilyError::NotFound {
                    message: format!("Yapily user not found for installation {installation_id}"),
                };
            }
            YapilyError::Api {
                message: format!(
                    "Yapily create user error: {}",
                    describe_api_error("create user", &e)
                ),
                http_status: e.status().map(|s| s.as_u16()),
            }
        })?;

        let user = response.into_inner();
        let uuid = user.uuid.ok_or_else(|| YapilyError::Api {
            message: "Yapily user response missing uuid".into(),
            http_status: None,
        })?;
        let application_user_id = user
            .application_user_id
            .unwrap_or_else(|| installation_id.to_string());

        Ok(YapilyUser {
            uuid,
            application_user_id,
        })
    }

    /// Creates an account authorization request with Yapily.
    ///
    /// Calls `POST /account-auth-requests` to initiate the consent flow.
    /// Returns the Yapily consent UUID, authorization URL for user redirect,
    /// and the optional OAuth state parameter.
    pub async fn create_account_auth_request(
        &self,
        user_uuid: &uuid::Uuid,
        institution_id: &str,
        callback_url: &str,
    ) -> Result<AuthorizationResult, YapilyError> {
        let body = types::AccountAuthorisationRequest {
            user_uuid: Some(*user_uuid),
            institution_id: institution_id.to_string(),
            callback: Some(callback_url.to_string()),
            account_request: None,
            application_user_id: None,
            forward_parameters: Vec::new(),
            one_time_token: None,
            redirect: None,
        };

        let response = self
            .inner
            .initiate_account_request(
                None, // psu_corporate_id
                None, // psu_id
                None, // psu_ip_address
                None, // sub_application
                &body,
            )
            .await
            .map_err(|e| {
                if e.status() == Some(reqwest::StatusCode::NOT_FOUND) {
                    return YapilyError::NotFound {
                        message: format!(
                            "Account auth request failed: institution {institution_id} not found"
                        ),
                    };
                }
                YapilyError::Api {
                    message: format!(
                        "Yapily account auth request error: {}",
                        describe_api_error("account auth request", &e)
                    ),
                    http_status: e.status().map(|s| s.as_u16()),
                }
            })?;

        let data = response.into_inner().data.ok_or_else(|| YapilyError::Api {
            message: "Yapily auth response missing data".into(),
            http_status: None,
        })?;

        let consent_id = data.id.ok_or_else(|| YapilyError::Api {
            message: "Yapily auth response missing consent id".into(),
            http_status: None,
        })?;

        let authorization_url = data.authorisation_url.ok_or_else(|| YapilyError::Api {
            message: "Yapily auth response missing authorisation_url".into(),
            http_status: None,
        })?;

        Ok(AuthorizationResult {
            consent_id,
            authorization_url,
            state: data.state,
        })
    }

    /// Creates a hosted consent request with Yapily.
    ///
    /// Calls `POST /hosted/consent-requests` to initiate the consent flow
    /// via Yapily's hosted UI. Unlike the direct flow, the user is
    /// redirected to a Yapily-hosted page where they select their bank
    /// (if not pre-specified) and complete authorization.
    ///
    /// Yapily handles user creation/resolution internally via
    /// `applicationUserId`.
    pub async fn create_hosted_consent_request(
        &self,
        installation_id: &str,
        institution_id: &str,
        institution_country_code: &str,
        callback_url: &str,
    ) -> Result<HostedConsentResult, YapilyError> {
        let body = types::CreateHostedConsentRequest {
            application_user_id: Some(installation_id.to_string()),
            institution_identifiers: types::InstitutionIdentifiers {
                institution_id: Some(institution_id.to_string()),
                institution_country_code: institution_country_code.to_string(),
            },
            redirect_url: callback_url.to_string(),
            account_request: None,
            one_time_token: None,
            user_id: None,
            user_settings: None,
        };

        let response = self
            .inner
            .create_hosted_consent_request(
                None, // sub_application
                &body,
            )
            .await
            .map_err(|e| {
                if e.status() == Some(reqwest::StatusCode::NOT_FOUND) {
                    return YapilyError::NotFound {
                        message: format!(
                            "Hosted consent request failed: institution {institution_id} not found"
                        ),
                    };
                }
                YapilyError::Api {
                    message: format!(
                        "Yapily hosted consent request error: {}",
                        describe_api_error("hosted consent request", &e)
                    ),
                    http_status: e.status().map(|s| s.as_u16()),
                }
            })?;

        let data = response.into_inner().data.ok_or_else(|| YapilyError::Api {
            message: "Yapily hosted consent response missing data".into(),
            http_status: None,
        })?;

        let consent_request_id = data.consent_request_id.ok_or_else(|| YapilyError::Api {
            message: "Yapily hosted consent response missing consent_request_id".into(),
            http_status: None,
        })?;

        let user_id = data.user_id.ok_or_else(|| YapilyError::Api {
            message: "Yapily hosted consent response missing user_id".into(),
            http_status: None,
        })?;

        let hosted_url = data.hosted_url.ok_or_else(|| YapilyError::Api {
            message: "Yapily hosted consent response missing hosted_url".into(),
            http_status: None,
        })?;

        Ok(HostedConsentResult {
            consent_request_id,
            user_id,
            hosted_url,
            authorisation_expires_at: data.authorisation_expires_at,
        })
    }

    /// Polls a hosted consent request to check if the user has completed
    /// authorization.
    ///
    /// Calls `GET /hosted/consent-requests/{consentRequestId}`.
    ///
    /// The response contains `consent_token` and `consent_id` once the
    /// user has completed the hosted-pages flow. Before that, those
    /// fields are `None` and status is `AWAITING_AUTHORIZATION`.
    pub async fn get_hosted_consent_request(
        &self,
        consent_request_id: &str,
    ) -> Result<HostedConsentRequestStatus, YapilyError> {
        let response = self
            .inner
            .get_hosted_consent_request(consent_request_id, None)
            .await
            .map_err(|e| {
                if e.status() == Some(reqwest::StatusCode::NOT_FOUND) {
                    return YapilyError::NotFound {
                        message: format!(
                            "Hosted consent request {consent_request_id} not found at Yapily"
                        ),
                    };
                }
                YapilyError::Api {
                    message: format!(
                        "Yapily get hosted consent request error: {}",
                        describe_api_error("get hosted consent request", &e)
                    ),
                    http_status: e.status().map(|s| s.as_u16()),
                }
            })?;

        let data = response.into_inner().data.ok_or_else(|| YapilyError::Api {
            message: "Yapily hosted consent request response missing data".into(),
            http_status: None,
        })?;

        let latest_phase = data
            .phases
            .iter()
            .max_by_key(|p| p.phase_created_at)
            .and_then(|p| p.phase_name.clone());

        Ok(HostedConsentRequestStatus {
            consent_request_id: data
                .consent_request_id
                .unwrap_or_else(|| consent_request_id.parse().unwrap_or_default()),
            application_user_id: data.application_user_id,
            consent_id: data.consent_id,
            consent_token: data.consent_token,
            status: data.status,
            latest_phase,
        })
    }

    /// List all institutions available in the Yapily application.
    ///
    /// Wraps the generated `get_institutions` endpoint. Returns the raw
    /// institution data including id, name, full name, and countries.
    pub async fn list_institutions(&self) -> Result<Vec<YapilyInstitution>, YapilyError> {
        let response = self.inner.get_institutions().await.map_err(|e| {
            if e.status() == Some(reqwest::StatusCode::NOT_FOUND) {
                return YapilyError::NotFound {
                    message: "Institutions endpoint not found".into(),
                };
            }
            YapilyError::Api {
                message: format!(
                    "Yapily list institutions error: {}",
                    describe_api_error("list institutions", &e)
                ),
                http_status: e.status().map(|s| s.as_u16()),
            }
        })?;

        let institutions = response
            .into_inner()
            .data
            .into_iter()
            .map(|i| YapilyInstitution {
                id: i.id.unwrap_or_default(),
                name: i.name,
                full_name: i.full_name,
                countries: i
                    .countries
                    .unwrap_or_default()
                    .into_iter()
                    .map(|c| InstitutionCountry {
                        country_code: c.country_code2.unwrap_or_default(),
                        display_name: c.display_name,
                        bic: c.bic,
                    })
                    .collect(),
            })
            .collect();

        Ok(institutions)
    }

    /// List bank accounts accessible under a consent token.
    ///
    /// Wraps the generated `get_accounts` endpoint, mapping the
    /// response into simplified local types.
    pub async fn list_accounts(
        &self,
        consent_token: &str,
    ) -> Result<Vec<YapilyAccount>, YapilyError> {
        let response = self
            .inner
            .get_accounts(
                consent_token,
                None, // psu_corporate_id
                None, // psu_id
                None, // psu_ip_address
                None, // sub_application
            )
            .await
            .map_err(|e| {
                if e.status() == Some(reqwest::StatusCode::NOT_FOUND) {
                    return YapilyError::NotFound {
                        message: "Accounts not found for the given consent".into(),
                    };
                }
                YapilyError::Api {
                    message: format!(
                        "Yapily list accounts error: {}",
                        describe_api_error("list accounts", &e)
                    ),
                    http_status: e.status().map(|s| s.as_u16()),
                }
            })?;

        let accounts = response
            .into_inner()
            .data
            .into_iter()
            .map(|a| map_account(&a))
            .collect();

        Ok(accounts)
    }

    /// Get a single bank account by ID.
    ///
    /// Wraps the generated `get_account` endpoint, mapping the
    /// response into the simplified local type.
    pub async fn get_account(
        &self,
        account_id: &str,
        consent_token: &str,
    ) -> Result<YapilyAccount, YapilyError> {
        let response = self
            .inner
            .get_account(
                account_id,
                consent_token,
                None, // psu_corporate_id
                None, // psu_id
                None, // psu_ip_address
                None, // sub_application
            )
            .await
            .map_err(|e| {
                if e.status() == Some(reqwest::StatusCode::NOT_FOUND) {
                    return YapilyError::NotFound {
                        message: format!("Account {account_id} not found"),
                    };
                }
                YapilyError::Api {
                    message: format!(
                        "Yapily get account error: {}",
                        describe_api_error("get account", &e)
                    ),
                    http_status: e.status().map(|s| s.as_u16()),
                }
            })?;

        let account = response.into_inner().data.ok_or_else(|| YapilyError::Api {
            message: format!("Yapily get account response has no data for {account_id}"),
            http_status: None,
        })?;

        Ok(map_account(&account))
    }

    /// Deletes (revokes) a consent at Yapily.
    ///
    /// Calls `DELETE /consents/{consentId}`.
    ///
    /// Returns `Ok(())` on success.
    /// Returns `Err(YapilyError::NotFound)` when the consent ID is unknown.
    pub async fn delete_consent(&self, consent_id: &uuid::Uuid) -> Result<(), YapilyError> {
        self.inner
            .delete(consent_id, Some(true))
            .await
            .map_err(|e| {
                if e.status() == Some(reqwest::StatusCode::NOT_FOUND) {
                    return YapilyError::NotFound {
                        message: format!("Consent {consent_id} not found at Yapily"),
                    };
                }
                YapilyError::Api {
                    message: format!(
                        "Yapily delete consent error: {}",
                        describe_api_error("delete consent", &e)
                    ),
                    http_status: e.status().map(|s| s.as_u16()),
                }
            })?;

        Ok(())
    }

    /// Retrieves consent details from Yapily by consent ID.
    ///
    /// Calls `GET /consents/{consentId}`.
    ///
    /// Returns `Err(YapilyError::NotFound)` when the Yapily API returns
    /// HTTP 404 (consent not found at provider).
    pub async fn get_consent_by_id(
        &self,
        consent_id: &uuid::Uuid,
    ) -> Result<YapilyConsentDetails, YapilyError> {
        let response = self
            .inner
            .get_consent_by_id(consent_id)
            .await
            .map_err(|e| {
                // Check for 404 specifically — Yapily returns this when the
                // consent ID is unknown. The generated client treats 404 as
                // UnexpectedResponse because the OpenAPI spec only lists
                // 200 and 400 as responses for this endpoint.
                if e.status() == Some(reqwest::StatusCode::NOT_FOUND) {
                    return YapilyError::NotFound {
                        message: format!("Consent {consent_id} not found at Yapily"),
                    };
                }
                YapilyError::Api {
                    message: format!(
                        "Yapily get consent error: {}",
                        describe_api_error("get consent", &e)
                    ),
                    http_status: e.status().map(|s| s.as_u16()),
                }
            })?;

        let consent = response.into_inner().data.ok_or_else(|| YapilyError::Api {
            message: "Yapily consent response missing data".into(),
            http_status: None,
        })?;

        Ok(YapilyConsentDetails {
            consent_id: consent.id.unwrap_or(*consent_id),
            status: consent.status,
            consent_token: consent.consent_token,
            authorized_at: consent.authorized_at,
            expires_at: consent.expires_at.or(consent.reconfirm_by),
            institution_id: consent.institution_id,
        })
    }

    /// Extend a consent's reconfirmation deadline.
    ///
    /// Calls `POST /consents/{consentId}/extend` (beta, `x-beta: true`).
    ///
    /// # Errors
    ///
    /// - [`YapilyError::NotFound`] if the consent does not exist at Yapily (404).
    /// - [`YapilyError::ConsentTypeInvalid`] if Yapily rejects the request with 400
    ///   indicating the consent type does not support extension.
    /// - [`YapilyError::Api`] for all other failures.
    pub async fn extend_consent(
        &self,
        yapily_consent_id: &str,
        user_confirmed_at: DateTime<Utc>,
    ) -> Result<YapilyExtendResult, YapilyError> {
        let consent_uuid =
            uuid::Uuid::parse_str(yapily_consent_id).map_err(|e| YapilyError::Api {
                message: format!("Invalid yapily_consent_id UUID: {e}"),
                http_status: None,
            })?;

        let body = types::ExtendConsentRequest {
            last_confirmed_at: user_confirmed_at,
        };

        let response = self
            .inner
            .extend_consent(&consent_uuid, &body)
            .await
            .map_err(|e| {
                if e.status() == Some(reqwest::StatusCode::NOT_FOUND) {
                    return YapilyError::NotFound {
                        message: format!(
                            "Consent {yapily_consent_id} not found at Yapily"
                        ),
                    };
                }
                // Defense in depth: the primary guard is the orchestrator's
                // feature-flag check.
                if e.status() == Some(reqwest::StatusCode::BAD_REQUEST) && consent_type_invalid(&e) {
                    tracing::warn!(
                        yapily_consent_id,
                        error = %describe_api_error("extend consent", &e),
                        "Yapily rejected consent extension: consent type invalid"
                    );
                    return YapilyError::ConsentTypeInvalid {
                        message: format!(
                            "Consent {yapily_consent_id} is not eligible for extension (consent type invalid)"
                        ),
                    };
                }
                YapilyError::Api {
                    message: format!("Yapily extend consent error: {}", describe_api_error("extend consent", &e)),
                    http_status: e.status().map(|s| s.as_u16()),
                }
            })?;

        let data = response.into_inner().data.ok_or_else(|| YapilyError::Api {
            message: "Yapily extend consent response missing data".into(),
            http_status: None,
        })?;

        Ok(YapilyExtendResult {
            reconfirm_by: data.reconfirm_by,
            last_confirmed_at: data.last_confirmed_at,
        })
    }

    /// Re-authorise a consent at Yapily.
    ///
    /// Calls `PATCH /account-auth-requests` with the consent token via the
    /// generated `re_authorise_account` method.
    pub async fn reauthorize_consent(
        &self,
        consent_token: &str,
        _callback_url: &str,
    ) -> Result<ReauthorizeResult, YapilyError> {
        let response = self
            .inner
            .re_authorise_account(consent_token, None, None, None, None)
            .await
            .map_err(|e| {
                if e.status() == Some(reqwest::StatusCode::NOT_FOUND) {
                    return YapilyError::NotFound {
                        message: "Consent not found at Yapily for reauthorization".into(),
                    };
                }
                YapilyError::Api {
                    message: format!(
                        "Yapily reauthorize request failed: {}",
                        describe_api_error("reauthorize", &e)
                    ),
                    http_status: e.status().map(|s| s.as_u16()),
                }
            })?;

        let data = response.into_inner().data.ok_or_else(|| YapilyError::Api {
            message: "Yapily reauthorize response missing data".into(),
            http_status: None,
        })?;

        let authorization_url = data.authorisation_url.ok_or_else(|| YapilyError::Api {
            message: "Yapily reauthorize response missing authorisationUrl".into(),
            http_status: None,
        })?;

        Ok(ReauthorizeResult {
            authorization_url,
            expires_at: data.expires_at,
        })
    }
}

/// Result of re-authorising a consent via `PATCH /account-auth-requests`.
#[derive(Debug, Clone)]
pub struct ReauthorizeResult {
    /// URL the user should be redirected to for bank re-authentication.
    pub authorization_url: String,
    /// When the authorization URL expires, if provided.
    pub expires_at: Option<DateTime<Utc>>,
}

/// Result of extending a Yapily consent via `POST /consents/{consentId}/extend`.
///
/// This endpoint is beta (`x-beta: true`) and subject to change.
#[derive(Debug, Clone)]
pub struct YapilyExtendResult {
    /// Updated reconfirmation deadline from Yapily.
    pub reconfirm_by: Option<DateTime<Utc>>,
    /// The timestamp Yapily recorded as the last confirmed date.
    pub last_confirmed_at: Option<DateTime<Utc>>,
}

/// Map a generated API account to the simplified local type.
fn map_account(api_account: &types::Account) -> YapilyAccount {
    let identifications = api_account
        .account_identifications
        .as_ref()
        .map(|ids| {
            ids.iter()
                .map(|id| AccountIdentification {
                    identification_type: format!("{:?}", id.type_),
                    identification: id.identification.clone(),
                })
                .collect()
        })
        .unwrap_or_default();

    YapilyAccount {
        id: api_account.id.clone().unwrap_or_default(),
        nickname: api_account.nickname.clone(),
        description: api_account.description.clone(),
        identifications,
        account_type: api_account.account_type.clone(),
    }
}

/// Canonical Yapily code string for an `accountType` (e.g. `"CREDIT_CARD"`).
///
/// Uses the serde representation (SCREAMING_SNAKE), which matches both the
/// Yapily API and the configured denylist — unlike `Debug`, which is
/// PascalCase. Returns `None` if the enum cannot be represented as a string.
pub(crate) fn account_type_code(account_type: &types::AccountType) -> Option<String> {
    serde_json::to_value(account_type)
        .ok()
        .and_then(|v| v.as_str().map(str::to_owned))
}

#[cfg(test)]
impl YapilyClient {
    /// Test-only constructor that skips authentication.
    /// Used with wiremock where Basic Auth verification is not needed.
    pub(crate) fn new_without_auth(base_url: &str) -> Self {
        let inner = api_client::Client::new(base_url);
        Self { inner }
    }
}

/// Determine whether there are more pages of transactions to fetch.
///
/// Checks the Yapily pagination metadata first (`meta.pagination.totalCount`),
/// then falls back to a count-based heuristic (returned count >= limit).
fn has_more_pages(
    response: &types::ApiListResponseOfTransaction,
    returned_count: u32,
    page_limit: u32,
) -> bool {
    if let Some(ref meta) = response.meta {
        if let Some(ref pagination) = meta.pagination {
            if let Some(ref self_) = pagination.self_ {
                if let Some((total_count, offset)) = pagination.total_count.zip(self_.offset) {
                    return total_count > i64::from(returned_count) + i64::from(offset);
                }
            }
        }
    }

    // Fallback heuristic
    returned_count >= page_limit
}

/// Map a generated API transaction to the simplified local type.
fn map_transaction(api_tx: &types::Transaction) -> Transaction {
    let status = match api_tx.status {
        Some(types::TransactionStatusEnum::Booked) => TransactionStatus::Booked,
        Some(types::TransactionStatusEnum::Pending) | None => TransactionStatus::Pending,
    };

    // Derive mutability from Yapily's transactionMutability field:
    // - PENDING → always mutable
    // - BOOKED + explicit "Immutable" → immutable
    // - BOOKED + "Mutable" or unspecified → treat as mutable (conservative)
    let is_mutable = match api_tx.status {
        Some(types::TransactionStatusEnum::Pending) | None => true,
        Some(types::TransactionStatusEnum::Booked) => {
            api_tx.transaction_mutability.as_deref() != Some("Immutable")
        }
    };

    let direction = match api_tx.amount {
        Some(tx_amount) if tx_amount <= 0.0 => TransactionDirection::Debit,
        _ => TransactionDirection::Credit,
    };

    // Classification chain: MCC code → ISO 20022 domain code → merchant name heuristic
    let is_consumption_by_mcc = api_tx.merchant.as_ref().and_then(|m| {
        m.merchant_category_code
            .as_ref()
            .map(|code| category::is_consumption(code.as_str()))
    });

    let is_consumption_by_iso = api_tx
        .iso_bank_transaction_code
        .as_ref()
        .and_then(|iso| iso.domain_code.as_ref().map(|domain| domain.code == "PMNT"));

    let merchant_defined = is_consumption_by_mcc
        .or(is_consumption_by_iso)
        .unwrap_or_else(|| {
            // Fallback: if merchant name is present, assume consumption
            api_tx
                .merchant
                .as_ref()
                .is_some_and(|m| m.merchant_name.is_some())
        });

    let spending_reference = if merchant_defined {
        let mut digester = sha2::Sha256::new();
        let reference = match api_tx.merchant {
            Some(ref merchant) => {
                digester.update(
                    merchant
                        .merchant_name
                        .clone()
                        .unwrap_or("NO_MERCHANT".to_string()),
                );

                let reference = b58::encode(&digester.finalize());

                Some(reference)
            }
            None => None,
        };

        reference.map(|r| SpendingReference {
            merchant_reference: r,
        })
    } else {
        None
    };

    Transaction {
        id: api_tx.id.clone().unwrap_or_default(),
        amount: api_tx.amount.unwrap_or(0.0),
        currency: api_tx.currency.clone().unwrap_or_default(),
        status,
        direction,
        spending_reference,
        date: api_tx.date.or(api_tx.value_date_time),
        booking_date_time: api_tx.booking_date_time,
        description: api_tx.description.clone().unwrap_or_default(),
        is_mutable,
        raw_transaction_mutability: api_tx.transaction_mutability.clone(),

        inner: api_tx.clone(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use wiremock::matchers::{method, path};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    const CONSENT_ID: &str = "0f8fad5b-d9cb-469f-a165-70867728950e";

    async fn serve(route: &str, body: serde_json::Value) -> (MockServer, YapilyClient) {
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path(route))
            .respond_with(ResponseTemplate::new(200).set_body_json(body))
            .mount(&server)
            .await;
        let client = YapilyClient::new_without_auth(&server.uri());
        (server, client)
    }

    #[tokio::test]
    async fn an_unknown_consent_status_reports_no_response_content() {
        let (_server, client) = serve(
            &format!("/consents/{CONSENT_ID}"),
            serde_json::json!({
                "data": {
                    "id": CONSENT_ID,
                    "status": "AWAITING_SOMETHING_NEW",
                    "consentToken": "consent-token-SECRET"
                }
            }),
        )
        .await;

        let err = client
            .get_consent_by_id(&CONSENT_ID.parse().unwrap())
            .await
            .unwrap_err();

        assert_eq!(
            err.to_string(),
            "Yapily get consent error: response payload does not match the API schema"
        );
    }

    #[tokio::test]
    async fn a_malformed_transaction_page_reports_no_response_content() {
        let (_server, client) = serve(
            "/accounts/acc-1/transactions",
            serde_json::json!({
                "data": [{
                    "id": "tx-1",
                    "amount": "not-a-number",
                    "description": "SALARY ACME LTD"
                }]
            }),
        )
        .await;

        let err = client
            .list_transactions(
                "consent-token-SECRET",
                "acc-1",
                &TransactionOptions::default(),
            )
            .await
            .unwrap_err();

        assert_eq!(
            err.to_string(),
            "Yapily list transactions error: response payload does not match the API schema"
        );
    }

    async fn extend_answering(body: serde_json::Value) -> YapilyError {
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path(format!("/consents/{CONSENT_ID}/extend")))
            .respond_with(ResponseTemplate::new(400).set_body_json(body))
            .mount(&server)
            .await;
        YapilyClient::new_without_auth(&server.uri())
            .extend_consent(CONSENT_ID, Utc::now())
            .await
            .unwrap_err()
    }

    /// The tracing id is what Yapily support asks for; the raw exchange and
    /// the message text stay out.
    #[tokio::test]
    async fn an_error_response_reports_its_code_and_tracing_id_only() {
        let err = extend_answering(serde_json::json!({
            "error": {
                "code": 400,
                "status": "BAD_REQUEST",
                "tracingId": "t-1",
                "issues": [{ "code": "SECRET", "type": "SECRET", "message": "Bad SECRET request" }]
            }
        }))
        .await;

        assert_eq!(
            err.to_string(),
            "Yapily extend consent error: error response (HTTP 400, code 400, tracingId t-1)"
        );
    }

    #[tokio::test]
    async fn a_consent_type_refusal_is_read_from_the_structured_error() {
        let err = extend_answering(serde_json::json!({
            "error": {
                "code": 400,
                "status": "BAD_REQUEST",
                "tracingId": "t-1",
                "issues": [{ "code": "SECRET", "type": "VALIDATION", "message": "Consent type invalid" }]
            }
        }))
        .await;

        assert!(
            matches!(err, YapilyError::ConsentTypeInvalid { .. }),
            "{err:?}"
        );
        assert_eq!(
            err.to_string(),
            format!("Consent {CONSENT_ID} is not eligible for extension (consent type invalid)")
        );
    }

    /// Not the extension endpoint's error schema, so the whole body fails.
    #[tokio::test]
    async fn an_unparseable_error_body_reports_its_class_only() {
        let err = extend_answering(serde_json::json!({
            "error": { "message": "Consent type invalid", "code": 403, "tracingId": "t-1" },
            "raw": "SECRET"
        }))
        .await;

        assert_eq!(
            err.to_string(),
            "Yapily extend consent error: response payload does not match the API schema"
        );
    }

    #[tokio::test]
    async fn a_consent_with_an_unlisted_feature_still_parses() {
        let (_server, client) = serve(
            &format!("/consents/{CONSENT_ID}"),
            serde_json::json!({
                "data": {
                    "id": CONSENT_ID,
                    "status": "AUTHORIZED",
                    "featureScope": ["ACCOUNT_TRANSACTIONS", "SOME_FUTURE_FEATURE"]
                }
            }),
        )
        .await;

        let consent = client
            .get_consent_by_id(&CONSENT_ID.parse().unwrap())
            .await
            .unwrap();

        assert_eq!(consent.status, Some(types::AuthorisationStatus::Authorized));
    }

    #[tokio::test]
    async fn redirects_are_not_followed_with_the_credentials() {
        let server = MockServer::start().await;
        let elsewhere = MockServer::start().await;
        Mock::given(method("GET"))
            .respond_with(
                ResponseTemplate::new(302)
                    .insert_header("Location", format!("{}/elsewhere", elsewhere.uri())),
            )
            .expect(1)
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .respond_with(ResponseTemplate::new(200))
            .expect(0)
            .mount(&elsewhere)
            .await;

        let client = YapilyClient::new_pinned(&server.uri(), "key", "secret", None).unwrap();
        let err = client
            .get_hosted_consent_request("req-1")
            .await
            .unwrap_err();

        assert!(
            matches!(
                err,
                YapilyError::Api {
                    http_status: Some(302),
                    ..
                }
            ),
            "{err}"
        );
    }
}
