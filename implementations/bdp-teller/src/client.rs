//! Thin, typed wrapper around the Teller REST API.
//!
//! Teller publishes no OpenAPI spec, so this client is hand-written. It owns
//! HTTP concerns only — authentication, mTLS, query construction, retries, and
//! error mapping — and returns provider-native types (no domain types).
//!
//! TLS uses rustls (the `rustls` feature of reqwest), which supports attaching
//! a client certificate via `reqwest::Identity::from_pem`.
//!
//! Authentication is HTTP Basic with the enrollment access token as the
//! username and an empty password. Development and production additionally
//! require a client certificate (mTLS); the certificate is attached once when
//! the client is built. See <https://teller.io/docs/api/authentication>.

use std::time::Duration;

use bdp_sync_adapter::http::{
    pin_upstream, upstream_client_builder, with_retry, Attempt, RetryPolicy,
};
use percent_encoding::{utf8_percent_encode, AsciiSet, NON_ALPHANUMERIC};
use reqwest::StatusCode;
use serde::Deserialize;

/// Production base URL. Overridable only under the `devmode` feature / tests.
pub const DEFAULT_BASE_URL: &str = "https://api.teller.io";

/// Escaped in an account id path segment: everything but `-`, `_` and `~`.
const PATH_SEGMENT: &AsciiSet = &NON_ALPHANUMERIC.remove(b'-').remove(b'_').remove(b'~');
/// Request timeout for Teller calls, which wait on the bank for transaction pages.
const REQUEST_TIMEOUT: Duration = Duration::from_secs(90);

/// Exponential backoff for HTTP 429 responses.
const RETRY_POLICY: RetryPolicy = RetryPolicy {
    max_retries: 3,
    initial_backoff: Duration::from_secs(1),
    max_backoff: Duration::from_secs(8),
};

// ── Provider-native response types ──────────────────────────────────────────

/// Institution sub-object embedded in account responses.
#[derive(Debug, Clone, Deserialize)]
pub struct TellerInstitution {
    pub id: String,
    pub name: String,
}

/// An account as returned by `GET /accounts`.
#[derive(Debug, Clone, Deserialize)]
pub struct TellerAccount {
    pub id: String,
    pub enrollment_id: String,
    pub name: String,
    /// `"depository"` or `"credit"`.
    #[serde(rename = "type")]
    pub account_type: String,
    pub subtype: Option<String>,
    /// ISO 4217 currency code (e.g. `"USD"`).
    pub currency: String,
    pub last_four: Option<String>,
    pub status: Option<String>,
    pub institution: TellerInstitution,
}

/// ACH/wire routing numbers from `GET /accounts/:id/details`.
#[derive(Debug, Clone, Deserialize)]
pub struct TellerRoutingNumbers {
    /// 9-digit ABA routing number used as the US bank identifier.
    pub ach: Option<String>,
    pub wire: Option<String>,
}

/// Account details from `GET /accounts/:id/details`.
#[derive(Debug, Clone, Deserialize)]
pub struct TellerAccountDetails {
    pub account_id: String,
    pub routing_numbers: TellerRoutingNumbers,
}

/// Counterparty sub-object on a transaction.
#[derive(Debug, Clone, Deserialize)]
pub struct TellerCounterparty {
    pub name: Option<String>,
    #[serde(rename = "type")]
    pub counterparty_type: Option<String>,
}

/// Transaction `details` sub-object.
#[derive(Debug, Clone, Deserialize)]
pub struct TellerTransactionDetails {
    pub processing_status: Option<String>,
    pub category: Option<String>,
    pub counterparty: Option<TellerCounterparty>,
}

/// A transaction as returned by `GET /accounts/:id/transactions`.
#[derive(Debug, Clone, Deserialize)]
pub struct TellerTransaction {
    pub id: String,
    pub account_id: String,
    /// Signed decimal string, e.g. `"-12.34"`. Teller renders outflows as
    /// negative on depository accounts.
    pub amount: String,
    /// ISO 8601 date `YYYY-MM-DD`.
    pub date: String,
    pub description: String,
    /// `"posted"` or `"pending"`.
    pub status: String,
    #[serde(rename = "type")]
    pub transaction_type: Option<String>,
    pub running_balance: Option<String>,
    pub details: Option<TellerTransactionDetails>,
}

/// Query parameters for `GET /accounts/:id/transactions`.
#[derive(Debug, Default, Clone)]
pub struct TransactionQuery {
    /// Max transactions to return.
    pub count: Option<u32>,
    /// Cursor: return transactions older than this transaction id.
    pub from_id: Option<String>,
}

/// An institution from `GET /institutions` (no auth; mTLS-gated outside sandbox).
/// Useful for building the `institution_mapping` config.
#[derive(Debug, Clone, Deserialize)]
pub struct TellerInstitutionInfo {
    pub id: String,
    pub name: String,
    #[serde(default)]
    pub products: Vec<String>,
}

// ── Errors ──────────────────────────────────────────────────────────────────

/// Errors from Teller API interactions.
#[derive(Debug, thiserror::Error)]
pub enum TellerError {
    /// Teller returned a structured error response.
    #[error("Teller API error (HTTP {http_status}): {code} - {message}")]
    Api {
        http_status: u16,
        code: String,
        message: String,
    },

    /// HTTP transport error (network, TLS, timeout).
    #[error("HTTP transport error: {0}")]
    Transport(#[from] reqwest::Error),

    /// Failed to deserialize a Teller response body.
    #[error("Response deserialization error: {0}")]
    Deserialization(String),

    /// Rate limited by Teller (HTTP 429) after exhausting retries.
    #[error("Rate limited by Teller API")]
    RateLimited,

    /// An account id that cannot name a single path segment.
    #[error("Invalid Teller account id: {0:?}")]
    InvalidAccountId(String),
}

impl TellerError {
    /// True when Teller reports the enrollment is no longer usable and the
    /// user must re-authenticate. Teller signals this as HTTP 404 with an
    /// `enrollment.disconnected.*` error code.
    /// See <https://teller.io/docs/api/errors>.
    pub fn is_enrollment_disconnected(&self) -> bool {
        matches!(self, TellerError::Api { code, .. } if code.starts_with("enrollment.disconnected"))
    }
}

/// Teller's error envelope: `{ "error": { "code": "...", "message": "..." } }`.
#[derive(Debug, Deserialize)]
struct ErrorEnvelope {
    error: ErrorBody,
}

#[derive(Debug, Deserialize)]
struct ErrorBody {
    code: String,
    message: String,
}

// ── Client ──────────────────────────────────────────────────────────────────

/// HTTP client for the Teller API.
pub struct TellerClient {
    http: reqwest::Client,
    base_url: String,
}

impl TellerClient {
    /// Build a client for the given base URL.
    ///
    /// `client_cert_pem` is the concatenation of the Teller application
    /// certificate and its private key in PEM form, used for mTLS. Pass `None`
    /// in the sandbox, where a client certificate is optional.
    pub fn new(base_url: &str, client_cert_pem: Option<&[u8]>) -> anyhow::Result<Self> {
        Self::new_pinned(base_url, client_cert_pem, None)
    }

    /// [`Self::new`] with the upstream CA pinned: when `upstream_ca_pem`
    /// is given the client trusts only the certificates in it (RFC-0016).
    pub fn new_pinned(
        base_url: &str,
        client_cert_pem: Option<&[u8]>,
        upstream_ca_pem: Option<&[u8]>,
    ) -> anyhow::Result<Self> {
        let mut builder = upstream_client_builder(REQUEST_TIMEOUT).use_rustls_tls();
        if let Some(pem) = upstream_ca_pem {
            builder = pin_upstream(builder, pem)
                .map_err(|e| anyhow::anyhow!("invalid Teller upstream CA bundle: {e}"))?;
        }
        if let Some(pem) = client_cert_pem {
            let identity = reqwest::Identity::from_pem(pem)
                .map_err(|e| anyhow::anyhow!("invalid Teller client certificate PEM: {e}"))?;
            builder = builder.identity(identity);
        }
        let http = builder
            .build()
            .map_err(|e| anyhow::anyhow!("failed to build Teller HTTP client: {e}"))?;

        Ok(Self {
            http,
            base_url: base_url.trim_end_matches('/').to_string(),
        })
    }

    /// Test/sandbox constructor without a client certificate.
    pub fn new_without_cert(base_url: &str) -> Self {
        Self {
            http: upstream_client_builder(REQUEST_TIMEOUT)
                .build()
                .expect("failed to build HTTP client"),
            base_url: base_url.trim_end_matches('/').to_string(),
        }
    }

    /// `{base_url}/accounts/{account_id}/{resource}`, with `account_id` escaped
    /// so it stays a single path segment.
    fn account_url(&self, account_id: &str, resource: &str) -> Result<String, TellerError> {
        // URL parsing resolves dot segments, escaped or not.
        if matches!(account_id, "" | "." | "..") {
            return Err(TellerError::InvalidAccountId(account_id.to_string()));
        }
        Ok(format!(
            "{}/accounts/{}/{resource}",
            self.base_url,
            utf8_percent_encode(account_id, PATH_SEGMENT)
        ))
    }

    /// `GET /accounts` — all accounts under the enrollment access token.
    pub async fn list_accounts(
        &self,
        access_token: &str,
    ) -> Result<Vec<TellerAccount>, TellerError> {
        let url = format!("{}/accounts", self.base_url);
        let resp = self
            .send_with_retry("list_accounts", || {
                self.http.get(&url).basic_auth(access_token, Some(""))
            })
            .await?;
        deserialize(resp).await
    }

    /// `GET /accounts/:id/details` — account & routing numbers.
    pub async fn get_account_details(
        &self,
        access_token: &str,
        account_id: &str,
    ) -> Result<TellerAccountDetails, TellerError> {
        let url = self.account_url(account_id, "details")?;
        let resp = self
            .send_with_retry("get_account_details", || {
                self.http.get(&url).basic_auth(access_token, Some(""))
            })
            .await?;
        deserialize(resp).await
    }

    /// `GET /accounts/:id/transactions` — one page, newest first.
    pub async fn list_transactions(
        &self,
        access_token: &str,
        account_id: &str,
        query: &TransactionQuery,
    ) -> Result<Vec<TellerTransaction>, TellerError> {
        let url = self.account_url(account_id, "transactions")?;

        // Collect query params once; reused on each retry attempt.
        let mut params: Vec<(&str, String)> = Vec::new();
        if let Some(count) = query.count {
            params.push(("count", count.to_string()));
        }
        if let Some(ref from_id) = query.from_id {
            params.push(("from_id", from_id.clone()));
        }

        let resp = self
            .send_with_retry("list_transactions", || {
                self.http
                    .get(&url)
                    .basic_auth(access_token, Some(""))
                    .query(&params)
            })
            .await?;
        deserialize(resp).await
    }

    /// `DELETE /accounts` — revoke the application's access to the entire
    /// enrollment.
    pub async fn delete_enrollment(&self, access_token: &str) -> Result<(), TellerError> {
        let url = format!("{}/accounts", self.base_url);
        let resp = self
            .send_with_retry("delete_enrollment", || {
                self.http.delete(&url).basic_auth(access_token, Some(""))
            })
            .await?;
        // Drain the (empty) success body so the connection can be reused.
        let _ = resp.bytes().await;
        Ok(())
    }

    /// `GET /institutions` — the list of supported institutions.
    ///
    /// Requires no access token (only mTLS outside sandbox), so it doubles as a
    /// connectivity/credential smoke check.
    pub async fn list_institutions(&self) -> Result<Vec<TellerInstitutionInfo>, TellerError> {
        let url = format!("{}/institutions", self.base_url);
        let resp = self
            .send_with_retry("list_institutions", || self.http.get(&url))
            .await?;
        deserialize(resp).await
    }

    /// Send a request, retrying with exponential backoff on HTTP 429. The
    /// closure rebuilds the request on each attempt (reqwest requests are
    /// single-use). Returns a successful (2xx) response or a mapped error.
    async fn send_with_retry(
        &self,
        op: &str,
        make: impl Fn() -> reqwest::RequestBuilder,
    ) -> Result<reqwest::Response, TellerError> {
        let make = &make;
        with_retry(
            RETRY_POLICY,
            op,
            "Teller API rate limited (HTTP 429), retrying after backoff",
            move || async move {
                let resp = match make().send().await {
                    Ok(resp) => resp,
                    Err(e) => return Attempt::Done(Err(e.into())),
                };
                if resp.status() == StatusCode::TOO_MANY_REQUESTS {
                    return Attempt::Retry {
                        after: None,
                        exhausted: Err(TellerError::RateLimited),
                    };
                }
                if resp.status().is_success() {
                    return Attempt::Done(Ok(resp));
                }
                Attempt::Done(Err(error_from_response(resp).await))
            },
        )
        .await
    }
}

/// Deserialize a successful JSON response body into `T`.
async fn deserialize<T: serde::de::DeserializeOwned>(
    resp: reqwest::Response,
) -> Result<T, TellerError> {
    let bytes = resp.bytes().await?;
    serde_json::from_slice(&bytes).map_err(|e| TellerError::Deserialization(e.to_string()))
}

/// Map a non-success response into a [`TellerError::Api`], falling back to the
/// HTTP status when the body is not Teller's error envelope.
async fn error_from_response(resp: reqwest::Response) -> TellerError {
    let http_status = resp.status().as_u16();
    let bytes = match resp.bytes().await {
        Ok(b) => b,
        Err(e) => return TellerError::Transport(e),
    };
    match serde_json::from_slice::<ErrorEnvelope>(&bytes) {
        Ok(env) => TellerError::Api {
            http_status,
            code: env.error.code,
            message: env.error.message,
        },
        Err(_) => TellerError::Api {
            http_status,
            code: format!("http_{http_status}"),
            message: String::from_utf8_lossy(&bytes).into_owned(),
        },
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use wiremock::matchers::{basic_auth, method, path, query_param};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    #[tokio::test]
    async fn account_id_is_sent_as_a_single_path_segment() {
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/accounts/%2E%2E%2Fidentity%23/details"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "account_id": "../identity#",
                "routing_numbers": { "ach": "021000021", "wire": null }
            })))
            .expect(1)
            .mount(&server)
            .await;

        let client = TellerClient::new_without_cert(&server.uri());
        let details = client
            .get_account_details("test-token", "../identity#")
            .await
            .unwrap();

        assert_eq!(details.routing_numbers.ach.as_deref(), Some("021000021"));
    }

    /// A dot segment would be resolved away by URL parsing, so such an id is
    /// refused before any request is made.
    #[tokio::test]
    async fn dot_segment_account_ids_are_refused_without_a_request() {
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .respond_with(ResponseTemplate::new(200))
            .expect(0)
            .mount(&server)
            .await;
        let client = TellerClient::new_without_cert(&server.uri());

        for account_id in ["", ".", ".."] {
            let err = client
                .get_account_details("test-token", account_id)
                .await
                .unwrap_err();
            assert!(
                matches!(&err, TellerError::InvalidAccountId(id) if id == account_id),
                "{err}"
            );
        }
    }

    #[tokio::test]
    async fn redirects_are_not_followed_with_the_access_token() {
        let server = MockServer::start().await;
        let elsewhere = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/accounts"))
            .respond_with(
                ResponseTemplate::new(302)
                    .insert_header("Location", format!("{}/accounts", elsewhere.uri())),
            )
            .expect(1)
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!([])))
            .expect(0)
            .mount(&elsewhere)
            .await;

        let client = TellerClient::new(&server.uri(), None).expect("client");
        let err = client.list_accounts("test-token").await.unwrap_err();
        assert!(
            matches!(
                err,
                TellerError::Api {
                    http_status: 302,
                    ..
                }
            ),
            "{err}"
        );
    }

    #[tokio::test]
    async fn list_transactions_sends_basic_auth_and_query_and_parses() {
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/accounts/acc_1/transactions"))
            // Access token as the Basic-auth username, empty password.
            .and(basic_auth("test-token", ""))
            .and(query_param("count", "100"))
            .and(query_param("from_id", "txn_50"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!([
                {
                    "id": "txn_1",
                    "account_id": "acc_1",
                    "amount": "-12.34",
                    "date": "2026-01-15",
                    "description": "STARBUCKS",
                    "status": "posted"
                }
            ])))
            .expect(1)
            .mount(&server)
            .await;

        let client = TellerClient::new_without_cert(&server.uri());
        let txns = client
            .list_transactions(
                "test-token",
                "acc_1",
                &TransactionQuery {
                    count: Some(100),
                    from_id: Some("txn_50".to_string()),
                },
            )
            .await
            .unwrap();
        assert_eq!(txns.len(), 1);
        assert_eq!(txns[0].id, "txn_1");
        assert_eq!(txns[0].amount, "-12.34");
    }

    #[tokio::test]
    async fn error_envelope_maps_to_api_error() {
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/accounts"))
            .respond_with(ResponseTemplate::new(404).set_body_json(serde_json::json!({
                "error": {
                    "code": "enrollment.disconnected.credentials_invalid",
                    "message": "reconnect required"
                }
            })))
            .mount(&server)
            .await;

        let client = TellerClient::new_without_cert(&server.uri());
        let err = client.list_accounts("tok").await.unwrap_err();
        assert!(err.is_enrollment_disconnected());
        match err {
            TellerError::Api {
                http_status, code, ..
            } => {
                assert_eq!(http_status, 404);
                assert_eq!(code, "enrollment.disconnected.credentials_invalid");
            }
            other => panic!("expected Api error, got {other:?}"),
        }
    }

    #[tokio::test]
    async fn list_institutions_parses_response() {
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/institutions"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!([
                { "id": "chase", "name": "Chase", "products": ["transactions", "balance"] }
            ])))
            .mount(&server)
            .await;

        let client = TellerClient::new_without_cert(&server.uri());
        let institutions = client.list_institutions().await.unwrap();
        assert_eq!(institutions.len(), 1);
        assert_eq!(institutions[0].id, "chase");
        assert_eq!(institutions[0].products, vec!["transactions", "balance"]);
    }

    /// Live mTLS smoke test against the real Teller API. Ignored by default;
    /// run explicitly with credentials:
    ///
    /// ```text
    /// TELLER_CERT_PEM=.../certificate.pem \
    /// TELLER_KEY_PEM=.../private_key.pem \
    /// cargo test -p bdp-teller live_mtls_list_institutions -- --ignored --nocapture
    /// ```
    #[tokio::test]
    #[ignore = "requires live Teller mTLS credentials via TELLER_CERT_PEM/TELLER_KEY_PEM"]
    async fn live_mtls_list_institutions() {
        let cert_path = std::env::var("TELLER_CERT_PEM").expect("TELLER_CERT_PEM env var");
        let key_path = std::env::var("TELLER_KEY_PEM").expect("TELLER_KEY_PEM env var");
        let base_url =
            std::env::var("TELLER_BASE_URL").unwrap_or_else(|_| DEFAULT_BASE_URL.to_string());

        // Concatenate cert + key into one PEM, mirroring config::load_client_cert_pem.
        let mut pem = std::fs::read(&cert_path).expect("read cert");
        if !pem.ends_with(b"\n") {
            pem.push(b'\n');
        }
        pem.extend_from_slice(&std::fs::read(&key_path).expect("read key"));

        let client = TellerClient::new(&base_url, Some(&pem)).expect("build mTLS client");
        let institutions = client
            .list_institutions()
            .await
            .expect("live list_institutions (mTLS) call");
        assert!(
            !institutions.is_empty(),
            "expected at least one institution from Teller"
        );
    }

    #[test]
    fn enrollment_disconnected_helper() {
        let disconnected = TellerError::Api {
            http_status: 404,
            code: "enrollment.disconnected.credentials_invalid".to_string(),
            message: "reconnect".to_string(),
        };
        assert!(disconnected.is_enrollment_disconnected());

        let other = TellerError::Api {
            http_status: 404,
            code: "not_found".to_string(),
            message: "missing".to_string(),
        };
        assert!(!other.is_enrollment_disconnected());
        assert!(!TellerError::RateLimited.is_enrollment_disconnected());
    }
}
