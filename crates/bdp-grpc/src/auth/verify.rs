//! Verification of inbound service tokens (ES256K JWTs).

use std::sync::Arc;
use std::time::Duration;

use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use k256::ecdsa::signature::Verifier;
use k256::ecdsa::Signature;
use serde::Deserialize;
use volo_grpc::metadata::MetadataMap;
use volo_grpc::Status;

use crate::config::AuthConfig;

use super::jwks::JwksCache;

const AUTHORIZATION_METADATA_KEY: &str = "authorization";
const BEARER_PREFIX: &str = "bearer ";

/// Why a token was rejected. Logged for operability; callers only ever see
/// a generic `UNAUTHENTICATED` status so the reason cannot be probed.
#[derive(Debug, thiserror::Error)]
pub(super) enum AuthError {
    #[error("missing authorization metadata")]
    MissingToken,
    #[error("invalid token: {0}")]
    InvalidToken(String),
    #[error("unsupported algorithm: {0}")]
    UnsupportedAlgorithm(String),
    #[error("unknown key id: {0}")]
    UnknownKey(String),
    #[error("signature verification failed")]
    SignatureVerificationFailed,
    #[error("token expired")]
    Expired,
    #[error("issuer not allowed: {0}")]
    IssuerNotAllowed(String),
}

/// Token fields chosen by the caller are logged escaped and truncated, so a
/// rejected request cannot flood or forge log lines.
pub(super) fn abridged(value: &str) -> String {
    const MAX_CHARS: usize = 64;
    let shown: String = value.chars().take(MAX_CHARS).collect();
    if value.chars().count() > MAX_CHARS {
        format!("{shown:?}…")
    } else {
        format!("{shown:?}")
    }
}

#[derive(Debug, Deserialize)]
struct JwtHeader {
    alg: String,
    #[serde(default)]
    kid: Option<String>,
}

#[derive(Debug, Deserialize)]
struct JwtClaims {
    /// RFC 7519 NumericDate — may carry fractional seconds, which some
    /// issuers emit; truncated to whole seconds.
    #[serde(deserialize_with = "numeric_date")]
    exp: i64,
    iss: String,
}

// Truncation to whole seconds is the documented behaviour for fractional NumericDates.
#[allow(clippy::cast_possible_truncation)]
fn numeric_date<'de, D: serde::Deserializer<'de>>(deserializer: D) -> Result<i64, D::Error> {
    let seconds = f64::deserialize(deserializer)?;
    Ok(seconds as i64)
}

/// Verifies inbound service tokens against the authorization server's JWKS.
///
/// Checks the ES256K signature (key selected by the `kid` header), the `exp`
/// claim (with clock-skew leeway), and the `iss` claim against the
/// configured allow-list.
pub struct JwtVerifier {
    jwks: JwksCache,
    allowed_issuers: Vec<String>,
    clock_skew: Duration,
}

impl JwtVerifier {
    /// Creates a verifier and eagerly warms up the JWKS cache in the
    /// background. Expects an already validated [`AuthConfig`].
    pub fn new(config: &AuthConfig) -> Arc<Self> {
        let verifier = Arc::new(Self {
            jwks: JwksCache::new(config),
            allowed_issuers: config.allowed_issuers.clone(),
            clock_skew: Duration::from_secs(config.clock_skew_secs),
        });
        let warm_up = Arc::clone(&verifier);
        tokio::spawn(async move { warm_up.jwks.warm_up().await });
        verifier
    }

    /// Verifies the token in the request metadata, mapping every failure to
    /// a generic `UNAUTHENTICATED` status.
    #[allow(clippy::result_large_err)]
    pub async fn verify(&self, metadata: &MetadataMap) -> Result<(), Status> {
        self.check(metadata).await.map_err(|err| {
            tracing::warn!(error = %err, "Rejecting request: service token verification failed");
            Status::unauthenticated("invalid or missing service token")
        })
    }

    async fn check(&self, metadata: &MetadataMap) -> Result<(), AuthError> {
        let value = metadata
            .get(AUTHORIZATION_METADATA_KEY)
            .ok_or(AuthError::MissingToken)?
            .to_str()
            .map_err(|_| AuthError::InvalidToken("non-ASCII metadata value".into()))?;

        // Callers send either a bare token or an RFC 6750 "Bearer" credential.
        let token = value.trim();
        let token = match token.get(..BEARER_PREFIX.len()) {
            Some(prefix) if prefix.eq_ignore_ascii_case(BEARER_PREFIX) => {
                token[BEARER_PREFIX.len()..].trim_start()
            }
            _ => token,
        };
        if token.is_empty() {
            return Err(AuthError::MissingToken);
        }

        let segments: Vec<&str> = token.split('.').collect();
        let [header_b64, claims_b64, signature_b64] = segments[..] else {
            return Err(AuthError::InvalidToken(format!(
                "expected 3 segments, found {}",
                segments.len()
            )));
        };

        let header_bytes = URL_SAFE_NO_PAD
            .decode(header_b64)
            .map_err(|e| AuthError::InvalidToken(format!("header base64 decode failed: {e}")))?;
        let header: JwtHeader = serde_json::from_slice(&header_bytes)
            .map_err(|e| AuthError::InvalidToken(format!("header JSON parse failed: {e}")))?;

        if header.alg != "ES256K" {
            return Err(AuthError::UnsupportedAlgorithm(abridged(&header.alg)));
        }
        let kid = header
            .kid
            .ok_or_else(|| AuthError::InvalidToken("missing kid header".into()))?;

        let verifying_key = self.jwks.get_key(&kid).await?;

        let signature_bytes = URL_SAFE_NO_PAD
            .decode(signature_b64)
            .map_err(|e| AuthError::InvalidToken(format!("signature base64 decode failed: {e}")))?;
        // Raw R||S is the standard JWS format; DER is accepted as a fallback.
        let signature = Signature::from_slice(&signature_bytes)
            .or_else(|_| Signature::from_der(&signature_bytes))
            .map_err(|_| AuthError::SignatureVerificationFailed)?;
        // OpenSSL-based signers emit high-S signatures about half the time,
        // which k256 rejects as malleable unless normalized first.
        let signature = signature.normalize_s().unwrap_or(signature);
        let signing_input = format!("{header_b64}.{claims_b64}");
        verifying_key
            .verify(signing_input.as_bytes(), &signature)
            .map_err(|_| AuthError::SignatureVerificationFailed)?;

        let claims_bytes = URL_SAFE_NO_PAD
            .decode(claims_b64)
            .map_err(|e| AuthError::InvalidToken(format!("claims base64 decode failed: {e}")))?;
        let claims: JwtClaims = serde_json::from_slice(&claims_bytes)
            .map_err(|e| AuthError::InvalidToken(format!("claims JSON parse failed: {e}")))?;

        let now = chrono::Utc::now().timestamp();
        // saturating_add: a hostile exp near i64::MAX must not overflow
        let skew = i64::try_from(self.clock_skew.as_secs()).unwrap_or(i64::MAX);
        if claims.exp.saturating_add(skew) <= now {
            return Err(AuthError::Expired);
        }
        if !self.allowed_issuers.contains(&claims.iss) {
            return Err(AuthError::IssuerNotAllowed(abridged(&claims.iss)));
        }

        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::super::test_support::*;
    use super::*;
    use k256::ecdsa::SigningKey;
    use volo_grpc::Code;
    use wiremock::matchers::{method, path};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    const KID: &str = "test-kid";

    /// Verifier backed by a mock JWKS server that serves the key of
    /// `signing_key(7)` under [`KID`].
    async fn test_verifier() -> (Arc<JwtVerifier>, MockServer) {
        let server = MockServer::start().await;
        let key = signing_key(7);
        Mock::given(method("GET"))
            .and(path(JWKS_PATH))
            .respond_with(
                ResponseTemplate::new(200).set_body_json(jwks_body(&[(KID, key.verifying_key())])),
            )
            .mount(&server)
            .await;
        let verifier = JwtVerifier::new(&auth_config(format!("{}{JWKS_PATH}", server.uri())));
        (verifier, server)
    }

    fn metadata_with(value: &str) -> MetadataMap {
        let mut metadata = MetadataMap::new();
        metadata.insert(AUTHORIZATION_METADATA_KEY, value.parse().unwrap());
        metadata
    }

    fn assert_unauthenticated(result: Result<(), Status>) {
        let status = result.expect_err("verification should fail");
        assert_eq!(status.code(), Code::Unauthenticated);
    }

    #[tokio::test]
    async fn accepts_bare_token() {
        let (verifier, _server) = test_verifier().await;
        let token = valid_token(&signing_key(7), KID);

        assert!(verifier.verify(&metadata_with(&token)).await.is_ok());
    }

    /// Some issuers emit RFC 7519 NumericDates with fractional seconds.
    #[tokio::test]
    async fn accepts_fractional_exp_claim() {
        let (verifier, _server) = test_verifier().await;
        let exp = chrono::Utc::now().timestamp() as f64 + 60.25;
        let token = mint_token(
            &signing_key(7),
            &serde_json::json!({ "alg": "ES256K", "kid": KID }),
            &serde_json::json!({ "iss": TEST_ISSUER, "exp": exp }),
        );

        assert!(verifier.verify(&metadata_with(&token)).await.is_ok());
    }

    /// OpenSSL-based signers (e.g. josekit) emit high-S signatures about
    /// half the time; k256 rejects those as malleable unless normalized.
    #[tokio::test]
    async fn accepts_high_s_signature() {
        let (verifier, _server) = test_verifier().await;
        let token = valid_token(&signing_key(7), KID);
        let (signing_input, signature_b64) = token.rsplit_once('.').unwrap();
        let signature_bytes = URL_SAFE_NO_PAD.decode(signature_b64).unwrap();
        let signature = Signature::from_slice(&signature_bytes).unwrap();
        let (r, s) = signature.split_scalars();
        let high_s = Signature::from_scalars(r.to_bytes(), (-*s).to_bytes()).unwrap();
        assert!(high_s.normalize_s().is_some(), "signature must be high-S");
        let high_s_b64 = URL_SAFE_NO_PAD.encode(high_s.to_bytes());
        let high_s_token = format!("{signing_input}.{high_s_b64}");

        assert!(verifier.verify(&metadata_with(&high_s_token)).await.is_ok());
    }

    #[tokio::test]
    async fn accepts_bearer_prefixed_token_case_insensitively() {
        let (verifier, _server) = test_verifier().await;
        let token = valid_token(&signing_key(7), KID);

        for prefix in ["Bearer ", "bearer "] {
            let value = format!("{prefix}{token}");
            assert!(verifier.verify(&metadata_with(&value)).await.is_ok());
        }
    }

    #[tokio::test]
    async fn rejects_missing_authorization_metadata() {
        let (verifier, _server) = test_verifier().await;

        assert_unauthenticated(verifier.verify(&MetadataMap::new()).await);
    }

    #[tokio::test]
    async fn rejects_empty_bearer_value() {
        let (verifier, _server) = test_verifier().await;

        assert_unauthenticated(verifier.verify(&metadata_with("Bearer ")).await);
    }

    #[tokio::test]
    async fn rejects_wrong_segment_count() {
        let (verifier, _server) = test_verifier().await;
        let token = valid_token(&signing_key(7), KID);
        let two_segments = token.rsplit_once('.').unwrap().0.to_string();
        let four_segments = format!("{token}.extra");

        assert_unauthenticated(verifier.verify(&metadata_with(&two_segments)).await);
        assert_unauthenticated(verifier.verify(&metadata_with(&four_segments)).await);
    }

    #[tokio::test]
    async fn rejects_disallowed_algorithms() {
        let (verifier, _server) = test_verifier().await;
        let key = signing_key(7);

        for alg in ["none", "HS256", "ES256"] {
            let token = mint_token(
                &key,
                &serde_json::json!({ "alg": alg, "kid": KID }),
                &serde_json::json!({
                    "iss": TEST_ISSUER,
                    "exp": chrono::Utc::now().timestamp() + 60,
                }),
            );
            assert_unauthenticated(verifier.verify(&metadata_with(&token)).await);
        }
    }

    #[tokio::test]
    async fn rejects_missing_kid() {
        let (verifier, _server) = test_verifier().await;
        let token = mint_token(
            &signing_key(7),
            &serde_json::json!({ "alg": "ES256K" }),
            &serde_json::json!({
                "iss": TEST_ISSUER,
                "exp": chrono::Utc::now().timestamp() + 60,
            }),
        );

        assert_unauthenticated(verifier.verify(&metadata_with(&token)).await);
    }

    #[tokio::test]
    async fn rejects_unknown_kid() {
        let (verifier, _server) = test_verifier().await;
        let token = valid_token(&signing_key(7), "other-kid");

        assert_unauthenticated(verifier.verify(&metadata_with(&token)).await);
    }

    #[tokio::test]
    async fn rejects_signature_by_a_different_key() {
        let (verifier, _server) = test_verifier().await;
        let token = valid_token(&signing_key(9), KID);

        assert_unauthenticated(verifier.verify(&metadata_with(&token)).await);
    }

    #[tokio::test]
    async fn rejects_expired_token_beyond_skew() {
        let (verifier, _server) = test_verifier().await;
        let token = expiring_token(&signing_key(7), chrono::Utc::now().timestamp() - 60);

        assert_unauthenticated(verifier.verify(&metadata_with(&token)).await);
    }

    #[tokio::test]
    async fn accepts_expired_token_within_skew() {
        let (verifier, _server) = test_verifier().await;
        let token = expiring_token(&signing_key(7), chrono::Utc::now().timestamp() - 10);

        assert!(verifier.verify(&metadata_with(&token)).await.is_ok());
    }

    #[tokio::test]
    async fn rejects_disallowed_or_missing_issuer() {
        let (verifier, _server) = test_verifier().await;
        let key = signing_key(7);
        let exp = chrono::Utc::now().timestamp() + 60;
        let wrong_issuer = serde_json::json!({ "iss": "http://mallory.test", "exp": exp });
        let missing_issuer = serde_json::json!({ "exp": exp });
        let missing_exp = serde_json::json!({ "iss": TEST_ISSUER });
        let header = serde_json::json!({ "alg": "ES256K", "kid": KID });

        for claims in [wrong_issuer, missing_issuer, missing_exp] {
            let token = mint_token(&key, &header, &claims);
            assert_unauthenticated(verifier.verify(&metadata_with(&token)).await);
        }
    }

    fn expiring_token(key: &SigningKey, exp: i64) -> String {
        mint_token(
            key,
            &serde_json::json!({ "alg": "ES256K", "kid": KID }),
            &serde_json::json!({ "iss": TEST_ISSUER, "exp": exp }),
        )
    }
}
