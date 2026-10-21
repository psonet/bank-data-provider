//! Cache of the authorization server's JWKS document.
//!
//! Fetches the JWKS over HTTP, keeps the contained secp256k1 verifying keys
//! indexed by key id, and refreshes them on TTL expiry or when an unknown
//! key id is requested (rate-limited so tokens carrying garbage key ids
//! cannot hammer the authorization server).

use std::collections::HashMap;
use std::time::{Duration, Instant};

use k256::ecdsa::VerifyingKey;
use serde::Deserialize;
use tokio::sync::{Mutex, RwLock};

use crate::config::AuthConfig;

use super::verify::AuthError;

/// A single key entry of a JWKS document. Only the members needed to build
/// a secp256k1 verifying key are read; everything else is ignored.
#[derive(Debug, Deserialize)]
struct Jwk {
    #[serde(default)]
    kty: String,
    #[serde(default)]
    crv: String,
    #[serde(default)]
    kid: Option<String>,
    #[serde(default)]
    x: Option<String>,
    #[serde(default)]
    y: Option<String>,
}

#[derive(Debug, Deserialize)]
struct JwkSet {
    keys: Vec<Jwk>,
}

struct CacheState {
    keys: HashMap<String, VerifyingKey>,
    last_success: Option<Instant>,
    last_attempt: Option<Instant>,
}

/// Upper bound on a single JWKS fetch. A hung authorization server must
/// not stall token verification indefinitely.
const FETCH_TIMEOUT: Duration = Duration::from_secs(10);

/// Upper bound on the JWKS body. A real document is a few kilobytes; the cap
/// stops a misbehaving endpoint from being buffered into memory on every refresh.
const MAX_JWKS_BYTES: usize = 64 * 1024;

/// Cache of the authorization server's verifying keys, indexed by key id.
pub(super) struct JwksCache {
    client: reqwest::Client,
    jwks_url: String,
    ttl: Duration,
    min_refetch_interval: Duration,
    state: RwLock<CacheState>,
    /// Serialises fetches so callers arriving during one wait for its result
    /// instead of being rate-limited into `UnknownKey`.
    refresh: Mutex<()>,
}

impl JwksCache {
    pub(super) fn new(config: &AuthConfig) -> Self {
        Self {
            client: reqwest::Client::builder()
                .timeout(FETCH_TIMEOUT)
                .build()
                .expect("static reqwest client configuration is valid"),
            jwks_url: config.jwks_url.clone(),
            ttl: Duration::from_secs(config.jwks_ttl_secs),
            min_refetch_interval: Duration::from_secs(config.jwks_min_refetch_interval_secs),
            state: RwLock::new(CacheState {
                keys: HashMap::new(),
                last_success: None,
                last_attempt: None,
            }),
            refresh: Mutex::new(()),
        }
    }

    /// Eagerly populates the cache. Failure is logged, not fatal: requests
    /// fail closed until the first successful fetch, so a temporarily
    /// unreachable authorization server does not prevent startup.
    pub(super) async fn warm_up(&self) {
        self.maybe_refresh().await;
    }

    /// Returns the verifying key for `kid`, refreshing the cache if the TTL
    /// has expired or the key id is unknown.
    ///
    /// A previously fetched key stays usable while a refresh fails or is
    /// rate-limited, so a brief authorization-server outage does not reject
    /// tokens signed with an already-known key.
    pub(super) async fn get_key(&self, kid: &str) -> Result<VerifyingKey, AuthError> {
        {
            let state = self.state.read().await;
            if let Some(key) = state.keys.get(kid) {
                if state.last_success.is_some_and(|t| t.elapsed() < self.ttl) {
                    return Ok(*key);
                }
            }
        }

        self.maybe_refresh().await;

        let state = self.state.read().await;
        state
            .keys
            .get(kid)
            .copied()
            .ok_or_else(|| AuthError::UnknownKey(super::verify::abridged(kid)))
    }

    /// Refetches the JWKS unless a fetch was already attempted within the
    /// rate-limit interval. Concurrent callers queue on `refresh` and return
    /// as soon as the fetch they waited for has landed.
    ///
    /// The network call runs without holding the state lock, so a slow
    /// authorization server never blocks verification of cached keys.
    async fn maybe_refresh(&self) {
        let waiting_since = Instant::now();
        let _in_flight = self.refresh.lock().await;
        {
            let mut state = self.state.write().await;
            if state.last_success.is_some_and(|t| t >= waiting_since) {
                return;
            }
            let attempt_allowed = state
                .last_attempt
                .is_none_or(|t| t.elapsed() >= self.min_refetch_interval);
            if !attempt_allowed {
                return;
            }
            state.last_attempt = Some(Instant::now());
        }

        match self.fetch().await {
            Ok(keys) => {
                let mut state = self.state.write().await;
                state.keys = keys;
                state.last_success = Some(Instant::now());
            }
            Err(err) => {
                tracing::warn!(error = %err, "Failed to fetch the JWKS document");
            }
        }
    }

    async fn fetch(&self) -> anyhow::Result<HashMap<String, VerifyingKey>> {
        let mut response = self
            .client
            .get(&self.jwks_url)
            .send()
            .await?
            .error_for_status()?;
        if response
            .content_length()
            .is_some_and(|len| len > MAX_JWKS_BYTES as u64)
        {
            anyhow::bail!("JWKS document exceeds {MAX_JWKS_BYTES} bytes");
        }
        let mut body = Vec::new();
        while let Some(chunk) = response.chunk().await? {
            if body.len() + chunk.len() > MAX_JWKS_BYTES {
                anyhow::bail!("JWKS document exceeds {MAX_JWKS_BYTES} bytes");
            }
            body.extend_from_slice(&chunk);
        }
        let jwk_set: JwkSet = serde_json::from_slice(&body)?;

        let mut keys = HashMap::new();
        for jwk in jwk_set.keys {
            // Keys for other algorithms may legitimately share the document.
            if jwk.kty != "EC" || jwk.crv != "secp256k1" {
                continue;
            }
            let Some(kid) = jwk.kid else { continue };
            let jwk_json = serde_json::json!({
                "kty": "EC",
                "crv": "secp256k1",
                "x": jwk.x,
                "y": jwk.y,
            });
            match k256::PublicKey::from_jwk_str(&jwk_json.to_string()) {
                Ok(public_key) => {
                    keys.insert(kid, VerifyingKey::from(public_key));
                }
                Err(err) => {
                    tracing::warn!(kid = %kid, error = %err, "Skipping unparseable JWKS key");
                }
            }
        }
        Ok(keys)
    }
}

#[cfg(test)]
mod tests {
    use super::super::test_support::*;
    use super::*;
    use wiremock::matchers::{method, path};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    const KID: &str = "test-kid";

    fn cache(server: &MockServer, ttl_secs: u64, min_refetch_secs: u64) -> JwksCache {
        let mut config = auth_config(format!("{}{JWKS_PATH}", server.uri()));
        config.jwks_ttl_secs = ttl_secs;
        config.jwks_min_refetch_interval_secs = min_refetch_secs;
        JwksCache::new(&config)
    }

    async fn mount_jwks(server: &MockServer, body: serde_json::Value, expected_hits: u64) {
        Mock::given(method("GET"))
            .and(path(JWKS_PATH))
            .respond_with(ResponseTemplate::new(200).set_body_json(body))
            .expect(expected_hits)
            .mount(server)
            .await;
    }

    #[tokio::test]
    async fn fetches_and_caches_key_by_kid() {
        let server = MockServer::start().await;
        let key = signing_key(7);
        mount_jwks(&server, jwks_body(&[(KID, key.verifying_key())]), 1).await;
        let cache = cache(&server, 3600, 3600);

        assert_eq!(
            cache.get_key(KID).await.unwrap(),
            *key.verifying_key(),
            "fetched key should match the served one"
        );
        // Second lookup within the TTL must be served from the cache.
        assert!(cache.get_key(KID).await.is_ok());
    }

    #[tokio::test]
    async fn expired_ttl_triggers_refetch() {
        let server = MockServer::start().await;
        let key = signing_key(7);
        mount_jwks(&server, jwks_body(&[(KID, key.verifying_key())]), 2).await;
        let cache = cache(&server, 0, 0);

        assert!(cache.get_key(KID).await.is_ok());
        assert!(cache.get_key(KID).await.is_ok());
    }

    #[tokio::test]
    async fn unknown_kid_refetches_are_rate_limited() {
        let server = MockServer::start().await;
        let key = signing_key(7);
        mount_jwks(&server, jwks_body(&[(KID, key.verifying_key())]), 1).await;
        let cache = cache(&server, 3600, 3600);

        assert!(cache.get_key(KID).await.is_ok());
        // Unknown kids within the refetch interval must not hit the server.
        for unknown in ["garbage-1", "garbage-2"] {
            assert!(matches!(
                cache.get_key(unknown).await,
                Err(AuthError::UnknownKey(_))
            ));
        }
    }

    #[tokio::test]
    async fn unknown_kid_triggers_refetch_once_interval_passed() {
        let server = MockServer::start().await;
        let old_key = signing_key(7);
        let new_key = signing_key(9);
        // Simulates key rotation: the first fetch serves only the old key,
        // later fetches also serve the rotated one.
        Mock::given(method("GET"))
            .and(path(JWKS_PATH))
            .respond_with(
                ResponseTemplate::new(200)
                    .set_body_json(jwks_body(&[(KID, old_key.verifying_key())])),
            )
            .up_to_n_times(1)
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .and(path(JWKS_PATH))
            .respond_with(ResponseTemplate::new(200).set_body_json(jwks_body(&[
                (KID, old_key.verifying_key()),
                ("rotated", new_key.verifying_key()),
            ])))
            .mount(&server)
            .await;
        let cache = cache(&server, 3600, 0);

        assert!(cache.get_key(KID).await.is_ok());
        // The rotated kid is not cached, and the refetch interval (0) has
        // passed, so a fresh fetch finds it despite the unexpired TTL.
        assert!(cache.get_key("rotated").await.is_ok());
    }

    #[tokio::test]
    async fn fails_closed_when_server_errors() {
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path(JWKS_PATH))
            .respond_with(ResponseTemplate::new(500))
            .mount(&server)
            .await;
        let cache = cache(&server, 3600, 0);

        assert!(matches!(
            cache.get_key(KID).await,
            Err(AuthError::UnknownKey(_))
        ));
    }

    #[tokio::test]
    async fn fails_closed_on_malformed_body() {
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path(JWKS_PATH))
            .respond_with(ResponseTemplate::new(200).set_body_string("not json"))
            .mount(&server)
            .await;
        let cache = cache(&server, 3600, 0);

        assert!(cache.get_key(KID).await.is_err());
    }

    #[tokio::test]
    async fn known_key_stays_usable_while_refresh_fails() {
        let server = MockServer::start().await;
        let key = signing_key(7);
        Mock::given(method("GET"))
            .and(path(JWKS_PATH))
            .respond_with(
                ResponseTemplate::new(200).set_body_json(jwks_body(&[(KID, key.verifying_key())])),
            )
            .up_to_n_times(1)
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .and(path(JWKS_PATH))
            .respond_with(ResponseTemplate::new(500))
            .mount(&server)
            .await;
        let cache = cache(&server, 0, 0);

        assert!(cache.get_key(KID).await.is_ok());
        // TTL expired and the refresh fails: the stale key must still verify.
        assert!(cache.get_key(KID).await.is_ok());
    }

    #[tokio::test]
    async fn skips_non_secp256k1_keys() {
        let server = MockServer::start().await;
        let key = signing_key(7);
        let mut body = jwks_body(&[(KID, key.verifying_key())]);
        body["keys"]
            .as_array_mut()
            .unwrap()
            .push(serde_json::json!({
                "kty": "RSA", "kid": "rsa-kid", "n": "AQAB", "e": "AQAB",
            }));
        mount_jwks(&server, body, 1).await;
        let cache = cache(&server, 3600, 3600);

        assert!(cache.get_key(KID).await.is_ok());
        assert!(matches!(
            cache.get_key("rsa-kid").await,
            Err(AuthError::UnknownKey(_))
        ));
    }

    #[tokio::test]
    async fn a_caller_arriving_during_warm_up_waits_for_its_result() {
        let server = MockServer::start().await;
        let key = signing_key(7);
        Mock::given(method("GET"))
            .and(path(JWKS_PATH))
            .respond_with(
                ResponseTemplate::new(200)
                    .set_body_json(jwks_body(&[(KID, key.verifying_key())]))
                    .set_delay(Duration::from_millis(300)),
            )
            .expect(1)
            .mount(&server)
            .await;
        let cache = cache(&server, 3600, 3600);

        // `warm_up` starts the fetch first; the lookup must queue behind it
        // rather than be rate-limited into `UnknownKey`.
        let ((), looked_up) = tokio::join!(cache.warm_up(), cache.get_key(KID));
        assert_eq!(looked_up.unwrap(), *key.verifying_key());
    }

    #[tokio::test]
    async fn an_oversized_jwks_document_is_rejected() {
        let server = MockServer::start().await;
        let key = signing_key(7);
        // Well-formed and carrying the key, so only the size cap can reject it.
        let mut body = jwks_body(&[(KID, key.verifying_key())]);
        body["padding"] = " ".repeat(MAX_JWKS_BYTES).into();
        Mock::given(method("GET"))
            .and(path(JWKS_PATH))
            .respond_with(ResponseTemplate::new(200).set_body_json(body))
            .expect(1)
            .mount(&server)
            .await;
        let cache = cache(&server, 3600, 3600);

        assert!(matches!(
            cache.get_key(KID).await,
            Err(AuthError::UnknownKey(_))
        ));
    }
}
