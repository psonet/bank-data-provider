//! Application configuration for the Plaid data provider.
//!
//! Defines [`PlaidConfig`] — the top-level configuration loaded from
//! a HOCON config file. Covers Plaid API credentials, environment,
//! gRPC server settings, consent store backend, callback server address,
//! and BIC-to-institution mappings.

use std::collections::HashMap;

use bdp_grpc::config::GrpcServerConfig;
use bdp_metrics::ManagementConfig;
use serde::Deserialize;

// ── Plaid environment ─────────────────────────────────────────────────

/// Plaid environment selector. Determines the API base URL.
///
/// Only two valid environments exist: `sandbox` for development/testing
/// and `production` for live data. The base URL is derived automatically
/// from the selected environment, eliminating the risk of arbitrary URL
/// injection.
///
/// # HOCON
///
/// ```hocon
/// environment = "sandbox"   # or "production"
/// ```
#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum PlaidEnvironment {
    Sandbox,
    Production,
}

impl PlaidEnvironment {
    /// Returns the Plaid API base URL for this environment.
    pub fn base_url(&self) -> &'static str {
        match self {
            PlaidEnvironment::Sandbox => "https://sandbox.plaid.com",
            PlaidEnvironment::Production => "https://production.plaid.com",
        }
    }
}

#[allow(clippy::derivable_impls)] // Default must be Sandbox — kept explicit for clarity
impl Default for PlaidEnvironment {
    fn default() -> Self {
        PlaidEnvironment::Sandbox
    }
}

// ── Store config ──────────────────────────────────────────────────────

/// Configuration for the store backend.
///
/// Selects between in-memory (default, no persistence) and RocksDB
/// (persistent, single-node) storage.
#[derive(Debug, Clone, Deserialize)]
#[serde(tag = "type")]
pub enum StoreConfig {
    #[serde(rename = "inmemory")]
    InMemory,
    #[serde(rename = "rocksdb")]
    RocksDb { path: String },
    #[serde(rename = "sql")]
    Sql {
        connection_string: String,
        #[serde(default)]
        sql: SqlStoreConfig,
    },
}

/// SQL-specific configuration options.
#[derive(Debug, Clone, Deserialize)]
pub struct SqlStoreConfig {
    #[serde(default = "default_pool_size")]
    pub pool_size: u32,
    #[serde(default = "default_pool_idle_timeout")]
    pub pool_idle_timeout: u64,
    #[serde(default = "default_cleanup_interval")]
    pub cleanup_interval_secs: u64,
}

impl Default for SqlStoreConfig {
    fn default() -> Self {
        Self {
            pool_size: default_pool_size(),
            pool_idle_timeout: default_pool_idle_timeout(),
            cleanup_interval_secs: default_cleanup_interval(),
        }
    }
}

fn default_pool_size() -> u32 {
    16
}

fn default_pool_idle_timeout() -> u64 {
    300
}

fn default_cleanup_interval() -> u64 {
    300
}

#[allow(clippy::derivable_impls)] // Default must be InMemory — kept explicit for clarity
impl Default for StoreConfig {
    fn default() -> Self {
        StoreConfig::InMemory
    }
}

// ── Commitment config ─────────────────────────────────────────────────

/// Configuration for the commitment tree.
///
/// Controls how long commitment tree states are retained per cursor.
///
/// # HOCON
///
/// ```hocon
/// commitment {
///     retention_days = 21
/// }
/// ```
#[derive(Debug, Clone, Deserialize)]
pub struct CommitmentConfig {
    /// Number of days to retain commitment tree states per cursor.
    ///
    /// Each sync produces a tree state keyed to its outgoing cursor.
    /// States older than this are evicted. Defaults to 21 days.
    #[serde(default = "default_commitment_retention_days")]
    pub retention_days: u32,
}

impl Default for CommitmentConfig {
    fn default() -> Self {
        Self {
            retention_days: default_commitment_retention_days(),
        }
    }
}

// ── TEE config ────────────────────────────────────────────────────────

/// Configuration for the TEE (Trusted Execution Environment).
///
/// The local enclave derives all cryptographic keys deterministically
/// from the sealing key via HKDF-SHA256 (see RFC-0004):
///
/// - **Ed25519 signing key** — per-change signatures.
/// - **P-384 attestation key** — COSE_Sign1 attestation document signing.
///
/// The same sealing key always produces the same enclave identity.
///
/// # HOCON
///
/// ```hocon
/// tee {
///     sealing_key = "000102...1f"   # 64 hex chars = 32 bytes
/// }
/// ```
#[derive(Debug, Clone, Deserialize)]
pub struct TeeConfig {
    /// 32-byte sealing key in hexadecimal (64 hex characters).
    ///
    /// All enclave keys are derived deterministically from this key.
    /// Default: all zeros (development only — **must** be overridden
    /// in production with cryptographically random key material).
    #[serde(default = "default_sealing_key")]
    pub sealing_key: String,
}

impl Default for TeeConfig {
    fn default() -> Self {
        Self {
            sealing_key: default_sealing_key(),
        }
    }
}

impl TeeConfig {
    /// Parse the hex-encoded sealing key into a 32-byte array.
    ///
    /// # Panics
    ///
    /// Panics if the key is not valid hex or not exactly 32 bytes.
    // Startup-boundary function: panics are acceptable here because this
    // is called once during initialization in main(). Invalid sealing keys
    // must fail fast with a clear error message.
    #[allow(clippy::panic)]
    pub fn parse_sealing_key(&self) -> [u8; 32] {
        let bytes = hex::decode(&self.sealing_key)
            .unwrap_or_else(|e| panic!("invalid tee.sealing_key hex: {e}"));
        bytes.try_into().unwrap_or_else(|v: Vec<u8>| {
            panic!(
                "tee.sealing_key must be exactly 32 bytes (64 hex chars), got {} bytes",
                v.len()
            )
        })
    }
}

// ── Institution mapping ───────────────────────────────────────────────

/// Maps a BIC to a Plaid institution_id with optional metadata.
///
/// Same pattern as Yapily's institution mapping. When a consent is
/// initialized with a BIC (bank_id), this mapping resolves it to a
/// Plaid institution_id for pre-selecting the bank in Plaid Link.
///
/// # HOCON
///
/// ```hocon
/// institution_mapping {
///     "DEUTDEFF" { institution_id = "ins_3", name = "Deutsche Bank" }
/// }
/// ```
#[derive(Debug, Clone, Deserialize)]
pub struct InstitutionMappingEntry {
    /// Plaid institution_id (e.g., "ins_3").
    pub institution_id: String,
    /// Human-readable institution name (optional).
    pub name: Option<String>,
}

// ── Root config ───────────────────────────────────────────────────────

/// Root configuration wrapper.
///
/// The HOCON file is expected to have a single top-level key `plaid`
/// containing the full [`PlaidConfig`].
///
/// ```hocon
/// plaid {
///     client_id = "..."
///     secret = "..."
///     ...
/// }
/// ```
#[derive(Debug, Clone, Deserialize)]
pub struct ConfigRoot {
    pub plaid: PlaidConfig,
}

/// Full configuration for the Plaid data provider server.
#[derive(Clone, Deserialize)]
pub struct PlaidConfig {
    /// Plaid API base URL override (devmode only).
    ///
    /// When the `devmode` feature is enabled, this field allows
    /// overriding the environment-derived API URL (e.g. for mock
    /// servers). When absent or empty, falls back to the URL from
    /// `environment`. Defaults to `None`.
    #[cfg(feature = "devmode")]
    #[serde(default)]
    pub api_base_url: Option<String>,

    /// Plaid API client ID (from the Plaid dashboard).
    pub client_id: String,

    /// Plaid API secret (from the Plaid dashboard).
    pub secret: String,

    /// Plaid environment: "sandbox" or "production".
    /// Determines the API base URL (unless overridden by
    /// `api_base_url` in devmode).
    #[serde(default)]
    pub environment: PlaidEnvironment,

    /// Default country code for Plaid Link (ISO 3166-1 alpha-2).
    #[serde(default = "default_country_code")]
    pub country_code: String,

    /// Language for the Plaid Link UI (ISO 639-1).
    #[serde(default = "default_language")]
    pub language: String,

    /// gRPC server configuration (listen address, HTTP/2 tuning, etc.).
    #[serde(default)]
    pub grpc: GrpcServerConfig,

    /// Consent store backend configuration.
    ///
    /// Defaults to in-memory if not specified.
    #[serde(default)]
    pub store: StoreConfig,

    /// Commitment tree configuration (retention, eviction).
    #[serde(default)]
    pub commitment: CommitmentConfig,

    /// TEE (Trusted Execution Environment) configuration.
    #[serde(default)]
    pub tee: TeeConfig,

    /// Address for the HTTP callback server (consent redirect handler).
    ///
    /// Defaults to `[::1]:8081`.
    #[serde(default = "default_callback_address")]
    pub callback_listen_address: String,

    /// Public URL of the callback endpoint that Plaid Hosted Link will
    /// redirect the user to after completing bank authorization.
    ///
    /// This must be reachable from the user's browser and should point
    /// to the `/callback` route served by `callback_listen_address`.
    ///
    /// Example: `"https://my-host.example.com/callback"`
    pub callback_url: String,

    /// Optional webhook URL for Plaid to send notifications.
    ///
    /// When set, Plaid will send transaction update and consent lifecycle
    /// webhooks to this URL. Phase 6 -- deferred.
    pub webhook_url: Option<String>,

    /// Consent service configuration.
    ///
    /// # HOCON
    ///
    /// ```hocon
    /// consent {
    ///     max_confirmation_age_secs = 300
    /// }
    /// ```
    #[serde(default)]
    pub consent: ConsentConfig,

    /// BIC-to-Plaid institution ID mapping.
    ///
    /// Same pattern as Yapily's institution mapping. When a consent is
    /// initialized with a BIC, this mapping resolves it to a Plaid
    /// institution_id for pre-selecting the bank in Plaid Link.
    #[serde(default)]
    pub institution_mapping: HashMap<String, InstitutionMappingEntry>,

    /// Management HTTP interface configuration (metrics + health).
    ///
    /// # HOCON
    ///
    /// ```hocon
    /// management {
    ///     enabled = true
    ///     port = 9090
    /// }
    /// ```
    #[serde(default)]
    pub management: ManagementConfig,
}

impl PlaidConfig {
    /// Returns the effective API base URL.
    ///
    /// In devmode: uses `api_base_url` if set (non-empty), otherwise
    /// falls back to `environment.base_url()`.
    /// Without devmode: always returns `environment.base_url()`.
    pub fn effective_base_url(&self) -> &str {
        #[cfg(feature = "devmode")]
        if let Some(ref url) = self.api_base_url {
            if !url.is_empty() {
                return url.as_str();
            }
        }
        self.environment.base_url()
    }

    /// Validate the configuration, panicking on invalid values.
    ///
    /// Checks:
    /// - `callback_url` must use HTTPS (except in sandbox mode).
    /// - `webhook_url`, if set, must use HTTPS (except in sandbox mode).
    ///
    /// # Panics
    ///
    /// Panics if any validation check fails. This is a startup-boundary
    /// function intended to be called once from `main()`.
    // Startup-boundary function: panics are acceptable here because this
    // is called once during initialization in main(). Invalid URLs must
    // fail fast with a clear error message.
    #[allow(clippy::panic)]
    pub fn validate(&self) {
        if matches!(self.environment, PlaidEnvironment::Production) {
            if !self.callback_url.starts_with("https://") {
                panic!(
                    "callback_url must use HTTPS in production, got: {}",
                    self.callback_url
                );
            }

            if let Some(ref url) = self.webhook_url {
                if !url.starts_with("https://") {
                    panic!("webhook_url must use HTTPS in production, got: {url}");
                }
            }
        }
    }
}

impl std::fmt::Debug for PlaidConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let mut s = f.debug_struct("PlaidConfig");
        #[cfg(feature = "devmode")]
        s.field("api_base_url", &self.api_base_url);
        s.field("client_id", &self.client_id)
            .field("secret", &"[REDACTED]")
            .field("environment", &self.environment)
            .field("country_code", &self.country_code)
            .field("language", &self.language)
            .field("grpc", &self.grpc)
            .field("store", &self.store)
            .field("commitment", &self.commitment)
            .field("tee", &self.tee)
            .field("callback_listen_address", &self.callback_listen_address)
            .field("callback_url", &self.callback_url)
            .field("webhook_url", &self.webhook_url)
            .field("consent", &self.consent)
            .field("institution_mapping", &self.institution_mapping)
            .finish()
    }
}

/// Consent service configuration.
///
/// # HOCON
///
/// ```hocon
/// consent {
///     max_confirmation_age_secs = 300
/// }
/// ```
#[derive(Debug, Clone, Deserialize)]
pub struct ConsentConfig {
    /// Maximum age in seconds for `user_confirmed_at` in `ExtendConsent`
    /// requests. Requests with older timestamps are rejected.
    ///
    /// Default: 300 (5 minutes).
    #[serde(default = "default_max_confirmation_age_secs")]
    pub max_confirmation_age_secs: u64,
}

impl Default for ConsentConfig {
    fn default() -> Self {
        Self {
            max_confirmation_age_secs: default_max_confirmation_age_secs(),
        }
    }
}

fn default_max_confirmation_age_secs() -> u64 {
    300
}

// ── Default value functions ───────────────────────────────────────────

fn default_callback_address() -> String {
    "[::1]:8081".to_string()
}

fn default_commitment_retention_days() -> u32 {
    21
}

fn default_sealing_key() -> String {
    "0000000000000000000000000000000000000000000000000000000000000000".to_string()
}

fn default_country_code() -> String {
    "US".to_string()
}

fn default_language() -> String {
    "en".to_string()
}

#[cfg(test)]
mod tests {
    use super::*;

    // ── PlaidEnvironment ─────────────────────────────────────────────

    #[test]
    fn test_sandbox_base_url() {
        let env = PlaidEnvironment::Sandbox;
        assert_eq!(env.base_url(), "https://sandbox.plaid.com");
    }

    #[test]
    fn test_production_base_url() {
        let env = PlaidEnvironment::Production;
        assert_eq!(env.base_url(), "https://production.plaid.com");
    }

    #[test]
    fn test_environment_default_is_sandbox() {
        let env = PlaidEnvironment::default();
        assert_eq!(env.base_url(), "https://sandbox.plaid.com");
    }

    #[test]
    fn test_environment_deserialize_sandbox() {
        let env: PlaidEnvironment = serde_json::from_str("\"sandbox\"").unwrap();
        assert_eq!(env.base_url(), "https://sandbox.plaid.com");
    }

    #[test]
    fn test_environment_deserialize_production() {
        let env: PlaidEnvironment = serde_json::from_str("\"production\"").unwrap();
        assert_eq!(env.base_url(), "https://production.plaid.com");
    }

    // ── StoreConfig ──────────────────────────────────────────────────

    #[test]
    fn test_store_config_default_is_inmemory() {
        let store = StoreConfig::default();
        assert!(matches!(store, StoreConfig::InMemory));
    }

    #[test]
    fn test_store_config_deserialize_rocksdb() {
        let store: StoreConfig =
            serde_json::from_str(r#"{"type": "rocksdb", "path": "/data/plaid"}"#).unwrap();
        match store {
            StoreConfig::RocksDb { path } => assert_eq!(path, "/data/plaid"),
            other => panic!("expected RocksDb, got: {other:?}"),
        }
    }

    // ── CommitmentConfig ─────────────────────────────────────────────

    #[test]
    fn test_commitment_default_retention_21_days() {
        let config = CommitmentConfig::default();
        assert_eq!(config.retention_days, 21);
    }

    // ── TeeConfig ────────────────────────────────────────────────────

    #[test]
    fn test_tee_default_sealing_key_is_all_zeros() {
        let config = TeeConfig::default();
        assert_eq!(config.sealing_key.len(), 64);
        assert!(config.sealing_key.chars().all(|c| c == '0'));
    }

    #[test]
    fn test_parse_sealing_key_valid() {
        let config = TeeConfig {
            sealing_key: "0102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f20"
                .to_string(),
        };
        let key = config.parse_sealing_key();
        assert_eq!(key[0], 0x01);
        assert_eq!(key[31], 0x20);
    }

    #[test]
    fn test_parse_sealing_key_all_zeros() {
        let config = TeeConfig::default();
        let key = config.parse_sealing_key();
        assert_eq!(key, [0u8; 32]);
    }

    #[test]
    #[should_panic(expected = "invalid tee.sealing_key hex")]
    fn test_parse_sealing_key_invalid_hex() {
        let config = TeeConfig {
            sealing_key: "not-valid-hex".to_string(),
        };
        config.parse_sealing_key();
    }

    #[test]
    #[should_panic(expected = "must be exactly 32 bytes")]
    fn test_parse_sealing_key_wrong_length() {
        let config = TeeConfig {
            sealing_key: "0102030405".to_string(), // 5 bytes instead of 32
        };
        config.parse_sealing_key();
    }

    // ── PlaidConfig Debug ────────────────────────────────────────────

    // ── PlaidConfig validation ────────────────────────────────────────

    fn make_config(
        env: PlaidEnvironment,
        callback_url: &str,
        webhook_url: Option<&str>,
    ) -> PlaidConfig {
        PlaidConfig {
            #[cfg(feature = "devmode")]
            api_base_url: None,
            client_id: "test".to_string(),
            secret: "test".to_string(),
            environment: env,
            country_code: "US".to_string(),
            language: "en".to_string(),
            grpc: GrpcServerConfig::default(),
            store: StoreConfig::default(),
            commitment: CommitmentConfig::default(),
            tee: TeeConfig::default(),
            callback_listen_address: "[::1]:8081".to_string(),
            callback_url: callback_url.to_string(),
            webhook_url: webhook_url.map(String::from),
            consent: ConsentConfig::default(),
            institution_mapping: HashMap::new(),
            management: ManagementConfig::default(),
        }
    }

    #[test]
    fn test_validate_sandbox_allows_http() {
        let config = make_config(
            PlaidEnvironment::Sandbox,
            "http://localhost:8081/callback",
            Some("http://localhost:9090/webhook"),
        );
        config.validate(); // should not panic
    }

    #[test]
    fn test_validate_production_https_passes() {
        let config = make_config(
            PlaidEnvironment::Production,
            "https://my-host.example.com/callback",
            Some("https://my-host.example.com/webhook"),
        );
        config.validate(); // should not panic
    }

    #[test]
    fn test_validate_production_no_webhook_passes() {
        let config = make_config(
            PlaidEnvironment::Production,
            "https://my-host.example.com/callback",
            None,
        );
        config.validate(); // should not panic
    }

    #[test]
    #[should_panic(expected = "callback_url must use HTTPS in production")]
    fn test_validate_production_http_callback_panics() {
        let config = make_config(
            PlaidEnvironment::Production,
            "http://insecure.example.com/callback",
            None,
        );
        config.validate();
    }

    #[test]
    #[should_panic(expected = "webhook_url must use HTTPS in production")]
    fn test_validate_production_http_webhook_panics() {
        let config = make_config(
            PlaidEnvironment::Production,
            "https://my-host.example.com/callback",
            Some("http://insecure.example.com/webhook"),
        );
        config.validate();
    }

    // ── PlaidConfig Debug ────────────────────────────────────────────

    #[test]
    fn test_plaid_config_debug_redacts_secret() {
        let config = PlaidConfig {
            #[cfg(feature = "devmode")]
            api_base_url: None,
            client_id: "test-client-id".to_string(),
            secret: "super-secret-value".to_string(),
            environment: PlaidEnvironment::default(),
            country_code: "US".to_string(),
            language: "en".to_string(),
            grpc: GrpcServerConfig::default(),
            store: StoreConfig::default(),
            commitment: CommitmentConfig::default(),
            tee: TeeConfig::default(),
            callback_listen_address: "[::1]:8081".to_string(),
            callback_url: "https://example.com/callback".to_string(),
            webhook_url: None,
            consent: ConsentConfig::default(),
            institution_mapping: HashMap::new(),
            management: ManagementConfig::default(),
        };

        let debug = format!("{config:?}");
        assert!(debug.contains("[REDACTED]"));
        assert!(!debug.contains("super-secret-value"));
        assert!(debug.contains("test-client-id"));
    }
}
