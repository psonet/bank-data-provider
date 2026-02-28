//! Application configuration for the Plaid data provider.
//!
//! Defines [`PlaidConfig`] — the top-level configuration loaded from
//! a HOCON config file. Covers Plaid API credentials, environment,
//! gRPC server settings, consent store backend, callback server address,
//! and BIC-to-institution mappings.

use std::collections::HashMap;

use bdp_grpc::config::GrpcServerConfig;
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
}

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
    /// Plaid API client ID (from the Plaid dashboard).
    pub client_id: String,

    /// Plaid API secret (from the Plaid dashboard).
    pub secret: String,

    /// Plaid environment: "sandbox" or "production".
    /// The API base URL is derived automatically from this.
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

    /// BIC-to-Plaid institution ID mapping.
    ///
    /// Same pattern as Yapily's institution mapping. When a consent is
    /// initialized with a BIC, this mapping resolves it to a Plaid
    /// institution_id for pre-selecting the bank in Plaid Link.
    #[serde(default)]
    pub institution_mapping: HashMap<String, InstitutionMappingEntry>,
}

impl std::fmt::Debug for PlaidConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PlaidConfig")
            .field("client_id", &self.client_id)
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
            .field("institution_mapping", &self.institution_mapping)
            .finish()
    }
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
