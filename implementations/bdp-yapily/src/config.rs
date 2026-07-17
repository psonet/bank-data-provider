//! Application configuration for the Yapily data provider.
//!
//! Defines [`YapilyConfig`] — the top-level configuration loaded from
//! a HOCON config file. Covers Yapily API credentials, gRPC server
//! settings, consent store backend, callback server address, and
//! institution mappings.

use std::collections::HashMap;
use std::path::Path;

use crate::integration::InstitutionEntry;
use anyhow::Context;
use bdp_core::integration::bank_identifier::{BankIdentifier, BankIdentifierScheme};
use bdp_core::integration::institution::{FinancialInstitution, InstitutionResolver};
use bdp_core::integration::institution_source;
use bdp_grpc::config::GrpcServerConfig;
use bdp_metrics::ManagementConfig;
use serde::Deserialize;

/// Configuration for the store backend.
///
/// Selects between in-memory (default, no persistence) and SQL
/// (persistent, Postgres-backed) storage.
#[derive(Debug, Clone, Deserialize)]
#[serde(tag = "type")]
pub enum StoreConfig {
    #[serde(rename = "inmemory")]
    InMemory,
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

impl Default for StoreConfig {
    fn default() -> Self {
        StoreConfig::InMemory
    }
}

/// Root configuration wrapper.
///
/// The HOCON file is expected to have a single top-level key `yapily`
/// containing the full [`YapilyConfig`].
///
/// ```hocon
/// yapily {
///     api_key = "..."
///     api_secret = "..."
///     ...
/// }
/// ```
#[derive(Clone, Deserialize)]
pub struct ConfigRoot {
    pub yapily: YapilyConfig,
}

impl std::fmt::Debug for ConfigRoot {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ConfigRoot")
            .field("yapily", &self.yapily)
            .finish()
    }
}

/// Full configuration for the Yapily data provider server.
#[derive(Clone, Deserialize)]
pub struct YapilyConfig {
    /// Yapily API base URL override (devmode only).
    ///
    /// When the `devmode` feature is enabled, this field allows
    /// overriding the production API URL (e.g. for mock servers).
    /// Defaults to `"https://api.yapily.com"`.
    #[cfg(feature = "devmode")]
    #[serde(default = "default_api_base_url")]
    pub api_base_url: String,

    /// Yapily API key (from the Yapily dashboard).
    pub api_key: String,

    /// Yapily API secret (from the Yapily dashboard).
    pub api_secret: String,

    // Provider identity served from the management `/info` endpoint for
    // provider discovery.
    /// Provider key (e.g. "yapily").
    pub name: String,
    /// Human-readable provider name.
    pub company_name: String,
    /// Provider config version tag.
    pub version: String,
    /// gRPC endpoint other services dial this provider on.
    pub service_endpoint: String,
    /// Price charged per consent.
    pub consent_price: f64,

    /// gRPC server configuration (listen address, HTTP/2 tuning, etc.).
    #[serde(default)]
    pub grpc: GrpcServerConfig,

    /// Consent store backend configuration.
    ///
    /// Defaults to in-memory if not specified.
    #[serde(default)]
    pub store: StoreConfig,

    /// Commitment tree configuration (retention, eviction).
    ///
    /// # HOCON
    ///
    /// ```hocon
    /// commitment {
    ///     retention_days = 21
    /// }
    /// ```
    #[serde(default)]
    pub commitment: CommitmentConfig,

    /// TEE (Trusted Execution Environment) configuration.
    ///
    /// Controls the local enclave sealing key used for deterministic
    /// key derivation (Ed25519 signing key + P-384 attestation key).
    ///
    /// # HOCON
    ///
    /// ```hocon
    /// tee {
    ///     sealing_key = "0000...0000"   # 64 hex chars = 32 bytes
    /// }
    /// ```
    #[serde(default)]
    pub tee: TeeConfig,

    /// Address for the HTTP callback server (consent redirect handler).
    ///
    /// Defaults to `[::1]:8081`.
    #[serde(default = "default_callback_address")]
    pub callback_listen_address: String,

    /// Public URL of the callback endpoint that Yapily will redirect
    /// the user to after completing bank authorization.
    ///
    /// This must be reachable from the user's browser and should point
    /// to the `/callback` route served by `callback_listen_address`.
    ///
    /// Example: `"https://my-host.example.com/callback"`
    pub callback_url: String,

    /// Transaction mutability strategy configuration.
    ///
    /// Controls how `is_mutable` is resolved for booked transactions.
    /// Defaults to `yapily_field` strategy with a 30-day age cutoff.
    #[serde(default)]
    pub mutability: MutabilityConfig,

    /// Account handling configuration (unsupported account-type denylist).
    #[serde(default)]
    pub accounts: AccountsConfig,

    /// Consent extension configuration (PSD2 SCA recency validation).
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

    /// Maps SRA bank IDs to Yapily institution entries.
    ///
    /// Each entry contains a Yapily institution ID and country code.
    ///
    /// Example:
    /// ```hocon
    /// institutions {
    ///     "my-bank" { institution_id = "modelo-sandbox", country_code = "GB" }
    /// }
    /// ```
    #[serde(default)]
    pub institutions: HashMap<String, InstitutionEntry>,

    /// Optional path to a pipeline-produced institutions CSV
    /// (header: `local_bank_id,provider_bank_id,country_code,name`) that
    /// replaces `institutions` — the two are mutually exclusive.
    ///
    /// Gated start: the file is read once by
    /// [`load_institutions_csv`](Self::load_institutions_csv) and any
    /// error must fail startup; updates require a restart.
    #[serde(default)]
    pub institutions_csv_path: Option<String>,

    /// Bank identifier scheme for this deployment.
    ///
    /// Determines how bank identifiers are resolved for transactions.
    /// Set in `resources/default.conf` (Yapily defaults to `bic`).
    ///
    /// # HOCON
    ///
    /// ```hocon
    /// bank_identifier_scheme = "bic"
    /// ```
    pub bank_identifier_scheme: BankIdentifierScheme,

    /// Repair MOD-97 check digits of otherwise well-formed IBANs before
    /// bank-identifier derivation.
    ///
    /// Yapily's UK Modelo sandbox returns IBANs that fail checksum
    /// validation; this gate exists only for such sandbox institutions and
    /// must never be enabled in production (every application is logged as
    /// a warning).
    ///
    /// # HOCON
    ///
    /// ```hocon
    /// fix_sandbox_iban_checksums = true
    /// ```
    #[serde(default)]
    pub fix_sandbox_iban_checksums: bool,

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

// ── Consent config ───────────────────────────────────────────────────

/// Configuration for the consent extension feature (PSD2 SCA).
///
/// Controls how the `user_confirmed_at` timestamp in `ExtendConsent`
/// requests is validated for recency (PSD2 RTS Article 10).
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

// ── Mutability strategy ────────────────────────────────────────────────

/// Strategy for determining whether a booked transaction is mutable.
///
/// Local to the Yapily provider. Controls how `is_mutable` is resolved
/// on transactions returned from the API.
///
/// # HOCON
///
/// ```hocon
/// mutability {
///     strategy = "yapily_field"   # or "pending_only"
///     immutable_after_days = 30
/// }
/// ```
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MutabilityStrategy {
    /// Only PENDING transactions are mutable. All BOOKED transactions
    /// are treated as immutable regardless of the `transactionMutability`
    /// field from the API.
    ///
    /// Use this when the bank never populates the mutability field and
    /// you want a lean snapshot that tracks only pending transactions.
    PendingOnly,

    /// Use Yapily's `transactionMutability` field for BOOKED transactions.
    /// Additionally, BOOKED transactions older than `immutable_after_days`
    /// are forced immutable even if the field does not say `"Immutable"`.
    ///
    /// This is the conservative default — a transaction is only
    /// considered immutable when the bank explicitly says so **or**
    /// the age cutoff is reached.
    YapilyField,
}

impl Default for MutabilityStrategy {
    fn default() -> Self {
        MutabilityStrategy::YapilyField
    }
}

/// Configuration for transaction mutability determination.
#[derive(Debug, Clone, Deserialize)]
pub struct MutabilityConfig {
    /// Which strategy to use for determining transaction mutability.
    #[serde(default)]
    pub strategy: MutabilityStrategy,

    /// For the `yapily_field` strategy: number of days after which
    /// a BOOKED transaction is forced immutable, regardless of the
    /// API's `transactionMutability` value.
    ///
    /// Ignored by the `pending_only` strategy.
    ///
    /// Default: 30
    #[serde(default = "default_immutable_after_days")]
    pub immutable_after_days: u32,
}

impl Default for MutabilityConfig {
    fn default() -> Self {
        Self {
            strategy: MutabilityStrategy::default(),
            immutable_after_days: default_immutable_after_days(),
        }
    }
}

// ── Accounts config ────────────────────────────────────────────────────

/// Configuration for account handling.
///
/// Holds the denylist of Yapily `accountType` values that carry no
/// transactions and should be filtered out of `list_accounts` (so they
/// never reach transaction loading). Values are the Yapily API codes in
/// SCREAMING_SNAKE form (see
/// <https://docs.yapily.com/api-reference/financial-data/get-account#response-data-account-type>).
///
/// The list is intentionally a free-form `Vec<String>`: new types can be
/// added from production alerts without a code change, and unknown/typo'd
/// values simply never match (the account stays visible and keeps alerting).
///
/// # HOCON
///
/// ```hocon
/// accounts {
///     unsupported_types = ["LOAN", "MORTGAGE", "MONEY_MARKET"]
/// }
/// ```
#[derive(Debug, Clone, Default, Deserialize)]
pub struct AccountsConfig {
    /// Yapily `accountType` codes to filter out of `list_accounts`.
    ///
    /// Empty here on purpose: the shipped denylist lives solely in the
    /// embedded `default.conf` (single source of truth), not in code.
    #[serde(default)]
    pub unsupported_types: Vec<String>,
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
#[derive(Clone, Deserialize)]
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

#[cfg(feature = "devmode")]
fn default_api_base_url() -> String {
    "https://api.yapily.com".to_string()
}

fn default_callback_address() -> String {
    "[::1]:8081".to_string()
}

fn default_immutable_after_days() -> u32 {
    30
}

fn default_commitment_retention_days() -> u32 {
    21
}

fn default_sealing_key() -> String {
    "0000000000000000000000000000000000000000000000000000000000000000".to_string()
}

impl YapilyConfig {
    /// Supported-institution list served by `ListSupportedInstitutions`.
    ///
    /// One entry per `institutions` key. Yapily tracks no institution
    /// name in its mapping, so `bank_name` is absent.
    pub fn supported_institutions(&self) -> Vec<FinancialInstitution> {
        self.institutions
            .iter()
            .map(|(bank_id, entry)| FinancialInstitution {
                local_bank_id: BankIdentifier::new(self.bank_identifier_scheme, bank_id.clone())
                    .to_wire_string(),
                provider_bank_id: entry.institution_id.clone(),
                country_code: entry.country_code.clone(),
                bank_name: None,
            })
            .collect()
    }

    /// Bank-selector resolver for consent initialization, backed by the
    /// same `institutions` mapping.
    pub fn institution_resolver(&self) -> InstitutionResolver {
        InstitutionResolver::new(
            self.institutions
                .iter()
                .map(|(bank_id, entry)| (bank_id.clone(), entry.institution_id.clone())),
        )
    }

    /// Gated start: when `institutions_csv_path` is set, replaces
    /// `institutions` with the CSV contents (names are dropped — Yapily
    /// entries carry none). Every row must use the configured
    /// `bank_identifier_scheme`, so the mapping keys stay raw identifiers
    /// exactly as with inline configuration.
    pub fn load_institutions_csv(&mut self) -> anyhow::Result<()> {
        let Some(path) = &self.institutions_csv_path else {
            return Ok(());
        };
        anyhow::ensure!(
            self.institutions.is_empty(),
            "yapily.institutions_csv_path and a non-empty yapily.institutions map \
             are mutually exclusive; configure exactly one institutions source"
        );
        let records = institution_source::load_institutions_csv(Path::new(path))?;
        self.institutions = records
            .into_iter()
            .map(|record| {
                anyhow::ensure!(
                    record.local_bank_id.scheme == self.bank_identifier_scheme,
                    "local_bank_id {} does not use the configured {} scheme",
                    record.local_bank_id,
                    self.bank_identifier_scheme,
                );
                let entry = InstitutionEntry {
                    institution_id: record.provider_bank_id,
                    country_code: record.country_code,
                };
                Ok((record.local_bank_id.value, entry))
            })
            .collect::<anyhow::Result<_>>()
            .with_context(|| format!("invalid institutions CSV {path}"))?;
        Ok(())
    }
}

// ── Debug impls with secret redaction (REQ-DP5) ──────────────────────

impl std::fmt::Debug for YapilyConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let mut s = f.debug_struct("YapilyConfig");
        #[cfg(feature = "devmode")]
        s.field("api_base_url", &self.api_base_url);
        s.field("api_key", &"[REDACTED]")
            .field("api_secret", &"[REDACTED]")
            .field("grpc", &self.grpc)
            .field("store", &self.store)
            .field("commitment", &self.commitment)
            .field("tee", &self.tee)
            .field("callback_listen_address", &self.callback_listen_address)
            .field("callback_url", &self.callback_url)
            .field("mutability", &self.mutability)
            .field("accounts", &self.accounts)
            .field("institutions", &self.institutions)
            .field("institutions_csv_path", &self.institutions_csv_path)
            .finish()
    }
}

impl std::fmt::Debug for TeeConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("TeeConfig")
            .field("sealing_key", &"[REDACTED]")
            .finish()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use hocon::HoconLoader;

    #[test]
    fn test_yapily_config_debug_redacts_secrets() {
        let config = YapilyConfig {
            #[cfg(feature = "devmode")]
            api_base_url: "https://api.yapily.com".to_string(),
            api_key: "super-secret-key".to_string(),
            api_secret: "super-secret-value".to_string(),
            name: "yapily".to_string(),
            company_name: "Yapily Ltd".to_string(),
            version: "v1".to_string(),
            service_endpoint: "test:50051".to_string(),
            consent_price: 0.20,
            grpc: GrpcServerConfig::default(),
            store: StoreConfig::default(),
            commitment: CommitmentConfig::default(),
            consent: ConsentConfig::default(),
            tee: TeeConfig::default(),
            management: ManagementConfig::default(),
            callback_listen_address: default_callback_address(),
            callback_url: "https://example.com/callback".to_string(),
            mutability: MutabilityConfig::default(),
            accounts: AccountsConfig::default(),
            institutions: HashMap::new(),
            institutions_csv_path: None,
            bank_identifier_scheme: BankIdentifierScheme::Dbc,
            fix_sandbox_iban_checksums: false,
        };

        let debug_output = format!("{config:?}");
        assert!(
            debug_output.contains("[REDACTED]"),
            "Debug output must contain [REDACTED]"
        );
        assert!(
            !debug_output.contains("super-secret-key"),
            "Debug output must NOT contain the actual api_key"
        );
        assert!(
            !debug_output.contains("super-secret-value"),
            "Debug output must NOT contain the actual api_secret"
        );
    }

    #[test]
    fn test_supported_institutions_maps_entries_with_country_region() {
        let mut institutions = HashMap::new();
        institutions.insert(
            "my-bank".to_string(),
            InstitutionEntry {
                institution_id: "modelo-sandbox".to_string(),
                country_code: "GB".to_string(),
            },
        );
        let config = YapilyConfig {
            #[cfg(feature = "devmode")]
            api_base_url: "https://api.yapily.com".to_string(),
            api_key: "test-key".to_string(),
            api_secret: "test-secret".to_string(),
            name: "yapily".to_string(),
            company_name: "Yapily Ltd".to_string(),
            version: "v1".to_string(),
            service_endpoint: "test:50051".to_string(),
            consent_price: 0.20,
            grpc: GrpcServerConfig::default(),
            store: StoreConfig::default(),
            commitment: CommitmentConfig::default(),
            consent: ConsentConfig::default(),
            tee: TeeConfig::default(),
            management: ManagementConfig::default(),
            callback_listen_address: default_callback_address(),
            callback_url: "https://example.com/callback".to_string(),
            mutability: MutabilityConfig::default(),
            accounts: AccountsConfig::default(),
            institutions,
            institutions_csv_path: None,
            bank_identifier_scheme: BankIdentifierScheme::Dbc,
            fix_sandbox_iban_checksums: false,
        };

        assert_eq!(
            config.supported_institutions(),
            vec![FinancialInstitution {
                local_bank_id: "dbc:my-bank".to_string(),
                provider_bank_id: "modelo-sandbox".to_string(),
                country_code: "GB".to_string(),
                bank_name: None,
            }]
        );

        let resolver = config.institution_resolver();
        assert_eq!(
            resolver.resolve(None, Some("modelo-sandbox")).unwrap(),
            "my-bank"
        );
    }

    // ── Institutions CSV (gated start) ───────────────────────────────

    fn csv_config(dir: &tempfile::TempDir, content: &str) -> YapilyConfig {
        let path = dir.path().join("institutions.csv");
        std::fs::write(&path, content).unwrap();
        YapilyConfig {
            #[cfg(feature = "devmode")]
            api_base_url: "https://api.yapily.com".to_string(),
            api_key: "test-key".to_string(),
            api_secret: "test-secret".to_string(),
            name: "yapily".to_string(),
            company_name: "Yapily Ltd".to_string(),
            version: "v1".to_string(),
            service_endpoint: "test:50051".to_string(),
            consent_price: 0.20,
            grpc: GrpcServerConfig::default(),
            store: StoreConfig::default(),
            commitment: CommitmentConfig::default(),
            consent: ConsentConfig::default(),
            tee: TeeConfig::default(),
            management: ManagementConfig::default(),
            callback_listen_address: default_callback_address(),
            callback_url: "https://example.com/callback".to_string(),
            mutability: MutabilityConfig::default(),
            accounts: AccountsConfig::default(),
            institutions: HashMap::new(),
            institutions_csv_path: Some(path.to_string_lossy().into_owned()),
            bank_identifier_scheme: BankIdentifierScheme::Bic,
            fix_sandbox_iban_checksums: false,
        }
    }

    #[test]
    fn test_load_institutions_csv_replaces_institutions() {
        let dir = tempfile::tempdir().unwrap();
        let mut config = csv_config(
            &dir,
            "local_bank_id,provider_bank_id,country_code,name\n\
             bic:NWBKGB2L,natwest-sandbox,GB,NatWest\n",
        );

        config.load_institutions_csv().unwrap();

        let entry = config.institutions.get("NWBKGB2L").unwrap();
        assert_eq!(entry.institution_id, "natwest-sandbox");
        assert_eq!(entry.country_code, "GB");

        // The derivations behave exactly as with an inline map; the CSV
        // name column is dropped (Yapily entries carry none).
        assert_eq!(
            config.supported_institutions(),
            vec![FinancialInstitution {
                local_bank_id: "bic:NWBKGB2L".to_string(),
                provider_bank_id: "natwest-sandbox".to_string(),
                country_code: "GB".to_string(),
                bank_name: None,
            }]
        );
        let resolver = config.institution_resolver();
        assert_eq!(
            resolver.resolve(None, Some("natwest-sandbox")).unwrap(),
            "NWBKGB2L"
        );
    }

    #[test]
    fn test_load_institutions_csv_rejects_scheme_mismatch() {
        let dir = tempfile::tempdir().unwrap();
        let mut config = csv_config(
            &dir,
            "local_bank_id,provider_bank_id,country_code,name\n\
             aba:021000021,natwest-sandbox,US,Chase\n",
        );

        let err = config.load_institutions_csv().unwrap_err();
        assert!(format!("{err:#}").contains("bic scheme"), "{err:#}");
    }

    #[test]
    fn test_load_institutions_csv_rejects_inline_institutions_alongside() {
        let dir = tempfile::tempdir().unwrap();
        let mut config = csv_config(
            &dir,
            "local_bank_id,provider_bank_id,country_code,name\n\
             bic:NWBKGB2L,natwest-sandbox,GB,\n",
        );
        config.institutions.insert(
            "my-bank".to_string(),
            InstitutionEntry {
                institution_id: "modelo-sandbox".to_string(),
                country_code: "GB".to_string(),
            },
        );

        let err = config.load_institutions_csv().unwrap_err();
        assert!(err.to_string().contains("mutually exclusive"), "{err}");
    }

    #[test]
    fn test_tee_config_debug_redacts_sealing_key() {
        let config = TeeConfig {
            sealing_key: "abcdef1234567890abcdef1234567890abcdef1234567890abcdef1234567890"
                .to_string(),
        };

        let debug_output = format!("{config:?}");
        assert!(
            debug_output.contains("[REDACTED]"),
            "Debug output must contain [REDACTED]"
        );
        assert!(
            !debug_output.contains("abcdef1234567890"),
            "Debug output must NOT contain the actual sealing key"
        );
    }

    #[test]
    fn test_parse_sealing_key_valid_hex() {
        let tee = TeeConfig {
            sealing_key: "0102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f20"
                .to_string(),
        };
        let key = tee.parse_sealing_key();
        assert_eq!(
            key,
            [
                0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e,
                0x0f, 0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17, 0x18, 0x19, 0x1a, 0x1b, 0x1c,
                0x1d, 0x1e, 0x1f, 0x20,
            ]
        );
    }

    #[test]
    #[should_panic(expected = "invalid tee.sealing_key hex")]
    fn test_parse_sealing_key_invalid_hex_special_chars() {
        let tee = TeeConfig {
            sealing_key: "not-valid-hex-chars!!".to_string(),
        };
        tee.parse_sealing_key();
    }

    #[test]
    #[should_panic(expected = "must be exactly 32 bytes")]
    fn test_parse_sealing_key_wrong_length_16_bytes() {
        // 16 bytes (32 hex chars) instead of 32 bytes (64 hex chars).
        let tee = TeeConfig {
            sealing_key: "0102030405060708090a0b0c0d0e0f10".to_string(),
        };
        tee.parse_sealing_key();
    }

    #[test]
    fn test_config_deserialization() {
        let hocon_str = r#"
            yapily {
                api_key = "test-key"
                api_secret = "test-secret"
                name = "yapily"
                company_name = "Yapily Ltd"
                version = "v1"
                service_endpoint = "test:50051"
                consent_price = 0.20
                callback_url = "https://example.com/callback"

                grpc {
                    host = "0.0.0.0"
                    port = 9090
                }

                store {
                    type = "inmemory"
                }

                commitment {
                    retention_days = 14
                }

                tee {
                    sealing_key = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
                }

                callback_listen_address = "0.0.0.0:8082"

                mutability {
                    strategy = "pending_only"
                    immutable_after_days = 15
                }

                institutions {
                    "my-bank" {
                        institution_id = "modelo-sandbox"
                        country_code = "GB"
                    }
                }

                bank_identifier_scheme = "bic"
            }
        "#;

        let root: ConfigRoot = HoconLoader::new()
            .load_str(hocon_str)
            .expect("failed to parse HOCON")
            .resolve()
            .expect("failed to resolve config");

        let config = root.yapily;
        assert_eq!(config.api_key, "test-key");
        assert_eq!(config.api_secret, "test-secret");
        assert_eq!(config.callback_url, "https://example.com/callback");
        assert_eq!(config.grpc.host, "0.0.0.0");
        assert_eq!(config.grpc.port, 9090);
        assert!(matches!(config.store, StoreConfig::InMemory));
        assert_eq!(config.commitment.retention_days, 14);
        assert_eq!(
            config.tee.sealing_key,
            "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
        );
        assert_eq!(config.callback_listen_address, "0.0.0.0:8082");
        assert_eq!(config.mutability.strategy, MutabilityStrategy::PendingOnly);
        assert_eq!(config.mutability.immutable_after_days, 15);
        // No default.conf base is layered here, so the denylist is empty.
        assert!(config.accounts.unsupported_types.is_empty());
        assert_eq!(config.institutions.len(), 1);
        let bank = config.institutions.get("my-bank").unwrap();
        assert_eq!(bank.institution_id, "modelo-sandbox");
        assert_eq!(bank.country_code, "GB");
    }

    #[test]
    fn test_accounts_unsupported_types_override() {
        let hocon_str = r#"
            yapily {
                api_key = "k"
                api_secret = "s"
                name = "yapily"
                company_name = "Yapily Ltd"
                version = "v1"
                service_endpoint = "test:50051"
                consent_price = 0.20
                callback_url = "https://example.com/callback"
                bank_identifier_scheme = "bic"

                accounts {
                    unsupported_types = ["LOAN", "SAVINGS"]
                }
            }
        "#;

        let root: ConfigRoot = HoconLoader::new()
            .load_str(hocon_str)
            .expect("failed to parse HOCON")
            .resolve()
            .expect("failed to resolve config");

        assert_eq!(
            root.yapily.accounts.unsupported_types,
            vec!["LOAN".to_string(), "SAVINGS".to_string()]
        );
    }
}
