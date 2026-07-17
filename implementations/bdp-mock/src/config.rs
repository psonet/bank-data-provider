//! Application configuration for the mock bank data provider.
//!
//! Defines [`MockConfig`] — the top-level configuration loaded from
//! a HOCON config file. Covers gRPC server settings, consent/snapshot
//! store backend, consent page server address, bank data store
//! connection settings, and data generation parameters.

use std::collections::HashMap;
use std::path::Path;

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
/// (PostgreSQL or MySQL).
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
    /// Connection pool size (default: 16).
    #[serde(default = "default_pool_size")]
    pub pool_size: u32,

    /// Connection idle timeout in seconds (default: 300).
    #[serde(default = "default_pool_idle_timeout")]
    pub pool_idle_timeout: u64,

    /// Background cleanup task interval in seconds (default: 300).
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
/// The HOCON file is expected to have a single top-level key `mock`
/// containing the full [`MockConfig`].
///
/// ```hocon
/// mock {
///     grpc { ... }
///     store { ... }
///     ...\
/// }
/// ```
#[derive(Debug, Clone, Deserialize)]
pub struct ConfigRoot {
    pub mock: MockConfig,
}

/// One institution entry in the mock's bank-id → institution map.
#[derive(Debug, Clone, Deserialize)]
pub struct InstitutionEntry {
    /// Mock institution id (e.g. `"mock-institution"`).
    pub institution_id: String,
    /// ISO 3166-1 alpha-2 country code.
    pub country_code: String,
}

/// Full configuration for the mock bank data provider server.
#[derive(Debug, Clone, Deserialize)]
pub struct MockConfig {
    // Provider identity served from the management `/info` endpoint for
    // provider discovery.
    /// Provider key (e.g. "mock").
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

    /// Consent/snapshot store backend configuration.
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

    /// Address for the HTTP consent page server to bind to.
    ///
    /// Defaults to `[::1]:8081`.
    #[serde(default = "default_consent_address")]
    pub consent_listen_address: String,

    /// Public base URL where the consent page is reachable by the user's browser.
    ///
    /// Used to construct `authorization_url` values returned to clients.
    /// When not set, falls back to `http://{consent_listen_address}`.
    #[serde(default)]
    pub consent_public_url: Option<String>,

    /// PostgreSQL connection string for generated bank data storage.
    #[serde(default = "default_bank_data_connection_string")]
    pub bank_data_connection_string: String,

    /// SQL pool configuration for bank data store.
    #[serde(default)]
    pub bank_data_sql: SqlStoreConfig,

    /// Display name for the mock bank.
    #[serde(default = "default_bank_name")]
    pub bank_name: String,

    /// Supported bank IDs. If empty, all bank IDs are accepted.
    #[serde(default)]
    pub supported_banks: Vec<String>,

    /// Institutions advertised via `ListSupportedInstitutions`, keyed by
    /// bank ID. Deployments render one entry per configured bank;
    /// consent validation is governed separately by `supported_banks`.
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

    /// Data generation configuration.
    #[serde(default)]
    pub generation: DataGenerationConfig,

    /// Interval in seconds between transaction generation background job runs.
    #[serde(default = "default_generation_job_interval_secs")]
    pub generation_job_interval_secs: u64,

    /// Interval in seconds between settlement background job runs.
    #[serde(default = "default_settlement_job_interval_secs")]
    pub settlement_job_interval_secs: u64,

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

impl MockConfig {
    /// Returns the public base URL for the consent page.
    ///
    /// If `consent_public_url` is set, returns it (with any trailing `/` stripped).
    /// Otherwise falls back to `http://{consent_listen_address}`.
    pub fn effective_consent_url(&self) -> String {
        match &self.consent_public_url {
            Some(url) => url.trim_end_matches('/').to_string(),
            None => format!("http://{}", self.consent_listen_address),
        }
    }

    /// Supported-institution list served by `ListSupportedInstitutions`.
    ///
    /// One entry per `institutions` key. The bic scheme mirrors the
    /// constant identifier the mock integration resolves for accounts.
    pub fn supported_institutions(&self) -> Vec<FinancialInstitution> {
        self.institutions
            .iter()
            .map(|(bank_id, entry)| FinancialInstitution {
                local_bank_id: BankIdentifier::new(BankIdentifierScheme::Bic, bank_id.clone())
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
    /// `institutions` with the CSV contents (names are dropped — mock
    /// entries carry none). Every row must use the bic scheme the mock
    /// hardcodes, so the mapping keys stay raw identifiers exactly as
    /// with inline configuration.
    pub fn load_institutions_csv(&mut self) -> anyhow::Result<()> {
        let Some(path) = &self.institutions_csv_path else {
            return Ok(());
        };
        anyhow::ensure!(
            self.institutions.is_empty(),
            "mock.institutions_csv_path and a non-empty mock.institutions map \
             are mutually exclusive; configure exactly one institutions source"
        );
        let records = institution_source::load_institutions_csv(Path::new(path))?;
        self.institutions = records
            .into_iter()
            .map(|record| {
                anyhow::ensure!(
                    record.local_bank_id.scheme == BankIdentifierScheme::Bic,
                    "local_bank_id {} does not use the bic scheme the mock provider requires",
                    record.local_bank_id,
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

/// Configuration for mock data generation.
///
/// Controls the ranges for randomly generated accounts, transactions,
/// amounts, dates, and pending transaction ratios.
#[derive(Debug, Clone, Deserialize)]
pub struct DataGenerationConfig {
    /// Minimum number of accounts to generate per consent.
    #[serde(default = "default_min_accounts")]
    pub min_accounts: u32,

    /// Maximum number of accounts to generate per consent.
    #[serde(default = "default_max_accounts")]
    pub max_accounts: u32,

    /// Minimum number of transactions to generate per account.
    #[serde(default = "default_min_transactions")]
    pub min_transactions: u32,

    /// Maximum number of transactions to generate per account.
    #[serde(default = "default_max_transactions")]
    pub max_transactions: u32,

    /// Minimum transaction amount.
    #[serde(default = "default_min_amount")]
    pub min_amount: f64,

    /// Maximum transaction amount.
    #[serde(default = "default_max_amount")]
    pub max_amount: f64,

    /// Number of days to span for generated transaction dates.
    #[serde(default = "default_date_range_days")]
    pub date_range_days: u32,

    /// Fraction of transactions that should be pending (0.0 to 1.0).
    #[serde(default = "default_pending_ratio")]
    pub pending_ratio: f64,

    /// Fraction of transactions that are funding/income (0.0 to 1.0).
    ///
    /// Funding transactions have `is_spending = false` and use income
    /// source names (salary, refund, interest, etc.) instead of merchants.
    #[serde(default = "default_funding_ratio")]
    pub funding_ratio: f64,

    /// ISO 4217 currency code for generated transactions.
    #[serde(default = "default_currency")]
    pub currency: String,

    /// Minimum number of days for a pending transaction to settle.
    #[serde(default = "default_min_settlement_days")]
    pub min_settlement_days: u32,

    /// Maximum number of days for a pending transaction to settle.
    #[serde(default = "default_max_settlement_days")]
    pub max_settlement_days: u32,

    /// Probability that a pending transaction gets cancelled instead of posted (0.0 to 1.0).
    #[serde(default = "default_cancel_probability")]
    pub cancel_probability: f64,

    /// Minimum number of transactions to generate per account per day (ongoing generation).
    #[serde(default = "default_min_transactions_per_day")]
    pub min_transactions_per_day: u32,

    /// Maximum number of transactions to generate per account per day (ongoing generation).
    #[serde(default = "default_max_transactions_per_day")]
    pub max_transactions_per_day: u32,

    /// Number of days of historical transactions to generate when a consent is authorized.
    #[serde(default = "default_initial_history_days")]
    pub initial_history_days: u32,

    /// Number of days of future transactions to generate when a consent is authorized.
    #[serde(default = "default_initial_future_days")]
    pub initial_future_days: u32,
}

impl Default for DataGenerationConfig {
    fn default() -> Self {
        Self {
            min_accounts: default_min_accounts(),
            max_accounts: default_max_accounts(),
            min_transactions: default_min_transactions(),
            max_transactions: default_max_transactions(),
            min_amount: default_min_amount(),
            max_amount: default_max_amount(),
            date_range_days: default_date_range_days(),
            pending_ratio: default_pending_ratio(),
            funding_ratio: default_funding_ratio(),
            currency: default_currency(),
            min_settlement_days: default_min_settlement_days(),
            max_settlement_days: default_max_settlement_days(),
            cancel_probability: default_cancel_probability(),
            min_transactions_per_day: default_min_transactions_per_day(),
            max_transactions_per_day: default_max_transactions_per_day(),
            initial_history_days: default_initial_history_days(),
            initial_future_days: default_initial_future_days(),
        }
    }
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

    /// How many days a consent is valid for after authorization.
    ///
    /// After this period, the consent expires and must be recovered
    /// (reauthorized) to resume data generation.
    ///
    /// Default: 30 days.
    #[serde(default = "default_consent_duration_days")]
    pub consent_duration_days: u32,

    /// How many minutes an authorization URL is valid for.
    ///
    /// After this period, the URL expires and a new consent must be
    /// initialized (or recovered) to get a fresh URL.
    ///
    /// Default: 30 minutes.
    #[serde(default = "default_authorization_url_expiration_mins")]
    pub authorization_url_expiration_mins: u64,
}

impl Default for ConsentConfig {
    fn default() -> Self {
        Self {
            max_confirmation_age_secs: default_max_confirmation_age_secs(),
            consent_duration_days: default_consent_duration_days(),
            authorization_url_expiration_mins: default_authorization_url_expiration_mins(),
        }
    }
}

fn default_max_confirmation_age_secs() -> u64 {
    300
}

fn default_consent_duration_days() -> u32 {
    30
}

fn default_authorization_url_expiration_mins() -> u64 {
    30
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

fn default_consent_address() -> String {
    "[::1]:8081".to_string()
}

fn default_bank_data_connection_string() -> String {
    "postgresql://localhost:5432/mock_bank".to_string()
}

fn default_generation_job_interval_secs() -> u64 {
    3600
}

fn default_settlement_job_interval_secs() -> u64 {
    3600
}

fn default_bank_name() -> String {
    "Mock Bank".to_string()
}

fn default_min_accounts() -> u32 {
    1
}

fn default_max_accounts() -> u32 {
    5
}

fn default_min_transactions() -> u32 {
    20
}

fn default_max_transactions() -> u32 {
    90
}

fn default_min_amount() -> f64 {
    1.00
}

fn default_max_amount() -> f64 {
    75.00
}

fn default_date_range_days() -> u32 {
    90
}

fn default_pending_ratio() -> f64 {
    0.05
}

fn default_funding_ratio() -> f64 {
    0.15
}

fn default_currency() -> String {
    "GBP".to_string()
}

fn default_min_settlement_days() -> u32 {
    1
}

fn default_max_settlement_days() -> u32 {
    5
}

fn default_cancel_probability() -> f64 {
    0.05
}

fn default_min_transactions_per_day() -> u32 {
    3
}

fn default_max_transactions_per_day() -> u32 {
    12
}

fn default_initial_history_days() -> u32 {
    21
}

fn default_initial_future_days() -> u32 {
    2
}

fn default_commitment_retention_days() -> u32 {
    21
}

fn default_sealing_key() -> String {
    "0000000000000000000000000000000000000000000000000000000000000000".to_string()
}

#[cfg(test)]
mod tests {
    use hocon::HoconLoader;

    use super::*;

    fn load_config(hocon_str: &str) -> MockConfig {
        let root: ConfigRoot = HoconLoader::new()
            .load_str(hocon_str)
            .expect("failed to parse HOCON")
            .resolve()
            .expect("failed to resolve config");
        root.mock
    }

    #[test]
    fn test_supported_institutions_maps_entries() {
        let config = load_config(
            r#"
            mock {
                name = "mock"
                company_name = "Mock Bank"
                version = "v1"
                service_endpoint = "mock:50051"
                consent_price = 0.20
                institutions {
                    "MOCKAO01TST" {
                        institution_id = "mock-institution"
                        country_code = "AO"
                    }
                }
            }
            "#,
        );

        assert_eq!(
            config.supported_institutions(),
            vec![FinancialInstitution {
                local_bank_id: "bic:MOCKAO01TST".to_string(),
                provider_bank_id: "mock-institution".to_string(),
                country_code: "AO".to_string(),
                bank_name: None,
            }]
        );

        let resolver = config.institution_resolver();
        assert_eq!(
            resolver.resolve(None, Some("mock-institution")).unwrap(),
            "MOCKAO01TST"
        );
    }

    #[test]
    fn test_supported_institutions_empty_without_configured_institutions() {
        let config = load_config(
            r#"
            mock {
                name = "mock"
                company_name = "Mock Bank"
                version = "v1"
                service_endpoint = "mock:50051"
                consent_price = 0.20
            }
            "#,
        );
        assert!(config.supported_institutions().is_empty());
    }

    // ── Institutions CSV (gated start) ───────────────────────────────

    fn csv_config(dir: &tempfile::TempDir, content: &str) -> MockConfig {
        let path = dir.path().join("institutions.csv");
        std::fs::write(&path, content).unwrap();
        let mut config = load_config(
            r#"
            mock {
                name = "mock"
                company_name = "Mock Bank"
                version = "v1"
                service_endpoint = "mock:50051"
                consent_price = 0.20
            }
            "#,
        );
        config.institutions_csv_path = Some(path.to_string_lossy().into_owned());
        config
    }

    #[test]
    fn test_load_institutions_csv_replaces_institutions() {
        let dir = tempfile::tempdir().unwrap();
        let mut config = csv_config(
            &dir,
            "local_bank_id,provider_bank_id,country_code,name\n\
             bic:MOCKAO01TST,mock-institution,AO,Mock Bank\n",
        );

        config.load_institutions_csv().unwrap();

        assert_eq!(
            config.supported_institutions(),
            vec![FinancialInstitution {
                local_bank_id: "bic:MOCKAO01TST".to_string(),
                provider_bank_id: "mock-institution".to_string(),
                country_code: "AO".to_string(),
                bank_name: None,
            }]
        );
        let resolver = config.institution_resolver();
        assert_eq!(
            resolver.resolve(None, Some("mock-institution")).unwrap(),
            "MOCKAO01TST"
        );
    }

    #[test]
    fn test_load_institutions_csv_rejects_non_bic_scheme() {
        let dir = tempfile::tempdir().unwrap();
        let mut config = csv_config(
            &dir,
            "local_bank_id,provider_bank_id,country_code,name\n\
             aba:021000021,mock-institution,US,\n",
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
             bic:MOCKAO01TST,mock-institution,AO,\n",
        );
        config.institutions.insert(
            "MOCKAO02TST".to_string(),
            InstitutionEntry {
                institution_id: "other-institution".to_string(),
                country_code: "AO".to_string(),
            },
        );

        let err = config.load_institutions_csv().unwrap_err();
        assert!(err.to_string().contains("mutually exclusive"), "{err}");
    }
}
