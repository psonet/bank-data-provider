//! Application configuration for the Plaid data provider.
//!
//! Defines [`PlaidConfig`] — the top-level configuration loaded from
//! a HOCON config file. Covers Plaid API credentials, gRPC server
//! settings, consent store backend, callback server address, and
//! BIC-to-institution mappings.

use std::collections::HashMap;
use std::path::Path;

use anyhow::Context;
use bdp_grpc::config::GrpcServerConfig;
use bdp_integration::bank_identifier::{BankIdentifier, BankIdentifierScheme};
use bdp_integration::institution::{FinancialInstitution, InstitutionResolver};
use bdp_integration::institution_source;
use bdp_metrics::ManagementConfig;
use serde::Deserialize;

/// Plaid production API base URL.
///
/// This is the only supported API URL in release builds. In devmode
/// builds, `api_base_url` can override it (e.g. for mock servers).
const PLAID_PRODUCTION_BASE_URL: &str = "https://production.plaid.com";

/// Plaid-supported European country codes (ISO 3166-1 alpha-2).
///
/// This list mirrors Plaid Link's currently supported European
/// countries. GB is intentionally excluded — Plaid's "European
/// Union" set excludes it, and operators serving both should configure
/// two deployments. Update this constant (with a doc-comment link to
/// Plaid's supported-countries page) when Plaid expands coverage.
///
/// See: <https://plaid.com/docs/link/customization/#country-selection>
pub(crate) const EU_COUNTRY_CODES: [&str; 15] = [
    "IE", "FR", "ES", "NL", "DE", "IT", "PL", "DK", "NO", "SE", "EE", "LT", "LV", "PT", "BE",
];

// ── Store config ──────────────────────────────────────────────────────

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

// Hand-written `Debug` is mandatory: `sealing_key` is secret key material
// (all enclave keys derive from it), so `#[derive(Debug)]` would leak it
// into logs (DH-3). Update this impl in place rather than regenerating it.
impl std::fmt::Debug for TeeConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("TeeConfig")
            .field("sealing_key", &"[REDACTED]")
            .finish()
    }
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
///     "DEUTDEFF" { institution_id = "ins_3", country_code = "DE", name = "Deutsche Bank" }
/// }
/// ```
#[derive(Debug, Clone, Deserialize)]
pub struct InstitutionMappingEntry {
    /// Plaid institution_id (e.g., "ins_3").
    pub institution_id: String,
    /// ISO 3166-1 alpha-2 country code (e.g., "DE").
    pub country_code: String,
    /// Human-readable institution name (optional).
    pub name: Option<String>,
}

// ── Provider-controller sync config ───────────────────────────────────

/// Sync cadence read by external provider-discovery tooling. The provider
/// server does not use these values; they are modelled only so the shared
/// config (which carries them) deserializes under `deny_unknown_fields`.
#[derive(Debug, Clone, Default, Deserialize)]
pub struct ProviderSyncConfig {
    #[serde(default)]
    pub consent_sync_interval_seconds: u32,
    #[serde(default)]
    pub transaction_processing_sync_interval_seconds: u32,
    #[serde(default)]
    pub authorization_poll_interval_seconds: u32,
    #[serde(default)]
    pub authorization_poll_max_duration_seconds: u32,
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
///
/// `#[serde(deny_unknown_fields)]` is intentional (AR-1 / AR-2): a stale key
/// — e.g. the removed `country_code` / `bank_identifier_scheme` — must surface
/// as a clear startup error rather than be silently ignored. Every key the
/// shared config carries is therefore modelled here, including the
/// controller-owned identity fields and [`config`](Self::config).
#[derive(Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PlaidConfig {
    /// Plaid API base URL override (devmode only).
    ///
    /// When the `devmode` feature is enabled, this field allows
    /// overriding the production API URL (e.g. for mock servers or
    /// sandbox testing). When absent or empty, falls back to
    /// [`PLAID_PRODUCTION_BASE_URL`]. Defaults to `None`.
    #[cfg(feature = "devmode")]
    #[serde(default)]
    pub api_base_url: Option<String>,

    /// Plaid API client ID (from the Plaid dashboard).
    pub client_id: String,

    /// Plaid API secret (from the Plaid dashboard).
    pub secret: String,

    // Provider identity served from the management `/info` endpoint for
    // provider discovery.
    /// Provider key (e.g. "plaid").
    pub name: String,
    /// Human-readable provider name.
    pub company_name: String,
    /// Provider config version tag.
    pub version: String,
    /// gRPC endpoint other services dial this provider on.
    pub service_endpoint: String,
    /// Price charged per consent.
    pub consent_price: f64,

    /// Sync cadence consumed by the controller (see [`ProviderSyncConfig`]).
    #[serde(default)]
    pub config: ProviderSyncConfig,

    /// Deployment jurisdiction. Single source of truth for both the
    /// Plaid Link `country_codes` parameter and the bank-identifier
    /// scheme stamped on every consent.
    ///
    /// Accepted values:
    /// - `"US"` → `country_codes = ["US"]`, scheme `aba`
    /// - `"GB"` → `country_codes = ["GB"]`, scheme `dbc`
    /// - `"EU"` → `country_codes` = the 15-code Plaid EU list, scheme `dbc`
    /// - any individual code from the EU list → that single code, scheme `dbc`
    /// - anything else → rejected at startup by [`validate`](Self::validate).
    pub jurisdiction: String,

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

    /// Optional path to a pipeline-produced institutions CSV
    /// (header: `local_bank_id,provider_bank_id,country_code,name`) that
    /// replaces `institution_mapping` — the two are mutually exclusive.
    ///
    /// Gated start: the file is read once by
    /// [`load_institutions_csv`](Self::load_institutions_csv) and any
    /// error must fail startup; updates require a restart.
    #[serde(default)]
    pub institutions_csv_path: Option<String>,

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
    /// falls back to [`PLAID_PRODUCTION_BASE_URL`].
    /// Without devmode: always returns [`PLAID_PRODUCTION_BASE_URL`].
    pub fn effective_base_url(&self) -> &str {
        #[cfg(feature = "devmode")]
        if let Some(ref url) = self.api_base_url {
            if !url.is_empty() {
                return url.as_str();
            }
        }
        PLAID_PRODUCTION_BASE_URL
    }

    /// Supported-institution list served by `ListSupportedInstitutions`.
    ///
    /// One entry per `institution_mapping` key.
    pub fn supported_institutions(&self) -> Vec<FinancialInstitution> {
        let scheme = self.bank_identifier_scheme();
        self.institution_mapping
            .iter()
            .map(|(bank_id, entry)| FinancialInstitution {
                local_bank_id: BankIdentifier::new(scheme, bank_id.clone()).to_wire_string(),
                provider_bank_id: entry.institution_id.clone(),
                country_code: entry.country_code.clone(),
                bank_name: entry.name.clone(),
            })
            .collect()
    }

    /// Bank-selector resolver for consent initialization, backed by the
    /// same `institution_mapping`.
    pub fn institution_resolver(&self) -> InstitutionResolver {
        InstitutionResolver::new(
            self.institution_mapping
                .iter()
                .map(|(bank_id, entry)| (bank_id.clone(), entry.institution_id.clone())),
        )
    }

    /// Gated start: when `institutions_csv_path` is set, replaces
    /// `institution_mapping` with the CSV contents. Every row's scheme
    /// must match the jurisdiction-derived one, so the mapping keys stay
    /// raw identifiers exactly as with inline configuration.
    pub fn load_institutions_csv(&mut self) -> anyhow::Result<()> {
        let Some(path) = &self.institutions_csv_path else {
            return Ok(());
        };
        let records = institution_source::load_institutions_csv(Path::new(path))?;
        let scheme = self.bank_identifier_scheme();
        self.institution_mapping = records
            .into_iter()
            .map(|record| {
                anyhow::ensure!(
                    record.local_bank_id.scheme == scheme,
                    "local_bank_id {} does not use the {scheme} scheme derived from \
                     jurisdiction {:?}",
                    record.local_bank_id,
                    self.jurisdiction,
                );
                let entry = InstitutionMappingEntry {
                    institution_id: record.provider_bank_id,
                    country_code: record.country_code,
                    name: record.name,
                };
                Ok((record.local_bank_id.value, entry))
            })
            .collect::<anyhow::Result<_>>()
            .with_context(|| format!("invalid institutions CSV {path}"))?;
        Ok(())
    }

    /// ISO country codes to pass to Plaid as `country_codes` in
    /// `/link/token/create`. Order is stable for snapshot tests.
    ///
    /// `validate()` is responsible for rejecting unsupported jurisdictions
    /// at startup — this method panics via `unreachable!` only if it is
    /// invoked on a config that bypassed validation (a contract violation).
    pub fn country_codes(&self) -> Vec<&'static str> {
        match self.jurisdiction.as_str() {
            "US" => vec!["US"],
            "GB" => vec!["GB"],
            "EU" => EU_COUNTRY_CODES.to_vec(),
            code if EU_COUNTRY_CODES.contains(&code) => {
                // Re-borrow from the constant so the `'static` lifetime is preserved.
                let idx = EU_COUNTRY_CODES
                    .iter()
                    .position(|c| *c == code)
                    .expect("contains() succeeded above");
                vec![EU_COUNTRY_CODES[idx]]
            }
            // Unreachable — validate() rejects unsupported jurisdictions
            // at startup. Hit only as a contract violation in tests.
            other => unreachable!("unsupported jurisdiction passed validation: {other}"),
        }
    }

    /// Bank-identifier scheme derived from `jurisdiction`.
    ///
    /// `"US"` → [`BankIdentifierScheme::Aba`]. All other accepted
    /// jurisdictions → [`BankIdentifierScheme::Dbc`] (domestic bank code
    /// extracted from the IBAN's BBAN segment).
    pub fn bank_identifier_scheme(&self) -> BankIdentifierScheme {
        match self.jurisdiction.as_str() {
            "US" => BankIdentifierScheme::Aba,
            "GB" | "EU" => BankIdentifierScheme::Dbc,
            code if EU_COUNTRY_CODES.contains(&code) => BankIdentifierScheme::Dbc,
            other => unreachable!("unsupported jurisdiction passed validation: {other}"),
        }
    }

    /// Validate the configuration, panicking on invalid values.
    ///
    /// Checks:
    /// - `callback_url` must use HTTPS.
    /// - `webhook_url`, if set, must use HTTPS.
    /// - `jurisdiction` must be one of `"US"`, `"GB"`, `"EU"`, or one of
    ///   the 15 codes in [`EU_COUNTRY_CODES`].
    ///
    /// In devmode builds the HTTPS checks are skipped to allow HTTP URLs
    /// for local development and testing. The jurisdiction check is
    /// applied unconditionally because misconfiguration would corrupt
    /// the bank-identifier scheme even in development.
    ///
    /// # Panics
    ///
    /// Panics if any validation check fails. This is a startup-boundary
    /// function intended to be called once from `main()`.
    // Startup-boundary function: panics are acceptable here because this
    // is called once during initialization in main(). Invalid values must
    // fail fast with a clear error message.
    #[allow(clippy::panic)]
    pub fn validate(&self) {
        #[cfg(not(feature = "devmode"))]
        {
            if !self.callback_url.starts_with("https://") {
                panic!("callback_url must use HTTPS, got: {}", self.callback_url);
            }

            if let Some(ref url) = self.webhook_url {
                if !url.starts_with("https://") {
                    panic!("webhook_url must use HTTPS, got: {url}");
                }
            }
        }

        // Jurisdiction validation (applied in all build modes).
        let j = self.jurisdiction.as_str();
        let accepted = j == "US" || j == "GB" || j == "EU" || EU_COUNTRY_CODES.contains(&j);
        if !accepted {
            panic!(
                "plaid.jurisdiction = {j:?} is not supported. \
                 Accepted: \"US\", \"GB\", \"EU\", or one of {EU_COUNTRY_CODES:?}.",
            );
        }

        if self.institutions_csv_path.is_some() && !self.institution_mapping.is_empty() {
            panic!(
                "plaid.institutions_csv_path and a non-empty plaid.institution_mapping \
                 are mutually exclusive; configure exactly one institutions source",
            );
        }
    }
}

// Hand-written `Debug` is mandatory: switching to `#[derive(Debug)]`
// would print the raw `secret` value (DH-6 violation). Update this impl
// in place rather than regenerating it.
impl std::fmt::Debug for PlaidConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let mut s = f.debug_struct("PlaidConfig");
        #[cfg(feature = "devmode")]
        s.field("api_base_url", &self.api_base_url);
        s.field("client_id", &self.client_id)
            .field("secret", &"[REDACTED]")
            .field("jurisdiction", &self.jurisdiction)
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
            .field("institutions_csv_path", &self.institutions_csv_path)
            .field("management", &self.management)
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

    /// Default consent expiration period in days.
    ///
    /// Applied when Plaid does not return a `consent_expiration_time`
    /// for the Item. Most Plaid institutions do not provide this field;
    /// this fallback is applied at authorization.
    ///
    /// Default: 180 days.
    #[serde(default = "default_consent_expiration_days")]
    pub default_consent_expiration_days: u64,
}

impl Default for ConsentConfig {
    fn default() -> Self {
        Self {
            max_confirmation_age_secs: default_max_confirmation_age_secs(),
            default_consent_expiration_days: default_consent_expiration_days(),
        }
    }
}

fn default_max_confirmation_age_secs() -> u64 {
    300
}

fn default_consent_expiration_days() -> u64 {
    180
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

fn default_language() -> String {
    "en".to_string()
}

#[cfg(test)]
mod tests {
    use super::*;

    // ── Effective base URL ─────────────────────────────────────────────

    #[test]
    fn test_effective_base_url_is_production() {
        let config = make_config("https://example.com/callback", None);
        assert_eq!(config.effective_base_url(), "https://production.plaid.com");
    }

    // ── Supported institutions ───────────────────────────────────────

    #[test]
    fn test_supported_institutions_maps_entries_with_per_institution_country() {
        let mut config = make_config_with_jurisdiction("https://example.com/callback", None, "EU");
        config.institution_mapping.insert(
            "DEUTDEFF".to_string(),
            InstitutionMappingEntry {
                institution_id: "ins_3".to_string(),
                country_code: "DE".to_string(),
                name: Some("Deutsche Bank".to_string()),
            },
        );
        config.institution_mapping.insert(
            "BNPAFRPP".to_string(),
            InstitutionMappingEntry {
                institution_id: "ins_9".to_string(),
                country_code: "FR".to_string(),
                name: None,
            },
        );

        let mut institutions = config.supported_institutions();
        institutions.sort();

        // The country code comes from each entry, not the EU-wide
        // deployment jurisdiction; the jurisdiction only picks the
        // local bank id scheme (EU → dbc).
        assert_eq!(
            institutions,
            vec![
                FinancialInstitution {
                    local_bank_id: "dbc:BNPAFRPP".to_string(),
                    provider_bank_id: "ins_9".to_string(),
                    country_code: "FR".to_string(),
                    bank_name: None,
                },
                FinancialInstitution {
                    local_bank_id: "dbc:DEUTDEFF".to_string(),
                    provider_bank_id: "ins_3".to_string(),
                    country_code: "DE".to_string(),
                    bank_name: Some("Deutsche Bank".to_string()),
                },
            ]
        );
    }

    #[test]
    fn test_supported_institutions_us_jurisdiction_uses_aba_scheme() {
        let mut config = make_config_with_jurisdiction("https://example.com/callback", None, "US");
        config.institution_mapping.insert(
            "021000021".to_string(),
            InstitutionMappingEntry {
                institution_id: "ins_1".to_string(),
                country_code: "US".to_string(),
                name: Some("JPMorgan Chase".to_string()),
            },
        );

        assert_eq!(
            config.supported_institutions(),
            vec![FinancialInstitution {
                local_bank_id: "aba:021000021".to_string(),
                provider_bank_id: "ins_1".to_string(),
                country_code: "US".to_string(),
                bank_name: Some("JPMorgan Chase".to_string()),
            }]
        );
    }

    #[test]
    fn test_supported_institutions_empty_without_mapping() {
        let config = make_config("https://example.com/callback", None);
        assert!(config.supported_institutions().is_empty());
    }

    #[test]
    fn test_institution_resolver_resolves_institution_id() {
        let mut config = make_config("https://example.com/callback", None);
        config.institution_mapping.insert(
            "DEUTDEFF".to_string(),
            InstitutionMappingEntry {
                institution_id: "ins_3".to_string(),
                country_code: "DE".to_string(),
                name: None,
            },
        );

        let resolver = config.institution_resolver();
        assert_eq!(resolver.resolve(None, Some("ins_3")).unwrap(), "DEUTDEFF");
    }

    // ── Institutions CSV (gated start) ───────────────────────────────

    fn write_csv(dir: &tempfile::TempDir, content: &str) -> String {
        let path = dir.path().join("institutions.csv");
        std::fs::write(&path, content).unwrap();
        path.to_string_lossy().into_owned()
    }

    #[test]
    fn test_load_institutions_csv_replaces_mapping() {
        let dir = tempfile::tempdir().unwrap();
        let mut config = make_config_with_jurisdiction("https://example.com/callback", None, "US");
        config.institutions_csv_path = Some(write_csv(
            &dir,
            "local_bank_id,provider_bank_id,country_code,name\n\
             aba:021000021,ins_56,US,Chase\n\
             aba:121000358,ins_127989,US,\n",
        ));

        config.load_institutions_csv().unwrap();

        assert_eq!(config.institution_mapping.len(), 2);
        let chase = &config.institution_mapping["021000021"];
        assert_eq!(chase.institution_id, "ins_56");
        assert_eq!(chase.country_code, "US");
        assert_eq!(chase.name.as_deref(), Some("Chase"));
        assert_eq!(config.institution_mapping["121000358"].name, None);

        // The derivations behave exactly as with an inline map.
        let resolver = config.institution_resolver();
        assert_eq!(resolver.resolve(None, Some("ins_56")).unwrap(), "021000021");
        let mut institutions = config.supported_institutions();
        institutions.sort();
        assert_eq!(institutions[0].local_bank_id, "aba:021000021");
        assert_eq!(institutions[0].provider_bank_id, "ins_56");
    }

    #[test]
    fn test_load_institutions_csv_gb_jurisdiction_uses_dbc_rows() {
        let dir = tempfile::tempdir().unwrap();
        let mut config = make_config_with_jurisdiction("https://example.com/callback", None, "GB");
        config.institutions_csv_path = Some(write_csv(
            &dir,
            "local_bank_id,provider_bank_id,country_code,name\n\
             dbc:GB:NWBK,ins_63,GB,NatWest\n",
        ));

        config.load_institutions_csv().unwrap();

        // The map key keeps the full dbc value, colon included, so the wire
        // form reconstructed by supported_institutions() round-trips.
        let entry = &config.institution_mapping["GB:NWBK"];
        assert_eq!(entry.institution_id, "ins_63");
        assert_eq!(
            config.supported_institutions(),
            vec![FinancialInstitution {
                local_bank_id: "dbc:GB:NWBK".to_string(),
                provider_bank_id: "ins_63".to_string(),
                country_code: "GB".to_string(),
                bank_name: Some("NatWest".to_string()),
            }]
        );
    }

    #[test]
    fn test_load_institutions_csv_rejects_scheme_mismatch() {
        let dir = tempfile::tempdir().unwrap();
        // bic rows in a US (aba) deployment must fail the gated start.
        let mut config = make_config_with_jurisdiction("https://example.com/callback", None, "US");
        config.institutions_csv_path = Some(write_csv(
            &dir,
            "local_bank_id,provider_bank_id,country_code,name\n\
             bic:BARCGB22,ins_1,GB,Barclays\n",
        ));

        let err = config.load_institutions_csv().unwrap_err();
        assert!(format!("{err:#}").contains("aba scheme"), "{err:#}");
    }

    #[test]
    fn test_load_institutions_csv_is_noop_without_path() {
        let mut config = make_config("https://example.com/callback", None);
        config.load_institutions_csv().unwrap();
        assert!(config.institution_mapping.is_empty());
    }

    #[test]
    #[should_panic(expected = "mutually exclusive")]
    fn test_validate_rejects_csv_path_with_inline_mapping() {
        let mut config = make_config("https://example.com/callback", None);
        config.institutions_csv_path = Some("/config/institutions.csv".to_string());
        config.institution_mapping.insert(
            "DEUTDEFF".to_string(),
            InstitutionMappingEntry {
                institution_id: "ins_3".to_string(),
                country_code: "DE".to_string(),
                name: None,
            },
        );
        config.validate();
    }

    // ── StoreConfig ──────────────────────────────────────────────────

    #[test]
    fn test_store_config_default_is_inmemory() {
        let store = StoreConfig::default();
        assert!(matches!(store, StoreConfig::InMemory));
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

    fn make_config(callback_url: &str, webhook_url: Option<&str>) -> PlaidConfig {
        make_config_with_jurisdiction(callback_url, webhook_url, "US")
    }

    fn make_config_with_jurisdiction(
        callback_url: &str,
        webhook_url: Option<&str>,
        jurisdiction: &str,
    ) -> PlaidConfig {
        PlaidConfig {
            #[cfg(feature = "devmode")]
            api_base_url: None,
            client_id: "test".to_string(),
            secret: "test".to_string(),
            jurisdiction: jurisdiction.to_string(),
            name: "plaid".to_string(),
            company_name: "Plaid".to_string(),
            version: "v1".to_string(),
            service_endpoint: "test:50051".to_string(),
            consent_price: 0.20,
            config: Default::default(),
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
            institutions_csv_path: None,
            management: ManagementConfig::default(),
        }
    }

    #[test]
    fn test_validate_https_passes() {
        let config = make_config(
            "https://my-host.example.com/callback",
            Some("https://my-host.example.com/webhook"),
        );
        config.validate(); // should not panic
    }

    #[test]
    fn test_validate_no_webhook_passes() {
        let config = make_config("https://my-host.example.com/callback", None);
        config.validate(); // should not panic
    }

    #[cfg(not(feature = "devmode"))]
    #[test]
    #[should_panic(expected = "callback_url must use HTTPS")]
    fn test_validate_http_callback_panics() {
        let config = make_config("http://insecure.example.com/callback", None);
        config.validate();
    }

    #[cfg(not(feature = "devmode"))]
    #[test]
    #[should_panic(expected = "webhook_url must use HTTPS")]
    fn test_validate_http_webhook_panics() {
        let config = make_config(
            "https://my-host.example.com/callback",
            Some("http://insecure.example.com/webhook"),
        );
        config.validate();
    }

    #[cfg(feature = "devmode")]
    #[test]
    fn test_validate_devmode_allows_http() {
        let config = make_config(
            "http://localhost:8081/callback",
            Some("http://localhost:9090/webhook"),
        );
        config.validate(); // should not panic in devmode
    }

    // ── PlaidConfig Debug ────────────────────────────────────────────

    /// P1-20: Updated `test_plaid_config_debug_redacts_secret`.
    ///
    /// The hand-written `Debug` impl must keep redacting `secret` and now
    /// must reference the new `jurisdiction` field instead of the removed
    /// `country_code` field.
    #[test]
    fn test_plaid_config_debug_redacts_secret() {
        let config = PlaidConfig {
            #[cfg(feature = "devmode")]
            api_base_url: None,
            client_id: "test-client-id".to_string(),
            secret: "super-secret-value".to_string(),
            jurisdiction: "US".to_string(),
            name: "plaid".to_string(),
            company_name: "Plaid".to_string(),
            version: "v1".to_string(),
            service_endpoint: "test:50051".to_string(),
            consent_price: 0.20,
            config: Default::default(),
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
            institutions_csv_path: None,
            management: ManagementConfig::default(),
        };

        let debug = format!("{config:?}");
        assert!(debug.contains("[REDACTED]"));
        assert!(!debug.contains("super-secret-value"));
        assert!(debug.contains("test-client-id"));
        assert!(debug.contains("jurisdiction"));
        assert!(!debug.contains("country_code"));
        // The hand-written impl must stay in sync with the struct: every
        // field is listed, including `management` (a regression guard — it
        // was previously omitted).
        assert!(debug.contains("management"));
    }

    /// P1-21: `Debug` impl must surface the actual `jurisdiction` value
    /// while still containing no trace of the removed legacy keys.
    #[test]
    fn test_plaid_config_debug_contains_jurisdiction_value() {
        let config = make_config_with_jurisdiction("https://example.com/callback", None, "DE");
        let debug = format!("{config:?}");
        assert!(debug.contains("jurisdiction"));
        assert!(debug.contains("\"DE\""));
        assert!(!debug.contains("country_code"));
        assert!(!debug.contains("bank_identifier_scheme"));
    }

    /// The `TeeConfig` `Debug` impl must redact the secret `sealing_key`
    /// rather than printing the raw key material (DH-3).
    #[test]
    fn test_tee_config_debug_redacts_sealing_key() {
        let config = TeeConfig {
            sealing_key: "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
                .to_string(),
        };
        let debug = format!("{config:?}");
        assert!(debug.contains("[REDACTED]"));
        assert!(!debug.contains("0123456789abcdef"));
    }

    // ── jurisdiction → country_codes() expansion ─────────────────────

    /// P1-01.
    #[test]
    fn test_country_codes_us() {
        let cfg = make_config_with_jurisdiction("https://example.com/callback", None, "US");
        assert_eq!(cfg.country_codes(), vec!["US"]);
    }

    /// P1-02.
    #[test]
    fn test_country_codes_gb() {
        let cfg = make_config_with_jurisdiction("https://example.com/callback", None, "GB");
        assert_eq!(cfg.country_codes(), vec!["GB"]);
    }

    /// P1-03: `"EU"` must expand to the exact 15-code Plaid EU list, in
    /// the documented order, with **no** GB.
    #[test]
    fn test_country_codes_eu_expands_to_15_codes() {
        let cfg = make_config_with_jurisdiction("https://example.com/callback", None, "EU");
        let expected: Vec<&'static str> = vec![
            "IE", "FR", "ES", "NL", "DE", "IT", "PL", "DK", "NO", "SE", "EE", "LT", "LV", "PT",
            "BE",
        ];
        assert_eq!(cfg.country_codes(), expected);
        assert_eq!(cfg.country_codes().len(), 15);
        assert!(
            !cfg.country_codes().iter().any(|c| *c == "GB"),
            "GB must NOT be in the EU expansion (per RFC + spec)",
        );
    }

    /// P1-04.
    #[test]
    fn test_country_codes_single_eu_code_de() {
        let cfg = make_config_with_jurisdiction("https://example.com/callback", None, "DE");
        assert_eq!(cfg.country_codes(), vec!["DE"]);
    }

    /// P1-05.
    #[test]
    fn test_country_codes_single_eu_code_fr() {
        let cfg = make_config_with_jurisdiction("https://example.com/callback", None, "FR");
        assert_eq!(cfg.country_codes(), vec!["FR"]);
    }

    // ── jurisdiction → bank_identifier_scheme() ──────────────────────

    /// P1-06.
    #[test]
    fn test_bank_identifier_scheme_us_is_aba() {
        let cfg = make_config_with_jurisdiction("https://example.com/callback", None, "US");
        assert_eq!(cfg.bank_identifier_scheme(), BankIdentifierScheme::Aba);
    }

    /// P1-07.
    #[test]
    fn test_bank_identifier_scheme_gb_is_dbc() {
        let cfg = make_config_with_jurisdiction("https://example.com/callback", None, "GB");
        assert_eq!(cfg.bank_identifier_scheme(), BankIdentifierScheme::Dbc);
    }

    /// P1-08.
    #[test]
    fn test_bank_identifier_scheme_eu_is_dbc() {
        let cfg = make_config_with_jurisdiction("https://example.com/callback", None, "EU");
        assert_eq!(cfg.bank_identifier_scheme(), BankIdentifierScheme::Dbc);
    }

    /// P1-09.
    #[test]
    fn test_bank_identifier_scheme_single_eu_code_is_dbc() {
        let cfg = make_config_with_jurisdiction("https://example.com/callback", None, "DE");
        assert_eq!(cfg.bank_identifier_scheme(), BankIdentifierScheme::Dbc);
    }

    // ── validate() panics for unsupported jurisdictions ──────────────

    /// P1-10.
    #[test]
    #[should_panic(expected = "is not supported")]
    fn test_validate_panics_on_unsupported_xx() {
        let cfg = make_config_with_jurisdiction("https://example.com/callback", None, "XX");
        cfg.validate();
    }

    /// P1-10b: panic message must include the offending value plus the
    /// accepted set so operators can fix the config without grepping the
    /// source.
    #[test]
    fn test_validate_panic_message_lists_accepted_jurisdictions() {
        let cfg = make_config_with_jurisdiction("https://example.com/callback", None, "XX");
        let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| cfg.validate()));
        let err = result.expect_err("validate() must panic on unsupported jurisdiction");
        let message = err
            .downcast_ref::<String>()
            .map(String::as_str)
            .or_else(|| err.downcast_ref::<&'static str>().copied())
            .expect("panic payload must be a string");
        assert!(
            message.contains("\"XX\""),
            "missing offending value: {message}"
        );
        assert!(
            message.contains("\"US\""),
            "missing US in accepted set: {message}"
        );
        assert!(
            message.contains("\"GB\""),
            "missing GB in accepted set: {message}"
        );
        assert!(
            message.contains("\"EU\""),
            "missing EU in accepted set: {message}"
        );
        assert!(
            message.contains("\"DE\""),
            "missing DE in accepted set: {message}"
        );
    }

    /// P1-11: 3-letter ISO codes are rejected; only alpha-2.
    #[test]
    #[should_panic(expected = "is not supported")]
    fn test_validate_panics_on_unsupported_gbr() {
        let cfg = make_config_with_jurisdiction("https://example.com/callback", None, "GBR");
        cfg.validate();
    }

    /// P1-12.
    #[test]
    #[should_panic(expected = "is not supported")]
    fn test_validate_panics_on_empty_jurisdiction() {
        let cfg = make_config_with_jurisdiction("https://example.com/callback", None, "");
        cfg.validate();
    }

    /// P1-13: lower-case must be rejected — strict comparison.
    #[test]
    #[should_panic(expected = "is not supported")]
    fn test_validate_panics_on_lowercase_us() {
        let cfg = make_config_with_jurisdiction("https://example.com/callback", None, "us");
        cfg.validate();
    }

    /// `validate()` succeeds across the whole accepted jurisdiction set.
    #[test]
    fn test_validate_accepts_all_documented_jurisdictions() {
        for jur in [
            "US", "GB", "EU", "IE", "FR", "ES", "NL", "DE", "IT", "PL", "DK", "NO", "SE", "EE",
            "LT", "LV", "PT", "BE",
        ] {
            let cfg = make_config_with_jurisdiction("https://example.com/callback", None, jur);
            cfg.validate();
        }
    }

    // ── HOCON deserialization ────────────────────────────────────────

    /// Helper: parse a HOCON snippet into [`ConfigRoot`].
    fn load_hocon(s: &str) -> Result<ConfigRoot, hocon::Error> {
        hocon::HoconLoader::new()
            .load_str(s)
            .and_then(|l| l.resolve())
    }

    /// Minimal HOCON envelope wrapping the contents of a `plaid { ... }`
    /// block. Tests pass just the body.
    fn hocon_envelope(plaid_body: &str) -> String {
        format!(
            r#"plaid {{
                client_id = "test"
                secret = "test"
                name = "plaid"
                company_name = "Plaid"
                version = "v1"
                service_endpoint = "test:50051"
                consent_price = 0.20
                callback_url = "https://example.com/callback"
                {plaid_body}
            }}"#,
        )
    }

    #[test]
    fn test_hocon_institutions_csv_path_deserializes() {
        let hocon = hocon_envelope(
            r#"jurisdiction = "US"
            institutions_csv_path = "/config/institutions.csv""#,
        );
        let root = load_hocon(&hocon).expect("institutions_csv_path must deserialize");
        assert_eq!(
            root.plaid.institutions_csv_path.as_deref(),
            Some("/config/institutions.csv")
        );
    }

    /// P1-14: legacy `country_code` key must be rejected at deserialization.
    #[test]
    fn test_hocon_legacy_country_code_fails_deserialization() {
        let hocon = hocon_envelope(
            r#"jurisdiction = "US"
            country_code = "US""#,
        );
        let err = load_hocon(&hocon)
            .err()
            .expect("legacy country_code must surface a deserialization error");
        let msg = err.to_string();
        assert!(
            msg.contains("country_code"),
            "error message must name the offending field; got: {msg}",
        );
        assert!(
            msg.contains("unknown field") || msg.contains("unknown"),
            "error must indicate an unknown field; got: {msg}",
        );
    }

    /// P1-15: legacy `bank_identifier_scheme` key must be rejected.
    #[test]
    fn test_hocon_legacy_bank_identifier_scheme_fails_deserialization() {
        let hocon = hocon_envelope(
            r#"jurisdiction = "US"
            bank_identifier_scheme = "aba""#,
        );
        let err = load_hocon(&hocon)
            .err()
            .expect("legacy bank_identifier_scheme must surface a deserialization error");
        let msg = err.to_string();
        assert!(
            msg.contains("bank_identifier_scheme"),
            "error message must name the offending field; got: {msg}",
        );
        assert!(
            msg.contains("unknown field") || msg.contains("unknown"),
            "error must indicate an unknown field; got: {msg}",
        );
    }

    /// The full shared config — controller-owned identity fields, the `config { … }`
    /// sync block, and per-bank `country_code` — must deserialize under
    /// `deny_unknown_fields` (these keys are now modelled, not rejected).
    #[test]
    fn test_full_shared_config_deserializes() {
        let hocon = hocon_envelope(
            r#"jurisdiction = "US"
            config {
                consent_sync_interval_seconds = 3600
                transaction_processing_sync_interval_seconds = 86400
                authorization_poll_interval_seconds = 5
                authorization_poll_max_duration_seconds = 900
            }
            institution_mapping {
                CHASUS33 {
                    country_code = "US"
                    institution_id = "ins_56"
                }
            }"#,
        );
        let root = load_hocon(&hocon).expect("full shared config must deserialize");
        root.plaid.validate();
        assert_eq!(root.plaid.name, "plaid");
        assert_eq!(root.plaid.consent_price, 0.20);
        assert_eq!(
            root.plaid
                .config
                .transaction_processing_sync_interval_seconds,
            86400
        );
        assert_eq!(
            root.plaid.institution_mapping["CHASUS33"].institution_id,
            "ins_56"
        );
    }

    /// P1-16.
    #[test]
    fn test_hocon_happy_path_jurisdiction_us() {
        let hocon = hocon_envelope(r#"jurisdiction = "US""#);
        let root = load_hocon(&hocon).expect("US must deserialize");
        assert_eq!(root.plaid.jurisdiction, "US");
        assert_eq!(root.plaid.country_codes(), vec!["US"]);
        assert_eq!(
            root.plaid.bank_identifier_scheme(),
            BankIdentifierScheme::Aba
        );
    }

    /// P1-17.
    #[test]
    fn test_hocon_happy_path_jurisdiction_gb() {
        let hocon = hocon_envelope(r#"jurisdiction = "GB""#);
        let root = load_hocon(&hocon).expect("GB must deserialize");
        assert_eq!(root.plaid.jurisdiction, "GB");
        assert_eq!(root.plaid.country_codes(), vec!["GB"]);
        assert_eq!(
            root.plaid.bank_identifier_scheme(),
            BankIdentifierScheme::Dbc
        );
    }

    /// P1-18.
    #[test]
    fn test_hocon_happy_path_jurisdiction_eu() {
        let hocon = hocon_envelope(r#"jurisdiction = "EU""#);
        let root = load_hocon(&hocon).expect("EU must deserialize");
        assert_eq!(root.plaid.jurisdiction, "EU");
        assert_eq!(root.plaid.country_codes().len(), 15);
        assert_eq!(
            root.plaid.bank_identifier_scheme(),
            BankIdentifierScheme::Dbc
        );
    }

    /// P1-19.
    #[test]
    fn test_hocon_happy_path_jurisdiction_de() {
        let hocon = hocon_envelope(r#"jurisdiction = "DE""#);
        let root = load_hocon(&hocon).expect("DE must deserialize");
        assert_eq!(root.plaid.jurisdiction, "DE");
        assert_eq!(root.plaid.country_codes(), vec!["DE"]);
        assert_eq!(
            root.plaid.bank_identifier_scheme(),
            BankIdentifierScheme::Dbc
        );
    }

    // ── P4: snapshot tests for resource configs ──────────────────────

    /// P4-01: the embedded `default.conf` deserializes under the new
    /// schema and yields `jurisdiction = "US"` with no legacy keys.
    ///
    /// `validate()` is intentionally NOT called here: `default.conf` ships
    /// with `callback_url = ""`, which the operator must override before
    /// `validate()` will accept the configuration. The snapshot test
    /// verifies only that the embedded HOCON parses against the new
    /// schema (i.e. release-sequencing constraint between P1 and P4 is
    /// upheld).
    #[test]
    fn test_default_conf_deserializes_with_new_schema() {
        let raw = include_str!("../resources/default.conf");
        let root = load_hocon(raw).expect("default.conf must deserialize against the new schema");

        assert_eq!(
            root.plaid.jurisdiction, "US",
            "default.conf should ship with jurisdiction = \"US\""
        );
        assert_eq!(
            root.plaid.country_codes(),
            vec!["US"],
            "default jurisdiction must expand to a single US country code",
        );
        assert_eq!(
            root.plaid.bank_identifier_scheme(),
            BankIdentifierScheme::Aba,
            "default jurisdiction US must derive scheme Aba",
        );

        // No legacy keys must appear at the root of the file.
        assert!(
            !raw.contains("country_code"),
            "default.conf must not contain the legacy `country_code` key",
        );
        assert!(
            !raw.contains("bank_identifier_scheme"),
            "default.conf must not contain the legacy `bank_identifier_scheme` key",
        );
    }

    /// P4-02: the operator-facing `config.example.conf` deserializes
    /// under the new schema and passes [`PlaidConfig::validate`].
    #[test]
    fn test_example_conf_deserializes_with_new_schema() {
        let raw = include_str!("../config.example.conf");
        let root =
            load_hocon(raw).expect("config.example.conf must deserialize against the new schema");

        assert_eq!(
            root.plaid.jurisdiction, "US",
            "config.example.conf ships with the US jurisdiction default",
        );
        // Validate the example file end-to-end: it ships with a
        // production-realistic HTTPS callback URL and a non-empty
        // jurisdiction, so `validate()` must accept it.
        root.plaid.validate();
    }

    /// P4-03: `config.example.conf` must carry the verbatim operator
    /// annotations mandated by the RFC (DevOps W3, Legal W1–W4).
    ///
    /// Asserting on substrings keeps the test resilient to non-semantic
    /// edits (whitespace, surrounding text) while protecting the four
    /// load-bearing phrases that legal review approved verbatim.
    #[test]
    fn test_example_conf_contains_required_comment_annotations() {
        let raw = include_str!("../config.example.conf");

        for needle in [
            "PREREQUISITE: Plaid Auth product",
            "Norway",
            "GDPR Art. 6",
            "secondary-use confirmation",
            "\"EU\" does NOT include GB",
        ] {
            assert!(
                raw.contains(needle),
                "config.example.conf must contain the required annotation {needle:?}",
            );
        }
    }
}
