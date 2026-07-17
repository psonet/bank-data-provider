//! Application configuration for the Teller data provider.
//!
//! Defines [`TellerConfig`] — the top-level configuration loaded from a HOCON
//! file. Covers Teller credentials (application id + mTLS certificate paths),
//! the hosted Teller Connect page, the webhook signing secret, gRPC/HTTP server
//! settings, the consent/commitment stores, and the bank-id → institution map.

use std::collections::HashMap;
use std::path::Path;

use anyhow::Context;
use base64::Engine;
use bdp_core::integration::bank_identifier::{BankIdentifier, BankIdentifierScheme};
use bdp_core::integration::institution::{FinancialInstitution, InstitutionResolver};
use bdp_core::integration::institution_source;
use bdp_grpc::config::GrpcServerConfig;
use bdp_metrics::ManagementConfig;
use serde::Deserialize;

use crate::integration::InstitutionEntry;

/// Store backend selection: in-memory (default) or SQL (Postgres-backed).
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

impl Default for StoreConfig {
    fn default() -> Self {
        StoreConfig::InMemory
    }
}

/// SQL-specific tuning options.
#[derive(Debug, Clone, Deserialize)]
pub struct SqlStoreConfig {
    #[serde(default = "default_pool_size")]
    pub pool_size: u32,
    #[serde(default = "default_pool_idle_timeout")]
    pub pool_idle_timeout: u64,
}

impl Default for SqlStoreConfig {
    fn default() -> Self {
        Self {
            pool_size: default_pool_size(),
            pool_idle_timeout: default_pool_idle_timeout(),
        }
    }
}

fn default_pool_size() -> u32 {
    16
}

fn default_pool_idle_timeout() -> u64 {
    300
}

/// Root wrapper: the HOCON file has a single top-level key `teller`.
#[derive(Clone, Deserialize)]
pub struct ConfigRoot {
    pub teller: TellerConfig,
}

impl std::fmt::Debug for ConfigRoot {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ConfigRoot")
            .field("teller", &self.teller)
            .finish()
    }
}

/// Full configuration for the Teller data provider server.
#[derive(Clone, Deserialize)]
pub struct TellerConfig {
    /// Teller API base URL override (devmode only). Production builds always
    /// use `https://api.teller.io`.
    #[cfg(feature = "devmode")]
    #[serde(default = "default_api_base_url")]
    pub api_base_url: String,

    /// Teller application id (from the Teller dashboard). Public — it is
    /// embedded into the hosted Teller Connect page.
    pub application_id: String,

    /// Teller environment: `sandbox`, `development`, or `production`.
    /// mTLS is mandatory outside `sandbox`.
    #[serde(default = "default_environment")]
    pub environment: String,

    /// Teller products requested at Connect enrollment. `verify` grants
    /// account/routing numbers via `/accounts/{id}/details`, which the
    /// per-account bank identifiers require — without it every account is
    /// filtered from the consent.
    #[serde(default = "default_products")]
    pub products: Vec<String>,

    /// Path to the Teller application certificate (PEM). Required outside
    /// `sandbox`.
    #[serde(default)]
    pub cert_pem_path: Option<String>,

    /// Path to the certificate's private key (PEM). Required outside `sandbox`.
    #[serde(default)]
    pub key_pem_path: Option<String>,

    /// Shared secret used to verify the `Teller-Signature` header on webhooks.
    #[serde(default)]
    pub webhook_signing_secret: String,

    /// Base64-encoded Ed25519 "Token Signing Key" from the Teller dashboard.
    ///
    /// When set, the Connect callback cryptographically verifies the enrollment
    /// signature (binding the access token to our per-consent nonce) before
    /// trusting it. Leave empty to skip signature verification (sandbox / when
    /// the nonce feature is not used).
    #[serde(default)]
    pub token_signing_key: String,

    // Provider identity served from the management `/info` endpoint.
    pub name: String,
    pub company_name: String,
    pub version: String,
    pub service_endpoint: String,
    pub consent_price: f64,

    /// gRPC server configuration.
    #[serde(default)]
    pub grpc: GrpcServerConfig,

    /// Consent/snapshot/commitment store backend.
    #[serde(default)]
    pub store: StoreConfig,

    /// Commitment tree retention.
    #[serde(default)]
    pub commitment: CommitmentConfig,

    /// TEE sealing key configuration.
    #[serde(default)]
    pub tee: TeeConfig,

    /// Bind address for the HTTP server hosting the Teller Connect page,
    /// callback, and webhook endpoints. Defaults to `[::1]:8081`.
    #[serde(default = "default_callback_address")]
    pub callback_listen_address: String,

    /// Public base URL of the hosted Teller Connect page. `initialize` returns
    /// `"{connect_base_url}/connect?consent_id=..."` as the authorization URL,
    /// and the page POSTs back to `"{connect_base_url}/callback"`.
    pub connect_base_url: String,

    /// How long a pending consent's authorization URL stays valid, in seconds.
    ///
    /// Teller Connect issues no server-side link expiry (it is a client-side
    /// widget), so this is a self-imposed TTL: it bounds how long a user has to
    /// finish enrollment and re-enables the duplicate-pending guard
    /// (`PendingConsentExists`) within the window. Default: 1800 (30 minutes).
    #[serde(default = "default_authorization_url_ttl_secs")]
    pub authorization_url_ttl_secs: u64,

    /// Consent service configuration (SCA recency window — unused by Teller but
    /// required by the shared orchestrator).
    #[serde(default)]
    pub consent: ConsentConfig,

    /// Maps SRA bank ids to Teller institution entries.
    #[serde(default)]
    pub institution_mapping: HashMap<String, InstitutionEntry>,

    /// Optional path to a pipeline-produced institutions CSV
    /// (header: `local_bank_id,provider_bank_id,country_code,name`) that
    /// replaces `institution_mapping` — the two are mutually exclusive.
    ///
    /// Gated start: the file is read once by
    /// [`load_institutions_csv`](Self::load_institutions_csv) and any
    /// error must fail startup; updates require a restart.
    #[serde(default)]
    pub institutions_csv_path: Option<String>,

    /// Bank identifier scheme. Teller is US-only, so this defaults to `aba`.
    #[serde(default = "default_bank_identifier_scheme")]
    pub bank_identifier_scheme: BankIdentifierScheme,

    /// Management HTTP interface (metrics + health).
    #[serde(default)]
    pub management: ManagementConfig,
}

impl TellerConfig {
    /// Supported-institution list served by `ListSupportedInstitutions`.
    ///
    /// One entry per `institution_mapping` key.
    pub fn supported_institutions(&self) -> Vec<FinancialInstitution> {
        self.institution_mapping
            .iter()
            .map(|(bank_id, entry)| FinancialInstitution {
                local_bank_id: BankIdentifier::new(self.bank_identifier_scheme, bank_id.clone())
                    .to_wire_string(),
                provider_bank_id: entry.institution_id.clone(),
                country_code: entry.country_code.clone(),
                bank_name: Some(entry.name.clone()),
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
    /// `institution_mapping` with the CSV contents. Every row must carry a
    /// name (Teller entries require one) and use the configured
    /// `bank_identifier_scheme`, so the mapping keys stay raw identifiers
    /// exactly as with inline configuration.
    pub fn load_institutions_csv(&mut self) -> anyhow::Result<()> {
        let Some(path) = &self.institutions_csv_path else {
            return Ok(());
        };
        let records = institution_source::load_institutions_csv(Path::new(path))?;
        self.institution_mapping = records
            .into_iter()
            .map(|record| {
                anyhow::ensure!(
                    record.local_bank_id.scheme == self.bank_identifier_scheme,
                    "local_bank_id {} does not use the configured {} scheme",
                    record.local_bank_id,
                    self.bank_identifier_scheme,
                );
                let name = record.name.with_context(|| {
                    format!(
                        "local_bank_id {} has no name; Teller institutions require one",
                        record.local_bank_id,
                    )
                })?;
                let entry = InstitutionEntry {
                    institution_id: record.provider_bank_id,
                    country_code: record.country_code,
                    name,
                };
                Ok((record.local_bank_id.value, entry))
            })
            .collect::<anyhow::Result<_>>()
            .with_context(|| format!("invalid institutions CSV {path}"))?;
        Ok(())
    }

    /// Validate configuration invariants at startup.
    pub fn validate(&self) -> anyhow::Result<()> {
        if self.connect_base_url.is_empty() {
            anyhow::bail!("teller.connect_base_url must be set");
        }
        if self.institutions_csv_path.is_some() && !self.institution_mapping.is_empty() {
            anyhow::bail!(
                "teller.institutions_csv_path and a non-empty teller.institution_mapping \
                 are mutually exclusive; configure exactly one institutions source"
            );
        }
        let is_sandbox = self.environment == "sandbox";
        // mTLS is mandatory in development and production.
        if !is_sandbox && (self.cert_pem_path.is_none() || self.key_pem_path.is_none()) {
            anyhow::bail!(
                "teller.cert_pem_path and teller.key_pem_path are required when \
                 environment is '{}' (mTLS is mandatory outside sandbox)",
                self.environment
            );
        }
        // The enrollment access token is POSTed back to connect_base_url, so it
        // must be HTTPS outside sandbox to keep the token off the wire — except
        // for a loopback host (http://localhost / 127.0.0.1 / [::1]), which never
        // leaves the machine and is a common local-dev carve-out.
        if !is_sandbox
            && !self.connect_base_url.starts_with("https://")
            && !is_loopback_http(&self.connect_base_url)
        {
            anyhow::bail!(
                "teller.connect_base_url must be https (or http://localhost for local dev) \
                 outside sandbox (got '{}')",
                self.connect_base_url
            );
        }
        // An empty signing secret would let anyone forge webhooks (HMAC with an
        // empty key is deterministic), so require one outside sandbox.
        if !is_sandbox && self.webhook_signing_secret.is_empty() {
            anyhow::bail!(
                "teller.webhook_signing_secret must be set when environment is '{}'",
                self.environment
            );
        }
        // Products are injected into the Connect page as a comma-separated
        // string, so names must stay unambiguous; `verify` is what grants the
        // account details every bank identifier derives from.
        if self.products.is_empty() {
            anyhow::bail!("teller.products must not be empty");
        }
        if let Some(bad) = self.products.iter().find(|p| {
            !p.chars()
                .all(|c| c.is_ascii_lowercase() || c == '_' || c == '.')
        }) {
            anyhow::bail!("teller.products contains an invalid product name: '{bad}'");
        }
        if !self
            .products
            .iter()
            .any(|p| p == "verify" || p == "verify.instant")
        {
            anyhow::bail!(
                "teller.products must include 'verify' (or 'verify.instant'); without it \
                 account details are inaccessible and every account is filtered from consents"
            );
        }
        Ok(())
    }

    /// Read and concatenate the client certificate and key into a single PEM
    /// blob suitable for `reqwest::Identity::from_pem`. Returns `None` when no
    /// certificate is configured (sandbox).
    pub fn load_client_cert_pem(&self) -> anyhow::Result<Option<Vec<u8>>> {
        match (&self.cert_pem_path, &self.key_pem_path) {
            (Some(cert_path), Some(key_path)) => {
                let mut pem = std::fs::read(cert_path).map_err(|e| {
                    anyhow::anyhow!("failed to read teller.cert_pem_path '{cert_path}': {e}")
                })?;
                if !pem.ends_with(b"\n") {
                    pem.push(b'\n');
                }
                let key = std::fs::read(key_path).map_err(|e| {
                    anyhow::anyhow!("failed to read teller.key_pem_path '{key_path}': {e}")
                })?;
                pem.extend_from_slice(&key);
                Ok(Some(pem))
            }
            _ => Ok(None),
        }
    }

    /// Parse the base64 `token_signing_key` into an Ed25519 verifying key.
    /// Returns `None` when the key is not configured (verification disabled).
    pub fn parse_token_signing_key(&self) -> anyhow::Result<Option<ed25519_dalek::VerifyingKey>> {
        if self.token_signing_key.is_empty() {
            return Ok(None);
        }
        let bytes = base64::engine::general_purpose::STANDARD
            .decode(self.token_signing_key.trim())
            .map_err(|e| anyhow::anyhow!("teller.token_signing_key is not valid base64: {e}"))?;
        let arr: [u8; 32] = bytes.as_slice().try_into().map_err(|_| {
            anyhow::anyhow!(
                "teller.token_signing_key must decode to 32 bytes (got {})",
                bytes.len()
            )
        })?;
        let key = ed25519_dalek::VerifyingKey::from_bytes(&arr).map_err(|e| {
            anyhow::anyhow!("teller.token_signing_key is not a valid Ed25519 key: {e}")
        })?;
        Ok(Some(key))
    }
}

/// True if `url` is `http://` pointing at a loopback host (`localhost`,
/// `127.0.0.1`, or `[::1]`), with an optional port and path. Used to permit
/// plain HTTP for local development while still requiring HTTPS for any host
/// that leaves the machine.
fn is_loopback_http(url: &str) -> bool {
    let Some(rest) = url.strip_prefix("http://") else {
        return false;
    };
    // Authority is everything before the first '/'.
    let authority = rest.split('/').next().unwrap_or("");
    // Extract the host, handling bracketed IPv6 (`[::1]:8081`) and `host:port`.
    let host = if let Some(after) = authority.strip_prefix('[') {
        after.split(']').next().unwrap_or("")
    } else {
        authority.split(':').next().unwrap_or("")
    };
    matches!(host, "localhost" | "127.0.0.1" | "::1")
}

// ── Consent config ───────────────────────────────────────────────────────────

#[derive(Debug, Clone, Deserialize)]
pub struct ConsentConfig {
    #[serde(default = "default_max_confirmation_age_secs")]
    pub max_confirmation_age_secs: u64,

    /// Validity assigned to an authorized consent. Teller enrollments have no
    /// expiry, so we set one ourselves to satisfy consumers that require it.
    #[serde(default = "default_consent_expiry_secs")]
    pub default_expiry_secs: u64,
}

impl Default for ConsentConfig {
    fn default() -> Self {
        Self {
            max_confirmation_age_secs: default_max_confirmation_age_secs(),
            default_expiry_secs: default_consent_expiry_secs(),
        }
    }
}

fn default_max_confirmation_age_secs() -> u64 {
    300
}

fn default_consent_expiry_secs() -> u64 {
    90 * 24 * 60 * 60 // 90 days
}

// ── Commitment config ─────────────────────────────────────────────────────────

#[derive(Debug, Clone, Deserialize)]
pub struct CommitmentConfig {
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

fn default_commitment_retention_days() -> u32 {
    21
}

// ── TEE config ────────────────────────────────────────────────────────────────

/// Sealing-key configuration for the local enclave (deterministic key
/// derivation; see RFC-0004).
#[derive(Clone, Deserialize)]
pub struct TeeConfig {
    /// 32-byte sealing key in hex (64 chars). Default all-zeros for dev only.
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
    /// Parse the hex sealing key into 32 bytes.
    ///
    /// # Panics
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

// ── Defaults ──────────────────────────────────────────────────────────────────

#[cfg(feature = "devmode")]
fn default_api_base_url() -> String {
    crate::client::DEFAULT_BASE_URL.to_string()
}

/// Default environment. Non-sandbox ("production") so that validation is strict
/// by default (`is_sandbox == false`): mTLS, HTTPS, and a webhook secret are
/// required unless the operator explicitly opts into `environment = "sandbox"`.
fn default_environment() -> String {
    "production".to_string()
}

fn default_products() -> Vec<String> {
    vec!["transactions".to_string(), "verify".to_string()]
}

fn default_callback_address() -> String {
    "[::1]:8081".to_string()
}

fn default_authorization_url_ttl_secs() -> u64 {
    1800 // 30 minutes
}

fn default_sealing_key() -> String {
    "0000000000000000000000000000000000000000000000000000000000000000".to_string()
}

fn default_bank_identifier_scheme() -> BankIdentifierScheme {
    BankIdentifierScheme::Aba
}

// ── Secret-redacting Debug impls ──────────────────────────────────────────────

impl std::fmt::Debug for TellerConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let mut s = f.debug_struct("TellerConfig");
        #[cfg(feature = "devmode")]
        s.field("api_base_url", &self.api_base_url);
        s.field("application_id", &self.application_id)
            .field("environment", &self.environment)
            .field("cert_pem_path", &self.cert_pem_path)
            .field("key_pem_path", &self.key_pem_path)
            .field("webhook_signing_secret", &"[REDACTED]")
            .field("token_signing_key", &self.token_signing_key)
            .field("grpc", &self.grpc)
            .field("store", &self.store)
            .field("commitment", &self.commitment)
            .field("tee", &self.tee)
            .field("callback_listen_address", &self.callback_listen_address)
            .field("connect_base_url", &self.connect_base_url)
            .field(
                "authorization_url_ttl_secs",
                &self.authorization_url_ttl_secs,
            )
            .field("institution_mapping", &self.institution_mapping)
            .field("institutions_csv_path", &self.institutions_csv_path)
            .field("bank_identifier_scheme", &self.bank_identifier_scheme)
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

    fn base_hocon() -> &'static str {
        r#"
            teller {
                application_id = "app_test"
                environment = "sandbox"
                name = "teller"
                company_name = "Teller"
                version = "v1"
                service_endpoint = "teller:50051"
                consent_price = 0.20
                connect_base_url = "https://example.com"
                institution_mapping {
                    "my-bank" { institution_id = "chase", country_code = "US", name = "Chase" }
                }
            }
        "#
    }

    #[test]
    fn parses_minimal_config_with_defaults() {
        let root: ConfigRoot = HoconLoader::new()
            .load_str(base_hocon())
            .unwrap()
            .resolve()
            .unwrap();
        let c = root.teller;
        assert_eq!(c.application_id, "app_test");
        assert_eq!(c.environment, "sandbox");
        assert!(matches!(c.store, StoreConfig::InMemory));
        assert_eq!(c.commitment.retention_days, 21);
        assert_eq!(c.bank_identifier_scheme, BankIdentifierScheme::Aba);
        assert_eq!(c.authorization_url_ttl_secs, 1800);
        assert_eq!(c.institution_mapping.len(), 1);
        let bank = c.institution_mapping.get("my-bank").unwrap();
        assert_eq!(bank.institution_id, "chase");
    }

    #[test]
    fn test_supported_institutions_maps_entries_with_us_region() {
        let root: ConfigRoot = HoconLoader::new()
            .load_str(base_hocon())
            .unwrap()
            .resolve()
            .unwrap();

        // base_hocon sets no bank_identifier_scheme, so the default (aba) applies.
        assert_eq!(
            root.teller.supported_institutions(),
            vec![FinancialInstitution {
                local_bank_id: "aba:my-bank".to_string(),
                provider_bank_id: "chase".to_string(),
                country_code: "US".to_string(),
                bank_name: Some("Chase".to_string()),
            }]
        );
    }

    #[test]
    fn test_institution_resolver_resolves_institution_id() {
        let root: ConfigRoot = HoconLoader::new()
            .load_str(base_hocon())
            .unwrap()
            .resolve()
            .unwrap();

        let resolver = root.teller.institution_resolver();
        assert_eq!(resolver.resolve(None, Some("chase")).unwrap(), "my-bank");
    }

    // ── Institutions CSV (gated start) ───────────────────────────────

    fn write_csv(dir: &tempfile::TempDir, content: &str) -> String {
        let path = dir.path().join("institutions.csv");
        std::fs::write(&path, content).unwrap();
        path.to_string_lossy().into_owned()
    }

    fn csv_config(dir: &tempfile::TempDir, content: &str) -> TellerConfig {
        let mut config = sandbox_config();
        config.institution_mapping.clear();
        config.institutions_csv_path = Some(write_csv(dir, content));
        config
    }

    #[test]
    fn load_institutions_csv_replaces_mapping() {
        let dir = tempfile::tempdir().unwrap();
        let mut config = csv_config(
            &dir,
            "local_bank_id,provider_bank_id,country_code,name\n\
             aba:021000021,chase,US,Chase\n",
        );

        config.load_institutions_csv().unwrap();

        let entry = config.institution_mapping.get("021000021").unwrap();
        assert_eq!(entry.institution_id, "chase");
        assert_eq!(entry.country_code, "US");
        assert_eq!(entry.name, "Chase");

        // The derivations behave exactly as with an inline map.
        assert_eq!(
            config.supported_institutions(),
            vec![FinancialInstitution {
                local_bank_id: "aba:021000021".to_string(),
                provider_bank_id: "chase".to_string(),
                country_code: "US".to_string(),
                bank_name: Some("Chase".to_string()),
            }]
        );
        let resolver = config.institution_resolver();
        assert_eq!(resolver.resolve(None, Some("chase")).unwrap(), "021000021");
    }

    #[test]
    fn load_institutions_csv_requires_a_name() {
        let dir = tempfile::tempdir().unwrap();
        let mut config = csv_config(
            &dir,
            "local_bank_id,provider_bank_id,country_code,name\n\
             aba:021000021,chase,US,\n",
        );

        let err = config.load_institutions_csv().unwrap_err();
        assert!(format!("{err:#}").contains("no name"), "{err:#}");
    }

    #[test]
    fn load_institutions_csv_rejects_scheme_mismatch() {
        let dir = tempfile::tempdir().unwrap();
        let mut config = csv_config(
            &dir,
            "local_bank_id,provider_bank_id,country_code,name\n\
             bic:BARCGB22,chase,GB,Barclays\n",
        );

        let err = config.load_institutions_csv().unwrap_err();
        assert!(format!("{err:#}").contains("aba scheme"), "{err:#}");
    }

    #[test]
    fn validate_rejects_csv_path_with_inline_mapping() {
        let mut config = sandbox_config();
        config.institutions_csv_path = Some("/config/institutions.csv".to_string());

        let err = config.validate().unwrap_err();
        assert!(err.to_string().contains("mutually exclusive"), "{err}");
    }

    #[test]
    fn institutions_csv_path_deserializes() {
        let hocon = r#"
            teller {
                application_id = "app_test"
                environment = "sandbox"
                name = "teller"
                company_name = "Teller"
                version = "v1"
                service_endpoint = "teller:50051"
                consent_price = 0.20
                connect_base_url = "https://example.com"
                institutions_csv_path = "/config/institutions.csv"
            }
        "#;
        let config = resolve(hocon);
        assert_eq!(
            config.institutions_csv_path.as_deref(),
            Some("/config/institutions.csv")
        );
    }

    #[test]
    fn sandbox_validates_without_cert() {
        let root: ConfigRoot = HoconLoader::new()
            .load_str(base_hocon())
            .unwrap()
            .resolve()
            .unwrap();
        assert!(root.teller.validate().is_ok());
    }

    #[test]
    fn non_sandbox_requires_mtls_cert() {
        let hocon = r#"
            teller {
                application_id = "app_test"
                environment = "production"
                name = "teller"
                company_name = "Teller"
                version = "v1"
                service_endpoint = "teller:50051"
                consent_price = 0.20
                connect_base_url = "https://example.com"
            }
        "#;
        let root: ConfigRoot = HoconLoader::new()
            .load_str(hocon)
            .unwrap()
            .resolve()
            .unwrap();
        assert!(root.teller.validate().is_err());
    }

    /// Production config with mTLS cert paths set, parameterized for the
    /// validation tests below.
    fn production_hocon(connect_base_url: &str, webhook_secret: &str) -> String {
        format!(
            r#"
            teller {{
                application_id = "app_test"
                environment = "production"
                cert_pem_path = "/etc/teller/cert.pem"
                key_pem_path = "/etc/teller/key.pem"
                webhook_signing_secret = "{webhook_secret}"
                name = "teller"
                company_name = "Teller"
                version = "v1"
                service_endpoint = "teller:50051"
                consent_price = 0.20
                connect_base_url = "{connect_base_url}"
            }}
        "#
        )
    }

    fn resolve(hocon: &str) -> TellerConfig {
        let root: ConfigRoot = HoconLoader::new()
            .load_str(hocon)
            .unwrap()
            .resolve()
            .unwrap();
        root.teller
    }

    #[test]
    fn non_sandbox_rejects_http_connect_url() {
        let cfg = resolve(&production_hocon("http://x.example", "whsec"));
        assert!(cfg.validate().is_err());
    }

    #[test]
    fn non_sandbox_requires_webhook_secret() {
        let cfg = resolve(&production_hocon("https://x.example", ""));
        assert!(cfg.validate().is_err());
    }

    #[test]
    fn environment_defaults_to_non_sandbox() {
        // A config omitting `environment` must default to strict (non-sandbox):
        // validation then fails without an mTLS cert.
        let hocon = r#"
            teller {
                application_id = "app_test"
                name = "teller"
                company_name = "Teller"
                version = "v1"
                service_endpoint = "teller:50051"
                consent_price = 0.20
                connect_base_url = "https://x.example"
                webhook_signing_secret = "whsec"
            }
        "#;
        let cfg = resolve(hocon);
        assert_ne!(cfg.environment, "sandbox");
        assert!(
            cfg.validate().is_err(),
            "strict default must reject a missing mTLS cert"
        );
    }

    #[test]
    fn non_sandbox_allows_http_loopback_connect_url() {
        for url in [
            "http://localhost:8081",
            "http://127.0.0.1:8081",
            "http://[::1]:8081",
            "http://localhost",
        ] {
            let cfg = resolve(&production_hocon(url, "whsec"));
            assert!(cfg.validate().is_ok(), "expected {url} to be allowed");
        }
    }

    #[test]
    fn non_sandbox_rejects_http_non_loopback_lookalike() {
        // A non-loopback host must still require HTTPS even if "localhost"
        // appears elsewhere in the URL.
        let cfg = resolve(&production_hocon("http://localhost.evil.com", "whsec"));
        assert!(cfg.validate().is_err());
    }

    #[test]
    fn non_sandbox_valid_config_passes() {
        let cfg = resolve(&production_hocon("https://x.example", "whsec"));
        assert!(cfg.validate().is_ok());
    }

    #[test]
    fn debug_redacts_webhook_secret() {
        let root: ConfigRoot = HoconLoader::new()
            .load_str(base_hocon())
            .unwrap()
            .resolve()
            .unwrap();
        let mut c = root.teller;
        c.webhook_signing_secret = "super-secret".to_string();
        let dbg = format!("{c:?}");
        assert!(dbg.contains("[REDACTED]"));
        assert!(!dbg.contains("super-secret"));
    }

    fn sandbox_config() -> TellerConfig {
        let root: ConfigRoot = HoconLoader::new()
            .load_str(base_hocon())
            .unwrap()
            .resolve()
            .unwrap();
        root.teller
    }

    #[test]
    fn products_default_to_transactions_and_verify() {
        let cfg = sandbox_config();
        assert_eq!(cfg.products, vec!["transactions", "verify"]);
        assert!(cfg.validate().is_ok());
    }

    #[test]
    fn empty_products_fail_validation() {
        let mut cfg = sandbox_config();
        cfg.products = vec![];
        assert!(cfg.validate().is_err());
    }

    #[test]
    fn products_with_invalid_characters_fail_validation() {
        let mut cfg = sandbox_config();
        cfg.products = vec!["verify".to_string(), "Trans,actions".to_string()];
        assert!(cfg.validate().is_err());
    }

    #[test]
    fn products_without_verify_fail_validation() {
        let mut cfg = sandbox_config();
        cfg.products = vec!["transactions".to_string(), "balance".to_string()];
        assert!(cfg.validate().is_err());
    }

    #[test]
    fn products_with_verify_instant_pass_validation() {
        let mut cfg = sandbox_config();
        cfg.products = vec!["transactions".to_string(), "verify.instant".to_string()];
        assert!(cfg.validate().is_ok());
    }
}
