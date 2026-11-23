//! Application configuration for the Teller data provider.
//!
//! Defines [`TellerConfig`] — the top-level configuration loaded from a HOCON
//! file. Covers Teller credentials (application id + mTLS certificate paths),
//! the hosted Teller Connect page, the webhook signing secret, gRPC/HTTP server
//! settings, the consent/commitment stores, and the bank-id → institution map.

use bdp_exchange_rate::ExchangeRateConfig;
use bdp_fingerprint::FingerprintConfig;

use base64::Engine;
use bdp_core::integration::bank_identifier::BankIdentifierScheme;
use bdp_grpc::config::GrpcServerConfig;
use bdp_metrics::ManagementConfig;
use serde::Deserialize;

// The `consent.retention` section is shared by every provider (RFC-0014).
pub use bdp_core::consent::RetentionConfig;

// The `store { … }` and `commitment { … }` sections are the same for every
// provider, and are defined with the store wiring they configure. See
// `bdp_store::config`.
pub use bdp_store::{CommitmentConfig, CommonConsentConfig, SqlStoreConfig, StoreConfig};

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

    /// Deployment jurisdiction disclosed in the runtime manifest
    /// (RFC-0016). Teller serves US institutions, so the default is `US`;
    /// a verifier's production policy pairs it with
    /// `bank_identifier_scheme` (`US` fits `aba`).
    #[serde(default = "default_jurisdiction")]
    pub jurisdiction: String,

    /// PEM bundle of the CA certificate(s) the Teller API is reached
    /// through (RFC-0016). When set, the HTTP client trusts **only** these
    /// certificates for the upstream and the manifest discloses their
    /// digests as `upstream_pins`; a verifier's production policy requires
    /// it. Unset means the platform root store.
    #[serde(default)]
    pub upstream_ca_file: Option<String>,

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
    /// trusting it. Required outside `sandbox`; leave empty in sandbox to skip
    /// signature verification.
    #[serde(default)]
    pub token_signing_key: String,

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

    /// Fingerprint-service client configuration.
    ///
    /// Required — there is no default endpoint, and no on/off switch. See
    /// `bdp_fingerprint::FingerprintConfig`.
    pub fingerprint: FingerprintConfig,

    /// Exchange-rate service client configuration (RFC-0017).
    ///
    /// Required — there is no default endpoint, and no on/off switch: every
    /// request that names a settlement currency converts through it. See
    /// `bdp_exchange_rate::ExchangeRateConfig`.
    pub exchange_rate: ExchangeRateConfig,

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

    /// Bank identifier scheme. Teller is US-only, so this defaults to `aba`.
    #[serde(default = "default_bank_identifier_scheme")]
    pub bank_identifier_scheme: BankIdentifierScheme,

    /// Management HTTP interface (metrics + health).
    #[serde(default)]
    pub management: ManagementConfig,
}

impl TellerConfig {
    /// Validate configuration invariants at startup.
    pub fn validate(&self) -> anyhow::Result<()> {
        if self.connect_base_url.is_empty() {
            anyhow::bail!("teller.connect_base_url must be set");
        }
        if !is_jurisdiction(&self.jurisdiction) {
            anyhow::bail!(
                "teller.jurisdiction '{}' must be an ISO 3166-1 alpha-2 code or \"EU\"",
                self.jurisdiction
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
        // Without the key the callback accepts any working Teller token for any
        // pending consent id.
        if self.parse_token_signing_key()?.is_none() && !is_sandbox {
            anyhow::bail!(
                "teller.token_signing_key must be set when environment is '{}'",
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
    /// Read `upstream_ca_file`, if configured.
    pub fn load_upstream_ca_pem(&self) -> anyhow::Result<Option<Vec<u8>>> {
        self.upstream_ca_file
            .as_ref()
            .map(|path| {
                std::fs::read(path).map_err(|e| {
                    anyhow::anyhow!("failed to read teller.upstream_ca_file '{path}': {e}")
                })
            })
            .transpose()
    }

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
    /// The consent keys every provider shares.
    #[serde(flatten)]
    pub common: CommonConsentConfig,

    /// Validity assigned to an authorized consent. Teller enrollments have no
    /// expiry, so we set one ourselves to satisfy consumers that require it.
    #[serde(default = "default_consent_expiry_secs")]
    pub default_expiry_secs: u64,
}

impl Default for ConsentConfig {
    fn default() -> Self {
        Self {
            common: CommonConsentConfig::default(),
            default_expiry_secs: default_consent_expiry_secs(),
        }
    }
}

fn default_consent_expiry_secs() -> u64 {
    90 * 24 * 60 * 60 // 90 days
}

// ── TEE config ────────────────────────────────────────────────────────

// The `tee { ... }` section is shared by every provider, and the sealing-key
// policy (the all-zero key is refused unless explicitly allowed) lives with
// the boot. See `bdp_tee_boot::TeeConfig`.
pub use bdp_tee_boot::TeeConfig;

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

fn default_jurisdiction() -> String {
    "US".to_string()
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
            .field("bank_identifier_scheme", &self.bank_identifier_scheme)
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
                connect_base_url = "https://example.com"
                fingerprint { endpoint = "127.0.0.1:9090", attester = "0x0000000000000000000000000000000000000000", l2_chain_id = 0, calendar { genesis_secs = 0 } }
                exchange_rate { endpoint = "127.0.0.1:9091" }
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
        assert_eq!(c.commitment.retention_days, 60);
        assert_eq!(c.bank_identifier_scheme, BankIdentifierScheme::Aba);
        assert_eq!(c.authorization_url_ttl_secs, 1800);
    }

    /// A `grpc` section that sets only some HTTP/2 keys keeps the bounded
    /// defaults for the rest.
    #[test]
    fn grpc_section_keeps_bounded_stream_and_keepalive_defaults() {
        let hocon = base_hocon().replace(
            "environment = \"sandbox\"",
            "environment = \"sandbox\"\n grpc { port = 9000, http2_keepalive_interval_secs = 15 }",
        );
        let c = resolve(&hocon);
        assert_eq!(c.grpc.port, 9000);
        assert_eq!(c.grpc.http2_keepalive_interval_secs, Some(15));
        assert_eq!(c.grpc.http2_max_concurrent_streams, Some(200));
        assert_eq!(c.grpc.http2_keepalive_timeout_secs, Some(20));
    }

    #[test]
    fn grpc_keepalive_set_to_null_is_disabled() {
        let hocon = base_hocon().replace(
            "environment = \"sandbox\"",
            "environment = \"sandbox\"\n grpc {\n http2_keepalive_interval_secs = null\n }",
        );
        assert_eq!(resolve(&hocon).grpc.http2_keepalive_interval_secs, None);
    }

    /// The `consent.retention` section is the shared `bdp_core` one: every
    /// key is read, the missing ones default, and a misspelt key is refused
    /// rather than silently defaulted (RFC-0014).
    #[test]
    fn retention_section_reads_every_key_and_refuses_typos() {
        let with = format!(
            "{}\nteller.consent.retention {{ enabled = true, terminal_days = 7, pending_hours = 2, sweep_interval_secs = 120 }}",
            base_hocon()
        );
        let root: ConfigRoot = HoconLoader::new()
            .load_str(&with)
            .expect("hocon")
            .resolve()
            .expect("every key read");
        let r = root.teller.consent.common.retention;
        assert!(r.enabled);
        assert_eq!(
            (r.terminal_days, r.pending_hours, r.sweep_interval_secs),
            (7, 2, 120)
        );
        assert_eq!(r.policy().terminal_days, 7);

        let partial = format!(
            "{}\nteller.consent.retention {{ enabled = true }}",
            base_hocon()
        );
        let root: ConfigRoot = HoconLoader::new()
            .load_str(&partial)
            .expect("hocon")
            .resolve()
            .expect("missing keys default");
        assert_eq!(
            root.teller.consent.common.retention.policy(),
            bdp_core::consent::RetentionPolicy::default()
        );

        // The shared keys are flattened into the provider's own section, so
        // one `consent { … }` map fills both halves.
        let both = format!(
            "{}\nteller.consent {{ max_confirmation_age_secs = 42, default_expiry_secs = 7 }}",
            base_hocon()
        );
        let root: ConfigRoot = HoconLoader::new()
            .load_str(&both)
            .expect("hocon")
            .resolve()
            .expect("shared and provider keys read together");
        assert_eq!(root.teller.consent.common.max_confirmation_age_secs, 42);
        assert_eq!(root.teller.consent.default_expiry_secs, 7);

        let typo = format!(
            "{}\nteller.consent.retention {{ terminal_day = 7 }}",
            base_hocon()
        );
        assert!(HoconLoader::new()
            .load_str(&typo)
            .expect("hocon")
            .resolve::<ConfigRoot>()
            .is_err());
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
                connect_base_url = "https://example.com"
                fingerprint { endpoint = "127.0.0.1:9090", attester = "0x0000000000000000000000000000000000000000", l2_chain_id = 0, calendar { genesis_secs = 0 } }
                exchange_rate { endpoint = "127.0.0.1:9091" }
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
                token_signing_key = "11qYAYKxCrfVS/7TyWQHOg7hcvPapiMlrwIaaPcHURo="
                connect_base_url = "{connect_base_url}"
                fingerprint {{ endpoint = "127.0.0.1:9090", attester = "0x0000000000000000000000000000000000000000", l2_chain_id = 0, calendar {{ genesis_secs = 0 }} }}
                exchange_rate {{ endpoint = "127.0.0.1:9091" }}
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
    fn non_sandbox_requires_token_signing_key() {
        let mut cfg = resolve(&production_hocon("https://x.example", "whsec"));
        cfg.token_signing_key.clear();
        assert_eq!(
            cfg.validate().unwrap_err().to_string(),
            "teller.token_signing_key must be set when environment is 'production'"
        );
    }

    #[test]
    fn malformed_token_signing_key_fails_validation() {
        let mut cfg = resolve(&production_hocon("https://x.example", "whsec"));
        cfg.token_signing_key = "AAAA".to_string();
        assert_eq!(
            cfg.validate().unwrap_err().to_string(),
            "teller.token_signing_key must decode to 32 bytes (got 3)"
        );
    }

    #[test]
    fn environment_defaults_to_non_sandbox() {
        // A config omitting `environment` must default to strict (non-sandbox):
        // validation then fails without an mTLS cert.
        let hocon = r#"
            teller {
                application_id = "app_test"
                connect_base_url = "https://x.example"
                webhook_signing_secret = "whsec"
                fingerprint { endpoint = "127.0.0.1:9090", attester = "0x0000000000000000000000000000000000000000", l2_chain_id = 0, calendar { genesis_secs = 0 } }
                exchange_rate { endpoint = "127.0.0.1:9091" }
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

    /// The embedded `default.conf` deliberately supplies no fingerprint
    /// endpoint, so it does not deserialize on its own: a deployment must name
    /// the service it claims against, and the process refuses to start until it
    /// does. Everything else in the file is still valid, which the next test
    /// shows by supplying only the missing section.
    #[test]
    fn the_embedded_default_config_has_no_fingerprint_endpoint() {
        let err = HoconLoader::new()
            .load_str(include_str!("../resources/default.conf"))
            .expect("default.conf is valid HOCON")
            .resolve::<ConfigRoot>()
            .expect_err("no endpoint is supplied, and none is invented");
        assert!(
            err.to_string().contains("fingerprint"),
            "the error must name the missing section: {err}"
        );
    }

    #[test]
    fn the_embedded_default_config_deserializes_once_an_endpoint_is_supplied() {
        // What a deployment does: its own file layered over the embedded one.
        let root: ConfigRoot = HoconLoader::new()
            .load_str(include_str!("../resources/default.conf"))
            .expect("default.conf is valid HOCON")
            .load_str(
                r#"teller {
                    fingerprint {
                        endpoint = "fingerprint.example:8443"
                        tls_enabled = true
                        attester = "0x00112233445566778899aabbccddeeff00112233"
                        l2_chain_id = 0
                        calendar { genesis_secs = 0 }
                    }
                    exchange_rate { endpoint = "rates.example:8443" }
                }"#,
            )
            .expect("the overlay is valid HOCON")
            .resolve()
            .expect("default.conf matches this schema");
        assert_eq!(root.teller.fingerprint.endpoint, "fingerprint.example:8443");
    }
}

/// `US`, `GB`, … or `EU`: what the verifier's jurisdiction table is keyed by.
fn is_jurisdiction(j: &str) -> bool {
    j == "EU" || (j.len() == 2 && j.bytes().all(|b| b.is_ascii_uppercase()))
}
